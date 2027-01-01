#!/usr/bin/env python3
"""End-to-end check. Boots the real run.sh and drives it like the UI does.

Covers: static serving, path-traversal refusal, the two bridge auth gates,
capture, pause -> forward, pause -> drop, and force-forward when the UI vanishes.

Run:  .venv/bin/python spike/check.py
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import websockets

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "spike"))
sys.path.insert(0, str(ROOT / "addon"))

from spike import WS_RECEIVED, selfsigned, start_http, ws_echo  # noqa: E402


def _port(env: str, default: int) -> int:
    return int(os.environ.get(env, default))


# The suite runs on its own ports and its own URL file, so it can never collide
# with -- or clobber the state of -- an instance you already have running. That
# is also why there is no `pkill mitmdump` here: it would shoot down your proxy.
PROXY_PORT = _port("IC_TEST_PROXY_PORT", 18080)
UI_PORT = _port("IC_TEST_UI_PORT", 19000)
TARGET = ("127.0.0.1", _port("IC_TEST_TARGET_PORT", 18081))
WS_TARGET = ("127.0.0.1", _port("IC_TEST_WS_PORT", 18082))
TLS_TARGET = ("127.0.0.1", _port("IC_TEST_TLS_PORT", 18083))
URL_FILE = ".ui-url.test"
# How long the instance under test waits for a replay's answer. Two seconds rather
# than the default thirty, so the checks on a replay nobody answers do not take
# that long; not one, because every other replay here has to beat it on a loaded
# CI runner.
REPLAY_TIMEOUT = 2

UI = f"http://127.0.0.1:{UI_PORT}"
PROXY = f"http://127.0.0.1:{PROXY_PORT}"

RESULTS: list[tuple[str, bool | None, str]] = []
SAVED_NAME: str | None = None


def check(name: str, ok: bool | None, detail: str = "") -> None:
    """ok=None records a SKIP -- inconclusive, not a failure."""
    RESULTS.append((name, ok, detail))


def port_free(port: int) -> bool:
    with socket.socket() as s:
        # SO_REUSEADDR so a socket lingering in TIME_WAIT from a previous run does
        # not read as "in use" -- servers set this too, so this matches what
        # run.sh will actually manage to bind. An active listener still fails.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


# --------------------------------------------------------------- offline units


def units() -> None:
    import interceptor as I
    from mitmproxy import flowfilter
    from mitmproxy.test import taddons, tflow

    filt = flowfilter.parse(I.NOISE_FILTER)
    cases = {
        "clients2.google.com": True,
        "fonts.gstatic.com": True,
        "safebrowsing.googleapis.com": True,
        "api.example.com": False,
        "localhost": False,
    }
    wrong = []
    for host, want_noise in cases.items():
        f = tflow.tflow()
        f.request.host = host
        f.request.headers["Host"] = host
        if (not filt(f)) is not want_noise:
            wrong.append(host)
    check("noise filter classifies browser chatter vs real targets", not wrong,
          f"misclassified: {wrong}" if wrong else f"{len(cases)} hosts correct")

    # _compose() must produce a parseable expression in every combination --
    # "~all" refusing to compose with "&" is exactly the trap here.
    addon = I.Interceptor()
    bad = []
    with taddons.context(addon) as tctx:
        for hide in (True, False):
            for scope in ("", "~u /api/ & ~m POST", "~d example.com"):
                tctx.options.hide_noise = hide
                addon.scope = scope
                expr = addon._compose()
                try:
                    flowfilter.parse(expr)
                except ValueError as e:
                    bad.append((hide, scope, str(e)))
    check("_compose() yields a parseable filter in all combinations", not bad,
          f"failures: {bad}" if bad else "6 combinations parse")

    units_raw()
    units_store()
    units_private_files()
    units_frames()
    units_paused_payload()
    units_nonlive()
    units_bridge_guard()


def units_raw() -> None:
    """parse_raw / raw_text edge cases. These corrupt payloads when wrong, and
    the integration checks only ever exercise the happy path."""
    import interceptor as I
    from mitmproxy.test import tflow

    bad = []
    cases = 0

    def want(label, got, expect):
        nonlocal cases
        cases += 1
        if got != expect:
            bad.append(f"{label}: got {got!r} want {expect!r}")

    # CRLF must normalise; a colon inside a value must not split the header.
    start, hdrs, body = I.parse_raw(
        "POST /p HTTP/1.1\r\nX-Time: 12:30:45\r\nHost: h\r\n\r\n{}"
    )
    want("crlf start", start, "POST /p HTTP/1.1")
    want("colon in value", hdrs, [("X-Time", "12:30:45"), ("Host", "h")])
    want("crlf body", body, "{}")

    # A CRLF-only header block still parses: "\r\n\r\n" contains no "\n\n", so
    # the separator has to be found before any normalising.
    start, hdrs, body = I.parse_raw("GET /p HTTP/1.1\r\nHost: h\r\n\r\nbody")
    want("crlf-only separator start", start, "GET /p HTTP/1.1")
    want("crlf-only separator headers", hdrs, [("Host", "h")])
    want("crlf-only separator body", body, "body")

    # The body's own CRLFs must survive. Rewriting them to LF corrupts every
    # multipart upload: RFC 7578 requires CRLF before each boundary delimiter.
    mp = '--X\r\nContent-Disposition: form-data; name="a"\r\n\r\nv\r\n--X--\r\n'
    _s, _h, body = I.parse_raw(f"POST /u HTTP/1.1\nHost: h\n\n{mp}")
    want("multipart body kept byte-for-byte", body, mp)

    # What the browser actually sends back: a <textarea> normalises CRLF to LF in
    # its own value, per the HTML spec's value-sanitisation step, so an untouched
    # multipart body arrives LF-only. _apply_edits must recognise that as "not
    # edited" and restore the original bytes -- otherwise fixing parse_raw fixed
    # nothing for the one client that exists.
    flow = tflow.tflow()
    flow.request.headers["content-type"] = "multipart/form-data; boundary=X"
    flow.request.content = mp.encode()
    served = I.raw_text(flow, "request")
    as_textarea_returns_it = served.replace("\r\n", "\n")   # what the browser does
    addon = I.Interceptor()
    addon._apply_edits(flow, "request", as_textarea_returns_it)
    want("textarea-normalised body is restored, not sent as LF",
         flow.request.content, mp.encode())

    # A body the user genuinely changed must still go through as typed. Edit inside
    # the body, not the headers -- tflow's default header value contains "value".
    flow2 = tflow.tflow()
    flow2.request.content = mp.encode()
    edited = I.raw_text(flow2, "request").replace("\r\n\r\nv\r\n", "\r\n\r\nCHANGED\r\n")
    addon._apply_edits(flow2, "request", edited)
    want("a real body edit still applies", b"CHANGED" in flow2.request.content, True)

    # No blank line: everything is headers, body empty.
    _s, hdrs, body = I.parse_raw("GET / HTTP/1.1\nHost: h")
    want("no blank line headers", hdrs, [("Host", "h")])
    want("no blank line body", body, "")

    # Empty body after a blank line stays empty, not None.
    _s, _h, body = I.parse_raw("GET / HTTP/1.1\nHost: h\n\n")
    want("empty body", body, "")

    # Duplicate headers survive as separate entries.
    _s, hdrs, _b = I.parse_raw("GET / HTTP/1.1\nX-D: 1\nX-D: 2\n\n")
    want("duplicate headers", hdrs, [("X-D", "1"), ("X-D", "2")])

    rejected = []
    rejected_cases = (
        ("no colon", "GET / HTTP/1.1\nBadHeader\n\n"),
        ("empty start line", "\nHost: h\n\n"),
    )
    for label, text in rejected_cases:
        try:
            I.parse_raw(text)
            rejected.append(f"{label} was accepted")
        except ValueError:
            pass
    check("parse_raw: CRLF, colons in values, no blank line, duplicates, malformed",
          not bad and not rejected,
          "; ".join(bad + rejected) or f"{cases + len(rejected_cases)} cases correct")

    # ---- raw_text refusals and Content-Encoding stripping
    notes = []
    f = tflow.tflow(resp=True)
    f.response.headers["content-encoding"] = "gzip"
    f.response.raw_content = gzip.compress(b'{"z":9}')
    raw = I.raw_text(f, "response")
    if raw is None or "content-encoding" in raw.lower():
        notes.append("content-encoding not stripped from editor view")
    if raw and '{"z":9}' not in raw:
        notes.append("body not shown decoded")

    f2 = tflow.tflow()
    f2.request.raw_content = b"\xff\xfe\x00binary"
    if I.raw_text(f2, "request") is not None:
        notes.append("binary body offered as editable text")

    f3 = tflow.tflow()
    f3.request.raw_content = b"x" * (I.MAX_EDITABLE_BODY + 1)
    if I.raw_text(f3, "request") is not None:
        notes.append("oversized body offered as editable text")

    f4 = tflow.tflow(resp=True)
    f4.response.stream = True
    if I.raw_text(f4, "response") is not None:
        notes.append("streamed body offered as editable text")
    if (I.detail(f4, "response") or {}).get("encoding") != "streamed":
        notes.append("streamed body not labelled 'streamed' for the UI")
    check("raw_text refuses binary/oversized/streamed and strips Content-Encoding",
          not notes, "; ".join(notes) or "5 refusals correct")

    # ---- full edit round trip through _apply_edits
    notes = []
    addon = I.Interceptor()
    f = tflow.tflow()
    f.request.headers["content-length"] = "999"  # stale on purpose
    edited = 'POST /new?q=1 HTTP/1.1\nHost: h\nX-D: 1\nX-D: 2\n\n{"unicode":"héllo ☂"}'
    addon._apply_edits(f, "request", edited)
    if f.request.method != "POST" or f.request.path != "/new?q=1":
        notes.append(f"start line not applied: {f.request.method} {f.request.path}")
    if list(f.request.headers.items(True)).count(("X-D", "1")) != 1:
        notes.append("duplicate headers lost")
    expect_len = len('{"unicode":"héllo ☂"}'.encode())
    if f.request.headers.get("content-length") != str(expect_len):
        notes.append(f"Content-Length {f.request.headers.get('content-length')} != {expect_len}")
    if f.request.text != '{"unicode":"héllo ☂"}':
        notes.append(f"unicode body mangled: {f.request.text!r}")

    # An absolute target retargets host and port.
    addon._apply_edits(f, "request", "GET https://other.example:8443/abs HTTP/1.1\nHost: h\n\n")
    if (f.request.host, f.request.port) != ("other.example", 8443):
        notes.append(f"absolute URL did not retarget: {f.request.host}:{f.request.port}")

    # Malformed status line must raise, leaving the flow untouched.
    fr = tflow.tflow(resp=True)
    try:
        addon._apply_edits(fr, "response", "HTTP/1.1 NOTANUMBER OK\n\n")
        notes.append("non-numeric status accepted")
    except ValueError:
        pass
    check("edit round trip: multibyte body, duplicate headers, CL recompute, retarget",
          not notes, "; ".join(notes) or "7 assertions correct")


def units_store() -> None:
    """Flow-store byte accounting and the streaming cutoff. Neither has ever run:
    the cap is 512MB in real use and nothing in the integration suite goes near it."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    notes = []
    addon = I.Interceptor()
    with taddons.context(addon) as tctx:
        tctx.options.hide_noise = False
        tctx.options.store_bytes = 400

        for i in range(10):
            f = tflow.tflow(resp=True)
            f.request.host = f"h{i}.example.com"
            f.request.raw_content = b"x" * 100
            addon._remember(f)

        if addon.evicted == 0:
            notes.append("nothing evicted despite a 400 byte cap")
        if addon.bytes > tctx.options.store_bytes and len(addon.store) > 1:
            notes.append(f"cap exceeded: {addon.bytes}B held")
        # The invariant that a bad pop/re-add would break.
        if addon.bytes != sum(addon.sizes.values()):
            notes.append(f"accounting drift: bytes={addon.bytes} sizes={sum(addon.sizes.values())}")
        if set(addon.store) != set(addon.sizes):
            notes.append("store and sizes maps disagree")

        # Re-remembering one flow (request hook, then response hook) must not
        # double-count it -- this is what the pop-before-add exists for.
        addon2 = I.Interceptor()
        tctx.options.store_bytes = 512 * 1024 * 1024
        f = tflow.tflow(resp=True)
        f.request.raw_content = b"y" * 50
        addon2._remember(f)
        once = addon2.bytes
        addon2._remember(f)
        if addon2.bytes != once:
            notes.append(f"double counted on re-remember: {once} -> {addon2.bytes}")
        if len(addon2.store) != 1:
            notes.append(f"re-remember duplicated the entry: {len(addon2.store)}")
    check("flow store evicts by bytes and never double-counts", not notes,
          "; ".join(notes) or f"evicted {addon.evicted}, kept {len(addon.store)}, accounting exact")

    # ---- streaming cutoff
    notes = []
    addon = I.Interceptor()
    with taddons.context(addon):
        big = tflow.tflow(resp=True)
        big.response.headers["content-length"] = str(I.MAX_EDITABLE_BODY + 1)
        addon.responseheaders(big)
        if not getattr(big.response, "stream", False):
            notes.append("oversized response not streamed")

        small = tflow.tflow(resp=True)
        small.response.headers["content-length"] = "100"
        addon.responseheaders(small)
        if getattr(small.response, "stream", False):
            notes.append("small response streamed unnecessarily")

        junk = tflow.tflow(resp=True)
        junk.response.headers["content-length"] = "not-a-number"
        try:
            addon.responseheaders(junk)
        except ValueError:
            notes.append("non-numeric Content-Length raised instead of being ignored")
    check("streaming cutoff: oversized streams, small does not, junk CL is safe",
          not notes, "; ".join(notes) or "3 cases correct")

    units_bind()


def units_bind() -> None:
    """The loopback guard. Tested without opening a socket -- the failure mode
    here is an open MITM proxy on the LAN, so it must not be checked by trying
    it. run.sh's half of the guard is checked separately in guard_refuses()."""
    import interceptor as I
    from mitmproxy import exceptions
    from mitmproxy.test import taddons

    wrong = [h for h, want in {
        "127.0.0.1": True, "127.0.0.2": True, "::1": True, "localhost": True,
        "0.0.0.0": False, "": False, "192.168.1.10": False, "::": False,
        "example.com": False,  # unresolved name: not positively loopback
    }.items() if I._is_loopback(h) is not want]
    check("_is_loopback treats anything unproven as public", not wrong,
          f"misclassified: {wrong}" if wrong else "9 hosts correct")

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        # Assign, not configure(): mitmproxy's own default for listen_host is ""
        # (every interface), which the guard rightly refuses, and a configure()
        # rollback would restore it and raise from inside the rollback. These
        # assignments give the context a clean loopback baseline to vary from.
        tctx.options.listen_host = "127.0.0.1"
        tctx.options.ui_host = "127.0.0.1"
        for host_opt in ("listen_host", "ui_host"):
            try:
                tctx.configure(addon, **{host_opt: "0.0.0.0", "expose": False})
                notes.append(f"{host_opt}=0.0.0.0 was accepted without expose")
            except exceptions.OptionsError:
                pass
            tctx.options.update(**{host_opt: "127.0.0.1"})
        try:
            tctx.configure(addon, listen_host="0.0.0.0", expose=True)
        except exceptions.OptionsError:
            notes.append("expose=true was still refused")
        tctx.options.update(listen_host="127.0.0.1", expose=False)

        # A mode spec carries its own bind address and proxyserver prefers it over
        # listen_host, so the option check alone left an open proxy one flag away.
        for spec, want_refused in (("regular@0.0.0.0:8080", True),
                                   ("reverse:http://x@0.0.0.0:9999", True),
                                   ("regular@8080", False),              # bare port
                                   ("upstream:http://vps:8080", False),  # not a bind
                                   ("regular@127.0.0.1:9999", False)):
            try:
                tctx.configure(addon, mode=[spec])
                if want_refused:
                    notes.append(f"{spec} was accepted")
            except exceptions.OptionsError:
                if not want_refused:
                    notes.append(f"{spec} was wrongly refused")
            tctx.options.update(mode=[])
    check("binding off loopback is refused unless expose is set, mode specs included",
          not notes, "; ".join(notes) or "2 hosts + 5 mode specs classified, expose overrides")


def units_private_files() -> None:
    """Files holding credentials must be 0600 from creation, not after the write.
    Checked under a permissive umask, which is the only way the old chmod-after
    ordering shows up at all."""
    import interceptor as I

    old = os.umask(0o000)
    try:
        probe = ROOT / ".mode-probe.tmp"
        fd = I._open_private(probe)
        with os.fdopen(fd, "w") as fh:
            mode_during = oct(os.stat(probe).st_mode & 0o777)
            fh.write("x")
        mode_after = oct(probe.stat().st_mode & 0o777)
        probe.unlink()
    finally:
        os.umask(old)
    check("_open_private creates 0600 with a permissive umask, not just at the end",
          mode_during == "0o600" and mode_after == "0o600",
          f"during write {mode_during}, after {mode_after} (umask was 000)")


def units_frames() -> None:
    """Frame rendering and the WebSocket edit path."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow
    from mitmproxy.websocket import WebSocketMessage

    notes = []
    # The text/binary call must be made on the whole frame. "€" is 3 bytes and
    # 4096 % 3 == 1, so decoding only the first 4096 bytes splits a sequence and
    # reports a plain text frame as binary.
    _r, binary, truncated = I._frame_view(("€" * 2000).encode(), 4096)
    if binary:
        notes.append("multibyte text frame classified as binary")
    if truncated:
        notes.append("2000 chars reported as truncated at 4096")

    # Truncation must be reported: the editor writes this string back to the wire.
    rendered, _b, truncated = I._frame_view(b"A" * 5000, 4096)
    if not truncated or len(rendered) != 4096:
        notes.append(f"5000B frame: truncated={truncated}, rendered={len(rendered)}B")

    small, binary2, trunc2 = I._frame_view(b"hi", 4096)
    if trunc2 or binary2 or small != "hi":
        notes.append("small text frame mis-rendered")

    _hx, binary3, _t = I._frame_view(b"\xff\xfe\x00\x01", 4096)
    if not binary3:
        notes.append("binary frame not detected")
    check("_frame_view reports truncation and judges binary on the whole frame",
          not notes, "; ".join(notes) or "4 cases correct")

    # An oversized frame must be refused, not silently written back as a prefix.
    addon = I.Interceptor()
    wf = tflow.twebsocketflow()
    wf.websocket.messages.clear()
    huge = b"A" * (I.MAX_EDITABLE_BODY + 10)
    wf.websocket.messages.append(WebSocketMessage(1, True, huge))
    view, _, _ = I._frame_view(wf.websocket.messages[-1].content)
    try:
        addon._apply_edits(wf, "websocket", view)
        outcome = f"accepted, frame now {len(wf.websocket.messages[-1].content)}B"
    except ValueError as e:
        outcome = f"refused: {e}"
    check("editing a frame larger than the editable limit is refused",
          wf.websocket.messages[-1].content == huge,
          f"{outcome}; frame intact: {wf.websocket.messages[-1].content == huge}")

    # _apply_edits must act on the frame the caller resolved, not on the last one.
    wf2 = tflow.twebsocketflow()
    wf2.websocket.messages.clear()
    for payload in (b"f0", b"f1", b"f2"):
        wf2.websocket.messages.append(WebSocketMessage(1, True, payload))
    addon._apply_edits(wf2, "websocket", "EDITED", 0)
    got = [m.content for m in wf2.websocket.messages]
    check("an edit lands on the frame the caller named, not the newest",
          got == [b"EDITED", b"f1", b"f2"], f"frames now {got}")

    # WebSocket frames must count against the store cap.
    addon2 = I.Interceptor()
    with taddons.context(addon2) as tctx:
        tctx.configure(addon2, hide_noise=False, store_bytes=512 * 1024 * 1024)
        wf3 = tflow.twebsocketflow()
        wf3.websocket.messages.clear()
        addon2._remember(wf3)
        base = addon2.bytes
        for _ in range(50):
            wf3.websocket.messages.append(WebSocketMessage(1, True, b"P" * 10_000))
        addon2._remember(wf3)
    frame_bytes = sum(len(m.content) for m in wf3.websocket.messages)
    check("WebSocket frames count against the memory cap",
          addon2.bytes - base == frame_bytes,
          f"accounted {addon2.bytes - base}B of {frame_bytes}B in frames")

    # ...and it must count each frame ONCE. Re-summing the whole list per arriving
    # frame is O(n) per frame and O(n^2) over a connection, and it runs on the
    # proxy's own event loop: measured 0.72ms/frame at 2.5k frames rising to
    # 9.9ms at 30k, which slowed every other request through the proxy. Counting
    # reads of .content is the direct, non-flaky way to assert that -- a timing
    # assertion on the same thing would be a flake generator.
    reads = [0]

    class CountedFrame:
        """A frame that records every read of its payload. Delegates get_state to a
        real message, because the store serialises a finalised flow."""

        def __init__(self, data: bytes) -> None:
            self._data = data
            self._real = WebSocketMessage(1, True, data)
            self.from_client = True
            self.injected = False
            self.dropped = False

        @property
        def content(self) -> bytes:
            reads[0] += 1
            return self._data

        def get_state(self):
            return self._real.get_state()

    addon3 = I.Interceptor()
    n_frames = 200
    with taddons.context(addon3) as tctx:
        tctx.configure(addon3, hide_noise=False, store_bytes=512 * 1024 * 1024)
        wf4 = tflow.twebsocketflow()
        wf4.websocket.messages.clear()
        addon3._remember(wf4)
        reads[0] = 0
        # One _remember per arriving frame, exactly as websocket_message does.
        for _ in range(n_frames):
            wf4.websocket.messages.append(CountedFrame(b"Q" * 100))
            addon3._remember(wf4)
    quadratic = n_frames * (n_frames + 1) // 2      # what re-summing would cost
    check("WebSocket byte accounting reads each frame once, not once per frame",
          reads[0] == n_frames,
          f"{reads[0]} payload reads for {n_frames} frames "
          f"(re-summing would be {quadratic}); "
          f"accounted {addon3.sizes[wf4.id] - len(wf4.request.raw_content or b'')}B")

    # The WebSocket tab marks sockets that are still up. A 101 status cannot say
    # that -- a closed connection keeps its handshake status forever -- so
    # summary() reads the socket's own close timestamp instead.
    wf6 = tflow.twebsocketflow()
    wf6.websocket.timestamp_end = None
    open_now = I.summary(wf6)["ws_open"]
    wf6.websocket.timestamp_end = time.time()
    closed_now = I.summary(wf6)["ws_open"]
    plain = I.summary(tflow.tflow(resp=True))["ws_open"]
    check("ws_open tracks the socket's close timestamp, not its 101 status",
          open_now is True and closed_now is False and plain is False,
          f"live={open_now}, closed={closed_now}, plain HTTP flow={plain}")

    # A loaded session replaces the message list wholesale, so the cursor from a
    # previous life must not make the recount skip frames.
    addon4 = I.Interceptor()
    with taddons.context(addon4) as tctx:
        tctx.configure(addon4, hide_noise=False, store_bytes=512 * 1024 * 1024)
        wf5 = tflow.twebsocketflow()
        wf5.websocket.messages.clear()
        for _ in range(20):
            wf5.websocket.messages.append(WebSocketMessage(1, True, b"R" * 1_000))
        addon4._remember(wf5)
        before = addon4.bytes
        # Same flow id, shorter list: exactly what FlowReader hands back.
        wf5.websocket.messages.clear()
        for _ in range(5):
            wf5.websocket.messages.append(WebSocketMessage(1, True, b"R" * 1_000))
        addon4._remember(wf5)
    check("a stale frame cursor recounts instead of under-counting",
          addon4.bytes < before and addon4.bytes - len(wf5.request.raw_content or b"") == 5_000,
          f"{before}B for 20 frames -> {addon4.bytes}B for 5 frames")


def units_paused_payload() -> None:
    """A reconnecting UI must get the same payload the live push sent. The
    snapshot used to send a held frame's HTTP handshake as `detail`, so the
    editor came up blank and anything typed in replaced the real frame."""
    import interceptor as I
    from mitmproxy.addons import modifybody, modifyheaders
    from mitmproxy.test import taddons, tflow

    class Collect:
        def __init__(self):
            self.clients = {"x"}
            self.sent = []

        def push(self, type_, **payload):
            self.sent.append({"type": type_, **payload})

    addon = I.Interceptor()
    wf = tflow.twebsocketflow()
    with taddons.context(addon, modifybody.ModifyBody(), modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = Collect()
        addon.paused[wf.id] = ("websocket", wf)
        addon._snapshot()
    paused = [m for m in addon.bridge.sent if m["type"] == "flow.paused"]
    frame = (paused[0].get("frame") or {}) if paused else {}
    real = wf.websocket.messages[-1].content.decode()
    check("a reconnecting UI gets the held frame, not the handshake",
          frame.get("body") == real,
          f"snapshot frame body {frame.get('body')!r} vs real frame {real!r}")


def units_nonlive() -> None:
    """A flow loaded from a session is marked intercepted by the built-in Intercept
    addon. If the flag is left set, every loaded row renders as held with an empty
    queue and no way to clear it."""
    import interceptor as I
    from mitmproxy.addons import modifybody, modifyheaders
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    with taddons.context(addon, modifybody.ModifyBody(), modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = None
        dead = tflow.tflow(resp=True)
        dead.live = False
        dead.intercept()
        addon._maybe_pause(dead, "request")
    check("a loaded flow is not left marked held",
          not dead.intercepted and dead.id not in addon.paused,
          f"intercepted={dead.intercepted}, queued={dead.id in addon.paused}, "
          f"summary says held: {I.summary(dead)['intercepted']}")


def units_bridge_guard() -> None:
    """The proxy port is bound before this script loads, so a request can reach
    the hooks while the bridge is still None."""
    import interceptor as I
    from mitmproxy.addons import modifybody, modifyheaders
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    with taddons.context(addon, modifybody.ModifyBody(), modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = None
        try:
            addon.request(tflow.tflow())
            addon.websocket_message(tflow.twebsocketflow())
            outcome = "survived"
        except Exception as e:
            outcome = f"{type(e).__name__}: {e}"
    check("hooks survive a request arriving before the bridge exists",
          outcome == "survived", outcome)


# ------------------------------------------------------------------- helpers


def silent_port() -> socket.socket:
    """A port that takes the connection and never answers. The kernel completes
    the handshake for a listening socket nobody accepts from, which is exactly
    what a replay sees from a server that has stopped talking."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    return srv


def slow_body(delay: float) -> socket.socket:
    """A server that answers one request: its headers at once, its four-byte
    body `delay` seconds later."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve() -> None:
        try:
            conn, _ = srv.accept()
        except OSError:  # closed before anything connected
            return
        with conn:
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n"
                         b"content-length: 4\r\nconnection: close\r\n\r\n")
            time.sleep(delay)
            try:
                conn.sendall(b"late")
            except OSError:  # the proxy hung up first: the check reports that
                pass

    threading.Thread(target=serve, daemon=True).start()
    return srv


def http_code(path: str) -> int:
    req = urllib.request.Request(UI + path)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0


def http_headers(path: str) -> dict[str, str]:
    req = urllib.request.Request(UI + path)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as r:
            return {k.lower(): v for k, v in r.headers.items()}
    except (urllib.error.HTTPError, OSError):
        return {}


def curl_full(path: str, body: str | None = None, timeout: int = 25):
    """Returns (rc, response_body, status_code, elapsed)."""
    cmd = ["curl", "-s", "--max-time", str(timeout), "--noproxy", "", "-x", PROXY,
           "-w", "\n__CODE__%{http_code}"]
    if body is not None:
        cmd += ["-X", "POST", "-H", "content-type: application/json",
                "--data-binary", body]
    cmd.append(f"http://{TARGET[0]}:{TARGET[1]}{path}")
    t0 = time.monotonic()
    r = subprocess.run(cmd, capture_output=True, text=True)
    out, _, code = r.stdout.rpartition("\n__CODE__")
    return r.returncode, out, code.strip(), time.monotonic() - t0


def curl_bytes(path: str, body: str, timeout: int = 25) -> tuple[int, bytes]:
    """Like curl_full but byte-exact. subprocess's text=True applies universal
    newlines to stdout, which rewrites CRLF to LF -- fine everywhere else, fatal
    for a check whose whole point is that the body's CRLFs survived."""
    cmd = ["curl", "-s", "--max-time", str(timeout), "--noproxy", "", "-x", PROXY,
           "-X", "POST", "-H", "content-type: multipart/form-data; boundary=BOUND",
           "--data-binary", body, f"http://{TARGET[0]}:{TARGET[1]}{path}"]
    r = subprocess.run(cmd, capture_output=True)
    return r.returncode, r.stdout


def curl(path: str, timeout: int = 25) -> tuple[int, float]:
    rc, _out, _code, secs = curl_full(path, None, timeout)
    return rc, secs


def curl_https_code(port: int, timeout: int = 20) -> str:
    """HTTPS through the proxy, accepting any cert (-k). Returns the status code as
    a string, or '000' when curl could not complete (a reset, a timeout)."""
    cmd = ["curl", "-s", "-k", "--max-time", str(timeout), "--noproxy", "", "-x", PROXY,
           "-o", os.devnull, "-w", "%{http_code}", f"https://127.0.0.1:{port}/"]
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip() or "000"


async def arm(conn, scope: str, responses: bool | None = None) -> None:
    """Put the proxy in intercept mode with a scope, and wait until it took."""
    if responses is not None:
        await say(conn, type="opt.set", intercept_responses=responses)
        await recv_until(
            conn,
            lambda m: m.get("type") == "state" and m.get("intercept_responses") is responses,
        )
    await say(conn, type="mode.set", mode="intercept", scope=scope)
    await recv_until(
        conn,
        lambda m: m.get("type") == "state" and m.get("mode") == "intercept"
        and m.get("scope") == scope,
    )


async def wait_url(deadline: float) -> str | None:
    f = ROOT / URL_FILE
    while time.monotonic() < deadline:
        if f.exists():
            text = f.read_text().strip()
            if "#token=" in text:
                return text
        await asyncio.sleep(0.2)
    return None


async def recv_until(conn, pred, timeout: float = 15, collect: list | None = None):
    """Waits for a matching message. Pass `collect` to also keep everything seen --
    without it, messages scanned past are discarded, which silently breaks any
    later search for something that arrived before the match."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            raw = await asyncio.wait_for(conn.recv(), timeout=max(0.1, end - time.monotonic()))
        except (TimeoutError, asyncio.TimeoutError):
            return None
        for m in json.loads(raw):
            if collect is not None:
                collect.append(m)
            if pred(m):
                return m
    return None


async def say(conn, **msg) -> None:
    await conn.send(json.dumps(msg))


async def forward_until_done(conn, fut, first_drop: bool = False) -> None:
    """In intercept mode a matching flow pauses twice (request, then response).
    Keep releasing until the client call actually returns."""
    dropped = False
    while not fut.done():
        m = await recv_until(conn, lambda m: m.get("type") == "flow.paused", timeout=8)
        if m is None:
            return
        drop = first_drop and not dropped
        dropped = dropped or drop
        await say(conn, type="resume", id=m["id"], drop=drop)
        await asyncio.sleep(0.1)


# ------------------------------------------------------------- browser smoke


async def ui_smoke(url: str) -> None:
    """The real page in headless Chrome, driven over CDP: the modules import, the
    socket connects, a row renders, a click opens the pane, and nothing errors.

    The Python suite is blind to all of that -- a duplicate `const` once took the
    whole page down while every check stayed green. CDP is spoken over the
    `websockets` client the project already depends on, so this costs no
    browser-automation framework. Chrome absent (a bare CI box) is a SKIP.
    """
    import shutil
    import tempfile

    import interceptor as I

    exe = next((c for c in I.CHROME_PATHS if Path(c).exists() or shutil.which(c)), None)
    if exe is None:
        return check("the UI renders in a real browser (3 checks)", None, "Chrome not found")
    exe = exe if Path(exe).exists() else shutil.which(exe)
    errors: list[str] = []

    # ignore_cleanup_errors: headless Chrome keeps child processes (gpu, zygote)
    # flushing the profile dir for a moment after the main process is killed, so on
    # Linux rmtree can race them and raise "Directory not empty" -- after every
    # check has already run. The dir is a throwaway under /tmp either way.
    with tempfile.TemporaryDirectory(prefix="interceptor-smoke-",
                                     ignore_cleanup_errors=True) as prof:
        proc = subprocess.Popen(
            [exe, "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run",
             # The page is fetched directly, never through a proxy -- not the one
             # under test, and not whatever system proxy this machine has.
             "--no-proxy-server",
             "--disable-background-networking", "--disable-component-update",
             f"--user-data-dir={prof}", "--remote-debugging-port=0", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            # Chrome publishes the port it picked, then the browser endpoint path.
            active = Path(prof) / "DevToolsActivePort"
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not active.exists():
                await asyncio.sleep(0.1)
            if not active.exists():
                return check("the UI renders a captured row in a real browser", False,
                             "Chrome never published DevToolsActivePort")
            port, path = active.read_text().split()[:2]

            async with websockets.connect(f"ws://127.0.0.1:{port}{path}",
                                          max_size=16 * 1024 * 1024) as cdp:
                nid = 0

                def saw(m: dict) -> None:
                    """Every error the page would have shown in its console."""
                    p = m.get("params") or {}
                    if m.get("method") == "Runtime.exceptionThrown":
                        d = p.get("exceptionDetails") or {}
                        desc = (d.get("exception") or {}).get("description", "")
                        errors.append(f"exception: {d.get('text', '')} {desc}"[:200])
                    elif m.get("method") == "Runtime.consoleAPICalled" and p.get("type") == "error":
                        args = " ".join(str(a.get("value", a.get("description", "")))
                                        for a in p.get("args", []))
                        errors.append(f"console.error: {args}"[:200])
                    elif m.get("method") == "Log.entryAdded":
                        e = p.get("entry") or {}
                        if e.get("level") == "error":
                            errors.append(f"log: {e.get('text', '')} {e.get('url', '')}"[:200])

                async def call(method: str, params: dict | None = None, session: str | None = None):
                    nonlocal nid
                    nid += 1
                    msg = {"id": nid, "method": method, "params": params or {}}
                    if session:
                        msg["sessionId"] = session
                    await cdp.send(json.dumps(msg))
                    while True:  # events interleave with the reply; keep the errors
                        m = json.loads(await asyncio.wait_for(cdp.recv(), 15))
                        if m.get("id") == nid:
                            if "error" in m:
                                raise RuntimeError(f"{method}: {m['error']}")
                            return m.get("result") or {}
                        saw(m)

                target = await call("Target.createTarget", {"url": "about:blank"})
                sid = (await call("Target.attachToTarget",
                                  {"targetId": target["targetId"], "flatten": True}))["sessionId"]
                await call("Runtime.enable", session=sid)
                await call("Log.enable", session=sid)
                await call("Page.navigate", {"url": url}, session=sid)

                async def evaluate(expr: str):
                    r = await call("Runtime.evaluate",
                                   {"expression": expr, "returnByValue": True}, session=sid)
                    return (r.get("result") or {}).get("value")

                rows, badge = 0, ""
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    v = await evaluate(
                        "JSON.stringify({rows: document.querySelectorAll('#flows tbody tr').length,"
                        " badge: document.querySelector('#conn')?.textContent || ''})")
                    d = json.loads(v or "{}")
                    rows, badge = d.get("rows", 0), d.get("badge", "")
                    if rows > 0:
                        break
                    await asyncio.sleep(0.25)
                check("the UI renders a captured row in a real browser", rows > 0,
                      f"{rows} row(s) drawn, bridge badge {badge!r}")

                await evaluate("document.querySelector('#flows tbody tr')?.click()")
                headline = ""
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    headline = await evaluate(
                        "document.querySelector('#detail-body .headline')?.textContent || ''") or ""
                    if headline:
                        break
                    await asyncio.sleep(0.25)
                check("clicking a row opens the detail pane", bool(headline),
                      headline[:80] or "no headline rendered")

                await evaluate("1")  # one more round trip drains queued events
                check("no console or page errors while rendering", not errors,
                      "; ".join(errors)[:300] or "clean console")
                try:
                    await call("Browser.close")
                except Exception:
                    pass
        finally:
            # Gone for good before the next check: the bridge must see this client
            # leave, or "closing the UI force-forwards" below waits on a browser
            # that is still attached.
            proc.kill()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass


# --------------------------------------------------------------- integration


async def integration() -> None:
    busy = {
        name: port
        for name, port in (("proxy", PROXY_PORT), ("ui", UI_PORT),
                           ("target", TARGET[1]), ("ws-target", WS_TARGET[1]),
                           ("tls-target", TLS_TARGET[1]))
        if not port_free(port)
    }
    if busy:
        return check(
            "test ports are free", False,
            f"in use: {busy} -- override with IC_TEST_PROXY_PORT / IC_TEST_UI_PORT / "
            "IC_TEST_TARGET_PORT, or stop whatever is listening",
        )

    (ROOT / URL_FILE).unlink(missing_ok=True)
    start_http(*TARGET)
    ws_srv = await websockets.serve(ws_echo, *WS_TARGET)
    # A self-signed HTTPS target, to prove TLS pass-through tunnels it undecrypted.
    import tempfile as _tempfile
    certdir = _tempfile.TemporaryDirectory(prefix="interceptor-test-tls-")
    start_http(*TLS_TARGET, tls=selfsigned(Path(certdir.name)))

    proc = subprocess.Popen(
        # No --chain: chaining is opt-in, so an instance booted plainly always goes
        # direct, whatever proxy client this machine happens to be running.
        ["./run.sh", "--set", f"replay_timeout={REPLAY_TIMEOUT}"], cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
        env={**os.environ, "IC_LISTEN_PORT": str(PROXY_PORT),
             "IC_UI_PORT": str(UI_PORT), "IC_URL_FILE": URL_FILE,
             "IC_OPEN_UI": "false"},
    )
    try:
        url = await wait_url(time.monotonic() + 30)
        if not url:
            return check("run.sh publishes its UI URL and token", False,
                         f"no {URL_FILE} after 30s")
        token = url.split("#token=", 1)[1]
        check("run.sh publishes its UI URL and token", True, url.split("#")[0] + "#token=…")

        codes = {
            "/": http_code("/"),
            "/app.js": http_code("/app.js"),
            "/theme.js": http_code("/theme.js"),
            # The app imports rules-doc.js and shows icon.png; a 404 on either is
            # a blank modal or a missing favicon, both silent in the Python suite.
            "/rules-doc.js": http_code("/rules-doc.js"),
            "/icon.png": http_code("/icon.png"),
            "/rules.html": http_code("/rules.html"),
            "/rules-page.js": http_code("/rules-page.js"),
            "/style.css": http_code("/style.css"),
            "/nope": http_code("/nope"),
            "/ws (no token)": http_code("/ws"),
        }
        check("static serving + token gate",
              all(codes[k] == 200 for k in ("/", "/app.js", "/theme.js",
                                            "/rules-doc.js", "/icon.png",
                                            "/rules.html", "/rules-page.js",
                                            "/style.css"))
              and codes["/nope"] == 404 and codes["/ws (no token)"] == 403,
              ", ".join(f"{k}={v}" for k, v in codes.items()))

        # Everything the page renders came off the wire from sites under test, and
        # any page the user visits can reach this origin. The CSP is the second
        # line behind textContent-only rendering; the markup unit proves there is
        # nothing inline for it to break.
        csp = http_headers("/").get("content-security-policy", "")
        check("the UI is served with a CSP pinned to its own origin",
              "default-src 'self'" in csp and f"ws://127.0.0.1:{UI_PORT}" in csp
              and "frame-ancestors 'none'" in csp, csp or "no header")

        # Gate 1: Origin. websockets rejects a mismatched Origin for us.
        rejected = False
        try:
            async with websockets.connect(
                f"ws://127.0.0.1:{UI_PORT}/ws?token={token}", origin="http://evil.example",
                open_timeout=10,
            ):
                pass
        except Exception:
            rejected = True
        check("WebSocket with foreign Origin is rejected", rejected,
              "any page you visit can open ws:// to loopback; Origin must match")

        # Gate 2: token.
        rejected = False
        try:
            async with websockets.connect(
                f"ws://127.0.0.1:{UI_PORT}/ws?token=wrong", origin=UI, open_timeout=10
            ):
                pass
        except Exception:
            rejected = True
        check("WebSocket with bad token is rejected", rejected)

        async with websockets.connect(
            f"ws://127.0.0.1:{UI_PORT}/ws?token={token}", origin=UI, open_timeout=10
        ) as conn:
            await say(conn, type="hello")
            st = await recv_until(conn, lambda m: m.get("type") == "state")
            # The UI can only warn about an unchained proxy if state carries the two
            # fields it needs. run.sh fills env_proxy in from scutil or the
            # environment, so its value depends on the host -- assert the field is
            # present and that this unchained instance says so.
            check("state carries the proxy fields the UI warns with",
                  st is not None and "env_proxy" in st and st.get("chained") is False,
                  f"env_proxy={(st or {}).get('env_proxy')!r}, chained={(st or {}).get('chained')!r}")
            check("snapshot/state on hello", st is not None and st.get("mode") == "capture",
                  f"mode={st.get('mode') if st else None}")

            # --- capture
            fut = asyncio.create_task(asyncio.to_thread(curl, "/captured"))
            got = await recv_until(
                conn, lambda m: m.get("type") == "flow" and m.get("path") == "/captured"
            )
            await fut
            check("capture mode records a flow", got is not None,
                  f"status={got.get('status') if got else None}")

            # --- intercept then forward
            await say(conn, type="mode.set", mode="intercept", scope="~u /hold")
            await recv_until(conn, lambda m: m.get("type") == "state" and m.get("mode") == "intercept")
            fut = asyncio.create_task(asyncio.to_thread(curl, "/hold"))
            first = await recv_until(conn, lambda m: m.get("type") == "flow.paused")
            still_waiting = first is not None and not fut.done()
            if first:
                await say(conn, type="resume", id=first["id"])
                await forward_until_done(conn, fut)
            rc, secs = await fut
            check("intercept holds the request, then forward completes it",
                  still_waiting and rc == 0,
                  f"held={still_waiting}, curl rc={rc} in {secs:.2f}s")

            # A bad filter must be refused in every mode, not silently stored until
            # the mode changes -- and the filter in force must not be replaced by the
            # broken one. "|~u /api/" is the case that matters: it parses on its own,
            # and only fails once composed with the noise filter.
            await arm(conn, "~u /hold")
            await say(conn, type="mode.set", mode="capture", scope="|~u /api/")
            err = await recv_until(conn, lambda m: m.get("type") == "error", timeout=8)
            # A refusal returns before pushing state, so ask for one rather than
            # waiting for a push that is not coming.
            await say(conn, type="hello")
            st = await recv_until(conn, lambda m: m.get("type") == "state", timeout=8)
            check("a bad scope filter is refused and the working one is kept",
                  err is not None and "bad filter" in (err.get("message") or "")
                  and (st or {}).get("scope") == "~u /hold",
                  f"error={(err or {}).get('message', '')[:60]!r}, "
                  f"scope still {(st or {}).get('scope')!r}")

            # --- drop
            fut = asyncio.create_task(asyncio.to_thread(curl, "/hold-drop", 8))
            first = await recv_until(conn, lambda m: m.get("type") == "flow.paused")
            if first:
                await say(conn, type="resume", id=first["id"], drop=True)
            rc, secs = await fut
            # rc 52/56 = server closed with no reply, which is what a drop is.
            # rc 28 would mean the paused flow was stranded and the client hung.
            check("drop kills the held flow without stranding the client",
                  rc not in (0, 28) and secs < 6,
                  f"curl rc={rc} in {secs:.2f}s (28 would mean a hang)")

            # ---------------------------------------------------- P2 editors
            # Edit the body but deliberately leave the now-stale Content-Length
            # in the headers. The echo target reads exactly Content-Length bytes,
            # so a truncated echo proves the header was not recomputed.
            await arm(conn, "~u /edit-ok")
            fut = asyncio.create_task(asyncio.to_thread(curl_full, "/edit-ok", '{"orig":true}'))
            m = await recv_until(conn, lambda m: m.get("type") == "flow.paused")
            raw = (m or {}).get("detail", {}).get("raw") or ""
            head, _, _ = raw.partition("\n\n")
            payload = json.dumps({"edited": True, "pad": "x" * 300})
            had_stale_cl = "content-length" in head.lower()
            await say(conn, type="resume", id=m["id"], raw=f"{head}\n\n{payload}")
            rc, out, code, _ = await fut
            check("editing a held request rewrites the body upstream",
                  rc == 0 and out == payload,
                  f"target echoed {len(out)}B, expected {len(payload)}B")
            check("Content-Length is recomputed, not trusted from the editor",
                  had_stale_cl and out == payload,
                  f"stale CL present in editor text: {had_stale_cl}; echo intact: {out == payload}")

            # A multipart body must survive the editor byte-for-byte. The editor
            # round-trip used to rewrite every CRLF in the body to LF, which breaks
            # the boundary delimiters RFC 7578 requires -- silently, so the failure
            # looked like a bug in the application under test.
            await arm(conn, "~u /edit-mp")
            mp = ('--BOUND\r\nContent-Disposition: form-data; name="a"\r\n\r\n'
                  'value\r\n--BOUND--\r\n')
            fut = asyncio.create_task(asyncio.to_thread(curl_bytes, "/edit-mp", mp))
            m = await recv_until(conn, lambda m: m.get("type") == "flow.paused")
            raw = (m or {}).get("detail", {}).get("raw") or ""
            # Forward the editor text exactly as served -- what the UI sends when
            # the user touched the buffer but changed nothing in the body.
            await say(conn, type="resume", id=m["id"], raw=raw)
            rc, out = await fut
            crlf = b"\r\n"
            check("a multipart body survives the editor byte-for-byte",
                  rc == 0 and out == mp.encode(),
                  f"target received {out.count(crlf)}/{mp.encode().count(crlf)} CRLFs"
                  + ("" if out == mp.encode() else f"; got {out!r}"))

            # A malformed edit must be refused without losing the flow.
            await arm(conn, "~u /edit-bad")
            fut = asyncio.create_task(asyncio.to_thread(curl_full, "/edit-bad", '{"a":1}'))
            m = await recv_until(conn, lambda m: m.get("type") == "flow.paused")
            await say(conn, type="resume", id=m["id"],
                      raw="GET /x HTTP/1.1\nBadHeaderWithNoColon\n\n")
            err = await recv_until(conn, lambda m: m.get("type") == "error", timeout=8)
            survived = err is not None and not fut.done()
            await say(conn, type="resume", id=m["id"])  # retry, unedited
            rc, out, code, _ = await fut
            check("a malformed edit is rejected and the flow stays held", survived and rc == 0,
                  f"error={(err or {}).get('message')!r}, recovered rc={rc}")

            # Response editing, which also exercises the +resp toggle.
            await arm(conn, "~u /edit-resp", responses=True)
            fut = asyncio.create_task(asyncio.to_thread(curl_full, "/edit-resp", '{"a":1}'))
            m1 = await recv_until(
                conn, lambda m: m.get("type") == "flow.paused" and m.get("direction") == "request")
            await say(conn, type="resume", id=m1["id"])
            m2 = await recv_until(
                conn, lambda m: m.get("type") == "flow.paused" and m.get("direction") == "response")
            raw = (m2 or {}).get("detail", {}).get("raw") or ""
            head, _, body = raw.partition("\n\n")
            lines = head.split("\n")
            lines[0] = "HTTP/1.1 418 I am a teapot"
            await say(conn, type="resume", id=m2["id"], raw="\n".join(lines) + "\n\n" + body)
            rc, out, code, _ = await fut
            check("editing a held response changes what the client sees",
                  rc == 0 and code == "418", f"client saw status {code!r}")
            await say(conn, type="opt.set", intercept_responses=False)
            await recv_until(
                conn, lambda m: m.get("type") == "state" and not m.get("intercept_responses"))

            # ------------------------------------------------------- sessions
            # Save must be explicit, and a saved session must survive a full
            # restart -- that is the whole point of the feature.
            await say(conn, type="mode.set", mode="capture", scope="")
            await recv_until(conn, lambda m: m.get("type") == "state" and m.get("mode") == "capture")
            await asyncio.to_thread(curl_full, "/session-marker", '{"keep":"me"}')
            await recv_until(
                conn, lambda m: m.get("type") == "flow" and m.get("path") == "/session-marker")
            await say(conn, type="session.save")
            saved = await recv_until(conn, lambda m: m.get("type") == "saved", timeout=15)
            on_disk = saved and (ROOT / "sessions" / saved["name"]).is_file()
            mode = oct((ROOT / "sessions" / saved["name"]).stat().st_mode & 0o777) if on_disk else "?"
            check("save session writes a file to sessions/, mode 0600",
                  on_disk and mode == "0o600",
                  f"{(saved or {}).get('name')} holding {(saved or {}).get('flows')} flow(s), mode {mode}")

            listed = None
            if saved:
                await say(conn, type="sessions.list")
                got = await recv_until(conn, lambda m: m.get("type") == "sessions")
                listed = any(i["name"] == saved["name"] for i in (got or {}).get("items", []))
            check("the saved session appears in the picker", bool(listed))

            # Path traversal must be refused: the name arrives over the bridge.
            await say(conn, type="session.load", name="../requirements.txt")
            err = await recv_until(conn, lambda m: m.get("type") == "error", timeout=8)
            check("session.load refuses a traversal path", err is not None,
                  f"rejected with {(err or {}).get('message')!r}")
            global SAVED_NAME
            SAVED_NAME = saved["name"] if saved else None

            # ------------------------------------------------- P4 rules + repeater
            # Rules rewrite with nobody watching: no pause, no queue, no clicking.
            await say(conn, type="mode.set", mode="capture", scope="")
            await recv_until(conn, lambda m: m.get("type") == "state" and m.get("mode") == "capture")
            # '|' separator: the pattern contains slashes and quotes, and the
            # separator must not appear anywhere in the pattern.
            await say(conn, type="rules.set",
                      body=['|~u /ruled|"amount":100|"amount":31337'],
                      headers=["|~q|X-Injected-By|interceptor"])
            await recv_until(conn, lambda m: m.get("type") == "state" and m.get("rules_body"))
            rc, out, code, _ = await asyncio.to_thread(
                curl_full, "/ruled", '{"amount":100,"currency":"EUR"}')
            body_ok = '"amount":31337' in out and '"amount":100' not in out
            check("a body rule rewrites in flight with nothing paused",
                  rc == 0 and body_ok, f"target echoed {out.strip()[:70]}")
            # The echo target only returns the body, so the header has to be read
            # back from the proxy's own view of the request it forwarded.
            ruled = await recv_until(
                conn, lambda m: m.get("type") == "flow" and m.get("path") == "/ruled")
            hdrs: dict[str, str] = {}
            if ruled:
                await say(conn, type="body.get", id=ruled["id"], which="request")
                b = await recv_until(
                    conn, lambda m: m.get("type") == "body" and m.get("id") == ruled["id"])
                hdrs = {k.lower(): v for k, v in ((h[0], h[1]) for h in
                                                  ((b or {}).get("detail") or {}).get("headers", []))}
            check("a header rule adds a header to the forwarded request",
                  hdrs.get("x-injected-by") == "interceptor",
                  f"proxy-side request headers show x-injected-by={hdrs.get('x-injected-by')!r}"
                  if ruled else "flow for /ruled never arrived")
            await say(conn, type="rules.set", body=[], headers=[])
            await recv_until(conn, lambda m: m.get("type") == "state" and not m.get("rules_body"))

            # Repeater: resend a captured request with an edit, and confirm the
            # original row is untouched (replay.client mutates what it is given).
            rc, out, code, _ = await asyncio.to_thread(
                curl_full, "/repeat-me", '{"n":1}')
            orig = await recv_until(
                conn, lambda m: m.get("type") == "flow" and m.get("path") == "/repeat-me"
                and m.get("status") is not None)
            if orig is None:
                check("repeater resends an edited copy", False, "original flow never seen")
            else:
                raw = None
                await say(conn, type="body.get", id=orig["id"], which="request")
                bod = await recv_until(conn, lambda m: m.get("type") == "body")
                raw = ((bod or {}).get("detail") or {}).get("raw")
                head, _, _ = (raw or "").partition("\n\n")
                await say(conn, type="replay", id=orig["id"],
                          raw=f"{head}\n\n" + json.dumps({"n": 2, "via": "repeater"}))
                rep = await recv_until(
                    conn, lambda m: m.get("type") == "flow"
                    and m.get("replay_of") == orig["id"] and m.get("status") is not None,
                    timeout=20)
                check("repeater resends an edited copy as a new flow",
                      rep is not None and rep["id"] != orig["id"],
                      f"new flow {'yes' if rep else 'no'}, "
                      f"replay_of set: {(rep or {}).get('replay_of') == orig['id']}")
                # replay.client clears response/error on the flow it is handed, so
                # ask the server for the ORIGINAL's response again: if we had
                # replayed the original instead of a copy, this comes back empty.
                await say(conn, type="body.get", id=orig["id"], which="response")
                b = await recv_until(
                    conn, lambda m: m.get("type") == "body" and m.get("id") == orig["id"]
                    and m.get("which") == "response", timeout=10)
                intact = bool((b or {}).get("detail"))
                check("repeating does not blank the original flow's response", intact,
                      "replay.client mutates its argument, so a copy is replayed"
                      if intact else "original lost its response — a copy was NOT used")

                # A replay nobody answers. mitmproxy replays one flow at a time and
                # waits for each for as long as it takes, so one port that took the
                # connection and said nothing used to hold the repeater until restart:
                # every later send queued behind it, unsent.
                def aimed(port: int) -> str:
                    return f"GET http://127.0.0.1:{port}/ HTTP/1.1\nhost: 127.0.0.1:{port}\n\n"

                def copy_of(label: str, pred):
                    return lambda m: (m.get("type") == "flow" and m.get("label") == label
                                      and m.get("replay_of") == orig["id"] and pred(m))

                silent = silent_port()
                sent = time.monotonic()
                await say(conn, type="replay", id=orig["id"], label="unanswered",
                          raw=aimed(silent.getsockname()[1]))
                gave = await recv_until(conn, copy_of("unanswered", lambda m: m.get("killed")),
                                        timeout=REPLAY_TIMEOUT + 8)
                waited = time.monotonic() - sent
                check("a replay nobody answers is given up on",
                      gave is not None and waited >= REPLAY_TIMEOUT - 0.2,
                      f"its copy turned killed after {waited:.1f}s (replay_timeout={REPLAY_TIMEOUT})"
                      if gave else f"still waiting after {waited:.1f}s; replay_timeout={REPLAY_TIMEOUT}")
                await say(conn, type="replay", id=orig["id"], label="after")
                after = await recv_until(
                    conn, copy_of("after", lambda m: m.get("status") is not None), timeout=10)
                check("the repeater sends the next request after giving one up",
                      after is not None and after.get("status") == 200,
                      f"the send after it answered {after.get('status')}" if after
                      else "the send after it never left: the repeater is still held")
                silent.close()

                # The deadline is on the answer starting, not on it finishing: a
                # response whose headers came in time is an answer, however long its
                # body takes. Cutting that would break every large download.
                slow = slow_body(REPLAY_TIMEOUT + 1)
                sent = time.monotonic()
                await say(conn, type="replay", id=orig["id"], label="slow-body",
                          raw=aimed(slow.getsockname()[1]))
                late = await recv_until(
                    conn, copy_of("slow-body", lambda m: m.get("status") is not None
                                  or m.get("killed")), timeout=REPLAY_TIMEOUT + 10)
                waited = time.monotonic() - sent
                check("an answer that has started is not given up on",
                      late is not None and late.get("status") == 200 and not late.get("killed")
                      and late.get("resp_bytes") == 4 and waited > REPLAY_TIMEOUT,
                      f"status {late.get('status')}, killed={late.get('killed')}, "
                      f"{late.get('resp_bytes')} body bytes after {waited:.1f}s" if late
                      else f"no answer and no error after {waited:.1f}s")
                slow.close()

            # ------------------------------------------- P3 WebSocket edit+inject
            # The handshake is an HTTP request on the same flow, so it gets held
            # too; forward it, then tamper with the first frame the client sends.
            await arm(conn, "~u /")
            got: list[str] = []
            WS_RECEIVED.clear()

            async def ws_client() -> None:
                async with websockets.connect(
                    f"ws://{WS_TARGET[0]}:{WS_TARGET[1]}/", proxy=PROXY, open_timeout=25
                ) as c:
                    await c.send("hello")
                    got.append(await asyncio.wait_for(c.recv(), 25))  # echo of the tampered frame
                    got.append(await asyncio.wait_for(c.recv(), 25))  # the injected frame

            client = asyncio.create_task(ws_client())
            fid, tampered = None, False
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and not tampered:
                m = await recv_until(conn, lambda m: m.get("type") == "flow.paused", timeout=10)
                if m is None:
                    break
                fid = m["id"]
                if m.get("direction") == "websocket":
                    await say(conn, type="resume", id=fid, raw="tampered",
                              seq=(m.get("frame") or {}).get("seq"))
                    tampered = True
                else:
                    await say(conn, type="resume", id=fid)

            # Stop intercepting, or the injected frame gets held as well.
            await say(conn, type="mode.set", mode="capture", scope="")
            await recv_until(conn, lambda m: m.get("type") == "state" and m.get("mode") == "capture")
            await say(conn, type="ws.inject", id=fid, to_client=True, text="injected-frame")
            try:
                await asyncio.wait_for(client, timeout=30)
            except (TimeoutError, asyncio.TimeoutError):
                client.cancel()

            check("editing a held WebSocket frame changes what the server receives",
                  tampered and WS_RECEIVED == ["tampered"],
                  f"client sent 'hello', server received {WS_RECEIVED}")
            check("injecting a frame delivers it to the client, unsent by the server",
                  got[1:] == ["injected-frame"] and "injected-frame" not in WS_RECEIVED,
                  f"client received {got}, server never saw it: "
                  f"{'injected-frame' not in WS_RECEIVED}")

            # --- the real page, in a real browser, with all of the above on screen
            await ui_smoke(url)

            # --- TLS pass-through: a listed host is tunnelled, never decrypted
            # Decrypted first: the proxy terminates TLS to a self-signed upstream
            # with no ssl_insecure, so it cannot complete -- a 502 (or a reset).
            decrypted = await asyncio.to_thread(curl_https_code, TLS_TARGET[1])
            await say(conn, type="hosts.set", hosts=[],
                      passthrough=[rf"^127\.0\.0\.1:{TLS_TARGET[1]}$"])
            await recv_until(conn, lambda m: m.get("type") == "state"
                             and m.get("passthrough_hosts"))
            await say(conn, type="clear")
            await recv_until(conn, lambda m: m.get("type") == "cleared")
            # Tunnelled now: the proxy never opens the connection, so curl -k talks
            # straight to the self-signed server and gets its 200 -- and nothing of
            # it is captured.
            tunnelled = await asyncio.to_thread(curl_https_code, TLS_TARGET[1])
            await say(conn, type="hello")
            snap = await recv_until(conn, lambda m: m.get("type") == "snapshot")
            captured = [f for f in (snap or {}).get("flows", []) if f.get("port") == TLS_TARGET[1]]
            check("TLS pass-through tunnels a listed host without decrypting it",
                  tunnelled == "200" and not captured,
                  f"decrypted→{decrypted}, tunnelled→{tunnelled}, captured {len(captured)}")
            await say(conn, type="hosts.set", hosts=[], passthrough=[])
            await recv_until(conn, lambda m: m.get("type") == "state"
                             and not m.get("passthrough_hosts"))

            # --- map-local: a URL is served from a file on disk
            served = Path(certdir.name) / "served.txt"
            served.write_text("served-by-map-local")
            await say(conn, type="rules.set", body=[], headers=[],
                      local=[f"|/served-local|{served}"])
            await recv_until(conn, lambda m: m.get("type") == "state" and m.get("rules_local"))
            served_body = (await asyncio.to_thread(curl_full, "/served-local"))[1]
            check("a map-local rule serves a file for a matching URL",
                  served_body == "served-by-map-local", f"got {served_body!r}")
            await say(conn, type="rules.set", body=[], headers=[], local=[])
            await recv_until(conn, lambda m: m.get("type") == "state" and not m.get("rules_local"))

            # --- mitm.it is served through the proxy, so any client can fetch the CA
            def _mitm_it():
                r = subprocess.run(
                    ["curl", "-s", "--max-time", "15", "-x", PROXY, "http://mitm.it/"],
                    capture_output=True, text=True)
                return r.returncode, r.stdout
            rc_m, body_m = await asyncio.to_thread(_mitm_it)
            check("mitm.it serves the CA-install page through the proxy",
                  rc_m == 0 and "mitmproxy" in body_m.lower(),
                  f"rc={rc_m}, {len(body_m)}B, mentions mitmproxy: {'mitmproxy' in body_m.lower()}")

            # --- UI vanishes with a flow still held
            await arm(conn, "~u /hold")
            fut = asyncio.create_task(asyncio.to_thread(curl, "/hold-orphan", 20))
            first = await recv_until(conn, lambda m: m.get("type") == "flow.paused")
            orphaned = first is not None and not fut.done()
            await conn.close()
        rc, secs = await fut
        check("closing the UI force-forwards held flows instead of hanging",
              orphaned and rc == 0, f"curl rc={rc} in {secs:.2f}s")
    finally:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        ws_srv.close()
        certdir.cleanup()
        (ROOT / URL_FILE).unlink(missing_ok=True)


async def restart_and_load() -> None:
    """Boot a completely fresh instance and open the session the first one saved.
    Nothing survives in memory across this, so a pass means the file is real."""
    if not SAVED_NAME:
        return check("a saved session survives a restart", None, "nothing was saved to load")
    for _ in range(20):
        if all(port_free(p) for p in (PROXY_PORT, UI_PORT)):
            break
        await asyncio.sleep(0.5)
    (ROOT / URL_FILE).unlink(missing_ok=True)
    proc = subprocess.Popen(
        # No --chain: chaining is opt-in, so an instance booted plainly always goes
        # direct, whatever proxy client this machine happens to be running.
        ["./run.sh"], cwd=ROOT, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, start_new_session=True,
        env={**os.environ, "IC_LISTEN_PORT": str(PROXY_PORT),
             "IC_UI_PORT": str(UI_PORT), "IC_URL_FILE": URL_FILE,
             "IC_OPEN_UI": "false"},
    )
    try:
        url = await wait_url(time.monotonic() + 30)
        if not url:
            return check("a saved session survives a restart", False, "second instance never came up")
        token = url.split("#token=", 1)[1]
        async with websockets.connect(
            f"ws://127.0.0.1:{UI_PORT}/ws?token={token}", origin=UI, open_timeout=10
        ) as conn:
            await say(conn, type="hello")
            fresh = await recv_until(conn, lambda m: m.get("type") == "snapshot")
            started_empty = fresh is not None and not fresh.get("flows")

            await say(conn, type="session.load", name=SAVED_NAME)
            seen: list = []
            loaded = await recv_until(
                conn, lambda m: m.get("type") == "loaded", timeout=25, collect=seen)
            marker = next((m for m in seen if m.get("type") == "flow"
                           and m.get("path") == "/session-marker"), None)
            check("a fresh instance starts empty and nothing auto-loads", started_empty,
                  f"snapshot had {len((fresh or {}).get('flows', []))} flow(s)")
            check("opening a saved session restores its flows after a restart",
                  loaded is not None and marker is not None,
                  f"loaded {(loaded or {}).get('flows')} flow(s); marker flow present: {marker is not None}")
    finally:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        (ROOT / URL_FILE).unlink(missing_ok=True)


async def faults_persist() -> None:
    """A fresh instance started with a config.yaml comes up with the fault and the
    header rule already armed -- the persistence the option exists for."""
    import tempfile
    for _ in range(20):
        if all(port_free(p) for p in (PROXY_PORT, UI_PORT)):
            break
        await asyncio.sleep(0.5)
    (ROOT / URL_FILE).unlink(missing_ok=True)
    confdir = tempfile.TemporaryDirectory(prefix="interceptor-test-conf-")
    (Path(confdir.name) / "config.yaml").write_text(
        'faults:\n'
        '- \'{"url": "/pay", "status": 503}\'\n'
        'modify_headers:\n'
        '- \'/~q/x-persist/yes\'\n'
    )
    proc = subprocess.Popen(
        ["./run.sh", "--set", f"confdir={confdir.name}"], cwd=ROOT,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        env={**os.environ, "IC_LISTEN_PORT": str(PROXY_PORT),
             "IC_UI_PORT": str(UI_PORT), "IC_URL_FILE": URL_FILE, "IC_OPEN_UI": "false"},
    )
    try:
        url = await wait_url(time.monotonic() + 30)
        if not url:
            return check("a config.yaml carries fault and rewrite rules across a restart",
                         False, "instance with a config.yaml never came up")
        token = url.split("#token=", 1)[1]
        async with websockets.connect(
            f"ws://127.0.0.1:{UI_PORT}/ws?token={token}", origin=UI, open_timeout=10
        ) as conn:
            await say(conn, type="hello")
            st = await recv_until(conn, lambda m: m.get("type") == "state")
            faults = (st or {}).get("faults", [])
            headers = (st or {}).get("rules_headers", [])
            ok = (any(f.get("url") == "/pay" and f.get("status") == 503 for f in faults)
                  and any("x-persist" in h for h in headers))
            check("a config.yaml carries fault and rewrite rules across a restart", ok,
                  f"faults={faults}, header rules={headers}")
    finally:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        confdir.cleanup()
        (ROOT / URL_FILE).unlink(missing_ok=True)


def guard_refuses() -> None:
    """run.sh must refuse before exec'ing mitmdump. Safe to run for real: a pass
    means no process started, and the addon-level guard cannot help here -- the
    proxy listener is up before scripts load."""
    cases = {
        "IC_LISTEN_HOST env": (["./run.sh"], {"IC_LISTEN_HOST": "0.0.0.0"}),
        "--set listen_host": (["./run.sh", "--set", "listen_host=0.0.0.0"], {}),
        "--set ui_host": (["./run.sh", "--set", "ui_host=0.0.0.0"], {}),
        "--listen-host": (["./run.sh", "--listen-host", "10.0.0.5"], {}),
        # mitmproxy documents "--mode, -m", and a mode spec's own bind address wins
        # over listen_host. Every spelling has to be covered or the guard is theatre.
        "--mode": (["./run.sh", "--mode", "regular@0.0.0.0:8080"], {}),
        "--mode=": (["./run.sh", "--mode=regular@0.0.0.0:8080"], {}),
        "-m separated": (["./run.sh", "-m", "regular@0.0.0.0:8080"], {}),
        "-m attached": (["./run.sh", "-mregular@0.0.0.0:8080"], {}),
        # Short flags cluster, and both spellings of that reached the bind before
        # the guard walked clusters instead of matching "-m" literally.
        "-qm clustered": (["./run.sh", "-qm", "regular@0.0.0.0:8080"], {}),
        "-qm attached": (["./run.sh", "-qmregular@0.0.0.0:8080"], {}),
        "--set mode=": (["./run.sh", "--set", "mode=regular@0.0.0.0:8080"], {}),
    }
    bad = []
    for label, (argv, env) in cases.items():
        p = subprocess.run(argv, cwd=ROOT, env={**os.environ, **env},
                           capture_output=True, text=True, timeout=30)
        if p.returncode != 2 or "refusing to bind off loopback" not in p.stderr:
            bad.append(f"{label} -> rc={p.returncode}")
    check("run.sh refuses to launch bound off loopback", not bad,
          f"not refused: {bad}" if bad else f"{len(cases)} entry paths refused, rc=2")

    # 192.0.2.1 is TEST-NET-1: non-loopback, so the guard must decide about it, but
    # not an address this machine owns, so the bind fails and nothing is ever
    # published -- true even if this suite were run as root.
    # The guard must not over-refuse: a value-taking short flag swallows the rest of
    # its cluster, so the m in `-pm 8080` is part of -p's value, not a mode.
    benign = subprocess.run(["./run.sh", "-pm", "8080", "--set", "listen_port=1"],
                            cwd=ROOT, env={**os.environ, "IC_URL_FILE": URL_FILE,
                                           "IC_UI_PORT": str(UI_PORT), "IC_OPEN_UI": "false"},
                            capture_output=True, text=True, timeout=60)
    (ROOT / URL_FILE).unlink(missing_ok=True)
    check("the guard does not mistake a short flag's value for a mode",
          "refusing to bind off loopback" not in benign.stderr,
          "-pm 8080 reached mitmproxy" if "refusing" not in benign.stderr
          else "wrongly refused")

    p = subprocess.run(["./run.sh", "--set", "listen_host=192.0.2.1", "--set", "expose=true"],
                       cwd=ROOT, env={**os.environ, "IC_URL_FILE": URL_FILE,
                                      "IC_UI_PORT": str(UI_PORT), "IC_OPEN_UI": "false"},
                       capture_output=True, text=True, timeout=60)
    (ROOT / URL_FILE).unlink(missing_ok=True)
    check("expose=true gets past the guard", "refusing to bind off loopback" not in p.stderr,
          "reached mitmproxy's own bind, which then failed as intended"
          if "refusing" not in p.stderr else "still refused")


def units_row_filter() -> None:
    """The row filter takes a regex, and a half-typed one must not blank the table.
    Both branches run under node against the shipped matchesRow."""
    import json as _json

    harness = r"""
      import { readFileSync } from "node:fs";
      // table.js since the UI was split into modules; `grab` starts at the
      // `function` keyword, so an `export function` is picked up unchanged.
      const src = readFileSync("ui/table.js", "utf8");
      const grab = (name) => {
        const i = src.indexOf(`function ${name}(`);
        if (i < 0) throw new Error(`missing ${name}`);
        let depth = 0, j = src.indexOf("{", i);
        for (let k = j; k < src.length; k++) {
          if (src[k] === "{") depth++;
          else if (src[k] === "}" && --depth === 0) return src.slice(i, k + 1);
        }
        throw new Error(`unbalanced ${name}`);
      };
      const code = ['const ui = { rowFilter: "", rowFilterRe: null };',
                    "function renderTable() {}",      // matchesRow's caller needs a DOM
                    grab("setRowFilter"), grab("matchesRow")].join("\n");
      const fns = new Function(code + "; return {setRowFilter, matchesRow};")();
      const rows = JSON.parse(process.env.ROWS);
      console.log(JSON.stringify(JSON.parse(process.env.PATTERNS).map((p) => {
        fns.setRowFilter(p);
        return rows.filter(fns.matchesRow).map((r) => r.path);
      })));
    """

    rows = [
        {"method": "GET", "status": 200, "host": "h", "port": 443, "path": "/api/users", "ctype": "application/json"},
        {"method": "POST", "status": 500, "host": "h", "port": 443, "path": "/api/orders", "ctype": "application/json"},
        {"method": "GET", "status": 200, "host": "h", "port": 443, "path": "/static/logo.png", "ctype": "image/png"},
        {"method": "GET", "status": 304, "host": "h", "port": 8080, "path": "/health", "ctype": ""},
    ]
    patterns = [
        "",                 # everything
        "/api/",            # plain text, also a valid regex
        r"\.(png|jpg)",     # a real regex
        "PNG",              # case-insensitive
        "^POST",            # anchored at the start of the row
        "(png",             # invalid regex -> substring, matches nothing
        "8080",             # the port is searchable because the row shows it
    ]
    want = [
        ["/api/users", "/api/orders", "/static/logo.png", "/health"],
        ["/api/users", "/api/orders"],
        ["/static/logo.png"],
        ["/static/logo.png"],
        ["/api/orders"],
        [],
        ["/health"],
    ]
    out = subprocess.run(
        ["node", "--input-type=module", "-e", harness], cwd=ROOT,
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "ROWS": _json.dumps(rows), "PATTERNS": _json.dumps(patterns)},
    )
    if out.returncode != 0:
        return check("the row filter matches text and regex", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    got = _json.loads(out.stdout)
    bad = [f"{p!r} -> {g} want {w}" for p, g, w in zip(patterns, got, want) if g != w]
    check("the row filter takes text or regex and survives a half-typed one",
          not bad, "; ".join(bad) or f"{len(patterns)} patterns correct, bad regex falls back")


def units_host_pattern() -> None:
    """"Capture only this host" used to send the bare hostname, i.e. a regex in
    which every dot matches anything and nothing is anchored. The pattern is
    built by the UI and matched by the addon, so the check crosses that line:
    node builds it, Python matches it the way _off_list does."""
    import json as _json
    import re

    harness = r"""
      import { readFileSync } from "node:fs";
      const src = readFileSync("ui/menu.js", "utf8");
      const i = src.indexOf("function hostPattern(");
      if (i < 0) throw new Error("missing hostPattern");
      let depth = 0, j = src.indexOf("{", i), end = -1;
      for (let k = j; k < src.length; k++) {
        if (src[k] === "{") depth++;
        else if (src[k] === "}" && --depth === 0) { end = k + 1; break; }
      }
      // `esc` is a module-level helper the function leans on; take it along.
      const esc = src.match(/const esc = [\s\S]*?;\n/)[0];
      const fn = new Function(esc + src.slice(i, end) + "; return hostPattern;")();
      console.log(JSON.stringify(JSON.parse(process.env.ROWS).map(fn)));
    """
    rows = [{"host": "api.example.com", "port": 443}, {"host": "10.0.0.1", "port": 8080}]
    out = subprocess.run(["node", "--input-type=module", "-e", harness], cwd=ROOT,
                         capture_output=True, text=True, timeout=60,
                         env={**os.environ, "ROWS": _json.dumps(rows)})
    if out.returncode != 0:
        return check("the row menu's host pattern is anchored and escaped", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    p0, p1 = _json.loads(out.stdout)
    hit = lambda p, t: bool(re.search(p, t, re.IGNORECASE))  # noqa: E731
    notes = []
    if not hit(p0, "api.example.com:443"):
        notes.append("misses its own host")
    if hit(p0, "api-example.com:443"):
        notes.append("a dot matched a dash")
    if hit(p0, "api.example.com.evil.net:443"):
        notes.append("not anchored at the end")
    if hit(p0, "xapi.example.com:443"):
        notes.append("not anchored at the start")
    if hit(p0, "api.example.com:8443"):
        notes.append("the port is not anchored")
    if not hit(p1, "10.0.0.1:8080") or hit(p1, "10x0y0z1:8080"):
        notes.append("an IP is not escaped")
    check("the row menu's host pattern is anchored and escaped", not notes,
          "; ".join(notes) or f"{p0}  {p1}")


def units_csp_safe_markup() -> None:
    """A CSP that forbids inline script and style only works if the markup has
    none. Caught here rather than as a blank page: a browser refuses silently."""
    import re

    bad = []
    for name in ("index.html", "rules.html"):
        html = (ROOT / "ui" / name).read_text()
        if re.search(r"<script(?![^>]*\bsrc=)", html):
            bad.append(f"{name}: inline <script>")
        if re.search(r"\sstyle=|\son\w+=", html):
            bad.append(f"{name}: inline style or event handler")
    doc = (ROOT / "ui" / "rules-doc.js").read_text()
    if re.search(r"<script|\sstyle=|\son\w+=", doc):
        bad.append("rules-doc.js: inline script, style or handler in the doc HTML")
    check("the UI markup has nothing a strict CSP would block", not bad,
          "; ".join(bad) or "no inline script, style or handlers in index.html, rules.html, rules-doc.js")


def units_ws_classification() -> None:
    """A socket must read as a socket from its handshake, not from its upgrade.

    `flow.websocket` is None until the 101 completes, so classifying on it alone
    put a handshake under the HTTP tab, then moved the same flow to the WebSocket
    tab once forwarded -- one connection appearing twice, in two places. Most
    visible in Intercept, which holds the flow at exactly that moment.
    Reproduced against a real site before this test existed.
    """
    import interceptor as I
    from mitmproxy.test import tflow

    notes = []
    # Handshake in flight: no .websocket yet, but the Upgrade header is there.
    hs = tflow.tflow(resp=False)
    hs.request.headers["connection"] = "Upgrade"
    hs.request.headers["upgrade"] = "websocket"
    if not I.summary(hs)["ws"]:
        notes.append("handshake in flight classified as HTTP")
    if I.summary(hs)["ws_open"]:
        notes.append("handshake in flight reported as an open socket")

    # Header casing is not guaranteed.
    hs2 = tflow.tflow(resp=False)
    hs2.request.headers["Upgrade"] = "WebSocket"
    if not I.summary(hs2)["ws"]:
        notes.append("upgrade header matched case-sensitively")

    # Established socket stays ws.
    est = tflow.twebsocketflow()
    if not I.summary(est)["ws"]:
        notes.append("established socket not classified as ws")

    # An ordinary request must not be dragged in, including other upgrades.
    plain = tflow.tflow(resp=True)
    if I.summary(plain)["ws"]:
        notes.append("plain HTTP flow classified as ws")
    h2c = tflow.tflow(resp=True)
    h2c.request.headers["upgrade"] = "h2c"
    if I.summary(h2c)["ws"]:
        notes.append("a non-websocket upgrade was classified as ws")

    check("a WebSocket reads as one from its handshake, not only after upgrading",
          not notes, "; ".join(notes) or "handshake, casing, established, plain and "
                                         "h2c all classified correctly")


def units_flow_store() -> None:
    """The store keeps completed flows on disk and in-flight ones in RAM. Two
    things must hold or it is worse than the OrderedDict it replaced:

    * a flow read back from SQLite has to be usable -- body, raw editable text
    * a flow still in flight, or held, or on an open socket, must come back as the
      *same object*, because resume() and inject.websocket act on identity. A
      rehydrated copy would look right, release nothing, and strand the client.
    """
    import interceptor as I
    from mitmproxy.test import tflow
    from mitmproxy.websocket import WebSocketMessage

    store = I.FlowStore()
    notes = []
    CAP = 512 * 1024 * 1024
    try:
        # Completed flow -> serialised, released, and readable again.
        done = tflow.tflow(resp=True)
        done.request.raw_content = b'{"q":1}'
        done.response.raw_content = b'{"a":2}'
        store.put(done, 14, I.summary(done), CAP)
        fid = done.id
        store.flush()
        # Drop every RAM reference the store holds, so a hit can only come from disk.
        store._cache.clear()
        back = store.get(fid)
        if back is None:
            notes.append("completed flow could not be read back from disk")
        else:
            if back is done:
                notes.append("cache was not actually cleared; disk path untested")
            if (back.response.raw_content or b"") != b'{"a":2}':
                notes.append(f"body corrupted on round trip: {back.response.raw_content!r}")
            if I.raw_text(back, "request") is None:
                notes.append("rehydrated flow has no editable raw text")

        # In flight (no response yet) -> same object, never serialised away.
        flight = tflow.tflow(resp=False)
        store.put(flight, 10, I.summary(flight), CAP)
        store.flush()
        store._cache.clear()
        if store.get(flight.id) is not flight:
            notes.append("an in-flight flow did not come back as the same object")

        # Held -> same object, or resume() would act on a copy.
        held = tflow.tflow(resp=True)
        held.intercepted = True
        store.put(held, 10, I.summary(held), CAP)
        store.flush()
        store._cache.clear()
        if store.get(held.id) is not held:
            notes.append("a held flow did not come back as the same object")

        # Open socket -> same object, or inject.websocket would hit a copy.
        ws = tflow.twebsocketflow()
        ws.websocket.timestamp_end = None
        store.put(ws, 10, I.summary(ws), CAP)
        store.flush()
        store._cache.clear()
        if store.get(ws.id) is not ws:
            notes.append("an open WebSocket did not come back as the same object")
        # ...and once it closes it may be released.
        ws.websocket.timestamp_end = 1.0
        ws.websocket.messages.append(WebSocketMessage(1, True, b"last"))
        store.put(ws, 14, I.summary(ws), CAP)
        store.flush()
        store._cache.clear()
        reread = store.get(ws.id)
        if reread is None or len(reread.websocket.messages) != len(ws.websocket.messages):
            notes.append("a closed socket's frames did not survive the round trip")

        # Summaries come back newest-last, which is the order the UI appends in.
        got = [s["id"] for s in store.summaries()]
        if got[-1] != ws.id:
            notes.append(f"summaries are not in last-updated order: {got[-1][:8]}")
        if len(got) != len(store):
            notes.append(f"summaries {len(got)} != index {len(store)}")
    finally:
        store.close()
    check("the flow store round-trips through SQLite and keeps live flows by identity",
          not notes, "; ".join(notes) or "disk read intact; in-flight, held and open "
                                        "sockets kept by identity")


def units_host_uniform() -> None:
    """The host list has to mean the same thing for every protocol.

    mitmproxy's `allow_hosts` governs TLS only, so on its own the list was a
    half-truth: plain HTTP and `ws://` from excluded hosts kept appearing. And a
    list that hid a host from the table while Intercept still held its requests
    would stall the browser against a queue with no visible rows.
    """
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    notes = []
    addon = I.Interceptor()
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)

        def flow_for(host, port=443):
            f = tflow.tflow(resp=True)
            f.request.host = host
            f.request.port = port
            return f

        tctx.options.allow_hosts = ["app.example.com"]
        if addon._off_list(flow_for("app.example.com")):
            notes.append("a listed host was treated as off-list")
        if not addon._off_list(flow_for("cdn.other.com")):
            notes.append("an unlisted host was treated as on-list")
        # Plain HTTP is the case allow_hosts alone cannot cover.
        if not addon._off_list(flow_for("cdn.other.com", 80)):
            notes.append("plain HTTP from an unlisted host was not excluded")
        if addon._off_list(flow_for("app.example.com", 80)):
            notes.append("plain HTTP from a listed host was excluded")
        # Empty list means capture everything, not capture nothing.
        tctx.options.allow_hosts = []
        if addon._off_list(flow_for("anything.example.com")):
            notes.append("an empty list excluded a host")

        # Holding is _maybe_pause's half -- units_host_predicate covers it. The
        # composed filter must still parse with a list, a scope and the noise term.
        tctx.options.allow_hosts = ["app.example.com"]
        addon.scope = "~m POST"
        tctx.options.hide_noise = True
        both = addon._compose()
        try:
            from mitmproxy import flowfilter as ff
            if ff.parse(both) is None:
                notes.append(f"scope + noise + hosts does not parse: {both!r}")
        except ValueError as e:
            notes.append(f"scope + noise + hosts rejected: {e}")

    check("the host list covers HTTP, HTTPS and WebSocket alike",
          not notes, "; ".join(notes) or "on/off-list correct for :443 and :80, empty "
                                         "means all, the filter still composes")


def units_host_scope() -> None:
    """The decrypt allowlist is mitmproxy's `allow_hosts`, so the part that is ours
    is validation: a bad pattern must be refused with the working list left in
    force, exactly like the scope filter. A rejected pattern that still got stored
    would silently stop decrypting the host under test."""
    import interceptor as I
    from mitmproxy.addons import modifybody, modifyheaders
    from mitmproxy.test import taddons

    class Collect:
        def __init__(self):
            self.clients = {"x"}
            self.sent = []

        def push(self, type_, **payload):
            self.sent.append({"type": type_, **payload})

    addon = I.Interceptor()
    notes = []
    # _push_state reads modify_body/modify_headers, so their owners must be loaded.
    with taddons.context(addon, modifybody.ModifyBody(),
                         modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = Collect()

        addon._set_hosts(["app.example.com", " api.example.com "])
        if list(ctx_opt(tctx, "allow_hosts")) != ["app.example.com", "api.example.com"]:
            notes.append(f"good patterns not stored/trimmed: {ctx_opt(tctx, 'allow_hosts')}")

        # A bad regex must be refused outright, keeping what already worked.
        addon.bridge.sent.clear()
        addon._set_hosts(["ok.example.com", "*nope(("])
        errs = [m for m in addon.bridge.sent if m["type"] == "error"]
        if not errs:
            notes.append("bad pattern accepted without an error")
        if list(ctx_opt(tctx, "allow_hosts")) != ["app.example.com", "api.example.com"]:
            notes.append(f"bad batch clobbered the working list: {ctx_opt(tctx, 'allow_hosts')}")

        # Empty means decrypt everything again -- the documented way back.
        addon._set_hosts([])
        if list(ctx_opt(tctx, "allow_hosts")) != []:
            notes.append("empty list did not clear the allowlist")

        # And it has to reach the UI, or an active allowlist is invisible.
        addon._set_hosts(["only.example.com"])
        addon.bridge.sent.clear()
        addon._push_state()
        state = next((m for m in addon.bridge.sent if m["type"] == "state"), {})
        if state.get("allow_hosts") != ["only.example.com"]:
            notes.append(f"state does not carry allow_hosts: {state.get('allow_hosts')}")

    check("the host list validates and never half-applies",
          not notes, "; ".join(notes) or "trimmed, bad regex refused, clearable, in state")


def ctx_opt(tctx, name):
    return getattr(tctx.options, name)


def units_scope_chips() -> None:
    """The scope chips must each compose-parse the way the addon wraps a scope, and
    the skip-static-assets chip must match what its name claims."""
    import re as _re
    import interceptor as I
    from mitmproxy import flowfilter
    from mitmproxy.test import tflow

    html = (ROOT / "ui" / "index.html").read_text()
    raw = _re.findall(r"data-scope=(['\"])(.*?)\1", html)
    scopes = [s.replace("&amp;", "&").replace("&quot;", '"').replace("&#39;", "'")
              for _q, s in raw]
    notes = []
    if not scopes:
        notes.append("no scope chips found")
    for s in scopes:
        try:
            flowfilter.parse(f"~http & ({s} )")   # the shape _compose() builds
        except ValueError as e:
            notes.append(f"{s!r} does not compose-parse: {e}")

    static = next((s for s in scopes if "png" in s), None)
    if not static:
        notes.append("no skip-static-assets chip")
    else:
        filt = flowfilter.parse(static)

        def stops(path):
            f = tflow.tflow()
            f.request.scheme, f.request.host, f.request.path = "https", "ex.com", path
            return bool(filt(f))

        for path in ("/a.png?x=1", "/x.js", "/f.woff2"):
            if stops(path):
                notes.append(f"static chip still stops {path}")
        for path in ("/api/users", "/data.json"):
            if not stops(path):
                notes.append(f"static chip skips the non-asset {path}")
    check("the scope chips compose-parse and the static-asset one matches its name",
          not notes, "; ".join(notes) or f"{len(scopes)} chips parse; static assets skipped, others stopped")


def units_scope_atoms() -> None:
    """An argument-less filter has to work as a scope.

    `_compose` wraps the scope in parentheses so that a scope containing `|`
    composes correctly with the noise and host filters: `&` binds tighter than
    `|`, so ungrouped, `~u /a | ~u /b` would apply those filters to the second
    branch alone. But mitmproxy builds an argument-less filter as
    `Literal("~websocket") + WordEnd()`, and pyparsing's `WordEnd` defaults its
    word characters to `printables` -- which contains `)`. So `~websocket` parsed
    alone and `(~websocket)` did not, and every argument-less filter was unusable
    as a scope, in the UI's box exactly as much as over the bridge.

    Both halves are asserted, because the obvious fix -- dropping the parentheses
    -- trades this loud bug for a silent one, and only the second half catches
    that.
    """
    import interceptor as I
    from mitmproxy import flowfilter
    from mitmproxy.addons import intercept, modifybody, modifyheaders
    from mitmproxy.test import taddons

    # Every filter mitmproxy defines that takes no argument. Each parses alone;
    # each used to fail the moment _compose wrapped it.
    ZERO_ARG = ["~all", "~http", "~websocket", "~tcp", "~udp", "~dns",
                "~marked", "~replay", "~q", "~s", "~a", "~e"]

    class Collect:
        def __init__(self):
            self.clients = {"x"}
            self.sent = []

        def push(self, type_, **payload):
            self.sent.append({"type": type_, **payload})

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon, intercept.Intercept(), modifybody.ModifyBody(),
                         modifyheaders.ModifyHeaders()) as tctx:
        # hide_noise on is the realistic case and the one that broke: it is what
        # puts a second term after the scope and forces the grouping.
        tctx.configure(addon, hide_noise=True)
        addon.bridge = Collect()

        for atom in ZERO_ARG:
            addon.bridge.sent.clear()
            addon._set_mode("intercept", atom)
            errs = [m for m in addon.bridge.sent if m["type"] == "error"]
            if errs:
                notes.append(f"{atom} rejected: {errs[0]['message'][:44]}")
            elif addon.mode != "intercept" or addon.scope != atom:
                notes.append(f"{atom} did not arm "
                             f"(mode={addon.mode} scope={addon.scope!r})")

        # The parens are load-bearing. Assert the composed tree, not just that it
        # parses: an ungrouped OR still parses, it simply means something else.
        addon._set_mode("intercept", "~u /a | ~u /b")
        composed = addon._compose()
        if not isinstance(flowfilter.parse(composed), flowfilter.FAnd):
            notes.append(f"OR scope no longer grouped: {composed!r}")

        # And composing is still what catches a stray leading pipe -- rules syntax
        # typed into the filter box, which parses alone and must not be stored.
        addon.bridge.sent.clear()
        addon._set_mode("intercept", "|~u /api/")
        if not [m for m in addon.bridge.sent if m["type"] == "error"]:
            notes.append("stray leading pipe accepted")
        if addon.scope != "~u /a | ~u /b":
            notes.append(f"rejected scope was stored anyway: {addon.scope!r}")

        addon._set_mode("capture", "")

    check("argument-less filters work as a scope", not notes,
          "; ".join(notes) or f"{len(ZERO_ARG)} atoms, OR still grouped, |~u caught")


def units_pretty_body() -> None:
    """The editor indents a JSON body for reading, and what it produces can be
    forwarded. So the header block must come back byte-identical, a non-JSON body
    must be left completely alone, and the blank-line split must land on the
    header separator and not on a blank line inside the body -- anything else
    silently corrupts an outgoing request."""
    import json as _json

    harness = r"""
      import { readFileSync } from "node:fs";
      // Two files since the UI split: `pretty` is a shared helper, the raw-message
      // splitting belongs to the detail pane.
      const util = readFileSync("ui/util.js", "utf8");
      const detail = readFileSync("ui/detail.js", "utf8");
      const grab = (src, name) => {
        const i = src.indexOf(`function ${name}(`);
        if (i < 0) throw new Error(`missing ${name}`);
        let depth = 0, j = src.indexOf("{", i);
        for (let k = j; k < src.length; k++) {
          if (src[k] === "{") depth++;
          else if (src[k] === "}" && --depth === 0) return src.slice(i, k + 1);
        }
        throw new Error(`unbalanced ${name}`);
      };
      const code = [grab(util, "pretty"), grab(detail, "splitRaw"),
                    grab(detail, "prettyRaw")].join("\n");
      const fns = new Function(code + "; return {prettyRaw, splitRaw};")();
      console.log(JSON.stringify(JSON.parse(process.env.CASES).map((raw) => {
        const out = fns.prettyRaw(raw);
        const parts = fns.splitRaw(raw);
        return { out, headKept: parts ? out.startsWith(parts.head) : out === raw };
      })));
    """

    head = "POST /pay HTTP/1.1\nHost: h\ncontent-type: application/json\n\n"
    cases = [
        head + '{"a":1,"b":[2,3]}',                 # JSON: indented
        head + "not json at all",                   # left alone
        head + "",                                  # empty body
        "GET /x HTTP/1.1\nHost: h\n",               # no blank line at all
        # A blank line inside a text body must not be mistaken for the separator.
        "POST /x HTTP/1.1\nHost: h\n\nline1\n\nline3",
        # multipart: CRLF boundaries must survive untouched
        "POST /u HTTP/1.1\nHost: h\n\n--B\r\nContent-Disposition: form-data\r\n\r\nv\r\n--B--\r\n",
    ]
    out = subprocess.run(
        ["node", "--input-type=module", "-e", harness], cwd=ROOT,
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "CASES": _json.dumps(cases)},
    )
    if out.returncode != 0:
        return check("the editor's pretty-print only touches the body", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    got = _json.loads(out.stdout)
    bad = []
    if got[0]["out"] != head + '{\n  "a": 1,\n  "b": [\n    2,\n    3\n  ]\n}':
        bad.append(f"JSON body not indented: {got[0]['out']!r}")
    for i, label in ((1, "non-JSON body"), (2, "empty body"), (3, "no blank line"),
                     (4, "blank line inside body"), (5, "multipart CRLF body")):
        if got[i]["out"] != cases[i]:
            bad.append(f"{label} was modified: {got[i]['out']!r}")
    if not all(g["headKept"] for g in got):
        bad.append("header block did not survive byte-for-byte")
    check("the editor's pretty-print only touches the body",
          not bad, "; ".join(bad) or f"{len(cases)} cases correct, headers byte-identical")


def units_rule_builder() -> None:
    """The rule form composes and parses mitmproxy specs. A wrong separator or a
    bad round-trip silently rewrites someone's rule, so both directions are checked
    against the real parser -- node builds the spec, mitmproxy parses it."""
    import json as _json
    from mitmproxy.addons.modifyheaders import parse_modify_spec

    # Drive the browser's own compose/parse code under node, so the check exercises
    # the shipped functions rather than a Python restatement of them.
    harness = r"""
      import { readFileSync } from "node:fs";
      const src = readFileSync("ui/rules.js", "utf8");
      // Pull just the pure helpers; the rest of the module needs a DOM.
      const grab = (name) => {
        const i = src.indexOf(`function ${name}(`);
        if (i < 0) throw new Error(`missing ${name}`);
        let depth = 0, j = src.indexOf("{", i);
        for (let k = j; k < src.length; k++) {
          if (src[k] === "{") depth++;
          else if (src[k] === "}" && --depth === 0) return src.slice(i, k + 1);
        }
        throw new Error(`unbalanced ${name}`);
      };
      const seps = src.match(/const SEP_CANDIDATES = \[[\s\S]*?\];/)[0];
      // (rules.js since the UI split; see the readFileSync above.)
      const code = [seps, grab("pickSep"), grab("filterFor"), grab("composeRule"),
                    grab("splitSpec"), grab("ruleFromSpec")].join("\n");
      const fns = new Function(code + "; return {composeRule, ruleFromSpec};")();
      const cases = JSON.parse(process.env.CASES);
      console.log(JSON.stringify(cases.map((c) =>
        c.kind === "compose" ? fns.composeRule(c.rule)
        : c.kind === "roundtrip" ? fns.ruleFromSpec(fns.composeRule(c.rule))
        : fns.ruleFromSpec(c.spec))));
    """

    cases = [
        # compose: the separator must avoid the filter and the find text
        {"kind": "compose", "rule": {"where": "req", "url": "/api/", "find": "a", "repl": "b", "raw": None}},
        {"kind": "compose", "rule": {"where": "both", "url": "", "find": "x|y", "repl": "z", "raw": None}},
        {"kind": "compose", "rule": {"where": "resp", "url": "", "find": "a:b|c#d@e", "repl": "q", "raw": None}},
        {"kind": "compose", "rule": {"where": "both", "url": "", "find": "a", "repl": "keep|the|pipes", "raw": None}},
        {"kind": "compose", "rule": {"where": "both", "url": "", "find": "  ", "repl": "z", "raw": None}},
        # parse: simple shapes become forms, anything else stays raw
        {"kind": "parse", "spec": "|~q & ~u /api/|a|b"},
        {"kind": "parse", "spec": "|~s|a|b"},
        {"kind": "parse", "spec": "|a|b"},
        {"kind": "parse", "spec": "|~c 500 & ~t json|a|b"},
        # 9-10: a URL regex holding filter metacharacters and backslashes
        {"kind": "compose", "rule": {"where": "both", "url": "/api/v(1|2)/x", "find": "a", "repl": "b", "raw": None}},
        {"kind": "compose", "rule": {"where": "both", "url": r"\.json$", "find": "a", "repl": "b", "raw": None}},
        # 11: and the form reads such a rule back unchanged
        {"kind": "roundtrip", "rule": {"where": "req", "url": r'/q"x"\d+(a|b)', "find": "a", "repl": "b", "raw": None}},
    ]
    out = subprocess.run(["node", "--input-type=module", "-e", harness],
                         cwd=ROOT, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "CASES": _json.dumps(cases)})
    if out.returncode != 0:
        return check("the rule form composes and parses specs correctly", False,
                     f"node failed: {out.stderr.strip()[:160]}")
    got = _json.loads(out.stdout)

    notes = []
    # 1-4: every composed spec must parse, and mean what the form said
    for i in range(4):
        spec = got[i]
        if not spec:
            notes.append(f"case {i} composed nothing")
            continue
        try:
            parse_modify_spec(spec, True)
        except Exception as e:
            notes.append(f"case {i} spec {spec!r} rejected by mitmproxy: {e}")
    # the find text containing every obvious separator must still work
    if got[2] and got[2][0] in "a:b|c#d@e":
        notes.append(f"case 2 picked a separator present in the find text: {got[2]!r}")
    # a replacement may contain the separator -- it is the untouched tail
    if got[3] and not got[3].endswith("keep|the|pipes"):
        notes.append(f"case 3 mangled the replacement: {got[3]!r}")
    # an empty find is not a rule
    if got[4] is not None:
        notes.append(f"case 4 built a rule from an empty find: {got[4]!r}")
    # 5-8: parse results
    want = [
        {"where": "req", "url": "/api/", "raw": None},
        {"where": "resp", "url": "", "raw": None},
        {"where": "both", "url": "", "raw": None},
        {"raw": "|~c 500 & ~t json|a|b"},
    ]
    for i, w in enumerate(want, start=5):
        g = got[i]
        for k, v in w.items():
            if g.get(k) != v:
                notes.append(f"parse case {i}: {k}={g.get(k)!r} want {v!r}")

    check("the rule form composes specs mitmproxy accepts and parses them back",
          not notes, "; ".join(notes) or f"{len(cases)} cases correct, separators avoided")

    import faults as F
    from mitmproxy.test import tflow

    def at(url):
        f = tflow.tflow(resp=True)
        f.request.url = url
        return f

    # Parsing is not enough -- case 3 always parsed. With no filter the spec has
    # two parts, so a separator inside the replacement turned `find` into a URL
    # filter and half the replacement into the find text.
    meaning = ""
    try:
        s = parse_modify_spec(got[3], True)
        if (s.subject, s.replacement_str) != (b"a", "keep|the|pipes"):
            meaning = f"find {s.subject!r} -> {s.replacement_str!r}"
        elif not s.matches(at("http://h/zzz")):
            meaning = "the rule acquired a URL filter"
    except Exception as e:
        meaning = f"rejected: {e}"
    check("a rule's replacement may contain the separator without changing the rule",
          not meaning, meaning or f"{got[3]!r} still means: find 'a', replace 'keep|the|pipes'")

    # Unquoted, `~u /api/v(1|2)/x` was read as `~u /api/v & (1 | 2) & /x` -- a
    # different rule. Both the rules form and the fault rules take a URL regex.
    wrong = []
    for i, hit, miss in ((9, "http://h/api/v1/x", "http://h/api/v9/x1"),
                         (10, "http://h/a.json", "http://h/ajson")):
        try:
            s = parse_modify_spec(got[i] or "", True)
            if not s.matches(at(hit)) or s.matches(at(miss)):
                wrong.append(f"rule {got[i]!r}: {hit} -> {bool(s.matches(at(hit)))}, "
                             f"{miss} -> {bool(s.matches(at(miss)))}")
        except Exception as e:
            wrong.append(f"rule {got[i]!r} rejected: {e}")
    back = got[11] or {}
    if back.get("raw") is not None or back.get("url") != r'/q"x"\d+(a|b)':
        wrong.append(f"form did not read its own rule back: {back!r}")
    fault = F.Fault({"url": "/api/v(1|2)/x", "status": 503})
    if not fault.matches(at("http://h/api/v1/x")) or fault.matches(at("http://h/api/v9/x1")):
        wrong.append("fault rule matched /api/v9/x1 for /api/v(1|2)/x")
    check("a URL regex means what it says in rules and faults, metacharacters included",
          not wrong, "; ".join(wrong) or "(1|2), \\. and $ honoured; quotes round-trip")


def units_chain_flag() -> None:
    """--chain turns whatever proxy is configured into an upstream mode. Checked at
    the shell level, without launching: it must chain when a proxy is present, run
    direct when none is, and never smuggle a public bind past the loopback guard."""
    probe = r'''
set -uo pipefail
eval "$(sed -n '/^detect_proxy()/,/^}/p' ./run.sh)"
case "${1:-}" in
  env)  command() { if [ "${2:-}" = "scutil" ]; then return 1; fi; builtin command "$@"; }
        export HTTPS_PROXY=http://127.0.0.1:9999 ;;
  none) command() { if [ "${2:-}" = "scutil" ]; then return 1; fi; builtin command "$@"; }
        unset HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ;;
esac
printf '%s' "$(detect_proxy)"
'''
    def detect(mode: str) -> str:
        return subprocess.run(["bash", "-c", probe, "bash", mode], cwd=ROOT,
                              capture_output=True, text=True, timeout=30).stdout.strip()

    notes = []
    if not detect("env").startswith("http://127.0.0.1:9999"):
        notes.append(f"env fallback did not resolve: {detect('env')!r}")
    if detect("none") != "":
        notes.append(f"no proxy anywhere should resolve empty, got {detect('none')!r}")
    check("--chain resolves a proxy when there is one and nothing when there is not",
          not notes, "; ".join(notes) or "env fallback and empty case both correct")

    # Chaining must not become a way around the loopback guard, in either spelling.
    for label, argv in (("--chain", ["./run.sh", "--chain", "-qm", "regular@0.0.0.0:8080"]),
                        ("default", ["./run.sh", "-qm", "regular@0.0.0.0:8080"])):
        p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=30)
        if p.returncode != 2 or "refusing to bind off loopback" not in p.stderr:
            notes.append(f"{label} did not refuse: rc={p.returncode}")
    check("chaining does not smuggle a public bind past the guard", not notes,
          "; ".join(notes) or "both spellings refused with rc=2")

    # is_self: a system proxy pointing at this very listener must not become our own
    # upstream. Checked at the shell level; a real run would just loop.
    self_probe = r'''
set -uo pipefail
eval "$(sed -n '/^proxy_hostport()/,/^}/p;/^is_self()/,/^}/p' ./run.sh)"
IC_LISTEN_PORT=8080
is_self "http://127.0.0.1:8080" && printf 'self ' || printf 'notself '
is_self "http://localhost:8080" && printf 'self ' || printf 'notself '
is_self "http://127.0.0.1:7897" && printf 'self' || printf 'notself'
'''
    got = subprocess.run(["bash", "-c", self_probe], cwd=ROOT,
                         capture_output=True, text=True, timeout=30).stdout.strip()
    check("a system proxy pointing at this listener is not adopted as upstream",
          got == "self self notself", f"got {got!r} (want 'self self notself')")


def units_repeat_burst() -> None:
    """The repeater can fire N sends with a gap between them. The only logic in
    that is the clamping, and it guards real requests hitting a real service --
    a typo in a number field must not become a thousand-fold one."""
    import json as _json

    harness = r"""
      import { readFileSync } from "node:fs";
      const src = readFileSync("ui/detail.js", "utf8");
      const grab = (name) => {
        const i = src.indexOf(`function ${name}(`);
        if (i < 0) throw new Error(`missing ${name}`);
        let depth = 0, j = src.indexOf("{", i);
        for (let k = j; k < src.length; k++) {
          if (src[k] === "{") depth++;
          else if (src[k] === "}" && --depth === 0) return src.slice(i, k + 1);
        }
        throw new Error(`unbalanced ${name}`);
      };
      const caps = src.match(/export const MAX_REPEAT_SENDS = [\s\S]*?;/)[0]
                 + src.match(/export const MAX_REPEAT_DELAY = [\s\S]*?;/)[0];
      const code = caps.replace(/export /g, "") + grab("clampRepeat");
      const fns = new Function(code + "; return {clampRepeat, MAX_REPEAT_SENDS, MAX_REPEAT_DELAY};")();
      const out = JSON.parse(process.env.CASES).map(([c, d]) => fns.clampRepeat(c, d));
      console.log(JSON.stringify({out, caps: [fns.MAX_REPEAT_SENDS, fns.MAX_REPEAT_DELAY]}));
    """

    # [count, delay] -> expected [count, delay, capped?]
    cases = [[1, 0], [10, 250], [0, 0], [-5, -5], [1e9, 1e9],
             ["", ""], ["abc", "abc"], [2.7, 100.9]]
    want = [(1, 0, False), (10, 250, False), (1, 0, False), (1, 0, False),
            (1000, 60000, True), (1, 0, False), (1, 0, False), (2, 100, False)]

    out = subprocess.run(["node", "--input-type=module", "-e", harness],
                         cwd=ROOT, capture_output=True, text=True, timeout=60,
                         env={**os.environ, "CASES": _json.dumps(cases)})
    if out.returncode != 0:
        return check("the repeater's burst count and delay are clamped", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    got = _json.loads(out.stdout)

    notes = []
    for (c, d), g, (wc, wd, wcap) in zip(cases, got["out"], want):
        if g["count"] != wc or g["delay"] != wd:
            notes.append(f"({c},{d}) -> ({g['count']},{g['delay']}) want ({wc},{wd})")
        elif bool(g["notes"]) is not wcap:
            notes.append(f"({c},{d}) capped-note={bool(g['notes'])}, want {wcap}")
    # A count below 1 must never become 0: a Send that sends nothing reads as broken.
    if any(g["count"] < 1 for g in got["out"]):
        notes.append("a clamped count reached 0")
    check("the repeater's burst count and delay are clamped", not notes,
          "; ".join(notes) or
          f"8 inputs clamped correctly; caps {got['caps'][0]} sends / {got['caps'][1]}ms")


def units_payloads() -> None:
    """The repeater's payload expansion: one position set, same payload into every
    marker, and a payload inserted verbatim (never as a regex replacement)."""
    import json as _json

    harness = r"""
      import { readFileSync } from "node:fs";
      const src = readFileSync("ui/detail.js", "utf8");
      const i = src.indexOf("export function expandPayloads(");
      if (i < 0) throw new Error("missing expandPayloads");
      let depth = 0, j = src.indexOf("{", i), end = -1;
      for (let k = j; k < src.length; k++) {
        if (src[k] === "{") depth++;
        else if (src[k] === "}" && --depth === 0) { end = k + 1; break; }
      }
      const fn = new Function(src.slice(i, end).replace("export ", "") + "; return expandPayloads;")();
      const cases = JSON.parse(process.env.CASES);
      console.log(JSON.stringify(cases.map(([raw, p]) => fn(raw, p))));
    """
    cases = [
        ["GET /u?id=§x§ HTTP/1.1", ["1", "2"]],              # one marker
        ["a=§p§&b=§p§", ["Z"]],                     # two markers, same payload
        ["x=§p§", ["$&!"]],                                    # verbatim, not a regex repl
        ["no markers here", ["1", "2"]],                                # nothing to do
        ["x=§p§", []],                                         # no payloads
    ]
    want = [
        ["GET /u?id=1 HTTP/1.1", "GET /u?id=2 HTTP/1.1"],
        ["a=Z&b=Z"],
        ["x=$&!"],
        [],
        [],
    ]
    out = subprocess.run(["node", "--input-type=module", "-e", harness], cwd=ROOT,
                         capture_output=True, text=True, timeout=60,
                         env={**os.environ, "CASES": _json.dumps(cases)})
    if out.returncode != 0:
        return check("the repeater expands one payload position", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    got = _json.loads(out.stdout)
    bad = [f"case {i}: {g} want {w}" for i, (g, w) in enumerate(zip(got, want)) if g != w]
    check("the repeater expands one payload position", not bad,
          "; ".join(bad) or "one marker, two markers, verbatim payload, no-marker and no-payload all correct")


async def units_replay_label() -> None:
    """A labelled replay carries the label on the copy only, so the send list can
    name which payload produced each row."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    seen = []
    with taddons.context(addon) as tctx:
        # repeat() calls commands.call("replay.client", [clone]); record the clone
        # rather than registering a typed command just to catch it.
        tctx.master.commands.call = lambda name, args: seen.extend(args)
        addon.bridge = _Collect()
        f = tflow.tflow(resp=True)
        addon.store.put(f, 1, I.summary(f), 10 * 1024 * 1024)
        addon.repeat(f.id, "", label="admin' --")
        clone = seen[0] if seen else None
        ok = (clone is not None
              and I.summary(clone)["label"] == "admin' --"
              and I.summary(f)["label"] is None)
        addon.store.close()
    check("a replay carries its label on the copy only", ok,
          f"copy label={I.summary(clone)['label']!r}, original label={I.summary(f)['label']!r}"
          if clone else "replay.client never called")


async def units_replay_deadline() -> None:
    """The deadline closes whatever connection the replay is waiting on, and the
    layer reports that as the flow's error. With no connection in flight there is
    nothing to close and nothing to report back, so the watchdog has to end the
    flow itself: a deadline that can leave the queue held is not one."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    with taddons.context(addon) as tctx:
        addon.bridge = _Collect()
        f = tflow.tflow()
        addon.store.put(f, 1, I.summary(f), 10 * 1024 * 1024)
        replay = I.DeadlineReplay(f, tctx.options)
        try:
            # Never started, so it holds no connection: the state in question.
            await asyncio.wait_for(replay._watch(0.05), 5)
            ended = replay.done.is_set()
        except (TimeoutError, asyncio.TimeoutError):
            ended = False
        msg = f.error.msg if f.error else None
        pushed = [m for m in addon.bridge.sent if m["type"] == "flow" and m.get("killed")]
        addon.store.close()
    check("a replay with no connection to close is still given up on",
          ended and msg == "no answer within 0.05s (replay_timeout)" and not f.live
          and len(pushed) == 1,
          f"ended={ended}, error={msg!r}, live={f.live}, killed rows pushed={len(pushed)}")


def units_faults_option() -> None:
    """Faults live in a mitmproxy option, so config.yaml and --set carry them across
    restarts. configure() installs from the option and refuses a bad one; _set_faults
    writes it back."""
    import interceptor as I
    from mitmproxy import ctx as mctx
    from mitmproxy import exceptions
    from mitmproxy.test import taddons

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        addon.bridge = _Collect()
        addon._push_state = lambda: None

        # The config.yaml / --set path: configure installs from the option value.
        tctx.configure(addon, faults=['{"url": "/pay", "status": 503}'])
        if len(addon.faults) != 1 or addon.faults[0].status != 503:
            notes.append(f"configure did not install the fault: {addon.faults}")

        # A rule that does nothing, and non-JSON, both fail at configure.
        for bad in (['{"url": "/x"}'], ["not json"]):
            try:
                tctx.configure(addon, faults=bad)
                notes.append(f"a bad fault option was accepted: {bad}")
            except exceptions.OptionsError:
                pass

        # _set_faults (the UI path) writes the option back as JSON strings.
        addon._set_faults([{"url": "/c", "delay_ms": 100}])
        if not mctx.options.faults or '"/c"' not in mctx.options.faults[0]:
            notes.append(f"_set_faults did not persist to the option: {list(mctx.options.faults)}")
    check("fault rules persist as an option and a bad one fails at configure", not notes,
          "; ".join(notes) or "configure installs, bad rules refused, _set_faults writes back")


async def units_faults() -> None:
    """Fault rules: validation, first-match-wins, and the three effects.

    The delay is asserted to be *awaited* rather than slept through on the loop:
    a sync sleep here would stop the whole proxy, which is the one way this
    feature could be worse than not having it.
    """
    import time as _time

    import faults as F
    from mitmproxy.test import tflow

    notes = []

    # Validation refuses the shapes that would arm something nobody asked for.
    for spec, why in (
        ({}, "does nothing"),
        ({"status": 999}, "status out of range"),
        ({"delay_ms": 10_000_000}, "delay out of range"),
        ({"drop": True, "status": 503}, "drop and reply together"),
        ({"url": "*bad(", "status": 503}, "unparseable URL pattern"),
    ):
        try:
            F.Fault(spec)
            notes.append(f"accepted {why}: {spec}")
        except ValueError:
            pass
    check("a fault rule that would do nothing or contradict itself is refused",
          not notes, "; ".join(notes) or "5 malformed rules refused")

    # parse_all is all-or-nothing: one bad row must not leave earlier rows armed.
    try:
        F.parse_all([{"status": 503}, {"status": 12}])
        allornothing = False
    except ValueError as e:
        allornothing = "2" in str(e)
    check("a bad row rejects the whole fault list, never half of it", allornothing,
          "rule 2 named in the error; nothing is armed")

    # A synthesized reply short-circuits: the flow gets a response without ever
    # having gone upstream.
    f = tflow.tflow(resp=False)
    f.request.path = "/api/pay"
    got = await F.apply(F.parse_all([{"url": "/api/", "status": 503}]), f)
    if f.response is None or f.response.status_code != 503:
        notes.append(f"status rule did not answer: {f.response}")
    if not got or "503" not in got:
        notes.append(f"description missing the status: {got!r}")
    # A rule whose URL does not match must leave the flow completely alone.
    other = tflow.tflow(resp=False)
    other.request.path = "/health"
    if await F.apply(F.parse_all([{"url": "/api/", "status": 503}]), other):
        notes.append("rule fired on a non-matching URL")
    if other.response is not None:
        notes.append("non-matching flow got a response")
    # First match wins, top to bottom -- two rules must not compound.
    first = await F.apply(
        F.parse_all([{"url": "", "status": 418}, {"url": "", "status": 500}]),
        tflow.tflow(resp=False))
    if "418" not in (first or ""):
        notes.append(f"second rule won: {first!r}")

    check("a fault rule answers the request itself and leaves others alone",
          not notes, "; ".join(notes) or "503 synthesized, /health untouched, first rule wins")

    # The delay must yield to the event loop rather than block it. Three faulted
    # flows run concurrently: serialised, this takes 3x as long as one.
    rules = F.parse_all([{"delay_ms": 250}])
    flows = [tflow.tflow(resp=False) for _ in range(3)]
    t0 = _time.monotonic()
    await asyncio.gather(*(F.apply(rules, f) for f in flows))
    elapsed = _time.monotonic() - t0
    check("a fault delay suspends its own flow, not the proxy",
          elapsed < 0.5,
          f"3 x 250ms concurrently took {elapsed * 1000:.0f}ms "
          f"(~250 means awaited, ~750 means the loop was blocked)")


def units_findings() -> None:
    """Passive findings: each rule fires on a crafted flow and nowhere else, and
    the addon's first-sight dedup reports a repeat only once."""
    import base64 as _b64
    import findings
    from mitmproxy.test import tflow

    def mk(scheme="https", host="ex.com", path="/p", method="GET", query="",
           req_headers=None, status=200, resp_headers=None, body=b"x"):
        f = tflow.tflow(resp=True)
        f.request.scheme = scheme
        f.request.host = host
        f.request.path = path + ("?" + query if query else "")
        f.request.method = method
        f.request.headers.clear()
        for k, v in (req_headers or {}).items():
            f.request.headers[k] = v
        f.response.status_code = status
        f.response.headers.clear()
        for k, v in (resp_headers or {}).items():
            f.response.headers[k] = v
        f.response.content = body
        return f

    def codes(**kw):
        return sorted(c for c, _k in findings.passive(mk(**kw)))

    # Headers that suppress every *other* response rule, so each case isolates one.
    quiet = {"strict-transport-security": "max-age=1",
             "x-content-type-options": "nosniff",
             "content-type": "application/json"}
    none_jwt = "eyJhbGciOiJub25lIn0." + _b64.urlsafe_b64encode(b'{"u":1}').decode().rstrip("=") + "."

    cases = {
        "missing-hsts": dict(scheme="https", resp_headers={
            "x-content-type-options": "nosniff", "content-type": "application/json"}),
        "missing-csp": dict(scheme="https", resp_headers={
            **quiet, "content-type": "text/html", "x-frame-options": "DENY"}, body=b"<html>"),
        "missing-frame-protection": dict(scheme="https", resp_headers={
            **quiet, "content-type": "text/html",
            "content-security-policy": "default-src 'self'"}, body=b"<html>"),
        "missing-nosniff": dict(scheme="https", resp_headers={
            "strict-transport-security": "max-age=1", "content-type": "application/json"}),
        "cookie-insecure": dict(scheme="https", resp_headers={
            **quiet, "set-cookie": "sid=x; HttpOnly; SameSite=Lax"}),
        "cookie-no-httponly": dict(scheme="https", resp_headers={
            **quiet, "set-cookie": "sid=x; Secure; SameSite=Lax"}),
        "cookie-no-samesite": dict(scheme="https", resp_headers={
            **quiet, "set-cookie": "sid=x; Secure; HttpOnly"}),
        "cors-wildcard-credentials": dict(scheme="https", resp_headers={
            **quiet, "access-control-allow-origin": "*",
            "access-control-allow-credentials": "true"}),
        "cors-origin-reflected": dict(scheme="https",
            req_headers={"origin": "https://evil.test"}, resp_headers={
            **quiet, "access-control-allow-origin": "https://evil.test",
            "access-control-allow-credentials": "true"}),
        "jwt-alg-none": dict(scheme="https",
            req_headers={"authorization": "Bearer " + none_jwt}, resp_headers=quiet),
        "secret-in-url": dict(scheme="https", query="access_token=abc", resp_headers=quiet),
        "basic-auth": dict(scheme="https",
            req_headers={"authorization": "Basic dXNlcjpwYXNz"}, resp_headers=quiet),
        "plain-http-auth": dict(scheme="http",
            req_headers={"cookie": "sid=x"}, resp_headers={
            "x-content-type-options": "nosniff", "content-type": "application/json"}),
        "server-version": dict(scheme="https", resp_headers={
            **quiet, "server": "nginx/1.25.3"}),
        "directory-listing": dict(scheme="https", resp_headers={
            **quiet, "content-type": "text/html",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-frame-options": "DENY"}, body=b"<h1>Index of /uploads</h1>"),
    }

    notes = []
    for code, kw in cases.items():
        got = codes(**kw)
        if got != [code]:
            notes.append(f"{code}: got {got}")
    # Every code has an explanation, and nothing explains a code that cannot fire.
    if set(findings.EXPLAIN) != set(cases):
        notes.append(f"EXPLAIN/rules mismatch: {set(findings.EXPLAIN) ^ set(cases)}")

    # First-sight dedup: the same missing header on a second flow from one host is
    # not reported again, but a different host still is.
    seen: set = set()
    def fresh(f):
        return [c for c, k in findings.passive(f)
                if (c, k) not in seen and not seen.add((c, k))]
    f1 = mk(scheme="https", host="a.test", resp_headers={
        "x-content-type-options": "nosniff", "content-type": "application/json"})
    f2 = mk(scheme="https", host="a.test", resp_headers={
        "x-content-type-options": "nosniff", "content-type": "application/json"})
    f3 = mk(scheme="https", host="b.test", resp_headers={
        "x-content-type-options": "nosniff", "content-type": "application/json"})
    if fresh(f1) != ["missing-hsts"]:
        notes.append(f"first host: {fresh(f1)}")
    if fresh(f2) != []:
        notes.append(f"repeat not deduped: {fresh(f2)}")
    if fresh(f3) != ["missing-hsts"]:
        notes.append(f"new host suppressed: {fresh(f3)}")

    check("passive findings fire per rule and dedupe on first sight", not notes,
          "; ".join(notes) or f"{len(cases)} rules isolated, dedup by host and host:cookie")


def units_cookie_flags() -> None:
    """A cookie's flags are its attributes -- what follows the first `;`. Looking
    for "secure" anywhere in the header also found it in a name or a value, so
    `sid=insecure123` passed as Secure, and a cookie could supply all three flags
    out of its own value and raise nothing."""
    import findings
    from mitmproxy.test import tflow

    def flags(set_cookie):
        f = tflow.tflow(resp=True)
        f.request.scheme = "https"
        f.response.headers["set-cookie"] = set_cookie
        return sorted(c for c, _k in findings.passive(f) if c.startswith("cookie-"))

    every = ["cookie-insecure", "cookie-no-httponly", "cookie-no-samesite"]
    cases = {
        "sid=insecure123; Path=/": every,                      # "secure" in the value
        "secure_session=abc; Path=/": every,                   # ...and in the name
        "pref=samesite_httponly_secure; Path=/": every,        # all three, none set
        "sid=x; Path=/; SECURE; HTTPONLY; SameSite=Lax": [],   # names ignore case
        "sid=x;Secure;HttpOnly;SameSite=None": [],             # and need no space
    }
    notes = [f"{c!r} gave {flags(c)}" for c, want in cases.items() if flags(c) != want]
    check("a cookie flag is read from the attributes, not from its name or value",
          not notes, "; ".join(notes) or f"{len(cases)} cookies")


async def units_map_local() -> None:
    """Map-local rules (serve a file for a URL) and the anticache toggle, both
    plumbed through to mitmproxy's own options."""
    import tempfile
    import interceptor as I
    from mitmproxy import ctx as mctx
    from mitmproxy.addons import anticache, maplocal, modifybody, modifyheaders
    from mitmproxy.test import taddons

    addon = I.Interceptor()
    notes = []
    with tempfile.TemporaryDirectory() as tmp, taddons.context(
            addon, modifybody.ModifyBody(), modifyheaders.ModifyHeaders(),
            maplocal.MapLocal(), anticache.AntiCache()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = _Collect()
        addon._push_state = lambda: None
        p = Path(tmp) / "served.txt"
        p.write_text("served-by-map-local")
        spec = f"|/served|{p}"

        addon._set_rules([], [], local=[spec])
        if list(mctx.options.map_local) != [spec]:
            notes.append(f"map_local not set: {list(mctx.options.map_local)}")

        # A missing file is refused, and the working rule is left in place.
        before = list(mctx.options.map_local)
        addon.bridge.sent.clear()
        addon._set_rules([], [], local=[f"|/x|{Path(tmp) / 'nope.txt'}"])
        if not any(m["type"] == "error" for m in addon.bridge.sent):
            notes.append("a missing local file was not refused")
        if list(mctx.options.map_local) != before:
            notes.append("a bad local rule changed the option anyway")

        # anticache flips its option.
        await addon._on_message({"type": "opt.set", "anticache": True})
        if not mctx.options.anticache:
            notes.append("anticache did not turn on")
        await addon._on_message({"type": "opt.set", "anticache": False})
        if mctx.options.anticache:
            notes.append("anticache did not turn off")
    check("map-local rules validate and set, and anticache toggles", not notes,
          "; ".join(notes) or "map_local set, missing file refused, anticache on/off")


def units_search() -> None:
    """Body search has to see what the row never showed: headers and bodies."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow
    from store import FlowStore

    addon = I.Interceptor()
    with taddons.context(addon):
        store = FlowStore(":memory:")
        made = []
        for path, body, header in (
            ("/api/users", '{"token":"sekrit-abc123"}', "x-trace: aaa"),
            ("/api/orders", '{"total":42}', "set-cookie: sid=zzz"),
            ("/health", "ok", "x-trace: bbb"),
        ):
            f = tflow.tflow(resp=True)
            f.request.path = path
            f.response.content = body.encode()
            name, _, value = header.partition(": ")
            f.response.headers[name] = value
            store.put(f, len(body), I.summary(f), 10 * 1024 * 1024)
            made.append(f)
        # A closed socket, frames "hello text" and "it's me": the question
        # "which socket carried this token" was unanswerable before.
        wf = tflow.twebsocketflow()
        store.put(wf, 10, I.summary(wf), 10 * 1024 * 1024)

        found = lambda q: sorted(s["path"] for s in store.search(q))  # noqa: E731
        notes = []
        if found("it's me") != ["/ws"]:
            notes.append(f"frame match: {found(chr(105) + 't' + chr(39) + 's me')}")
        if found("sekrit-abc123") != ["/api/users"]:
            notes.append(f"body match: {found('sekrit-abc123')}")
        if found("sid=zzz") != ["/api/orders"]:
            notes.append(f"header match: {found('sid=zzz')}")
        if found("/api/") != ["/api/orders", "/api/users"]:
            notes.append(f"url match: {found('/api/')}")
        if found("nothing-here") != []:
            notes.append("a miss returned rows")
        # LIKE's own wildcards must be literals, or "%" matches the whole store.
        if found("%") != []:
            notes.append("a bare % matched everything -- wildcards are not escaped")
        store.close()
    check("body search finds text in bodies, headers and URLs", not notes,
          "; ".join(notes) or "body, header, URL, frame, miss and a literal % all correct")


def units_decoder() -> None:
    """The decoder's pure functions: JWT parsing and the multi-format sniff, run
    under node against the shipped util.js."""
    import base64 as _b64
    import json as _json

    # A JWT with alg:none and an exp in the past.
    header = _b64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    payload = _b64.urlsafe_b64encode(b'{"sub":"u1","exp":1000000000}').decode().rstrip("=")
    jwt = f"{header}.{payload}."

    harness = r"""
      import { decodeJwt, decodings } from "./ui/util.js";
      const jwt = process.env.JWT;
      const j = decodeJwt(jwt);
      const out = {
        jwt: j && { alg: j.alg, expired: j.expired, sub: j.payload.sub },
        twoPart: decodeJwt("a.b"),
        b64: decodings("aGVsbG8gd29ybGQ="),
        url: decodings("a%20b%2Fc"),
        hex: decodings("68656c6c6f"),
        plain: decodings("hello"),
      };
      console.log(JSON.stringify(out));
    """
    out = subprocess.run(["node", "--input-type=module", "-e", harness], cwd=ROOT,
                         capture_output=True, text=True, timeout=60,
                         env={**os.environ, "JWT": jwt})
    if out.returncode != 0:
        return check("the decoder reads JWTs and sniffs base64/url/hex", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    r = _json.loads(out.stdout)
    notes = []
    if not r["jwt"] or r["jwt"]["alg"] != "none" or not r["jwt"]["expired"] or r["jwt"]["sub"] != "u1":
        notes.append(f"jwt: {r['jwt']}")
    if r["twoPart"] is not None:
        notes.append("a two-part string decoded as a JWT")
    if not any(d["kind"] == "base64" and d["text"] == "hello world" for d in r["b64"]):
        notes.append(f"base64: {r['b64']}")
    if not any(d["kind"] == "url" and d["text"] == "a b/c" for d in r["url"]):
        notes.append(f"url: {r['url']}")
    if not any(d["kind"] == "hex" and d["text"] == "hello" for d in r["hex"]):
        notes.append(f"hex: {r['hex']}")
    if any(d["kind"] == "base64" for d in r["plain"]):
        notes.append(f"plain text decoded as base64: {r['plain']}")
    check("the decoder reads JWTs and sniffs base64/url/hex", not notes,
          "; ".join(notes) or "jwt alg+exp, base64, url, hex decoded; plain text left alone")


def units_tls_detail() -> None:
    """The Response tab carries the connection's TLS facts and the leaf certificate,
    read from the server side -- the side a tester is assessing."""
    import tempfile
    import interceptor as I
    from mitmproxy import certs
    from mitmproxy.test import taddons, tflow
    from spike import selfsigned

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon):
        f = tflow.tflow(resp=True)   # tserver_conn sets tls_version TLSv1.2, sni "address"
        d = I.detail(f, "response")
        tls = d.get("tls")
        if not tls or tls.get("version") != "TLSv1.2" or tls.get("sni") != "address":
            notes.append(f"version/sni missing: {tls}")
        if tls and "cert" in tls:
            notes.append("a cert appeared with an empty certificate_list")

        with tempfile.TemporaryDirectory() as tmp:
            selfsigned(Path(tmp))
            cert = certs.Cert.from_pem((Path(tmp) / "cert.pem").read_bytes())
            f.server_conn.certificate_list = [cert]
            c = I.detail(f, "response")["tls"].get("cert")
            if not c:
                notes.append("certificate_list set but no cert in detail")
            else:
                if c.get("cn") != "127.0.0.1":
                    notes.append(f"cn: {c.get('cn')}")
                if "127.0.0.1" not in c.get("altnames", []):
                    notes.append(f"altnames: {c.get('altnames')}")
                if not c.get("not_after") or "T" not in c.get("not_after", ""):
                    notes.append(f"not_after not ISO: {c.get('not_after')}")
                if len(c.get("sha256", "")) != 64:
                    notes.append(f"sha256 not 64 hex: {c.get('sha256')!r}")

        # No TLS on the connection → no tls block at all (a plain-http flow).
        f.server_conn.tls_version = None
        if "tls" in I.detail(f, "response"):
            notes.append("a non-TLS connection still reported tls")
    check("the response tab carries TLS version, cipher and the certificate", not notes,
          "; ".join(notes) or "version, sni, cert cn/altnames/expiry/sha256, and no-TLS all correct")


def units_contentview() -> None:
    """detail() must carry a prettified rendering *beside* the exact bytes, never
    instead of them: `raw` is what the editor writes back onto the wire."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon):
        f = tflow.tflow(resp=True)
        f.response.headers["content-type"] = "application/x-www-form-urlencoded"
        f.response.content = b"user=alice&role=admin&role=owner"
        d = I.detail(f, "response")
        if not d.get("pretty"):
            notes.append("no prettified rendering for a form body")
        elif "alice" not in d["pretty"]:
            notes.append(f"prettified text lost the content: {d['pretty'][:60]!r}")
        if not d.get("pretty_view"):
            notes.append("prettified body did not say which view produced it")
        # The exact bytes must be untouched, or every edit path is now a lie.
        if d["body"] != "user=alice&role=admin&role=owner":
            notes.append(f"body was rewritten: {d['body']!r}")
        if d["raw"] is None or "user=alice&role=admin&role=owner" not in d["raw"]:
            notes.append("raw no longer holds the wire bytes")

        # Plain text has nothing to add, and a redundant copy of the body is pure
        # bandwidth on every body.get.
        g = tflow.tflow(resp=True)
        g.response.headers["content-type"] = "text/plain"
        g.response.content = b"just some text"
        if I.detail(g, "response").get("pretty"):
            notes.append("plain text got a redundant prettified copy")
    check("bodies get a contentview rendering beside the exact bytes, not instead",
          not notes, "; ".join(notes) or "form body prettified, raw and body untouched")


def units_export() -> None:
    """Copy-as-curl has to produce something that actually runs."""
    import interceptor as I
    from exporters import export_text
    from mitmproxy.addons import default_addons, export
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    # The `export` command is not ours -- it belongs to mitmproxy's Export addon,
    # which mitmdump loads via default_addons() but taddons does not. Assert that
    # is still true rather than assume it, then load it so the adapter is tested.
    if not any(isinstance(a, export.Export) for a in default_addons()):
        notes.append("mitmproxy no longer loads the Export addon by default")
    with taddons.context(addon, export.Export()):
        f = tflow.tflow(resp=True)
        f.request.method = "POST"
        f.request.host = "api.example.com"
        f.request.path = "/v1/pay"
        f.request.headers["x-token"] = "abc"
        f.request.content = b'{"amount":100}'
        try:
            cmd = export_text(f, "curl")
        except Exception as e:
            cmd = ""
            notes.append(f"curl export raised {e!r}")
        # Host and path asserted separately: a test flow carries whatever port
        # tflow picked, and curl_command spells it out in the URL.
        for want in ("curl", "-X POST", "api.example.com", "/v1/pay",
                     "x-token: abc", '{"amount":100}'):
            if want not in cmd:
                notes.append(f"curl command missing {want!r}")
        try:
            export_text(f, "nope")
            notes.append("an unknown format was accepted")
        except ValueError:
            pass
    check("copy as curl produces a runnable command", not notes,
          "; ".join(notes) or f"{len(cmd)}B command with method, url, header and body")


def units_edited_tag() -> None:
    """A flow you edited by hand carries an `edited` tag, so a tester has an audit
    trail of what was tampered with. A plain forward does not, a rejected edit does
    not, and a repeater edit tags only the copy."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon):
        addon.bridge = _Collect()
        addon._push_state = lambda: None

        def held_request():
            f = tflow.tflow()
            f.intercept()
            addon.store.put(f, 1, I.summary(f), 10 * 1024 * 1024)
            addon.paused[f.id] = ("request", f)
            return f

        # Forward with an edit → tagged.
        a = held_request()
        addon._resume(a.id, raw=I.raw_text(a, "request"))
        if I.summary(a)["edited"] != ["request"]:
            notes.append(f"edited forward not tagged: {I.summary(a)['edited']}")

        # Forward with no raw → not tagged.
        b = held_request()
        addon._resume(b.id)
        if I.summary(b)["edited"] is not None:
            notes.append(f"plain forward tagged: {I.summary(b)['edited']}")

        # A rejected edit leaves no tag (and the flow stays held).
        c = held_request()
        addon._resume(c.id, raw="GET /x HTTP/1.1\nnot-a-header-line\n\n")
        if I.summary(c)["edited"] is not None:
            notes.append(f"rejected edit tagged: {I.summary(c)['edited']}")
        if c.id not in addon.paused:
            notes.append("a rejected edit released the flow")

        # Repeat tags the copy only, and inherited tags are dropped first.
        captured = []
        import mitmproxy.ctx as _ctx
        _ctx.master.commands.call = lambda name, args: captured.extend(args)
        orig = tflow.tflow(resp=True)
        orig.metadata["edited"] = ["request"]      # as if it had been edited live
        addon.store.put(orig, 1, I.summary(orig), 10 * 1024 * 1024)
        addon.repeat(orig.id, raw=I.raw_text(orig, "request"))
        clone = captured[0] if captured else None
        if clone is None or I.summary(clone)["edited"] != ["request"]:
            notes.append(f"repeat copy not tagged from its own edit: {clone and I.summary(clone)['edited']}")
        if I.summary(orig)["edited"] != ["request"]:
            notes.append("repeat mutated the original's edited tag")
        addon.store.close()
    check("hand-edited flows are tagged, plain and rejected ones are not", not notes,
          "; ".join(notes) or "edit tagged, plain/rejected clean, repeat tags the copy only")


async def units_annotations() -> None:
    """Mark and comment use mitmproxy's own flow fields, so `~marked`/`~comment`
    work as scopes and a saved session keeps them; and they survive the round trip
    to disk."""
    import interceptor as I
    from mitmproxy import flowfilter
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon):
        addon.bridge = _Collect()
        addon._push_state = lambda: None
        f = tflow.tflow(resp=True)
        addon.store.put(f, 1, I.summary(f), 10 * 1024 * 1024)

        await addon._on_message({"type": "flow.mark", "id": f.id, "marked": True})
        if not I.summary(f)["marked"] or not flowfilter.parse("~marked")(f):
            notes.append("mark did not take / ~marked did not match")

        await addon._on_message({"type": "flow.comment", "id": f.id, "text": "suspicious value"})
        if I.summary(f)["comment"] != "suspicious value" or not flowfilter.parse("~comment susp")(f):
            notes.append(f"comment did not take: {I.summary(f)['comment']!r}")

        # Drop the RAM copies so the next read rehydrates from disk, proving the
        # annotation was serialised, not just held in memory.
        addon.store.flush()
        addon.store._cache.clear()
        addon.store._live.clear()
        back = addon.store.get(f.id)
        if back is None or not back.marked or back.comment != "suspicious value":
            notes.append(f"annotation lost on the disk round trip: {back and (back.marked, back.comment)}")

        await addon._on_message({"type": "flow.mark", "id": f.id, "marked": False})
        # Read through the store, not the local object: the cache was dropped above,
        # so _annotate acted on the rehydrated copy.
        if I.summary(addon.store.get(f.id))["marked"]:
            notes.append("unmark did not clear it")
        addon.store.close()
    check("mark and comment stick, scope and survive a disk round trip", not notes,
          "; ".join(notes) or "~marked, ~comment, disk round trip and unmark all correct")


async def units_diff() -> None:
    """Comparer: a unified diff between two flows' responses, pushed as a reply."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon):
        addon.bridge = _Collect()
        addon._push_state = lambda: None
        a = tflow.tflow(resp=True)
        a.response.headers["content-type"] = "application/json"
        a.response.content = b'{"amount":100}'
        b = tflow.tflow(resp=True)
        b.response.headers["content-type"] = "application/json"
        b.response.content = b'{"amount":1}'
        for f in (a, b):
            addon.store.put(f, 1, I.summary(f), 10 * 1024 * 1024)

        await addon._on_message({"type": "diff", "a": a.id, "b": b.id, "which": "response"})
        pushed = [m for m in addon.bridge.sent if m["type"] == "diff"]
        if not pushed:
            notes.append("no diff pushed")
        else:
            text = pushed[-1]["text"]
            minus = [ln for ln in text.splitlines() if ln.startswith("-") and not ln.startswith("---")]
            plus = [ln for ln in text.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
            if not any('"amount": 100' in ln for ln in minus):
                notes.append(f"no '-' line with the old value: {minus}")
            if not any('"amount": 1' in ln and "100" not in ln for ln in plus):
                notes.append(f"no '+' line with the new value: {plus}")

        addon.bridge.sent.clear()
        await addon._on_message({"type": "diff", "a": a.id, "b": "nope", "which": "response"})
        if not any(m["type"] == "error" for m in addon.bridge.sent):
            notes.append("a missing flow did not error")
        addon.store.close()
    check("diff compares two flows and reports a unified diff", not notes,
          "; ".join(notes) or "response bodies diffed, missing flow errors")


def units_stop_reply() -> None:
    """The per-request reply hold: one reply, then disarmed.

    The global toggle stops every matching flow twice, which is why it is off by
    default -- so this path is the one people will actually use, and it has to
    arm and disarm exactly once.
    """
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.options.intercept_responses = False

        class FakeBridge:
            clients = {"one"}

            def push(self, *a, **k):
                pass

        addon.bridge = FakeBridge()
        # taddons loads our addon alone, so options owned by mitmproxy's own
        # addons (modify_body, modify_headers) do not exist here. This test is
        # about the hold decision, not the state payload, so the payload is out.
        addon._push_state = lambda: None

        f = tflow.tflow(resp=True)
        f.intercepted = True
        addon.stop_reply.add(f.id)
        addon._maybe_pause(f, "response")
        if f.id not in addon.paused:
            notes.append("an armed reply was not held")
        if f.id in addon.stop_reply:
            notes.append("the arm survived its own reply -- it is not one-shot")

        # Not armed, global toggle off: the reply must sail through.
        addon.paused.clear()
        g = tflow.tflow(resp=True)
        g.intercepted = True
        addon._maybe_pause(g, "response")
        if g.id in addon.paused:
            notes.append("an unarmed reply was held with the global toggle off")
    check("stopping one reply holds exactly that reply, once", not notes,
          "; ".join(notes) or "armed reply held, arm consumed, unarmed reply passed")


class _Collect:
    """A bridge that records what the addon pushed, with one client listening."""

    def __init__(self):
        self.clients = {"x"}
        self.sent = []

    def push(self, type_, **payload):
        self.sent.append({"type": type_, **payload})


async def units_findings_get() -> None:
    """A flow's summary names the codes new on it, not what each is about -- which
    cookie, which parameter. `findings.get` answers with every finding of the
    capture once, its subject, and the flow it was first seen on, so a script can
    write a report without re-deriving the rules from headers."""
    import bridge as B
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    def answered(host, set_cookie):
        f = tflow.tflow(resp=True)
        f.request.scheme = "https"
        f.request.host = host
        f.request.headers.clear()
        f.response.headers.clear()
        # Quiet every header rule, so the cookie is the only thing at fault.
        f.response.headers["strict-transport-security"] = "max-age=1"
        f.response.headers["x-content-type-options"] = "nosniff"
        f.response.headers["content-type"] = "application/json"
        f.response.headers["set-cookie"] = set_cookie
        return f

    async def listed(addon):
        addon.bridge.sent.clear()
        await addon._on_message({"type": "findings.get"})
        return [m.get("items") for m in addon.bridge.sent if m["type"] == "findings"]

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = _Collect()
        addon._push_state = lambda: None
        first = answered("a.test", "sid=x; Secure; SameSite=Lax")
        again = answered("a.test", "sid=y; Secure; SameSite=Lax")   # the same finding
        other = answered("a.test", "cart=1; Secure; HttpOnly")
        for f in (first, again, other):
            addon.response(f)
        want = [{"code": "cookie-no-httponly", "key": "a.test:sid", "id": first.id},
                {"code": "cookie-no-samesite", "key": "a.test:cart", "id": other.id}]
        got = await listed(addon)
        if got != [want]:
            notes.append(f"listed {got}")
        # The findings describe the capture, so they go with it.
        await addon._on_message({"type": "clear"})
        got = await listed(addon)
        if got != [[]]:
            notes.append(f"after clear: {got}")
        addon.store.close()
    # An answer to one client's question, like `results` and `frames`.
    if "findings" not in B.REPLIES:
        notes.append("the answer is broadcast to every client")
    check("findings.get lists each finding once, with its subject and first flow",
          not notes, "; ".join(notes) or "two findings on three flows, none after clear")


async def units_findings_unanswered() -> None:
    """A request that was refused, timed out or dropped still said something: a
    token in its URL, credentials over plain http. The checks ran only from the
    response hook, so a flow that never got an answer was never looked at."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = _Collect()
        addon._push_state = lambda: None
        dead = tflow.tflow(err=True)          # an error, and no response
        dead.request.scheme = "https"
        dead.request.host = "a.test"
        dead.request.path = "/cb?access_token=abc"
        addon.error(dead)
        if I.summary(dead)["findings"] != ["secret-in-url"]:
            notes.append(f"unanswered flow tagged {I.summary(dead)['findings']}")
        pushed = [m.get("findings") for m in addon.bridge.sent
                  if m["type"] == "flow" and m["id"] == dead.id]
        if pushed != [["secret-in-url"]]:
            notes.append(f"pushed {pushed}")
        addon.bridge.sent.clear()
        await addon._on_message({"type": "findings.get"})
        items = [m["items"] for m in addon.bridge.sent if m["type"] == "findings"]
        if items != [[{"code": "secret-in-url", "key": "a.test:access_token", "id": dead.id}]]:
            notes.append(f"listed {items}")

        # Answered, then failed -- the client hung up mid-body. The error hook then
        # runs on a flow the response hook already read: its findings stay as they were.
        both = tflow.tflow(resp=True, err=True)
        both.request.scheme = "https"
        both.request.host = "b.test"
        both.response.headers.clear()
        both.response.headers["content-type"] = "application/json"
        both.response.headers["x-content-type-options"] = "nosniff"
        addon.response(both)
        before = list(both.metadata.get("findings") or [])
        addon.error(both)
        if before != ["missing-hsts"] or both.metadata.get("findings") != before:
            notes.append(f"answered then failed: {before} -> {both.metadata.get('findings')}")
        addon.store.close()
    check("a request nobody answered still gets its findings", not notes,
          "; ".join(notes) or "tagged, pushed and listed; an answered flow keeps its own")


async def units_missing_flow() -> None:
    """A command about a flow the store no longer holds used to get no answer at
    all: the pane sat on "Loading…" and a script waited out its own timeout. The
    table can list a row the store has since evicted, so at the cap this is the
    ordinary case, not an exotic one."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = _Collect()

        async def asked(**msg):
            addon.bridge.sent.clear()
            await addon._on_message(msg)
            return list(addon.bridge.sent)

        for msg in ({"type": "body.get", "id": "nope", "which": "request"},
                    {"type": "frames.get", "id": "nope"},
                    {"type": "export", "id": "nope", "format": "curl"}):
            got = await asked(**msg)
            if [(m["type"], m.get("id"), m.get("gone")) for m in got] != [("error", "nope", True)]:
                notes.append(f"{msg['type']} on a missing flow pushed {got}")

        kept = tflow.tflow(resp=True)       # stored, and not a socket
        addon._remember(kept)
        got = await asked(type="frames.get", id=kept.id)
        if got != [{"type": "frames", "id": kept.id, "frames": []}]:
            notes.append(f"frames.get on a flow without frames pushed {got}")
        got = await asked(type="body.get", id=kept.id, which="request")
        if [m["type"] for m in got] != ["body"] or not got[0]["detail"]:
            notes.append(f"body.get on a stored flow pushed {[m['type'] for m in got]}")
        addon.store.close()
    check("a command about a flow the store has dropped gets an answer", not notes,
          "; ".join(notes)
          or "body.get, frames.get and export say it is gone; no frames is an empty list")


def units_gone_row() -> None:
    """The other half of units_missing_flow: when the server says a flow is gone,
    the UI drops it -- the row, its pane, its place in the search results -- rather
    than keeping a ghost that answers every click with "Loading…". An error that
    merely names a flow (a rejected edit) must not cost that flow its row."""
    harness = r"""
      import { readFileSync } from "node:fs";
      const src = readFileSync("ui/transport.js", "utf8");
      const i = src.indexOf("function handle(");
      if (i < 0) throw new Error("missing handle");
      let depth = 0, end = -1;
      for (let k = src.indexOf("{", i); k < src.length; k++) {
        if (src[k] === "{") depth++;
        else if (src[k] === "}" && --depth === 0) { end = k + 1; break; }
      }
      const forgotten = [], notes = [];
      const searchFlows = new Map([["a", {}], ["b", {}]]);
      const handle = new Function("forget", "searchFlows", "note", "$",
        src.slice(i, end) + "; return handle;")(
        (id) => forgotten.push(id), searchFlows, (m) => notes.push(m),
        () => ({ classList: { add() {} } }));
      handle({ type: "error", message: "that flow is no longer in the store", id: "a", gone: true });
      handle({ type: "error", message: "edit rejected: line 2 is not a header", id: "b" });
      console.log(JSON.stringify({ forgotten, left: [...searchFlows.keys()], notes: notes.length }));
    """
    out = subprocess.run(["node", "--input-type=module", "-e", harness], cwd=ROOT,
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        return check("the UI drops a row the store no longer holds", False,
                     f"node failed: {out.stderr.strip()[:200]}")
    got = json.loads(out.stdout)
    ok = got == {"forgotten": ["a"], "left": ["b"], "notes": 2}
    check("the UI drops a row the store no longer holds", ok,
          "gone: forgotten and out of the search results; a rejected edit keeps its flow"
          if ok else str(got))


def units_google_signin() -> None:
    """`accounts.google.com` serves "Sign in with Google", which is the application
    under test whenever an app offers it. The whole host was on the noise list, so
    with Hide noise on -- the default -- that flow was neither stored nor stoppable.
    Chrome's own traffic to the host is one poll per launch (measured on an idle
    about:blank with the launcher's flags), and only that stays hidden."""
    import interceptor as I
    from mitmproxy import flowfilter
    from mitmproxy.test import taddons, tflow

    def mk(url, method):
        f = tflow.tflow()
        f.request.url = url
        f.request.method = method
        f.request.headers["Host"] = f.request.host
        return f

    poll = ("https://accounts.google.com/ListAccounts"
            "?gpsia=1&source=ChromiumBrowser&json=standard&laf=b64bin")
    cases = {   # url -> is it noise?
        "https://accounts.google.com/o/oauth2/v2/auth?client_id=x&redirect_uri=y": False,
        "https://accounts.google.com/v3/signin/identifier?continue=z": False,
        "https://accounts.google.com/ListAccounts?source=ogb": False,   # Google's own pages
        "https://accounts-google.com/ListAccounts?source=ChromiumBrowser": False,  # a lookalike
        poll: True,
        "https://clients2.google.com/time/1/current": True,
        "https://fonts.gstatic.com/s/x.woff2": True,
    }
    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=True)
        stops = flowfilter.parse(addon._compose())      # what Intercept would hold
        for url, want_noise in cases.items():
            f = mk(url, "POST" if url == poll else "GET")
            if addon._is_noise(f) is not want_noise:
                notes.append(f"{'shown' if want_noise else 'hidden'}: {url}")
            if bool(stops(f)) is want_noise:
                notes.append(f"{'stoppable' if want_noise else 'not stoppable'}: {url}")
        addon.store.close()
    check("Google sign-in is captured; only Chrome's own account poll is noise", not notes,
          "; ".join(notes) or f"{len(cases)} URLs: sign-in shown and stoppable, the poll hidden")


async def units_clear_keeps_held() -> None:
    """Clear empties the table. A flow still held is still waiting on a decision,
    so it cannot go with the table: wiping it from the store left a queue entry
    pointing at a row the table could not show."""
    import interceptor as I
    from mitmproxy.addons import modifybody, modifyheaders
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    with taddons.context(addon, modifybody.ModifyBody(), modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = _Collect()
        held = tflow.tflow()            # no response: in flight
        held.intercept()
        addon.paused[held.id] = ("request", held)
        addon._remember(held)
        done = tflow.tflow(resp=True)
        addon._remember(done)
        await addon._on_message({"type": "clear"})
        kinds = [m["type"] for m in addon.bridge.sent]
        ok = (held.id in addon.store and done.id not in addon.store
              and held.id in addon.paused
              and "flow.paused" in kinds and kinds.index("cleared") < kinds.index("flow.paused"))
        addon.store.close()
    check("Clear keeps the flows still held and re-sends their holds", ok,
          f"held kept: {held.id in addon.store}, finished gone: {done.id not in addon.store}, "
          f"pushes: {kinds}")


async def units_fault_loaded() -> None:
    """Opening a session replays every flow through the request hook, but those
    flows are history: a fault armed now must not rewrite what was captured then.
    mitmproxy's own modify_body skips non-live flows for the same reason."""
    import faults as F
    import interceptor as I
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.faults = F.parse_all([{"url": "", "status": 503}])
        f = tflow.tflow(resp=True)
        f.live = False                       # what a flow read from a .mitm file is
        await addon.request(f)
        addon.store.close()
    check("a fault rule never rewrites a flow loaded from a session",
          f.response.status_code == 200 and not f.metadata.get("faulted"),
          f"loaded 200 came back {f.response.status_code}, "
          f"faulted={f.metadata.get('faulted')!r}")


def units_ws_finalised() -> None:
    """A socket that closes is a finished flow: written to disk, released from RAM,
    summarised as closed. Otherwise every closed socket keeps its frames in memory
    for the life of the process and reloads into the UI as still open."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow
    from mitmproxy.websocket import WebSocketMessage

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)
        ws = tflow.twebsocketflow()
        ws.websocket.timestamp_end = None
        ws.websocket.messages = []
        addon.response(ws)
        addon.websocket_start(ws)
        for i in range(3):
            ws.websocket.messages.append(WebSocketMessage(1, True, b"frame%d" % i))
            addon.websocket_message(ws)
        ws.websocket.timestamp_end = time.time()
        addon.websocket_end(ws)
        addon.store.flush()
        if ws.id in addon.store._live:
            notes.append("closed socket still held in RAM by reference")
        snap = next((s for s in addon.store.summaries() if s["id"] == ws.id), {})
        if snap.get("ws_open") is not False:
            notes.append(f"stored summary says ws_open={snap.get('ws_open')!r}")
        addon.store._cache.clear()
        back = addon.store.get(ws.id)
        if back is None or len(back.websocket.messages) != 3:
            notes.append("frames did not come back from disk")
        addon.store.close()
    check("a WebSocket that closes is stored, released and summarised as closed",
          not notes, "; ".join(notes) or "on disk with 3 frames, out of RAM, ws_open=False")


def units_remember_cost() -> None:
    """Storing one flow must not walk the whole store. Once any socket had been
    seen it did, twice a call: 9ms per flow at 100k stored, on the proxy's loop."""
    import interceptor as I
    from mitmproxy.test import taddons, tflow
    from store import FlowStore

    addon = I.Interceptor()
    notes = []
    walks = 0
    real_iter = FlowStore.__iter__

    def counting_iter(self):
        nonlocal walks
        walks += 1
        return real_iter(self)

    with taddons.context(addon) as tctx:
        tctx.configure(addon, hide_noise=False)
        ws = tflow.twebsocketflow()
        ws.websocket.timestamp_end = None
        addon._remember(ws)                  # a socket with frames: it has a cursor
        if ws.id not in addon.ws_seen:
            notes.append("setup: the socket got no frame cursor")
        FlowStore.__iter__ = counting_iter
        try:
            for _ in range(5):
                addon._remember(tflow.tflow(resp=True))
        finally:
            FlowStore.__iter__ = real_iter
        if walks:
            notes.append(f"{walks} walks of the whole store for 5 flows that evicted nothing")
        # ...but an evicted socket must still lose its cursor.
        tctx.options.store_bytes = 1
        addon._remember(tflow.tflow(resp=True))
        if ws.id in addon.ws_seen:
            notes.append("an evicted socket kept its frame cursor")
        addon.store.close()
    check("storing a flow does not walk the whole store", not notes,
          "; ".join(notes) or "0 store walks for 5 flows; eviction still drops cursors")


def units_passthrough() -> None:
    """The TLS pass-through list: a connection is tunnelled (never decrypted) when
    its SNI or its address matches, and a bad pattern is refused at configure."""
    import interceptor as I
    from mitmproxy import exceptions
    from mitmproxy.test import taddons

    addon = I.Interceptor()
    notes = []
    with taddons.context(addon) as tctx:
        tctx.configure(addon, passthrough_hosts=[r"^pinned\.example:443$"])
        if not addon._passthrough("pinned.example", ("1.2.3.4", 443)):
            notes.append("did not match on SNI")
        if addon._passthrough("other.example", ("1.2.3.4", 443)):
            notes.append("matched a host it should not")
        if not addon._passthrough(None, ("pinned.example", 443)):
            notes.append("did not fall back to the address when there is no SNI")
        tctx.configure(addon, passthrough_hosts=[])
        if addon._passthrough("pinned.example", ("1.2.3.4", 443)):
            notes.append("an empty list still matched")
        try:
            tctx.configure(addon, passthrough_hosts=["("])
            notes.append("a bad regex was accepted")
        except exceptions.OptionsError:
            pass
    check("the TLS pass-through list matches SNI or address and rejects a bad pattern",
          not notes, "; ".join(notes) or "SNI, address fallback, empty and bad-regex all correct")


async def units_host_predicate() -> None:
    """Storing and holding must agree on what is on the Hosts list. Quoting the
    patterns into a `~d` filter stripped their backslashes and matched the host
    where storage matches host:port: `api\\d+` hosts were shown but never held,
    and a `$`-anchored pattern held flows the table never showed -- a socket's
    frame that way was never released at all."""
    import interceptor as I
    from mitmproxy.addons import intercept, modifybody, modifyheaders
    from mitmproxy.test import taddons, tflow

    addon = I.Interceptor()
    ic = intercept.Intercept()
    notes = []
    with taddons.context(ic, addon, modifybody.ModifyBody(),
                         modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        addon.bridge = _Collect()
        for pattern, host, want in ((r"api\d+\.example\.com", "api12.example.com", True),
                                    (r"^app\.example\.com$", "app.example.com", False)):
            addon._set_hosts([pattern])
            addon._set_mode("intercept", "")
            f = tflow.tflow()
            f.request.host, f.request.port = host, 80
            f.request.headers["Host"] = host
            ic.request(f)                    # mitmproxy's Intercept decides first, as live
            await addon.request(f)
            held, shown = f.id in addon.paused, f.id in addon.store
            if held != want:
                notes.append(f"{pattern}: held={held}, want {want}")
            if held and not shown:
                notes.append(f"{pattern}: held but never shown")
            if not held and f.intercepted:
                notes.append(f"{pattern}: left intercepted with nothing holding it")
            addon._set_mode("capture", "")
        # A frame on an off-list socket must be released, not left waiting.
        addon._set_hosts([r"^app\.example\.com$"])
        addon._set_mode("intercept", "")
        ws = tflow.twebsocketflow()
        ws.request.host, ws.request.port = "app.example.com", 80
        ic.websocket_message(ws)
        addon.websocket_message(ws)
        if ws.intercepted:
            notes.append("a frame on an off-list socket was left intercepted")
        # Nothing here shows or releases a raw TCP or UDP message, so Intercept
        # must never catch one -- with or without a list.
        for t in (tflow.ttcpflow(), tflow.tudpflow()):
            (ic.tcp_message if t.type == "tcp" else ic.udp_message)(t)
            if t.intercepted:
                notes.append(f"a {t.type} message was intercepted, and nothing releases it")
        addon._set_mode("capture", "")
        addon.store.close()
    check("the Hosts list decides storing and holding with one predicate", not notes,
          "; ".join(notes) or "\\d pattern shown and held; off-list flow and frame "
                              "released; tcp/udp never caught")


BRIDGE_PORT = _port("IC_TEST_BRIDGE_PORT", 18083)


async def units_reply_routing() -> None:
    """A command's reply goes to the client that sent it. One shared outbox sent
    an agent's snapshot to the human's tab, where it wipes unsent edits, and the
    agent's export into the human's clipboard."""
    import interceptor as I
    from bridge import Bridge
    from mitmproxy.addons import export, intercept, modifybody, modifyheaders
    from mitmproxy.test import taddons, tflow

    if not port_free(BRIDGE_PORT):
        return check("a command's reply reaches only the client that sent it", None,
                     f"port {BRIDGE_PORT} busy (set IC_TEST_BRIDGE_PORT)")
    addon = I.Interceptor()
    notes = []
    replies = {"snapshot", "export", "error"}
    with taddons.context(addon, intercept.Intercept(), export.Export(),
                         modifybody.ModifyBody(), modifyheaders.ModifyHeaders()) as tctx:
        tctx.configure(addon, hide_noise=False)
        b = Bridge("127.0.0.1", BRIDGE_PORT, ROOT / "ui",
                   addon._on_message, addon._on_ui_gone)
        addon.bridge = b
        await b.start()
        try:
            f = tflow.tflow(resp=True)
            addon.store.put(f, 10, I.summary(f), 10**9)
            url = f"ws://127.0.0.1:{BRIDGE_PORT}/ws?token={b.token}"
            hdr = {"Origin": b.origin}
            async with websockets.connect(url, additional_headers=hdr) as human, \
                       websockets.connect(url, additional_headers=hdr) as agent:
                for msg in ({"type": "hello"},
                            {"type": "export", "id": f.id, "format": "curl"},
                            {"type": "mode.set", "mode": "intercept", "scope": "|~u /api/"}):
                    await agent.send(json.dumps(msg))

                async def drain(conn):
                    got = set()
                    try:
                        while True:
                            frame = await asyncio.wait_for(conn.recv(), 0.6)
                            got |= {m["type"] for m in json.loads(frame)}
                    except asyncio.TimeoutError:
                        return got

                h, a = await asyncio.gather(drain(human), drain(agent))
                if h & replies:
                    notes.append(f"the other client got {sorted(h & replies)}")
                if replies - a:
                    notes.append(f"the sender never got {sorted(replies - a)}")
                if "state" not in h:
                    notes.append("shared state stopped reaching the other client")
        finally:
            await b.stop()
            addon.store.close()
    check("a command's reply reaches only the client that sent it", not notes,
          "; ".join(notes) or "snapshot, export and error to the sender; state to both")


def units_row_sync() -> None:
    """The table must never detach a row that stays on screen. Replacing the whole
    tbody every tick lost 11 of 20 real clicks at ~5 req/s: a row removed between
    mousedown and mouseup never receives its click."""
    harness = r"""
      import { readFileSync } from "node:fs";
      const src = readFileSync("ui/table.js", "utf8");
      const grab = (name) => {
        const i = src.indexOf(`function ${name}(`);
        if (i < 0) throw new Error(`missing ${name}`);
        let depth = 0, j = src.indexOf("{", i);
        for (let k = j; k < src.length; k++) {
          if (src[k] === "{") depth++;
          else if (src[k] === "}" && --depth === 0) return src.slice(i, k + 1);
        }
        throw new Error(`unbalanced ${name}`);
      };
      const { syncRows } = new Function(grab("syncRows") + "; return { syncRows };")();
      // Just enough of a DOM parent for syncRows, recording every detach.
      function parent(ids) {
        const p = { kids: [], detached: [] };
        Object.defineProperty(p, "children", { get: () => p.kids });
        p.make = (id) => ({ id, parent: null, remove() {
          const i = p.kids.indexOf(this);
          if (i >= 0) { p.kids.splice(i, 1); p.detached.push(this.id); }
          this.parent = null;
        } });
        p.insertBefore = (n, ref) => {
          if (n.parent) n.remove();
          const i = ref ? p.kids.indexOf(ref) : -1;
          p.kids.splice(i < 0 ? p.kids.length : i, 0, n);
          n.parent = p;
        };
        for (const id of ids) p.insertBefore(p.make(id), null);
        p.detached = [];
        return p;
      }
      console.log(JSON.stringify(JSON.parse(process.env.CASES).map(([have, want]) => {
        const p = parent(have);
        const byId = new Map(p.kids.map((n) => [n.id, n]));
        syncRows(p, want.map((id) => byId.get(id) ?? p.make(id)));
        return { order: p.kids.map((n) => n.id), detached: p.detached };
      })));
    """
    cases = [
        (["a", "b", "c"], ["n", "a", "b", "c"]),  # a new flow arrives: the usual tick
        (["a", "b", "c"], ["a", "b", "c"]),       # nothing changed
        (["a", "b", "c"], ["a", "c"]),            # a row leaves from the middle
        (["a", "b", "c"], ["c", "a"]),            # a reorder may move rows, must end right
        ([], ["x", "y"]),
    ]
    want_detached = [[], [], ["b"], None, []]     # None: moves allowed
    out = subprocess.run(["node", "--input-type=module", "-e", harness], cwd=ROOT,
                         capture_output=True, text=True, timeout=60,
                         env={**os.environ, "CASES": json.dumps(cases)})
    if out.returncode != 0:
        return check("the flow table never detaches a row that stays", False,
                     f"node failed: {out.stderr.strip()[:160]}")
    got = json.loads(out.stdout)
    bad = []
    for (have, want), g, det in zip(cases, got, want_detached):
        if g["order"] != want:
            bad.append(f"{have}->{want} gave {g['order']}")
        if det is not None and g["detached"] != det:
            bad.append(f"{have}->{want} detached {g['detached']}")
    check("the flow table never detaches a row that stays", not bad,
          "; ".join(bad) or f"{len(cases)} cases: prepend and no-op detach nothing")


async def units_har_import() -> None:
    """A HAR exported here (or from devtools) opens as a session: the suffix is
    accepted, traversal is still refused, and FlowReader round-trips the flow."""
    import tempfile
    import interceptor as I
    from mitmproxy import io as mitm_io
    from mitmproxy.addons import savehar
    from mitmproxy.test import taddons, tflow
    from exporters import write_har

    addon = I.Interceptor()
    notes = []
    saved = I.SESSIONS
    with tempfile.TemporaryDirectory() as tmp, taddons.context(addon, savehar.SaveHar()):
        d = Path(tmp)
        f = tflow.tflow(resp=True)
        f.request.path = "/api/x"
        name, _ = await write_har([f], d, I._open_private)
        I.SESSIONS = d
        try:
            if addon._session_path(name) is None:
                notes.append(f".har name {name!r} was rejected by _session_path")
            if addon._session_path("../escape.har") is not None:
                notes.append("a traversal .har path was accepted")
            with (d / name).open("rb") as fh:
                flows = list(mitm_io.FlowReader(fh).stream())
            paths = [getattr(fl, "request", None) and fl.request.path for fl in flows]
            if "/api/x" not in paths:
                notes.append(f"HAR did not round-trip the flow: {paths}")
        finally:
            I.SESSIONS = saved
    check("a HAR file opens as a session", not notes,
          "; ".join(notes) or "suffix accepted, traversal refused, flow round-tripped")


async def units_har_stream() -> None:
    """HAR export has to stream. It built the whole store into one list, one dict
    and one JSON string -- several GB at the default 2GB cap -- while the proxy's
    loop waited."""
    import gc
    import inspect
    import tempfile
    import weakref

    import interceptor as I
    from exporters import write_har
    from mitmproxy.addons import savehar
    from mitmproxy.test import taddons, tflow

    alive = weakref.WeakSet()
    peak = 0

    def flows(n):
        nonlocal peak
        for i in range(n):
            if i % 50 == 0:
                gc.collect()  # test flows sit in reference cycles: count what is held
                peak = max(peak, len(alive))
            f = tflow.tflow(resp=True)
            f.request.path = f"/item/{i}"
            alive.add(f)
            yield f

    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0)

    notes = []
    with taddons.context(savehar.SaveHar()), tempfile.TemporaryDirectory() as d:
        t = asyncio.create_task(ticker())
        try:
            res = write_har(flows(300), Path(d), I._open_private)
            name, _size = await res if inspect.isawaitable(res) else res
        finally:
            t.cancel()
        try:
            entries = json.loads((Path(d) / name).read_text())["log"]["entries"]
        except Exception as e:
            entries = []
            notes.append(f"not a valid HAR: {e}")
        if len(entries) != 300 or not entries[-1]["request"]["url"].endswith("/item/299"):
            notes.append(f"{len(entries)} entries written, want 300 in order")
        if peak > 2:
            notes.append(f"{peak} flows alive at once -- the export holds the capture")
        if ticks < 2:
            notes.append("the event loop never ran during the export")
    check("HAR export streams one flow at a time and keeps the proxy responsive",
          not notes, "; ".join(notes) or f"300 entries, peak {peak} flow(s) alive, "
                                         f"loop ran {ticks} times meanwhile")


def cleanup_saved_session() -> None:
    """The suite writes a real file into the user's sessions/ folder to prove the
    save path. Leaving it there would clutter the picker a little more every run."""
    if not SAVED_NAME:
        return
    path = ROOT / "sessions" / SAVED_NAME
    path.unlink(missing_ok=True)
    sessions = ROOT / "sessions"
    if sessions.is_dir() and not any(sessions.iterdir()):
        # It did not exist before the first save, so do not leave it behind either.
        sessions.rmdir()


async def main() -> int:
    units()
    guard_refuses()
    units_chain_flag()
    units_rule_builder()
    units_row_filter()
    units_host_pattern()
    units_csp_safe_markup()
    units_row_sync()
    units_pretty_body()
    units_ws_classification()
    units_flow_store()
    units_ws_finalised()
    units_remember_cost()
    units_host_uniform()
    units_host_scope()
    units_passthrough()
    await units_host_predicate()
    units_scope_atoms()
    units_scope_chips()
    units_google_signin()
    units_repeat_burst()
    units_payloads()
    await units_replay_label()
    await units_replay_deadline()
    units_faults_option()
    await units_faults()
    await units_fault_loaded()
    units_findings()
    units_cookie_flags()
    await units_findings_get()
    await units_findings_unanswered()
    await units_map_local()
    units_search()
    units_decoder()
    units_tls_detail()
    units_contentview()
    units_export()
    units_stop_reply()
    await units_diff()
    units_edited_tag()
    await units_annotations()
    await units_clear_keeps_held()
    await units_missing_flow()
    units_gone_row()
    await units_reply_routing()
    await units_har_stream()
    await units_har_import()
    await integration()
    await restart_and_load()
    await faults_persist()
    cleanup_saved_session()
    print()
    width = max(len(n) for n, _, _ in RESULTS)
    for name, ok, detail in RESULTS:
        label = "SKIP" if ok is None else "PASS" if ok else "FAIL"
        print(f"  {label}  {name.ljust(width)}  {detail}")
    failed = [n for n, ok, _ in RESULTS if ok is False]
    skipped = [n for n, ok, _ in RESULTS if ok is None]
    tail = f", {len(skipped)} skipped" if skipped else ""
    print(f"\n  {len(RESULTS) - len(failed) - len(skipped)}/{len(RESULTS)} passed{tail}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
