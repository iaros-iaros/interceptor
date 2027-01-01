# Driving Interceptor from an agent

Everything the UI can do, an agent can do. There is no privileged path: the browser
UI is a WebSocket client like any other, and the commands below are the whole
surface. This document is that surface, written for a program rather than a person.

Every command and payload here was exercised against a running instance — see
[Verifying](#verifying) at the end.

---

## Start it headless

```bash
IC_OPEN_UI=false interceptor
```

Proxy on `127.0.0.1:8080`, control server on `127.0.0.1:9000`, no browser. To run
alongside an instance a human is using, move all three ports:

```bash
IC_OPEN_UI=false IC_LISTEN_PORT=8899 IC_UI_PORT=9099 IC_URL_FILE=.ui-url-agent interceptor
```

Point the client under test at `http://127.0.0.1:8080` and trust
`~/.mitmproxy/mitmproxy-ca-cert.pem`. Two client-side traps that are not this tool's
doing: HTTP/3 bypasses a proxy entirely (disable QUIC), and every HTTP client silently
bypasses proxies for `localhost` (curl needs `--noproxy ""`).

## Connect

The URL and its token are written to `.ui-url` (mode `0600`) in the project directory:

```
http://127.0.0.1:9000/#token=gvcZjKCm35EOlXEApY0ej0jKy3B1n_mU
```

Split on `/#token=`, and connect to `ws://<host:port>/ws?token=<token>`.

**You must send an `Origin` header equal to the UI's own origin.** This is not
optional and it is the single most common reason an agent client fails to start:

| `Origin` sent | Result |
|---|---|
| *(none)* | `403` |
| `http://127.0.0.1:9000` | connected |
| anything else | `403` |

```python
import json, websockets

url = open(".ui-url").read().strip()
origin, _, token = url.partition("/#token=")
ws = await websockets.connect(
    origin.replace("http://", "ws://") + f"/ws?token={token}",
    additional_headers={"Origin": origin},
    max_size=20 * 1024 * 1024,          # see Size limits
)
await ws.send(json.dumps({"type": "hello"}))
```

Both gates exist because any page the user visits can open a WebSocket to loopback —
WebSockets are not subject to CORS — and this socket carries decrypted traffic with
cookies and bearer tokens in it. Treat the token as a credential: it is one.

---

## Five things that will bite you

Read these before writing a client. Each one has cost someone an hour.

### 1. Messages arrive batched, as JSON arrays

Every frame is a JSON **array** of messages, flushed on a 50 ms tick. One `recv()` can
carry the reply to your command plus twenty unrelated flow events. A client that reads
one message per `recv()` silently drops the rest.

Buffer the batch, then scan the buffer:

```python
class Client:
    def __init__(self, ws): self.ws, self.pending = ws, []

    async def send(self, **msg):
        # `state` is also pushed on a timer -- see #2
        self.pending = [m for m in self.pending if m["type"] != "state"]
        await self.ws.send(json.dumps(msg))

    async def until(self, kind, timeout=15):
        while True:
            for i, m in enumerate(self.pending):
                if m["type"] == kind:
                    del self.pending[i]
                    return m
            self.pending += json.loads(await asyncio.wait_for(self.ws.recv(), timeout))
```

### 2. There are no correlation IDs, and `state` is also pushed on a timer

Nothing echoes back a request id. You match replies by `type`, and for flow-specific
replies by the `id` field inside them. Replies come to you alone, but `state` goes to
every client — see [who receives what](#messages-from-the-server).

`state` is the trap: it is pushed after most commands **and** once a second whenever
traffic is flowing. "The next `state` I see" is not "the reply to my command" — it may
be a stale one that was already in flight. Discarding buffered `state` messages before
sending, as the snippet above does, narrows that window but does not close it: a timer
push can still land between your send and the server handling it.

So **confirm by content, not by arrival order**. After `mode.set`, keep reading until a
`state` actually carries the scope you asked for:

```python
await c.send(type="mode.set", mode="intercept", scope="~websocket")
while (st := await c.until("state"))["scope"] != "~websocket":
    pass
```

The same goes for `rules_body`, `faults` and `allow_hosts` — check the field, not the
message. An `error` arriving instead means the command was rejected and nothing changed.

### 3. Disconnecting force-forwards every held flow

When the last client drops, every paused flow is released unedited and counted as
auto-forwarded. This is a deliberate safety valve — a closed browser tab must never
wedge traffic forever — but it means **an agent must hold one socket open for the whole
session**. A connect / command / disconnect pattern loses every pause, and while nothing
is connected, Intercept holds nothing at all: flows sail through and are counted in
`auto_forwarded`.

### 4. Server-side settings outlive your connection

`rules.set`, `faults.set`, `hosts.set`, `mode.set` and `opt.set` live on the server.
They survive your disconnect and apply to whatever connects next — including the human's
browser. An agent that sets a 503 fault and crashes leaves that fault armed. Several of
them (`modify_body`, `modify_headers`, `map_local`, `allow_hosts`, `passthrough_hosts`,
`faults`, `anticache`, `intercept_responses`) are mitmproxy options, so a value in
`~/.mitmproxy/config.yaml` is armed at startup before any client connects.

Reset what you set, in a `finally`:

```python
await c.send(type="faults.set", faults=[])
await c.send(type="rules.set", body=[], headers=[])
await c.send(type="hosts.set", hosts=[])
await c.send(type="mode.set", mode="capture", scope="")
```

### 5. A rejected edit keeps the flow held

If `resume` carries a `raw` that will not parse, you get an `error` and **the flow stays
paused** — deliberately, so a typo never loses a hand-crafted payload. Your client must
handle that: fix and resend, or resume without `raw`. Ignoring the error leaves the
client under test hanging.

```
error  {"message": "edit rejected: line 2 is not a header: 'nope'", "id": "..."}
```

---

## Commands

Every message is `{"type": ..., ...}`. Unknown types are logged and ignored — they do
not close the connection.

### Session

| Command | Payload | Effect |
|---|---|---|
| `hello` | — | Server replies `snapshot` (to you) + `state`. Send it first, and again any time you want a fresh snapshot. |
| `clear` | — | Wipe the store. Replies `cleared` + `state`. Also resets the noise and auto-forward counters. Flows still held are kept, and their `flow.paused` is re-sent after `cleared`. |

### Mode and scope

| Command | Payload | Effect |
|---|---|---|
| `mode.set` | `mode`: `"capture"` \| `"intercept"`, `scope`: filter string | `capture` records only. `intercept` also *pauses* flows matching `scope`. |

`scope` is a [mitmproxy flow filter](https://docs.mitmproxy.org/stable/concepts-filters/):
`~u /api/`, `~d example.com & ~m POST`, `~m POST & ~u /checkout`. An empty scope in
intercept mode stops everything. Argument-less filters work too — `~websocket` for every
frame, `~q` for every request, `~s` for every response.

A bad filter is rejected with an `error` and the previous scope is kept — the mode never
changes to something you did not ask for. Note that a rejection pushes **no `state`**, so
a client that blocks waiting for one will sit until its timeout: treat `error` as a
possible reply to `mode.set`, not just as background noise.

### Intercept: holding, editing, forwarding

When a flow is held you receive `flow.paused`. Release it with `resume`:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | The flow id, from `flow.paused`. Required. |
| `raw` | string | Edited message text. Omit to forward unchanged. |
| `drop` | bool | Kill the flow instead of forwarding. Ignores `raw`. |
| `stop_reply` | bool | Request only: also hold *this flow's* response when it comes back. Self-disarming. |
| `seq` | int | WebSocket only: which frame. Take it from `frame.seq`. |

`resume.all` releases everything held; add `drop: true` to kill instead.

`stop_reply` is how you catch one response without stopping every flow twice. The
alternative — `opt.set` with `intercept_responses: true` — holds *every* matching
response, which doubles your loop's work.

### The `raw` edit format

`detail.raw` is the whole message as one editable blob, Burp-style, and what you send
back in `resume`/`replay` must be the same shape:

```
POST /pay HTTP/1.1
Host: api.example.com
Content-Type: application/json

{"amount":100}
```

Start line, headers, **one blank line**, body. Responses use `HTTP/1.1 200 OK` as the
start line. Rules:

- The **body is written back exactly as you send it**, byte for byte. Only the header
  block is newline-normalised, so a multipart body's CRLFs survive.
- The separator is whichever of `\r\n\r\n` or `\n\n` comes first.
- `Content-Encoding` is stripped from `raw` on the way out, because the body you are
  shown is already decoded. Do not add it back.
- `Content-Length` is recomputed from the body you send. **Do not hand-edit it** — the
  header block is applied before the body, so your value is overwritten anyway, and
  editing it is how you desync it.
- **An absolute URL in the request line retargets the flow.** `POST /pay HTTP/1.1` edits
  the path; `POST https://other.example.com/pay HTTP/1.1` sends the request to a
  different host and port entirely. Useful, and easy to do by accident.
- A line that is not `name: value` is a hard error, and the flow stays held.
- `detail.raw` is `null` when the message is not safely round-trippable: streamed, over
  5 MB, or bytes that contradict a declared text encoding. Check for `null` — do not
  send an edit you did not receive a `raw` for.

`detail.body_crlf` tells you the body contains CRLFs. Editing headers is always safe;
rewriting such a body by hand risks corrupting it.

One heuristic to know about, because it silently discards an edit: if the body you send
back differs from the one you were served **only** by CRLF→LF, the original bytes are
restored. It exists because an HTML textarea rewrites CRLF to LF on its own and would
otherwise destroy every multipart upload. It means an agent that normalises line endings
wholesale will find those edits reverted — send the body byte-exact, or change something
other than the line endings.

### Reading traffic

| Command | Payload | Reply |
|---|---|---|
| `body.get` | `id`, `which`: `"request"` \| `"response"` | `body` with a `detail` object |
| `frames.get` | `id` | `frames` — the full WebSocket frame history |
| `search` | `q` | `results` — flows whose URL, headers or bodies contain `q` |
| `export` | `id`, `format`: `curl` \| `httpie` \| `raw_request` \| `raw` | `export` with `text` |
| `diff` | `a`, `b` (flow ids), `which`: `"request"` \| `"response"` | `diff` with a unified-diff `text` |
| `findings.get` | — | `findings` with `items` — every passive finding of the capture, once, with its subject |

`snapshot` and `flow` pushes carry **summaries only**. Bodies never arrive unasked —
call `body.get` for the flow you care about. Held flows are the exception: `flow.paused`
already includes `detail`, so no round trip is needed to edit one.

**A flow can be gone by the time you ask.** The store evicts its oldest flows at the cap,
so an id from an old `snapshot` or `flow` push may no longer resolve. `body.get`,
`frames.get` and `export` then answer with an `error` carrying that `id` and
`gone: true` — wait for the reply **or** that `error`, never for the reply alone.
`frames.get` on a flow that has no frames answers `frames` with an empty list.

`search` is a substring scan over URL, headers and both bodies, capped at 2000 results.
It is the only way to ask "which response carried this token".

`diff` compares two flows and replies with a unified diff of the chosen side, built from
start line, headers and the prettified body — so a one-line JSON reply diffs field by
field. It is the Comparer: `status`/`resp_bytes` deltas in the summaries say *that* two
responses differ; this says *how*. A flow that is streamed or too large to render as text
is refused with an `error`.

`findings.get` lists what the passive checks have raised in this capture: one item per
distinct finding, oldest first, each `{"code", "key", "id"}`. A summary's `findings`
field carries the codes only, so this is how you learn *which* cookie or parameter is at
fault. `key` is that subject, and its shape follows the code:

| Codes | `key` |
|---|---|
| `missing-*`, `cors-*`, `basic-auth`, `plain-http-auth` | the host |
| `cookie-*` | `host:cookie-name` |
| `secret-in-url` | `host:parameter-name` |
| `server-version` | `host:header-name` |
| `directory-listing` | `host:path` |
| `jwt-alg-none` | the first 16 characters of the token (its header, never a signature) |

`id` is the flow the finding was first seen on; that flow may have been evicted since.
`clear` and `session.load` reset the list with the capture. A key names things, it never
carries a value — no cookie value, no parameter value.

### Rewrite rules — no pausing

Automatic rewrites, applied without holding anything. This is usually what an agent
wants: set rules, drive the app, read the results.

```json
{"type": "rules.set",
 "body":    ["/~u /api/pay/amount/AMT"],
 "headers": ["/~u /api/x-agent/1"]}
```

`rules.set` also takes an optional **`local`**: a list of map-local specs
`<sep><url-regex><sep><file-path>` (separator any character absent from both). A matching
request is answered from that file instead of the server. The file must exist or the whole
list is refused with an `error`. Omit `local` to leave the map-local rules unchanged; send
`[]` to clear them. `opt.set` takes **`anticache`** (bool) to strip conditional-request
headers. `state` reports `rules_local` and `anticache`.

Spec syntax is `<sep><flow-filter><sep><pattern><sep><replacement>`, where `<sep>` is
any character absent from the pattern (`/` above). Body patterns are **regexes**; header
patterns are **literal header names**. Both lists are replaced wholesale — send both
every time, and send `[]` to clear. An invalid spec is rejected with an `error` and
*none* of the rules are applied.

Rules cannot touch a streamed body, because a streamed body is never buffered.

### Fault injection — no pausing

Make matching requests slow, fail, or die.

```json
{"type": "faults.set",
 "faults": [{"url": "/checkout", "delay_ms": 5000, "status": 503, "body": "nope"},
            {"url": "/api/", "drop": true}]}
```

| Field | Type | Notes |
|---|---|---|
| `url` | string | A `~u` regex. Empty matches everything. |
| `delay_ms` | int | 0–120000. |
| `status` | int\|null | 100–599. |
| `body` | string | Reply body, used with `status`. |
| `drop` | bool | Kill the connection. Mutually exclusive with `status`. |

Effects apply in order: delay, then drop, then reply. A rule that does nothing at all is
rejected. The first matching rule wins. Every rule is validated before any is armed, so
a typo in the third never leaves the first two live.

Faulted responses carry an **`x-interceptor-fault: 1`** header and a `faulted` field in
the summary — so a client under test, and your own assertions, can tell an injected 503
from a real one.

### Repeater

```json
{"type": "replay", "id": "<flow id>", "raw": "<edited request, or omitted>",
 "label": "<optional payload tag>"}
```

Replays a **copy**, so the original row is preserved for comparison. The new flow's
summary carries `replay_of: "<original id>"` and `is_replay: true`. There is no reply
message — watch for the new `flow` push, or search for it.

`label` (optional, ≤200 chars) tags the copy in its `label` summary field, so a sweep of
substituted values reads as a list that names each one. This is how the UI's payload
sweep (intruder-lite) labels its sends; a scripted client does the same by sending one
`replay` per payload with the value in `label` and the substitution already made in `raw`.

Rejected for WebSocket flows: mitmproxy's client replay refuses them.

**A replay ends in one of two ways, and `killed` is the other one.** Replays leave one
at a time. One that gets no answer is given up on after `replay_timeout` seconds
(default 30; start with `--set replay_timeout=N`, or `0` to wait for as long as it
takes): its summary arrives once more with `killed: true` and `status: null`, and the
next replay goes out. The clock runs from the request leaving to the first response
header, so a body that arrives slowly is never cut. A connection that is refused ends
the same way, at once. So wait for `status` **or** `killed` — a client that waits for
`status` alone waits forever on a dead port.

A replay you retarget at a host the Hosts list does not cover is sent but not captured:
no `flow` push will ever describe it, neither when it leaves nor when it ends.

### WebSocket frames

A held frame arrives as `flow.paused` with `direction: "websocket"` and a `frame`
object instead of `detail`. Edit it by sending `raw` as the **frame payload alone** —
not a start line and headers — along with `seq`.

If `frame.binary` is true, the payload was rendered as hex and your edit must come back
as hex; anything else is rejected. If `frame.truncated` is true the frame is above the
editable limit and you were only shown a prefix — the edit is refused outright rather
than sending a truncated frame, so forward or drop it instead.

Injection needs no pause:

```json
{"type": "ws.inject", "id": "<flow id>", "to_client": true,
 "text": "hello", "is_text": true}
```

`is_text: false` reads `text` as hex (whitespace ignored). `to_client: false` sends it
to the server instead. The socket must still be open.

Note that a scope matching a WebSocket flow matches **both directions**. If you edit a
frame going out and the server answers, that answer is held too — release it, or your
client under test waits forever.

### Hosts, options, sessions

| Command | Payload | Effect |
|---|---|---|
| `hosts.set` | `hosts`: list of regexes; optional `passthrough`: list of regexes | Capture only `hosts` (`[]` = everything). `passthrough` is the TLS pass-through list: a matching connection is tunnelled, never decrypted or captured. Both match `host:port`, so an end anchor needs the port: `^api\.example\.com:443$`. Omit `passthrough` to leave it unchanged; send `[]` to clear it. |
| `opt.set` | `intercept_responses`: bool, `hide_noise`: bool, `anticache`: bool | Any of them. `anticache` strips `If-None-Match`/`If-Modified-Since`. |
| `session.save` | — | Dump the capture to `sessions/<timestamp>.mitm`. Replies `saved`. |
| `session.load` | `name` | Replace the capture with a saved `.mitm` or `.har` file from `sessions/`. Replies `loaded`. |
| `sessions.list` | — | Replies `sessions`. |
| `har.save` | — | Write the whole capture as HAR into `sessions/`. Replies `har`. |
| `browser.launch` | — | Launch throwaway-profile Chrome wired to the proxy. Rarely what a headless agent wants. |
| `flow.mark` | `id`, `marked`: bool | Flag or unflag a flow. Matchable as `~marked`, kept in a saved session. |
| `flow.comment` | `id`, `text` | Attach a note (≤2000 chars). Matchable as `~comment <regex>`, kept in a saved session. |

`hosts.set` is not a security control — an unlisted host still reaches the client, it is
simply not captured. It is a performance and noise control, and a big one: TLS is not
terminated for hosts off the list.

HAR and sessions are written to disk at mode `0600`, never served over the bridge, and
the reply tells you the directory. That is deliberate: the static route is not
token-gated, so serving a capture there would publish it to any page the user has open.

---

## Messages from the server

| Type | When | Key fields |
|---|---|---|
| `snapshot` | After `hello` | `flows` — up to 2000 newest summaries, oldest first; `findings_doc` — the finding code → explanation map |
| `state` | After most commands, and once a second under traffic | see below |
| `flow` | A flow was recorded or updated | the summary fields, inline |
| `flow.paused` | A flow is held | `id`, `direction`, `summary`, and `detail` (HTTP) or `frame` (WebSocket) |
| `body` | Reply to `body.get` | `id`, `which`, `detail` |
| `frames` | Reply to `frames.get` | `id`, `frames` |
| `results` | Reply to `search` | `q`, `flows` |
| `export` | Reply to `export` | `id`, `format`, `text` |
| `diff` | Reply to `diff` | `a`, `b`, `which`, `text` |
| `findings` | Reply to `findings.get` | `items` |
| `har` / `saved` / `loaded` / `sessions` / `cleared` | their commands | `name`, `bytes`, `flows`, `items`, `dir` |
| `error` | Anything rejected | `message`, sometimes `id`; `gone: true` when the flow that `id` names is no longer in the store |

**Who receives what.** Replies — `snapshot`, `body`, `frames`, `results`, `export`,
`sessions`, `saved`, `har`, `diff`, `findings` and `error` — go only to the client whose command caused
them, so an agent's `hello` or `export` never reaches the human's tab. Everything else
is the shared picture and goes to every connected client: `flow`, `flow.paused`,
`ws.message`, `state`, `cleared` and `loaded`. Two consequences: `state` moves when
*another* client changes something, and any client's `hello` re-sends `flow.paused` to
everyone for what is still held — treat a repeat for an id you already hold as a
refresh, not a new hold.

**`state`** is the whole control-panel picture and the thing to poll for confirmation:
`mode`, `scope`, `queue` (what is held right now, with `id`/`direction`/`host`/`path`),
`per_host`, `stored`, `bytes`, `evicted`, `noise_hidden`, `hide_noise`,
`intercept_responses`, `auto_forwarded`, `rules_body`, `rules_headers`, `faults`,
`findings`, `allow_hosts`, `passthrough_hosts`, `proxy`, `env_proxy`, `chained`,
`sessions_dir`.

`auto_forwarded` climbing is your signal that flows are escaping unheld — usually
because nothing was connected, or an edit was too large and closed the socket.

**Summary** fields, on every row: `id`, `method`, `scheme`, `host`, `port`, `path`,
`http_version`, `status`, `ctype`, `req_bytes`, `resp_bytes`, `start`, `ms`, `ws`,
`ws_frames`, `ws_open`, `streamed`, `intercepted`, `killed`, `replay_of`, `is_replay`,
`faulted`, `label`, `findings`, `marked`, `comment`, `edited`.

`edited` is a list naming the sides a human rewrote by hand before forwarding
(`"request"`, `"response"`, or `"frame #N"`) — an audit trail, so a tampered flow is
never mistaken for one the server produced. A replay's copy is tagged only for an edit
made in the repeater, never for one it inherited from the original.

`marked` (bool) and `comment` (string) are mitmproxy's own flow fields, set by
`flow.mark` / `flow.comment`. Because they are the engine's own, `~marked` and
`~comment <regex>` are valid scopes, and a saved `.mitm` session preserves them.

`findings` is a list of passive-finding codes seen on that flow for the first time (see
the `snapshot` reply's `findings_doc` for the code → explanation map). `state` carries a
`findings` **count** of distinct findings across the capture. A code is also matchable as
a scope with `~meta <code>`, e.g. `~meta cors-wildcard-credentials`. For what each finding
is about, ask `findings.get`.

**Detail** fields: `headers` (list of `[name, value]` pairs, duplicates preserved),
`body`, `encoding`, `size`, `body_crlf`, `raw`, plus `method`/`url`/`http_version` on a
request or `status`/`reason` on a response. `pretty` and `pretty_view` appear when the
body is something mitmproxy can render structurally — protobuf, gRPC, msgpack, XML,
GraphQL and a dozen more. **`pretty` is display only and is not round-trippable — never
send it back as `raw`.**

A **response** detail also carries `tls` when the connection was encrypted: `version`,
`cipher`, `alpn`, `sni`, and — when the server presented one — a `cert` object with `cn`,
`altnames`, `issuer`, `not_before`, `not_after` (ISO 8601) and the `sha256` fingerprint.
It is read from the server side, which is the side under assessment; a plain-http flow has
no `tls`.

`encoding` is one of `text`, `base64` (bytes that contradict a declared encoding),
`streamed`, or `too-large`. Only `text` is editable.

**Frame** entries: `seq`, `from_client`, `size`, `preview`, `binary`, `truncated`,
`injected`, `dropped`.

---

## Three working shapes

**Passive.** Set `hosts.set` to the app under test, drive it, then `search` for what you
care about or `har.save` and read the file. No socket babysitting beyond staying
connected.

**Rules and faults.** `rules.set` / `faults.set`, drive the app, assert on what came
back. Nothing pauses, so there is no loop to run and no risk of stranding a client. This
is the right default for an agent — reach for intercept only when the decision genuinely
depends on the content of a specific in-flight message.

**Intercept loop.** `mode.set` to `intercept` with the narrowest scope that works, then:

```python
while True:
    held = await c.until("flow.paused")
    raw = held["detail"]["raw"]
    if raw is None:                                  # not editable
        await c.send(type="resume", id=held["id"])
        continue
    await c.send(type="resume", id=held["id"], raw=decide(raw))
```

Keep the scope tight. A broad scope in intercept mode stops page loads dead at a few
hundred flows, and every one waits on your loop.

---

## Known limitations

**`search` indexes a socket's text frames only once it has closed.** A flow is written
to the index when it finalises, and an open socket has not. Until then find the flow by
its summary's `ws` and `ws_frames` fields and call `frames.get`. Binary frames are never
indexed.

**Streamed bodies are invisible.** Anything over 5 MB streams, which means it is never
buffered: no `raw`, no rewrite rules, nothing in the search index. `summary.streamed`
and `detail.encoding == "streamed"` tell you when this is why you are seeing nothing.

**Size limits.** Editable bodies cap at 5 MB; the socket accepts messages up to 20 MB
(hex-encoded binary frames arrive at ~3× their byte size). Exceeding the socket limit
closes the connection — which force-forwards every held flow. Set `max_size` on your
client accordingly.

**`snapshot` and `search` cap at 2000 rows.** For a bigger capture, use `har.save` and
read the file.

---

## Notes for an agent operating this

- The proxy port has **no authentication**. Binding it off loopback is refused unless
  `expose=true` is passed explicitly, and that refusal is load-bearing — do not work
  around it to make something reachable.
- Captured traffic is decrypted and contains live cookies and bearer tokens. Session
  dumps, HAR files and `export` output all carry them. Treat that output as credentials:
  do not paste it into a ticket, a log, or anywhere outside the machine without the
  user's say-so.
- `.ui-url` holds the control token. Same rule.
- Faults and rules change what a real application receives. On anything that is not a
  local or explicitly-designated test target, confirm before arming them.
- Always clear faults and rules when you are done, even on an error path.

---

## Verifying

Every command and payload above was exercised against a headless instance on a throwaway
port — HTTP capture, rewrite rules, fault injection, search, body fetch, `findings.get`, curl export,
repeater, intercept edit/drop/`stop_reply`, rejected-edit handling, sessions, HAR, and
the WebSocket path including `frames.get`, injection in both directions, and frame
edit/drop.

If you change the protocol, re-run that exercise rather than trusting this file.
