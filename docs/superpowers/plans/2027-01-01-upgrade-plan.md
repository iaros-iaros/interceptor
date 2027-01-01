# Interceptor upgrade plan

Order: bugs, then features, then hardening. Load testing comes last, in its own session.

## Rules for every step

- Write the failing check in `spike/check.py` first, then the fix.
- A protocol change touches `addon/`, `ui/` and `AGENT-API.md` together.
- Run `.venv/bin/python spike/check.py` before a step counts as done (113/113 after phase 1).
- One commit per step, one branch and pull request per phase.

## Phase 1 — Bugs (done — [task plan](2027-01-01-upgrade-phase-1-bugs.md))

1. Cookie flags: read the attributes after the first `;`, not the whole cookie — `addon/findings.py:145`. Today `sid=insecure123` is not flagged.
2. Findings on failed requests: also run the checks when a request gets no response — `addon/interceptor.py:858`.
3. Missing flow gets an answer: `body.get` and `frames.get` reply `error` with the id, so the pane stops showing "Loading…" — `addon/interceptor.py:1292`.
4. Google sign-in visible: take `accounts.google.com` off the noise list — `addon/interceptor.py:73`. Launched Chrome sends that host one poll per launch, so that poll alone stays hidden, by URL.

## Phase 2 — Security features (3 sessions)

5. Run loop in the addon: `replay.run` and `replay.stop`, progress pushes, each send returns its flow id. The Repeater and the payload sweep use it instead of the loop in `ui/detail.js:499`.
6. Timing split: connect, TLS, first byte, download on every flow, in the detail pane and the send list.
7. Parallel send for race conditions: N copies at once, capped at 50. Then an HTTP/2 single-packet sender on `h2` (spike first), which also gives a "send exact bytes" mode.
8. Replay as another user: saved identities (Cookie / Authorization sets), "Replay as…" for one flow or all filtered flows, results listed against the original.
9. More passive checks and a Findings panel: leaked keys, reflected input, stack traces, weak CSP / CORS / cookie combinations, expiring certificates. The panel lists every finding and exports a Markdown report with the marked flows.

## Phase 3 — Reach and hardening (1–2 sessions)

10. `expose=true` requires `proxyauth`, so an exposed proxy port is never open.
11. Startup sweep of stale `interceptor-store-*` and `interceptor-profile-*` directories left by a crash.
12. Redact option on HAR export: mask Authorization, Cookie, Set-Cookie and secret-named parameters.
13. Phone capture through WireGuard mode: spike first, then a panel showing the client config.

## Phase 4 — Load tab (separate session, 1–2 sessions)

14. Worker in its own process: stdlib asyncio, keep-alive, built from a captured request, with concurrency, rate and duration.
15. `load.start` and `load.stop`; once-a-second stats (requests/s, p50 / p95 / p99, status mix, errors); a sample of responses stored, not every one.
16. Guard rails: target must be on the Hosts list, hard caps, Stop, automatic stop when the last client disconnects.
17. Load tab with live numbers, plus README and `AGENT-API.md`.

## Decisions

- No rewrite in Rust or Go.
  - Interactive use is limited by the person, not by Python: about 170 new HTTPS connections/s and about 900 requests/s pass-through were measured, far above a browser session.
  - A rewrite means rebuilding what mitmproxy provides (TLS interception, HTTP/2, WebSocket, filters, replay, body views): months of work for no visible gain.
  - The only speed-critical part is the load worker. It is a separate process and reached 17,000–64,000 requests/s in plain Python. If that ever falls short, rewrite the worker alone.
- Not building: active scanner, crawler, indexed body search, k6 export.
- Each phase gets its own detailed task plan in `docs/superpowers/plans/` when it starts.
