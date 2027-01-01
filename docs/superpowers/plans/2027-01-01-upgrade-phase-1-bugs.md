# Upgrade Phase 1 — Bugs: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the four defects found in the January 2027 review, each with a check that failed first. Phase 1 of [the upgrade plan](2027-01-01-upgrade-plan.md).

**Conventions:** as in [the mini-Burp plan](2026-11-07-mini-burp-features.md) — checks live in `spike/check.py` (`check(name, ok, detail)`, `_Collect()` as a fake bridge, shipped UI functions run under `node`), a protocol change touches `addon/`, `ui/` and `AGENT-API.md`, one commit per task on branch `claude/upgrade-phase-1-bugs`, and the whole suite runs before every commit.

---

### Task 1: A cookie flag is read from the attributes

`findings.py` looked for `secure`, `httponly` and `samesite` anywhere in the `Set-Cookie` header, so a name or a value supplied them: `sid=insecure123; Path=/` raised no `cookie-insecure`, and `pref=samesite_httponly_secure; Path=/` raised nothing at all.

**Files:** `addon/findings.py` (cookie loop in `_passive`), `spike/check.py`.

- [x] Failing check `units_cookie_flags`: the two cookies above, and `secure_session=abc`, each raise all three codes; `SECURE; HTTPONLY; SameSite=Lax` and an unspaced `;Secure;HttpOnly;SameSite=None` raise none.
- [x] Fix: split on `;`, take the name from the first part and the flags from the attribute names after it, lower-cased.
- [x] Suite green, commit `fix: a cookie flag is read from the attributes, not the whole cookie`.

### Task 2: A request nobody answered still gets its findings

`_note_findings` returned when there was no response and was only called from `response()`. A request that was refused, timed out or was dropped never got the request-side checks — a token in the URL, credentials over plain http — although `passive()` already computes them.

**Files:** `addon/interceptor.py` (`_note_findings`, `error`), `spike/check.py`, `README.md`.

- [x] Failing check `units_findings_unanswered`: a flow with an error and no response, carrying `?access_token=`, is tagged `secret-in-url`, listed by `findings.get`, and pushed with the tag; a flow that was answered and then errors keeps exactly the findings it had.
- [x] Fix: drop the `response is None` guard, call `_note_findings` from `error()` before `_remember`.
- [x] Suite green, commit `fix: a request nobody answered still gets its findings`.

### Task 3: A command about a missing flow gets an answer

`body.get` and `frames.get` pushed nothing when the store no longer held the flow (evicted at the cap while the table still listed it). The pane sat on "Loading…" and a script waited out its own timeout. `frames.get` was also silent for a flow with no frames.

**Files:** `addon/interceptor.py` (`_stored`, `_on_message`, `_export`), `ui/transport.js`, `spike/check.py`, `AGENT-API.md`.

- [x] Failing checks: `units_missing_flow` — `body.get`, `frames.get` and `export` for an unknown id each push one `error` with that `id` and `gone: true`; `frames.get` on a stored flow without frames pushes `frames: []`; a stored flow still gets its `body`. `units_gone_row` (node, shipped `handle` from `ui/transport.js`) — an `error` with `gone` forgets that flow and drops it from the search results; an `error` without it forgets nothing.
- [x] Fix: one `_stored(fid)` helper that answers for the missing case, used by the three commands; the UI forgets the row.
- [x] `AGENT-API.md`: the `error` row and a line under *Reading traffic*.
- [x] Suite green, commit `fix: a command about a flow the store has dropped gets an answer`.

### Task 4: Google sign-in is captured; only Chrome's own account poll is noise

`accounts.google.com` was on the noise list, so with *Hide noise* on (the default) a "Sign in with Google" flow was neither stored nor stoppable.

Measured before choosing the fix, with the launcher's own flags on an idle `about:blank`: Chrome sends exactly one request to that host, `POST /ListAccounts?gpsia=1&source=ChromiumBrowser&json=standard&laf=b64bin`. Taking the host off the list would put that row in the table at every launch, so the poll alone stays hidden, matched by URL.

**Files:** `addon/interceptor.py` (`NOISE_DOMAINS`, `NOISE_URLS`, `NOISE_FILTER`), `spike/check.py`, `README.md`.

- [x] Failing check `units_google_signin`: OAuth and sign-in URLs on `accounts.google.com` are not noise and match the composed Intercept filter; Chrome's poll is noise and does not; `ListAccounts?source=ogb` (Google's own pages) is not noise; the other noise hosts are unchanged.
- [x] Fix: remove the host from `NOISE_DOMAINS`, add `NOISE_URLS`, and make the filter `!(~d "…" | ~u "…")`. Backslashes in the quoted URL regex are doubled — a quoted filter argument drops one level.
- [x] Suite green, commit `fix: Google sign-in is captured; only Chrome's own account poll is noise`.

---

### Wrap-up

- [x] Update the check count in `README.md` (*Tests*).
- [x] Full suite once more (113/113), then open the pull request (#7).
