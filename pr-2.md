## What this fixes

Three findings from the strix gap-closing pass on servelet (Orca item 343),
the routing and upgrade group.

### CWE-863 - the router's unverified hash fast path (`servelet-router`)

The coordinate table (`CoordMap`) stores by 64-bit address and keeps no key, and
dispatch trusted whatever entry lived at the address. A collision - or a route
registered twice - served one path with another's handler, which a per-route
auth layer cannot survive. The fast path now stores the registered
`(method, path)` beside the handler and verifies it before dispatch; on a
mismatch it falls back to the entry walk, which compares real strings.

RED on `main` (white-box, simulated exactly as a collision behaves - another
route's entry placed at the target's coordinate): the request for `/real` was
answered by `/impostor`'s handler. GREEN here, including `/impostor` still being
reachable from the entry list.

Full table hardening stays queued (the `HeaderMap` has the same shape).

### CWE-670 - a reachable panic in the router (`servelet-router`)

`match_pattern` hit `unreachable!("wildcard is never in the fixed prefix")` for
any pattern whose wildcard is not its last segment (`/files/*rest/info`): one
ordinary request panicked the connection task. A non-final wildcard now matches
nothing (a typed 404); a trailing wildcard still captures the rest.

`crates/servelet-router/tests/hardening.rs` (new, 2 tests): the panic case
**fails on `main`** (panicked), passes here; the trailing-wildcard control
passes both.

### CWE-287 - the WebSocket handshake could be skipped (`servelet-ws`)

`accept_with_limits` checked the method and that a `Sec-WebSocket-Key` header
existed, then wrote `101 Switching Protocols` - no `Upgrade` token, no
`Connection: Upgrade`, no version, no key format. A plain GET with any key got a
WebSocket. Every RFC 6455 §4.2.1 check now runs **before** the 101 is written,
and `Sec-WebSocket-Key` must be base64 of exactly 16 bytes (strict decoder
added).

`crates/servelet-ws/tests/handshake_validation.rs`
(new, 6 tests): **5/6 fail on `main`** (the valid-handshake control passes both),
6/6 here, plus a unit test for the strict base64 decoder.

## Evidence

- Full workspace suite green on the box.
- Router: 12 moved tests + 2 new + 1 collision test, all green.
- WS: 18 fragmentation + 6 handshake + moved/limits/idle/upgrade suites green.

Operately task `orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR`.
