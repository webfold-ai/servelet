## What this fixes

Three findings from the strix gap-closing pass on servelet (Orca item 343),
the HTTP/1 wire and header-name group.

### CWE-113 - header-NAME injection (`servelet-core`)

`HeaderName`'s infallible constructors (`From<&str>`, `From<String>`,
`from_static`) only trimmed and lowercased; only `FromStr` checked the charset,
and the wire loops emit the stored name raw. A handler reflecting a
client-supplied header name therefore split the response.

Demonstrated on `main` (a temporary test, not committed): inserting
`HeaderName::from("x-reflected\r\nSet-Cookie: admin=1")` and calling
`write_response` produced six header lines - `x-reflected` and a second
`set-cookie: admin=1: v` line - from one header.

Now:

- `TryFrom<&str>` / `TryFrom<String>` validate RFC 9110 `tchar` and replace the
  infallible `From` impls; `from_static` validates and panics on a bad literal.
- `HeaderMap::insert`/`append` take `IntoHeaderName`, implemented for a
  validated `HeaderName` and for string LITERALS only. A runtime string must go
  through `HeaderName::try_from` and handle the error (a `compile_fail` doctest
  pins that).
- `write_response` re-checks the name before emitting it (defence in depth).
- `HeaderMap::remove` (needed below) verifies the stored name before removing.

### CWE-444 - HEAD/204/304 keep-alive desync (`servelet-h1`)

`write_response` ignored the method and the status class: it wrote a body and
a Content-Length for `HEAD`, `204`, `304` and `1xx` on a kept-alive connection,
so the peer read the "body" as the beginning of the next response.

`write_response_for` takes the request method. A HEAD answer keeps the head of
the GET it answers (a valid declared length is kept) and writes no body; `204`
and `1xx` carry no body and no Content-Length; `304` carries no body. A buffered
response drops a handler-set `Transfer-Encoding`.

### CWE-444 - echoed Content-Length (`servelet-h1`)

A handler-set Content-Length was emitted verbatim against whatever body was
written. It is now re-derived from the bytes actually written (kept only where it
describes a representation: HEAD and 304). A non-numeric value is replaced too.
The streaming and SSE writers drop a handler Content-Length before forcing
chunked framing.

## Evidence

- `crates/servelet-h1/tests/framing.rs` (new, 5 tests): **0/5 on `main`**
  (each one fails), **5/5 here**. Covers HEAD body, 204 body + Content-Length,
  304 body, declared length 99 over a 5-byte body, a non-numeric declared length.
- `crates/servelet-core/tests/header_name.rs` (new, 5 tests): the constructors
  refuse CR/LF/SP/separators/empty, accept real tokens, name the offending byte,
  `from_static` panics on an injected literal, and a `HeaderMap` round-trips a
  validated name. These exercise the new API, so they do not compile on `main`;
  the injection above is the main-side proof (same shape as #17's red note).
- Full workspace suite green on the box: 40 test binaries, 0 failed.

## Not in this PR (named)

- `HeaderMap` still looks up by 64-bit coordinate without verifying the entry
  (the same unverified-address shape as the router fast path fixed in a sibling
  PR). Hardening the coordinate table itself stays queued.
- `write_response` still writes `Connection: keep-alive` when the serve loop
  has already decided to close after this response - pre-existing, unchanged.

Operately task `orchestrate-active-pi-11-FJNEflstpE6xKp7tB2o4OR`.
