# servelet

![servelet](assets/social-card.png)

A set of small Rust crates for building an HTTP server. Each crate does one job. You take only the ones you need.

## Status

Preview. The workspace manifest declares 0.1.1 (`publish = false`). The [HTTP/1 repeated-field change](CHANGELOG.md#unreleased) is unreleased and absent from the v0.1.1 tag. Nine crates exist: `servelet-core`, `-router`, `-h1`, `-tls`, `-cookie`, `-sse`, `-uri`, `-client` and `-ws`. Their code was moved unchanged out of an earlier, larger server. The move is recorded in [`docs/EXTRACTION.md`](docs/EXTRACTION.md) and checked by `scripts/verify_move.py`. Crates listed in the plan but not present yet include HTTP/2, OpenAPI, ACME, and the CORS, limits, static-file and authentication layers.

This README change did not build or run the tests (not verified). The earlier README reported `scripts/gates.sh` passing; no receipt is committed for that.

## What it does

servelet gives you the parts of an HTTP server as separate libraries. `servelet-core` defines `Request`, `Response`, headers and status codes. `servelet-router` routes by path with parameters and wildcards. `servelet-h1` reads and writes HTTP/1.1 over a socket. `servelet-tls` adds server-side TLS. `servelet-sse` sends server-sent events. `servelet-ws` handles WebSocket upgrades and frames. `servelet-cookie` and `servelet-uri` parse cookies and URIs. `servelet-client` is an outbound HTTP client with a connection pool and retries.

The crates meet at plain types: a request, a response, a handler function, and a layer, which is a function that takes a handler and returns a handler. A crate needs another crate only if its `Cargo.toml` names it.

Design rules, checked by scripts:
- A crate is at most 3,000 lines and no file is over 1,200. `scripts/budget.sh` fails a change that raises either number.
- Optional heavy dependencies sit behind features that are off by default. The dependency count of each crate is recorded in `budget/deps.tsv`.
- Moved code is moved without edits. Behaviour changes go in separate commits with tests.

## Quick start

Not verified. From `scripts/` and `Cargo.toml`:

```sh
cargo test --workspace
scripts/gates.sh        # tests, the line-count limit and the dependency-weight limit
```

The workspace depends on `wirefold` by pinned git revision, so a build needs network access.

## Scope and non-goals

- It is not a framework. It has no inference, billing, GraphQL or storage gateway. Those belong in other programs that talk to it.
- It does not build a compatibility layer for other web frameworks.
- It adds no third-party HTTP stack. TLS and network code come from the `transport` repository, and JSON and codecs from `wirefold`.
- The plan says routes should not be registrable without an authenticated context. That authentication crate is not built yet.

## Licence

Apache-2.0. See [`LICENSE`](LICENSE).

## Attribution

The moved code comes from an earlier Webfold HTTP server. Protocol behaviour follows the HTTP, TLS, WebSocket and server-sent-events specifications.

## Security contact

Report vulnerabilities privately through GitHub's "Report a vulnerability" form on this repository. See [`SECURITY.md`](SECURITY.md). Do not open a public issue.

### Independent operator-only services

[servelet-operator-token](crates/servelet-operator-token/README.md) is a
standalone no-std bearer admission leaf shared by independent native/Worker
services. It does not replace or implement hosted user identity, tenancy,
sessions or policy.
