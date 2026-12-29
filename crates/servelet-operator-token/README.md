# servelet-operator-token

A no-std, allocation-free operator bearer admission leaf for an independent
self-host service. This is deliberately **not** the Servelet hosted tenant,
OIDC, session, role or policy stack. It issues no credentials, makes no network
or storage calls, and cannot prove token entropy. Operators must generate 32
random bytes using their secure secret manager and encode as exactly 64
lowercase hex characters (no newline). Each service has its own independent
token. The caller enforces TLS, header uniqueness, rate limits and deployment
boundaries. Do not log credentials or expose this as a public account login.

```rust
use servelet_operator_token::{authorize, Admission};
fn independent_request(configured: &str, authorization: &str) -> u16 {
    match authorize(configured, authorization) {
        Admission::Admitted => 200,
        Admission::Rejected => 401,
        Admission::Unconfigured => 503,
    }
}
```

The fixed-length credential equality uses `subtle::ConstantTimeEq`. The
configuration format and trivial repetition checks are not entropy estimation
or a claim of constant-time readiness. No new authentication primitive.
Existing native and Worker adapters can use the same repr(u8) mapping
(0 unconfigured, 1 admitted, 2 rejected), without changing their HTTP policy.

This standalone leaf intentionally excludes the native Servelet driver
workspace, so a `wasm32-unknown-unknown` consumer does not inherit its HTTP/TLS,
Tokio or Wirefold graph. Pin a full reviewed commit in your service's Cargo
manifest, maintain the normal lockfile, and rerun your actual HTTP boundary
tests. Build and test:

```sh
cargo test --manifest-path crates/servelet-operator-token/Cargo.toml --locked
cargo check --manifest-path crates/servelet-operator-token/Cargo.toml --locked --target wasm32-unknown-unknown
```

Executed on Rust 1.97.0: locked native 2/2 comprising explicit policies,
10,240 exact old/new synthetic gate comparisons, six periodic token patterns and
64 independently mutated credential positions. Locked wasm32 compilation
passed. Actual Worker/native host integration must be separately qualified.
