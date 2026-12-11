//! RFC 6455 §4.2.1 handshake validation on the server side, from the strix gap-closing pass
//! (Orca item 343).
//!
//! RED on `origin/main`: `accept_with_limits` checked the method and that a
//! `Sec-WebSocket-Key` header existed, then wrote `101 Switching Protocols` - no `Upgrade`,
//! no `Connection`, no version, no key format. A plain GET with any key got a WebSocket.
//!
//! The valid-key vectors are RFC 6455 §1.3's own example.

use tokio::io::{duplex, AsyncReadExt};

use servelet_core::{HeaderValue, Method, Request};
use servelet_ws::accept;

/// RFC 6455's example key and the accept value it must produce.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn request(pairs: &[(&'static str, &str)]) -> Request {
    let mut req = Request::new(Method::GET, "/ws".parse().unwrap());
    for (name, value) in pairs {
        req = req.with_header(*name, HeaderValue::try_from(*value).expect("test header value"));
    }
    req
}

fn valid() -> Vec<(&'static str, &'static str)> {
    vec![
        ("host", "example.com"),
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-key", KEY),
        ("sec-websocket-version", "13"),
    ]
}

/// Run `accept` and return `(refused, bytes written to the peer)`.
async fn run(req: Request) -> (bool, Vec<u8>) {
    let (server, mut client) = duplex(4096);
    let refused = accept(server, &req, Vec::new()).await.is_err();
    let mut written = Vec::new();
    client.read_to_end(&mut written).await.unwrap();
    (refused, written)
}

#[tokio::test]
async fn a_plain_get_with_a_key_is_refused_and_nothing_is_written() {
    let (refused, written) = run(request(&[("host", "example.com"), ("sec-websocket-key", KEY)])).await;
    assert!(refused, "a GET without Upgrade/Connection/version is not an upgrade");
    assert!(
        written.is_empty(),
        "validation must run before the 101: {:?}",
        String::from_utf8_lossy(&written)
    );
}

#[tokio::test]
async fn a_missing_connection_upgrade_is_refused() {
    let mut pairs = valid();
    pairs.retain(|(name, _)| *name != "connection");
    let (refused, written) = run(request(&pairs)).await;
    assert!(refused);
    assert!(written.is_empty(), "{:?}", String::from_utf8_lossy(&written));
}

#[tokio::test]
async fn a_missing_upgrade_header_is_refused() {
    let mut pairs = valid();
    pairs.retain(|(name, _)| *name != "upgrade");
    let (refused, _) = run(request(&pairs)).await;
    assert!(refused);
}

#[tokio::test]
async fn a_wrong_version_is_refused() {
    let mut pairs = valid();
    pairs.retain(|(name, _)| *name != "sec-websocket-version");
    pairs.push(("sec-websocket-version", "8"));
    let (refused, _) = run(request(&pairs)).await;
    assert!(refused);
}

#[tokio::test]
async fn a_key_that_is_not_base64_of_16_bytes_is_refused() {
    for bad in ["not-base64!!", "c2hvcnQ=", "dGhlIHNhbXBsZSBub25jZQ"] {
        let mut pairs = valid();
        pairs.retain(|(name, _)| *name != "sec-websocket-key");
        pairs.push(("sec-websocket-key", bad));
        let (refused, written) = run(request(&pairs)).await;
        assert!(refused, "{bad:?} was accepted as a key");
        assert!(written.is_empty(), "{bad:?}: {:?}", String::from_utf8_lossy(&written));
    }
}

#[tokio::test]
async fn a_valid_handshake_is_upgraded_with_the_rfc_accept_value() {
    let (server, mut client) = duplex(4096);
    let ws = accept(server, &request(&valid()), Vec::new())
        .await
        .expect("a well-formed handshake upgrades");
    drop(ws);
    let mut written = Vec::new();
    client.read_to_end(&mut written).await.unwrap();
    let text = String::from_utf8_lossy(&written);
    assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"), "{text:?}");
    assert!(text.contains(&format!("Sec-WebSocket-Accept: {ACCEPT}\r\n")), "{text:?}");
}
