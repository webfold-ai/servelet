//! Response framing on a real socket: what a peer is told to expect must be what it gets.
//!
//! Two classes, both CWE-444 (response desync) when they are wrong on a kept-alive connection:
//!
//! * a response that must carry no body (`HEAD`, `204`, `304`, `1xx`) written with one anyway -
//!   the peer reads the "body" as the beginning of the next response;
//! * a handler-set `Content-Length` emitted verbatim against a different body length.
//!
//! RED on `origin/main`: `write_response` ignored the method and the status class entirely (it
//! wrote the body and a `Content-Length` for all of them), and it kept a handler's
//! `Content-Length` without comparing it to the bytes written.

use std::net::SocketAddr;
use std::time::Duration;

use servelet_core::{header, HeaderValue, Request, Response, StatusCode};
use servelet_h1::serve_connection;
use servelet_router::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// One fallback handler for every method and path, so a `HEAD` request reaches a body-producing
/// handler exactly like the `GET` it stands for would.
fn app() -> Router {
    Router::new().fallback(|req: Request| async move {
        match req.path() {
            "/no-content" => Response::new(StatusCode::NO_CONTENT, "must not appear"),
            "/not-modified" => Response::new(StatusCode::NOT_MODIFIED, "must not appear"),
            "/declared-length" => {
                let mut response = Response::ok("hello");
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, HeaderValue::from_static("99"));
                response
            }
            "/declared-garbage" => {
                let mut response = Response::ok("hello");
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, HeaderValue::from_static("5, 5"));
                response
            }
            _ => Response::ok("hello"),
        }
    })
}

async fn spawn() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(serve_connection(stream, app(), Some(peer)));
        }
    });
    addr
}

/// Send one request with `Connection: close`, read the answer to EOF, bounded by 10s.
async fn exchange(addr: SocketAddr, request: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
        }
    }
    out
}

/// `(head, body)` split at the first blank line.
fn split(raw: &[u8]) -> (String, Vec<u8>) {
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header terminator in {:?}", String::from_utf8_lossy(raw)));
    (
        String::from_utf8_lossy(&raw[..pos]).to_string(),
        raw[pos + 4..].to_vec(),
    )
}

fn content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse().ok()
        } else {
            None
        }
    })
}

#[tokio::test]
async fn a_head_response_carries_the_head_of_the_get_and_no_body() {
    let addr = spawn().await;
    let raw = exchange(
        addr,
        "HEAD /head HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split(&raw);
    assert!(head.starts_with("HTTP/1.1 200"), "{head:?}");
    assert_eq!(
        content_length(&head),
        Some(5),
        "HEAD keeps the length of the representation: {head:?}"
    );
    assert!(body.is_empty(), "HEAD wrote a body: {:?}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_204_response_has_no_body_and_no_content_length() {
    let addr = spawn().await;
    let raw = exchange(
        addr,
        "GET /no-content HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split(&raw);
    assert!(head.starts_with("HTTP/1.1 204"), "{head:?}");
    assert_eq!(content_length(&head), None, "204 must not carry Content-Length: {head:?}");
    assert!(body.is_empty(), "204 wrote a body: {:?}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_304_response_has_no_body() {
    let addr = spawn().await;
    let raw = exchange(
        addr,
        "GET /not-modified HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split(&raw);
    assert!(head.starts_with("HTTP/1.1 304"), "{head:?}");
    assert!(body.is_empty(), "304 wrote a body: {:?}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_handler_declared_length_is_not_written_over_a_different_body() {
    let addr = spawn().await;
    let raw = exchange(
        addr,
        "GET /declared-length HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split(&raw);
    assert_eq!(
        content_length(&head),
        Some(body.len()),
        "the written length must frame the written body: {head:?} body {:?}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(body, b"hello");
}

#[tokio::test]
async fn a_handler_declared_length_that_is_not_a_number_is_replaced() {
    let addr = spawn().await;
    let raw = exchange(
        addr,
        "GET /declared-garbage HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head, body) = split(&raw);
    assert_eq!(content_length(&head), Some(body.len()), "{head:?}");
    assert_eq!(body, b"hello");
}

#[tokio::test]
async fn a_chunk_size_that_would_overflow_is_refused_with_a_400() {
    let addr = spawn().await;
    // usize::MAX as a hex chunk size: `size + 2` overflowed (a panic in debug, a wrapped tiny
    // allocation in release) before the size was compared to the body limit.
    let raw = exchange(
        addr,
        "POST /echo HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffff\r\n",
    )
    .await;
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 400"),
        "an overflowing chunk size must be a typed refusal, got: {text:?}"
    );
}
