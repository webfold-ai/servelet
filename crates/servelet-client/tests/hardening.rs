//! Client hardening from the strix gap-closing pass (Orca item 343), driven over real sockets.
//!
//! RED on `origin/main` before the fix:
//! * a chunked response's trailer block was left in the socket and the connection was pooled
//!   anyway, so the next request on it read a trailer as its response head;
//! * a response body had no ceiling at all - a declared Content-Length became an allocation,
//!   a chunked body grew without bound, and a read-until-EOF body never stopped;
//! * a redirect to another origin re-sent the Authorization and Cookie headers of the first.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use servelet_client::Client;
use servelet_core::HeaderValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Read one request head (through the blank line) from the socket.
async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.expect("read request head");
        assert!(n > 0, "peer closed inside a request head");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return head;
        }
    }
}

fn lower_head(head: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(head)
        .lines()
        .map(|line| line.trim().to_ascii_lowercase())
        .collect()
}

/// Accept one connection, read one request, write `response`, close.
async fn serve_once(response: Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
    });
    addr
}

#[tokio::test]
async fn a_chunked_response_trailer_is_consumed_before_the_connection_is_pooled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: yes\r\n\r\n",
            )
            .await
            .unwrap();
        // The SAME connection's second request: what a pooled connection is for.
        let _ = read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld")
            .await
            .unwrap();
    });

    let client = Client::new();
    let first = client.get(format!("http://{addr}/one")).send().await.unwrap();
    assert_eq!(first.text().await.unwrap(), "hello");
    let second = client.get(format!("http://{addr}/two")).send().await.unwrap();
    assert_eq!(
        second.text().await.unwrap(),
        "world",
        "the trailer must not become the next response head"
    );
}

#[tokio::test]
async fn a_declared_content_length_over_the_limit_is_refused() {
    let addr = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n".to_vec()).await;
    let client = Client::builder().max_response_bytes(1024).build();
    let err = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect_err("a 1 MiB body under a 1 KiB limit must be refused");
    assert!(err.to_string().contains("limit"), "{err}");
}

#[tokio::test]
async fn a_chunked_body_over_the_limit_is_refused() {
    let chunk = "a".repeat(1024);
    let response = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n{chunk}\r\n400\r\n{chunk}\r\n0\r\n\r\n"
    );
    let addr = serve_once(response.into_bytes()).await;
    let client = Client::builder().max_response_bytes(1024).build();
    let err = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect_err("a 2 KiB chunked body under a 1 KiB limit must be refused");
    assert!(err.to_string().contains("limit") || err.to_string().contains("exceed"), "{err}");
}

#[tokio::test]
async fn a_read_until_eof_body_over_the_limit_is_refused() {
    let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    response.extend(std::iter::repeat(b'a').take(4096));
    let addr = serve_once(response).await;
    let client = Client::builder().max_response_bytes(1024).build();
    let err = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect_err("an endless body under a 1 KiB limit must be refused");
    assert!(err.to_string().contains("limit"), "{err}");
}

#[tokio::test]
async fn the_streaming_path_is_held_to_the_same_limit() {
    let chunk = "a".repeat(1024);
    let response = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n{chunk}\r\n400\r\n{chunk}\r\n0\r\n\r\n"
    );
    let addr = serve_once(response.into_bytes()).await;
    let client = Client::builder().max_response_bytes(1024).build();
    let mut stream = client
        .get(format!("http://{addr}/"))
        .send_streaming()
        .await
        .unwrap();
    let mut total = 0usize;
    let mut refused = false;
    loop {
        match stream.chunk().await {
            Ok(Some(bytes)) => total += bytes.len(),
            Ok(None) => break,
            Err(_) => {
                refused = true;
                break;
            }
        }
    }
    assert!(refused, "the streaming path read {total} bytes under a 1024 byte limit");
}

#[tokio::test]
async fn a_cross_origin_redirect_does_not_carry_credentials() {
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let head = read_head(&mut stream).await;
        *record.lock().unwrap() = lower_head(&head);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
    });

    let redirector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirector_addr = redirector.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = redirector.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        let response = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/target\r\nContent-Length: 0\r\n\r\n"
        );
        let _ = stream.write_all(response.as_bytes()).await;
    });

    let client = Client::new();
    let response = client
        .get(format!("http://{redirector_addr}/start"))
        .header("authorization", HeaderValue::try_from("Bearer the-first-origin-secret").unwrap())
        .header("cookie", HeaderValue::try_from("session=the-first-origin").unwrap())
        .header("x-other", HeaderValue::try_from("kept").unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");

    let seen = seen.lock().unwrap();
    assert!(seen.iter().any(|h| h.starts_with("x-other:")), "ordinary headers still travel: {seen:?}");
    assert!(
        !seen.iter().any(|h| h.starts_with("authorization:")),
        "authorization crossed origins: {seen:?}"
    );
    assert!(!seen.iter().any(|h| h.starts_with("cookie:")), "cookie crossed origins: {seen:?}");
}

#[tokio::test]
async fn a_same_origin_redirect_keeps_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = read_head(&mut stream).await;
        // `Connection: close` so the follow-up opens a fresh connection: this test is about
        // which HEADERS survive the redirect, not about pooling.
        let _ = stream
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: /next\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            .await;
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = read_head(&mut stream).await;
        *record.lock().unwrap() = lower_head(&head);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
    });

    let client = Client::new();
    let response = client
        .get(format!("http://{addr}/start"))
        .header("authorization", HeaderValue::try_from("Bearer same-origin").unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.text().await.unwrap(), "ok");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().any(|h| h.starts_with("authorization:")),
        "a same-origin redirect keeps its credentials: {seen:?}"
    );
}

#[tokio::test]
async fn a_chunk_size_that_would_overflow_after_a_non_empty_chunk_is_refused() {
    // The first chunk makes the body non-empty; the second claims usize::MAX. The naive
    // `body.len() + chunk_size` comparison overflows here (panic in debug, wrap in release).
    let addr = serve_once(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\naaaa\r\nffffffffffffffff\r\n".to_vec(),
    )
    .await;
    let client = Client::builder().max_response_bytes(1024).build();
    let err = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect_err("an impossible chunk size must be refused, not overflow");
    assert!(err.to_string().contains("limit"), "{err}");
}
