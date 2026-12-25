//! Decode real HTTP/1 requests before checking the values visible to a handler.

use servelet_core::Request;
use servelet_h1::read_request;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

async fn decode(fields: &str) -> Request {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut socket, _) = listener.accept().await.unwrap();
    let request = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{fields}\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    read_request(&mut socket).await.unwrap()
}

#[tokio::test]
async fn handlers_can_count_every_identity_field_in_wire_order() {
    for name in [
        "authorization",
        "x-webfold-tenant",
        "x-ptyktos-member",
        "x-computer-token",
    ] {
        for (first, second) in [("a", "a"), ("a", "b"), ("b", "a"), ("", "a")] {
            let upper = name.to_ascii_uppercase();
            let req = decode(&format!("{name}: {first}\r\n{upper}: {second}\r\n")).await;
            let values: Vec<_> = req
                .headers()
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect();
            assert_eq!(values, [first, second], "{name}");
        }
    }
}

#[tokio::test]
async fn single_identity_and_unrelated_fields_keep_their_existing_behavior() {
    let req = decode(
        "Authorization: Bearer fixture\r\nX-Webfold-Tenant: a\r\nX-Trace: one\r\nX-Trace: two\r\n",
    )
    .await;
    let headers = req.headers();
    for (name, expected) in [
        ("authorization", "Bearer fixture"),
        ("x-webfold-tenant", "a"),
        ("x-trace", "two"),
    ] {
        assert_eq!(headers.get_all(name).len(), 1);
        assert_eq!(headers.get(name).unwrap().to_str().unwrap(), expected);
    }
    assert!(headers.get_all("x-computer-token").is_empty());
}
