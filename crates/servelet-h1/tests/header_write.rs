//! The response writer emits a constructed `HeaderValue` exactly as it is: one header line,
//! no reinterpretation. Since the value cannot carry CR/LF (see `servelet-core`'s
//! `header_value.rs`), the written head cannot be split.

use servelet_core::{HeaderValue, Response, StatusCode};
use servelet_h1::write_response;

#[tokio::test]
async fn a_constructed_value_is_written_verbatim() {
    let mut response = Response::new(StatusCode::OK, b"ok".to_vec());
    response
        .headers_mut()
        .insert("x-test", HeaderValue::from_static("a b\tc"));
    let mut out = Vec::new();
    write_response(&mut out, response).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.contains("x-test: a b\tc\r\n"), "{text:?}");
    assert!(text.ends_with("\r\n\r\nok"), "{text:?}");
}
