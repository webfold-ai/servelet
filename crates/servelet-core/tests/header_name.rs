//! `HeaderName` is validated at construction: CR, LF, SP, the separator bytes and the rest of
//! the non-`tchar` set cannot be represented, so a name reflected into a response header cannot
//! split it.
//!
//! RED on `origin/main` before the fix: `From<&str>`/`From<String>`/`from_static` only trimmed
//! and lowercased, so `x\r\nInjected` was accepted and every wire loop wrote it as two header
//! lines (CWE-113). Only `FromStr` checked the charset, and the wire paths did not go through
//! it.

use servelet_core::{HeaderMap, HeaderName, HeaderValue};

#[test]
fn control_bytes_are_refused_in_a_header_name() {
    for bad in [
        "x\r\nInjected",
        "a\rb",
        "a\nb",
        "a b",
        "a\tb",
        "a:b",
        "a\0b",
        "a\x1fb",
        "a\x7fb",
        "a(b)",
        "a,b",
        "\r\n",
        "",
    ] {
        assert!(
            HeaderName::try_from(bad).is_err(),
            "{bad:?} was accepted by TryFrom<&str>"
        );
        assert!(
            bad.parse::<HeaderName>().is_err(),
            "{bad:?} was accepted by FromStr"
        );
        assert!(
            HeaderName::try_from(bad.to_string()).is_err(),
            "{bad:?} was accepted by TryFrom<String>"
        );
    }
}

#[test]
fn token_names_are_accepted() {
    for good in ["x-test", "content-length", "X_Test", "a!b", "host"] {
        let name = HeaderName::try_from(good).unwrap_or_else(|e| panic!("{good:?} refused: {e}"));
        assert_eq!(name.as_str(), good.to_ascii_lowercase());
    }
}

#[test]
fn the_error_names_the_offending_byte_and_offset() {
    let err = HeaderName::try_from("ok\r\nInjected").unwrap_err();
    assert_eq!(err.byte(), b'\r');
    assert_eq!(err.index(), 2);
    assert!(err.to_string().contains("0x0d"), "{err}");
}

#[test]
#[should_panic]
fn from_static_panics_on_an_injected_literal() {
    let _ = HeaderName::from_static("x\r\nInjected: yes");
}

#[test]
fn a_header_map_only_takes_validated_names() {
    let mut headers = HeaderMap::new();
    headers.insert("x-test", HeaderValue::from_static("a b\tc"));
    assert_eq!(headers.get("x-test").unwrap().to_str().unwrap(), "a b\tc");
    assert!(headers.remove("x-test").is_some());
    assert!(headers.get("x-test").is_none());
}
