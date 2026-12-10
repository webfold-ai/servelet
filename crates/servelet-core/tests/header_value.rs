//! `HeaderValue` is validated at construction: CR, LF, NUL, the other C0 controls and DEL
//! cannot be represented, so a value reflected into a response header cannot split it.
//!
//! RED on `origin/main` before the fix: every case in `control_bytes_are_refused` was accepted
//! (the old `FromStr`/`From<&str>` copied the bytes through), so `a\r\nInjected: yes` could be
//! written as two header lines.

use servelet_core::HeaderValue;

#[test]
fn control_bytes_are_refused() {
    // The header-injection cases first, then the rest of the C0 range and DEL.
    for bad in [
        "a\r\nInjected: yes",
        "a\rb",
        "a\nb",
        "a\0b",
        "a\x01b",
        "a\x1fb",
        "a\x7fb",
        "\r\n",
    ] {
        assert!(
            bad.parse::<HeaderValue>().is_err(),
            "{bad:?} was accepted by FromStr"
        );
        assert!(
            HeaderValue::try_from(bad).is_err(),
            "{bad:?} was accepted by TryFrom<&str>"
        );
        assert!(
            HeaderValue::from_bytes(bad.as_bytes()).is_err(),
            "{bad:?} was accepted by from_bytes"
        );
    }
}

#[test]
fn the_error_names_the_offending_byte_and_offset() {
    let err = HeaderValue::try_from("ok\r\nInjected: yes").unwrap_err();
    assert_eq!(err.byte(), b'\r');
    assert_eq!(err.index(), 2);
    assert!(err.to_string().contains("0x0d"), "{err}");
}

#[test]
fn visible_text_htab_and_obs_text_are_allowed() {
    for good in ["", "text/plain", "a b", "a\tb", "caf\u{e9}", "Bearer abc.DEF-123"] {
        assert!(
            HeaderValue::try_from(good).is_ok(),
            "{good:?} was refused but is a legal field value"
        );
    }
    // obs-text (0x80-0xFF) is legal in a field value (RFC 9110 5.5); it is just not UTF-8.
    assert!(HeaderValue::from_bytes(vec![b'a', 0x80, 0xff]).is_ok());
}

#[test]
#[should_panic(expected = "invalid static header value")]
fn from_static_refuses_an_injection() {
    let _ = HeaderValue::from_static("a\r\nInjected: yes");
}

#[test]
fn a_constructed_value_keeps_its_exact_bytes() {
    let value = HeaderValue::from_static("a b\tc");
    assert_eq!(value.as_bytes(), b"a b\tc");
}
