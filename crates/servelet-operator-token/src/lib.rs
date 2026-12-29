//! Independent, operator-provisioned bearer admission only.
//!
//! This is not OIDC, user authentication, session management, tenant isolation,
//! role policy or a credential issuer. Mount behind a trusted TLS boundary and
//! configure per-service secrets with an external secret manager. Do not log
//! or store caller credentials, and do not use this gate for hosted users.
#![no_std]
#![forbid(unsafe_code)]

use subtle::ConstantTimeEq;

/// Stable wire/interface values for existing native and WASM hosts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Admission {
    /// Operator secret absent, invalid or obviously weak. Fail closed.
    Unconfigured = 0,
    /// Exact configured secret matches an exact Bearer credential.
    Admitted = 1,
    /// Missing, invalid or unmatched credential.
    Rejected = 2,
}

/// Validate the initial service token policy, then compare the bearer value.
/// Tokens must be generated from 32 independent random bytes (64 lower hex).
/// Format and trivial repetition checks do not establish actual entropy.
/// Only the fixed-length secret comparison is constant-time; this function
/// deliberately distinguishes configured readiness from credential refusal.
/// Neither input is copied, retained, printed or returned.
///
/// The caller must reject multiple Authorization header values before calling.
pub fn authorize(secret: &str, authorization: &str) -> Admission {
    let bytes = secret.as_bytes();
    if bytes.len() != 64 {
        return Admission::Unconfigured;
    }
    // Exactly the prior eight-distinct-symbol lower-hex check, without a
    // BTreeSet allocation or a new hashing/crypto implementation.
    let mut mask = 0_u16;
    for &b in bytes {
        let bit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => 10 + b - b'a',
            _ => return Admission::Unconfigured,
        };
        mask |= 1_u16 << bit;
    }
    if mask.count_ones() < 8
        || (1..=32).any(|p| 64 % p == 0 && (p..64).all(|i| bytes[i] == bytes[i - p]))
    {
        return Admission::Unconfigured;
    }
    let Some(token) = authorization.strip_prefix("Bearer ") else {
        return Admission::Rejected;
    };
    if token.len() != 64 || !bool::from(bytes.ct_eq(token.as_bytes())) {
        return Admission::Rejected;
    }
    Admission::Admitted
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, format, string::String};
    // Public synthetic test vector, never use as a real credential.
    const GOOD: &str = "0123456789abcdeffedcba9876543210abcdef01234567890f1e2d3c4b5a6978";
    fn previous(s: &str, a: &str) -> u8 {
        let s = s.as_bytes();
        if s.len() != 64
            || !s
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            || s.iter().copied().collect::<BTreeSet<_>>().len() < 8
            || (1..=32).any(|p| 64 % p == 0 && (p..64).all(|i| s[i] == s[i % p]))
        {
            return 0;
        }
        let Some(t) = a.strip_prefix("Bearer ") else {
            return 2;
        };
        if t.len() != 64 || !bool::from(s.ct_eq(t.as_bytes())) {
            2
        } else {
            1
        }
    }
    #[test]
    fn explicit_policies() {
        assert_eq!(GOOD.len(), 64);
        assert_eq!(
            authorize(GOOD, &format!("Bearer {GOOD}")),
            Admission::Admitted
        );
        for auth in ["", "Basic a", "bearer a", "Bearer ", "Bearer  "] {
            assert_eq!(authorize(GOOD, auth), Admission::Rejected)
        }
        for secret in [
            "",
            "a",
            &"a".repeat(64),
            &"0123456789abcdef".repeat(4),
            &GOOD.to_ascii_uppercase(),
            &format!("{GOOD}\n"),
        ] {
            assert_eq!(
                authorize(secret, &format!("Bearer {secret}")),
                Admission::Unconfigured
            );
        }
    }
    #[test]
    fn parity_with_all_existing_host_gate_forms() {
        let mut seed = 0x5e1f_10d0_1900_1234u64;
        for n in 0..2048usize {
            let mut s = String::new();
            let alphabet = b"0123456789abcdef";
            for _ in 0..(n % 79) {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                s.push(alphabet[(seed >> 32) as usize % 16] as char);
            }
            let a = format!("Bearer {s}");
            for auth in [
                &a[..],
                "",
                GOOD,
                &format!("Bearer {GOOD}"),
                &format!("Bearer {s}x"),
            ] {
                assert_eq!(authorize(&s, auth) as u8, previous(&s, auth));
            }
        }
        for p in [1, 2, 4, 8, 16, 32] {
            let s = GOOD[..p].repeat(64 / p);
            assert_eq!(
                authorize(&s, &format!("Bearer {s}")) as u8,
                previous(&s, &format!("Bearer {s}"))
            );
        }
        for i in 0..64 {
            let mut s = String::from(GOOD);
            s.replace_range(i..i + 1, if &GOOD[i..i + 1] == "a" { "b" } else { "a" });
            assert_eq!(authorize(GOOD, &format!("Bearer {s}")), Admission::Rejected);
        }
    }
}
