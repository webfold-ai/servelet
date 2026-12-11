const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// ── SHA-1 (RFC 3174) — needed only for the handshake's Sec-WebSocket-Accept ──

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1BBCDC)
            } else {
                (b ^ c ^ d, 0xCA62C1D6)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

const BASE64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied();
        let b2 = chunk.get(2).copied();
        out.push(BASE64_ALPHABET[(b0 >> 2) as usize] as char);
        out.push(BASE64_ALPHABET[(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)) as usize] as char);
        out.push(match b1 {
            Some(b1) => BASE64_ALPHABET[(((b1 & 0x0F) << 2) | (b2.unwrap_or(0) >> 6)) as usize] as char,
            None => '=',
        });
        out.push(match b2 {
            Some(b2) => BASE64_ALPHABET[(b2 & 0x3F) as usize] as char,
            None => '=',
        });
    }
    out
}

/// The `Sec-WebSocket-Accept` value a server must return for a given client `Sec-WebSocket-Key`
/// — `base64(sha1(key + WS_GUID))`, RFC 6455 §1.3.
pub fn compute_accept_key(client_key: &str) -> String {
    let mut input = client_key.as_bytes().to_vec();
    input.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1(&input))
}

/// A random-enough `Sec-WebSocket-Key` — 16 bytes, base64-encoded. Doesn't need to be
/// cryptographically unpredictable (RFC 6455 only requires it to look plausible to a
/// non-WebSocket-aware intermediary, not resist an attacker), so a clock-seeded splitmix64
/// draw is fine — matches this crate's other non-cryptographic randomness (the load balancer's
/// `Random`/`Weighted` picks).
pub fn generate_key() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut bytes = [0u8; 16];
    let mut x = now;
    for chunk in bytes.chunks_mut(8) {
        x = super::splitmix64(x);
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    base64_encode(&bytes)
}

/// Decode one base64 string, strictly: 4-character groups, `=` only as padding at the end.
/// `None` on any byte outside the alphabet or a misplaced pad.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let value = |b: u8| BASE64_ALPHABET.iter().position(|&c| c == b).map(|i| i as u8);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let mut padded = false;
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last_group = index + 1 == bytes.len() / 4;
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                // Padding exists only at the end of the last group, and never in slot 0/1.
                if !last_group || i < 2 || padded && i != 3 {
                    return None;
                }
                pad += 1;
                padded = true;
                vals[i] = 0;
            } else {
                if padded {
                    return None;
                }
                vals[i] = value(b)?;
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Some(out)
}

/// RFC 6455 §4.2.1 item 5: a client's `Sec-WebSocket-Key` is base64 of a 16-byte nonce.
pub fn is_valid_client_key(key: &str) -> bool {
    base64_decode(key).map(|decoded| decoded.len() == 16).unwrap_or(false)
}

#[cfg(test)]
mod base64_tests {
    #[test]
    fn the_base64_decoder_is_strict() {
        use super::base64_decode;
        // RFC 6455 section 1.3's example key.
        const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
        assert_eq!(base64_decode(KEY).unwrap().len(), 16);
        assert!(base64_decode("").unwrap().is_empty());
        for bad in ["a", "abc", "ab=c", "=abc", "ab==cd==", "a b c d"] {
            assert!(base64_decode(bad).is_none(), "{bad:?} decoded");
        }
    }
}
