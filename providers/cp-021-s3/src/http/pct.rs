//! The single percent-decoding of SEAM-07 §3.6.2: "single percent-decoding for the key". It is the one decoder CP-021
//! has: the operation's bucket and key and the SigV4 canonical-URI step (lane nv-stx7's `sigv4`) both use it, so the two
//! can never disagree.
//!
//! `%XX` needs exactly two hex digits. A malformed escape is refused, never passed through. `+` is a literal plus,
//! never a space. Nothing is normalised: no dot segments, no slash merging, no Unicode normalisation. Decoding happens
//! once: `%252F` gives `%2F`, not `/`.

/// Why bytes could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PctError {
    /// `%` not followed by two hex digits.
    MalformedEscape,
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => b.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// The one implementation: decode `raw` exactly once, handing each decoded byte to `emit` in order. It allocates
/// nothing, so the SigV4 canonical URI and query can re-encode into a reused per-connection buffer (plan §5.2).
///
/// On error, `emit` has already seen the bytes before the malformed escape; the caller discards them.
///
/// # Errors
/// [`PctError::MalformedEscape`] for `%` not followed by two hex digits.
pub fn decode_each(raw: &[u8], mut emit: impl FnMut(u8)) -> Result<(), PctError> {
    let mut it = raw.iter();
    while let Some(&b) = it.next() {
        if b == b'%' {
            let hi = it.next().copied().and_then(hex);
            let lo = it.next().copied().and_then(hex);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(PctError::MalformedEscape);
            };
            emit(hi.wrapping_shl(4) | lo);
        } else {
            emit(b);
        }
    }
    Ok(())
}

/// Decode `raw` exactly once into a new buffer (a thin wrapper over [`decode_each`]).
///
/// # Errors
/// [`PctError::MalformedEscape`] for `%` not followed by two hex digits.
pub fn decode_once(raw: &[u8]) -> Result<Vec<u8>, PctError> {
    let mut out = Vec::with_capacity(raw.len());
    decode_each(raw, |b| out.push(b))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_decode_exactly_once() {
        assert_eq!(decode_once(b"a%2Fb").unwrap(), b"a/b");
        assert_eq!(decode_once(b"%7e%7E~").unwrap(), b"~~~");
        assert_eq!(decode_once(b"a+b").unwrap(), b"a+b");
        assert_eq!(decode_once(b"%252F").unwrap(), b"%2F");
        assert_eq!(decode_once("é".as_bytes()).unwrap(), "é".as_bytes());
        assert_eq!(decode_once(b"%C3%A9").unwrap(), "é".as_bytes());
        // Nothing is normalised.
        assert_eq!(decode_once(b"/a//./b/../c/").unwrap(), b"/a//./b/../c/");
        assert_eq!(decode_once(b"").unwrap(), b"");
    }

    #[test]
    fn a_malformed_escape_is_refused_and_its_well_formed_twin_decodes() {
        for bad in [&b"%"[..], b"a%", b"%2", b"%G1", b"%1G", b"%%41"] {
            assert_eq!(decode_once(bad), Err(PctError::MalformedEscape), "{bad:?}");
        }
        for good in [&b"%25"[..], b"a%41", b"%20", b"%41%41"] {
            assert!(decode_once(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn decode_each_emits_what_decode_once_returns_and_refuses_alike() {
        for raw in [
            &b"a%2Fb+c"[..],
            b"%252F",
            b"%C3%A9/x",
            b"",
            b"%",
            b"a%G1",
            b"%2",
        ] {
            let mut got = Vec::new();
            let each = decode_each(raw, |b| got.push(b));
            match decode_once(raw) {
                Ok(v) => {
                    assert_eq!(each, Ok(()), "{raw:?}");
                    assert_eq!(got, v, "{raw:?}");
                }
                Err(e) => assert_eq!(each, Err(e), "{raw:?}"),
            }
        }
    }
}
