//! CT-DEP-54 (unit part; SEAM-19 §3.6-§3.7, SEAM-17 §3.21.1): the per-launch supervisor-channel instance token.
//!
//! - The environment form is exactly 64 lowercase hex characters; 63 or 65 characters, upper case, a non-hex
//!   character, a non-UTF-8 value, an absent variable and the all-zero value are refused (deny), and a well-formed
//!   value is accepted (allow).
//! - The wire form is exactly 32 bytes, never all zero.
//! - Comparison accepts only the identical 32 bytes.
//! - `Debug` prints no byte of the token.
//!
//! The vectors are fixed literals written here, not derived from the crate's own encoder.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::ffi::OsStr;

use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken, InstanceTokenError};

/// 32 obviously fake bytes 0x00, 0x11, .., 0xff, 0x00, .. (fixed test vector, not a secret).
const HEX: &str = "00112233445566778899aabbccddeeff0123456789abcdef0f1e2d3c4b5a6978";
const BYTES: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];

#[test]
fn ct_dep_54_env_name_is_fixed() {
    assert_eq!(INSTANCE_TOKEN_ENV, "NVSTX_INSTANCE_TOKEN");
}

#[test]
fn ct_dep_54_env_allow_lowercase_hex() {
    let t = InstanceToken::from_env_value(HEX).unwrap();
    assert_eq!(t.wire_bytes(), &BYTES);
    assert_eq!(t.env_value(), HEX);
    let t = InstanceToken::from_env(Some(OsStr::new(HEX))).unwrap();
    assert_eq!(t.wire_bytes(), &BYTES);
}

#[test]
fn ct_dep_54_env_deny_63_and_65_chars() {
    assert_eq!(
        InstanceToken::from_env_value(&HEX[..63]).unwrap_err(),
        InstanceTokenError::Length { got: 63 }
    );
    assert_eq!(
        InstanceToken::from_env_value(&format!("{HEX}0")).unwrap_err(),
        InstanceTokenError::Length { got: 65 }
    );
    assert_eq!(
        InstanceToken::from_env_value("").unwrap_err(),
        InstanceTokenError::Length { got: 0 }
    );
}

#[test]
fn ct_dep_54_env_deny_upper_case() {
    let upper = HEX.to_ascii_uppercase();
    assert_ne!(upper, HEX);
    assert_eq!(
        InstanceToken::from_env_value(&upper).unwrap_err(),
        InstanceTokenError::NotLowerHex
    );
    // One upper-case digit is enough.
    let one = format!("{}A{}", &HEX[..20], &HEX[21..]);
    assert_eq!(
        InstanceToken::from_env_value(&one).unwrap_err(),
        InstanceTokenError::NotLowerHex
    );
}

#[test]
fn ct_dep_54_env_deny_non_hex() {
    for bad in ['g', 'z', ' ', '-', '+'] {
        let s = format!("{}{bad}{}", &HEX[..10], &HEX[11..]);
        assert_eq!(s.len(), 64);
        assert_eq!(
            InstanceToken::from_env_value(&s).unwrap_err(),
            InstanceTokenError::NotLowerHex,
            "{bad:?}"
        );
    }
    // 64 bytes that are 32 two-byte characters: right byte length, not hex.
    let wide = "é".repeat(32);
    assert_eq!(wide.len(), 64);
    assert_eq!(
        InstanceToken::from_env_value(&wide).unwrap_err(),
        InstanceTokenError::NotLowerHex
    );
}

#[test]
fn ct_dep_54_env_deny_zero_and_missing() {
    assert_eq!(
        InstanceToken::from_env_value(&"0".repeat(64)).unwrap_err(),
        InstanceTokenError::AllZero
    );
    assert_eq!(
        InstanceToken::from_env(None).unwrap_err(),
        InstanceTokenError::Missing
    );
}

#[cfg(unix)]
#[test]
fn ct_dep_54_env_deny_not_utf8() {
    use std::os::unix::ffi::OsStrExt;
    let mut raw = HEX.as_bytes().to_vec();
    raw[5] = 0xff;
    assert_eq!(
        InstanceToken::from_env(Some(OsStr::from_bytes(&raw))).unwrap_err(),
        InstanceTokenError::NotLowerHex
    );
}

#[test]
fn ct_dep_54_wire_deny_length_and_zero_allow_32() {
    assert_eq!(
        InstanceToken::from_wire(&BYTES[..31]).unwrap_err(),
        InstanceTokenError::Length { got: 31 }
    );
    let mut long = BYTES.to_vec();
    long.push(1);
    assert_eq!(
        InstanceToken::from_wire(&long).unwrap_err(),
        InstanceTokenError::Length { got: 33 }
    );
    assert_eq!(
        InstanceToken::from_wire(&[]).unwrap_err(),
        InstanceTokenError::Length { got: 0 }
    );
    assert_eq!(
        InstanceToken::from_wire(&[0u8; 32]).unwrap_err(),
        InstanceTokenError::AllZero
    );
    let t = InstanceToken::from_wire(&BYTES).unwrap();
    assert_eq!(t.env_value(), HEX);
}

#[test]
fn ct_dep_54_matches_only_the_same_bytes() {
    let t = InstanceToken::from_wire(&BYTES).unwrap();
    assert!(t.matches_wire(&BYTES));
    for i in 0..32 {
        let mut other = BYTES;
        other[i] ^= 0x01;
        assert!(!t.matches_wire(&other), "byte {i}");
    }
    assert!(!t.matches_wire(&BYTES[..31]));
    assert!(!t.matches_wire(&[]));
    let mut long = BYTES.to_vec();
    long.push(0);
    assert!(!t.matches_wire(&long));
}

#[test]
fn ct_dep_54_generate_is_fresh_per_launch() {
    let a = InstanceToken::generate().unwrap();
    let b = InstanceToken::generate().unwrap();
    assert!(a.wire_bytes().iter().any(|x| *x != 0));
    assert!(
        !a.matches_wire(b.wire_bytes()),
        "two launches drew the same token"
    );
    // The environment form round-trips through the role's parser.
    let back = InstanceToken::from_env_value(&a.env_value()).unwrap();
    assert!(a.matches_wire(back.wire_bytes()));
    assert_eq!(a.env_value().len(), 64);
    assert!(
        a.env_value()
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
}

#[test]
fn ct_dep_54_debug_redacts_the_token() {
    let t = InstanceToken::from_wire(&BYTES).unwrap();
    let d = format!("{t:?}");
    assert_eq!(d, "InstanceToken(<redacted>)");
    let alt = format!("{t:#?}");
    assert!(
        !alt.contains(HEX) && !alt.contains("ccddee") && !alt.contains("204"),
        "{alt}"
    );
}
