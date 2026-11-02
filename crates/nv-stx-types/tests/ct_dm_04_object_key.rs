//! CT-DM-04 (object-key half; SEAM-02 §3.3, INV-DM-05, 0.16): `ObjectKey` validation.
//!
//! - PRESERVE: 1 byte and exactly 1,024 bytes are accepted; repeated and trailing slashes, `%2F` and both Unicode
//!   normalization forms are kept byte-exact and stay distinct.
//! - DENY: an empty key, 1,025 bytes and invalid UTF-8 are refused with their §6 variants; nothing is truncated.
//! - The `Debug` form never shows the key.

use nv_stx_types::DomainError;
use nv_stx_types::NameKind;
use nv_stx_types::name::ObjectKey;

#[test]
fn ct_dm_04_key_length_bounds() {
    // PRESERVE
    let one = ObjectKey::from_wire_bytes(b"a").expect("1 byte");
    assert_eq!(one.len(), 1);
    let max = vec![b'k'; 1024];
    let k = ObjectKey::from_wire_bytes(&max).expect("1024 bytes");
    assert_eq!(k.as_bytes(), &max[..]);
    // DENY
    assert_eq!(
        ObjectKey::from_wire_bytes(&vec![b'k'; 1025]).unwrap_err(),
        DomainError::KeyTooLong
    );
    assert_eq!(
        ObjectKey::from_wire_bytes(b"").unwrap_err(),
        DomainError::InvalidName {
            kind: NameKind::ObjectKey
        }
    );
}

#[test]
fn ct_dm_04_key_utf8() {
    assert_eq!(
        ObjectKey::from_wire_bytes(&[0x61, 0xff, 0x62]).unwrap_err(),
        DomainError::InvalidUtf8
    );
    // a 4-byte character at the very end of a 1,024-byte key is kept whole
    let mut b = vec![b'x'; 1020];
    b.extend_from_slice("😀".as_bytes());
    assert_eq!(
        ObjectKey::from_wire_bytes(&b).expect("1024 bytes").len(),
        1024
    );
}

#[test]
fn ct_dm_04_key_bytes_are_never_normalized() {
    let forms: [&[u8]; 6] = [
        b"a//b",
        b"a/b/",
        b"a/b",
        b"a%2Fb",
        "caf\u{e9}".as_bytes(),   // NFC
        "cafe\u{301}".as_bytes(), // NFD
    ];
    let keys: Vec<ObjectKey> = forms
        .iter()
        .map(|b| ObjectKey::from_wire_bytes(b).expect("valid"))
        .collect();
    for (k, b) in keys.iter().zip(forms) {
        assert_eq!(k.as_bytes(), b, "kept byte-exact");
    }
    for i in 0..keys.len() {
        for j in 0..keys.len() {
            assert_eq!(keys[i] == keys[j], i == j, "{i} vs {j} must stay distinct");
        }
    }
    // unsigned byte order, the LIST order
    let mut sorted = keys.clone();
    sorted.sort();
    let mut by_bytes = forms.to_vec();
    by_bytes.sort();
    assert_eq!(
        sorted.iter().map(ObjectKey::as_bytes).collect::<Vec<_>>(),
        by_bytes
    );
}

#[test]
fn ct_dm_04_key_debug_is_redacted() {
    let k = ObjectKey::from_wire_bytes(b"secret/tenant/file.txt").expect("valid");
    let d = format!("{k:?}");
    assert!(!d.contains("secret"), "key leaked through Debug: {d}");
    assert_eq!(d, "ObjectKey(<redacted len=22>)");
    // the explicit exposure path still gives the exact text
    assert_eq!(k.expose_for_namespace_log(), "secret/tenant/file.txt");
}
