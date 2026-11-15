//! S1.18 issuer codecs (nv-stx5's SEAM-03 ruling Q1: the login is canonical before encoding, by one normaliser): the
//! PrincipalByLoginName `0x05` key built from `nv_stx_auth::local::canonical_login` equals the bytes pinned by hand.
//! CP-019 links both crates (nv-stx-metadata never depends on nv-stx-auth, SEAM-03 OD-MD-25), so the join is tested here.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use nv_stx_auth::local::canonical_login;
use nv_stx_metadata::authority::LoginNameKey;

/// Realm `71…71`, login `root`: `01 20 00 05 ‖ realm ‖ 72 6f 6f 74 ‖ 00 01` (the same pin as nv-stx-metadata's
/// `s118_local_account_key_bytes_are_pinned`, written out again here as this test's own oracle).
const ROOT_KEY: [u8; 26] = [
    0x01, 0x20, 0x00, 0x05, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71, 0x71,
    0x71, 0x71, 0x71, 0x71, 0x72, 0x6f, 0x6f, 0x74, 0x00, 0x01,
];

fn key_of(login: &str) -> Vec<u8> {
    let login = canonical_login(login).unwrap();
    LoginNameKey {
        realm_id: [0x71; 16],
        login: login.as_str().as_bytes().to_vec(),
    }
    .key_bytes()
    .unwrap()
}

/// PRESERVE: the canonical login's key is the pinned bytes, and decodes back to the canonical bytes. DENY: a spelling
/// the normaliser refuses (case, padding) never reaches a key, so it cannot name another row of the same account.
#[test]
fn s118_the_key_from_a_canonical_login_is_the_pinned_bytes() {
    let k = key_of("root");
    assert_eq!(k, ROOT_KEY);
    assert_eq!(LoginNameKey::decode(&k).unwrap().login, b"root");
    for spelling in ["Root", "ROOT", " root", "root "] {
        assert!(canonical_login(spelling).is_err(), "{spelling:?}");
    }
    // another canonical login is another key under the same realm prefix
    let other = key_of("root.2");
    assert_ne!(other, ROOT_KEY);
    assert_eq!(&other[..20], &ROOT_KEY[..20]);
}
