#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use super::*;

/// A 16-byte key, SEAM-20 §3.16's shortest.
const KEY: &str = "k-0123456789abcd";

fn intent() -> PoolAdoptIntent {
    PoolAdoptIntent {
        actor: PrincipalId::from_bytes([0x11; 16]).unwrap(),
        key: KEY.to_owned(),
        binding_digest: [0x22; 32],
        request_id: [0x33; 16],
    }
}

/// The intent's payload laid by hand from the module docs' rule, independently of the codec: a map of four entries
/// (0xa4), keys 1..4 in order, a 16-byte bstr (0x50), a 16-byte tstr (0x70), a 32-byte bstr (0x58 0x20), a 16-byte bstr.
fn golden() -> Vec<u8> {
    let mut b = vec![0xa4, 0x01, 0x50];
    b.extend([0x11; 16]);
    b.extend([0x02, 0x70]);
    b.extend(KEY.as_bytes());
    b.extend([0x03, 0x58, 0x20]);
    b.extend([0x22; 32]);
    b.extend([0x04, 0x50]);
    b.extend([0x33; 16]);
    b
}

/// ALLOW: the intent encodes to the hand-laid bytes and decodes back field for field.
#[test]
fn the_intent_matches_its_golden_and_round_trips() {
    assert_eq!(encode_intent(&intent()).unwrap(), golden());
    assert_eq!(
        decode_intent(&golden(), INTENT_PAYLOAD_VERSION).unwrap(),
        intent()
    );
}

/// DENY: another payload version, bytes that are not dCBOR, a missing, extra or unknown key, a wrong-length or
/// all-zero ID, a key outside SEAM-20's rule are refused; nothing is skipped.
#[test]
fn a_malformed_intent_is_refused() {
    assert_eq!(
        decode_intent(&golden(), 2),
        Err(IntentCodecError::UnknownPayloadVersion(2))
    );
    assert!(matches!(
        decode_intent(&[0xff], INTENT_PAYLOAD_VERSION),
        Err(IntentCodecError::Malformed(_))
    ));
    let rule = |b: &[u8]| {
        matches!(
            decode_intent(b, INTENT_PAYLOAD_VERSION),
            Err(IntentCodecError::Rule(_))
        )
    };
    // three entries: key 4 dropped
    let mut b = golden();
    b[0] = 0xa3;
    b.truncate(b.len() - 18);
    assert!(rule(&b));
    // a fifth key, 5 => 0
    let mut b = golden();
    b[0] = 0xa5;
    b.extend([0x05, 0x00]);
    assert!(rule(&b));
    // an all-zero actor
    let mut b = golden();
    b[3..19].fill(0);
    assert!(rule(&b));
    // an all-zero request ID
    let mut b = golden();
    let n = b.len();
    b[n - 16..].fill(0);
    assert!(rule(&b));
    // a 15-byte actor: 0x4f and one byte fewer
    let mut b = golden();
    b[2] = 0x4f;
    b.remove(3);
    assert!(rule(&b));
    // a key with a space (outside SEAM-20 §3.16's characters)
    let mut b = golden();
    b[22] = b' ';
    assert!(rule(&b));
    // the encoder refuses what the decoder would
    let bad = PoolAdoptIntent {
        key: String::new(),
        ..intent()
    };
    assert!(matches!(
        encode_intent(&bad),
        Err(IntentCodecError::Rule(_))
    ));
    let bad = PoolAdoptIntent {
        request_id: [0; 16],
        ..intent()
    };
    assert!(matches!(
        encode_intent(&bad),
        Err(IntentCodecError::Rule(_))
    ));
}

/// ALLOW: an absolute mount and a canonical UUID in either case pass; the UUID text round-trips lowercased.
/// DENY: a relative or empty mount, one with a control character or over the bound, and every non-canonical or nil
/// UUID name their field.
#[test]
fn the_body_check_names_the_refused_field() {
    let ok = StoragePoolAdopt {
        mount: "/mnt/kingston1tb".to_owned(),
        fs_uuid: "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0".to_owned(),
    };
    let v = check_body(&ok).unwrap();
    assert_eq!(v.mount, "/mnt/kingston1tb");
    assert_eq!(
        uuid_text(&v.fs_uuid),
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
    );
    for mount in [
        String::new(),
        "mnt/x".to_owned(),
        "/mnt/a\tb".to_owned(),
        format!("/{}", "a".repeat(MAX_MOUNT_BYTES)),
    ] {
        let b = StoragePoolAdopt {
            mount,
            ..ok.clone()
        };
        assert_eq!(check_body(&b), Err(FIELD_MOUNT));
    }
    for u in [
        "",
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f",
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0-",
        "0f1e2d3c+4b5a-6978-8796-a5b4c3d2e1f0",
        "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fg",
        "00000000-0000-0000-0000-000000000000",
    ] {
        let b = StoragePoolAdopt {
            fs_uuid: u.to_owned(),
            ..ok.clone()
        };
        assert_eq!(check_body(&b), Err(FIELD_FS_UUID), "{u}");
    }
    // an unknown member is refused by the parser
    assert!(
        serde_json::from_str::<StoragePoolAdopt>(r#"{"mount":"/m","fs_uuid":"x","y":1}"#).is_err()
    );
}

/// The adopt target names the node exactly; any other target is not this route.
#[test]
fn the_adopt_target_is_parsed_exactly() {
    assert_eq!(adopt_target_node(&adopt_path("nd_x")), Some("nd_x"));
    for t in [
        "/v1/system/nodes//storage-pools/adopt",
        "/v1/system/nodes/a/b/storage-pools/adopt",
        "/v1/system/nodes/nd_x/storage-pools/adopt?x=1",
        "/v1/system/nodes/nd_x/storage-pools",
    ] {
        assert_eq!(adopt_target_node(t), None, "{t}");
    }
}
