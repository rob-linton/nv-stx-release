//! S4.23 piece B: [`super::grants`], the worker unit's host grant from `[dev_worker]`.
//!
//! - ALLOW: the operator's capabilities reach the grant (as far as the unit implements them), and a key naming the
//!   destination's namespace gets an egress; the files are 0600/0400 keys and a PEM anchor.
//! - DENY: no capabilities, no grant; a key with no namespace gets no egress; the egress of another namespace refuses
//!   the destination before any dial (SEAM-16 INV-EXT-15); a key file with group or other access, or anchors that are
//!   not PEM, stop the start, and no refusal shows the key.

#![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nv_stx_extension::broker::egress::PROFILE_HTTPS_WEBHOOK_V1;
use nv_stx_extension::supervisor::WorkerKey;

use super::grants;
use crate::config::{DevWebhookDestination, DevWebhooks, DevWorkerConfig};

/// A public, self-signed test CA certificate (no private key exists anywhere): only parsed as a trust anchor here,
/// never handshaken against.
const ANCHOR_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIBwjCCAWegAwIBAgIUOk1qVHLCh1DyM88fFs8rqI2dUbswCgYIKoZIzj0EAwIw
LTErMCkGA1UEAwwibnYtc3R4IHN0b3JhZ2Ugd2ViaG9vayB0ZXN0IGFuY2hvcjAg
Fw0yNjExMTQxMzI2MDRaGA8yMTI2MTAyMTEzMjYwNFowLTErMCkGA1UEAwwibnYt
c3R4IHN0b3JhZ2Ugd2ViaG9vayB0ZXN0IGFuY2hvcjBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABLT00ckb71J2ewdEET+Vo1DO4+3J2Ey+ukmfEaSIozZSx15OCWMw
SltTpIc1KO2/4aIENSv6w/ylRafx8MoYe3ajYzBhMB0GA1UdDgQWBBQ9tqEyj9yN
eqPTu9iOkG/RtPSOijAfBgNVHSMEGDAWgBQ9tqEyj9yNeqPTu9iOkG/RtPSOijAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAKBggqhkjOPQQDAgNJADBG
AiEAj6GUFFBExcLE4IPLDnTQTVyUwv9usucD6X/1UqPyF0YCIQD7eDxJV6VJa/VO
/lVEvdNSKaV4/JFwvFvlX7f4SAWbsA==
-----END CERTIFICATE-----
";

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";
const NS_A: [u8; 16] = [0xA1; 16];
const NS_B: [u8; 16] = [0xB2; 16];

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-storage-grants-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// `[dev_worker]` with `capabilities` and, in `dir`, one destination of namespace A (key of `key_mode`, anchors `pem`).
fn config(dir: &Path, capabilities: &[&str], key_mode: u32, pem: &[u8]) -> DevWorkerConfig {
    write(&dir.join("k"), KEY, key_mode);
    write(&dir.join("ca.pem"), pem, 0o644);
    DevWorkerConfig {
        exe: PathBuf::from("/w"),
        scratch: PathBuf::from("/s"),
        release_digest: [0x5a; 32],
        slot: None,
        committed: true,
        output_grant: None,
        capabilities: capabilities.iter().map(|c| (*c).to_owned()).collect(),
        webhooks: Some(DevWebhooks {
            trust_anchors: dir.join("ca.pem"),
            destinations: vec![DevWebhookDestination {
                name: "ops-hook".to_owned(),
                // a documentation address: never dialled here (the namespace refusal comes first)
                url: "https://192.0.2.7/in".to_owned(),
                key_file: dir.join("k"),
                namespace: NS_A,
            }],
        }),
        pre_publish: false,
        get_admit: false,
        put_inspect: false,
    }
}

fn key(namespace: Option<[u8; 16]>) -> WorkerKey {
    WorkerKey {
        binding: [1; 16],
        generation: 1,
        digest: [0x5a; 32],
        namespace,
    }
}

#[test]
fn the_grant_carries_the_operators_capabilities_and_an_egress_of_the_keys_namespace() {
    let d = scratch("allow");
    for mode in [0o600, 0o400] {
        let w = config(
            &d,
            &["log.emit", "egress:https-webhook-v1"],
            mode,
            ANCHOR_PEM.as_bytes(),
        );
        let resolve = grants(&w).unwrap().expect("capabilities give a grant");
        let g = resolve(&key(Some(NS_A))).unwrap();
        assert!(g.capabilities.contains("log.emit"));
        assert!(g.capabilities.contains("egress:https-webhook-v1"));
        assert_eq!(g.capabilities.len(), 2);
        assert!(g.egress.is_some(), "namespace A's key gets an egress");
        // DENY: a key with no namespace (the fixed development key) gets the capabilities and no egress
        assert!(resolve(&key(None)).unwrap().egress.is_none());
        // DENY (SEAM-16 INV-EXT-15): namespace B's egress is told A's destination does not exist, before any dial
        let other = resolve(&key(Some(NS_B))).unwrap().egress.unwrap();
        let far = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            other.request(PROFILE_HTTPS_WEBHOOK_V1, "ops-hook", "ev-1", b"{}", far),
            Err(nv_stx_extension_api::errors::ExtError::CapabilityDenied)
        );
        // the files are re-written by the next round, so a read-only key is made writable first
        std::fs::set_permissions(d.join("k"), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // DENY: no capabilities, no grant (every host call denied, as before)
    let w = config(&d, &[], 0o600, ANCHOR_PEM.as_bytes());
    assert!(grants(&w).unwrap().is_none());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn an_exposed_key_or_unusable_anchors_stop_the_start() {
    let d = scratch("deny");
    for mode in [0o644, 0o640, 0o604] {
        let w = config(
            &d,
            &["egress:https-webhook-v1"],
            mode,
            ANCHOR_PEM.as_bytes(),
        );
        let text = grants(&w).err().expect("refused").to_string();
        assert!(text.contains("group or others"), "{mode:o}: {text}");
        assert!(
            !text.contains("0123456789abcdef"),
            "a refusal shows the key: {text}"
        );
    }
    let w = config(&d, &["egress:https-webhook-v1"], 0o600, b"not pem");
    let text = grants(&w).err().expect("refused").to_string();
    assert!(text.contains("webhook_trust_anchors"), "{text}");
    let _ = std::fs::remove_dir_all(&d);
}
