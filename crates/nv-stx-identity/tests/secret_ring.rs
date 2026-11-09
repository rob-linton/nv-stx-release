//! Service secret-ring delivery (P9r 9r-1; SEAM-13 §3.19 rules 1-5, `nv_stx_identity::secrets`). Every DENY departs
//! from the legitimate envelope by one input and leaves the installed floor unchanged; the legitimate envelope still
//! installs on the same setup afterwards.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

#[path = "support/cluster_pki.rs"]
mod pki;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_dcbor::DValue;
use nv_stx_dcbor::cose::{CoseAlg, Sign1Header, sign1, verify1};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore, Zeroizing};
use nv_stx_identity::secrets::{
    CONTENT_TYPE, RING_CAP, RingError, RingInstall, RingKey, RingKeyState, RingPurpose,
    RingRecipient, RingScope, ServiceSecretRing, floor_name, install_ring, seal_ring,
};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, VerifiedTrustBundle, cert_spki_sha256,
    verify_trust_bundle,
};
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as SUITE;
use rustls::crypto::hpke::{Hpke, HpkePublicKey};

const NOW_S: u64 = 1_800_000_000;
const NOW_MS: u64 = NOW_S * 1000;
const CLUSTER: [u8; 16] = [0x5C; 16];
const ADM_ID: [u8; 16] = [0x4D; 16];
const RECIPIENT_KEY: &str = "ring-recipient";
const SERIAL: &[u8] = &[0x01, 0x23, 0x45, 0x67];
const OTHER_SERIAL: &[u8] = &[0x01, 0x23, 0x45, 0x68];
const S3: RingPurpose = RingPurpose::S3CredentialSeal;
/// The admission content type (`decision::codec::CONTENT_TYPE`).
const DECISION_CONTENT_TYPE: &str = "application/nvstx-admission+cbor;v=1";

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-secret-ring-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap()
}

fn signer(k: &EcdsaKeyPair) -> impl FnOnce(&[u8]) -> Option<Vec<u8>> + '_ {
    move |tbs: &[u8]| {
        k.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    }
}

/// One cluster with one `admission-sign` member, and the recipient's role key store holding its ring-recipient key.
struct World {
    bundle: VerifiedTrustBundle,
    /// The same cluster one bundle later, with the admission member's key retired.
    retired_bundle: VerifiedTrustBundle,
    adm: EcdsaKeyPair,
    keys_dir: PathBuf,
    store: FileKeyStore,
    recipient_spki: Vec<u8>,
}

impl World {
    fn new(tag: &str) -> Self {
        let root = pki::new_root(NOW_S - 3600, NOW_S + 86_400 * 365).unwrap();
        let svc_ca = root
            .issue_ca(pki::SVC_CA_CN, NOW_S - 3600, NOW_S + 86_400 * 30)
            .unwrap();
        let adm = key();
        let adm_cert = root
            .issue_leaf(
                adm.public_key().as_ref(),
                "admission member",
                None,
                NOW_S - 3600,
                NOW_S + 86_400 * 30,
            )
            .unwrap();
        let content = TrustBundleContent {
            trust_domain: "prod".to_owned(),
            cluster_id: CLUSTER,
            generation: 3,
            issued_at_ms: NOW_MS,
            planes: vec![(Plane::Svc, vec![svc_ca.cert_der().to_vec()])],
            members: vec![BundleMember {
                id: ADM_ID,
                node: [0x12; 16],
                cert: adm_cert.clone(),
                capabilities: vec![Capability::AdmissionSign],
            }],
            feed_signers: Vec::new(),
            retired: Vec::new(),
            min_peer_bundle: 1,
            nvidia_roots: Vec::new(),
        };
        let bytes = root.sign_bundle(&content).unwrap();
        let bundle = verify_trust_bundle(&bytes, &root.pin().unwrap()).unwrap();
        let mut retired = content.clone();
        retired.generation = 4;
        retired.retired = vec![cert_spki_sha256(&adm_cert).unwrap()];
        let bytes = root.sign_bundle(&retired).unwrap();
        let retired_bundle = verify_trust_bundle(&bytes, &root.pin().unwrap()).unwrap();
        let keys_dir = scratch(tag).join("keys");
        let store = FileKeyStore::create(&keys_dir).unwrap();
        let recipient_spki = store.generate(RECIPIENT_KEY).unwrap();
        Self {
            bundle,
            retired_bundle,
            adm,
            keys_dir,
            store,
            recipient_spki,
        }
    }

    fn recipient<'a>(&'a self, store: &'a FileKeyStore, serial: &'a [u8]) -> RingRecipient<'a> {
        RingRecipient {
            store,
            key_name: RECIPIENT_KEY,
            leaf_serial: serial,
        }
    }

    /// The legitimate envelope of generation `generation`, sealed to this recipient and signed by the member.
    fn envelope(&self, generation: u64) -> Vec<u8> {
        seal_ring(
            &ring(generation),
            &self.recipient_spki,
            SERIAL,
            signer(&self.adm),
        )
        .unwrap()
    }

    fn install(&self, bytes: &[u8], serial: &[u8]) -> Result<RingInstall, RingError> {
        install_ring(
            bytes,
            &self.bundle,
            &self.recipient(&self.store, serial),
            S3,
            RingScope::Cluster,
            NOW_MS,
        )
    }

    fn floor_file(&self) -> PathBuf {
        self.keys_dir
            .join(format!("{}.gen", floor_name(S3, RingScope::Cluster)))
    }

    fn floor(&self) -> Option<u64> {
        fs::read(self.floor_file())
            .ok()
            .map(|b| u64::from_be_bytes(b.as_slice().try_into().unwrap()))
    }
}

fn ring(generation: u64) -> ServiceSecretRing {
    ServiceSecretRing {
        purpose: S3,
        scope: RingScope::Cluster,
        generation,
        keys: vec![
            RingKey {
                key_id: 7,
                state: RingKeyState::Active,
                not_after_ms: NOW_MS + 7 * 86_400_000,
                secret: Zeroizing::new([0xA7; 32]),
            },
            RingKey {
                key_id: 6,
                state: RingKeyState::VerifyOnly,
                not_after_ms: NOW_MS + 86_400_000,
                secret: Zeroizing::new([0xA6; 32]),
            },
        ],
    }
}

/// The envelope payload, as signed.
fn payload_of(bytes: &[u8]) -> DValue {
    verify1(bytes, 8192, b"", |_, _, _| true).unwrap().payload
}

/// Re-signs `payload` by `k` under `content_type` (an attacker holding a member key, or the member signing something
/// else); `x5chain` adds a header label.
fn resign(payload: &DValue, k: &EcdsaKeyPair, content_type: &str, x5chain: bool) -> Vec<u8> {
    let mut h = Sign1Header::new(CoseAlg::Es256);
    h.content_type = Some(content_type.to_owned());
    if x5chain {
        h.x5chain = vec![vec![0x30, 0x00]];
    }
    sign1(&h, payload, b"", signer(k)).unwrap()
}

/// `payload` with envelope key `key` replaced by `f(old)`.
fn with(payload: &DValue, key: u64, f: impl Fn(&DValue) -> DValue) -> DValue {
    let DValue::Map(entries) = payload else {
        panic!("payload is a map")
    };
    DValue::Map(
        entries
            .iter()
            .map(|(k, v)| {
                if *k == DValue::Uint(key) {
                    (k.clone(), f(v))
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect::<Vec<_>>(),
    )
}

fn flip_last_bit(v: &DValue) -> DValue {
    let DValue::Bytes(b) = v else { panic!("bytes") };
    let mut b = b.clone();
    *b.last_mut().unwrap() ^= 0x01;
    DValue::Bytes(b)
}

fn assert_refused(r: Result<RingInstall, RingError>, code: IdCode, what: &str) -> RingError {
    let e = r.expect_err(what);
    assert_eq!(e.code(), code, "{what}: {e}");
    e
}

/// The legitimate case still installs (or is the same generation again) after a deny.
fn still_opens(w: &World, generation: u64) {
    let r = w.install(&w.envelope(generation), SERIAL).unwrap();
    assert_eq!(r.ring().generation, generation);
}

#[test]
fn allow_open_and_install_then_redelivery_is_a_no_op() {
    let w = World::new("allow");
    assert_eq!(w.floor(), None);
    let env = w.envelope(2);
    let RingInstall::Advanced(r) = w.install(&env, SERIAL).unwrap() else {
        panic!("first delivery installs")
    };
    assert_eq!(
        (r.purpose, r.scope, r.generation),
        (S3, RingScope::Cluster, 2)
    );
    let got: Vec<_> = r
        .keys
        .iter()
        .map(|k| (k.key_id, k.state, k.not_after_ms, *k.secret))
        .collect();
    assert_eq!(
        got,
        vec![
            (7, RingKeyState::Active, NOW_MS + 7 * 86_400_000, [0xA7; 32]),
            (6, RingKeyState::VerifyOnly, NOW_MS + 86_400_000, [0xA6; 32]),
        ]
    );
    // SEAM-13 INV-ID-14: no key bytes in Debug
    assert!(!format!("{r:?}").contains("167"), "a secret byte leaked");
    assert_eq!(w.floor(), Some(2));
    let mode = fs::metadata(w.floor_file()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Re-delivery of the same generation (the same bytes, or a fresh seal of it): unchanged, the ring returned.
    for again in [env, w.envelope(2)] {
        let RingInstall::Unchanged(r) = w.install(&again, SERIAL).unwrap() else {
            panic!("an equal generation is a no-op")
        };
        assert_eq!(r.generation, 2);
        assert_eq!(*r.keys[0].secret, [0xA7; 32]);
        assert_eq!(w.floor(), Some(2));
    }
    // A higher generation advances.
    assert!(matches!(
        w.install(&w.envelope(3), SERIAL).unwrap(),
        RingInstall::Advanced(_)
    ));
    assert_eq!(w.floor(), Some(3));
}

#[test]
fn deny_a_non_member_or_a_bad_signature() {
    let w = World::new("sig");
    let payload = payload_of(&w.envelope(2));
    let stranger = key();
    let e = assert_refused(
        w.install(&resign(&payload, &stranger, CONTENT_TYPE, false), SERIAL),
        IdCode::KeyPossessionFailed,
        "a non-member's envelope",
    );
    assert!(matches!(e, RingError::UnknownSigner), "{e}");
    let mut bad = w.envelope(2);
    *bad.last_mut().unwrap() ^= 0x01; // the signature is the last item
    let e = assert_refused(
        w.install(&bad, SERIAL),
        IdCode::KeyPossessionFailed,
        "a flipped signature bit",
    );
    assert!(matches!(e, RingError::UnknownSigner), "{e}");
    let e = assert_refused(
        w.install(&resign(&payload, &w.adm, CONTENT_TYPE, true), SERIAL),
        IdCode::KeyPossessionFailed,
        "an x5chain in the header",
    );
    assert!(matches!(e, RingError::HeaderNotAllowed), "{e}");
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn deny_a_flipped_bit_in_enc_or_ciphertext() {
    let w = World::new("bits");
    let payload = payload_of(&w.envelope(2));
    // Re-signed by the member itself, so only the HPKE open can catch it.
    for (k, what) in [(6, "enc"), (7, "ciphertext")] {
        let e = assert_refused(
            w.install(
                &resign(
                    &with(&payload, k, flip_last_bit),
                    &w.adm,
                    CONTENT_TYPE,
                    false,
                ),
                SERIAL,
            ),
            IdCode::KeyPossessionFailed,
            what,
        );
        assert!(matches!(e, RingError::OpenFailed), "{what}: {e}");
    }
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn deny_another_recipient_leaf_serial() {
    let w = World::new("serial");
    let env = w.envelope(2);
    let e = assert_refused(
        w.install(&env, OTHER_SERIAL),
        IdCode::KeyPossessionFailed,
        "an envelope for another leaf",
    );
    assert!(matches!(e, RingError::NotForRecipient), "{e}");
    // The serial field rewritten to ours and re-signed: the binding in info and AAD still names the other leaf.
    let rewritten = with(&payload_of(&env), 5, |_| {
        DValue::Bytes(OTHER_SERIAL.to_vec())
    });
    let e = assert_refused(
        w.install(
            &resign(&rewritten, &w.adm, CONTENT_TYPE, false),
            OTHER_SERIAL,
        ),
        IdCode::KeyPossessionFailed,
        "a rewritten serial",
    );
    assert!(matches!(e, RingError::OpenFailed), "{e}");
    // A different recipient key (another leaf's store) cannot open an envelope sealed to ours.
    let other_dir = w.keys_dir.with_file_name("other-keys");
    let other = FileKeyStore::create(&other_dir).unwrap();
    other.generate(RECIPIENT_KEY).unwrap();
    let e = install_ring(
        &env,
        &w.bundle,
        &w.recipient(&other, SERIAL),
        S3,
        RingScope::Cluster,
        NOW_MS,
    )
    .expect_err("another recipient key");
    assert!(matches!(e, RingError::OpenFailed), "{e}");
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn deny_a_purpose_or_scope_mismatch() {
    let w = World::new("purpose");
    let env = w.envelope(2);
    let rcpt = w.recipient(&w.store, SERIAL);
    for (purpose, scope) in [
        (RingPurpose::Cp019TokenRoot, RingScope::Cluster),
        (S3, RingScope::Namespace([0x77; 16])),
    ] {
        let e = install_ring(&env, &w.bundle, &rcpt, purpose, scope, NOW_MS).expect_err("mismatch");
        assert!(matches!(e, RingError::PurposeOrScopeMismatch), "{e}");
        assert_eq!(e.code(), IdCode::KeyPossessionFailed);
    }
    // The purpose field rewritten and re-signed: the binding still names s3-credential-seal.
    let rewritten = with(&payload_of(&env), 2, |_| DValue::text("cp019-token-root"));
    let e = install_ring(
        &resign(&rewritten, &w.adm, CONTENT_TYPE, false),
        &w.bundle,
        &rcpt,
        RingPurpose::Cp019TokenRoot,
        RingScope::Cluster,
        NOW_MS,
    )
    .expect_err("a rewritten purpose");
    assert!(matches!(e, RingError::OpenFailed), "{e}");
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn deny_a_lower_generation_also_after_a_restart() {
    let w = World::new("rollback");
    let old = w.envelope(2);
    still_opens(&w, 3);
    assert_eq!(w.floor(), Some(3));
    let e = assert_refused(
        w.install(&old, SERIAL),
        IdCode::FloorRollback,
        "generation 2 under 3",
    );
    assert!(
        matches!(
            e,
            RingError::Rollback {
                installed: 3,
                offered: 2
            }
        ),
        "{e}"
    );
    assert_eq!(w.floor(), Some(3));
    // A restart: a new store handle over the same directory reads the persisted floor.
    let reopened = FileKeyStore::open(&w.keys_dir).unwrap();
    let rcpt = w.recipient(&reopened, SERIAL);
    let e = install_ring(&old, &w.bundle, &rcpt, S3, RingScope::Cluster, NOW_MS)
        .expect_err("rollback after restart");
    assert_eq!(e.code(), IdCode::FloorRollback);
    assert_eq!(w.floor(), Some(3));
    // The installed generation reloads after the restart (members live in memory only) without moving the floor.
    let r = install_ring(
        &w.envelope(3),
        &w.bundle,
        &rcpt,
        S3,
        RingScope::Cluster,
        NOW_MS,
    )
    .unwrap();
    assert!(matches!(r, RingInstall::Unchanged(_)));
    assert_eq!(w.floor(), Some(3));
}

#[test]
fn deny_decision_bytes_as_an_envelope() {
    let w = World::new("decision");
    // The member's own signature over a valid envelope payload, under the admission-decision content type.
    let payload = payload_of(&w.envelope(2));
    let e = assert_refused(
        w.install(
            &resign(&payload, &w.adm, DECISION_CONTENT_TYPE, false),
            SERIAL,
        ),
        IdCode::KeyPossessionFailed,
        "decision bytes",
    );
    assert!(matches!(e, RingError::WrongContentType), "{e}");
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn deny_a_floor_file_that_is_not_private() {
    let w = World::new("floor-mode");
    still_opens(&w, 2);
    fs::set_permissions(w.floor_file(), fs::Permissions::from_mode(0o644)).unwrap();
    let e = w
        .install(&w.envelope(3), SERIAL)
        .expect_err("a floor readable by others is refused, never read");
    assert!(matches!(e, RingError::Store(_)), "{e}");
    fs::set_permissions(w.floor_file(), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(w.floor(), Some(2));
    still_opens(&w, 3);
}

/// An envelope built here from the schema alone (`secret-ring.v1.cddl`): the binding array, HPKE base mode with rustls's
/// suite and the envelope map, signed by the member. It is the independent check of the codec's binding bytes, and the
/// way to put a plaintext `seal_ring` refuses to make in front of `open_ring`.
fn seal_raw(w: &World, plaintext: &DValue, generation: u64) -> Vec<u8> {
    let bind = |label: &str| {
        nv_stx_dcbor::encode(&DValue::Array(vec![
            DValue::text(label),
            DValue::text("s3-credential-seal"),
            DValue::Array(vec![DValue::Uint(0)]),
            DValue::Uint(generation),
            DValue::Bytes(SERIAL.to_vec()),
        ]))
        .unwrap()
    };
    let pk = HpkePublicKey(w.recipient_spki[26..].to_vec());
    let (enc, ct) = SUITE
        .seal(
            &bind("nv-stx/secret-ring/v1/info"),
            &bind("nv-stx/secret-ring/v1/aad"),
            &nv_stx_dcbor::encode(plaintext).unwrap(),
            &pk,
        )
        .unwrap();
    let payload = DValue::Map(vec![
        (DValue::Uint(1), DValue::Uint(1)),
        (DValue::Uint(2), DValue::text("s3-credential-seal")),
        (DValue::Uint(3), DValue::Array(vec![DValue::Uint(0)])),
        (DValue::Uint(4), DValue::Uint(generation)),
        (DValue::Uint(5), DValue::Bytes(SERIAL.to_vec())),
        (DValue::Uint(6), DValue::Bytes(enc.0)),
        (DValue::Uint(7), DValue::Bytes(ct)),
    ]);
    resign(&payload, &w.adm, CONTENT_TYPE, false)
}

/// A ring plaintext of `(key_id, state code, not_after_ms)` members, each secret `[key_id; 32]`.
fn plaintext(keys: &[(u64, u64, u64)]) -> DValue {
    DValue::Map(vec![
        (DValue::Uint(1), DValue::Uint(1)),
        (
            DValue::Uint(2),
            DValue::Array(
                keys.iter()
                    .map(|&(id, state, not_after)| {
                        DValue::Array(vec![
                            DValue::Uint(id),
                            DValue::Uint(state),
                            DValue::Uint(not_after),
                            DValue::Bytes(vec![u8::try_from(id).unwrap(); 32]),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

#[test]
fn allow_an_envelope_built_from_the_schema_alone() {
    let w = World::new("schema");
    let env = seal_raw(&w, &plaintext(&[(9, 1, NOW_MS + 1)]), 5);
    let RingInstall::Advanced(r) = w.install(&env, SERIAL).unwrap() else {
        panic!("installs")
    };
    assert_eq!((r.generation, r.keys.len(), r.keys[0].key_id), (5, 1, 9));
    assert_eq!(*r.keys[0].secret, [9; 32]);
}

#[test]
fn deny_an_unregistered_purpose() {
    let w = World::new("purpose-typo");
    let typo = with(&payload_of(&w.envelope(2)), 2, |_| {
        DValue::text("s3-credential-seel")
    });
    let e = assert_refused(
        w.install(&resign(&typo, &w.adm, CONTENT_TYPE, false), SERIAL),
        IdCode::KeyPossessionFailed,
        "an unregistered purpose",
    );
    assert!(matches!(e, RingError::Malformed("unknown purpose")), "{e}");
    // No floor file of any name was created.
    let floors = fs::read_dir(&w.keys_dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".gen")
        })
        .count();
    assert_eq!(floors, 0);
    still_opens(&w, 2);
}

#[test]
fn deny_a_ring_without_exactly_one_live_active_key() {
    let w = World::new("active");
    let day = 86_400_000;
    // The sealer refuses to make one.
    for keys in [
        vec![(1, RingKeyState::VerifyOnly)],
        vec![(1, RingKeyState::Active), (2, RingKeyState::Active)],
    ] {
        let ring = ServiceSecretRing {
            purpose: S3,
            scope: RingScope::Cluster,
            generation: 2,
            keys: keys
                .into_iter()
                .map(|(key_id, state)| RingKey {
                    key_id,
                    state,
                    not_after_ms: NOW_MS + day,
                    secret: Zeroizing::new([1; 32]),
                })
                .collect(),
        };
        let e = seal_ring(&ring, &w.recipient_spki, SERIAL, signer(&w.adm))
            .expect_err("not exactly one Active");
        assert!(
            matches!(e, RingError::Malformed("not exactly one Active key")),
            "{e}"
        );
    }
    // The opener refuses one made without the sealer's checks.
    for (keys, what) in [
        (vec![(1, 2, NOW_MS + day)], "no Active key"),
        (
            vec![(1, 1, NOW_MS + day), (2, 1, NOW_MS + day)],
            "two Active keys",
        ),
    ] {
        let e = assert_refused(
            w.install(&seal_raw(&w, &plaintext(&keys), 2), SERIAL),
            IdCode::KeyPossessionFailed,
            what,
        );
        assert!(
            matches!(e, RingError::Malformed("not exactly one Active key")),
            "{what}: {e}"
        );
    }
    // An Active key already past its end at install; a VerifyOnly key past its end is fine.
    let e = assert_refused(
        w.install(&seal_raw(&w, &plaintext(&[(1, 1, NOW_MS)]), 2), SERIAL),
        IdCode::KeyPossessionFailed,
        "an expired Active key",
    );
    assert!(matches!(e, RingError::ActiveKeyExpired), "{e}");
    assert_eq!(w.floor(), None);
    let ok = seal_raw(
        &w,
        &plaintext(&[(1, 1, NOW_MS + 1), (2, 2, NOW_MS - day)]),
        2,
    );
    assert!(matches!(
        w.install(&ok, SERIAL).unwrap(),
        RingInstall::Advanced(_)
    ));
}

#[test]
fn deny_an_oversized_envelope() {
    let w = World::new("size");
    let mut big = w.envelope(2);
    big.resize(RING_CAP + 1, 0);
    let e = assert_refused(
        w.install(&big, SERIAL),
        IdCode::KeyPossessionFailed,
        "oversized",
    );
    assert!(matches!(e, RingError::TooLarge), "{e}");
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn deny_an_envelope_signed_by_a_retired_member() {
    let w = World::new("retired");
    let env = w.envelope(2);
    let e = install_ring(
        &env,
        &w.retired_bundle,
        &w.recipient(&w.store, SERIAL),
        S3,
        RingScope::Cluster,
        NOW_MS,
    )
    .expect_err("a retired member's envelope");
    assert!(matches!(e, RingError::UnknownSigner), "{e}");
    assert_eq!(e.code(), IdCode::KeyPossessionFailed);
    assert_eq!(w.floor(), None);
    still_opens(&w, 2);
}

#[test]
fn the_floor_survives_a_recipient_key_rotation() {
    let w = World::new("rotation");
    still_opens(&w, 4);
    // A new ring-recipient key (a new leaf): an older generation sealed to it is still a rollback.
    let spki2 = w.store.generate("ring-recipient-2").unwrap();
    let rcpt = RingRecipient {
        store: &w.store,
        key_name: "ring-recipient-2",
        leaf_serial: OTHER_SERIAL,
    };
    let old = seal_ring(&ring(3), &spki2, OTHER_SERIAL, signer(&w.adm)).unwrap();
    let e = install_ring(&old, &w.bundle, &rcpt, S3, RingScope::Cluster, NOW_MS)
        .expect_err("rollback across a key rotation");
    assert_eq!(e.code(), IdCode::FloorRollback);
    let new = seal_ring(&ring(5), &spki2, OTHER_SERIAL, signer(&w.adm)).unwrap();
    assert!(matches!(
        install_ring(&new, &w.bundle, &rcpt, S3, RingScope::Cluster, NOW_MS).unwrap(),
        RingInstall::Advanced(_)
    ));
    assert_eq!(w.floor(), Some(5));
}

/// P9r 9r-2: `cert::leaf_serial` (the ring recipient) against an independent parser, x509-parser's `raw_serial`, on a
/// version-3 leaf and the CA certificates; and refusals of non-certificates.
#[test]
fn the_leaf_serial_matches_an_independent_parser() {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let root = pki::new_root(NOW_S - 3600, NOW_S + 86_400).unwrap();
    let ca = root
        .issue_ca(pki::SVC_CA_CN, NOW_S - 3600, NOW_S + 86_400)
        .unwrap();
    let leaf = ca
        .issue_leaf(
            key().public_key().as_ref(),
            "leaf",
            None,
            NOW_S - 3600,
            NOW_S + 86_400,
        )
        .unwrap();
    for der in [leaf.as_slice(), ca.cert_der(), root.cert_der()] {
        let (_, c) = X509Certificate::from_der(der).unwrap();
        let ours = nv_stx_identity::cert::leaf_serial(der).unwrap();
        assert_eq!(ours.as_slice(), c.tbs_certificate.raw_serial());
        assert!(!ours.is_empty() && ours.len() <= 20);
    }
    assert_ne!(
        nv_stx_identity::cert::leaf_serial(&leaf),
        nv_stx_identity::cert::leaf_serial(ca.cert_der())
    );
    for bad in [
        &[][..],
        &[0x30, 0x00],
        &[0x30, 0x03, 0x30, 0x01, 0x05],
        &leaf[..10],
    ] {
        assert_eq!(nv_stx_identity::cert::leaf_serial(bad), None);
    }
}
