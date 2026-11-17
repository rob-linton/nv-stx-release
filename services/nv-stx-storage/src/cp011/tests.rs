//! WP-M0-20 task 4c slice 2b unit tests (`provider-cp-011` builds): the PUT admission on the key path, the store
//! registry, and the fail-closed sealer and opener against a configured data-KMS that nothing serves. The round trip
//! and tamper cases against a real KMS are `exec::serve::drive_tests::cp011_e2e`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use nv_stx_format::record::{RecordHeaderV1, RecordKind};
use nv_stx_kms_client::provider::{KmsProvider, ProviderHello};
use nv_stx_kms_client::session::{ClientKey, LocalKmsConfig};
use nv_stx_kms_client::{DataKmsStatus, Unavailable};
use nv_stx_types::context::BucketEncryptionSummary;
use nv_stx_types::id::{InstanceId, NodeId};
use nv_stx_types::scope::NamespaceScope;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::*;
use crate::exec::audit_sealer::run_tests::{ctx, ctx_for, tid};

fn scope() -> NamespaceScope {
    *ctx().scope()
}

fn encrypted(suite: ReprTag) -> Arc<RequestContext> {
    ctx_for(
        scope(),
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(suite).unwrap(),
            security_domain: tid(0x0F),
        },
    )
}

/// A configured data-KMS on a socket nothing listens on, its client a self-signed test leaf (no KMS ever sees it).
fn configured_keys(tag: &str) -> KeyProviderHandle {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pkcs8 = key.serialize_der();
    let cert = rcgen::CertifiedIssuer::self_signed(rcgen::CertificateParams::default(), key)
        .unwrap()
        .der()
        .to_vec();
    let local = LocalKmsConfig {
        socket: std::env::temp_dir().join(format!(
            "nvstx-cp011-{tag}-{}-nobody-listens.sock",
            std::process::id()
        )),
        pinned_root: CertificateDer::from(cert.clone()),
        expected_kms_uri: "spiffe://dev-test/kms".to_owned(),
        chain: vec![CertificateDer::from(cert)],
        key: ClientKey::Der(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8))),
        io_timeout: Duration::from_millis(200),
        call_deadline_ms: 200,
    };
    let hello = ProviderHello::storage(
        NodeId::from_bytes([0x22; 16]).unwrap(),
        InstanceId::from_bytes([0x33; 16]).unwrap(),
        1,
        b"decision".to_vec(),
        nv_stx_identity::decision::DecisionMode::Development,
        1,
    )
    .unwrap();
    KeyProviderHandle::Present(Arc::new(KmsProvider::new(local, hello)))
}

/// [`configured_keys`] after its start-up probe failed: `unavailable` / `unreachable`.
pub(crate) fn unreachable_keys(tag: &str) -> KeyProviderHandle {
    let keys = configured_keys(tag);
    let KeyProviderHandle::Present(p) = &keys else {
        unreachable!()
    };
    assert!(p.probe(&scope()).is_err(), "harness: something listens");
    assert_eq!(
        keys.status(),
        DataKmsStatus::Unavailable(Unavailable::Unreachable)
    );
    keys
}

/// A header as the PUT session hands it to the sealer: raw codes, the context's identity, a PROFILE_CONTEXT.
fn header(len: u64) -> RecordHeaderV1 {
    let c = ctx();
    RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: 1,
        chunking_code: repr::CHUNKING_RAW_FRAMING,
        chunking_version: 1,
        checksum_code: 1,
        compression_code: repr::COMPRESSION_NONE,
        compression_version: 1,
        encryption_code: repr::ENCRYPTION_NONE,
        encryption_version: 1,
        tenant: *c.scope().tenant.as_bytes(),
        namespace: *c.scope().namespace.as_bytes(),
        security_domain: *tid::<nv_stx_types::id::SecurityDomainKind>(0x0F).as_bytes(),
        record_id: [0x77; 16],
        allocation_id: [0; 16],
        allocation_generation: 0,
        segment_generation: 0,
        logical_length: len,
        stored_length: len,
        check_block_size: 0,
        record_sequence: 0,
        staging_lease_id: [0; 16],
        tlvs: vec![Tlv {
            typ: nv_stx_format::record::TLV_PROFILE_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: vec![1; 40],
        }],
    }
}

/// DENY (SEAM-15 INV-KEY-03; SEAM-05 INV-IO-09): an encrypted bucket's PUT is refused before any byte with no key
/// provider (`ERR_FEATURE_NOT_INSTALLED`), with a configured KMS whose last connect failed
/// (`ERR_DEPENDENCY_UNAVAILABLE`), as an UploadPart (`ERR_UNSUPPORTED`, even with a KMS not known to be down), and for
/// a suite this build does not seal (`ERR_UNSUPPORTED`). ALLOW: a raw bucket's PUT gets no sealer and makes no key call,
/// whatever the provider; a whole PUT to an encrypted bucket with a KMS not known to be down gets a sealer.
#[test]
fn sealer_for_refuses_every_unservable_encrypted_put_and_leaves_the_raw_path_alone() {
    let gcm = encrypted(SUITE);
    let code = |r: Result<Option<Cp011Sealer>, NvStxError>| r.map(|_| ()).unwrap_err().code();
    let absent = KeyProviderHandle::Absent;
    assert_eq!(
        code(sealer_for(&absent, &gcm, false, 10, 4096)),
        err::ERR_FEATURE_NOT_INSTALLED
    );
    let down = unreachable_keys("admit-down");
    assert_eq!(
        code(sealer_for(&down, &gcm, false, 10, 4096)),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    // never probed: `acquiring`, so admitted; the part is refused before any KMS call
    let fresh = configured_keys("admit-part");
    assert_eq!(fresh.status(), DataKmsStatus::Acquiring);
    assert_eq!(
        code(sealer_for(&fresh, &gcm, true, 10, 4096)),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(
        fresh.status(),
        DataKmsStatus::Acquiring,
        "no session was opened"
    );
    let other_suite = encrypted(ReprTag {
        code: 0x0280,
        version: 1,
    });
    assert_eq!(
        code(sealer_for(&fresh, &other_suite, false, 10, 4096)),
        err::ERR_UNSUPPORTED
    );
    // ALLOW
    for keys in [&absent, &down, &fresh] {
        assert!(sealer_for(keys, &ctx(), false, 10, 4096).unwrap().is_none());
    }
    let s = sealer_for(&fresh, &gcm, false, 3 * 4096 + 1, 4096)
        .unwrap()
        .unwrap();
    assert_eq!(s.left, 4, "one DEK per planned record");
    assert_eq!(
        fresh.status(),
        DataKmsStatus::Acquiring,
        "building it called nothing"
    );
}

/// DENY (SEAM-15 INV-KEY-03, INV-KEY-28): with the configured KMS unreachable the sealer refuses the record
/// (`ERR_DEPENDENCY_UNAVAILABLE`) with the buffer untouched and the header still raw, and the opener refuses a sealed
/// record as a key failure, never as plaintext, leaving zeros. The opener refuses a record that names another suite
/// or no envelope as unauthenticated before any KMS call.
#[test]
fn sealer_and_opener_fail_closed_when_the_kms_is_unreachable() {
    let keys = unreachable_keys("seal-open-down");
    let gcm = encrypted(SUITE);
    let mut sealer = Cp011Sealer::new(keys.clone(), &gcm, 1).unwrap();
    let mut h = header(8);
    let mut buf = *b"plaintxt";
    let e = sealer.seal(&mut h, &mut buf).unwrap_err();
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(&buf, b"plaintxt", "nothing was sealed");
    assert_eq!(h.encryption_code, repr::ENCRYPTION_NONE);
    // a sealed-looking record: the suite and its envelope TLVs (values the KMS never sees)
    let mut sealed = header(8);
    sealed.encryption_code = SUITE.code;
    sealed.tlvs.extend([
        Tlv {
            typ: TLV_KEY_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: vec![0x11; 40],
        },
        Tlv {
            typ: TLV_AEAD_PARAMS,
            flags: TLV_CRITICAL,
            value: vec![0; 32],
        },
        Tlv {
            typ: TLV_WRAPPED_DEK,
            flags: TLV_CRITICAL,
            value: vec![0x33; 72],
        },
    ]);
    let opener = Cp011Opener::new(keys);
    let mut buf = *b"cipher!!";
    match opener.open(&gcm, &sealed, None, &mut buf) {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE),
        other => panic!("expected a key failure, got {other:?}"),
    }
    assert_eq!(buf, [0; 8], "a failed open leaves zeros");
    let opener_absent = Cp011Opener::new(KeyProviderHandle::Absent);
    let mut buf = *b"cipher!!";
    match opener_absent.open(&gcm, &sealed, None, &mut buf) {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED),
        other => panic!("expected a key failure, got {other:?}"),
    }
    assert_eq!(buf, [0; 8]);
    // no envelope, or another suite: not authentic here, before any call
    let mut buf = *b"cipher!!";
    assert!(matches!(
        opener.open(&gcm, &header(8), None, &mut buf),
        Err(OpenError::Authentication)
    ));
    let mut v2 = sealed.clone();
    v2.encryption_version = 2;
    assert!(matches!(
        opener.open(&gcm, &v2, None, &mut buf),
        Err(OpenError::Authentication)
    ));
    assert_eq!(buf, [0; 8]);
}

/// SEAM-04 INV-PF-04: the `provider-cp-011` store registry reads and writes the raw baseline and AES-256-GCM v1 only:
/// another version, the backup-segment suite or a compression codec stays unsupported.
#[test]
fn the_store_registry_adds_exactly_aes_256_gcm_v1() {
    let r = Cp011Repr;
    assert!(r.accepts(ReprField::Encryption, repr::ENCRYPTION_NONE, 1));
    assert!(r.accepts(ReprField::Compression, repr::COMPRESSION_NONE, 1));
    assert!(r.accepts(ReprField::Chunking, repr::CHUNKING_RAW_FRAMING, 1));
    assert!(r.accepts(ReprField::Encryption, repr::ENCRYPTION_AES_256_GCM, 1));
    assert!(!r.accepts(ReprField::Encryption, repr::ENCRYPTION_AES_256_GCM, 2));
    assert!(!r.accepts(
        ReprField::Encryption,
        repr::ENCRYPTION_AES_256_GCM_SEG_V1,
        1
    ));
    assert!(!r.accepts(ReprField::Compression, repr::ENCRYPTION_AES_256_GCM, 1));
    assert!(!r.accepts(ReprField::Compression, 0x0102, 1));
}
