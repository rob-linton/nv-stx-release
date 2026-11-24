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

/// A record header as a sealed PUT leaves it: the suite and its envelope TLVs (values no KMS ever sees here).
fn sealed_header(len: u64) -> RecordHeaderV1 {
    let mut sealed = header(len);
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
    sealed
}

/// S4.12b part (b), nv-stx7's R3 and condition 5: a KMS refusal that says the key cannot be released now
/// (`KEY_UNAVAILABLE`, which is also a destroyed version, `NAMESPACE_INACTIVE`, `KEY_REVOKED`, and the busy
/// `RATE_LIMITED` and `UNAVAILABLE`) is `KeyUnavailable`, never an integrity failure; every refusal of the envelope
/// itself (`ENVELOPE_INVALID`, `NAMESPACE_MISMATCH`, `DENIED_POLICY`, `MODE_NOT_PERMITTED`) stays `Authentication`.
#[test]
fn s412b_r3_a_kms_refusal_that_is_not_the_envelopes_integrity_is_key_unavailable() {
    let cases = [
        (KeyStatus::KeyUnavailable, Some(false)),
        (KeyStatus::NamespaceInactive, Some(false)),
        (KeyStatus::KeyRevoked, Some(false)),
        (KeyStatus::RateLimited, Some(true)),
        (KeyStatus::Unavailable, Some(true)),
        (KeyStatus::EnvelopeInvalid, None),
        (KeyStatus::NamespaceMismatch, None),
        (KeyStatus::DeniedPolicy, None),
        (KeyStatus::ModeNotPermitted, None),
    ];
    for (status, want) in cases {
        match (unwrap_refusal(status), want) {
            (OpenError::KeyUnavailable { busy }, Some(b)) => assert_eq!(busy, b, "{status:?}"),
            (OpenError::Authentication, None) => {}
            (got, _) => panic!("{status:?}: {got:?}, expected {want:?}"),
        }
    }
}

/// S4.12b part (b), nv-stx7's conditions 1, 2 and test (d), R4, against a configured data-KMS nothing serves (so any
/// session attempt shows in its status).
/// - DENY: a plain PARITY_SCRUB context (no bucket) is refused on both doors (`open`, `open_for_scrub`) with
///   `ERR_CONCEALED_DENIED`, which no `bucket_keys` answers (its no-bucket answer is `ERR_CONCEALED_NOT_FOUND`); a
///   SCRUB_OPEN context on the GET's door and a request context on the scrub's door are refused alike; and (R4) a
///   scrub-open of a header naming another namespace, or no suite, is not authentic. None of them attempted a session:
///   the status is still `Acquiring`, and no key use is current without a session.
/// - ALLOW: the kernel's SCRUB_OPEN context on the scrub's door reaches the key path, which fails closed (unreachable),
///   leaving zeros.
#[test]
fn s412b_d_a_parity_scrub_context_never_reaches_bucket_keys_or_unwrap_deks() {
    use crate::exec::audit_sealer::run_tests::{parity_scrub_ctx_of, scrub_open_ctx_of};
    let keys = configured_keys("scrub-d");
    let opener = Cp011Opener::new(keys.clone());
    let gcm = encrypted(SUITE);
    let plain_scrub = parity_scrub_ctx_of(&gcm);
    assert!(
        plain_scrub.bucket().is_none(),
        "harness: a plain scrub context"
    );
    let scrub_open = scrub_open_ctx_of(&gcm, *gcm.scope(), gcm.bucket().unwrap());
    assert_eq!(
        scrub_open.operation(),
        nv_stx_kernel::authority::op::SCRUB_OPEN
    );
    let sealed = sealed_header(8);
    let denied = |r: Result<(), OpenError>, what: &str| match r {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_CONCEALED_DENIED, "{what}"),
        other => panic!("{what}: {other:?}"),
    };
    let mut buf = *b"cipher!!";
    denied(
        opener.open(&plain_scrub, &sealed, None, &mut buf),
        "PARITY_SCRUB on the GET's door",
    );
    assert_eq!(buf, [0; 8]);
    let mut buf = *b"cipher!!";
    denied(
        opener
            .open_for_scrub(&plain_scrub, &sealed, None, &mut buf)
            .map(|_| ()),
        "PARITY_SCRUB on the scrub's door",
    );
    assert_eq!(buf, [0; 8]);
    denied(
        opener.open(&scrub_open, &sealed, None, &mut buf),
        "SCRUB_OPEN on the GET's door",
    );
    denied(
        opener
            .open_for_scrub(&gcm, &sealed, None, &mut buf)
            .map(|_| ()),
        "a request context on the scrub's door",
    );
    // R4: the escrowed header's own facts are read before bucket_keys
    let mut other_ns = sealed.clone();
    other_ns.namespace[0] ^= 0x01;
    let mut raw = sealed.clone();
    raw.encryption_code = repr::ENCRYPTION_NONE;
    for (name, h) in [("another namespace", other_ns), ("no suite", raw)] {
        let mut buf = *b"cipher!!";
        assert!(
            matches!(
                opener.open_for_scrub(&scrub_open, &h, None, &mut buf),
                Err(OpenError::Authentication)
            ),
            "{name}"
        );
        assert_eq!(buf, [0; 8], "{name}");
    }
    assert_eq!(
        keys.status(),
        DataKmsStatus::Acquiring,
        "no refused context reached UnwrapDeks (no session was attempted)"
    );
    assert!(
        !opener.key_use_current(&scrub_open, KeyUse::at(0)),
        "no session"
    );
    assert!(!opener.key_use_current(&gcm, KeyUse::at(0)));
    // ALLOW: the scrub-open context reaches the key path, which fails closed here
    let mut buf = *b"cipher!!";
    match opener.open_for_scrub(&scrub_open, &sealed, None, &mut buf) {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE),
        other => panic!("expected the key path to fail closed, got {other:?}"),
    }
    assert_eq!(buf, [0; 8]);
    assert_eq!(
        keys.status(),
        DataKmsStatus::Unavailable(Unavailable::Unreachable),
        "the scrub-open context reached the KMS"
    );
}

/// S4.18 T5-1b, SEAM-14 owner nv-stx7's C1, against a configured data-KMS nothing serves (so any session attempt shows
/// in its status, the fake's call count).
/// - DENY: the kernel's export-read context (`mint_export_read_context`) on an encrypted bucket's sealed record is
///   refused on the GET's door and on the scrub's door with `ERR_CONCEALED_DENIED`, before `bucket_keys` and
///   `UnwrapDeks`: the buffer is zeroed, no key use is current and the KMS status is still `Acquiring` (zero calls).
/// - PRESERVE: the same bucket's request context on the GET's door reaches the key path, which fails closed here
///   (unreachable), and only then does the KMS status move.
#[test]
fn s418_t51b_c1_an_export_read_context_never_reaches_bucket_keys_or_unwrap_deks() {
    use crate::exec::audit_sealer::run_tests::export_read_ctx_of;
    let keys = configured_keys("export-c1");
    let opener = Cp011Opener::new(keys.clone());
    let gcm = encrypted(SUITE);
    let export = export_read_ctx_of(&gcm, *gcm.scope(), gcm.bucket().unwrap());
    assert_eq!(
        export.operation(),
        nv_stx_kernel::authority::op::EXPORT_READ
    );
    assert_eq!(
        export.bucket(),
        gcm.bucket(),
        "harness: the encrypted bucket"
    );
    let sealed = sealed_header(8);
    let denied = |r: Result<(), OpenError>, what: &str| match r {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_CONCEALED_DENIED, "{what}"),
        other => panic!("{what}: {other:?}"),
    };
    let mut buf = *b"cipher!!";
    denied(
        opener.open(&export, &sealed, None, &mut buf),
        "EXPORT_READ on the GET's door",
    );
    assert_eq!(buf, [0; 8]);
    let mut buf = *b"cipher!!";
    denied(
        opener
            .open_for_scrub(&export, &sealed, None, &mut buf)
            .map(|_| ()),
        "EXPORT_READ on the scrub's door",
    );
    assert_eq!(buf, [0; 8]);
    assert!(!opener.key_use_current(&export, KeyUse::at(0)));
    assert_eq!(
        keys.status(),
        DataKmsStatus::Acquiring,
        "the export-read context made zero KMS calls (no session was attempted)"
    );
    // PRESERVE: the bucket's own request context reaches the key path, which fails closed here
    let mut buf = *b"cipher!!";
    match opener.open(&gcm, &sealed, None, &mut buf) {
        Err(OpenError::Key(e)) => assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE),
        other => panic!("expected the key path to fail closed, got {other:?}"),
    }
    assert_eq!(
        keys.status(),
        DataKmsStatus::Unavailable(Unavailable::Unreachable),
        "the request context reached the KMS"
    );
}

/// S4.18 T5-1b, SEAM-14 owner nv-stx7's C3 (object-io's PUT and DELETE doors; the context can only be minted where
/// `export-read-mint` is enabled, so the test lives here, not in nv-stx-object-io):
/// - DENY: under the kernel's export-read context, the PUT admission (`admit_put`), a WRITE store-scope binding and a
///   DELETE (`delete_current`) are refused with `ERR_CONCEALED_DENIED`, the DELETE before any metadata row is read or
///   written (the double holds no row and no marker after it).
/// - PRESERVE: the same PUT and binding under the bucket's request context are admitted, the export-read context still
///   binds READ, and the same DELETE under the request context is not refused for its context.
#[test]
fn s418_t51b_c3_an_export_read_context_is_refused_on_the_put_and_delete_paths() {
    use crate::exec::audit_sealer::run_tests::{Mem, block_on, export_read_ctx_of};
    use nv_stx_encoded_store::store::{StoreOps, StoreScope};
    use nv_stx_object_io::pipeline::delete::{DeleteRequest, delete_current};
    use nv_stx_object_io::pipeline::engine::{
        EngineLimits, PutCondition, PutMetadata, PutRequest, admit_put, bind_store_scope,
    };
    use nv_stx_types::name::ObjectKey;
    let own = ctx();
    let bucket = own.bucket().unwrap().clone();
    let export = export_read_ctx_of(&own, *own.scope(), &bucket);
    let denied = |r: Result<(), NvStxError>, what: &str| {
        assert_eq!(r.unwrap_err().code(), err::ERR_CONCEALED_DENIED, "{what}");
    };
    let key = ObjectKey::from_wire_bytes(b"k").unwrap();
    let put = PutRequest {
        bucket: bucket.bucket,
        key: key.clone(),
        len: 3,
        conditional: PutCondition::None,
        generation: tid(0x61),
        metadata: PutMetadata::default(),
        expected_head: None,
    };
    let limits = EngineLimits::DEFAULT;
    denied(
        admit_put(&export, &put, &limits).map(|_| ()),
        "the PUT admission",
    );
    let scope = |ops| StoreScope {
        capability: tid(0x62),
        tenant: own.scope().tenant,
        namespace: own.scope().namespace,
        allocation: tid(0x63),
        allocation_generation: 1,
        ops,
        writer_epoch: Some(1),
    };
    denied(
        bind_store_scope(&export, &scope(StoreOps::WRITE), StoreOps::WRITE),
        "a WRITE store scope",
    );
    fn delete<'a>(
        ctx: &'a RequestContext,
        bucket: nv_stx_types::id::BucketId,
        key: &'a ObjectKey,
    ) -> DeleteRequest<'a> {
        DeleteRequest {
            ctx,
            bucket,
            key,
            generation: tid(0x64),
            commit_id: tid(0x65),
            handoff_event_id: tid(0x66),
            removed_event_id: None,
            now_ns: 1,
            withdraw: &[],
            withdraw_ids: &[],
            withdraw_chunks: &[],
            versioning: None,
            marker_generation: None,
            bypass_governance: false,
            metered: false,
            metering_event_id: None,
        }
    }
    let md = Mem::default();
    denied(
        block_on(delete_current(&md, &delete(&export, bucket.bucket, &key))).map(|_| ()),
        "the DELETE",
    );
    assert!(
        md.rows.lock().unwrap().is_empty(),
        "the DELETE wrote nothing"
    );
    assert!(md.markers.lock().unwrap().is_empty(), "nor any marker");
    // PRESERVE
    assert!(admit_put(&own, &put, &limits).is_ok());
    assert!(bind_store_scope(&own, &scope(StoreOps::WRITE), StoreOps::WRITE).is_ok());
    assert!(bind_store_scope(&export, &scope(StoreOps::READ), StoreOps::READ).is_ok());
    let r = block_on(delete_current(&md, &delete(&own, bucket.bucket, &key)));
    assert_ne!(
        r.err().map(|e| e.code()),
        Some(err::ERR_CONCEALED_DENIED),
        "the request context's DELETE is not refused for its context"
    );
}

/// S4.10b2-2 (nv-stx7's SEAM-15 ruling Q2 (c)): a PUT whose `IssueDekBatch` the KMS refused reads the refused domain's
/// SecurityDomainRegistration `0xC3` under its own object-io scope ([`registration_revision`]) and reports it
/// ([`report_issue_refusal`]). ALLOW (the error): a refused domain this namespace registered gives ONE ERROR line with
/// the namespace, the security domain, the record's revision, the KMS status and code and the PUT's answer status, and no
/// key material. DENY (no error): an unregistered domain, and another namespace's registration of the same domain, give
/// no line at all.
#[test]
fn s410b22_a_refused_issue_for_a_registered_domain_logs_an_error_and_an_unregistered_one_does_not()
{
    use crate::exec::audit_sealer::run_tests::{Mem, block_on};
    use nv_stx_metadata::authority::{
        NamespaceKey as _, Record as _, SecurityDomainRegistrationKey,
    };
    use nv_stx_metadata::records::security_domain_registration::SecurityDomainRegistration;
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl crate::log::LineSink for Buf {
        fn write_line(&self, line: &[u8]) {
            if let Ok(mut b) = self.0.lock() {
                b.extend_from_slice(line);
            }
        }
    }
    let registered: nv_stx_types::id::SecurityDomainId = tid(0x0F);
    let unregistered: nv_stx_types::id::SecurityDomainId = tid(0x1F);
    let md = Mem::default();
    // the 0xC3 row as CP-019's writer stores it (revision 3 in the body), under this namespace's key
    let row = SecurityDomainRegistration {
        security_domain_id: registered.as_bytes().to_vec(),
        suite_code: 0x0202,
        suite_version: 1,
        key_authority: Some(
            nv_stx_metadata::records::namespace_security_profile::KeyAuthorityRefBody {
                authority: vec![0x62; 16],
                custody: Some(
                    nv_stx_metadata::records::namespace_security_profile::ProfileRefBody {
                        id: "kms-custody-dedicated-dpu".into(),
                        version: 1,
                    },
                ),
                transport: Some(
                    nv_stx_metadata::records::namespace_security_profile::ProfileRefBody {
                        id: "hybrid-kms".into(),
                        version: 1,
                    },
                ),
            },
        ),
        kms_member_id: vec![0x6D; 16],
        registered_by: vec![0x5A; 16],
        registered_at_ms: 1_800_000_000_000,
        revision: 3,
    };
    let mut body = Vec::new();
    row.encode_body(&mut body).unwrap();
    let key = SecurityDomainRegistrationKey {
        security_domain: registered,
    }
    .encode_in(&scope())
    .unwrap();
    md.rows.lock().unwrap().insert(key, (1, body));
    let gcm = encrypted(SUITE);
    assert_eq!(
        block_on(registration_revision(&md, &gcm, registered)).unwrap(),
        Some(3)
    );
    assert_eq!(
        block_on(registration_revision(&md, &gcm, unregistered)).unwrap(),
        None
    );
    // another namespace's context finds no registration of the same domain
    let other_ns = NamespaceScope {
        tenant: scope().tenant,
        namespace: tid(0x7E),
    };
    let foreign = ctx_for(
        other_ns,
        BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::encrypted(SUITE).unwrap(),
            security_domain: registered,
        },
    );
    assert_eq!(
        block_on(registration_revision(&md, &foreign, registered)).unwrap(),
        None
    );
    let refusal = |sd| IssueRefusal {
        security_domain: sd,
        status: KeyStatus::KeyUnavailable,
        error_code: 0x0F_0007,
    };
    let lines = |sd, c: &RequestContext| {
        let buf = Buf::default();
        let sub = crate::log::subscriber(buf.clone(), tracing_subscriber::EnvFilter::new("info"));
        let revision = block_on(registration_revision(&md, c, sd)).map_err(|e| e.code());
        tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            report_issue_refusal(
                &refusal(sd),
                c.scope(),
                revision,
                nv_stx_rpc::status::RpcStatus::Failed,
            );
        });
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    };
    // ALLOW: the registered domain's refusal is one ERROR naming what the ruling asks
    let text = lines(registered, &gcm);
    let got: Vec<&str> = text.lines().collect();
    assert_eq!(got.len(), 1, "{text}");
    let r: serde_json::Value = serde_json::from_str(got[0]).unwrap();
    assert_eq!(r["sev"], "ERROR", "{text}");
    let f = &r["f"];
    assert_eq!(f["site"], "cp011.issue_dek_batch", "{text}");
    assert_eq!(f["security_domain"], registered.to_text(), "{text}");
    assert_eq!(f["namespace"], scope().namespace.to_text(), "{text}");
    assert_eq!(f["record_revision"], 3, "{text}");
    assert_eq!(f["kms_status"], KeyStatus::KeyUnavailable.name(), "{text}");
    assert_eq!(
        f["status"],
        nv_stx_rpc::status::RpcStatus::Failed.name(),
        "{text}"
    );
    // DENY: no line for an unregistered domain, nor for another namespace's view of the registered one
    assert_eq!(lines(unregistered, &gcm), "", "an unregistered domain");
    assert_eq!(lines(registered, &foreign), "", "another namespace");
}

/// S4.10b2-2: only a KMS refusal is left for the registration check. DENY (no note): a PUT whose KMS cannot be reached
/// fails closed with its note empty. The ALLOW half (a refused batch leaves its note) needs a KMS that answers; the
/// note's reader is the test above.
#[test]
fn s410b22_an_unreachable_kms_leaves_no_refusal_note() {
    let keys = unreachable_keys("issue-note");
    let gcm = encrypted(SUITE);
    let mut sealer = Cp011Sealer::new(keys, &gcm, 1).unwrap();
    let note = sealer.refusal_note();
    let mut h = header(8);
    let mut buf = [0u8; 8];
    assert_eq!(
        sealer.seal(&mut h, &mut buf).unwrap_err().code(),
        err::ERR_DEPENDENCY_UNAVAILABLE
    );
    assert_eq!(*note.lock().unwrap(), None);
}

/// S4.10e (nv-stx7's ruling of 22 November 2026; SEAM-15 §6 rows 2-4, SEAM-20 INV-ERR-06): the whole-request key-path
/// refusal [`key_refusal`] that the PUT's `IssueDekBatch`, the GET's `UnwrapDeks`, `RewrapEnvelopes` and the issuing-key
/// read all return, over every `KeyStatus` the KMS (or the client role filter, with no `ErrorStatus`) can refuse with.
/// - DENY: `DENIED_ROLE`, `DENIED_POLICY` and `NAMESPACE_MISMATCH` are `ERR_CONCEALED_DENIED`: kind `permission_denied`,
///   retry `no`, rendered as S3 `AccessDenied` 403, never a retryable 503.
/// - PRESERVE: every other status (`UNAVAILABLE`, `OVERLOADED`, `RATE_LIMITED`, `LEASE_UNKNOWN`, `DENIED_ADMISSION`, ...)
///   and every transport, session or lease fault is still `ERR_DEPENDENCY_UNAVAILABLE` with retry `backoff` (S3 503);
///   no provider is still `ERR_FEATURE_NOT_INSTALLED`.
#[test]
fn s410e_a_kms_policy_deny_is_a_concealed_non_retryable_deny_and_an_outage_still_backs_off() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    use nv_stx_errors::{ErrorKind, RetryClass};
    let deny = [
        KeyStatus::DeniedRole,
        KeyStatus::DeniedPolicy,
        KeyStatus::NamespaceMismatch,
    ];
    for status in KeyStatus::ALL {
        // as the KMS sends it (its ErrorStatus code) and as the client role filter answers (code and retry 0)
        for (error_code, retry) in [(0, 0), (err::ERR_CONCEALED_DENIED.get(), 1)] {
            let e = key_refusal(&ClientError::Refused {
                status,
                error_code,
                retry,
            });
            let s3 = to_s3(&e, S3Resource::Object);
            if deny.contains(&status) {
                assert_eq!(e.code(), err::ERR_CONCEALED_DENIED, "{status:?}");
                assert_eq!(e.kind(), ErrorKind::PermissionDenied, "{status:?}");
                assert_eq!(e.retry(), RetryClass::No, "{status:?}");
                assert_eq!((s3.code, s3.http), ("AccessDenied", 403), "{status:?}");
            } else {
                assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE, "{status:?}");
                assert_eq!(e.retry(), RetryClass::Backoff, "{status:?}");
                assert_eq!(s3.http, 503, "{status:?}");
            }
        }
    }
    // PRESERVE: transport, session and lease faults back off; no provider is a missing feature
    for fault in [
        ClientError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        ClientError::SessionClosed(9),
        ClientError::Unusable,
        ClientError::Key(KeyError::AuthorityUnavailable),
        ClientError::Key(KeyError::LeaseExpired),
    ] {
        let e = key_refusal(&fault);
        assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE, "{fault:?}");
        assert_eq!(e.retry(), RetryClass::Backoff, "{fault:?}");
    }
    let e = key_refusal(&ClientError::Key(KeyError::NotConfigured));
    assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
}

/// S4.10e, nv-stx7's condition 1: a key-path refusal is logged once per (namespace, status) with its count, so a
/// namespace the KMS never admits or always denies is visible without one line per request.
/// - Two identical refusals: the first is logged with count 1, the second with count 2 (a power of two); the third is
///   counted, not logged; the fourth is logged with count 4. Counts 5-7 are quiet, 8 logs.
/// - A quiet repeat logs again once `REFUSAL_REPEAT` has passed since the last logged one, with its running count.
/// - Another namespace or another status is its own pair (count 1, logged).
/// - The map is bounded at `REFUSAL_KEYS` pairs: one more pair starts it over.
/// - The status of the pair is the KMS's `KeyStatus` name for a refusal, the client-side class otherwise.
#[test]
fn s410e_a_key_path_refusal_is_logged_once_per_namespace_and_status_with_a_count() {
    let log = RefusalLog::default();
    let a = scope();
    let mut b = a;
    b.namespace = tid(0x5B);
    let t0 = Instant::now();
    let logged: Vec<Option<u64>> = (0..8).map(|_| log.note(a, "DENIED_ROLE", t0)).collect();
    assert_eq!(
        logged,
        [Some(1), Some(2), None, Some(4), None, None, None, Some(8)]
    );
    assert_eq!(
        log.note(a, "DENIED_ROLE", t0 + REFUSAL_REPEAT),
        Some(9),
        "the time bound"
    );
    assert_eq!(log.note(a, "DENIED_ROLE", t0 + REFUSAL_REPEAT), None);
    assert_eq!(log.note(b, "DENIED_ROLE", t0), Some(1), "another namespace");
    assert_eq!(log.note(a, "UNAVAILABLE", t0), Some(1), "another status");
    assert_eq!(log.len(), 3);
    // bounded
    let full = RefusalLog::default();
    for n in 0..REFUSAL_KEYS {
        let mut s = a;
        s.namespace = nv_stx_types::id::NamespaceId::from_bytes({
            let mut id = [0x10; 16];
            id[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            id
        })
        .unwrap();
        full.note(s, "DENIED_ROLE", t0);
    }
    assert_eq!(full.len(), REFUSAL_KEYS);
    assert_eq!(full.note(b, "DENIED_ROLE", t0), Some(1));
    assert_eq!(full.len(), 1, "a full map starts over");
    // the pair's status
    let refused = |status| ClientError::Refused {
        status,
        error_code: 0,
        retry: 0,
    };
    assert_eq!(
        refusal_status(&refused(KeyStatus::DeniedRole)),
        "DENIED_ROLE"
    );
    assert_eq!(
        refusal_status(&refused(KeyStatus::DeniedAdmission)),
        "DENIED_ADMISSION"
    );
    assert_eq!(
        refusal_status(&ClientError::Key(KeyError::AuthorityUnavailable)),
        "AUTHORITY_UNAVAILABLE"
    );
    // the process's log, through the call sites' path: two identical refusals of one fresh namespace count 1 and 2
    let mut fresh = a;
    fresh.namespace = tid(0x5C);
    let e = refused(KeyStatus::DeniedRole);
    let r = key_refusal(&e);
    note_refusal(&fresh, "UnwrapDeks", &e, &r);
    note_refusal(&fresh, "UnwrapDeks", &e, &r);
    assert_eq!(
        refusal_log().note(fresh, "DENIED_ROLE", Instant::now()),
        None,
        "the third is counted and quiet: the first two were counted"
    );
    assert_eq!(
        refusal_log().note(fresh, "DENIED_ROLE", Instant::now()),
        Some(4)
    );
}
