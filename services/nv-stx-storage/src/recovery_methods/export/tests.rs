//! S4.18 T5-1: the export host methods over a scripted port (an in-memory destination bucket and ExportRecord; CP-019's
//! export transactions are tested in `backup_export_tests`, the full CP-005 run in `recovery_host::export_e2e_tests`).
//! The test plays CP-005 with the package codec. ALLOW: begin, two pages, the objects, the header, the signed manifest:
//! the export closes `Completed`, the stored package verifies under the leaf and its objects are the namespace's bytes.
//! DENY: an export the kernel does not hold, a closed one, a non-package path, a digest mismatch, a manifest before its
//! signature, another manifest body; the sign is once per export and over the export domain only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_backup::export::{
    self as xp, ExportHeader, ExportProvenance, ExportScope, ExportWriter, PackageScope,
};
use nv_stx_backup::verify::P256_SPKI_PREFIX;
use nv_stx_cp_019_tikv_metadata::backup_export::ExportedObject;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_metadata::records::publication::{MetadataEntry, ObjectVersion};
use nv_stx_types::id::{NamespaceProfileId, TenantId};

use super::*;

pub(crate) const SNAPSHOT_TS: u64 = 0x0663_2B1C_0007_0001;
/// Bytes a record, envelope or key reference would carry; never in anything the methods answer (CT-BAK-29, CT-BAK-15).
const RECORD_MARK: &[u8] = b"NVSTXREC-record-bytes";
const KEY_MARK: &[u8] = b"KEYREF-wrapped-dek";

pub(crate) fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x22; 16]).unwrap(),
    }
}

pub(crate) fn export() -> ExportId {
    ExportId::from_bytes([0x84; 16]).unwrap()
}

pub(crate) fn binding() -> ExportBinding {
    ExportBinding::new(
        ns(),
        NamespaceEpoch::new(5).unwrap(),
        BackupPolicyId::from_bytes([0xB7; 16]).unwrap(),
        CheckpointId::from_bytes([0xC9; 16]).unwrap(),
        3,
        100,
        SNAPSHOT_TS,
        format!("loop/nvstx-exp/v1/{}/", export()),
    )
}

fn version(payload: &[u8]) -> ObjectVersion {
    ObjectVersion {
        generation: vec![0x61; 16],
        kind: EntryKind::Object as i32,
        public_version: PublicVersionKind::Null as i32,
        logical_length: u64::try_from(payload.len()).unwrap(),
        content_type: b"text/plain".to_vec(),
        user_metadata: vec![MetadataEntry {
            name: b"colour".to_vec(),
            value: b"blue".to_vec(),
        }],
        payload_sha256: xp::sha256(payload).to_vec(),
        inline_payload: payload.to_vec(),
        // what never leaves: the record's commit, owner and provider attachment bytes
        commit_id: RECORD_MARK.to_vec(),
        owner_principal: RECORD_MARK.to_vec(),
        provider_attachment: KEY_MARK.to_vec(),
        ..ObjectVersion::default()
    }
}

fn row(bucket: &str, key: &str, payload: &[u8]) -> ExportedObject {
    ExportedObject {
        bucket_name: bucket.as_bytes().to_vec(),
        key: key.as_bytes().to_vec(),
        version: version(payload),
    }
}

/// The scripted port: the namespace at the snapshot (two pages), the destination bucket and the ExportRecord.
pub(crate) struct Port {
    pub(crate) pages: Vec<ExportPageRows>,
    pub(crate) stored: Mutex<HashMap<String, Vec<u8>>>,
    pub(crate) record: Mutex<Option<ExportRecord>>,
    pub(crate) closed: Mutex<Vec<ExportOutcome>>,
}

impl Port {
    pub(crate) fn new() -> Self {
        let first = ExportPageRows {
            snapshot_ts: SNAPSHOT_TS,
            objects: vec![
                row("photos", "a.txt", b"hello"),
                // the export's own destination bucket: never exported
                row("loop", "nvstx-bak/v1/x", b"repository bytes"),
            ],
            next: Some(b"after-a".to_vec()),
        };
        let second = ExportPageRows {
            snapshot_ts: SNAPSHOT_TS,
            objects: vec![row("logs", "b.log", &vec![0xA5; xp::FRAME_MAX + 9])],
            next: None,
        };
        Self {
            pages: vec![first, second],
            stored: Mutex::new(HashMap::new()),
            record: Mutex::new(Some(ExportRecord {
                export_id: export().as_bytes().to_vec(),
                checkpoint_id: vec![0xC9; 16],
                policy_id: vec![0xB7; 16],
                seq: 3,
                barrier_ts: 100,
                snapshot_ts: SNAPSHOT_TS,
                expires_at_tso_ms: 1_900_000_000_000,
                state: ExportState::Open as i32,
                export_root: binding().export_root,
                ..ExportRecord::default()
            })),
            closed: Mutex::new(Vec::new()),
        }
    }
}

impl ExportPort for Port {
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn record(
        &self,
        b: &ExportBinding,
        _: ExportId,
    ) -> Result<(Option<ExportRecord>, NamespaceProfileRef), ErrorCode> {
        assert_eq!(b.scope, ns());
        Ok((
            self.record.lock().unwrap().clone(),
            NamespaceProfileRef {
                profile_id: NamespaceProfileId::from_bytes([0x0D; 16]).unwrap(),
                profile_version: nv_stx_types::generation::ProfileVersion::new(1).unwrap(),
                trust_class: nv_stx_types::profile::TrustClass::TrustedInfrastructure,
            },
        ))
    }
    fn page(
        &self,
        _: &ExportBinding,
        _: ExportId,
        after: Option<&[u8]>,
        _: u32,
        _: usize,
    ) -> Result<ExportPageRows, ErrorCode> {
        Ok(match after {
            None => self.pages[0].clone(),
            Some(b"after-a") => self.pages[1].clone(),
            Some(_) => panic!("a start key the kernel never answered"),
        })
    }
    fn put(
        &self,
        _: &ExportBinding,
        _: ExportId,
        key: &str,
        bytes: &[u8],
        sha256: &[u8; 32],
    ) -> Result<ExportPut, ErrorCode> {
        assert_eq!(xp::sha256(bytes), *sha256);
        let mut m = self.stored.lock().unwrap();
        if let Some(old) = m.get(key) {
            // write-once: the same bytes answer, other bytes refuse
            if old != bytes {
                return Err(bak::BAK_REPOSITORY_INTEGRITY);
            }
        }
        m.insert(key.to_owned(), bytes.to_vec());
        Ok(ExportPut {
            path: key.to_owned(),
            size: u64::try_from(bytes.len()).unwrap(),
            sha256: sha256.to_vec(),
            etag: "e".into(),
        })
    }
    fn read_stored(
        &self,
        _: &ExportBinding,
        _: ExportId,
        key: &str,
    ) -> Result<Option<Vec<u8>>, ErrorCode> {
        Ok(self.stored.lock().unwrap().get(key).cloned())
    }
    fn close(
        &self,
        _: &ExportBinding,
        _: ExportId,
        outcome: ExportOutcome,
    ) -> Result<ExportClose, ErrorCode> {
        let mut r = self.record.lock().unwrap();
        let open = r
            .as_ref()
            .is_some_and(|r| r.state == ExportState::Open as i32);
        self.closed.lock().unwrap().push(outcome.clone());
        if !open {
            return Ok(ExportClose::NotOpen);
        }
        // as CP-019's close writes it: the state and the outcome's digest and counts, or its code
        if let Some(r) = r.as_mut() {
            match outcome {
                ExportOutcome::Completed {
                    manifest_digest,
                    objects,
                    bytes,
                } => {
                    r.state = ExportState::Completed as i32;
                    r.manifest_digest = Some(manifest_digest.to_vec());
                    r.objects = Some(objects);
                    r.bytes = Some(bytes);
                }
                ExportOutcome::Failed { code } => {
                    r.state = ExportState::Failed as i32;
                    r.code = code;
                }
            }
        }
        Ok(ExportClose::Closed)
    }
}

/// The methods over `port` with the test leaf's sealer, holding [`binding`]; and the leaf's certificate.
pub(crate) fn methods(port: Port) -> (ExportMethods<Port>, Vec<u8>) {
    let (cert, _, sealer, _) = crate::recovery_methods::tests::leaf();
    let exports = Arc::new(OpenExports::default());
    exports.insert(export(), binding());
    (
        ExportMethods {
            port,
            sealer: Some(Arc::new(sealer)),
            exports,
        },
        cert,
    )
}

fn call(m: &ExportMethods<Port>, method: u16, body: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    m.handle(method, body).expect("an export method")
}

fn put_req(path: &str, bytes: &[u8]) -> Vec<u8> {
    PutExportObjectRequest {
        export_id: export().as_bytes().to_vec(),
        path: path.into(),
        bytes: bytes.to_vec(),
        sha256: xp::sha256(bytes).to_vec(),
    }
    .encode_to_vec()
}

/// What the test's CP-005 built.
struct Built {
    ticket: ExportTicket,
    objects: Vec<ExportObject>,
    pages: Vec<Vec<u8>>,
    header: Vec<u8>,
    body: Vec<u8>,
    manifest: Vec<u8>,
    sign_answer: Vec<u8>,
}

/// CP-005's builder, by hand: begin, read every page, put the objects and the header, sign, build the manifest.
fn build(m: &ExportMethods<Port>) -> Built {
    let ticket = ExportTicket::decode(
        call(
            m,
            BEGIN_EXPORT,
            &BeginExportRequest {
                export_id: export().as_bytes().to_vec(),
            }
            .encode_to_vec(),
        )
        .unwrap()
        .as_slice(),
    )
    .unwrap();
    let scope = PackageScope {
        tenant: ns().tenant,
        namespace: ns().namespace,
        export_id: export(),
        seq: ticket.seq,
    };
    let (mut objects, mut pages, mut listed, mut cursor, mut payload) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), 0u64);
    loop {
        let raw = call(
            m,
            EXPORT_READ,
            &ExportReadRequest {
                export_id: export().as_bytes().to_vec(),
                cursor: cursor.clone(),
                limit: 1,
            }
            .encode_to_vec(),
        )
        .unwrap();
        let page = ExportPage::decode(raw.as_slice()).unwrap();
        pages.push(raw);
        for o in page.objects {
            let bytes = xp::encode_object(&scope, &o).unwrap();
            let n = u64::try_from(listed.len()).unwrap();
            call(m, PUT_EXPORT_OBJECT, &put_req(&xp::object_path(n), &bytes)).unwrap();
            let meta = o.meta.clone().unwrap();
            payload += meta.size;
            listed.push((
                meta.bucket_name,
                u64::try_from(bytes.len()).unwrap(),
                xp::sha256(&bytes),
            ));
            objects.push(o);
        }
        if page.done {
            break;
        }
        cursor = page.next_cursor;
    }
    let mut buckets: Vec<String> = listed.iter().map(|(b, _, _)| b.clone()).collect();
    buckets.sort();
    buckets.dedup();
    let header = xp::encode_header(
        &scope,
        &ExportHeader {
            export_id: ticket.export_id.clone(),
            tenant: ticket.tenant.clone(),
            namespace: ticket.namespace.clone(),
            profile_id: ticket.profile_id.clone(),
            profile_version: ticket.profile_version,
            trust_class: ticket.trust_class,
            provenance: Some(ExportProvenance {
                checkpoint_id: ticket.checkpoint_id.clone(),
                seq: ticket.seq,
                barrier_ts: ticket.barrier_ts,
                snapshot_ts: ticket.snapshot_ts,
            }),
            scope: Some(ExportScope {
                buckets,
                versions: xp::VERSIONS_CURRENT,
            }),
            content_mode: xp::CONTENT_MODE_LOGICAL,
            export_encryption: xp::EXPORT_ENCRYPTION_NONE,
            writer: Some(ExportWriter {
                provider_release: vec![0x5A; 32],
                node: ticket.node.clone(),
            }),
        },
    )
    .unwrap();
    call(m, PUT_EXPORT_OBJECT, &put_req(xp::HEADER_PATH, &header)).unwrap();
    let body = xp::manifest_body(&scope, &header, &listed, payload)
        .unwrap()
        .encode_to_vec();
    let sign_answer = call(
        m,
        SIGN_EXPORT_MANIFEST,
        &SignExportManifestRequest {
            export_id: export().as_bytes().to_vec(),
            manifest_body: body.clone(),
        }
        .encode_to_vec(),
    )
    .unwrap();
    let a = SignManifestAnswer::decode(sign_answer.as_slice()).unwrap();
    let trailer = nv_stx_backup::container::SignedTrailer {
        alg: u16::try_from(a.alg).unwrap(),
        signer_spki_sha256: a.signer_spki_sha256.clone().try_into().unwrap(),
        signature: a.signature.clone(),
    };
    let manifest = xp::encode_manifest(&scope, body.clone(), trailer).unwrap();
    Built {
        ticket,
        objects,
        pages,
        header,
        body,
        manifest,
        sign_answer,
    }
}

/// ALLOW: the whole export. The ticket names the binding's namespace, checkpoint and snapshot; the destination bucket's
/// object is skipped; the manifest put closes the export `Completed` with the signed body's digest, two objects and
/// their payload bytes; the stored package verifies under the leaf, and each object decodes to the namespace's bytes.
/// CT-BAK-29 / CT-BAK-15: no page, put or answer carries the record or key-reference bytes of the versions.
#[test]
fn s418_t51_allow_an_export_completes_and_its_package_verifies() {
    let (m, cert) = methods(Port::new());
    let b = build(&m);
    assert_eq!(b.ticket.tenant, ns().tenant.as_bytes().to_vec());
    assert_eq!(
        (b.ticket.seq, b.ticket.barrier_ts, b.ticket.snapshot_ts),
        (3, 100, SNAPSHOT_TS)
    );
    assert_eq!(b.ticket.checkpoint_id, vec![0xC9; 16]);
    assert_eq!(b.ticket.trust_class, xp::TRUST_CLASS_TRUSTED_INFRASTRUCTURE);
    assert_eq!(b.ticket.node, vec![0x4e; 16]);
    assert_eq!(b.pages.len(), 2);
    let names: Vec<String> = b
        .objects
        .iter()
        .map(|o| o.meta.clone().unwrap().bucket_name)
        .collect();
    assert_eq!(names, ["photos", "logs"]);
    // the manifest put closes the export
    let put = call(
        &m,
        PUT_EXPORT_OBJECT,
        &put_req(xp::MANIFEST_PATH, &b.manifest),
    )
    .unwrap();
    let put = ExportPut::decode(put.as_slice()).unwrap();
    // the answer echoes the package path, never the bucket key
    assert_eq!(
        (put.path.as_str(), put.size),
        (xp::MANIFEST_PATH, u64::try_from(b.manifest.len()).unwrap())
    );
    let closed = m.port.closed.lock().unwrap().clone();
    assert_eq!(
        closed,
        [ExportOutcome::Completed {
            manifest_digest: xp::sha256(&b.body),
            objects: 2,
            bytes: 5 + u64::try_from(xp::FRAME_MAX + 9).unwrap(),
        }]
    );
    assert!(
        m.exports.get(&export()).is_none(),
        "a closed export is forgotten"
    );
    // an importer's verify of the stored bytes under the leaf
    let stored = m.port.stored.lock().unwrap().clone();
    let root = binding();
    let v = xp::verify_package(
        &stored[&root.bucket_key(xp::MANIFEST_PATH)],
        &stored[&root.bucket_key(xp::HEADER_PATH)],
        &leaf_spki(&cert).unwrap(),
    )
    .unwrap();
    assert_eq!(v.header.snapshot_ts, SNAPSHOT_TS);
    assert_eq!(v.manifest.buckets, ["logs", "photos"]);
    let payloads: Vec<Vec<u8>> = v
        .manifest
        .entries
        .iter()
        .map(|e| {
            let raw = &stored[&root.bucket_key(&e.path)];
            xp::check_listed(&v.manifest, &e.path, raw).unwrap();
            xp::decode_object(raw).unwrap().frames.concat()
        })
        .collect();
    assert_eq!(payloads, [b"hello".to_vec(), vec![0xA5; xp::FRAME_MAX + 9]]);
    // CT-BAK-29 and CT-BAK-15: nothing the methods answered or stored carries record or key-reference bytes
    let all: Vec<&[u8]> = b
        .pages
        .iter()
        .map(Vec::as_slice)
        .chain(stored.values().map(Vec::as_slice))
        .chain([b.sign_answer.as_slice()])
        .collect();
    for bytes in all {
        for mark in [RECORD_MARK, KEY_MARK] {
            assert!(
                !bytes.windows(mark.len()).any(|w| w == mark),
                "a record or key byte left the kernel"
            );
        }
    }
}

/// DENY: an export ID the kernel does not hold, and one whose record is closed (then forgotten), are the concealed
/// not-found; a read with a cursor the kernel never answered is malformed.
#[test]
fn s418_t51_deny_an_export_the_kernel_does_not_hold() {
    let (m, _) = methods(Port::new());
    let other = BeginExportRequest {
        export_id: vec![0x85; 16],
    }
    .encode_to_vec();
    assert_eq!(
        call(&m, BEGIN_EXPORT, &other),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    let read = ExportReadRequest {
        export_id: export().as_bytes().to_vec(),
        cursor: 7u64.to_be_bytes().to_vec(),
        limit: 1,
    }
    .encode_to_vec();
    assert_eq!(
        call(&m, EXPORT_READ, &read),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    m.port.record.lock().unwrap().as_mut().unwrap().state = ExportState::Failed as i32;
    let mine = BeginExportRequest {
        export_id: export().as_bytes().to_vec(),
    }
    .encode_to_vec();
    assert_eq!(
        call(&m, BEGIN_EXPORT, &mine),
        Err(err::ERR_CONCEALED_NOT_FOUND)
    );
    assert!(m.exports.get(&export()).is_none());
    // any other method is not an export method
    assert!(
        m.handle(nv_stx_backup::recovery_family::OPEN_CHECKPOINT, &[])
            .is_none()
    );
}

/// DENY on the put: a path that is not a package path, a digest that is not the bytes', and a manifest before its
/// signature are refused, with nothing stored.
#[test]
fn s418_t51_deny_a_foreign_path_a_bad_digest_or_an_unsigned_manifest() {
    let (m, _) = methods(Port::new());
    for path in ["../manifest", "rec/0001", "obj/1.xo", "nvstx-bak/v1/x"] {
        assert_eq!(
            call(&m, PUT_EXPORT_OBJECT, &put_req(path, b"x")),
            Err(err::ERR_MALFORMED_MESSAGE)
        );
    }
    let mut bad =
        PutExportObjectRequest::decode(put_req(&xp::object_path(0), b"x").as_slice()).unwrap();
    bad.sha256 = vec![0; 32];
    assert_eq!(
        call(&m, PUT_EXPORT_OBJECT, &bad.encode_to_vec()),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );
    assert_eq!(
        call(
            &m,
            PUT_EXPORT_OBJECT,
            &put_req(xp::MANIFEST_PATH, b"not signed")
        ),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );
    assert!(m.port.stored.lock().unwrap().is_empty());
    assert!(m.port.closed.lock().unwrap().is_empty());
}

/// The sign: once per export (the same body answers the same signature, another body is refused), a body naming
/// another export or tenant is refused, and the signature verifies over the export domain only, never as a backup
/// manifest's over the same digest. A manifest container whose body is not the signed one is refused at the put.
#[test]
fn s418_t51_the_export_manifest_is_signed_once_over_its_own_domain() {
    let (m, cert) = methods(Port::new());
    let b = build(&m);
    let sign = |body: Vec<u8>| {
        call(
            &m,
            SIGN_EXPORT_MANIFEST,
            &SignExportManifestRequest {
                export_id: export().as_bytes().to_vec(),
                manifest_body: body,
            }
            .encode_to_vec(),
        )
    };
    // the retry answers the same signature
    assert_eq!(sign(b.body.clone()).unwrap(), b.sign_answer);
    let mut other = ExportManifest::decode(b.body.as_slice()).unwrap();
    other.payload_bytes += 1;
    assert_eq!(sign(other.encode_to_vec()), Err(err::ERR_REVISION_CONFLICT));
    let mut foreign = ExportManifest::decode(b.body.as_slice()).unwrap();
    foreign.tenant = vec![0x12; 16];
    assert_eq!(
        sign(foreign.encode_to_vec()),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    // domain separation: the export signature verifies over the export input and not over the backup manifest's
    let a = SignManifestAnswer::decode(b.sign_answer.as_slice()).unwrap();
    let spki = leaf_spki(&cert).unwrap();
    let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &spki[P256_SPKI_PREFIX.len()..]);
    let digest = xp::sha256(&b.body);
    assert!(
        key.verify(&xp::manifest_signing_input(&digest), &a.signature)
            .is_ok()
    );
    assert!(
        key.verify(
            &nv_stx_backup::manifest::manifest_signing_input(&digest),
            &a.signature
        )
        .is_err()
    );
    // and a backup manifest signature over the same digest does not verify as the export's
    let backup = m.sealer.as_ref().unwrap().sign_manifest(&digest).unwrap();
    assert!(
        key.verify(&xp::manifest_signing_input(&digest), &backup.signature)
            .is_err()
    );
    // a manifest container carrying another body (re-signed elsewhere) is refused at the put, nothing closed
    let scope = PackageScope {
        tenant: ns().tenant,
        namespace: ns().namespace,
        export_id: export(),
        seq: 3,
    };
    let swapped = xp::encode_manifest(
        &scope,
        other.encode_to_vec(),
        nv_stx_backup::container::SignedTrailer {
            alg: u16::try_from(a.alg).unwrap(),
            signer_spki_sha256: a.signer_spki_sha256.clone().try_into().unwrap(),
            signature: a.signature.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        call(&m, PUT_EXPORT_OBJECT, &put_req(xp::MANIFEST_PATH, &swapped)),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );
    assert!(m.port.closed.lock().unwrap().is_empty());
    let _ = b.header;
}

/// Review MED (S4.18 T5-1): in the destination bucket only repository and package keys are skipped; namespace objects
/// beside a `<prefix>/` destination are exported.
#[test]
fn s418_t51_only_repository_and_package_keys_of_the_destination_bucket_are_skipped() {
    use super::is_repository_or_package_key as skip;
    // DENY (skipped): every repository and package key, with or without a prefix
    assert!(skip(b"nvstx-bak/v1/rp_1/manifest"));
    assert!(skip(b"backups/nvstx-bak/v1/rp_1/rec/0001"));
    assert!(skip(b"backups/nvstx-exp/v1/xp_1/obj/0000000000000000.xo"));
    assert!(skip(b"nvstx-exp/v1/xp_1/export"));
    // ALLOW (exported): the bucket's namespace data, including look-alike names that are not a whole segment
    assert!(!skip(b"photos/2026/a.jpg"));
    assert!(!skip(b"backups-old/report.csv"));
    assert!(!skip(b"nvstx-bak-notes.txt"));
    assert!(!skip(b"x/nvstx-expired/y"));
}
