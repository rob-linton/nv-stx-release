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
        bucket: nv_stx_types::id::BucketId::from_bytes([0x0B; 16]).unwrap(),
        bucket_name: bucket.as_bytes().to_vec(),
        key: key.as_bytes().to_vec(),
        generation: nv_stx_types::id::InternalGenerationId::from_bytes([0x61; 16]).unwrap(),
        version: version(payload),
    }
}

/// The scripted port: the namespace at the snapshot (two pages), the destination bucket and the ExportRecord.
/// (S4.18 T5-1b) Pool payloads by object key with the generation they must be read by, a size pass computed over the
/// pages (or a scripted answer), and a lease that may be fenced.
pub(crate) struct Port {
    pub(crate) pages: Vec<ExportPageRows>,
    pub(crate) stored: Mutex<HashMap<String, Vec<u8>>>,
    pub(crate) record: Mutex<Option<ExportRecord>>,
    pub(crate) closed: Mutex<Vec<ExportOutcome>>,
    pub(crate) pool: HashMap<Vec<u8>, (nv_stx_types::id::InternalGenerationId, Vec<u8>)>,
    pub(crate) pool_reads: Mutex<Vec<Vec<u8>>>,
    /// `Some`: what the size pass answers (a fake that misses an object), else the count over the pages.
    pub(crate) oversize_answer: Option<u64>,
    pub(crate) fenced: std::sync::atomic::AtomicBool,
    /// What the `BeginExport` answer names as `object_max` (the product's: `ticket_object_max` of its B4).
    pub(crate) object_max: u32,
    /// A put whose bucket key ends with this path fails with this code (a store failure mid-export).
    pub(crate) fail_put: Option<(String, ErrorCode)>,
}

/// The bound a port names by default: the product's derivation at the largest B4 a namespace may have, so the T5-1
/// objects (one over a frame) fit.
pub(crate) fn wide_object_max() -> u32 {
    crate::exec::repository_write::ticket_object_max(
        nv_stx_metadata::value::INLINE_PAYLOAD_MAX as u64,
    )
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
            skipped_delete_markers: 0,
        };
        let second = ExportPageRows {
            snapshot_ts: SNAPSHOT_TS,
            objects: vec![row("logs", "b.log", &vec![0xA5; xp::FRAME_MAX + 9])],
            next: None,
            skipped_delete_markers: 0,
        };
        Self::with_pages(vec![first, second])
    }

    /// A port answering `pages` (the first at the empty start key, the next at `after-a`).
    pub(crate) fn with_pages(pages: Vec<ExportPageRows>) -> Self {
        Self {
            pages,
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
            pool: HashMap::new(),
            pool_reads: Mutex::new(Vec::new()),
            oversize_answer: None,
            fenced: std::sync::atomic::AtomicBool::new(false),
            object_max: wide_object_max(),
            fail_put: None,
        }
    }
}

impl ExportPort for Port {
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn object_max(&self) -> u32 {
        self.object_max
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
    fn oversize(&self, b: &ExportBinding, _: ExportId, limit: u64) -> Result<u64, ErrorCode> {
        if let Some(n) = self.oversize_answer {
            return Ok(n);
        }
        // as CP-019's pass: every current object over the limit, the destination's repository keys not counted
        Ok(self
            .pages
            .iter()
            .flat_map(|p| p.objects.iter())
            .filter(|o| {
                !(o.bucket_name.as_slice() == b.bucket().as_bytes()
                    && is_repository_or_package_key(&o.key))
            })
            .filter(|o| o.version.logical_length > limit)
            .count() as u64)
    }
    fn payload(
        &self,
        _: &ExportBinding,
        _: ExportId,
        o: &ExportedObject,
        max: u64,
    ) -> Result<Vec<u8>, ErrorCode> {
        self.pool_reads.lock().unwrap().push(o.key.clone());
        let (generation, bytes) = self.pool.get(&o.key).ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // (nv-stx7's SEAM-14 condition C4) the version the page named, by its generation
        assert_eq!(*generation, o.generation, "read by another generation");
        if bytes.len() as u64 > max {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        Ok(bytes.clone())
    }
    fn leased(&self, _: &ExportBinding, _: ExportId) -> Result<(), ErrorCode> {
        if self.fenced.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(err::ERR_SNAPSHOT_EXPIRED);
        }
        Ok(())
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
        if let Some((path, code)) = &self.fail_put
            && key.ends_with(path.as_str())
        {
            return Err(*code);
        }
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

/// CP-005's builder, by hand: begin, read every page, put the objects (each container, whole objects or parts) and the
/// header, sign, build the manifest.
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
    let mut bucket = String::new();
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
            // (S4.18 T5-1b) a part of a multi-part object belongs to the last part 0's object
            if let Some(meta) = &o.meta {
                payload += meta.size;
                bucket.clone_from(&meta.bucket_name);
            }
            listed.push(xp::PackageEntry {
                bucket_name: bucket.clone(),
                size: u64::try_from(bytes.len()).unwrap(),
                sha256: xp::sha256(&bytes),
                part: o.part,
                parts: o.parts,
            });
            objects.push(o);
        }
        if page.done {
            break;
        }
        cursor = page.next_cursor;
    }
    let mut buckets: Vec<String> = listed.iter().map(|e| e.bucket_name.clone()).collect();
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
    let body = xp::manifest_body_of(&scope, &header, &listed, payload)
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

// ---- S4.18 T5-1b ----

/// A pool object row of `bucket`/`key` (manifest root, no inline bytes) of public kind `public`, generation `g`; its
/// decoded payload is `payload`.
pub(crate) fn pool_row(
    bucket: &str,
    key: &str,
    payload: &[u8],
    public: PublicVersionKind,
    g: u8,
) -> ExportedObject {
    let mut v = version(payload);
    v.inline_payload.clear();
    v.manifest_root = Some(nv_stx_metadata::records::publication::ManifestRootRef {
        manifest_id: vec![0x3F; 16],
        page_count: 1,
        root_digest: vec![0x3E; 32],
        page_format_version: 1,
    });
    v.public_version = public as i32;
    v.generation = vec![g; 16];
    ExportedObject {
        bucket: nv_stx_types::id::BucketId::from_bytes([0x0B; 16]).unwrap(),
        bucket_name: bucket.as_bytes().to_vec(),
        key: key.as_bytes().to_vec(),
        generation: nv_stx_types::id::InternalGenerationId::from_bytes([g; 16]).unwrap(),
        version: v,
    }
}

/// A port with one page of `objects` omitting `skipped` delete markers, the pool payloads of its pool objects.
pub(crate) fn one_page(objects: Vec<(ExportedObject, Vec<u8>)>, skipped: u64) -> Port {
    let mut pool = HashMap::new();
    let mut rows = Vec::new();
    for (o, payload) in objects {
        if is_inline(&o) {
            rows.push(o);
        } else {
            pool.insert(o.key.clone(), (o.generation, payload));
            rows.push(o);
        }
    }
    let mut port = Port::with_pages(vec![ExportPageRows {
        snapshot_ts: SNAPSHOT_TS,
        objects: rows,
        next: None,
        skipped_delete_markers: skipped,
    }]);
    port.pool = pool;
    port
}

/// CP-005's real export builder against the methods, in process (each host method answered by `ExportMethods::handle`).
/// (S4.18 T5-1b) Every answer is held to the session channel's bound: its `RESPONSE` (`DispatchResult`) fits the
/// `max_body` the host grants, as the real session requires (the oracle is the channel's own message type); the
/// `ExportRead` answers are counted.
struct Direct<'a>(&'a ExportMethods<Port>, std::cell::Cell<usize>);

impl nv_stx_cp_005_backup::builder::RecoveryCalls for Direct<'_> {
    fn call(
        &self,
        method: u16,
        body: &[u8],
    ) -> Result<nv_stx_provider_sdk::nvpv::Reply, nv_stx_provider_sdk::nvpv::RequestError> {
        let (status, body) = match self.0.handle(method, body).expect("an export method") {
            Ok(body) => (String::new(), body),
            Err(code) => (code.name().unwrap_or("ERR_INTERNAL").to_owned(), Vec::new()),
        };
        let response = nv_stx_extension_api::provider_channel::proto::DispatchResult {
            status: status.clone(),
            body_total: body.len() as u64,
            body: body.clone(),
            extensions: Default::default(),
        };
        let max = nv_stx_extension_api::provider_channel::frame::DEFAULT_MAX_BODY as usize;
        assert!(
            response.encoded_len() <= max,
            "a {method:#06x} answer of {} bytes is over max_body {max}",
            response.encoded_len()
        );
        if method == EXPORT_READ {
            self.1.set(self.1.get() + 1);
        }
        Ok(nv_stx_provider_sdk::nvpv::Reply { status, body })
    }
}

/// Runs CP-005's builder over `m` (its bound is the ticket's effective one).
fn cp005(m: &ExportMethods<Port>) -> Result<Vec<u8>, &'static str> {
    cp005_reads(m).0
}

/// [`cp005`] and how many `ExportRead` answers it took.
fn cp005_reads(m: &ExportMethods<Port>) -> (Result<Vec<u8>, &'static str>, usize) {
    let req = nv_stx_backup::wire::ExportRequest {
        export_id: export().as_bytes().to_vec(),
        operation_id: vec![0x52; 16],
    };
    let direct = Direct(m, std::cell::Cell::new(0));
    let r = nv_stx_cp_005_backup::export_builder::build(&req.encode_to_vec(), [0x5A; 32], &direct);
    (r, direct.1.get())
}

/// The stored package's manifest (decoded body) and objects, verified under the leaf as an importer reads it: every
/// listed container checked, decoded and chained (`export::PartChain`), each object its part 0's meta and its payload
/// reassembled from its parts' frames.
fn stored_package(
    m: &ExportMethods<Port>,
    cert: &[u8],
) -> (ExportManifest, Vec<(ExportObjectMeta, Vec<u8>)>) {
    let stored = m.port.stored.lock().unwrap().clone();
    let root = binding();
    let manifest = &stored[&root.bucket_key(xp::MANIFEST_PATH)];
    let v = xp::verify_package(
        manifest,
        &stored[&root.bucket_key(xp::HEADER_PATH)],
        &leaf_spki(cert).unwrap(),
    )
    .unwrap();
    let (mut chain, mut objects) = (xp::PartChain::new(), Vec::new());
    for e in &v.manifest.entries {
        let raw = &stored[&root.bucket_key(&e.path)];
        xp::check_listed(&v.manifest, &e.path, raw).unwrap();
        let o = xp::decode_object(raw).unwrap();
        if let Some(meta) = &o.meta {
            objects.push((meta.clone(), Vec::new()));
        }
        objects.last_mut().unwrap().1.extend(o.frames.concat());
        chain.push_listed(e, &o).unwrap();
    }
    assert_eq!(
        chain.finish().unwrap(),
        (v.manifest.count, v.manifest.payload_bytes)
    );
    let c = nv_stx_backup::container::decode(manifest, &xp::sha256).unwrap();
    (ExportManifest::decode(c.body.as_slice()).unwrap(), objects)
}

/// The package scope of [`export`].
fn package_scope() -> PackageScope {
    PackageScope {
        tenant: ns().tenant,
        namespace: ns().namespace,
        export_id: export(),
        seq: 3,
    }
}

/// (S4.18 T5-1b) The stored kind-11 part-0 container of `p` payload bytes in the worst case: the largest meta any
/// current object can carry (the record codec's R3 bounds: bucket name, key, versionId, content type, the most
/// user-metadata entries, and a `size` of the 4 MiB per-object cap) and the widest `parts` (`export::PARTS_MAX`); and
/// its payload.
pub(crate) fn worst_case_package(p: usize) -> (Vec<u8>, Vec<u8>) {
    let payload = vec![0x5C; p];
    let worst = ExportObject {
        meta: Some(ExportObjectMeta {
            bucket_name: "b".repeat(nv_stx_metadata::records::policy_state::MAX_BUCKET_NAME_LEN),
            key: vec![b'k'; nv_stx_types::name::ObjectKey::MAX_BYTES],
            version_id: format!("1{}", "7".repeat(26)),
            size: xp::OBJECT_PAYLOAD_MAX as u64,
            sha256: xp::sha256(&payload).to_vec(),
            content_type: "c".repeat(nv_stx_metadata::records::publication::MAX_CONTENT_TYPE_LEN),
            // the most entries the user-metadata bound allows, each a one-byte name and no value
            user_metadata: (0..nv_stx_metadata::records::publication::MAX_USER_METADATA)
                .map(|_| ExportMetaPair {
                    name: "n".into(),
                    value: String::new(),
                })
                .collect(),
            ..ExportObjectMeta::default()
        }),
        frames: xp::frames_of(&payload),
        part: 0,
        parts: xp::PARTS_MAX,
    };
    (
        xp::encode_object(&package_scope(), &worst).unwrap(),
        payload,
    )
}

/// The two bounds the T5-1b DENY/ALLOW pairs run at: a non-zero `object_max` (the product's derivation at the engine's
/// default B4) and the 0 of a host before T5-1b (the fallback).
fn bounds() -> [u32; 2] {
    [
        crate::exec::repository_write::ticket_object_max(
            nv_stx_object_io::pipeline::engine::DEFAULT_INLINE_MAX,
        ),
        0,
    ]
}

/// nv-stx5 (c), (d) (S4.18 T5-1b, T5-1d folded): `export_payload_max` (part 0's worst-case payload) is derived from the
/// codec's constants and exact. Through the package codec itself (the oracle), the worst-case part-0 container of
/// exactly `export_payload_max(x)` payload bytes is stored in at most `x` bytes, and one more byte is over `x`, for the
/// engine's default B4, the fallback, the record maximum, the repository object bound and bounds across frame edges.
/// The premise changed by design (ruling (b)): `package_parts` no longer refuses one byte over it but cuts parts, every
/// container within the bound; ALLOW exactly the 4 MiB cap, DENY one byte over it; no digest, or a payload that is not
/// the version's, is never exported.
#[test]
fn s418_t51b_export_payload_max_is_derived_and_exact_and_larger_objects_are_cut() {
    let edges = [
        crate::exec::repository_write::ticket_object_max(
            nv_stx_object_io::pipeline::engine::DEFAULT_INLINE_MAX,
        ) as usize,
        xp::OBJECT_MAX_FALLBACK,
        nv_stx_metadata::value::INLINE_PAYLOAD_MAX,
        OBJECT_MAX,
        // just past a whole frame, and the worst-case part 0 of one payload byte exactly
        xp::worst_part0_len(xp::FRAME_MAX) + 1,
        xp::worst_part0_len(1),
    ];
    for x in edges {
        let p = export_payload_max(x);
        assert!(p > 0, "{x}");
        let (at, _) = worst_case_package(p);
        assert!(at.len() <= x, "{x}: {} > {x}", at.len());
        let (over, _) = worst_case_package(p + 1);
        assert!(
            over.len() > x,
            "{x}: one byte more is {} <= {x}",
            over.len()
        );
    }
    // a bound the worst-case part 0 of one byte does not fit carries no payload (BeginExport refuses it)
    assert_eq!(export_payload_max(xp::worst_part0_len(1) - 1), 0);
    // package_parts at the product bound: exactly the cap is cut, every container within the bound
    let x = crate::exec::repository_write::ticket_object_max(
        nv_stx_object_io::pipeline::engine::DEFAULT_INLINE_MAX,
    ) as usize;
    let payload = vec![0x5C; xp::OBJECT_PAYLOAD_MAX];
    let at = pool_row("photos", "at", &payload, PublicVersionKind::Null, 0x71);
    let parts = package_parts(&at, &payload, x).unwrap();
    assert!(parts.len() > 1);
    assert!(
        parts
            .iter()
            .all(|p| xp::encode_object(&package_scope(), p).unwrap().len() <= x)
    );
    assert_eq!(
        parts.iter().map(|p| p.frames.concat().len()).sum::<usize>(),
        xp::OBJECT_PAYLOAD_MAX
    );
    let over_payload = vec![0x5C; xp::OBJECT_PAYLOAD_MAX + 1];
    let over = pool_row(
        "photos",
        "over",
        &over_payload,
        PublicVersionKind::Null,
        0x72,
    );
    assert_eq!(
        package_parts(&over, &over_payload, x).unwrap_err(),
        err::ERR_LIMIT_EXCEEDED
    );
    let mut nodigest = at.clone();
    nodigest.version.payload_sha256.clear();
    assert_eq!(
        package_parts(&nodigest, &payload, x).unwrap_err(),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    assert_eq!(
        package_parts(&at, &payload[1..], x).unwrap_err(),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

/// nv-stx5 (a)/(d): the `BeginExport` answer names `object_max` from the checkpoint's derivation (the port's), and the
/// export keeps the bound it answered: a port naming another bound later changes nothing for this export.
#[test]
fn s418_t51b_begin_export_names_and_snapshots_object_max() {
    let mut port = one_page(Vec::new(), 0);
    port.object_max = 20_000;
    let (m, _) = methods(port);
    let begin = BeginExportRequest {
        export_id: export().as_bytes().to_vec(),
    }
    .encode_to_vec();
    let t = ExportTicket::decode(call(&m, BEGIN_EXPORT, &begin).unwrap().as_slice()).unwrap();
    assert_eq!(t.object_max, 20_000);
    assert_eq!(
        ExportMethods::<Port>::bound(&binding_of(&m)).unwrap(),
        20_000
    );
    // a second answer is the snapshot, whatever the live bound says now
    let t2 = ExportTicket::decode(call(&m, BEGIN_EXPORT, &begin).unwrap().as_slice()).unwrap();
    assert_eq!(t2.object_max, 20_000);
    // before any answer, a put has no bound to be judged against
    let (fresh, _) = methods(Port::new());
    assert_eq!(
        call(
            &fresh,
            PUT_EXPORT_OBJECT,
            &put_req(&xp::object_path(0), b"x")
        ),
        Err(err::ERR_FAILED_PREREQUISITE)
    );
}

/// The held binding of [`export`] in `m`.
fn binding_of(m: &ExportMethods<Port>) -> ExportBinding {
    m.exports.get(&export()).unwrap()
}

/// nv-stx5 Q1 / (e), (S4.18 T5-1b, the owner's ruling (e) of 22 November 2026) DENY: one object of the 4 MiB cap + 1
/// byte refuses the whole export at `BeginExport` (CP-005's real builder over the methods): `ERR_LIMIT_EXCEEDED`, zero
/// package objects written (not even the inline object beside it), no payload read, the export closed `Failed` with
/// that code (its lease released by CP-019's close), and a second export of the namespace admitted at once. Once with a
/// non-zero `object_max`, once with the 0 fallback. (The premise changed by design: the limit was one package
/// object's payload, `export_payload_max`; an object over that is now cut into parts, and the cap is 4 MiB.)
#[test]
fn s418_t51b_deny_4_mib_plus_1_writes_no_object() {
    for object_max in bounds() {
        let over = vec![0x5C; xp::OBJECT_PAYLOAD_MAX + 1];
        let mut port = one_page(
            vec![
                (row("photos", "a.txt", b"hello"), Vec::new()),
                (
                    pool_row("photos", "big", &over, PublicVersionKind::Null, 0x72),
                    over.clone(),
                ),
            ],
            0,
        );
        port.object_max = object_max;
        let (m, _) = methods(port);
        assert_eq!(cp005(&m), Err("ERR_LIMIT_EXCEEDED"), "{object_max}");
        assert_refused_failed_then_a_new_export_is_admitted(m);
    }
}

/// nv-stx5 Q1 / (e), (S4.18 T5-1b, the owner's ruling (f)) ALLOW: an object of exactly the 4 MiB cap (a pool payload
/// read once through the port by its generation) is exported in parts: the export completes, every stored container
/// is within the effective bound, the answers fit the session's `max_body` (so the object crossed over several
/// `ExportRead` answers), the manifest counts two objects, and the reassembled object is byte-equal. Once with a
/// non-zero `object_max` (128 KiB, the derivation at the widest B4), once with the 0 fallback (128 KiB too). (The
/// premise changed by design: the limit was one package object's payload; it is now the 4 MiB cap, cut into parts.
/// The owner's manifest-capacity ruling (d): this ALLOW runs at the 128 KiB bound; at the product's 16 KiB bound a
/// 4 MiB object's containers are over one manifest's capacity and the export is refused at `BeginExport`
/// (`s418_t51b_deny_a_4_mib_object_at_16_kib_over_the_manifest_capacity_writes_nothing`), whose ALLOW case is
/// `s418_t51b_allow_exactly_manifest_capacity_containers_at_16_kib`. The repository writer's half of the bound is
/// `exec::repository_write::tests::e2e`'s T5-1b case.)
#[test]
fn s418_t51b_allow_exactly_4_mib_at_the_128_kib_bound_completes_in_parts() {
    for object_max in [wide_object_max(), 0] {
        let effective = xp::effective_object_max(object_max);
        let at: Vec<u8> = (0..xp::OBJECT_PAYLOAD_MAX)
            .map(|i| (i % 241) as u8)
            .collect();
        let mut port = one_page(
            vec![
                (row("photos", "a.txt", b"hello"), Vec::new()),
                (
                    pool_row("photos", "big", &at, PublicVersionKind::Null, 0x71),
                    at.clone(),
                ),
            ],
            0,
        );
        port.object_max = object_max;
        let (m, cert) = methods(port);
        let (report, reads) = cp005_reads(&m);
        let report = report.unwrap_or_else(|e| {
            let stored = m.port.stored.lock().unwrap();
            panic!(
                "{object_max}: {e} after {reads} answers, closed {:?}, {} stored, header {}, manifest {}",
                m.port.closed.lock().unwrap(),
                stored.len(),
                stored.contains_key(&binding().bucket_key(xp::HEADER_PATH)),
                stored.contains_key(&binding().bucket_key(xp::MANIFEST_PATH)),
            )
        });
        let r = nv_stx_backup::wire::ExportReport::decode(report.as_slice()).unwrap();
        assert_eq!(r.objects, 2, "{object_max}");
        assert!(reads > 1, "{object_max}: {reads} answers");
        assert_eq!(*m.port.pool_reads.lock().unwrap(), [b"big".to_vec()]);
        let stored = m.port.stored.lock().unwrap().clone();
        assert!(
            stored.values().all(|v| v.len() <= effective),
            "{object_max}"
        );
        assert!(stored.len() > 4, "{object_max}: the object is in parts");
        let (manifest, objects) = stored_package(&m, &cert);
        assert_eq!(manifest.count, 2);
        assert_eq!(manifest.entries.len() + 2, stored.len());
        assert_eq!(objects[1].1, at, "{object_max}");
        assert!(matches!(
            m.port.closed.lock().unwrap().as_slice(),
            [ExportOutcome::Completed { objects: 2, .. }]
        ));
    }
}

/// nv-stx5 (d): a put that fails mid-export (the first object stored, the second's put refused by the store) ends the
/// export `Failed` with that code: CP-005 puts no header and no manifest, and nothing written is ever in a package.
/// Also a put over the ticket's bound (a builder that ignored it) ends the export `Failed`.
#[test]
fn s418_t51b_deny_a_mid_export_put_failure_ends_the_export_failed() {
    let mut port = Port::new();
    port.fail_put = Some((xp::object_path(1), md_unavailable()));
    let (m, _) = methods(port);
    assert_eq!(cp005(&m), Err("MD_AUTHORITY_UNAVAILABLE"));
    let stored = m.port.stored.lock().unwrap().clone();
    assert_eq!(stored.len(), 1, "only the first object");
    assert!(stored.keys().all(|k| k.ends_with(&xp::object_path(0))));
    assert_eq!(
        m.port.closed.lock().unwrap().clone(),
        [ExportOutcome::Failed {
            code: "MD_AUTHORITY_UNAVAILABLE".into()
        }]
    );
    assert!(m.exports.get(&export()).is_none());
    // over the snapshotted bound, judged by the kernel whatever CP-005 thought (a bound part 0 can carry: BeginExport
    // admits it)
    let mut port = one_page(Vec::new(), 0);
    port.object_max = 20_000;
    let (m, _) = methods(port);
    let begin = BeginExportRequest {
        export_id: export().as_bytes().to_vec(),
    }
    .encode_to_vec();
    call(&m, BEGIN_EXPORT, &begin).unwrap();
    assert_eq!(
        call(
            &m,
            PUT_EXPORT_OBJECT,
            &put_req(&xp::object_path(0), &[7; 20_001])
        ),
        Err(err::ERR_LIMIT_EXCEEDED)
    );
    assert!(m.port.stored.lock().unwrap().is_empty());
    assert_eq!(
        m.port.closed.lock().unwrap().clone(),
        [ExportOutcome::Failed {
            code: "ERR_LIMIT_EXCEEDED".into()
        }]
    );
}

fn md_unavailable() -> ErrorCode {
    nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE
}

/// nv-stx5 Q2: a versioned bucket's current version is exported with its S3 `versionId` (data only), the null-version
/// object as `null`, and the page's omitted delete marker is counted in the manifest (field 11), which the kernel's
/// close checks against its own sum (ALLOW: the right count completes).
#[test]
fn s418_t51b_versioned_current_version_is_exported_and_the_marker_counted() {
    let body = b"current version".to_vec();
    let v = pool_row("vers", "k", &body, PublicVersionKind::Versioned, 0x62);
    let port = one_page(
        vec![
            (v, body.clone()),
            (row("vers", "n", b"null one"), Vec::new()),
        ],
        1,
    );
    let (m, cert) = methods(port);
    cp005(&m).unwrap();
    let (manifest, objects) = stored_package(&m, &cert);
    assert_eq!(manifest.skipped_delete_markers, 1);
    assert_eq!(manifest.count, 2);
    let want =
        nv_stx_types::version::PublicVersionId::Versioned(nv_stx_types::version::VersionToken::of(
            nv_stx_types::id::InternalGenerationId::from_bytes([0x62; 16]).unwrap(),
        ))
        .to_string();
    assert_eq!(want.len(), 27);
    assert!(want.starts_with('1'));
    let ids: Vec<&str> = objects.iter().map(|(m, _)| m.version_id.as_str()).collect();
    assert_eq!(ids, [want.as_str(), "null"]);
    // the versionId parses back to the generation (one codec)
    let parsed: nv_stx_types::version::PublicVersionId = want.parse().unwrap();
    assert!(
        matches!(parsed, nv_stx_types::version::PublicVersionId::Versioned(t)
        if t.generation() == nv_stx_types::id::InternalGenerationId::from_bytes([0x62; 16]).unwrap())
    );
    assert_eq!(objects[0].1, body);
    assert!(matches!(
        m.port.closed.lock().unwrap().as_slice(),
        [ExportOutcome::Completed { objects: 2, .. }]
    ));
}

/// nv-stx5 follow-up (1), with a fake: a size pass that missed an object (the fake answers 0) and a page that meets it.
/// The page is refused `ERR_LIMIT_EXCEEDED` before any payload is read, the export is closed `Failed`, and CP-005 puts
/// no manifest (its later puts find the export closed).
#[test]
fn s418_t51b_deny_a_page_meeting_an_over_limit_object() {
    let over = vec![0x5C; xp::OBJECT_PAYLOAD_MAX + 1];
    let mut port = one_page(
        vec![(
            pool_row("photos", "big", &over, PublicVersionKind::Null, 0x72),
            over.clone(),
        )],
        0,
    );
    port.oversize_answer = Some(0);
    let (m, _) = methods(port);
    assert_eq!(cp005(&m), Err("ERR_LIMIT_EXCEEDED"));
    assert!(m.port.pool_reads.lock().unwrap().is_empty());
    let stored = m.port.stored.lock().unwrap().clone();
    assert!(!stored.contains_key(&binding().bucket_key(xp::MANIFEST_PATH)));
    assert!(stored.is_empty());
    assert_eq!(
        m.port.closed.lock().unwrap().clone(),
        [ExportOutcome::Failed {
            code: "ERR_LIMIT_EXCEEDED".into()
        }]
    );
}

/// nv-stx5 design (d): a lease fenced while a page's pool payloads were read: the page is `ERR_SNAPSHOT_EXPIRED` (never
/// a page of bytes read outside the snapshot), and CP-005 puts no object and no manifest.
#[test]
fn s418_t51b_deny_a_lease_fenced_after_the_pool_reads() {
    let body = b"pool bytes".to_vec();
    let port = one_page(
        vec![(
            pool_row("photos", "p", &body, PublicVersionKind::Null, 0x63),
            body.clone(),
        )],
        0,
    );
    port.fenced.store(true, std::sync::atomic::Ordering::SeqCst);
    let (m, _) = methods(port);
    assert_eq!(cp005(&m), Err("ERR_SNAPSHOT_EXPIRED"));
    assert_eq!(*m.port.pool_reads.lock().unwrap(), [b"p".to_vec()]);
    assert!(m.port.stored.lock().unwrap().is_empty());
}

/// nv-stx5 follow-up (2): a signed manifest whose `skipped_delete_markers` is not the sum the kernel answered over its
/// pages is refused at its put (`BAK_REPOSITORY_INTEGRITY`) and the export closed `Failed`.
#[test]
fn s418_t51b_deny_a_manifest_with_a_wrong_skipped_count() {
    let mut port = Port::new();
    port.pages[0].skipped_delete_markers = 2;
    // the test's CP-005 (`build`) writes field 11 as 0: not the pages' sum
    let (m, _) = methods(port);
    let b = build(&m);
    assert_eq!(
        ExportManifest::decode(b.body.as_slice())
            .unwrap()
            .skipped_delete_markers,
        0
    );
    assert_eq!(
        call(
            &m,
            PUT_EXPORT_OBJECT,
            &put_req(xp::MANIFEST_PATH, &b.manifest)
        ),
        Err(bak::BAK_REPOSITORY_INTEGRITY)
    );
    assert_eq!(
        m.port.closed.lock().unwrap().clone(),
        [ExportOutcome::Failed {
            code: "BAK_REPOSITORY_INTEGRITY".into()
        }]
    );
}

// ---- S4.18 T5-1b, T5-1d folded (the SEAM-24 owner's ruling of 22 November 2026 (a)-(f)) ----

/// The export bound of a product host (`ticket_object_max` of the engine's default B4, 16 KiB).
fn product_object_max() -> u32 {
    crate::exec::repository_write::ticket_object_max(
        nv_stx_object_io::pipeline::engine::DEFAULT_INLINE_MAX,
    )
}

/// The stored kind-11 container of `o`, written by the container codec directly (no body check), so only the kernel's
/// own checks decide.
fn raw_container(o: &ExportObject) -> Vec<u8> {
    use nv_stx_backup::container::{self as c, Container, ContainerHeader, ObjectKind};
    c::encode(
        &Container {
            header: ContainerHeader {
                kind: ObjectKind::ExportObject,
                flags: 0,
                tenant: ns().tenant,
                namespace: ns().namespace,
                subject: nv_stx_types::id::Id128::from_bytes(*export().as_bytes()).unwrap(),
                checkpoint_seq: 3,
                encryption_code: c::ENCRYPTION_NONE,
                required_caps: Vec::new(),
                ext: Vec::new(),
            },
            body: o.encode_to_vec(),
            trailer: None,
        },
        &xp::sha256,
    )
    .unwrap()
}

/// A CP-005 that puts what it is given: begin, read every page, then each of `containers` at `obj/0` up (raw), the
/// header, and a manifest listing exactly those containers (each entry as its body names its part, bucket `photos`)
/// with `count` and `payload`, signed by the kernel; answers the manifest's put.
fn close_with(
    m: &ExportMethods<Port>,
    containers: &[ExportObject],
    count: u64,
    payload: u64,
) -> Result<Vec<u8>, ErrorCode> {
    let begin = BeginExportRequest {
        export_id: export().as_bytes().to_vec(),
    };
    let t = ExportTicket::decode(
        call(m, BEGIN_EXPORT, &begin.encode_to_vec())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let mut cursor = Vec::new();
    loop {
        let read = ExportReadRequest {
            export_id: export().as_bytes().to_vec(),
            cursor: cursor.clone(),
            limit: 256,
        };
        let page = ExportPage::decode(
            call(m, EXPORT_READ, &read.encode_to_vec())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        if page.done {
            break;
        }
        cursor = page.next_cursor;
    }
    let mut entries = Vec::new();
    for (n, o) in containers.iter().enumerate() {
        let bytes = raw_container(o);
        let path = xp::object_path(n as u64);
        call(m, PUT_EXPORT_OBJECT, &put_req(&path, &bytes)).unwrap_or_else(|e| {
            panic!(
                "put {n} of {} bytes (part {}/{}): {e:?}",
                bytes.len(),
                o.part,
                o.parts
            )
        });
        entries.push(xp::ExportManifestEntry {
            path,
            sha256: xp::sha256(&bytes).to_vec(),
            size: bytes.len() as u64,
            bucket_name: "photos".into(),
            part: o.part,
            parts: o.parts,
        });
    }
    let scope = package_scope();
    let header = xp::encode_header(
        &scope,
        &ExportHeader {
            export_id: t.export_id.clone(),
            tenant: t.tenant.clone(),
            namespace: t.namespace.clone(),
            profile_id: t.profile_id.clone(),
            profile_version: t.profile_version,
            trust_class: t.trust_class,
            provenance: Some(ExportProvenance {
                checkpoint_id: t.checkpoint_id.clone(),
                seq: t.seq,
                barrier_ts: t.barrier_ts,
                snapshot_ts: t.snapshot_ts,
            }),
            scope: Some(ExportScope {
                buckets: vec!["photos".into()],
                versions: xp::VERSIONS_CURRENT,
            }),
            content_mode: xp::CONTENT_MODE_LOGICAL,
            export_encryption: xp::EXPORT_ENCRYPTION_NONE,
            writer: Some(ExportWriter {
                provider_release: vec![0x5A; 32],
                node: t.node.clone(),
            }),
        },
    )
    .unwrap();
    call(m, PUT_EXPORT_OBJECT, &put_req(xp::HEADER_PATH, &header)).unwrap();
    let body = ExportManifest {
        export_id: export().as_bytes().to_vec(),
        tenant: ns().tenant.as_bytes().to_vec(),
        namespace: ns().namespace.as_bytes().to_vec(),
        header_sha256: xp::sha256(&header).to_vec(),
        header_size: header.len() as u64,
        merkle_root: xp::merkle_root(&entries).unwrap().to_vec(),
        entries,
        count,
        payload_bytes: payload,
        buckets: vec!["photos".into()],
        skipped_delete_markers: 0,
    }
    .encode_to_vec();
    let sign = SignExportManifestRequest {
        export_id: export().as_bytes().to_vec(),
        manifest_body: body.clone(),
    };
    let a = SignManifestAnswer::decode(
        call(m, SIGN_EXPORT_MANIFEST, &sign.encode_to_vec())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    let manifest = xp::encode_manifest(
        &scope,
        body,
        nv_stx_backup::container::SignedTrailer {
            alg: u16::try_from(a.alg).unwrap(),
            signer_spki_sha256: a.signer_spki_sha256.clone().try_into().unwrap(),
            signature: a.signature,
        },
    )
    .unwrap();
    call(m, PUT_EXPORT_OBJECT, &put_req(xp::MANIFEST_PATH, &manifest))
}

/// A product-bound port over one page of pool objects `a` (40,000 bytes, three parts) and, when `with_b`, `b` (20,000
/// bytes, two parts); and the kernel's parts of each.
fn two_objects(with_b: bool) -> (Port, Vec<ExportObject>, Vec<ExportObject>) {
    let bound = xp::effective_object_max(product_object_max());
    let a: Vec<u8> = (0..40_000u32).map(|i| (i % 239) as u8).collect();
    let b = vec![0x3B; 20_000];
    let ra = pool_row("photos", "a", &a, PublicVersionKind::Null, 0x71);
    let rb = pool_row("photos", "b", &b, PublicVersionKind::Null, 0x72);
    let pa = package_parts(&ra, &a, bound).unwrap();
    let pb = package_parts(&rb, &b, bound).unwrap();
    assert_eq!((pa.len(), pb.len()), (3, 2));
    for p in pa.iter().chain(&pb) {
        let c = raw_container(p);
        assert!(
            c.len() <= bound,
            "container {} body {} frames {:?} part {}/{} meta {}",
            c.len(),
            p.encoded_len(),
            p.frames.iter().map(Vec::len).collect::<Vec<_>>(),
            p.part,
            p.parts,
            p.meta.is_some()
        );
    }
    let mut rows = vec![(ra, a)];
    if with_b {
        rows.push((rb, b));
    }
    let mut port = one_page(rows, 0);
    port.object_max = product_object_max();
    (port, pa, pb)
}

/// (b), (f) DENY at the kernel's close: the object's parts put missing, reordered, duplicated or interleaved with
/// another object's, meta on part 1, a part 0 without meta, a part-length sum that is not part 0's meta size, and a
/// manifest counting containers instead of objects are each `BAK_REPOSITORY_INTEGRITY` at the manifest's put, the
/// export closed `Failed`. PRESERVE: the same object put in order completes with one object.
#[test]
fn s418_t51d_deny_bad_parts_at_close_allow_the_chain_in_order() {
    let (_, a, b) = two_objects(true);
    // meta on part 1, its frames shortened so the container stays within the bound (only the part rule decides)
    let mut meta_on_1 = a[1].clone();
    meta_on_1.meta.clone_from(&a[0].meta);
    meta_on_1.frames = vec![a[1].frames.concat()[..1_000].to_vec()];
    let mut no_meta = a[0].clone();
    no_meta.meta = None;
    let mut short = a[2].clone();
    short.frames.last_mut().unwrap().pop();
    let one = |c: Vec<ExportObject>| (false, c, 1u64, 40_000u64);
    let cases = [
        one(vec![a[0].clone(), a[2].clone()]),
        one(vec![a[0].clone(), a[2].clone(), a[1].clone()]),
        one(vec![a[0].clone(), a[1].clone(), a[1].clone(), a[2].clone()]),
        one(vec![a[0].clone(), meta_on_1, a[2].clone()]),
        one(vec![no_meta, a[1].clone(), a[2].clone()]),
        one(vec![a[0].clone(), a[1].clone(), short]),
        // the manifest's count names the containers
        (false, a.clone(), 3, 40_000),
        // interleaved: b's part 0 between a's parts
        (
            true,
            vec![
                a[0].clone(),
                b[0].clone(),
                a[1].clone(),
                a[2].clone(),
                b[1].clone(),
            ],
            2,
            60_000,
        ),
    ];
    for (n, (with_b, containers, count, payload)) in cases.into_iter().enumerate() {
        let (port, _, _) = two_objects(with_b);
        let (m, _) = methods(port);
        assert_eq!(
            close_with(&m, &containers, count, payload),
            Err(bak::BAK_REPOSITORY_INTEGRITY),
            "case {n}"
        );
        assert_eq!(
            m.port.closed.lock().unwrap().clone(),
            [ExportOutcome::Failed {
                code: "BAK_REPOSITORY_INTEGRITY".into()
            }],
            "case {n}"
        );
    }
    // PRESERVE: in order, the right counts
    let (port, _, _) = two_objects(false);
    let (m, cert) = methods(port);
    close_with(&m, &a, 1, 40_000).unwrap();
    assert!(matches!(
        m.port.closed.lock().unwrap().as_slice(),
        [ExportOutcome::Completed {
            objects: 1,
            bytes: 40_000,
            ..
        }]
    ));
    let (manifest, objects) = stored_package(&m, &cert);
    assert_eq!((manifest.count, manifest.entries.len()), (1, 3));
    assert_eq!(objects[0].1.len(), 40_000);
}

/// (f) ALLOW: a T5-1-shape package (whole objects, no `part`/`parts` in any body or entry) still closes at the kernel
/// and imports through the chain byte-equal.
#[test]
fn s418_t51d_allow_a_t51_shape_package_closes_and_imports() {
    let (m, cert) = methods(Port::new());
    let b = build(&m);
    let body = ExportManifest::decode(b.body.as_slice()).unwrap();
    assert!(body.entries.iter().all(|e| (e.part, e.parts) == (0, 0)));
    assert!(b.objects.iter().all(|o| (o.part, o.parts) == (0, 0)));
    call(
        &m,
        PUT_EXPORT_OBJECT,
        &put_req(xp::MANIFEST_PATH, &b.manifest),
    )
    .unwrap();
    assert!(matches!(
        m.port.closed.lock().unwrap().as_slice(),
        [ExportOutcome::Completed { objects: 2, .. }]
    ));
    let (manifest, objects) = stored_package(&m, &cert);
    assert_eq!(manifest.count, 2);
    let payloads: Vec<&[u8]> = objects.iter().map(|(_, p)| p.as_slice()).collect();
    assert_eq!(
        payloads,
        [b"hello".as_slice(), &vec![0xA5; xp::FRAME_MAX + 9][..]]
    );
}

/// Review H1 regression (f): on a product host (B4 16 KiB, the bound `min(960 KiB, B4)`), objects of 3.8 to 16 KiB
/// (inline ones, which a single container of the worst-case meta could not hold: `export_payload_max` is about 3.8 KB
/// there, and a 16 KiB pool object) export through CP-005's real builder in one or two containers each, every
/// container within the bound, and round-trip byte-equal.
#[test]
fn s418_t51b_regression_product_b4_objects_of_3_8_to_16_kib_export() {
    let bound = xp::effective_object_max(product_object_max());
    assert_eq!(bound, 16 * 1024);
    let p1 = vec![0x41; 3_900];
    // the H1 premise: one container of the worst-case meta holds less than this object
    assert!(export_payload_max(bound) < p1.len());
    let p2 = vec![0x42; 16_000];
    let p3: Vec<u8> = (0..16_384u32).map(|i| (i % 233) as u8).collect();
    let mut port = one_page(
        vec![
            (row("photos", "i1", &p1), Vec::new()),
            (row("photos", "i2", &p2), Vec::new()),
            (
                pool_row("photos", "p3", &p3, PublicVersionKind::Null, 0x73),
                p3.clone(),
            ),
        ],
        0,
    );
    port.object_max = product_object_max();
    let (m, cert) = methods(port);
    cp005(&m).unwrap();
    let stored = m.port.stored.lock().unwrap().clone();
    assert!(stored.values().all(|v| v.len() <= bound));
    let (manifest, objects) = stored_package(&m, &cert);
    assert_eq!(manifest.count, 3);
    let spans: Vec<u32> = manifest
        .entries
        .iter()
        .filter(|e| e.part == 0)
        .map(|e| e.parts.max(1))
        .collect();
    assert_eq!(spans.len(), 3);
    assert!(spans.iter().all(|n| (1..=2).contains(n)), "{spans:?}");
    let payloads: Vec<&Vec<u8>> = objects.iter().map(|(_, p)| p).collect();
    assert_eq!(payloads, [&p1, &p2, &p3]);
    assert!(matches!(
        m.port.closed.lock().unwrap().as_slice(),
        [ExportOutcome::Completed { objects: 3, .. }]
    ));
}

/// (d) DENY: a bound part 0 of the worst-case meta cannot carry one payload byte under refuses the export at
/// `BeginExport` (`ERR_LIMIT_EXCEEDED`, naming the bound), nothing written, the export `Failed`; ALLOW one byte more.
#[test]
fn s418_t51d_deny_a_bound_part_0_cannot_carry() {
    let floor = xp::worst_part0_len(1);
    for (object_max, refused) in [(floor - 1, true), (floor, false)] {
        let mut port = one_page(vec![(row("photos", "a.txt", b"hello"), Vec::new())], 0);
        port.object_max = u32::try_from(object_max).unwrap();
        let (m, _) = methods(port);
        let r = cp005(&m);
        if refused {
            assert_eq!(r, Err("ERR_LIMIT_EXCEEDED"));
            assert!(m.port.stored.lock().unwrap().is_empty());
            assert_eq!(
                m.port.closed.lock().unwrap().clone(),
                [ExportOutcome::Failed {
                    code: "ERR_LIMIT_EXCEEDED".into()
                }]
            );
        } else {
            r.unwrap();
        }
    }
}

/// The owner's manifest-capacity ruling (c), (d) DENY at the product's 16 KiB bound: a 4 MiB object's containers
/// (about 260) are over one manifest's capacity (`export::manifest_capacity`, 114 there), so `BeginExport` refuses
/// the export `ERR_LIMIT_EXCEEDED` before anything is written: no package object, no payload read, the export closed
/// `Failed` with that code (its lease released by CP-019's close), and a second export of the namespace admitted at
/// once. The oracle for the count is the kernel's own cut of the object.
#[test]
fn s418_t51b_deny_a_4_mib_object_at_16_kib_over_the_manifest_capacity_writes_nothing() {
    let at = vec![0x5D; xp::OBJECT_PAYLOAD_MAX];
    let row = pool_row("photos", "big", &at, PublicVersionKind::Null, 0x71);
    let bound = xp::effective_object_max(product_object_max());
    let parts = package_parts(&row, &at, bound).unwrap().len();
    assert!(parts > xp::manifest_capacity(bound), "{parts} parts");
    let mut port = one_page(vec![(row, at)], 0);
    port.object_max = product_object_max();
    let (m, _) = methods(port);
    assert_eq!(cp005(&m), Err("ERR_LIMIT_EXCEEDED"));
    assert_refused_failed_then_a_new_export_is_admitted(m);
}

/// The effects of a size refusal (nv-stx5's SEAM-24 ruling, 22 November 2026: the over-4 MiB size pass and the
/// manifest-capacity precheck alike): nothing stored, no payload read, the export closed `Failed` with
/// `ERR_LIMIT_EXCEEDED` (once) and forgotten, the ExportRecord `Failed` with that code (CP-019's close moves it and
/// releases its lease: `backup_export_tests::t51b_a_size_refusal_closes_failed_releases_the_lease_and_a_new_export_is_
/// admitted`). Then an immediate second export of the namespace (a new ExportRecord `Open`, the namespace now within
/// the bounds) is admitted at `BeginExport`.
fn assert_refused_failed_then_a_new_export_is_admitted(mut m: ExportMethods<Port>) {
    assert!(
        m.port.stored.lock().unwrap().is_empty(),
        "a package object was written"
    );
    assert!(
        m.port.pool_reads.lock().unwrap().is_empty(),
        "a payload was read"
    );
    assert_eq!(
        m.port.closed.lock().unwrap().clone(),
        [ExportOutcome::Failed {
            code: "ERR_LIMIT_EXCEEDED".into()
        }]
    );
    let failed = m.port.record.lock().unwrap().clone().unwrap();
    assert_eq!(
        (failed.state, failed.code.as_str()),
        (ExportState::Failed as i32, "ERR_LIMIT_EXCEEDED")
    );
    assert!(
        m.exports.get(&export()).is_none(),
        "a refused export is forgotten"
    );
    // ALLOW: a second export of the namespace, opened at once
    let second = ExportId::from_bytes([0x85; 16]).unwrap();
    m.port.pages = vec![ExportPageRows {
        snapshot_ts: SNAPSHOT_TS,
        objects: vec![row("photos", "a.txt", b"hello")],
        next: None,
        skipped_delete_markers: 0,
    }];
    *m.port.record.lock().unwrap() = Some(ExportRecord {
        export_id: second.as_bytes().to_vec(),
        state: ExportState::Open as i32,
        code: String::new(),
        ..failed
    });
    m.exports.insert(second, binding());
    let begin = BeginExportRequest {
        export_id: second.as_bytes().to_vec(),
    };
    let t = ExportTicket::decode(
        call(&m, BEGIN_EXPORT, &begin.encode_to_vec())
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    assert_eq!(t.export_id, second.as_bytes().to_vec());
    assert_eq!(
        m.port.closed.lock().unwrap().len(),
        1,
        "the second export is not refused"
    );
}

/// A product-bound port over one page of `inline` one-container inline objects and one 40,000-byte pool object
/// (three containers at 16 KiB), all in bucket `photos`; and its container count by the kernel's own cut.
fn capacity_port(inline: usize) -> (Port, usize) {
    let bound = xp::effective_object_max(product_object_max());
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 229) as u8).collect();
    let pool = pool_row("photos", "big", &big, PublicVersionKind::Null, 0x74);
    let mut rows: Vec<(ExportedObject, Vec<u8>)> = (0..inline)
        .map(|i| (row("photos", &format!("k{i:04}"), b"tiny"), Vec::new()))
        .collect();
    let containers = inline + package_parts(&pool, &big, bound).unwrap().len();
    rows.push((pool, big));
    let mut port = one_page(rows, 0);
    port.object_max = product_object_max();
    (port, containers)
}

/// The owner's manifest-capacity ruling (c) DENY at the product's 16 KiB bound: an export of exactly capacity + 1
/// containers (one-container inline objects and a three-part pool object, one bucket) is refused at `BeginExport`
/// `ERR_LIMIT_EXCEEDED`: 0 objects written, no payload read, the export closed `Failed` with that code (its lease
/// released by CP-019's close), and a second export of the namespace admitted at once.
#[test]
fn s418_t51b_deny_manifest_capacity_plus_1_containers_at_16_kib() {
    let cap = xp::manifest_capacity(xp::effective_object_max(product_object_max()));
    let (port, containers) = capacity_port(cap + 1 - 3);
    assert_eq!(containers, cap + 1);
    let (m, _) = methods(port);
    assert_eq!(cp005(&m), Err("ERR_LIMIT_EXCEEDED"));
    assert_refused_failed_then_a_new_export_is_admitted(m);
}

/// The owner's manifest-capacity ruling (c), (d) ALLOW at the product's 16 KiB bound: an export of exactly capacity
/// containers exports, its manifest fits the bound, the kernel closes it `Completed`, and the stored package verifies
/// and imports byte-equal through the chain.
#[test]
fn s418_t51b_allow_exactly_manifest_capacity_containers_at_16_kib() {
    let bound = xp::effective_object_max(product_object_max());
    let cap = xp::manifest_capacity(bound);
    let (port, containers) = capacity_port(cap - 3);
    assert_eq!(containers, cap);
    let (m, cert) = methods(port);
    cp005(&m).unwrap();
    let stored = m.port.stored.lock().unwrap().clone();
    assert_eq!(
        stored.len(),
        cap + 2,
        "every container, the header and the manifest"
    );
    assert!(stored.values().all(|v| v.len() <= bound));
    let (manifest, objects) = stored_package(&m, &cert);
    assert_eq!(manifest.entries.len(), cap);
    assert_eq!(manifest.count as usize, cap - 2);
    assert_eq!(objects.last().unwrap().1.len(), 40_000);
    assert!(objects[..cap - 3].iter().all(|(_, p)| p == b"tiny"));
    assert!(matches!(
        m.port.closed.lock().unwrap().as_slice(),
        [ExportOutcome::Completed { .. }]
    ));
}

/// The owner's manifest-capacity ruling (e), the late-failure guard kept: a manifest whose put fails (the store refuses
/// it) ends the export `Failed` with that code, and no manifest is stored.
#[test]
fn s418_t51b_deny_a_manifest_put_failure_ends_the_export_failed() {
    let mut port = Port::new();
    port.fail_put = Some((xp::MANIFEST_PATH.to_owned(), md_unavailable()));
    let (m, _) = methods(port);
    assert_eq!(cp005(&m), Err("MD_AUTHORITY_UNAVAILABLE"));
    assert!(
        !m.port
            .stored
            .lock()
            .unwrap()
            .contains_key(&binding().bucket_key(xp::MANIFEST_PATH))
    );
    assert_eq!(
        m.port.closed.lock().unwrap().clone(),
        [ExportOutcome::Failed {
            code: "MD_AUTHORITY_UNAVAILABLE".into()
        }]
    );
    assert!(m.exports.get(&export()).is_none());
}
