//! The export builder against a scripted `nv-stx.recovery.v1` host (the [`RecoveryCalls`] seam; the real socket path is
//! storage's `recovery_host` export end-to-end test over CP-005's `serve_one`).
//! - ALLOW: a two-object, two-bucket export over two pages: the exact request sequence (Begin, Read, Put obj/0, Read,
//!   Put obj/1, Put export, Sign, Put manifest), a package whose stored manifest and header verify with
//!   `export::verify_package` under the scripted signer's key, objects that decode byte-equal to what the host gave, and
//!   a report naming the manifest digest, the count and the payload bytes.
//! - DENY: a refused BeginExport, ExportRead or SignExportManifest, or a put with no answer, answers the DISPATCH with
//!   that code and puts no manifest; a ticket naming another export or a page that does not move its cursor is
//!   malformed; a non-`Export` method goes to the checkpoint builder.
//! - CT-BAK-29 (codec half): no stored body holds the host's record or envelope marker bytes.
//! - S4.18 T5-1b: the manifest carries the pages' summed `skipped_delete_markers` (field 11); the kernel's
//!   `ERR_LIMIT_EXCEEDED` at `BeginExport` puts nothing, and a page refused for an over-limit object or a fenced
//!   snapshot puts no manifest.
//! - S4.18 T5-1b (T5-1d folded): the kernel's parts of one object, over two pages, are each their own container and
//!   manifest entry, the manifest counts objects, and an importer's chain reassembles the object; parts out of chain,
//!   or pages that end inside an object, are malformed with no manifest.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::export::{ExportMetaPair, ExportObjectMeta, TRUST_CLASS_TRUSTED_INFRASTRUCTURE};
use nv_stx_backup::verify::P256_SPKI_PREFIX;

use super::*;

const XP: [u8; 16] = [0x84; 16];
const TENANT: [u8; 16] = [0x7E; 16];
const NS: [u8; 16] = [0x5E; 16];
const CK: [u8; 16] = [0xC4; 16];
const NODE: [u8; 16] = [0x4E; 16];
const RELEASE: [u8; 32] = [0x5A; 32];
/// A record or envelope marker a confused host might leak: never in a stored body (CT-BAK-29).
const MARKER: &[u8] = b"NVSTXREC-envelope-marker";

fn ticket() -> ExportTicket {
    ExportTicket {
        export_id: XP.to_vec(),
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        checkpoint_id: CK.to_vec(),
        seq: 3,
        barrier_ts: 100,
        snapshot_ts: 200,
        profile_id: vec![0x0D; 16],
        profile_version: 1,
        trust_class: TRUST_CLASS_TRUSTED_INFRASTRUCTURE,
        expires_at_tso_ms: 9_000_000,
        node: NODE.to_vec(),
        // a host before T5-1b: the fallback bound
        object_max: 0,
    }
}

fn object(bucket: &str, key: &str, payload: &[u8]) -> ExportObject {
    ExportObject {
        meta: Some(ExportObjectMeta {
            bucket_name: bucket.into(),
            key: key.as_bytes().to_vec(),
            version_id: "null".into(),
            size: u64::try_from(payload.len()).unwrap(),
            sha256: export::sha256(payload).to_vec(),
            content_type: "text/plain".into(),
            user_metadata: vec![ExportMetaPair {
                name: "colour".into(),
                value: "blue".into(),
            }],
            ..ExportObjectMeta::default()
        }),
        frames: export::frames_of(payload),
        part: 0,
        parts: 0,
    }
}

/// Two pages: `photos/a` then `logs/b`.
fn pages() -> Vec<ExportPage> {
    vec![
        ExportPage {
            objects: vec![object("photos", "a.txt", b"hello")],
            next_cursor: b"c1".to_vec(),
            done: false,
            skipped_delete_markers: 0,
        },
        ExportPage {
            objects: vec![object("logs", "b.txt", b"world!")],
            next_cursor: Vec::new(),
            done: true,
            skipped_delete_markers: 0,
        },
    ]
}

#[derive(Clone)]
enum Fault {
    /// A `RESPONSE` with this status.
    Status(&'static str),
    /// No `RESPONSE`.
    NoAnswer(RequestError),
}

/// A scripted host: answers as storage's export methods do, records every call, stores every put, and signs the manifest
/// with its own ES256 key (standing in for storage's service leaf) over the export domain-tagged input.
struct Host {
    ticket: ExportTicket,
    pages: Vec<ExportPage>,
    fault: Option<(u16, usize, Fault)>,
    calls: RefCell<Vec<(u16, Vec<u8>)>>,
    stored: RefCell<Vec<(String, Vec<u8>)>>,
    leaf: EcdsaKeyPair,
}

impl Host {
    fn new() -> Self {
        Self {
            ticket: ticket(),
            pages: pages(),
            fault: None,
            calls: RefCell::default(),
            stored: RefCell::default(),
            leaf: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
        }
    }
    fn leaf_spki(&self) -> Vec<u8> {
        [P256_SPKI_PREFIX.as_slice(), self.leaf.public_key().as_ref()].concat()
    }
    fn failing(mut self, method: u16, nth: usize, f: Fault) -> Self {
        self.fault = Some((method, nth, f));
        self
    }
    fn methods(&self) -> Vec<u16> {
        self.calls.borrow().iter().map(|(m, _)| *m).collect()
    }
    fn stored(&self, path: &str) -> Option<Vec<u8>> {
        self.stored
            .borrow()
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, b)| b.clone())
    }
    fn paths(&self) -> Vec<String> {
        self.stored
            .borrow()
            .iter()
            .map(|(p, _)| p.clone())
            .collect()
    }
}

impl RecoveryCalls for Host {
    fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError> {
        let nth = self.methods().iter().filter(|m| **m == method).count();
        self.calls.borrow_mut().push((method, body.to_vec()));
        if let Some((m, n, f)) = &self.fault
            && *m == method
            && *n == nth
        {
            return match f {
                Fault::Status(code) => Ok(Reply {
                    status: (*code).to_owned(),
                    body: Vec::new(),
                }),
                Fault::NoAnswer(e) => Err(e.clone()),
            };
        }
        let ok = |body: Vec<u8>| {
            Ok(Reply {
                status: String::new(),
                body,
            })
        };
        match method {
            BEGIN_EXPORT => {
                let r = BeginExportRequest::decode(body).unwrap();
                assert_eq!(r.export_id, XP.to_vec());
                ok(self.ticket.encode_to_vec())
            }
            EXPORT_READ => {
                let r = ExportReadRequest::decode(body).unwrap();
                assert_eq!(r.export_id, XP.to_vec());
                // the cursor is the previous page's
                let want: &[u8] = if nth == 0 { b"" } else { b"c1" };
                assert_eq!(r.cursor, want);
                ok(self.pages[nth].encode_to_vec())
            }
            PUT_EXPORT_OBJECT => {
                let r = PutExportObjectRequest::decode(body).unwrap();
                assert_eq!(r.export_id, XP.to_vec());
                assert_eq!(r.sha256, export::sha256(&r.bytes).to_vec());
                let size = r.bytes.len() as u64;
                self.stored.borrow_mut().push((r.path.clone(), r.bytes));
                ok(ExportPut {
                    path: r.path,
                    size,
                    sha256: r.sha256,
                    etag: "\"e\"".into(),
                }
                .encode_to_vec())
            }
            SIGN_EXPORT_MANIFEST => {
                let r = SignExportManifestRequest::decode(body).unwrap();
                assert_eq!(r.export_id, XP.to_vec());
                let input = export::manifest_signing_input(&export::sha256(&r.manifest_body));
                let sig = self.leaf.sign(&SystemRandom::new(), &input).unwrap();
                ok(SignManifestAnswer {
                    alg: u32::from(SIG_ALG_ECDSA_P256_SHA256),
                    signer_spki_sha256: export::sha256(&self.leaf_spki()).to_vec(),
                    signature: sig.as_ref().to_vec(),
                    chain: vec![b"leaf DER".to_vec(), b"CA DER".to_vec()],
                }
                .encode_to_vec())
            }
            m => panic!("unexpected host method {m:#06x}"),
        }
    }
}

fn request() -> Vec<u8> {
    ExportRequest {
        export_id: XP.to_vec(),
        operation_id: vec![0x52; 16],
    }
    .encode_to_vec()
}

fn run(host: &Host) -> HandlerResult {
    build(&request(), RELEASE, host)
}

/// ALLOW: the exact request sequence, a package that verifies under the signer's key, objects byte-equal, the report.
#[test]
fn allow_a_two_bucket_export_verifies_and_its_objects_round_trip() {
    let host = Host::new();
    let answer = run(&host).unwrap();
    assert_eq!(
        host.methods(),
        vec![
            BEGIN_EXPORT,
            EXPORT_READ,
            PUT_EXPORT_OBJECT,
            EXPORT_READ,
            PUT_EXPORT_OBJECT,
            PUT_EXPORT_OBJECT,
            SIGN_EXPORT_MANIFEST,
            PUT_EXPORT_OBJECT,
        ]
    );
    assert_eq!(
        host.paths(),
        vec![
            export::object_path(0),
            export::object_path(1),
            export::HEADER_PATH.to_owned(),
            export::MANIFEST_PATH.to_owned(),
        ]
    );
    let manifest = host.stored(export::MANIFEST_PATH).unwrap();
    let header = host.stored(export::HEADER_PATH).unwrap();
    let v = export::verify_package(&manifest, &header, &host.leaf_spki()).unwrap();
    assert_eq!(v.manifest.count, 2);
    assert_eq!(v.manifest.payload_bytes, 11);
    assert_eq!(
        v.manifest.buckets,
        vec!["logs".to_owned(), "photos".to_owned()]
    );
    assert_eq!(*v.header.export_id.as_bytes(), XP);
    assert_eq!(v.header.checkpoint_id, CK);
    assert_eq!(
        (v.header.seq, v.header.barrier_ts, v.header.snapshot_ts),
        (3, 100, 200)
    );
    assert_eq!(v.header.trust_class, TRUST_CLASS_TRUSTED_INFRASTRUCTURE);
    let h = &v.header.header;
    assert_eq!(
        h.writer.as_ref().unwrap().provider_release,
        RELEASE.to_vec()
    );
    assert_eq!(h.writer.as_ref().unwrap().node, NODE.to_vec());
    assert_eq!(
        h.scope.as_ref().unwrap().buckets,
        vec!["logs".to_owned(), "photos".to_owned()]
    );
    assert_eq!(h.export_encryption, EXPORT_ENCRYPTION_NONE);
    // every object is the listed one and decodes byte-equal to what the host gave
    let given = [
        object("photos", "a.txt", b"hello"),
        object("logs", "b.txt", b"world!"),
    ];
    for (n, want) in given.iter().enumerate() {
        let path = export::object_path(n as u64);
        let stored = host.stored(&path).unwrap();
        export::check_listed(&v.manifest, &path, &stored).unwrap();
        assert_eq!(
            v.manifest.entries[n].bucket_name,
            want.meta.as_ref().unwrap().bucket_name
        );
        assert_eq!(&export::decode_object(&stored).unwrap(), want);
    }
    let r = ExportReport::decode(answer.as_slice()).unwrap();
    assert_eq!(r.export_id, XP.to_vec());
    assert_eq!(r.manifest_digest, v.manifest.digest.to_vec());
    assert_eq!((r.objects, r.bytes), (2, 11));
}

/// DENY: a refusal or a lost answer at each step answers the DISPATCH with that code and stores no manifest.
#[test]
fn deny_a_refused_step_answers_its_code_and_puts_no_manifest() {
    let cases = [
        (
            BEGIN_EXPORT,
            0,
            Fault::Status("ERR_CONCEALED_NOT_FOUND"),
            "ERR_CONCEALED_NOT_FOUND",
        ),
        (
            EXPORT_READ,
            0,
            Fault::Status("MD_LEASE_FENCED"),
            "MD_LEASE_FENCED",
        ),
        (
            EXPORT_READ,
            1,
            Fault::Status("ERR_FEATURE_PLANNED"),
            "ERR_FEATURE_PLANNED",
        ),
        (
            PUT_EXPORT_OBJECT,
            1,
            Fault::Status("BAK_REPOSITORY_INTEGRITY"),
            "BAK_REPOSITORY_INTEGRITY",
        ),
        (
            SIGN_EXPORT_MANIFEST,
            0,
            Fault::Status("ERR_REVISION_CONFLICT"),
            "ERR_REVISION_CONFLICT",
        ),
        (
            SIGN_EXPORT_MANIFEST,
            0,
            Fault::NoAnswer(RequestError::Timeout),
            "ERR_DEADLINE_EXCEEDED",
        ),
        (
            PUT_EXPORT_OBJECT,
            2,
            Fault::NoAnswer(RequestError::SessionEnded),
            "ERR_DEPENDENCY_UNAVAILABLE",
        ),
        (
            BEGIN_EXPORT,
            0,
            Fault::Status("NOT_A_REGISTERED_CODE"),
            "ERR_INTERNAL",
        ),
    ];
    for (method, nth, fault, want) in cases {
        let host = Host::new().failing(method, nth, fault);
        assert_eq!(run(&host), Err(want), "{method:#06x}/{nth}");
        assert!(
            host.stored(export::MANIFEST_PATH).is_none(),
            "{method:#06x}: a manifest was put"
        );
        // a step before the signature never reaches it
        if method != SIGN_EXPORT_MANIFEST {
            assert!(
                !host.methods().contains(&SIGN_EXPORT_MANIFEST),
                "{method:#06x}/{nth}"
            );
        }
    }
}

/// DENY: a ticket naming another export, a ticket with no node, a page that does not move its cursor, a malformed
/// request: malformed, nothing put.
#[test]
fn deny_a_ticket_of_another_export_or_a_stuck_cursor_is_malformed() {
    let mut other = Host::new();
    other.ticket.export_id = vec![0x85; 16];
    assert_eq!(run(&other), Err("ERR_MALFORMED_MESSAGE"));
    assert!(other.paths().is_empty());
    let mut nodeless = Host::new();
    nodeless.ticket.node.clear();
    assert_eq!(run(&nodeless), Err("ERR_MALFORMED_MESSAGE"));
    let mut stuck = Host::new();
    stuck.pages[0].next_cursor.clear();
    assert_eq!(run(&stuck), Err("ERR_MALFORMED_MESSAGE"));
    assert!(stuck.stored(export::MANIFEST_PATH).is_none());
    let host = Host::new();
    assert_eq!(
        build(b"\xff\xff", RELEASE, &host),
        Err("ERR_MALFORMED_MESSAGE")
    );
    let zero = ExportRequest {
        export_id: vec![0; 16],
        operation_id: Vec::new(),
    };
    assert_eq!(
        build(&zero.encode_to_vec(), RELEASE, &host),
        Err("ERR_MALFORMED_MESSAGE")
    );
    assert!(host.methods().is_empty());
}

/// DENY: an object over the ticket's bound is refused before its put, never truncated, and no manifest follows.
#[test]
fn deny_an_object_over_the_bound_is_refused_before_its_put() {
    let mut host = Host::new();
    host.ticket.object_max = 4096;
    host.pages[1].objects = vec![object("logs", "big", &vec![0xA5; 8 * 1024])];
    assert_eq!(run(&host), Err("ERR_LIMIT_EXCEEDED"));
    assert_eq!(host.paths(), vec![export::object_path(0)]);
}

/// S4.18 T5-1b (the SEAM-24 owner's ruling (b)): the one effective bound. The fallback for a ticket naming none is
/// exactly the checkpoint builder's `part_bound(INLINE_MAX_DEFAULT)`; a non-zero `object_max` is the bound itself.
/// ALLOW: a stored object of exactly the bound is put; DENY: one byte over is refused before its put, with no manifest.
/// Once with a non-zero `object_max`, once with the 0 fallback.
#[test]
fn t51b_the_builder_holds_every_put_to_the_tickets_effective_bound() {
    use crate::builder::{INLINE_MAX_DEFAULT, part_bound};
    assert_eq!(export::OBJECT_MAX_FALLBACK, part_bound(INLINE_MAX_DEFAULT));
    assert_eq!(
        export::effective_object_max(0),
        part_bound(INLINE_MAX_DEFAULT)
    );
    assert_eq!(export::effective_object_max(20_000), 20_000);
    let scope = PackageScope {
        tenant: TenantId::from_bytes(TENANT).unwrap(),
        namespace: NamespaceId::from_bytes(NS).unwrap(),
        export_id: ExportId::from_bytes(XP).unwrap(),
        seq: 3,
    };
    for object_max in [20_000u32, 0] {
        let bound = export::effective_object_max(object_max);
        // the largest payload whose stored container fits the bound (and one more byte does not)
        let stored = |p: usize| {
            export::encode_object(&scope, &object("logs", "big", &vec![0xA5; p]))
                .unwrap()
                .len()
        };
        let mut at = bound;
        while stored(at) > bound {
            at -= 1;
        }
        assert!(stored(at + 1) > bound);
        let exact = object("logs", "big", &vec![0xA5; at]);
        let mut host = Host::new();
        host.ticket.object_max = object_max;
        host.pages[1].objects = vec![exact];
        run(&host).unwrap();
        assert!(host.stored(export::MANIFEST_PATH).is_some(), "{object_max}");
        let mut host = Host::new();
        host.ticket.object_max = object_max;
        host.pages[1].objects = vec![object("logs", "big", &vec![0xA5; at + 1])];
        assert_eq!(run(&host), Err("ERR_LIMIT_EXCEEDED"), "{object_max}");
        assert_eq!(host.paths(), vec![export::object_path(0)], "{object_max}");
    }
}

/// CT-BAK-29 (codec half): with a host whose object metadata carries no record bytes, no stored body holds a record or
/// envelope marker; the stored objects are logical containers of kinds 10-12 only.
#[test]
fn ct_bak_29_stored_bodies_hold_no_record_or_envelope_bytes() {
    let host = Host::new();
    run(&host).unwrap();
    for (path, bytes) in host.stored.borrow().iter() {
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER),
            "{path} holds the marker"
        );
        let c = nv_stx_backup::container::decode(bytes, &export::sha256).unwrap();
        assert!(matches!(
            c.header.kind,
            nv_stx_backup::container::ObjectKind::ExportHeader
                | nv_stx_backup::container::ObjectKind::ExportObject
                | nv_stx_backup::container::ObjectKind::ExportManifest
        ));
        assert_eq!(
            c.header.encryption_code,
            nv_stx_backup::container::ENCRYPTION_NONE
        );
        assert!(c.header.ext.is_empty());
    }
}

/// Another method goes to the checkpoint builder (which answers a non-`BuildCheckpoint` method with
/// `NO_METHOD_STATUS`), never the export builder.
#[test]
fn another_method_is_not_the_export_builders() {
    let host = Host::new();
    assert!(dispatch_export(EXPORT + 0x40, &request(), RELEASE, &host).is_none());
    assert!(host.methods().is_empty());
    assert!(dispatch_export(EXPORT, &request(), RELEASE, &host).is_some());
}

/// S4.18 T5-1b ALLOW: the manifest's field 11 is the sum of the pages' omitted delete markers, and the package verifies.
#[test]
fn t51b_allow_the_manifest_carries_the_pages_skipped_delete_markers() {
    let mut host = Host::new();
    host.pages[0].skipped_delete_markers = 1;
    host.pages[1].skipped_delete_markers = 2;
    run(&host).unwrap();
    let manifest = host.stored(export::MANIFEST_PATH).unwrap();
    let header = host.stored(export::HEADER_PATH).unwrap();
    let v = export::verify_package(&manifest, &header, &host.leaf_spki()).unwrap();
    assert_eq!(v.manifest.count, 2);
    let c = nv_stx_backup::container::decode(&manifest, &export::sha256).unwrap();
    let m = export::ExportManifest::decode(c.body.as_slice()).unwrap();
    assert_eq!(m.skipped_delete_markers, 3);
}

/// S4.18 T5-1b DENY (nv-stx5 Q1 (a), follow-up (1)): the kernel's over-limit refusal at `BeginExport` puts nothing at
/// all; a page refused for an over-limit object, or for a snapshot fenced between pages, after an object was put,
/// abandons the export with that code and no manifest (never a partial package).
#[test]
fn t51b_deny_an_over_limit_or_fenced_export_puts_no_manifest() {
    let host = Host::new().failing(BEGIN_EXPORT, 0, Fault::Status("ERR_LIMIT_EXCEEDED"));
    assert_eq!(run(&host), Err("ERR_LIMIT_EXCEEDED"));
    assert!(host.paths().is_empty(), "an object was put");
    assert_eq!(host.methods(), vec![BEGIN_EXPORT]);
    for status in [
        "ERR_LIMIT_EXCEEDED",
        "ERR_SNAPSHOT_EXPIRED",
        "MD_LEASE_FENCED",
    ] {
        let host = Host::new().failing(EXPORT_READ, 1, Fault::Status(status));
        assert_eq!(run(&host), Err(status));
        assert_eq!(host.paths(), vec![export::object_path(0)], "{status}");
        assert!(host.stored(export::MANIFEST_PATH).is_none(), "{status}");
        assert!(!host.methods().contains(&SIGN_EXPORT_MANIFEST), "{status}");
    }
}

/// The product's export bound on a host of the default B4 (16 KiB).
const PRODUCT_OBJECT_MAX: u32 = 16 * 1024;

/// The kernel's cut of `object(bucket, key, payload)` under the product bound.
fn parts_of(bucket: &str, key: &str, payload: &[u8]) -> Vec<ExportObject> {
    let o = object(bucket, key, payload);
    export::cut_parts(o.meta.unwrap(), payload, PRODUCT_OBJECT_MAX as usize).unwrap()
}

/// S4.18 T5-1b (T5-1d folded), (f) ALLOW: a three-part object whose parts the kernel answered over two pages, then a
/// whole one: four containers `obj/0..3`, each within the bound and its own manifest entry (`part`/`parts` as its body),
/// a manifest and report counting two objects and their payload bytes, and an importer's chain over the verified
/// entries reassembling both byte-equal.
#[test]
fn t51d_allow_an_objects_parts_over_two_pages_are_its_containers() {
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 249) as u8).collect();
    let a = parts_of("logs", "big.bin", &big);
    assert_eq!(a.len(), 3);
    let mut host = Host::new();
    host.ticket.object_max = PRODUCT_OBJECT_MAX;
    host.pages[0].objects = a[..2].to_vec();
    host.pages[1].objects = vec![a[2].clone(), object("photos", "a.txt", b"hello")];
    let r = ExportReport::decode(run(&host).unwrap().as_slice()).unwrap();
    assert_eq!((r.objects, r.bytes), (2, 40_005));
    let paths: Vec<String> = (0..4).map(export::object_path).collect();
    assert_eq!(host.paths()[..4], paths[..]);
    let manifest = host.stored(export::MANIFEST_PATH).unwrap();
    let header = host.stored(export::HEADER_PATH).unwrap();
    let v = export::verify_package(&manifest, &header, &host.leaf_spki()).unwrap();
    assert_eq!((v.manifest.count, v.manifest.payload_bytes), (2, 40_005));
    let shape: Vec<(u32, u32, &str)> = v
        .manifest
        .entries
        .iter()
        .map(|e| (e.part, e.parts, e.bucket_name.as_str()))
        .collect();
    assert_eq!(
        shape,
        [
            (0, 3, "logs"),
            (1, 3, "logs"),
            (2, 3, "logs"),
            (0, 1, "photos")
        ]
    );
    let mut chain = PartChain::new();
    let mut payloads = vec![Vec::new()];
    for e in &v.manifest.entries {
        let stored = host.stored(&e.path).unwrap();
        assert!(stored.len() <= PRODUCT_OBJECT_MAX as usize);
        export::check_listed(&v.manifest, &e.path, &stored).unwrap();
        let o = export::decode_object(&stored).unwrap();
        payloads.last_mut().unwrap().extend(o.frames.concat());
        if chain.push_listed(e, &o).unwrap() {
            payloads.push(Vec::new());
        }
    }
    assert_eq!(chain.finish().unwrap(), (2, 40_005));
    assert_eq!(payloads[..2], [big, b"hello".to_vec()]);
}

/// S4.18 T5-1b, (b) DENY: parts the host gave out of chain (part 2 after part 0), meta on part 1, or pages that end
/// inside an object (its last part never came) are malformed: no manifest is put.
#[test]
fn t51d_deny_host_parts_out_of_chain_or_pages_ending_inside_an_object() {
    let a = parts_of("logs", "big.bin", &vec![0x7A; 40_000]);
    let mut meta_on_1 = a[1].clone();
    meta_on_1.meta.clone_from(&a[0].meta);
    let cases = [
        (vec![a[0].clone(), a[2].clone()], Vec::new()),
        (vec![a[0].clone(), meta_on_1], vec![a[2].clone()]),
        (vec![a[0].clone()], vec![a[1].clone()]),
    ];
    for (first, second) in cases {
        let mut host = Host::new();
        host.ticket.object_max = PRODUCT_OBJECT_MAX;
        host.pages[0].objects = first;
        host.pages[1].objects = second;
        assert_eq!(run(&host), Err("ERR_MALFORMED_MESSAGE"));
        assert!(host.stored(export::MANIFEST_PATH).is_none());
        assert!(host.stored(export::HEADER_PATH).is_none());
    }
}
