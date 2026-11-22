//! S4.18 T5-2: storage's `metadata.import.admit` and `metadata.import.get` over scripted CP-019 operations (the
//! transaction, the package source read and the record read are CP-019's and the kernel's, tested there:
//! `import_admit_tests`, `lb_adapter_backup_read_tests`, kernel `backup_read_export_tests`). The scripted admission runs
//! the real `ImportAdmission` (I1-I5) over what storage hands it, and the packages are real, signed by a test leaf.
//!
//! - ALLOW: a package signed under the operator's anchor is admitted: 202 `ImportView` with the T1 AuditRef; the
//!   admission saw the verified source (tenant, namespace, trust class), the package's buckets and object count, and
//!   the anchor's digest. The get answers the record's view.
//! - Refusals with a record: another key's anchor (I2), a package naming another export (I2), a mint root-check
//!   refusal (I2): each the refusal code's problem with its AuditRef.
//! - DENY with nothing admitted: a traversal or non-canonical `export_id` (`ERR_MALFORMED_MESSAGE`, nothing read); a
//!   concealed package source (404); a stale mint (`AUZ_POLICY_CHANGED`, retryable, no admission). nv-stx7 condition 5:
//!   a header naming another namespace changes nothing storage reads or admits under.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::container::{SIG_ALG_ECDSA_P256_SHA256, SignedTrailer};
use nv_stx_backup::export::{
    CONTENT_MODE_LOGICAL, EXPORT_ENCRYPTION_NONE, ExportHeader, ExportProvenance, ExportScope,
    ExportWriter, PackageScope, TRUST_CLASS_TRUSTED_INFRASTRUCTURE, VERSIONS_CURRENT,
    encode_header, encode_manifest, manifest_body, manifest_signing_input, sha256,
};
use nv_stx_backup::import::{ImportDestination, ImportFacts, admit as admission};
use nv_stx_backup::verify::P256_SPKI_PREFIX;
use nv_stx_errors::auz;
use nv_stx_metadata::authority::OutboxPosition;
use nv_stx_metadata::records::backup_import::ImportBucketMapping;
use nv_stx_types::id::NamespaceId;
use nv_stx_types::lifecycle::NamespaceState;
use prost::Message as _;

use super::*;
use crate::scc_metadata::tests::{FP, PRINCIPAL, PSG, RID, clock, grant_scope, profile_request};

const NOW: i128 = 1_800_000_000_000;
const XP: [u8; 16] = [0x84; 16];
const SRC_NS: [u8; 16] = [0x22; 16];

fn xp() -> ExportId {
    ExportId::from_bytes(XP).unwrap()
}

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(
                    A[usize::try_from((n >> (18 - 6 * i)) & 63).unwrap()],
                ));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// A package of export `export` from source namespace `src_ns` of the destination's tenant, two objects in buckets
/// `photos` and `logs`, signed by `kp`: `(header, manifest)` containers.
fn package(kp: &EcdsaKeyPair, export: [u8; 16], src_ns: [u8; 16]) -> (Vec<u8>, Vec<u8>) {
    let tenant = grant_scope().tenant;
    let s = PackageScope {
        tenant,
        namespace: NamespaceId::from_bytes(src_ns).unwrap(),
        export_id: ExportId::from_bytes(export).unwrap(),
        seq: 3,
    };
    let h = ExportHeader {
        export_id: export.to_vec(),
        tenant: tenant.as_bytes().to_vec(),
        namespace: src_ns.to_vec(),
        profile_id: vec![0x0D; 16],
        profile_version: 1,
        trust_class: TRUST_CLASS_TRUSTED_INFRASTRUCTURE,
        provenance: Some(ExportProvenance {
            checkpoint_id: vec![0xC9; 16],
            seq: 3,
            barrier_ts: 100,
            snapshot_ts: 200,
        }),
        scope: Some(ExportScope {
            buckets: Vec::new(),
            versions: VERSIONS_CURRENT,
        }),
        content_mode: CONTENT_MODE_LOGICAL,
        export_encryption: EXPORT_ENCRYPTION_NONE,
        writer: Some(ExportWriter {
            provider_release: vec![0x5A; 32],
            node: vec![0x6B; 16],
        }),
    };
    let header = encode_header(&s, &h).unwrap();
    let listed = vec![
        ("photos".to_string(), 10, [0x01; 32]),
        ("logs".to_string(), 20, [0x02; 32]),
    ];
    let m = manifest_body(&s, &header, &listed, 30).unwrap();
    let body = m.encode_to_vec();
    let input = manifest_signing_input(&sha256(&body));
    let trailer = SignedTrailer {
        alg: SIG_ALG_ECDSA_P256_SHA256,
        signer_spki_sha256: sha256(&spki(kp)),
        signature: kp
            .sign(&SystemRandom::new(), &input)
            .unwrap()
            .as_ref()
            .to_vec(),
    };
    (header, encode_manifest(&s, body, trailer).unwrap())
}

/// What storage handed the scripted admission.
#[derive(Clone)]
struct Seen {
    scope: NamespaceScope,
    verified: bool,
    source: ImportSource,
    /// The destination trust class the admission was asked with (I3).
    destination: TrustClass,
    buckets: Vec<BucketName>,
    objects_total: u64,
    anchor_sha: [u8; 32],
    /// The T1 row's outcome: `Ok(())` Succeeded, `Err(code)` Failed with that code.
    outcome: Result<(), String>,
}

/// The scripted CP-019: the package read answers `read`; the admission runs the real I1-I5 over the destination's
/// buckets `photos-copy` and `archive` and drafts its audit row.
struct Fake {
    read: PackageRead,
    reads: RefCell<Vec<(NamespaceScope, [u8; 16], ExportId)>>,
    seen: RefCell<Vec<Seen>>,
    rows: RefCell<Vec<ImportRecord>>,
}

impl Fake {
    fn new(read: PackageRead) -> Self {
        Self {
            read,
            reads: RefCell::new(Vec::new()),
            seen: RefCell::new(Vec::new()),
            rows: RefCell::new(Vec::new()),
        }
    }
}

impl ImportOps for Fake {
    fn admitted(&self) -> bool {
        true
    }
    fn boot_epoch(&self) -> Option<u32> {
        Some(2)
    }
    fn node(&self) -> [u8; 16] {
        [0x4e; 16]
    }
    fn read_package(&self, input: &AdmitInput, _: Deadline) -> PackageRead {
        self.reads
            .borrow_mut()
            .push((input.scope, input.dest_id, input.export));
        self.read.clone()
    }
    fn admit(
        &self,
        scope: NamespaceScope,
        _: CommitId,
        _: Deadline,
        req: ImportAdmitRequest<'_>,
        audit: &AdmitEvent,
    ) -> Result<ImportAdmitted, MdError> {
        assert_eq!(req.idem.operation, dispatch::OPERATION_IMPORTS_CREATE);
        assert_eq!(req.idem.key_fingerprint, FP);
        let existing = [
            BucketName::new("photos-copy").unwrap(),
            BucketName::new("archive").unwrap(),
        ];
        // as CP-019's admit_import: the destination class is the request's live one, never a default
        let refusal = admission(&ImportFacts {
            destination: ImportDestination {
                tenant: scope.tenant,
                namespace: scope.namespace,
                state: NamespaceState::Active,
                trust_class: req.destination_trust_class,
            },
            source: req.source,
            manifest_verified: req.manifest_verified,
            import_authorized: true,
            package_buckets: req.package_buckets,
            mapping: req.mapping,
            destination_buckets: &existing,
        })
        .err();
        let (draft, event_id) = audit.draft(
            &AdmitFacts {
                import: req.import,
                refusal,
            },
            9,
        )?;
        let row = nv_stx_telemetry::audit::decode(&draft.data).unwrap();
        let outcome = {
            use nv_stx_telemetry::audit::proto::audit_outcome::Outcome;
            match row.event().outcome.clone().and_then(|o| o.outcome) {
                Some(Outcome::Succeeded(_)) => Ok(()),
                Some(Outcome::Failed(f)) => Err(f.error_code),
                other => Err(format!("unexpected outcome {other:?}")),
            }
        };
        self.seen.borrow_mut().push(Seen {
            scope,
            verified: req.manifest_verified,
            source: req.source,
            destination: req.destination_trust_class,
            buckets: req.package_buckets.to_vec(),
            objects_total: req.objects_total,
            anchor_sha: req.anchor_spki_sha256,
            outcome,
        });
        let record = ImportRecord {
            import_id: req.import.as_bytes().to_vec(),
            export_id: req.source.export_id.as_bytes().to_vec(),
            dest_id: req.dest_id.to_vec(),
            state: if refusal.is_none() {
                STATE_ADMITTED
            } else {
                STATE_REFUSED
            },
            check: refusal.map_or(0, |r| check_no(r.check)),
            code: refusal.map_or_else(String::new, |r| r.code.name().into()),
            objects_total: req.objects_total,
            objects_published: 0,
            mapping: if refusal.is_none() {
                req.mapping
                    .iter()
                    .map(|m| ImportBucketMapping {
                        source_bucket: m.source.as_str().into(),
                        destination_bucket: m.destination.as_str().into(),
                        destination_bucket_id: vec![0xB1; 16],
                    })
                    .collect()
            } else {
                Vec::new()
            },
            manifest_digest: req.manifest_digest.to_vec(),
            anchor_spki_sha256: req.anchor_spki_sha256.to_vec(),
        };
        self.rows.borrow_mut().push(record.clone());
        Ok(ImportAdmitted {
            import: req.import,
            record,
            audit: OutboxPosition {
                partition: 0,
                commit_order: 41,
            },
            audit_event_id: event_id,
            replayed: false,
        })
    }
    fn import(&self, ask: &ImportAsk) -> Result<Option<ImportRecord>, ErrorCode> {
        if ask.scope != grant_scope()
            || *ask.principal.as_bytes() != PRINCIPAL
            || ask.principal_state_generation != PSG
        {
            return Ok(None);
        }
        Ok(self
            .rows
            .borrow()
            .iter()
            .find(|r| r.import_id == ask.import.as_bytes().to_vec())
            .cloned())
    }
}

fn admit_request(export_text: &str, anchor: &[u8]) -> DispatchRequest {
    let mut r = profile_request();
    r.operation = dispatch::OPERATION_IMPORT_ADMIT.into();
    r.if_match = None;
    r.body = serde_json::json!({
        "source": { "dest_id": "0d".repeat(16), "export_id": export_text },
        "source_anchor_spki": b64(anchor),
        "bucket_mapping": [
            { "source": "photos", "destination": "photos-copy" },
            { "source": "logs", "destination": "archive" },
        ],
    })
    .to_string()
    .into_bytes();
    r.deadline_unix_ms = u64::try_from(NOW).unwrap() + 2_000;
    r
}

fn run_admit(f: &Fake, r: &DispatchRequest) -> DispatchResponse {
    let mut e = crate::exec::entropy::OsEntropy::new();
    admit(f, &RID, r, clock(NOW, 0), &mut e, 1_800_000_000_000_000_000)
}

fn json(r: &DispatchResponse) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

fn detail(r: &DispatchResponse) -> String {
    json(r)["detail_code"].as_str().unwrap_or("").to_owned()
}

#[test]
fn t52_allow_a_package_verified_under_the_anchor_is_admitted_and_read_back() {
    let kp = key();
    let (header, manifest) = package(&kp, XP, SRC_NS);
    let f = Fake::new(read_ok(header, manifest));
    let r = run_admit(&f, &admit_request(&xp().to_text(), &spki(&kp)));
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    assert!(!r.audit_ref.is_empty());
    let v = json(&r);
    assert_eq!(v["state"], "admitted");
    assert_eq!(v["export_id"], xp().to_text());
    assert_eq!(
        (v["objects_total"].as_str(), v["objects_published"].as_str()),
        (Some("2"), Some("0"))
    );
    let s = f.seen.borrow()[0].clone();
    assert!(s.verified);
    assert_eq!(s.scope, grant_scope());
    assert_eq!(s.source.namespace, NamespaceId::from_bytes(SRC_NS).unwrap());
    assert_eq!(s.source.trust_class, TrustClass::TrustedInfrastructure);
    assert_eq!(
        s.buckets,
        vec![
            BucketName::new("logs").unwrap(),
            BucketName::new("photos").unwrap()
        ]
    );
    assert_eq!(s.objects_total, 2);
    assert_eq!(s.anchor_sha, sha256(&spki(&kp)));
    // the package read was asked for exactly the request's namespace, Destination and export
    assert_eq!(
        f.reads.borrow().as_slice(),
        &[(grant_scope(), [0x0d; 16], xp())]
    );
    // the get answers the record's view
    let mut g = admit_request("", &[]);
    g.operation = dispatch::OPERATION_IMPORT_GET.into();
    g.idempotency = None;
    g.body = serde_json::json!({ "import_id": v["import_id"] })
        .to_string()
        .into_bytes();
    let got = get(&f, &RID, &g, clock(NOW, 0));
    assert_eq!(got.status, 200);
    assert_eq!(json(&got), v);
}

#[test]
fn t52_refusals_commit_a_refused_record_answered_with_its_code() {
    let kp = key();
    let (header, manifest) = package(&kp, XP, SRC_NS);
    let (other_header, other_manifest) = package(&kp, [0x85; 16], SRC_NS);
    let cases = [
        (
            "another key's anchor",
            read_ok(header.clone(), manifest.clone()),
            spki(&key()),
        ),
        (
            "a package naming another export",
            read_ok(other_header, other_manifest),
            spki(&kp),
        ),
        (
            "the mint's root check",
            PackageRead::RootRefused {
                destination: TrustClass::TrustedInfrastructure,
            },
            spki(&kp),
        ),
    ];
    for (name, read, anchor) in cases {
        let f = Fake::new(read);
        let r = run_admit(&f, &admit_request(&xp().to_text(), &anchor));
        assert_eq!(detail(&r), "BAK_REPOSITORY_INTEGRITY", "{name}");
        assert!(!r.audit_ref.is_empty(), "{name}: the refusal's row");
        let rows = f.rows.borrow();
        assert_eq!((rows[0].state, rows[0].check), (STATE_REFUSED, 2), "{name}");
        assert!(!f.seen.borrow()[0].verified, "{name}");
        // XO ruling on #3639 (M1): a refused import's T1 row says Failed with its code, never Succeeded
        assert_eq!(
            f.seen.borrow()[0].outcome,
            Err("BAK_REPOSITORY_INTEGRITY".to_owned()),
            "{name}"
        );
    }
}

/// A package read of `header` and `manifest` in a trusted-infrastructure (baseline) namespace.
fn read_ok(header: Vec<u8>, manifest: Vec<u8>) -> PackageRead {
    PackageRead::Read {
        header,
        manifest,
        destination: TrustClass::TrustedInfrastructure,
    }
}

// nv-stx7 SEAM-14/24 ruling on #3639 (22 Nov, M3 HIGH; XO: MAJOR, tenancy): I3 uses the live namespace trust class
#[test]
fn t52_m3_deny_a_confidential_destination_refuses_a_baseline_package() {
    let kp = key();
    let (header, manifest) = package(&kp, XP, SRC_NS);
    let f = Fake::new(PackageRead::Read {
        header,
        manifest,
        destination: TrustClass::ConfidentialNamespace,
    });
    let r = run_admit(&f, &admit_request(&xp().to_text(), &spki(&kp)));
    assert_ne!(r.status, 202);
    assert_eq!(detail(&r), "BAK_TRUST_CLASS_MISMATCH");
    let s = f.seen.borrow()[0].clone();
    // the package verified (baseline source); the live confidential destination reached the admission
    assert!(s.verified);
    assert_eq!(s.source.trust_class, TrustClass::TrustedInfrastructure);
    assert_eq!(s.destination, TrustClass::ConfidentialNamespace);
    let rows = f.rows.borrow();
    assert_eq!(
        (rows[0].state, rows[0].check, rows[0].code.as_str()),
        (STATE_REFUSED, 3, "BAK_TRUST_CLASS_MISMATCH")
    );
    assert!(rows[0].mapping.is_empty());
    assert_eq!(s.outcome, Err("BAK_TRUST_CLASS_MISMATCH".to_owned()));
}

#[test]
fn t52_m3_allow_a_trusted_infrastructure_destination_accepts_a_baseline_package() {
    let kp = key();
    let (header, manifest) = package(&kp, XP, SRC_NS);
    let f = Fake::new(read_ok(header, manifest));
    let r = run_admit(&f, &admit_request(&xp().to_text(), &spki(&kp)));
    assert_eq!(r.status, 202, "{}", String::from_utf8_lossy(&r.body));
    let s = f.seen.borrow()[0].clone();
    assert_eq!(s.destination, TrustClass::TrustedInfrastructure);
    assert_eq!(f.rows.borrow()[0].state, STATE_ADMITTED);
    assert_eq!(s.outcome, Ok(()));
}

#[test]
fn t52_deny_a_malformed_export_id_reads_nothing() {
    let kp = key();
    for bad in ["xp_../..", "../xp", "", "XP_000000000000000000000000AB"] {
        let f = Fake::new(PackageRead::Concealed);
        let r = run_admit(&f, &admit_request(bad, &spki(&kp)));
        assert_eq!(detail(&r), "ERR_MALFORMED_MESSAGE", "{bad:?}");
        assert!(f.reads.borrow().is_empty(), "{bad:?}: the package was read");
        assert!(f.seen.borrow().is_empty());
    }
}

#[test]
fn t52_deny_a_concealed_source_or_a_stale_mint_admits_nothing() {
    let kp = key();
    let f = Fake::new(PackageRead::Concealed);
    let r = run_admit(&f, &admit_request(&xp().to_text(), &spki(&kp)));
    assert_eq!(r.status, 404);
    assert!(f.seen.borrow().is_empty() && f.rows.borrow().is_empty());
    // retryable, no record: the same key runs the admission again
    let f = Fake::new(PackageRead::Refused(auz::AUZ_POLICY_CHANGED));
    let r = run_admit(&f, &admit_request(&xp().to_text(), &spki(&kp)));
    assert_eq!(detail(&r), "AUZ_POLICY_CHANGED");
    assert!(f.seen.borrow().is_empty() && f.rows.borrow().is_empty());
}

/// nv-stx7 condition 5: a verified header names its source namespace; whatever it names, storage reads and admits under
/// the request's scope, Destination and export only (here a header naming the destination itself is its own source: I1).
#[test]
fn t52_deny_header_data_is_never_authority() {
    let kp = key();
    let dest_ns = *grant_scope().namespace.as_bytes();
    for src in [[0x99; 16], dest_ns] {
        let (header, manifest) = package(&kp, XP, src);
        let f = Fake::new(read_ok(header, manifest));
        let r = run_admit(&f, &admit_request(&xp().to_text(), &spki(&kp)));
        assert_eq!(
            f.reads.borrow().as_slice(),
            &[(grant_scope(), [0x0d; 16], xp())]
        );
        assert_eq!(f.seen.borrow()[0].scope, grant_scope());
        if src == dest_ns {
            assert_eq!(detail(&r), "BAK_IMPORT_NOT_ADMITTED");
            assert_eq!(f.rows.borrow()[0].check, 1);
        } else {
            assert_eq!(r.status, 202);
        }
    }
}

/// nv-stx5 (a) and nv-stx7 conditions 2 and 7: the package root is SEAM-24's `export_root_in` over the live Destination's
/// prefix only, under a qualified development loopback only.
#[cfg(feature = "backup-loopback")]
#[test]
fn t52_the_package_root_is_the_loopback_destinations_export_root_only() {
    use nv_stx_backup::destination::DestinationProfile;
    use nv_stx_metadata::records::destination::Destination;
    use nv_stx_types::id::EgressGrantId;
    let grant = EgressGrantId::from_bytes([0x49; 16]).unwrap();
    let bucket = BucketName::new("backups").unwrap();
    let dest = |p: DestinationProfile| Destination {
        backup_profile: nv_stx_backup::destination_codec::encode(&p),
        ..Default::default()
    };
    for prefix in ["", "site/a"] {
        let d = dest(DestinationProfile::development_loopback_v1(
            grant,
            bucket.clone(),
            prefix,
        ));
        let (b, key, p) = super::package::loopback_export(&d, xp(), "manifest").unwrap();
        let root = nv_stx_backup::export::export_root_in(prefix, xp());
        assert_eq!((b, p.as_str()), (bucket.clone(), prefix));
        assert_eq!(
            key.as_bytes(),
            format!("{root}manifest").as_bytes(),
            "{prefix:?}"
        );
    }
    // a non-loopback profile (a remote cluster) is never read from here
    let remote = dest(DestinationProfile::nvstx_reference_v1(
        grant, bucket, "site/a",
    ));
    assert!(super::package::loopback_export(&remote, xp(), "manifest").is_none());
}

/// nv-stx5 (e), nv-stx7 conditions 6 and 7 and the M3 ruling's condition 5, through storage's real package read
/// (`package::read`: CP-019's snapshot and owner check over the in-memory backup-read world, the kernel's acceptance and
/// import mint) with a recording reader. ALLOW: this namespace's own development-loopback Destination reads the header
/// and the manifest, each capped, and nothing else. DENY: a Destination that is not a development loopback (a remote
/// nv-stx cluster: a cross-cluster source) and another namespace's Destination are concealed before anything is read.
#[cfg(feature = "backup-loopback")]
mod package_read {
    use core::future::Future;
    use core::task::{Context, Poll, Waker};
    use std::sync::{Arc, Mutex};

    use nv_stx_backup::destination::DestinationProfile;
    use nv_stx_cp_019_tikv_metadata::test_doubles::backup_read::{
        BUCKET, BUCKET_NAME, DEST, DEST_B, OWNER, PSG, fixture, ns_a, store,
    };
    use nv_stx_mgmt_api::dispatch::{ScopeKind, ScopeRef};
    use nv_stx_types::context::RequestContext;
    use nv_stx_types::id::{BucketId, EgressGrantId};
    use nv_stx_types::name::ObjectKey;

    use super::super::super::repository_get::{Deps, RepositoryRead};
    use super::super::package;
    use super::*;

    const PREFIX: &str = "exports/a";

    fn run<F: Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("an in-memory read waited"),
        }
    }

    fn profile(loopback: bool) -> Vec<u8> {
        let grant = EgressGrantId::from_bytes([0x49; 16]).unwrap();
        let bucket = BucketName::new(BUCKET_NAME).unwrap();
        nv_stx_backup::destination_codec::encode(&if loopback {
            DestinationProfile::development_loopback_v1(grant, bucket, PREFIX)
        } else {
            DestinationProfile::nvstx_reference_v1(grant, bucket, PREFIX)
        })
    }

    fn key(rel: &str) -> String {
        format!(
            "{}{rel}",
            nv_stx_backup::export::export_root_in(PREFIX, xp())
        )
    }

    /// A recording reader over the package's two stored containers.
    #[derive(Default)]
    struct Reader {
        asked: Mutex<Vec<(String, usize)>>,
    }

    impl RepositoryRead for Reader {
        fn read(
            &self,
            ctx: Arc<RequestContext>,
            bucket: BucketId,
            k: ObjectKey,
            max: usize,
        ) -> Result<Vec<u8>, ErrorCode> {
            // the kernel's context, for exactly this bucket and key
            assert_eq!(ctx.bucket().map(|b| b.bucket), Some(bucket));
            assert_eq!(bucket, BucketId::from_bytes([BUCKET; 16]).unwrap());
            let k = String::from_utf8(k.as_bytes().to_vec()).unwrap();
            self.asked.lock().unwrap().push((k.clone(), max));
            Ok(k.into_bytes())
        }
    }

    /// The owner's admission request in namespace A naming Destination `dest`.
    fn input(dest: [u8; 16]) -> (AdmitInput, Deadline) {
        let mut r = admit_request(&xp().to_text(), &[0x30, 0x01, 0x00]);
        r.target_chain = vec![
            ScopeRef {
                kind: ScopeKind::Tenant as i32,
                id: ns_a().tenant.as_bytes().to_vec(),
            },
            ScopeRef {
                kind: ScopeKind::Namespace as i32,
                id: ns_a().namespace.as_bytes().to_vec(),
            },
        ];
        r.principal = Some(dispatch::PrincipalContext {
            principal_id: vec![OWNER; 16],
            kind: dispatch::PrincipalKind::LocalUser as i32,
            home_tenant_id: ns_a().tenant.as_bytes().to_vec(),
            credential_id: vec![0x6c; 16],
            credential_generation: 3,
            authority: Some(dispatch::AuthorityScope {
                kind: dispatch::AuthorityKind::Cluster as i32,
                id: vec![0x0c; 16],
            }),
        });
        r.principal_state_generation = PSG;
        let mut body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        body["source"]["dest_id"] = dest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
            .into();
        r.body = body.to_string().into_bytes();
        let deadline = deadline_of(r.deadline_unix_ms, clock(NOW, 0)).unwrap();
        (admit_input(&r).unwrap(), deadline)
    }

    fn read(profile_a: Vec<u8>, dest: [u8; 16], reader: &Reader) -> PackageRead {
        let m = store(profile_a, profile(true));
        let fx = fixture(None, true);
        let fx = &fx;
        let local = crate::scc_metadata::tests::grant_local();
        let deps = Deps {
            store: &m,
            stand_ins: &fx,
            providers: None,
            local: &local,
            admission: Some(local.admission),
            development: true,
        };
        let (input, deadline) = input(dest);
        run(package::read(&deps, reader, &input, deadline))
    }

    #[test]
    fn t52_allow_the_own_loopback_reads_the_header_and_the_manifest_only() {
        let reader = Reader::default();
        let got = read(profile(true), DEST, &reader);
        assert_eq!(
            got,
            PackageRead::Read {
                header: key("export").into_bytes(),
                manifest: key("manifest").into_bytes(),
                // the stored namespace's own trust class, as the snapshot read it (I3)
                destination: TrustClass::TrustedInfrastructure,
            }
        );
        assert_eq!(
            reader.asked.lock().unwrap().as_slice(),
            &[
                (key("export"), MAX_HEADER_BYTES),
                (key("manifest"), MAX_MANIFEST_BYTES)
            ]
        );
    }

    #[test]
    fn t52_deny_a_cross_cluster_or_foreign_source_is_concealed_before_any_read() {
        for (name, profile_a, dest) in [
            ("a remote nv-stx cluster Destination", profile(false), DEST),
            ("another namespace's Destination", profile(true), DEST_B),
        ] {
            let reader = Reader::default();
            assert_eq!(
                read(profile_a, dest, &reader),
                PackageRead::Concealed,
                "{name}"
            );
            assert!(
                reader.asked.lock().unwrap().is_empty(),
                "{name}: the reader was called"
            );
        }
    }
}
