//! S4.18 T5-2: the import admission over the in-memory double (CT-BAK-30 store half; every put passes the real
//! `ScopeGate` of the `ImportAdmit` scope).
//!
//! - ALLOW: an admitted import commits its ImportRecord (`Admitted`, the mapping with the destination bucket IDs) and
//!   the `0x0B` record (202, naming the import) with one audit row; a replay answers the first, writing nothing.
//! - Refusals with a record: I1 (the source namespace itself), I2 (not verified), I3 (a confidential source) and I5 (a
//!   mapping onto a bucket that is not there) commit a `Refused` record naming the check and code, and the `0x0B`
//!   record at the code's HTTP status.
//! - DENY with nothing written: an absent or non-Active fence, an absent Destination, another namespace's, one not the
//!   cp-005 E-11 row (`ERR_CONCEALED_NOT_FOUND`); another binding digest under the key; another actor's scope.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::namespace_profile::{actor, idem};
use super::*;
use crate::import_admit::{AdmitFacts, ImportAdmitRequest, ImportAdmitted, admit_import};
use crate::namespace_profile::ProfileIdempotency;
use nv_stx_backup::import::{BucketMapping, ImportSource};
use nv_stx_errors::err;
use nv_stx_metadata::authority::{
    DestinationKey, IdempotencyRecordKey, ImportRecordKey, NamespaceFenceKey, OutboxEventDraft,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::backup_import::{ImportRecord, STATE_ADMITTED, STATE_REFUSED};
use nv_stx_metadata::records::destination::{
    CREDENTIAL_INJECTED, Destination, METHOD_GET, METHOD_HEAD, OWNER_PROVIDER, PURPOSE_E11_BACKUP,
};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_types::id::{ExportId, ImportId, OutboxEventId};
use nv_stx_types::name::BucketName;
use nv_stx_types::profile::TrustClass;

const NS: u8 = 0xA1;
const SRC: u8 = 0xC3;
const DEST: u8 = 0x0D;

fn iscope_as(ns: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_import_admit(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x7D),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn iscope(ns: u8) -> MetadataScope {
    iscope_as(ns, actor())
}

fn im(i: u8) -> ImportId {
    ImportId::from_bytes([i; 16]).unwrap()
}

fn bn(s: &str) -> BucketName {
    BucketName::new(s).unwrap()
}

/// Stores `record` at `key` as CP-019 stores a namespace row (owner stamp of `scope`), bypassing every gate.
fn plant<R: Record>(mem: &Mem, scope: &MetadataScope, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *scope.tenant_id().unwrap().as_bytes(),
        owner_namespace: *scope.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

fn destination(owner_provider: &str, purpose: u32) -> Destination {
    Destination {
        dest_id: vec![DEST; 16],
        egress_grant: vec![0x49; 16],
        owner_kind: OWNER_PROVIDER,
        owner_provider: owner_provider.into(),
        owner_binding: Vec::new(),
        purpose,
        methods: METHOD_GET | METHOD_HEAD,
        path_prefix: "/backups/ns-a/".into(),
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: 1 << 20,
        max_response_bytes: 4 << 20,
        timeout_ms: 30_000,
        generation: 1,
        backup_profile: vec![0x0A, 0x01, 0x03],
    }
}

/// Namespace `ns` with its fence in `fence` (none: no row), the cp-005 E-11 Destination [`DEST`] and the bucket
/// `photos-copy` (0x30).
fn seeded(ns: u8, fence: Option<FenceState>) -> Mem {
    let mem = Mem::default();
    let s = iscope(ns);
    if let Some(state) = fence {
        plant(
            &mem,
            &s,
            NamespaceFenceKey.encode(&s).unwrap(),
            // each state's own body rule: Promoting names its restore, Fenced its successor
            &NamespaceFence {
                fence_state: state as i32,
                restore_id: if state == FenceState::Promoting {
                    vec![0x6D; 16]
                } else {
                    Vec::new()
                },
                successor_ref: if state == FenceState::Fenced {
                    b"cluster-b".to_vec()
                } else {
                    Vec::new()
                },
                ..NamespaceFence::active(1)
            },
        );
    }
    plant(
        &mem,
        &s,
        DestinationKey {
            dest_id: [DEST; 16],
        }
        .encode(&s)
        .unwrap(),
        &destination("cp-005", PURPOSE_E11_BACKUP),
    );
    let admin = scope(ns, OWNER, Some(OP_CREATE_BUCKET));
    block_on(create_bucket(
        &mem,
        &create(&admin, 0x30, b"photos-copy", 0x50),
    ))
    .unwrap();
    mem
}

fn source(ns: u8, trust_class: TrustClass) -> ImportSource {
    ImportSource {
        export_id: ExportId::from_bytes([0xE7; 16]).unwrap(),
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([ns; 16]).unwrap(),
        trust_class,
    }
}

fn import_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "metadata.import.admit".into(),
        ..idem(fp, d)
    }
}

fn draft(e: u8) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([e; 16]).unwrap(),
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: 1,
        commit_id: Some(commit(0x7D)),
        policy_generation: 1,
        trace_id: None,
        data: vec![e],
    }
}

struct Ask {
    source: ImportSource,
    /// The importing namespace's live trust class (I3).
    destination: TrustClass,
    verified: bool,
    mapping: Vec<BucketMapping>,
}

fn ask_ok() -> Ask {
    Ask {
        source: source(SRC, TrustClass::TrustedInfrastructure),
        destination: TrustClass::TrustedInfrastructure,
        verified: true,
        mapping: vec![BucketMapping {
            source: bn("photos"),
            destination: bn("photos-copy"),
        }],
    }
}

fn run(
    mem: &Mem,
    s: &MetadataScope,
    i: u8,
    ask: &Ask,
    id: &ProfileIdempotency,
) -> Result<ImportAdmitted, MdError> {
    let pkg = [bn("photos")];
    let req = ImportAdmitRequest {
        import: im(i),
        dest_id: [DEST; 16],
        destination_trust_class: ask.destination,
        source: ask.source,
        manifest_verified: ask.verified,
        package_buckets: &pkg,
        mapping: &ask.mapping,
        objects_total: if ask.verified { 3 } else { 0 },
        manifest_digest: [0xD9; 32],
        anchor_spki_sha256: [0xA5; 32],
        idem: id,
    };
    block_on(admit_import(mem, s, req, |f: &AdmitFacts| {
        assert_eq!(f.import, im(i));
        Ok((draft(i), [i; 16]))
    }))
}

fn record(mem: &Mem, s: &MetadataScope, i: u8) -> Option<ImportRecord> {
    mem.get::<ImportRecord>(s, &ImportRecordKey { import: im(i) })
        .map(|v| v.record)
}

fn idem_row(mem: &Mem, s: &MetadataScope, id: &ProfileIdempotency) -> Option<IdempotencyRecord> {
    mem.get::<IdempotencyRecord>(
        s,
        &IdempotencyRecordKey {
            actor_id: *id.actor.as_bytes(),
            idem_key: idem_key_of(&id.key_fingerprint),
        },
    )
    .map(|v| v.record)
}

#[test]
fn t52_allow_admitted_commits_the_record_idempotency_and_audit_and_replays() {
    let mem = seeded(NS, Some(FenceState::Active));
    let s = iscope(NS);
    let id = import_idem(0x5201, 0x11);
    let a = run(&mem, &s, 0x1A, &ask_ok(), &id).unwrap();
    assert!(!a.replayed);
    assert_eq!(a.record.state, STATE_ADMITTED);
    let r = record(&mem, &s, 0x1A).unwrap();
    assert_eq!(r, a.record);
    assert_eq!((r.check, r.code.as_str(), r.objects_total), (0, "", 3));
    assert_eq!(r.mapping.len(), 1);
    assert_eq!(r.mapping[0].destination_bucket, "photos-copy");
    assert_eq!(r.mapping[0].destination_bucket_id, vec![0x30; 16]);
    assert_eq!(r.dest_id, vec![DEST; 16]);
    let ir = idem_row(&mem, &s, &id).unwrap();
    assert_eq!(ir.status, 202);
    assert_eq!(ir.resource_id, vec![0x1A; 16]);
    assert_eq!(a.audit_event_id, [0x1A; 16]);
    // a replay answers the first admission and writes nothing (a second import ID is never written)
    let before = mem.snapshot();
    let again = run(&mem, &s, 0x1B, &ask_ok(), &id).unwrap();
    assert!(again.replayed);
    assert_eq!((again.import, again.record), (im(0x1A), r));
    assert_eq!(mem.snapshot(), before);
    assert!(record(&mem, &s, 0x1B).is_none());
}

#[test]
fn t52_refusals_commit_a_refused_record_with_check_and_code() {
    let mut i = 0x20u8;
    let cases: [(&str, Ask, u32, &str); 4] = [
        (
            "I1 the source namespace itself",
            Ask {
                source: source(NS, TrustClass::TrustedInfrastructure),
                ..ask_ok()
            },
            1,
            "BAK_IMPORT_NOT_ADMITTED",
        ),
        (
            "I2 not verified",
            Ask {
                verified: false,
                ..ask_ok()
            },
            2,
            "BAK_REPOSITORY_INTEGRITY",
        ),
        (
            "I3 a confidential source",
            Ask {
                source: source(SRC, TrustClass::ConfidentialNamespace),
                ..ask_ok()
            },
            3,
            "BAK_TRUST_CLASS_MISMATCH",
        ),
        (
            "I5 a bucket that is not there",
            Ask {
                mapping: vec![BucketMapping {
                    source: bn("photos"),
                    destination: bn("no-such-bucket"),
                }],
                ..ask_ok()
            },
            5,
            "MGT_FIELD_INVALID",
        ),
    ];
    for (name, ask, check, code) in cases {
        i += 1;
        let mem = seeded(NS, Some(FenceState::Active));
        let s = iscope(NS);
        let id = import_idem(0x5300 + u64::from(i), 0x22);
        let a = run(&mem, &s, i, &ask, &id).unwrap();
        let r = record(&mem, &s, i).unwrap();
        assert_eq!(r, a.record, "{name}");
        assert_eq!(r.state, STATE_REFUSED, "{name}");
        assert_eq!((r.check, r.code.as_str()), (check, code), "{name}");
        assert!(r.mapping.is_empty(), "{name}");
        // the import exists in state refused: its 0x0B record names it (202), and a replay answers the same record
        let ir = idem_row(&mem, &s, &id).unwrap();
        assert_eq!((ir.status, ir.resource_id), (202, vec![i; 16]), "{name}");
        let again = run(&mem, &s, i.wrapping_add(0x40), &ask, &id).unwrap();
        assert!(again.replayed, "{name}");
        assert_eq!(again.record, r, "{name}");
    }
}

// nv-stx7 SEAM-14/24 ruling on #3639 (22 Nov, M3 HIGH): I3 reads the live destination class, never a default
#[test]
fn t52_m3_deny_a_baseline_package_into_a_confidential_namespace_is_refused_at_i3() {
    let mem = seeded(NS, Some(FenceState::Active));
    let s = iscope(NS);
    let id = import_idem(0x5601, 0x33);
    let ask = Ask {
        destination: TrustClass::ConfidentialNamespace,
        ..ask_ok()
    };
    let a = run(&mem, &s, 0x61, &ask, &id).unwrap();
    let r = record(&mem, &s, 0x61).unwrap();
    assert_eq!(r.state, STATE_REFUSED);
    assert_eq!((r.check, r.code.as_str()), (3, "BAK_TRUST_CLASS_MISMATCH"));
    // nothing is admitted: no bucket mapping is recorded, so no data path is ever opened for it
    assert!(r.mapping.is_empty());
    assert_ne!(a.record.state, STATE_ADMITTED);
}

#[test]
fn t52_m3_allow_a_baseline_package_into_a_trusted_infrastructure_namespace_is_admitted() {
    let mem = seeded(NS, Some(FenceState::Active));
    let s = iscope(NS);
    let id = import_idem(0x5602, 0x34);
    let ask = Ask {
        destination: TrustClass::TrustedInfrastructure,
        ..ask_ok()
    };
    let a = run(&mem, &s, 0x62, &ask, &id).unwrap();
    assert_eq!(a.record.state, STATE_ADMITTED);
    assert_eq!(record(&mem, &s, 0x62).unwrap().mapping.len(), 1);
}

#[test]
fn t52_deny_an_inactive_destination_namespace_writes_nothing() {
    for fence in [
        None,
        Some(FenceState::Suspended),
        Some(FenceState::Promoting),
        Some(FenceState::Fenced),
    ] {
        let mem = seeded(NS, fence);
        let s = iscope(NS);
        let before = mem.snapshot();
        let id = import_idem(0x5401, 0x33);
        assert_eq!(
            code(run(&mem, &s, 0x41, &ask_ok(), &id)),
            err::ERR_CONCEALED_NOT_FOUND,
            "{fence:?}"
        );
        assert_eq!(mem.snapshot(), before, "{fence:?}");
        assert!(record(&mem, &s, 0x41).is_none());
    }
}

#[test]
fn t52_deny_a_destination_that_is_not_this_namespaces_cp005_row_writes_nothing() {
    // another namespace's Destination: namespace B holds DEST, the importing namespace NS has none
    let mem = seeded(0xB2, Some(FenceState::Active));
    let s = iscope(NS);
    plant(
        &mem,
        &s,
        NamespaceFenceKey.encode(&s).unwrap(),
        &NamespaceFence::active(1),
    );
    let before = mem.snapshot();
    assert_eq!(
        code(run(&mem, &s, 0x51, &ask_ok(), &import_idem(0x5501, 0x44))),
        err::ERR_CONCEALED_NOT_FOUND,
        "another namespace's Destination"
    );
    assert_eq!(mem.snapshot(), before);
    // a Destination of another provider, or another purpose
    // a Destination of another provider (the body admits purpose E-11 only, so the provider is the one other field a
    // stored row can differ in)
    let mem = seeded(NS, Some(FenceState::Active));
    let s = iscope(NS);
    plant(
        &mem,
        &s,
        DestinationKey {
            dest_id: [DEST; 16],
        }
        .encode(&s)
        .unwrap(),
        &destination("cp-008", PURPOSE_E11_BACKUP),
    );
    let before = mem.snapshot();
    assert_eq!(
        code(run(&mem, &s, 0x52, &ask_ok(), &import_idem(0x5502, 0x44))),
        err::ERR_CONCEALED_NOT_FOUND,
        "another provider's Destination"
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t52_deny_a_reused_key_and_another_actors_scope() {
    let mem = seeded(NS, Some(FenceState::Active));
    let s = iscope(NS);
    run(&mem, &s, 0x61, &ask_ok(), &import_idem(0x5601, 0x55)).unwrap();
    let before = mem.snapshot();
    // SEAM-20 INV-ERR-24: the same key with another binding digest
    assert_eq!(
        code(run(&mem, &s, 0x62, &ask_ok(), &import_idem(0x5601, 0x56))),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    // SEAM-03 INV-MD-02: a scope whose actor is not the request's
    let other = iscope_as(NS, PrincipalId::from_bytes([0x5B; 16]).unwrap());
    assert_eq!(
        code(run(
            &mem,
            &other,
            0x63,
            &ask_ok(),
            &import_idem(0x5602, 0x55)
        )),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.snapshot(), before);
}
