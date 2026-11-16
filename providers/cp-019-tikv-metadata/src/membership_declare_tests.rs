//! S6.23 M9-2: the declare's pure half over the values its transaction read locked (`declare_apply`), and the read's
//! system-administrator check. Security-relevant (authz, tenancy): each DENY has its ALLOW on the same fixture.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use super::*;
use nv_stx_errors::{md, tel};
use nv_stx_metadata::authority::Record;
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::admin_audit::AdminAuditHead;
use nv_stx_metadata::records::cluster_membership::{MEMBERS_MAX, Member, MemberState};
use nv_stx_metadata::records::infra_audit::{
    decode_infra_audit_event, decode_infra_audit_head, encode_infra_audit_head,
    infra_audit_event_key, infra_audit_head_key,
};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_telemetry::audit::proto::{
    StreamKind, TopMembershipStatus, actor, audit_details::Details,
};
use nv_stx_types::id::AuditEventId;

const ADMIN: [u8; 16] = [0x5A; 16];
const N: [u8; 16] = [0x4E; 16];
const X: [u8; 16] = [0x58; 16];
const PSG: u64 = 3;
const FP: [u8; 8] = [0xA1, 0xB2, 0xC3, 0xD4, 0x01, 0x02, 0x03, 0x04];
const DIGEST: [u8; 32] = [0xD1; 32];

fn actor_id() -> PrincipalId {
    PrincipalId::from_bytes(ADMIN).unwrap()
}

fn principal(state: u32, generation: u64, home: Vec<u8>) -> PrincipalRecord {
    PrincipalRecord {
        principal_id: ADMIN.to_vec(),
        kind: 1,
        home_tenant_id: home,
        state,
        state_generation: generation,
    }
}

/// The stored value of the principal row `r` at the system key (no owner stamp).
fn principal_value(key: &[u8], r: &PrincipalRecord) -> Vec<u8> {
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    let h = ValueHeader {
        domain: PrincipalRecord::DOMAIN,
        family: PrincipalRecord::FAMILY,
        protection: ValueProtection::None,
        schema_id: PrincipalRecord::SCHEMA_ID,
        schema_version: PrincipalRecord::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(key).unwrap();
    encode_value(&kh, &h, &body).unwrap()
}

fn audit_ids() -> DeclareAuditIds {
    DeclareAuditIds {
        event_id: AuditEventId::from_bytes([0xA9; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
        node: X,
        boot_epoch: 2,
        request_id: [0x41; 16],
        idempotency_digest: Some([0x1D; 32]),
    }
}

/// The values one declare's transaction reads: keys, the caller's row, the key's record, the membership record (and
/// its revision) and the infrastructure head.
struct World {
    pkey: Vec<u8>,
    ikey: Vec<u8>,
    rkey: Vec<u8>,
    hkey: Vec<u8>,
    principal: Option<Vec<u8>>,
    idem: Option<Vec<u8>>,
    record: Option<Vec<u8>>,
    head: Option<Vec<u8>>,
    row_at_next: bool,
}

impl World {
    /// An Active system administrator at [`PSG`], no key record, no membership record, the head at seq 5.
    fn new() -> Self {
        let pkey = system_principal_key(&actor_id()).unwrap();
        let hkey = infra_audit_head_key(0).unwrap();
        let p = principal_value(&pkey, &principal(PRINCIPAL_ACTIVE, PSG, Vec::new()));
        let head = head_at(&hkey, 5);
        Self {
            ikey: system_idempotency_key(&ADMIN, &FP).unwrap(),
            rkey: cluster_membership_key().unwrap(),
            principal: Some(p),
            idem: None,
            record: None,
            head: Some(head),
            row_at_next: false,
            pkey,
            hkey,
        }
    }

    fn with_record(mut self, r: &ClusterMembership, revision: u64) -> Self {
        self.record = Some(encode_cluster_membership(&self.rkey, r, revision).unwrap());
        self
    }

    fn apply(&self, d: &MemberDeclare<'_>) -> Result<(MemberDeclared, Writes), MdError> {
        declare_apply(
            &DeclareRead {
                principal: (&self.pkey, self.principal.as_deref()),
                idem: (&self.ikey, self.idem.as_deref()),
                record: (&self.rkey, self.record.as_deref()),
                head: (&self.hkey, self.head.as_deref()),
                row_at_next: self.row_at_next,
            },
            d,
        )
    }

    /// The world after `writes` committed (the record, the key's record and the head move; a refused set moves none).
    fn after(mut self, writes: &Writes) -> Self {
        for (k, v) in writes {
            if *k == self.rkey {
                self.record = Some(v.clone());
            } else if *k == self.ikey {
                self.idem = Some(v.clone());
            } else if *k == self.hkey {
                self.head = Some(v.clone());
            }
        }
        self
    }
}

fn head_at(hkey: &[u8], next_seq: u64) -> Vec<u8> {
    encode_infra_audit_head(hkey, &AdminAuditHead { next_seq }, next_seq - 1).unwrap()
}

fn declare(if_match: u64, ids: &DeclareAuditIds) -> MemberDeclare<'_> {
    MemberDeclare {
        actor: actor_id(),
        principal_state_generation: PSG,
        key_fingerprint: FP,
        binding_digest: DIGEST,
        if_match,
        node: NodeId::from_bytes(N).unwrap(),
        commit: CommitId::from_bytes([0x77; 16]).unwrap(),
        committed_unix_ms: 1_793_000_000_000,
        audit: ids,
    }
}

/// The writes of `family` (the key's family byte; an administrative system key's family is one byte later).
fn of_family(w: &Writes, domain: u8, family: u8) -> Vec<(Vec<u8>, Vec<u8>)> {
    w.iter()
        .filter(|(k, _)| match domain {
            0x20 => k.get(1) == Some(&0x20) && k.get(3) == Some(&family),
            d => k.get(1) == Some(&d) && k.get(2) == Some(&family),
        })
        .cloned()
        .collect()
}

const INFRA: u8 = 0x10;
const ADMIN_DOMAIN: u8 = 0x20;

/// ALLOW (security pair of the DENY tests below): an Active system administrator PUTs node N with `"r0"` over no record.
/// The write set is exactly one `0x22` (the record created at revision 1: epoch 1, floor 1, not created on empty, N
/// DeclaredApi), one infrastructure `0x12` row and its `0x13` head (a DECLARED record at seq 5: action 113, the
/// administrator as the actor, N as the member, no release field), and one system `0x0B` record (200, revision 1, the
/// row's event ID and seq, N). The answer names revision 1 ("r1") and the audit row. A GET over the committed state
/// shows N DeclaredApi.
#[test]
fn s623_m9_2_a_system_admin_declares_a_node_into_no_record_with_r0() {
    let ids = audit_ids();
    let w = World::new();
    let (out, writes) = w.apply(&declare(0, &ids)).unwrap();
    assert_eq!(
        out,
        MemberDeclared {
            revision: 1,
            audit_event_id: [0xA9; 16],
            audit_seq: 5,
            replayed: false,
            changed: true,
        }
    );
    assert_eq!(writes.len(), 4, "0x22, 0x12, 0x13, 0x0B");
    let records = of_family(&writes, INFRA, 0x22);
    assert_eq!(records.len(), 1);
    let (rec, rev) = decode_cluster_membership(&w.rkey, &records[0].1).unwrap();
    assert_eq!(rev, 1);
    assert_eq!(
        rec,
        ClusterMembership {
            cluster_epoch: 1,
            protocol_floor: 1,
            created_on_empty: false,
            members: vec![Member::declared_api(N)],
        }
    );
    let events = of_family(&writes, INFRA, 0x12);
    assert_eq!(events.len(), 1, "exactly one infra 0x12 row");
    let ekey = infra_audit_event_key(0, 5).unwrap();
    assert_eq!(events[0].0, ekey);
    let heads = of_family(&writes, INFRA, 0x13);
    assert_eq!(
        decode_infra_audit_head(&w.hkey, &heads[0].1).unwrap(),
        (AdminAuditHead { next_seq: 6 }, 5)
    );
    let (body, _) = decode_infra_audit_event(&ekey, &events[0].1).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(body.as_bytes()).unwrap();
    let ev = decoded.event();
    assert_eq!(
        (ev.kind_code, ev.action),
        (nv_stx_telemetry::audit::kinds::TOP_MEMBERSHIP_CHANGED, 113)
    );
    assert_eq!(
        ev.stream.as_ref().unwrap().stream_kind,
        StreamKind::T2 as i32
    );
    assert!(matches!(
        ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
        Some(actor::Actor::Principal(p)) if p.principal_id == ADMIN.to_vec()
    ));
    assert_eq!(ev.request_id, vec![0x41; 16]);
    assert_eq!(ev.idempotency_digest, vec![0x1D; 32]);
    let Some(Details::TopMembershipChanged(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("not top.membership.changed");
    };
    assert_eq!(
        (
            m.member.as_slice(),
            m.cluster_epoch,
            m.status,
            m.released_by.is_empty(),
            m.release_tso
        ),
        (&N[..], 1, TopMembershipStatus::Declared as i32, true, 0)
    );
    let idem = of_family(&writes, ADMIN_DOMAIN, 0x0B);
    assert_eq!(idem.len(), 1);
    let stored = decode_system_idempotency(&w.ikey, &idem[0].1).unwrap();
    assert_eq!(
        (
            stored.status,
            stored.etag_revision,
            stored.audit_commit_order,
            stored.resource_id.as_slice(),
            stored.operation.as_str(),
            stored.audit_event_id.as_slice()
        ),
        (200, Some(1), 5, &N[..], DECLARE_OPERATION, &[0xA9; 16][..])
    );
    // the GET over the committed state: N is DeclaredApi
    let w = w.after(&writes);
    let (rec, rev) = decode_cluster_membership(&w.rkey, w.record.as_deref().unwrap()).unwrap();
    assert_eq!(rev, 1);
    assert_eq!(
        rec.member(&N).map(Member::member_state),
        Some(MemberState::DeclaredApi)
    );
}

/// The amendment's no-op, ALLOW: a new key and the matching tag over a record where N is already DeclaredApi answers
/// the unchanged revision and still writes its `0x0B` record and one audit row (the INV-MGT-12 audit_ref holds), and no
/// `0x22` write (no revision bump). Over a record holding other members, a declare appends N and moves nothing else.
#[test]
fn s623_m9_2_a_no_op_declare_writes_its_key_and_one_audit_row_and_no_revision_bump() {
    let ids = audit_ids();
    let rec = ClusterMembership {
        cluster_epoch: 2,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![Member::declared_api(N)],
    };
    let w = World::new().with_record(&rec, 4);
    let (out, writes) = w.apply(&declare(4, &ids)).unwrap();
    assert_eq!(
        (out.revision, out.changed, out.replayed, out.audit_seq),
        (4, false, false, 5)
    );
    assert!(
        of_family(&writes, INFRA, 0x22).is_empty(),
        "no revision bump"
    );
    assert_eq!(of_family(&writes, INFRA, 0x12).len(), 1, "one audit row");
    assert_eq!(of_family(&writes, ADMIN_DOMAIN, 0x0B).len(), 1);
    // an append over a record with another member: only N is added, at the next revision, the epoch kept
    let other = ClusterMembership {
        members: vec![Member::seeded(X)],
        ..rec
    };
    let w = World::new().with_record(&other, 4);
    let (out, writes) = w.apply(&declare(4, &ids)).unwrap();
    assert_eq!((out.revision, out.changed), (5, true));
    let (next, _) =
        decode_cluster_membership(&w.rkey, &of_family(&writes, INFRA, 0x22)[0].1).unwrap();
    assert_eq!(
        next.members,
        vec![Member::seeded(X), Member::declared_api(N)]
    );
    assert_eq!(next.cluster_epoch, 2);
}

/// The amendment's replay order, ALLOW and DENY: the same key and digest answer the stored outcome (revision 1, the
/// first audit row) with nothing written, even after the tag moved (the record is now at revision 2 and the request
/// still says `"r0"`); the same key with another body (another binding digest) is `ERR_IDEMPOTENCY_KEY_REUSED` with
/// nothing written.
#[test]
fn s623_m9_2_a_replay_answers_the_stored_outcome_and_another_body_is_refused() {
    let ids = audit_ids();
    let w = World::new();
    let (_, writes) = w.apply(&declare(0, &ids)).unwrap();
    let mut w = w.after(&writes);
    // the tag moved after the first commit: another declare took the record to revision 2
    let moved = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![Member::declared_api(N), Member::declared_api(X)],
    };
    w.record = Some(encode_cluster_membership(&w.rkey, &moved, 2).unwrap());
    let (out, writes) = w.apply(&declare(0, &ids)).unwrap();
    assert_eq!(
        out,
        MemberDeclared {
            revision: 1,
            audit_event_id: [0xA9; 16],
            audit_seq: 5,
            replayed: true,
            changed: false,
        }
    );
    assert!(writes.is_empty(), "a replay writes nothing");
    let mut other_body = declare(0, &ids);
    other_body.binding_digest = [0xD2; 32];
    assert_eq!(
        w.apply(&other_body).map_err(|e| e.code()),
        Err(err::ERR_IDEMPOTENCY_KEY_REUSED),
        "another body under the same key: nothing written"
    );
}

/// R18 DENY (interim, security): no `0x04` row, a row not Active, a stale `principal_state_generation`, a principal
/// homed in a tenant, a row that does not decode, and another principal's row are each `AUZ_DENIED` with nothing
/// written, checked before the replay (a once-valid key does not outlive its principal). ALLOW is the test above.
#[test]
fn s623_m9_2_only_an_active_system_principal_at_its_generation_declares() {
    let ids = audit_ids();
    let w = World::new();
    let rows: [(&str, Option<Vec<u8>>); 5] = [
        ("no row", None),
        (
            "suspended",
            Some(principal_value(&w.pkey, &principal(2, PSG, Vec::new()))),
        ),
        (
            "stale generation",
            Some(principal_value(
                &w.pkey,
                &principal(PRINCIPAL_ACTIVE, PSG + 1, Vec::new()),
            )),
        ),
        (
            "tenant home",
            Some(principal_value(
                &w.pkey,
                &principal(PRINCIPAL_ACTIVE, PSG, vec![0x61; 16]),
            )),
        ),
        ("corrupt", Some(b"junk".to_vec())),
    ];
    for (what, row) in rows {
        let mut w = World::new();
        w.principal = row;
        assert_eq!(
            w.apply(&declare(0, &ids)).map_err(|e| e.code()),
            Err(auz::AUZ_DENIED),
            "{what}"
        );
    }
    // another principal's row under this key (a row whose body names someone else)
    let mut w = World::new();
    let mut someone = principal(PRINCIPAL_ACTIVE, PSG, Vec::new());
    someone.principal_id = vec![0x5B; 16];
    w.principal = Some(principal_value(&w.pkey, &someone));
    assert_eq!(
        w.apply(&declare(0, &ids)).map_err(|e| e.code()),
        Err(auz::AUZ_DENIED)
    );
    // before the replay: a committed key whose principal is no longer Active is refused, not replayed
    let w = World::new();
    let (_, writes) = w.apply(&declare(0, &ids)).unwrap();
    let mut w = w.after(&writes);
    w.principal = Some(principal_value(&w.pkey, &principal(2, PSG, Vec::new())));
    assert_eq!(
        w.apply(&declare(0, &ids)).map_err(|e| e.code()),
        Err(auz::AUZ_DENIED)
    );
    // the read's check is the same one
    let w = World::new();
    assert!(system_admin_check(&w.pkey, w.principal.as_deref(), &actor_id(), PSG).is_ok());
    assert_eq!(
        system_admin_check(&w.pkey, w.principal.as_deref(), &actor_id(), PSG + 1)
            .map_err(|e| e.code()),
        Err(auz::AUZ_DENIED)
    );
}

/// R19 DENY: a stale tag is `ERR_REVISION_CONFLICT` with nothing written: `"r0"` over an existing record, and a tag
/// above or below the record's revision. A node with an entry in another state (Joining, Declared-seeded, Fenced) is
/// `DM_ILLEGAL_TRANSITION`, nothing written. ALLOW: the matching tag (above).
#[test]
fn s623_m9_2_a_stale_tag_or_another_state_writes_nothing() {
    let ids = audit_ids();
    let rec = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![Member::seeded(X)],
    };
    let w = World::new().with_record(&rec, 3);
    for tag in [0, 2, 4] {
        assert_eq!(
            w.apply(&declare(tag, &ids)).map_err(|e| e.code()),
            Err(err::ERR_REVISION_CONFLICT),
            "r{tag}"
        );
    }
    assert!(w.apply(&declare(3, &ids)).is_ok());
    for state in [
        MemberState::Joining,
        MemberState::DeclaredSeeded,
        MemberState::Fenced,
    ] {
        let mut m = Member::declared_api(N);
        m.state = state as i32;
        if state == MemberState::Joining {
            m.instance_generation = 1;
            m.protocol = 1;
        }
        let r = ClusterMembership {
            members: vec![m],
            ..rec.clone()
        };
        let w = World::new().with_record(&r, 3);
        assert_eq!(
            w.apply(&declare(3, &ids)).map_err(|e| e.code()),
            Err(dm::DM_ILLEGAL_TRANSITION),
            "{state:?}"
        );
    }
}

/// D3-b DENY (nv-stx's condition, and its confirmation's test expectation): a refusal of any one of the three writes
/// writes none of them. At the reserve's mutation floor (head next_seq 923, lag 922) and at the recovery floor the
/// declare is `TEL_AUDIT_RESERVE_FULL`; a row already at the head's next_seq is `MD_VALUE_MALFORMED`; a record already
/// at MEMBERS_MAX refuses the `0x22` write (`MD_BOUND_EXCEEDED`); a `0x0B` record its codec refuses (a zero commit time)
/// refuses the declare. Each answers an error, so the transaction puts nothing: the `0x22` revision stays where it was
/// (the world after the refusal still holds revision 3) and no `0x0B` record exists. ALLOW: lag 921 (warn) is admitted.
#[test]
fn s623_m9_2_a_refused_write_of_the_three_refuses_the_declare_and_writes_nothing() {
    let ids = audit_ids();
    let rec = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![Member::seeded(X)],
    };
    let at = |next_seq: u64| {
        let mut w = World::new().with_record(&rec, 3);
        w.head = Some(head_at(&w.hkey, next_seq));
        w
    };
    // ALLOW: lag 921
    assert_eq!(at(922).apply(&declare(3, &ids)).unwrap().0.audit_seq, 922);
    for n in [923, 1005] {
        let w = at(n);
        let r = w.apply(&declare(3, &ids));
        assert_eq!(
            r.as_ref().map_err(|e| e.code()).map(drop),
            Err(tel::TEL_AUDIT_RESERVE_FULL),
            "next_seq {n}"
        );
        // the transaction puts nothing: the record keeps revision 3 and no 0x0B record is written
        let w = w.after(&r.map(|(_, w)| w).unwrap_or_default());
        let (_, rev) = decode_cluster_membership(&w.rkey, w.record.as_deref().unwrap()).unwrap();
        assert_eq!(rev, 3, "0x22 revision unchanged");
        assert!(w.idem.is_none(), "no 0x0B record");
    }
    let mut w = World::new().with_record(&rec, 3);
    w.row_at_next = true;
    assert_eq!(
        w.apply(&declare(3, &ids)).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
    // the 0x22 write refused: a full record
    let full = ClusterMembership {
        members: (0..MEMBERS_MAX)
            .map(|i| {
                let mut b = [0x10; 16];
                b[..8].copy_from_slice(&(u64::try_from(i).unwrap() + 1).to_be_bytes());
                Member::seeded(b)
            })
            .collect(),
        ..rec.clone()
    };
    let w = World::new().with_record(&full, 3);
    assert_eq!(
        w.apply(&declare(3, &ids)).map_err(|e| e.code()),
        Err(md::MD_BOUND_EXCEEDED)
    );
    // the 0x0B write refused: its codec refuses the record
    let w = World::new().with_record(&rec, 3);
    let mut d = declare(3, &ids);
    d.committed_unix_ms = 0;
    assert_eq!(
        w.apply(&d).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
}
