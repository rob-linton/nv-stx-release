//! S6.23 M9-2 (M9-2b: drain and remove): the management write's pure half over the values its transaction read locked
//! (`admin_apply`), and the read's system-administrator check. Security-relevant (authz, tenancy): each DENY has its
//! ALLOW on the same fixture.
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
        self.apply_op(AdminOp::Declare, d)
    }

    fn apply_op(
        &self,
        op: AdminOp,
        d: &MemberDeclare<'_>,
    ) -> Result<(MemberDeclared, Writes), MdError> {
        admin_apply(
            op,
            &DeclareRead {
                principal: (&self.pkey, self.principal.as_deref()),
                idem: (&self.ikey, self.idem.as_deref()),
                record: (&self.rkey, self.record.as_deref()),
                head: (&self.hkey, self.head.as_deref()),
                row_at_next: self.row_at_next,
                sealed_through: 0,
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
            // SKEW-STALE-READ: a declare creates at floor 2 (`WINDOWLESS_PROTOCOL`)
            protocol_floor: 2,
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

fn running(node: [u8; 16], state: MemberState, generation: u64) -> Member {
    Member {
        node: node.to_vec(),
        state: state as i32,
        instance_generation: generation,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

/// X Active and N in `n_state`, at epoch 4, revision 7.
fn two(n: Member) -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 4,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![running(X, MemberState::Active, 2), n],
    }
}

/// The one audit event of `writes`, decoded: its action, status, cluster epoch and member.
fn event_of(writes: &Writes) -> (u32, i32, u64, Vec<u8>) {
    let events = of_family(writes, INFRA, 0x12);
    assert_eq!(events.len(), 1, "exactly one infra 0x12 row");
    let (body, _) = decode_infra_audit_event(&events[0].0, &events[0].1).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(body.as_bytes()).unwrap();
    let ev = decoded.event();
    let Some(Details::TopMembershipChanged(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("not top.membership.changed");
    };
    assert!(m.released_by.is_empty() && m.release_tso == 0);
    (ev.action, m.status, m.cluster_epoch, m.member.clone())
}

/// S6.23 M9-2b ALLOW (security pair of the DENY tests below): an Active system administrator drains N (Active, with X
/// Active too) at the record's tag: the record goes to revision 8 with N Draining and the cluster epoch 5, one DRAINING
/// row (action 114, epoch 5) and one `0x0B` record of the drain operation; then removes it once Drained (revision 9, a
/// Removed tombstone, epoch kept): one REMOVED row (action 115) and a `0x0B` record of the remove. A Joining N drains
/// too; a Fenced or DeclaredApi N is removed.
#[test]
fn s623_m9_2b_a_system_admin_drains_then_removes_a_node() {
    let ids = audit_ids();
    for n in [
        running(N, MemberState::Active, 3),
        running(N, MemberState::Joining, 3),
    ] {
        let w = World::new().with_record(&two(n.clone()), 7);
        let (out, writes) = w.apply_op(AdminOp::Drain, &declare(7, &ids)).unwrap();
        assert_eq!((out.revision, out.changed, out.replayed), (8, true, false));
        assert_eq!(writes.len(), 4, "0x22, 0x12, 0x13, 0x0B");
        let (rec, rev) =
            decode_cluster_membership(&w.rkey, &of_family(&writes, INFRA, 0x22)[0].1).unwrap();
        assert_eq!((rev, rec.cluster_epoch), (8, 5));
        assert_eq!(
            rec.member(&N).unwrap(),
            &Member {
                state: MemberState::Draining as i32,
                ..n.clone()
            }
        );
        assert_eq!(
            event_of(&writes),
            (114, TopMembershipStatus::Draining as i32, 5, N.to_vec())
        );
        let idem = of_family(&writes, ADMIN_DOMAIN, 0x0B);
        let stored = decode_system_idempotency(&w.ikey, &idem[0].1).unwrap();
        assert_eq!(
            (stored.operation.as_str(), stored.etag_revision),
            (DRAIN_OPERATION, Some(8))
        );
    }
    let mut fenced = running(N, MemberState::Fenced, 3);
    fenced.fenced_at_generation = 3;
    for n in [
        running(N, MemberState::Drained, 3),
        fenced,
        Member::declared_api(N),
    ] {
        let w = World::new().with_record(&two(n.clone()), 8);
        let (out, writes) = w.apply_op(AdminOp::Remove, &declare(8, &ids)).unwrap();
        assert_eq!((out.revision, out.changed), (9, true));
        let (rec, rev) =
            decode_cluster_membership(&w.rkey, &of_family(&writes, INFRA, 0x22)[0].1).unwrap();
        assert_eq!((rev, rec.cluster_epoch), (9, 4));
        let m = rec.member(&N).unwrap();
        assert_eq!(
            (m.member_state(), m.fenced_at_generation),
            (MemberState::Removed, 0)
        );
        assert_eq!(
            event_of(&writes),
            (115, TopMembershipStatus::Removed as i32, 4, N.to_vec())
        );
        let stored =
            decode_system_idempotency(&w.ikey, &of_family(&writes, ADMIN_DOMAIN, 0x0B)[0].1)
                .unwrap();
        assert_eq!(stored.operation, REMOVE_OPERATION);
    }
}

/// S6.23 M9-2b no-ops (nv-stx's SEAM-03 condition 1c): a drain of a Draining N and a remove of a Removed N each answer
/// the unchanged revision with no `0x22` write, and still write their `0x0B` record and one audit row.
#[test]
fn s623_m9_2b_a_no_op_drain_or_remove_writes_its_key_and_one_audit_row() {
    let ids = audit_ids();
    for (op, state, status) in [
        (
            AdminOp::Drain,
            MemberState::Draining,
            TopMembershipStatus::Draining,
        ),
        (
            AdminOp::Remove,
            MemberState::Removed,
            TopMembershipStatus::Removed,
        ),
    ] {
        let w = World::new().with_record(&two(running(N, state, 3)), 6);
        let (out, writes) = w.apply_op(op, &declare(6, &ids)).unwrap();
        assert_eq!((out.revision, out.changed, out.replayed), (6, false, false));
        assert!(
            of_family(&writes, INFRA, 0x22).is_empty(),
            "{op:?}: no revision bump"
        );
        assert_eq!(event_of(&writes).1, status as i32, "{op:?}");
        assert_eq!(of_family(&writes, ADMIN_DOMAIN, 0x0B).len(), 1, "{op:?}");
    }
}

/// S6.23 M9-2b DENY (nothing written for any): `"r0"` on a drain or remove, with no record and over one; a stale tag;
/// no entry for the node (`ERR_CONCEALED_NOT_FOUND`); drain from DeclaredApi, DeclaredSeeded, Drained, Fenced or Removed
/// and remove from Active, Joining, Draining or DeclaredSeeded (`DM_ILLEGAL_TRANSITION`); a declare of a Removed node
/// (terminal). ALLOW: the matching tag on a movable state (the test above).
#[test]
fn s623_m9_2b_drain_and_remove_refuse_r0_absent_and_other_states() {
    let ids = audit_ids();
    for op in [AdminOp::Drain, AdminOp::Remove] {
        assert_eq!(
            World::new()
                .apply_op(op, &declare(0, &ids))
                .map_err(|e| e.code())
                .map(drop),
            Err(err::ERR_REVISION_CONFLICT),
            "{op:?} r0 over no record"
        );
        let w = World::new().with_record(&two(running(N, MemberState::Active, 3)), 7);
        for tag in [0, 6, 8] {
            assert_eq!(
                w.apply_op(op, &declare(tag, &ids))
                    .map_err(|e| e.code())
                    .map(drop),
                Err(err::ERR_REVISION_CONFLICT),
                "{op:?} r{tag}"
            );
        }
        let absent = ClusterMembership {
            members: vec![running(X, MemberState::Active, 2)],
            ..two(Member::seeded(N))
        };
        assert_eq!(
            World::new()
                .with_record(&absent, 7)
                .apply_op(op, &declare(7, &ids))
                .map_err(|e| e.code())
                .map(drop),
            Err(err::ERR_CONCEALED_NOT_FOUND),
            "{op:?} no entry"
        );
    }
    let mut fenced = running(N, MemberState::Fenced, 3);
    fenced.fenced_at_generation = 3;
    let refused = |op: AdminOp, n: Member| {
        World::new()
            .with_record(&two(n), 7)
            .apply_op(op, &declare(7, &ids))
            .map_err(|e| e.code())
            .map(drop)
    };
    for n in [
        Member::declared_api(N),
        Member::seeded(N),
        running(N, MemberState::Drained, 3),
        fenced,
        running(N, MemberState::Removed, 3),
    ] {
        assert_eq!(
            refused(AdminOp::Drain, n.clone()),
            Err(dm::DM_ILLEGAL_TRANSITION),
            "drain {n:?}"
        );
    }
    for n in [
        running(N, MemberState::Active, 3),
        running(N, MemberState::Joining, 3),
        running(N, MemberState::Draining, 3),
        Member::seeded(N),
    ] {
        assert_eq!(
            refused(AdminOp::Remove, n.clone()),
            Err(dm::DM_ILLEGAL_TRANSITION),
            "remove {n:?}"
        );
    }
    assert_eq!(
        refused(AdminOp::Declare, running(N, MemberState::Removed, 3)),
        Err(dm::DM_ILLEGAL_TRANSITION),
        "a Removed node is never declared again"
    );
}

/// q162 C2 (C1 review M2, the default dead-disk policy). DENY: the remove of a Fenced N that still lists pending buckets
/// (or `pending_all`) is `DM_ILLEGAL_TRANSITION` with its detail, nothing written. ALLOW: the same Fenced N with no list
/// is removed.
#[test]
fn q162_c2_a_fenced_member_that_still_lists_is_never_removed() {
    let ids = audit_ids();
    let fenced = |buckets: Vec<Vec<u8>>, all: bool| ClusterMembership {
        protocol_floor: 3,
        ..two(Member {
            fenced_at_generation: 3,
            windowless_acks: true,
            pending_buckets: buckets,
            pending_all: all,
            ..running(N, MemberState::Fenced, 3)
        })
    };
    for (what, r) in [
        ("a list", fenced(vec![vec![0x42; 16]], false)),
        ("pending_all", fenced(Vec::new(), true)),
    ] {
        let e = World::new()
            .with_record(&r, 7)
            .apply_op(AdminOp::Remove, &declare(7, &ids))
            .unwrap_err();
        assert_eq!(e.code(), dm::DM_ILLEGAL_TRANSITION, "{what}");
        assert_eq!(
            membership_detail(&e),
            Some("a Fenced member that still lists pending buckets"),
            "{what}"
        );
    }
    let (_, writes) = World::new()
        .with_record(&fenced(Vec::new(), false), 7)
        .apply_op(AdminOp::Remove, &declare(7, &ids))
        .unwrap();
    let w = World::new();
    let (after, _) =
        decode_cluster_membership(&w.rkey, &of_family(&writes, INFRA, 0x22)[0].1).unwrap();
    assert_eq!(
        after.member(&N).map(Member::member_state),
        Some(MemberState::Removed)
    );
}

/// S6.23 M9-2b, the SEAM-11 guard (R28 (e)), counted over the record this transaction read locked. DENY: draining the
/// only Active member is `DM_ILLEGAL_TRANSITION` with the detail "the last Active member", nothing written. ALLOW: with
/// X Active as well it drains. The race, serialised as CP-019's pessimistic lock serialises it: two drains of the last
/// two Active members under two keys, the second over the record the first committed, pass exactly once; the second is
/// refused with the detail and writes nothing.
#[test]
fn s623_m9_2b_the_last_active_member_is_never_drained() {
    let ids = audit_ids();
    let lone = ClusterMembership {
        members: vec![
            running(X, MemberState::Joining, 2),
            running(N, MemberState::Active, 3),
        ],
        ..two(Member::seeded(N))
    };
    let e = World::new()
        .with_record(&lone, 7)
        .apply_op(AdminOp::Drain, &declare(7, &ids))
        .unwrap_err();
    assert_eq!(e.code(), dm::DM_ILLEGAL_TRANSITION);
    assert_eq!(membership_detail(&e), Some("the last Active member"));
    // ALLOW: another Active member exists
    let both = two(running(N, MemberState::Active, 3));
    let w = World::new().with_record(&both, 7);
    let (_, writes) = w.apply_op(AdminOp::Drain, &declare(7, &ids)).unwrap();
    // the second drain (another key, so a fresh 0x0B slot) over the committed record: X is now the last Active member
    let (after, rev) =
        decode_cluster_membership(&w.rkey, &of_family(&writes, INFRA, 0x22)[0].1).unwrap();
    let mut d = declare(rev, &ids);
    d.node = NodeId::from_bytes(X).unwrap();
    let e = World::new()
        .with_record(&after, rev)
        .apply_op(AdminOp::Drain, &d)
        .unwrap_err();
    assert_eq!(e.code(), dm::DM_ILLEGAL_TRANSITION);
    assert_eq!(membership_detail(&e), Some("the last Active member"));
}

/// S6.23 M9-2b DENY: a declare's key reused on a drain (another operation: the agent's digest binds it, and the stored
/// record names it) is `ERR_IDEMPOTENCY_KEY_REUSED` with nothing written, whatever digest it carries; a drain at the
/// audit reserve's floor is `TEL_AUDIT_RESERVE_FULL`, the revision unchanged. ALLOW: the same drain at lag 921.
#[test]
fn s623_m9_2b_a_reused_key_or_a_full_reserve_writes_nothing() {
    let ids = audit_ids();
    let w = World::new();
    let (_, writes) = w.apply(&declare(0, &ids)).unwrap();
    let w = w.after(&writes);
    for digest in [DIGEST, [0xD2; 32]] {
        let mut d = declare(1, &ids);
        d.binding_digest = digest;
        assert_eq!(
            w.apply_op(AdminOp::Drain, &d)
                .map_err(|e| e.code())
                .map(drop),
            Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
        );
    }
    let rec = two(running(N, MemberState::Active, 3));
    let at = |next_seq: u64| {
        let mut w = World::new().with_record(&rec, 7);
        w.head = Some(head_at(&w.hkey, next_seq));
        w
    };
    assert!(at(922).apply_op(AdminOp::Drain, &declare(7, &ids)).is_ok());
    let w = at(923);
    let r = w.apply_op(AdminOp::Drain, &declare(7, &ids));
    assert_eq!(
        r.as_ref().map_err(|e| e.code()).map(drop),
        Err(tel::TEL_AUDIT_RESERVE_FULL)
    );
    let w = w.after(&r.map(|(_, w)| w).unwrap_or_default());
    let (_, rev) = decode_cluster_membership(&w.rkey, w.record.as_deref().unwrap()).unwrap();
    assert_eq!(rev, 7, "0x22 revision unchanged");
    assert!(w.idem.is_none());
}

/// S6.23 M9-2b (nv-stx's SEAM-03 condition 4a): Removed tombstones count toward the 256 members. DENY: a declare over a
/// record of 256 entries, 200 of them tombstones, is `MD_BOUND_EXCEEDED` with a detail naming the 200 tombstones, never
/// silent, nothing written. ALLOW: at 255 entries the declare appends.
#[test]
fn s623_m9_2b_tombstones_count_toward_the_member_bound() {
    let ids = audit_ids();
    let member = |i: usize| {
        let mut b = [0x10; 16];
        b[..8].copy_from_slice(&(u64::try_from(i).unwrap() + 1).to_be_bytes());
        if i < 200 {
            running(b, MemberState::Removed, 1)
        } else {
            Member::declared_api(b)
        }
    };
    let full = ClusterMembership {
        members: (0..MEMBERS_MAX).map(member).collect(),
        ..two(Member::seeded(N))
    };
    let e = World::new()
        .with_record(&full, 3)
        .apply(&declare(3, &ids))
        .unwrap_err();
    assert_eq!(e.code(), md::MD_BOUND_EXCEEDED);
    assert_eq!(
        membership_detail(&e),
        Some("the record holds 256 members, 200 of them Removed tombstones")
    );
    let mut room = full.clone();
    room.members.pop();
    assert!(
        World::new()
            .with_record(&room, 3)
            .apply(&declare(3, &ids))
            .is_ok()
    );
}

/// SKEW-STALE-READ (nv-stx3's R38), the product node's own seed and self-add through
/// `authority::product_membership_apply`. ALLOW: a seed over no record writes the record and exactly one SEEDED row
/// (action 133, a system actor, the member is the writer, the record's epoch); a self-add over a record not naming the
/// writer writes it and exactly one SELF_ADDED row (action 134); a join of an entry the record already names writes the
/// record and no row. DENY: at the reserve's mutation floor (lag 922) a seed or a self-add is `TEL_AUDIT_RESERVE_FULL`
/// with nothing written; a lost seed race (the record now present) is `MD_CONFLICT`, nothing written.
#[test]
fn skew_a_product_seed_or_self_add_writes_exactly_one_audit_row_in_its_transaction() {
    use crate::authority::{HeadRead, product_membership_apply};
    use crate::membership_audit::{ReleaseAuditIds, SelfChange};
    let ids = ReleaseAuditIds {
        event_id: AuditEventId::from_bytes([0xAB; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    };
    let joining = |n: [u8; 16]| Member {
        protocol: 2,
        ..running(n, MemberState::Joining, 1)
    };
    let w = World::new();
    let apply =
        |stored: Option<&[u8]>, expected: Option<u64>, new: &ClusterMembership, next_seq: u64| {
            let head = head_at(&w.hkey, next_seq);
            product_membership_apply(
                &w.rkey,
                stored,
                &X,
                expected,
                new,
                HeadRead {
                    key: &w.hkey,
                    value: Some(&head),
                    row_at_next: false,
                    sealed_through: 0,
                },
                &ids,
            )
        };
    // ALLOW: the seed
    let seeded = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 2,
        created_on_empty: false,
        members: vec![joining(X), Member::seeded(N)],
    };
    let (rev, change, writes) = apply(None, None, &seeded, 5).unwrap();
    assert_eq!((rev, change), (1, Some(SelfChange::Seeded)));
    assert_eq!(writes.len(), 3, "0x22, 0x12, 0x13");
    assert_eq!(
        event_of(&writes),
        (133, TopMembershipStatus::Seeded as i32, 1, X.to_vec())
    );
    let events = of_family(&writes, INFRA, 0x12);
    let (body, _) = decode_infra_audit_event(&events[0].0, &events[0].1).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(body.as_bytes()).unwrap();
    assert!(matches!(
        decoded.event().actor.as_ref().and_then(|a| a.actor.as_ref()),
        Some(actor::Actor::System(s)) if s.service == "nv-stx-storage"
    ));
    // ALLOW: the self-add (the record names N only)
    let other = ClusterMembership {
        cluster_epoch: 3,
        members: vec![Member::declared_api(N)],
        ..seeded.clone()
    };
    let stored = encode_cluster_membership(&w.rkey, &other, 4).unwrap();
    let mut added = other.clone();
    added.members.push(joining(X));
    let (rev, change, writes) = apply(Some(&stored), Some(4), &added, 5).unwrap();
    assert_eq!((rev, change), (5, Some(SelfChange::SelfAdded)));
    assert_eq!(
        event_of(&writes),
        (134, TopMembershipStatus::SelfAdded as i32, 3, X.to_vec())
    );
    // ALLOW: a join of a named entry writes no row
    let named = encode_cluster_membership(&w.rkey, &added, 5).unwrap();
    let mut active = added.clone();
    active.members[1].state = MemberState::Active as i32;
    let (_, change, writes) = apply(Some(&named), Some(5), &active, 5).unwrap();
    assert_eq!(change, None);
    assert_eq!(writes.len(), 1, "the record only");
    // DENY: the reserve at its floor: nothing written, for the seed and the self-add
    for (stored, expected, new) in [
        (None, None, &seeded),
        (Some(stored.as_slice()), Some(4), &added),
    ] {
        assert_eq!(
            apply(stored, expected, new, 923)
                .map_err(|e| e.code())
                .map(drop),
            Err(tel::TEL_AUDIT_RESERVE_FULL)
        );
    }
    // DENY: a lost seed race
    assert_eq!(
        apply(Some(&stored), None, &seeded, 5)
            .map_err(|e| e.code())
            .map(drop),
        Err(md::MD_CONFLICT)
    );
}
