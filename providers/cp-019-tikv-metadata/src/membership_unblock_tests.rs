//! q163 = B: the list expiry's pure halves over the values its transaction reads locked (`list_expiry_apply`,
//! `list_expiry_step`). Security-relevant (M8, a write of another member's entry): each DENY has its ALLOW on the same
//! fixture. Never integration evidence (INV-MD-46).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use super::*;
use nv_stx_errors::{md, tel};
use nv_stx_metadata::records::admin_audit::AdminAuditHead;
use nv_stx_metadata::records::cluster_membership::{Member, MemberState};
use nv_stx_metadata::records::infra_audit::{
    decode_infra_audit_event, encode_infra_audit_head, infra_audit_event_key, infra_audit_head_key,
};
use nv_stx_metadata::records::member_lease::{MemberLease, encode_member_lease};
use nv_stx_telemetry::audit::proto::{
    TopMembershipChanged, TopMembershipKeyRange, TopMembershipStatus, audit_details::Details,
    audit_source::Source,
};
use nv_stx_types::id::AuditEventId;

const X: [u8; 16] = [0x58; 16];
const Y: [u8; 16] = [0x59; 16];
const Z: [u8; 16] = [0x5A; 16];
const W: [u8; 16] = [0x57; 16];
const B1: [u8; 16] = [0x0B; 16];
const B2: [u8; 16] = [0x0C; 16];
/// The expiry transaction's start TSO.
const S: u64 = 463_877_204_291_158_100;

fn entry(n: [u8; 16], s: MemberState, generation: u64) -> Member {
    Member {
        node: n.to_vec(),
        state: s as i32,
        instance_generation: generation,
        protocol: 3,
        fenced_at_generation: if s == MemberState::Fenced {
            generation
        } else {
            0
        },
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    }
}

/// X and W Active, V (0x56) Joining; Y Fenced listing B1 and B2; Z Fenced with `pending_all`; floor 3, epoch 6.
fn record() -> ClusterMembership {
    ClusterMembership {
        cluster_epoch: 6,
        protocol_floor: 3,
        created_on_empty: false,
        members: vec![
            entry(X, MemberState::Active, 2),
            Member {
                windowless_acks: true,
                pending_buckets: vec![B1.to_vec(), B2.to_vec()],
                ..entry(Y, MemberState::Fenced, 4)
            },
            Member {
                windowless_acks: true,
                pending_all: true,
                ..entry(Z, MemberState::Fenced, 5)
            },
            entry(W, MemberState::Active, 3),
            entry([0x56; 16], MemberState::Joining, 1),
        ],
    }
}

/// The store the transaction reads: key -> value (the record at revision 7, Y's and Z's fenced lease rows at
/// revision 11, the infrastructure head at `next_seq` 5).
type Store = BTreeMap<Vec<u8>, Vec<u8>>;

fn ids(n: u8) -> crate::membership_audit::ReleaseAuditIds {
    crate::membership_audit::ReleaseAuditIds {
        event_id: AuditEventId::from_bytes([n; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    }
}

fn store_with_head(next_seq: u64) -> Store {
    let mut st = Store::new();
    let rkey = cluster_membership_key().unwrap();
    st.insert(
        rkey.clone(),
        encode_cluster_membership(&rkey, &record(), 7).unwrap(),
    );
    for (n, g) in [(Y, 4), (Z, 5)] {
        let lkey = member_lease_key(&n).unwrap();
        let row = MemberLease {
            node: n.to_vec(),
            instance: vec![0xA1; 16],
            generation: g,
            renew_seq: 9,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: g,
        };
        st.insert(lkey.clone(), encode_member_lease(&lkey, &row, 11).unwrap());
    }
    let hkey = infra_audit_head_key(0).unwrap();
    st.insert(
        hkey.clone(),
        encode_infra_audit_head(&hkey, &AdminAuditHead { next_seq }, next_seq - 1).unwrap(),
    );
    st
}

/// One run of the transaction's pure half over `st` (one bed namespace, no window row of the victim), as
/// `expire_fenced_list` reads it: the record, the victim's lease row, its window row, the head and the row at its
/// `next_seq`.
fn run(
    st: &Store,
    writer: [u8; 16],
    victim: [u8; 16],
    expected: u64,
    seen: (Option<u64>, Vec<Option<u64>>),
    n: u8,
) -> Result<(ListExpiryOutcome, Writes), MdError> {
    use nv_stx_metadata::authority::NamespaceKey as _;
    let rkey = cluster_membership_key().unwrap();
    let lkey = member_lease_key(&victim).unwrap();
    let hkey = infra_audit_head_key(0).unwrap();
    let ns = NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x31; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x32; 16]).unwrap(),
    };
    let wkey = NodeWindowKey {
        node: nv_stx_types::id::NodeId::from_bytes(victim).unwrap(),
    }
    .encode_in(&ns)
    .unwrap();
    let windows = vec![(ns, wkey.clone(), st.get(&wkey).cloned())];
    let head = st.get(&hkey).cloned();
    let (next, _) = crate::membership_audit::infra_head(&hkey, head.as_deref()).unwrap();
    let row_at_next = st.contains_key(&infra_audit_event_key(0, next).unwrap());
    let ids = ids(n);
    list_expiry_apply(
        (&rkey, st.get(&rkey).map(Vec::as_slice)),
        (&lkey, st.get(&lkey).map(Vec::as_slice)),
        &windows,
        &writer,
        &victim,
        expected,
        seen,
        S,
        &ReleaseAudit {
            head: (&hkey, head.as_deref()),
            row_at_next,
            sealed_through: 0,
            ids: &ids,
        },
    )
}

/// The observation of an unchanged victim: its lease row at revision 11, no window row.
fn unchanged() -> (Option<u64>, Vec<Option<u64>>) {
    (Some(11), vec![None])
}

/// The infrastructure AuditEvent rows (family 0x12) of `st` or of a write set.
fn events<'a>(
    rows: impl IntoIterator<Item = (&'a Vec<u8>, &'a Vec<u8>)>,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    rows.into_iter()
        .filter(|(k, _)| k.get(2) == Some(&0x12))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The decoded `top.membership.changed` details of a stored event row, its action and its source node.
fn details(key: &[u8], value: &[u8]) -> (TopMembershipChanged, u32, Vec<u8>) {
    let (body, _) = decode_infra_audit_event(key, value).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(body.as_bytes()).unwrap();
    let ev = decoded.event();
    assert_eq!(
        ev.kind_code,
        nv_stx_telemetry::audit::kinds::TOP_MEMBERSHIP_CHANGED
    );
    let Some(Source::Live(src)) = ev.source.as_ref().and_then(|s| s.source.as_ref()) else {
        panic!("not a live source: {:?}", ev.source);
    };
    let Some(Details::TopMembershipChanged(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("not top.membership.changed: {:?}", ev.details);
    };
    (m.clone(), ev.action, src.node_id.clone())
}

/// q163 = B ALLOW. X (Active) expires the Fenced Y's list, unchanged since the observation: the record at revision 8
/// with exactly `expired_list_record` (Y's list cleared, everything else kept), and ONE LIST_EXPIRED record at the
/// head's `next_seq` 5 naming Y, X as the expiring member, the expiry's TSO, no count, both buckets in order and the
/// whole-bucket key range (action 111, source X). Z's `pending_all` list expires to a record with `expired_all` and no
/// bucket named.
#[test]
fn q163_b_the_expiry_clears_the_list_and_writes_one_record_naming_every_bucket() {
    let st = store_with_head(5);
    let (out, writes) = run(&st, X, Y, 7, unchanged(), 1).unwrap();
    assert_eq!(
        out,
        ListExpiryOutcome::Expired {
            buckets: vec![B1, B2],
            all: false,
            cluster_epoch: 6,
            audit_seq: 5
        }
    );
    let rkey = cluster_membership_key().unwrap();
    let rec = writes.iter().find(|(k, _)| *k == rkey).unwrap();
    let (new, rev) = decode_cluster_membership(&rkey, &rec.1).unwrap();
    assert_eq!(rev, 8);
    assert_eq!(new, expired_list_record(&record(), &Y).unwrap());
    assert!(!new.member(&Y).unwrap().lists_pending());
    let ev = events(writes.iter().map(|(k, v)| (k, v)));
    assert_eq!(ev.len(), 1, "exactly one record per expiry");
    assert_eq!(ev[0].0, infra_audit_event_key(0, 5).unwrap());
    assert_eq!(
        writes.len(),
        3,
        "the record, the event and the head, nothing else"
    );
    let (m, action, source) = details(&ev[0].0, &ev[0].1);
    assert_eq!((action, source.as_slice()), (111, &X[..]));
    assert_eq!(
        m,
        TopMembershipChanged {
            member: Y.to_vec(),
            cluster_epoch: 6,
            status: TopMembershipStatus::ListExpired as i32,
            release_tso: S,
            released_by: X.to_vec(),
            expired_buckets: [B1, B2].concat(),
            expired_all: false,
            key_range: TopMembershipKeyRange::WholeBucket as i32,
            ..Default::default()
        }
    );
    // pending_all: every bucket, none named
    let (out, writes) = run(&st, W, Z, 7, unchanged(), 2).unwrap();
    assert_eq!(
        out,
        ListExpiryOutcome::Expired {
            buckets: Vec::new(),
            all: true,
            cluster_epoch: 6,
            audit_seq: 5
        }
    );
    let ev = events(writes.iter().map(|(k, v)| (k, v)));
    let (m, _, source) = details(&ev[0].0, &ev[0].1);
    assert_eq!(source, W.to_vec());
    assert!(m.expired_all && m.expired_buckets.is_empty());
    assert_eq!(m.key_range, TopMembershipKeyRange::WholeBucket as i32);
}

/// q163 = B, once per listing (crash and retry, a second member). The expiry's writes are applied to the store (a
/// commit, or an unknown outcome that committed); then X's retry over the revision it read is `Changed`, its retry over
/// the new revision and W's expiry over it are `NotAllowed`: none writes anything, so the store keeps ONE record. A
/// crash before the commit (writes dropped) and a retry: the same record and one event, with the same bytes for the
/// membership record. DENY (`Changed`, nothing written): the victim's lease row moved (it returned: its rejoin), or a
/// window row appeared, since the observation.
#[test]
fn q163_b_the_expiry_is_idempotent_and_writes_one_record_whatever_retries() {
    let mut st = store_with_head(5);
    let (_, first) = run(&st, X, Y, 7, unchanged(), 1).unwrap();
    // a crash before the commit: nothing in the store; the retry writes the same record bytes and one event
    let (out, again) = run(&st, X, Y, 7, unchanged(), 3).unwrap();
    assert!(matches!(
        out,
        ListExpiryOutcome::Expired { audit_seq: 5, .. }
    ));
    let rkey = cluster_membership_key().unwrap();
    let rec_of = |w: &Writes| w.iter().find(|(k, _)| *k == rkey).unwrap().1.clone();
    assert_eq!(rec_of(&first), rec_of(&again), "the record ends the same");
    // the commit
    st.extend(first);
    assert_eq!(events(&st).len(), 1);
    for (who, writer, expected, want) in [
        (
            "X's retry over the revision it read",
            X,
            7,
            ListExpiryOutcome::Changed,
        ),
        (
            "X's retry over the new revision",
            X,
            8,
            ListExpiryOutcome::NotAllowed,
        ),
        ("W, a second member", W, 8, ListExpiryOutcome::NotAllowed),
    ] {
        let (out, writes) = run(&st, writer, Y, expected, unchanged(), 4).unwrap();
        assert_eq!(out, want, "{who}");
        assert!(writes.is_empty(), "{who} wrote");
    }
    assert_eq!(events(&st).len(), 1, "one record for the loss");
    // DENY: the victim's lease row moved (a rejoin), a window row appeared
    let fresh = store_with_head(5);
    for seen in [
        (Some(12), vec![None]),
        (None, vec![None]),
        (Some(11), vec![Some(1)]),
    ] {
        assert_eq!(
            run(&fresh, X, Y, 7, seen.clone(), 1).unwrap(),
            (ListExpiryOutcome::Changed, Vec::new()),
            "{seen:?}"
        );
    }
}

/// q163 = B DENY (M8), each on the ALLOW fixture: a writer that is Joining, Fenced (Z), absent, or the victim itself is
/// `MD_SCOPE_VIOLATION`; a running member's list (X's own, Active) is `NotAllowed`; an absent record is `Changed`; a
/// head at the audit reserve's mutation-floor refuses the whole expiry with `TEL_AUDIT_RESERVE_FULL`. None writes
/// anything. ALLOW (the pair): the same fixture expires for X, and at the warn tier (`next_seq` 922).
#[test]
fn q163_b_only_an_active_member_expires_a_list_and_never_without_its_record() {
    let st = store_with_head(5);
    for (what, writer) in [
        ("a Joining writer", [0x56; 16]),
        ("a Fenced writer", Z),
        ("an absent writer", [0x77; 16]),
        ("the victim itself", Y),
    ] {
        assert_eq!(
            run(&st, writer, Y, 7, unchanged(), 1).map_err(|e| e.code()),
            Err(md::MD_SCOPE_VIOLATION),
            "{what}"
        );
    }
    let mut listing_x = record();
    listing_x.members[0].windowless_acks = true;
    listing_x.members[0].pending_buckets = vec![B1.to_vec()];
    assert_eq!(
        list_expiry_step(Some((&listing_x, 7)), &W, &X, 7).unwrap(),
        ListExpiryStep::NotAllowed,
        "a running member's list never expires"
    );
    assert_eq!(
        list_expiry_step(None, &X, &Y, 7).unwrap(),
        ListExpiryStep::Changed
    );
    for n in [923, 1005] {
        let full = store_with_head(n);
        assert_eq!(
            run(&full, X, Y, 7, unchanged(), 1).map_err(|e| e.code()),
            Err(tel::TEL_AUDIT_RESERVE_FULL),
            "next_seq {n}"
        );
    }
    let warn = store_with_head(922);
    assert!(matches!(
        run(&warn, X, Y, 7, unchanged(), 1).unwrap().0,
        ListExpiryOutcome::Expired { audit_seq: 922, .. }
    ));
    assert!(matches!(
        run(&st, X, Y, 7, unchanged(), 1).unwrap().0,
        ListExpiryOutcome::Expired { .. }
    ));
}
