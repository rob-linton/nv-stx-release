//! WP-D1-01 C3 (card half): the §3.12 checks of a console request ([`SessionAuth`]) and `con.delegation.update`
//! ([`update_delegation`]) without h2, on a card with an active binding at delegation revision 1, ceiling
//! {observe, dev}, effective set {observe, dev}. Each authz check runs both halves (nv-stx3's rulings R-C3-1..R-C3-9):
//!
//! - check 6: an unknown name, a node route and a §3.13 op with the wrong group are refused; `con.delegation.update`
//!   is served;
//! - check 7: `con.transfer.offer` (group transfer) is refused outside the effective set and passes inside it;
//!   `con.delegation.update` is exempt (R-C3-1);
//! - checks 2-5 and 9, and the stream and `seq` protocol rules;
//! - R-C3-4: proposed = current + 2 and current - 1 are `CON_BINDING_STALE` with nothing journalled; current + 1
//!   journals the `0x8021` update and `con.delegation.updated` in one batch;
//! - ceiling: an approved group outside key 12 is dropped from the effective set;
//! - R-C3-7: the same revision with a set whose effect differs is refused, the same set is replayed, both journalling
//!   nothing;
//! - R-C3-9: after the update the session refuses the old revision and serves the new one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;
use std::time::Duration;

use nv_stx_console_proto::binding::ConsoleRole;
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, DELEGATION_UPDATE_OP, DelegationUpdate, HttpMethod,
    TRANSFER_OFFER_OP,
};
use nv_stx_console_proto::envelope::{
    DEV_CAPABILITIES_GET_OP, DevBinding, DevCapabilities, console_op_group,
};
use nv_stx_console_proto::hello::ModeCode;
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S;
use nv_stx_telemetry::audit::kinds::CON_DELEGATION_UPDATED;
use nv_stx_types::id::{ConsoleId, DevSessionId, PrincipalId, RequestId};
use tokio::time::Instant;

use super::*;
use crate::mgmt::console::delegation::{ConsoleOp, SessionAuth, update_delegation};
use crate::mgmt::console::renew::RenewStore;
use crate::mgmt::console_double::{CONSOLE, Pki, mk_store};

const IDENTITY: &str = "127.0.0.1";
const LAST: u8 = 0x52;
const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x52];

/// A card with an active binding at g 1, credential generation 1, revision 1, ceiling and effective {observe, dev}.
struct DelegationCard {
    _d: TmpDir,
    journal: Arc<Mutex<dyn Journal>>,
    store: RenewStore,
}

impl DelegationCard {
    fn new(tag: &str) -> Self {
        let d = tmp(tag);
        let store_j = Store::open_settled(&jdir(&d.0), *node(LAST).as_bytes()).unwrap();
        let journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(store_j));
        let keys = mk_store(&d.0.join("mk"));
        let pki = Pki::create(&d.0.join("pki"));
        let mk = keys.public_key_spki(MK_KEY_NAME).unwrap();
        let at = WALL_MS / 1000 - 3600;
        let both = vec![ActionGroup::Observe, ActionGroup::Dev];
        let active = ConsoleBinding {
            binding_id: ConsoleBindingId::from_bytes(BINDING).unwrap(),
            console_url: format!("https://{IDENTITY}:8443"),
            console_identity: IDENTITY.to_owned(),
            console_pin: ConsolePin {
                trust: TrustRef::CaSha256([7; 32]),
                spki_sha256: None,
            },
            binding_generation: 1,
            established: Some(Established {
                console_id: ConsoleId::from_bytes(CONSOLE).unwrap(),
                credential_generation: 1,
                key_epoch: KEY_EPOCH,
                credential_chain: pki.issue("ca1", &mk, IDENTITY, &node(LAST), 1, at),
                credential_not_after: at + MGMT_CREDENTIAL_TTL_S,
                delegated_actions: both.clone(),
                delegation_revision: 1,
                console_role: ConsoleRole::Production,
                desired_state_key: pki.spki("desired"),
                established_at: 1,
            }),
            card_ceiling: both,
            state: BindingState::Active,
            channel_enabled: true,
            last_desired_revision: None,
            revoked_credential_floor: None,
            reservation: None,
        };
        journal
            .lock()
            .unwrap()
            .append_batch(&[(
                BINDING_RECORD_TYPE,
                PAYLOAD_VERSION,
                binding::encode_binding(&active).unwrap(),
            )])
            .unwrap();
        let store = RenewStore::new(
            Arc::clone(&journal),
            keys,
            std::time::Instant::now(),
            WALL_MS,
        );
        Self {
            _d: d,
            journal,
            store,
        }
    }

    fn binding_id() -> ConsoleBindingId {
        ConsoleBindingId::from_bytes(BINDING).unwrap()
    }

    fn auth(&self) -> SessionAuth {
        SessionAuth::new(
            &self
                .store
                .current(Self::binding_id())
                .expect("the channel target"),
            false,
        )
    }

    /// The session view of a binding recorded with `role`, `channel.dev` negotiated or not (T6c).
    fn dev_auth(&self, role: ConsoleRole, negotiated: bool) -> SessionAuth {
        let mut t = self
            .store
            .current(Self::binding_id())
            .expect("the channel target");
        t.console_role = role;
        SessionAuth::new(&t, negotiated)
    }

    fn frames(&self) -> usize {
        self.journal.lock().unwrap().frames().len()
    }

    fn latest(&self) -> ConsoleBinding {
        self.journal
            .lock()
            .unwrap()
            .frames()
            .iter()
            .rev()
            .filter(|f| f.record_type == BINDING_RECORD_TYPE)
            .find_map(|f| binding::decode_binding(&f.payload, f.payload_version).ok())
            .unwrap()
    }

    fn update(
        &self,
        current: u64,
        approval: &[ActionGroup],
        proposed: u64,
    ) -> Result<Vec<ActionGroup>, ErrorCode> {
        update_delegation(
            &self.store,
            Self::binding_id(),
            current,
            &body(approval, proposed),
        )
        .map(|a| {
            assert_eq!(a.delegation_revision.get(), current.max(proposed));
            a.effective
        })
    }
}

fn body(approval: &[ActionGroup], proposed: u64) -> DelegationUpdate {
    DelegationUpdate {
        approval: approval.to_vec(),
        proposed_revision: NonZeroU64::new(proposed).unwrap(),
        critical_keys: Vec::new(),
    }
}

/// A console request of op `name` in `group` at revision `rev`, request ID byte `id`, with an operation key.
fn request(
    id: u8,
    name: &str,
    group: ActionGroup,
    rev: u64,
    approval: &[ActionGroup],
) -> ChannelRequest {
    ChannelRequest {
        request_id: RequestId::from_bytes([id; 16]).unwrap(),
        seq: NonZeroU64::new(u64::from(id)).unwrap(),
        target: node(LAST),
        binding_generation: NonZeroU64::MIN,
        credential_generation: NonZeroU64::MIN,
        delegation_revision: rev,
        action_group: group,
        op: ChannelOp::Named(name.to_owned()),
        operation_key: Some(format!("con-delegation-{id:032x}")),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: 30_000,
        dev: None,
        body: BodyDescriptor::Inline(body(approval, rev + 1).encode().unwrap()),
        critical_keys: Vec::new(),
    }
}

fn update_req(id: u8, rev: u64) -> ChannelRequest {
    request(
        id,
        DELEGATION_UPDATE_OP,
        ActionGroup::Observe,
        rev,
        &[ActionGroup::Observe],
    )
}

fn check(a: &mut SessionAuth, r: &ChannelRequest) -> Result<ConsoleOp, ErrorCode> {
    let now = Instant::now();
    a.authorize(r, now, now, (ModeCode::Production, 1))
}

#[test]
fn the_section_3_12_checks_refuse_each_case_and_serve_the_paired_one() {
    let card = DelegationCard::new("deleg-checks");
    let mut a = card.auth();

    // check 6: served for con.delegation.update in group observe ...
    assert!(matches!(
        check(&mut a, &update_req(1, 1)),
        Ok(ConsoleOp::DelegationUpdate(_))
    ));
    // ... refused for an unknown name, a node route and a §3.13 op in the wrong group
    let mut unknown = update_req(2, 1);
    unknown.op = ChannelOp::Named("con.unknown".to_owned());
    let mut route = update_req(3, 1);
    route.op = ChannelOp::Http {
        method: HttpMethod::Get,
        path: "/v1/capabilities".to_owned(),
        query: None,
    };
    let mut wrong_group = update_req(4, 1);
    wrong_group.action_group = ActionGroup::Dev;
    for r in [unknown, route, wrong_group] {
        assert_eq!(
            check(&mut a, &r),
            Err(con::CON_ACTION_NOT_DELEGATED),
            "{:?}",
            r.op
        );
    }

    // check 7: con.transfer.offer (group transfer) is outside {observe, dev} and refused; inside an effective set
    // that holds transfer it passes (and is not implemented); con.delegation.update needs no observe (R-C3-1)
    let offer = |id| {
        request(
            id,
            TRANSFER_OFFER_OP,
            ActionGroup::Transfer,
            1,
            &[ActionGroup::Observe],
        )
    };
    assert_eq!(check(&mut a, &offer(5)), Err(con::CON_ACTION_NOT_DELEGATED));
    a.effective = vec![ActionGroup::Dev, ActionGroup::Transfer];
    assert_eq!(check(&mut a, &offer(6)), Ok(ConsoleOp::Unimplemented));
    assert!(matches!(
        check(&mut a, &update_req(7, 1)),
        Ok(ConsoleOp::DelegationUpdate(_))
    ));

    // check 2: another card
    let mut other = update_req(8, 1);
    other.target = node(LAST + 1);
    assert_eq!(check(&mut a, &other), Err(con::CON_TARGET_MISMATCH));
    // check 3: a stale revision, binding or credential generation
    assert_eq!(
        check(&mut a, &update_req(9, 2)),
        Err(con::CON_BINDING_STALE)
    );
    let mut g = update_req(10, 1);
    g.binding_generation = NonZeroU64::new(2).unwrap();
    assert_eq!(check(&mut a, &g), Err(con::CON_BINDING_STALE));
    // check 4: a request ID seen in this session
    assert_eq!(
        check(&mut a, &update_req(1, 1)),
        Err(con::CON_REPLAY_REJECTED)
    );
    // check 5: past the local deadline
    let r = update_req(11, 1);
    let received = Instant::now();
    assert_eq!(
        a.authorize(
            &r,
            received,
            received + Duration::from_millis(30_001),
            (ModeCode::Production, 1)
        ),
        Err(con::CON_REQUEST_EXPIRED)
    );
    // check 9: no operation_key
    let mut no_key = update_req(12, 1);
    no_key.operation_key = None;
    assert_eq!(
        check(&mut a, &no_key),
        Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    // a body that is not a delegation update
    let mut bad_body = update_req(13, 1);
    bad_body.body = BodyDescriptor::Inline(vec![0xa0]);
    assert_eq!(check(&mut a, &bad_body), Err(err::ERR_MALFORMED_MESSAGE));

    // protocol: streams strictly increase, seq strictly increases
    let mut p = card.auth();
    assert_eq!(p.stream(3), Ok(()));
    assert_eq!(p.stream(3), Err(err::ERR_MALFORMED_MESSAGE));
    assert_eq!(p.stream(1), Err(err::ERR_MALFORMED_MESSAGE));
    assert_eq!(p.stream(5), Ok(()));
    assert_eq!(p.seq(&update_req(2, 1)), Ok(()));
    assert_eq!(p.seq(&update_req(2, 1)), Err(err::ERR_MALFORMED_MESSAGE));
    assert_eq!(p.seq(&update_req(1, 1)), Err(err::ERR_MALFORMED_MESSAGE));
}

#[test]
fn only_current_plus_one_journals_with_its_audit_record_and_an_exact_replay_journals_nothing() {
    let card = DelegationCard::new("deleg-apply");
    let before = card.frames();
    let (o, p, d) = (
        ActionGroup::Observe,
        ActionGroup::Packages,
        ActionGroup::Dev,
    );

    // R-C3-4: current + 2 is stale, nothing journalled
    assert_eq!(card.update(1, &[o], 3), Err(con::CON_BINDING_STALE));
    // a request that names a revision the binding no longer has
    assert_eq!(card.update(5, &[o], 6), Err(con::CON_BINDING_STALE));
    assert_eq!(card.frames(), before);

    // current + 1: the 0x8021 update and con.delegation.updated in one batch; packages is outside the ceiling and
    // dropped from the effective set
    assert_eq!(card.update(1, &[o, p, d], 2), Ok(vec![o, d]));
    assert_eq!(card.frames(), before + 2);
    let e = card.latest().established.unwrap();
    assert_eq!(
        (e.delegated_actions.clone(), e.delegation_revision),
        (vec![o, d], 2)
    );
    // narrowing to observe
    assert_eq!(card.update(2, &[o], 3), Ok(vec![o]));
    assert_eq!(card.frames(), before + 4);
    {
        let j = card.journal.lock().unwrap();
        let fs = j.frames();
        let (b, audit) = (&fs[fs.len() - 2], &fs[fs.len() - 1]);
        assert_eq!(
            (b.record_type, audit.record_type),
            (BINDING_RECORD_TYPE, AUDIT_RECORD)
        );
        assert!(
            b.flags & FLAG_BATCH_START != 0 && audit.flags & FLAG_BATCH_END != 0,
            "one batch"
        );
        let ev = decode_audit(&audit.payload).unwrap();
        assert_eq!(ev.event().kind_code, CON_DELEGATION_UPDATED);
        let Some(Details::ConDelegationUpdated(det)) =
            ev.event().details.as_ref().and_then(|x| x.details.clone())
        else {
            panic!("the con.delegation.updated details");
        };
        assert_eq!(det.binding_id, BINDING.to_vec());
        assert_eq!((det.from_revision, det.to_revision), (2, 3));
        assert_eq!(
            (det.approval_groups, det.effective_groups),
            (vec![1], vec![1])
        );
    }
    let after = card.frames();

    // R-C3-4: current - 1 is stale
    assert_eq!(card.update(3, &[o], 2), Err(con::CON_BINDING_STALE));
    // R-C3-7: the same revision with a set whose effect differs is refused ...
    assert_eq!(card.update(3, &[o, d], 3), Err(con::CON_BINDING_STALE));
    // ... and the same set is the exact replay: the stored answer, nothing journalled
    assert_eq!(card.update(3, &[o], 3), Ok(vec![o]));
    assert_eq!(card.frames(), after);
    let e = card.latest().established.unwrap();
    assert_eq!((e.delegated_actions, e.delegation_revision), (vec![o], 3));
}

#[test]
fn after_an_applied_update_the_session_refuses_the_old_revision_and_serves_the_new_one() {
    let card = DelegationCard::new("deleg-session");
    let mut a = card.auth();
    let answer = update_delegation(
        &card.store,
        DelegationCard::binding_id(),
        1,
        &body(&[ActionGroup::Observe], 2),
    )
    .unwrap();
    // R-C3-9: before `delegated` the session still checks against revision 1
    assert!(matches!(
        check(&mut a, &update_req(1, 1)),
        Ok(ConsoleOp::DelegationUpdate(_))
    ));
    a.delegated(&answer);
    assert_eq!(a.effective, vec![ActionGroup::Observe]);
    assert_eq!(
        check(&mut a, &update_req(2, 1)),
        Err(con::CON_BINDING_STALE)
    );
    assert!(matches!(
        check(&mut a, &update_req(3, 2)),
        Ok(ConsoleOp::DelegationUpdate(_))
    ));
    // a reconnect reads the journal: the new revision and set
    let t = card.store.current(DelegationCard::binding_id()).unwrap();
    assert_eq!(
        (t.delegation_revision, t.delegated_actions),
        (2, vec![ActionGroup::Observe])
    );
}

/// The node's mode and epoch in the T6c tests: `Development` at epoch 4.
const DEV_NOW: (ModeCode, u64) = (ModeCode::Development, 4);

/// `dev.capabilities.get` with request ID byte `id`: group `dev`, no operation key, key 14 for this card at g 1 and
/// epoch 4, both TTLs 30 s.
fn dev_req(id: u8) -> ChannelRequest {
    ChannelRequest {
        request_id: RequestId::from_bytes([id; 16]).unwrap(),
        seq: NonZeroU64::new(u64::from(id)).unwrap(),
        target: node(LAST),
        binding_generation: NonZeroU64::MIN,
        credential_generation: NonZeroU64::MIN,
        delegation_revision: 1,
        action_group: ActionGroup::Dev,
        op: ChannelOp::Named(DEV_CAPABILITIES_GET_OP.to_owned()),
        operation_key: None,
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: 30_000,
        dev: Some(DevBinding {
            node_id: node(LAST),
            binding_generation: NonZeroU64::MIN,
            principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
            dev_session_id: DevSessionId::from_bytes([0x62; 16]).unwrap(),
            development_epoch: NonZeroU64::new(4).unwrap(),
            grant_id: None,
            ttl_ms: 30_000,
        }),
        body: BodyDescriptor::Empty,
        critical_keys: Vec::new(),
    }
}

fn dev_check(
    a: &mut SessionAuth,
    r: &ChannelRequest,
    mode: (ModeCode, u64),
) -> Result<ConsoleOp, ErrorCode> {
    let now = Instant::now();
    a.authorize(r, now, now, mode)
}

/// WP-D1-01 T6c, §3.12 checks 6, 7 and 8 for `dev.*` (nv-stx3's rulings; the XO's T6a MED). ALLOW: `channel.dev`
/// negotiated on a binding recorded `pdk`, `dev` delegated, key 14 naming this card, g and the current epoch in
/// `Development`: served, with or without an operation key (a read). DENY, each `CON_ACTION_NOT_DELEGATED` at 6/7:
/// not negotiated; a binding recorded `production` (whatever the HELLO_ACK claimed); `dev` not delegated. DENY at 8:
/// another card (`CON_TARGET_MISMATCH`), another g (`CON_BINDING_STALE`), `Production` or another epoch
/// (`CON_MODE_EPOCH_STALE`), past either TTL (`CON_REQUEST_EXPIRED`).
#[test]
fn dev_ops_are_served_only_on_a_negotiated_pdk_binding_with_dev_delegated_at_the_current_epoch() {
    let card = DelegationCard::new("deleg-dev");
    let served = |r: Result<ConsoleOp, ErrorCode>| matches!(r, Ok(ConsoleOp::Dev(op)) if op.name == DEV_CAPABILITIES_GET_OP);
    // ALLOW
    let mut a = card.dev_auth(ConsoleRole::Pdk, true);
    assert!(served(dev_check(&mut a, &dev_req(1), DEV_NOW)));
    // check 9: a read carrying an operation key is not refused
    let mut keyed = dev_req(2);
    keyed.operation_key = Some("con-dev-0123456789abcdef".to_owned());
    assert!(served(dev_check(&mut a, &keyed, DEV_NOW)));

    // checks 6 and 7
    for (role, negotiated, effective) in [
        (
            ConsoleRole::Pdk,
            false,
            vec![ActionGroup::Observe, ActionGroup::Dev],
        ),
        (
            ConsoleRole::Production,
            true,
            vec![ActionGroup::Observe, ActionGroup::Dev],
        ),
        (ConsoleRole::Pdk, true, vec![ActionGroup::Observe]),
    ] {
        let mut d = card.dev_auth(role, negotiated);
        d.effective = effective.clone();
        assert_eq!(
            dev_check(&mut d, &dev_req(3), DEV_NOW),
            Err(con::CON_ACTION_NOT_DELEGATED),
            "{role:?} negotiated {negotiated} {effective:?}"
        );
    }

    // check 8
    let mut other_card = dev_req(4);
    other_card.dev.as_mut().unwrap().node_id = node(LAST + 1);
    assert_eq!(
        dev_check(&mut a, &other_card, DEV_NOW),
        Err(con::CON_TARGET_MISMATCH)
    );
    let mut other_g = dev_req(5);
    other_g.dev.as_mut().unwrap().binding_generation = NonZeroU64::new(2).unwrap();
    assert_eq!(
        dev_check(&mut a, &other_g, DEV_NOW),
        Err(con::CON_BINDING_STALE)
    );
    assert_eq!(
        dev_check(&mut a, &dev_req(6), (ModeCode::Production, 4)),
        Err(con::CON_MODE_EPOCH_STALE)
    );
    assert_eq!(
        dev_check(&mut a, &dev_req(7), (ModeCode::Development, 5)),
        Err(con::CON_MODE_EPOCH_STALE)
    );
    let mut short14 = dev_req(8);
    short14.dev.as_mut().unwrap().ttl_ms = 1_000;
    let mut short12 = dev_req(9);
    short12.ttl_ms = 1_000;
    for r in [short14, short12] {
        let received = Instant::now();
        assert_eq!(
            a.authorize(
                &r,
                received,
                received + Duration::from_millis(1_001),
                DEV_NOW
            ),
            Err(con::CON_REQUEST_EXPIRED)
        );
    }
    // the same request inside both TTLs is served
    let received = Instant::now();
    assert!(served(a.authorize(
        &dev_req(10),
        received,
        received + Duration::from_millis(999),
        DEV_NOW
    )));
}

/// WP-D1-01 T6c (nv-stx3's ruling): one table. Every op in `DEV_OPS` passes check 6 in group `dev` and is answered
/// 200, and `dev.capabilities.get` lists exactly the table's names, sorted; an op not in the table is not dispatched
/// (`dev.traces.query` is refused at check 6 until a slice lists it).
#[test]
fn every_listed_dev_op_dispatches_and_capabilities_lists_exactly_the_table() {
    use crate::mgmt::console::dev::{DEV_OPS, DevContext, answer, capabilities, lookup};
    let card = DelegationCard::new("deleg-dev-table");
    let mut a = card.dev_auth(ConsoleRole::Pdk, true);
    let t = card.store.current(DelegationCard::binding_id()).unwrap();
    let ctx = DevContext {
        target: &t,
        mode: DEV_NOW.0,
        development_epoch: NonZeroU64::new(DEV_NOW.1).unwrap(),
    };
    let mut names: Vec<&str> = DEV_OPS.iter().map(|o| o.name).collect();
    names.sort_unstable();
    assert_eq!(capabilities().ops, names);
    for (i, op) in DEV_OPS.iter().enumerate() {
        assert_eq!(
            console_op_group(op.name),
            Some(ActionGroup::Dev),
            "{}",
            op.name
        );
        let mut r = dev_req(20 + u8::try_from(i).unwrap());
        r.op = ChannelOp::Named(op.name.to_owned());
        assert_eq!(dev_check(&mut a, &r, DEV_NOW), Ok(ConsoleOp::Dev(op)));
        let resp = answer(op, r.request_id, &ctx);
        assert_eq!(
            (resp.http_status, resp.error.is_none()),
            (200, true),
            "{}",
            op.name
        );
        assert!(lookup(op.name).is_some());
    }
    let resp = answer(
        lookup(DEV_CAPABILITIES_GET_OP).unwrap(),
        RequestId::from_bytes([9; 16]).unwrap(),
        &ctx,
    );
    let BodyDescriptor::Inline(b) = resp.body else {
        panic!("an inline answer")
    };
    assert_eq!(DevCapabilities::decode(&b).unwrap(), capabilities());
    let mut unlisted = dev_req(40);
    unlisted.op = ChannelOp::Named("dev.traces.query".to_owned());
    assert!(lookup("dev.traces.query").is_none());
    assert_eq!(
        dev_check(&mut a, &unlisted, DEV_NOW),
        Err(con::CON_ACTION_NOT_DELEGATED)
    );
}

/// WP-D1-01 T6d, `dev.state.snapshot` (nv-stx3's ruling (5)): the card answers its binding as the JOURNAL holds it at
/// the request (oracle: the latest `0x8021` record and the last frame's seq, read from the journal, never the
/// session's target) and the mode and epoch check 8 read; after a delegation update the next snapshot carries the new
/// revision and the higher seq. No loaded core is reported (key 8 absent).
#[test]
fn the_state_snapshot_reads_the_journal_at_the_request() {
    use nv_stx_console_proto::envelope::{DEV_STATE_SNAPSHOT_OP, DevStateSnapshot};

    use crate::mgmt::console::dev::{DevContext, answer, lookup};
    let card = DelegationCard::new("deleg-dev-snapshot");
    let op = lookup(DEV_STATE_SNAPSHOT_OP).expect("listed");
    let read = || {
        let t = card.store.current(DelegationCard::binding_id()).unwrap();
        let resp = answer(
            op,
            RequestId::from_bytes([7; 16]).unwrap(),
            &DevContext {
                target: &t,
                mode: DEV_NOW.0,
                development_epoch: NonZeroU64::new(DEV_NOW.1).unwrap(),
            },
        );
        assert_eq!((resp.http_status, resp.error), (200, None));
        let BodyDescriptor::Inline(b) = resp.body else {
            panic!("an inline answer")
        };
        DevStateSnapshot::decode(&b).unwrap()
    };
    let oracle = || {
        let b = card.latest();
        let e = b.established.clone().unwrap();
        let seq = card.journal.lock().unwrap().frames().last().unwrap().seq;
        (
            b.binding_generation,
            e.credential_generation,
            e.delegation_revision,
            e.key_epoch,
            seq,
        )
    };
    let fields = |x: &DevStateSnapshot| {
        (
            x.binding_generation.get(),
            x.credential_generation.get(),
            x.delegation_revision,
            x.key_epoch,
            x.journal_high_seq,
        )
    };
    let first = read();
    assert_eq!(fields(&first), oracle());
    assert_eq!(
        (first.mode, first.development_epoch.get(), first.loaded_core),
        (ModeCode::Development, 4, None)
    );
    card.update(1, &[ActionGroup::Observe], 2).unwrap();
    let second = read();
    assert_eq!(fields(&second), oracle());
    assert_eq!(second.delegation_revision, 2);
    assert!(second.journal_high_seq > first.journal_high_seq);
}

/// A console HTTP request `method path` in `group`, request ID byte `id`, with an operation key.
fn http_req(id: u8, method: HttpMethod, path: &str, group: ActionGroup) -> ChannelRequest {
    let mut r = update_req(id, 1);
    r.op = ChannelOp::Http {
        method,
        path: path.to_owned(),
        query: None,
    };
    r.action_group = group;
    r.body = BodyDescriptor::Empty;
    r
}

/// WP-D1-02 E1, SEAM-23 §3.12 checks 6, 7 and 9 for a console HTTP op, against the route registry (SEAM-14 deny/allow
/// pair). DENY: a node route that is not channel-delegable (`GET /v1/capabilities`), a delegable upload route in the
/// wrong group (`observe`), a delegable route whose group is outside the effective set, a query string, and an upload
/// mutation without an operation key (`ERR_IDEMPOTENCY_KEY_REQUIRED`). ALLOW: the upload reserve in `packages` with the
/// group delegated becomes an [`ConsoleOp::Http`] carrying its method, path, group, key and body; a read needs no key.
#[test]
fn a_console_http_op_is_served_only_for_a_delegable_route_in_its_delegated_group() {
    let card = DelegationCard::new("deleg-http");
    let mut a = card.auth();
    let uploads = nv_stx_mgmt_api::package::UPLOADS_PATH;
    let get_one = format!("{uploads}/up_0123456789ABCDEFGHJKMNPQRS");

    // DENY, check 6: a non-delegable node route, and a delegable route in the wrong group
    let route = http_req(1, HttpMethod::Get, "/v1/capabilities", ActionGroup::Observe);
    let wrong_group = http_req(2, HttpMethod::Post, uploads, ActionGroup::Observe);
    let unknown = http_req(
        3,
        HttpMethod::Get,
        "/v1/no-such-route",
        ActionGroup::Packages,
    );
    let mut query = http_req(4, HttpMethod::Get, &get_one, ActionGroup::Packages);
    query.op = ChannelOp::Http {
        method: HttpMethod::Get,
        path: get_one.clone(),
        query: Some("x=1".to_owned()),
    };
    a.effective.push(ActionGroup::Packages);
    for r in [route, wrong_group, unknown, query] {
        assert_eq!(
            check(&mut a, &r),
            Err(con::CON_ACTION_NOT_DELEGATED),
            "{:?}",
            r.op
        );
    }

    // DENY, check 7: the right group, but not in the effective set
    a.effective.retain(|g| *g != ActionGroup::Packages);
    let r = http_req(5, HttpMethod::Post, uploads, ActionGroup::Packages);
    assert_eq!(check(&mut a, &r), Err(con::CON_ACTION_NOT_DELEGATED));
    a.effective.push(ActionGroup::Packages);

    // DENY, check 9: a mutation without an operation key
    let mut keyless = http_req(6, HttpMethod::Post, uploads, ActionGroup::Packages);
    keyless.operation_key = None;
    assert_eq!(
        check(&mut a, &keyless),
        Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );

    // ALLOW: the reserve, with its key and body, and a keyless read
    let mut reserve = http_req(7, HttpMethod::Post, uploads, ActionGroup::Packages);
    reserve.body = BodyDescriptor::Inline(b"{}".to_vec());
    match check(&mut a, &reserve) {
        Ok(ConsoleOp::Http(c)) => {
            assert_eq!((c.method, c.path.as_str()), ("POST", uploads));
            assert_eq!(c.group, ActionGroup::Packages);
            assert_eq!(c.operation_key, reserve.operation_key);
            assert_eq!(c.body, b"{}");
        }
        other => panic!("{other:?}"),
    }
    let mut read = http_req(8, HttpMethod::Get, &get_one, ActionGroup::Packages);
    read.operation_key = None;
    assert!(matches!(check(&mut a, &read), Ok(ConsoleOp::Http(_))));
}

/// SEAM-23 §3.12 check 6 for a node route in the `dev` group (deny/allow pair; fail closed). No registry row is in
/// that group today, so the row is the real upload-reserve row with its group set to `dev`.
/// - DENY: without `channel.dev` on a `pdk` binding (`dev` false), the dev-group row is refused, under `dev` and
///   under every other group.
/// - ALLOW: with the gate open, the dev-group row passes under `dev`, and the registry's `packages` row still passes
///   either way.
/// - ALLOW, wired: a session with `channel.dev` on a `pdk` binding still routes the real upload reserve.
#[test]
fn a_dev_group_node_route_needs_channel_dev_on_a_pdk_binding() {
    use crate::mgmt::console::delegation::node_route_delegable;
    use nv_stx_mgmt_api::route::{self, ChannelGroup, RouteSpec};

    let uploads = nv_stx_mgmt_api::package::UPLOADS_PATH;
    let (packages, _) = route::resolve("POST", uploads).expect("the upload reserve row");
    assert_eq!(packages.channel_group, Some(ChannelGroup::Packages));
    let dev_row = RouteSpec {
        channel_group: Some(ChannelGroup::Dev),
        ..*packages
    };

    // DENY: the gate closed
    assert!(!node_route_delegable(
        &dev_row,
        ActionGroup::Dev,
        false,
        false
    ));
    for g in [ActionGroup::Packages, ActionGroup::Observe] {
        assert!(!node_route_delegable(&dev_row, g, false, false), "{g:?}");
        assert!(!node_route_delegable(&dev_row, g, false, true), "{g:?}");
    }
    // ALLOW: the gate open, and a packages row with the gate open or closed
    assert!(node_route_delegable(
        &dev_row,
        ActionGroup::Dev,
        false,
        true
    ));
    for dev in [false, true] {
        assert!(node_route_delegable(
            packages,
            ActionGroup::Packages,
            true,
            dev
        ));
    }

    // ALLOW, wired: a negotiated pdk session still routes the reserve in packages, in Production (check 8 is for the
    // dev group only)
    let card = DelegationCard::new("deleg-devgroup");
    let mut a = card.dev_auth(ConsoleRole::Pdk, true);
    a.effective.push(ActionGroup::Packages);
    let mut reserve = http_req(1, HttpMethod::Post, uploads, ActionGroup::Packages);
    reserve.body = BodyDescriptor::Inline(b"{}".to_vec());
    assert!(matches!(check(&mut a, &reserve), Ok(ConsoleOp::Http(_))));
}

/// SEAM-23 §3.12 check 8 for a node route in the `dev` group (deny/allow pair; fail closed). Check 6 already passed
/// (`dev` true), and the session opened at epoch 3. An HTTP op carries no key 14, so the session's HELLO epoch is the
/// one compared.
/// - DENY: the node in Production, in any other mode, or in Development at an epoch entered after the session
///   opened (or an older one).
/// - ALLOW: the node in Development at the session's epoch.
#[test]
fn a_dev_group_node_route_needs_development_mode_at_the_session_epoch() {
    use crate::mgmt::console::delegation::dev_route_mode_ok;

    for m in [
        ModeCode::Production,
        ModeCode::EnteringDevelopment,
        ModeCode::Disabling,
        ModeCode::ProductionIneligible,
    ] {
        assert!(!dev_route_mode_ok((m, 3), 3), "{m:?}");
    }
    assert!(!dev_route_mode_ok((ModeCode::Development, 4), 3));
    assert!(!dev_route_mode_ok((ModeCode::Development, 2), 3));
    assert!(dev_route_mode_ok((ModeCode::Development, 3), 3));
}

/// WP-D1-01 S2.1 (SEAM-23 INV-CON-14, SEAM-17 INV-MGT-28). DENY: the console unregister,
/// `DELETE /v1/system/console-bindings/{binding_id}` (a `LocalOnly` registry row, not `channel_delegable`), is refused by
/// check 6 in every action group, even with every group delegated, and journals nothing: the binding stays active.
/// ALLOW (the pairing): on the same session a delegable row, the upload reserve in its group `packages`, passes.
#[test]
fn the_console_unregister_is_never_carried_over_the_channel() {
    let card = DelegationCard::new("deleg-unbind");
    let mut a = card.auth();
    a.effective = ActionGroup::ALL.to_vec();
    let target = format!(
        "{}/{}",
        nv_stx_mgmt_api::console::CONSOLE_BINDINGS_PATH,
        DelegationCard::binding_id().to_text()
    );
    let before = card.frames();
    for (i, g) in (10u8..).zip(ActionGroup::ALL) {
        let r = http_req(i, HttpMethod::Delete, &target, g);
        assert_eq!(
            check(&mut a, &r),
            Err(con::CON_ACTION_NOT_DELEGATED),
            "{g:?}"
        );
    }
    assert_eq!(card.frames(), before, "nothing journalled");
    assert_eq!(card.latest().state, BindingState::Active);
    let mut reserve = http_req(
        30,
        HttpMethod::Post,
        nv_stx_mgmt_api::package::UPLOADS_PATH,
        ActionGroup::Packages,
    );
    reserve.body = BodyDescriptor::Inline(b"{}".to_vec());
    assert!(matches!(check(&mut a, &reserve), Ok(ConsoleOp::Http(_))));
}
