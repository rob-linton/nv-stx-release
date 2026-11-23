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
        Self::with_credential(tag, 1, None)
    }

    /// The same card at credential generation `credential_generation` with the revoked floor (key 21) `revoked_floor`.
    fn with_credential(tag: &str, credential_generation: u64, revoked_floor: Option<u64>) -> Self {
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
                credential_generation,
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
            revoked_credential_floor: revoked_floor,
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

/// CT-CON-16 (SEAM-23 INV-CON-16, §3.12 check 3), the card half: a console request bound to a revoked credential
/// generation is refused on the card without the console, and the re-authorized generation is served.
///
/// - DENY: an active binding at credential generation 1 whose revoked floor (`0x8021` key 21) is 1 refuses a request
///   at generation 1 with `CON_CREDENTIAL_REVOKED`, and one naming generation 2 with `CON_BINDING_STALE` (this session
///   is not that credential's). After the re-authorization, a request still bound to generation 1 is
///   `CON_BINDING_STALE`.
/// - ALLOW: the binding as the re-authorization's redeem leaves it (`ConsoleHost::activate_reauth`: credential
///   generation 2, the revoked floor kept at 1) serves a request at generation 2.
///
/// The console half (revoke, the reconnect refused, a re-authorized generation's HELLO accepted) is `nv-stx-console`'s
/// `ct_con_16_a_revoked_credential_never_reconnects_and_a_reauthorized_generation_does` in `tests/channel.rs`.
#[test]
fn ct_con_16_a_request_under_a_revoked_credential_is_refused_and_the_reauthorized_one_is_served() {
    let at = |id: u8, cg: u64| {
        let mut r = update_req(id, 1);
        r.credential_generation = NonZeroU64::new(cg).unwrap();
        r
    };
    // DENY: the revoked generation, on the card alone
    let revoked = DelegationCard::with_credential("deleg-ct-con-16-revoked", 1, Some(1));
    let mut a = revoked.auth();
    let before = revoked.frames();
    assert_eq!(check(&mut a, &at(1, 1)), Err(con::CON_CREDENTIAL_REVOKED));
    assert_eq!(check(&mut a, &at(2, 2)), Err(con::CON_BINDING_STALE));
    assert_eq!(revoked.frames(), before, "a refusal journals nothing");

    // ALLOW: the re-authorized generation 2 above the kept floor is served ...
    let reauthorized = DelegationCard::with_credential("deleg-ct-con-16-reauth", 2, Some(1));
    let mut a = reauthorized.auth();
    assert!(matches!(
        check(&mut a, &at(1, 2)),
        Ok(ConsoleOp::DelegationUpdate(_))
    ));
    // ... and a request still bound to the revoked generation 1 is not
    assert_eq!(check(&mut a, &at(2, 1)), Err(con::CON_BINDING_STALE));
}

/// The channel glue for a `con.delegation.update` request (`console_channel`'s request arm): the §3.12 checks of `r`,
/// received at `received` and checked at `now`, then, only if they pass, the journalled update.
fn serve_update(
    card: &DelegationCard,
    a: &mut SessionAuth,
    r: &ChannelRequest,
    received: Instant,
    now: Instant,
) -> Result<(), ErrorCode> {
    match a.authorize(r, received, now, (ModeCode::Production, 1))? {
        ConsoleOp::DelegationUpdate(u) => {
            let answer = update_delegation(
                &card.store,
                DelegationCard::binding_id(),
                a.delegation_revision,
                &u,
            )?;
            a.delegated(&answer);
            Ok(())
        }
        other => panic!("not a delegation update: {other:?}"),
    }
}

/// CT-CON-15 (SEAM-23 §3.12 checks 2-5, INV-CON-15, INV-CON-42; WP-D4-16 task 5), card half: a console request that
/// would journal (`con.delegation.update`, which writes `0x8021` and `con.delegation.updated` when dispatched) is
/// refused before dispatch, with nothing journalled, when it names
/// - another card: `CON_TARGET_MISMATCH` (check 2);
/// - a stale binding generation, credential generation or delegation revision: `CON_BINDING_STALE` (check 3);
/// - a credential generation at or below the binding's revoked floor: `CON_CREDENTIAL_REVOKED` (check 3);
/// - a request ID this session already admitted: `CON_REPLAY_REJECTED` (check 4);
/// - a `ttl_ms` that ran out on the card's monotonic clock since receipt: `CON_REQUEST_EXPIRED` (check 5).
///
/// ALLOW: the correctly targeted request at the current generations, a fresh request ID and inside its TTL runs and
/// journals its one batch (the `0x8021` update at revision 2 and its audit record); a request received long ago but
/// checked inside its TTL also runs.
#[test]
fn ct_con_15_a_mistargeted_stale_replayed_or_expired_request_is_refused_before_dispatch() {
    let card = DelegationCard::new("ct-con-15");
    let mut a = card.auth();
    let before = card.frames();
    let now = Instant::now();

    // DENY, check 2: another card
    let mut other = update_req(1, 1);
    other.target = node(LAST + 1);
    // DENY, check 3: stale generations and revision
    let mut stale_g = update_req(2, 1);
    stale_g.binding_generation = NonZeroU64::new(2).unwrap();
    let mut stale_cg = update_req(3, 1);
    stale_cg.credential_generation = NonZeroU64::new(2).unwrap();
    let stale_rev = update_req(4, 2);
    for (tag, r, want) in [
        ("target", &other, con::CON_TARGET_MISMATCH),
        ("binding generation", &stale_g, con::CON_BINDING_STALE),
        ("credential generation", &stale_cg, con::CON_BINDING_STALE),
        ("revision", &stale_rev, con::CON_BINDING_STALE),
    ] {
        assert_eq!(serve_update(&card, &mut a, r, now, now), Err(want), "{tag}");
        assert_eq!(card.frames(), before, "{tag}: nothing journalled");
    }
    // DENY, check 5: past the TTL on the card's clock (the request ID is remembered by check 4 first)
    let late = update_req(5, 1);
    let expired_at = now + Duration::from_millis(late.ttl_ms + 1);
    assert_eq!(
        serve_update(&card, &mut a, &late, now, expired_at),
        Err(con::CON_REQUEST_EXPIRED)
    );
    assert_eq!(card.frames(), before, "expired: nothing journalled");

    // DENY, check 3: the binding's revoked floor covers the session's credential generation
    let mut t = card
        .store
        .current(DelegationCard::binding_id())
        .expect("the channel target");
    t.revoked_credential_floor = Some(1);
    let mut revoked = SessionAuth::new(&t, false);
    assert_eq!(
        serve_update(&card, &mut revoked, &update_req(6, 1), now, now),
        Err(con::CON_CREDENTIAL_REVOKED)
    );
    assert_eq!(card.frames(), before, "revoked: nothing journalled");

    // ALLOW: the correctly targeted request, received earlier and still inside its TTL, runs and journals one batch
    let good = update_req(7, 1);
    let inside = now + Duration::from_millis(good.ttl_ms);
    assert_eq!(serve_update(&card, &mut a, &good, now, inside), Ok(()));
    assert_eq!(
        card.frames(),
        before + 2,
        "the 0x8021 update and its audit record"
    );
    assert_eq!(card.latest().established.unwrap().delegation_revision, 2);
    assert_eq!(a.delegation_revision, 2);

    // DENY, check 4: the admitted request's ID replayed (at the new revision, so only the replay check refuses it)
    let replay = update_req(7, 2);
    assert_eq!(
        serve_update(&card, &mut a, &replay, now, now),
        Err(con::CON_REPLAY_REJECTED)
    );
    assert_eq!(card.frames(), before + 2, "replay: nothing journalled");
    // ALLOW: the same request under a fresh ID runs
    assert_eq!(
        serve_update(&card, &mut a, &update_req(9, 2), now, now),
        Ok(())
    );
    assert_eq!(card.frames(), before + 4);
    assert_eq!(card.latest().established.unwrap().delegation_revision, 3);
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

/// S2.13 PR-4, `dev.bundles.capture` through checks 6-9. ALLOW: a negotiated `pdk` binding with `dev` delegated, at
/// the current epoch, is dispatched to the bundle handler with no operation key (a read, XO ruling OQ2). DENY, each
/// `CON_ACTION_NOT_DELEGATED`: `dev` not delegated, `channel.dev` not negotiated, a `production` binding; and
/// `CON_MODE_EPOCH_STALE` in `Production` or at another epoch.
#[test]
fn dev_bundles_capture_needs_the_dev_group_on_a_pdk_binding_at_the_current_epoch() {
    use nv_stx_console_proto::envelope::DEV_BUNDLES_CAPTURE_OP;

    use crate::mgmt::console::dev::Handler;
    let card = DelegationCard::new("deleg-dev-bundles");
    let req = |id: u8| {
        let mut r = dev_req(id);
        r.op = ChannelOp::Named(DEV_BUNDLES_CAPTURE_OP.to_owned());
        r
    };
    // ALLOW
    let mut a = card.dev_auth(ConsoleRole::Pdk, true);
    assert!(matches!(
        dev_check(&mut a, &req(1), DEV_NOW),
        Ok(ConsoleOp::Dev(op)) if op.name == DEV_BUNDLES_CAPTURE_OP && op.read && op.handler == Handler::BundleCapture
    ));
    // DENY: checks 6 and 7
    for (role, negotiated, effective) in [
        (ConsoleRole::Pdk, true, vec![ActionGroup::Observe]),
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
    ] {
        let mut d = card.dev_auth(role, negotiated);
        d.effective = effective.clone();
        assert_eq!(
            dev_check(&mut d, &req(2), DEV_NOW),
            Err(con::CON_ACTION_NOT_DELEGATED),
            "{role:?} negotiated {negotiated} {effective:?}"
        );
    }
    // DENY: check 8, the mode and epoch
    assert_eq!(
        dev_check(&mut a, &req(3), (ModeCode::Production, 4)),
        Err(con::CON_MODE_EPOCH_STALE)
    );
    assert_eq!(
        dev_check(&mut a, &req(4), (ModeCode::Development, 5)),
        Err(con::CON_MODE_EPOCH_STALE)
    );
}

/// WP-D1-01 T6c (nv-stx3's ruling): one table. Every op in `DEV_OPS` passes checks 6-9 in group `dev` (a write
/// carrying its operation key) and every read is answered 200 (the one write, `dev.faults.arm`, is answered by the
/// WP-D1-11 tests below on both builds), and `dev.capabilities.get` lists exactly the table's names, sorted; an op not
/// in the table is not dispatched (`dev.traces.query` is refused at check 6 until a slice lists it).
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
        devmode: None,
        providers: None,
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
        if !op.read {
            r.operation_key = Some(format!("con-dev-write-{i:032x}"));
        }
        assert_eq!(dev_check(&mut a, &r, DEV_NOW), Ok(ConsoleOp::Dev(op)));
        // dev.dumps.list, dev.dumps.fetch, dev.bundles.capture and dev.test_clock.get are answered off the channel's task by
        // `dev::dumps`, `dev::bundle` and `dev::test_clock` (their tests: mgmt::dev_dumps's, mgmt::dev_bundles's and
        // the test-clock tests at the end of this file)
        if op.read
            && !matches!(
                op.handler,
                crate::mgmt::console::dev::Handler::DumpsList
                    | crate::mgmt::console::dev::Handler::DumpsFetch
                    | crate::mgmt::console::dev::Handler::BundleCapture
                    | crate::mgmt::console::dev::Handler::TestClockGet
            )
        {
            let resp = answer(op, &r, Instant::now(), Instant::now(), &ctx);
            assert_eq!(
                (resp.http_status, resp.error.is_none()),
                (200, true),
                "{}",
                op.name
            );
        }
        assert!(lookup(op.name).is_some());
    }
    let resp = answer(
        lookup(DEV_CAPABILITIES_GET_OP).unwrap(),
        &dev_req(9),
        Instant::now(),
        Instant::now(),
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
            &dev_req(7),
            Instant::now(),
            Instant::now(),
            &DevContext {
                target: &t,
                mode: DEV_NOW.0,
                development_epoch: NonZeroU64::new(DEV_NOW.1).unwrap(),
                devmode: None,
                providers: None,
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

/// S2.11 WP-D1-11, `dev.processes.list`: the card answers one entry per hosted provider instance, sorted by instance,
/// from the provider set's statuses at the request (oracle: the statuses this test fixed, and the instance names
/// written out here, never read from `HOSTED`). ALLOW: a running instance carries its admitted release and its uptime
/// in whole seconds; an unavailable and a not-installed one carry `null` for both. Without a provider set (a store with
/// none) every instance is `not_installed`. Providers only: no plugin worker is listed.
#[test]
fn the_processes_list_reads_the_provider_set_at_the_request() {
    use std::sync::Arc;

    use nv_stx_config::bootstrap::Providers;
    use nv_stx_console_proto::envelope::{DEV_PROCESSES_LIST_OP, DevProcess, DevProcesses};
    use nv_stx_types::ArtifactDigest;

    use crate::mgmt::console::dev::{DevContext, answer, lookup};
    use crate::mgmt::providers::{ProviderSet, ProviderState, ProviderStatus, SupervisorConfig};
    let card = DelegationCard::new("deleg-dev-processes");
    let op = lookup(DEV_PROCESSES_LIST_OP).expect("listed");
    assert!(op.read);
    let up = std::time::Instant::now()
        .checked_sub(Duration::from_secs(90))
        .unwrap();
    // HOSTED order: cp-023, cp-020, cp-006, cp-005, nvi-06-dts; no supervisor runs (no run set is ever applied)
    let set = Arc::new(
        ProviderSet::new(
            Providers::default(),
            Box::new(|spec| {
                SupervisorConfig::bed(
                    std::path::Path::new("/nonexistent/deleg-dev-processes"),
                    0,
                    spec,
                )
            }),
        )
        .with_statuses([
            ProviderStatus::running_since([0xcd; 32], up),
            ProviderStatus::fixed(ProviderState::Unavailable),
            ProviderStatus::not_installed(),
            ProviderStatus::not_installed(),
            ProviderStatus::not_installed(),
            ProviderStatus::not_installed(),
        ]),
    );
    let read = |providers: Option<&ProviderSet>| {
        let t = card.store.current(DelegationCard::binding_id()).unwrap();
        let resp = answer(
            op,
            &dev_req(8),
            Instant::now(),
            Instant::now(),
            &DevContext {
                target: &t,
                mode: DEV_NOW.0,
                development_epoch: NonZeroU64::new(DEV_NOW.1).unwrap(),
                devmode: None,
                providers,
            },
        );
        assert_eq!((resp.http_status, resp.error), (200, None));
        let BodyDescriptor::Inline(b) = resp.body else {
            panic!("an inline answer")
        };
        DevProcesses::decode(&b).unwrap()
    };
    let none = |instance: &str, state: &str| DevProcess {
        instance: instance.to_owned(),
        state: state.to_owned(),
        running_release: None,
        up_for_s: None,
    };
    let got = read(Some(&set));
    let running = got
        .processes
        .iter()
        .find(|p| p.instance == "cp-023")
        .expect("cp-023 listed");
    // whole seconds since the session came up: 90 unless this test stalled for seconds
    let up_for = running.up_for_s.expect("an uptime");
    assert!((90..100).contains(&up_for), "{up_for}");
    assert_eq!(
        got.processes,
        vec![
            none("cp-005", "not_installed"),
            none("cp-006", "not_installed"),
            none("cp-020", "unavailable"),
            DevProcess {
                instance: "cp-023".to_owned(),
                state: "running".to_owned(),
                running_release: Some(ArtifactDigest([0xcd; 32])),
                up_for_s: Some(up_for),
            },
            none("nvi-06-dts", "not_installed"),
            none("nvi-11-bmc", "not_installed"),
        ]
    );
    // no provider set: every hosted instance is not_installed
    assert_eq!(
        read(None).processes,
        [
            "cp-005",
            "cp-006",
            "cp-020",
            "cp-023",
            "nvi-06-dts",
            "nvi-11-bmc"
        ]
        .map(|i| none(i, "not_installed"))
        .to_vec()
    );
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

/// The channel glue of `console_channel`: the §3.12 checks, then the admitted node route's dispatcher (step 10, no
/// packages store), else the refusal.
fn serve(
    a: &mut SessionAuth,
    r: &ChannelRequest,
) -> nv_stx_console_proto::envelope::ChannelResponse {
    match check(a, r) {
        Ok(ConsoleOp::Http(call)) => rt().block_on(crate::mgmt::console::dispatch::http(
            call,
            r.request_id,
            DelegationCard::binding_id(),
            None,
        )),
        Ok(other) => panic!("not a node route: {other:?}"),
        Err(code) => crate::mgmt::console::delegation::refusal(r.request_id, code),
    }
}

/// CT-MGT-69 (off-card half; SEAM-23 §3.12 checks 6-7 and step 10, INV-CON-14; nv-stx3's SEAM-17/23 ruling C1-C4): a
/// node route is served over the channel only when its compiled registry row is node authority, `channel_delegable`
/// and tagged with the request's group, and that group is in the effective set.
/// - ALLOW: `GET /v1/system/trust` in `observe` runs the trust handler: 200, `content-type`, the trust view (`source`
///   `none` without a packages store, so no ETag).
/// - DENY, each `CON_ACTION_NOT_DELEGATED` (403, no body, no handler run): `PUT /v1/system/trust` (never delegable),
///   the trust `GET` in another delegated group (`dev`), an undelegable row (`GET /v1/capabilities`), a `/local/v1`
///   row, a path no row serves, and the trust `GET` once `observe` is outside the effective set.
/// - Nothing is journalled either way. (No cluster-only row exists on main, so the `CON_AUTHORITY_MISMATCH` arm is
///   untested here.)
#[test]
fn ct_mgt_69_a_channel_request_is_served_only_for_a_delegable_row_in_its_group() {
    use nv_stx_console_proto::envelope::ResponseHeader;
    use nv_stx_mgmt_api::trust::{TRUST_PATH, TrustSourceWire, TrustView};
    let card = DelegationCard::new("chan-trust");
    let mut a = card.auth();
    let before = card.frames();

    // ALLOW: admitted as the node route, then answered by the trust handler
    let mut get = http_req(1, HttpMethod::Get, TRUST_PATH, ActionGroup::Observe);
    get.operation_key = None;
    match check(&mut a, &get) {
        Ok(ConsoleOp::Http(c)) => {
            assert_eq!((c.method, c.path.as_str()), ("GET", TRUST_PATH));
            assert_eq!(c.group, ActionGroup::Observe);
        }
        other => panic!("{other:?}"),
    }
    let mut get = http_req(2, HttpMethod::Get, TRUST_PATH, ActionGroup::Observe);
    get.operation_key = None;
    let resp = serve(&mut a, &get);
    assert_eq!((resp.http_status, resp.error), (200, None));
    assert_eq!(
        resp.headers,
        vec![(ResponseHeader::ContentType, "application/json".to_owned())]
    );
    let BodyDescriptor::Inline(body) = &resp.body else {
        panic!("an inline trust view")
    };
    let view: TrustView = serde_json::from_slice(body).unwrap();
    assert_eq!(view.source, TrustSourceWire::None);

    // DENY
    let mut put = http_req(3, HttpMethod::Put, TRUST_PATH, ActionGroup::Observe);
    put.expected_revision = Some("\"7\"".to_owned());
    put.body = BodyDescriptor::Inline(b"{}".to_vec());
    let denied = [
        put,
        http_req(4, HttpMethod::Get, TRUST_PATH, ActionGroup::Dev),
        http_req(5, HttpMethod::Get, "/v1/capabilities", ActionGroup::Observe),
        http_req(
            6,
            HttpMethod::Post,
            "/local/v1/node/claim",
            ActionGroup::Observe,
        ),
        http_req(
            7,
            HttpMethod::Get,
            "/v1/system/no-such-route",
            ActionGroup::Observe,
        ),
    ];
    for r in &denied {
        let resp = serve(&mut a, r);
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(con::CON_ACTION_NOT_DELEGATED.get()),
            "{:?}",
            r.op
        );
        assert_eq!(resp.http_status, 403, "{:?}", r.op);
        assert!(matches!(resp.body, BodyDescriptor::Empty), "{:?}", r.op);
    }
    a.effective = vec![ActionGroup::Dev];
    let mut outside = http_req(8, HttpMethod::Get, TRUST_PATH, ActionGroup::Observe);
    outside.operation_key = None;
    assert_eq!(check(&mut a, &outside), Err(con::CON_ACTION_NOT_DELEGATED));
    // a refused request runs no handler and writes nothing; the read wrote nothing either
    assert_eq!(card.frames(), before);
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

// ---- WP-D1-11: dev.faults.arm (per SEAM-17 §3.18.4, §3.18.6)

/// A card with the T6c binding (`DelegationCard`) and a real development-mode state in `Development` at epoch 2 (the
/// devmode tests' card, enabled by root), whose registry `dev.faults.arm` arms into.
struct FaultsCard {
    deleg: DelegationCard,
    _d: crate::devmode::tests::TmpDir,
    dev: crate::devmode::tests::DevCard,
}

impl FaultsCard {
    fn new(tag: &str) -> Self {
        let d = crate::devmode::tests::tmp(tag);
        let dev = crate::devmode::tests::dev_card(&d.0, true);
        dev.dev
            .enable(
                crate::devmode::tests::ROOT,
                &crate::devmode::tests::request(Some("area")),
            )
            .unwrap();
        Self {
            deleg: DelegationCard::new(tag),
            _d: d,
            dev,
        }
    }

    /// The node's (mode code, epoch) now, as the channel reads it for check 8.
    fn mode(&self) -> (ModeCode, u64) {
        let s = self.dev.dev.state();
        (
            crate::mgmt::console_channel::mode_code(s.mode),
            s.epoch.get(),
        )
    }

    /// `r` through the §3.12 checks and, if they pass, its dev op's answer, received and answered at `at`.
    fn run(
        &self,
        a: &mut SessionAuth,
        r: &ChannelRequest,
        at: Instant,
    ) -> nv_stx_console_proto::envelope::ChannelResponse {
        use crate::mgmt::console::delegation::refusal;
        use crate::mgmt::console::dev::{DevContext, answer};
        let mode = self.mode();
        match a.authorize(r, at, at, mode) {
            Ok(ConsoleOp::Dev(op)) => {
                let t = self
                    .deleg
                    .store
                    .current(DelegationCard::binding_id())
                    .unwrap();
                answer(
                    op,
                    r,
                    at,
                    at,
                    &DevContext {
                        target: &t,
                        mode: mode.0,
                        development_epoch: NonZeroU64::new(mode.1).unwrap(),
                        devmode: Some(self.dev.dev.as_ref()),
                        providers: None,
                    },
                )
            }
            Ok(other) => panic!("not a dev op: {other:?}"),
            Err(code) => refusal(r.request_id, code),
        }
    }

    /// The journals' frame counts (the binding's and the development state's).
    fn written(&self) -> (usize, usize) {
        (self.deleg.frames(), self.dev.frames().len())
    }

    /// The registry's live entries at `at`.
    fn armed(&self, at: Instant) -> usize {
        self.dev.dev.faults().len(at)
    }
}

/// A valid fault on the card `n`: `mgt.journal.after_persist_before_reply` (a registered point, S2.13) on
/// `nv-stx-agent`, `delay{5}`, `always`, 10 hits, 60 s.
fn fault(n: NodeId, seq: u32) -> nv_stx_console_proto::envelope::DevFaultArm {
    use nv_stx_console_proto::envelope::{
        DevFaultArm, FaultAction, FaultCleanup, FaultLifetime, FaultTarget, FaultTrigger,
    };
    DevFaultArm {
        seq: std::num::NonZeroU32::new(seq).unwrap(),
        failpoint: "mgt.journal.after_persist_before_reply".to_owned(),
        target: FaultTarget {
            node_id: n,
            service: "nv-stx-agent".to_owned(),
            instance: None,
        },
        action: FaultAction::Delay { ms: 5 },
        trigger: FaultTrigger::Always,
        lifetime: FaultLifetime {
            max_hits: 10,
            expires_ms: 60_000,
        },
        cleanup: FaultCleanup::Auto,
        selector: None,
        critical_keys: Vec::new(),
    }
}

/// `dev.faults.arm` of `f` with request ID byte `id`: group `dev`, an operation key, key 14 for this card at g 1 and
/// development epoch 2.
fn arm_req(id: u8, f: &nv_stx_console_proto::envelope::DevFaultArm) -> ChannelRequest {
    use nv_stx_console_proto::envelope::DEV_FAULTS_ARM_OP;
    let mut r = dev_req(id);
    r.op = ChannelOp::Named(DEV_FAULTS_ARM_OP.to_owned());
    r.operation_key = Some(format!("con-fault-{id:032x}"));
    r.dev.as_mut().unwrap().development_epoch = NonZeroU64::new(2).unwrap();
    r.body = BodyDescriptor::Inline(f.encode().unwrap());
    r
}

fn code_of(resp: &nv_stx_console_proto::envelope::ChannelResponse) -> Option<ErrorCode> {
    resp.error
        .as_ref()
        .map(|e| ErrorCode::from_wire(e.code).unwrap())
}

/// What a valid arm answers on this build: per SEAM-17 §3.18.6, without `dev-failpoints` the kind
/// `unsupported_feature` (`ERR_UNSUPPORTED`, 501); with it, 200 `armed`.
#[cfg(not(feature = "dev-failpoints"))]
fn assert_valid_arm_answer(resp: &nv_stx_console_proto::envelope::ChannelResponse) {
    assert_eq!(
        (resp.http_status, code_of(resp)),
        (501, Some(err::ERR_UNSUPPORTED))
    );
    let e = resp.error.as_ref().unwrap();
    assert_eq!(
        e.kind,
        u32::from(nv_stx_errors::ErrorKind::UnsupportedFeature.to_wire())
    );
}

#[cfg(feature = "dev-failpoints")]
fn assert_valid_arm_answer(resp: &nv_stx_console_proto::envelope::ChannelResponse) {
    assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
}

/// WP-D1-11 DENY (both builds), each with nothing armed and nothing written, beside the valid arm that reaches the
/// arming step (the paired positive, so no refusal below passes vacuously):
/// - (a) the faults delegation: on the card it is group `dev` (no finer `faults` permission exists), so an arm
///   without `dev` delegated is `CON_ACTION_NOT_DELEGATED` at check 7;
/// - (b) an unpinned card: a target node that is not this card, and a development binding for another node (check
///   8), are `CON_TARGET_MISMATCH`;
/// - (c) expires_ms 0 and 3 600 001, max_hits 0 and 1 000 001 are `ERR_MALFORMED_MESSAGE`;
/// - (d) a failpoint in two parts, in uppercase, with a leading digit, or 129 bytes long is `ERR_MALFORMED_MESSAGE`;
///   the 128-byte name passes (d) and reaches the arming step, which refuses it `ERR_UNSUPPORTED` on both builds (no
///   `dev-failpoints`; or, S2.13, not a point the build's registry compiles).
#[test]
fn dev_faults_arm_refusals_arm_nothing_and_write_nothing() {
    let card = FaultsCard::new("faults-deny");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let me = node(LAST);
    let before = card.written();
    let at = Instant::now();
    let mut id = 100u8;
    let mut next = || {
        id += 1;
        id
    };
    let refused = |a: &mut SessionAuth, r: ChannelRequest, want: ErrorCode, what: &str| {
        let resp = card.run(a, &r, at);
        assert_eq!(code_of(&resp), Some(want), "{what}");
        assert_eq!(card.armed(at), 0, "{what}: nothing armed");
        assert_eq!(card.written(), before, "{what}: nothing written");
    };

    // (a) group dev not delegated
    let mut no_dev = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    no_dev.effective = vec![ActionGroup::Observe];
    refused(
        &mut no_dev,
        arm_req(next(), &fault(me, 1)),
        con::CON_ACTION_NOT_DELEGATED,
        "(a) dev not delegated",
    );

    // (b) another card as the target; a development binding for another card
    refused(
        &mut a,
        arm_req(next(), &fault(node(LAST + 1), 1)),
        con::CON_TARGET_MISMATCH,
        "(b) target another node",
    );
    let mut other_binding = arm_req(next(), &fault(me, 1));
    other_binding.dev.as_mut().unwrap().node_id = node(LAST + 1);
    refused(
        &mut a,
        other_binding,
        con::CON_TARGET_MISMATCH,
        "(b) DevBinding another node",
    );

    // (c) the lifetime
    for (max_hits, expires_ms) in [(10, 0), (10, 3_600_001), (0, 60_000), (1_000_001, 60_000)] {
        let mut f = fault(me, 1);
        f.lifetime = nv_stx_console_proto::envelope::FaultLifetime {
            max_hits,
            expires_ms,
        };
        refused(
            &mut a,
            arm_req(next(), &f),
            err::ERR_MALFORMED_MESSAGE,
            &format!("(c) max_hits {max_hits} expires_ms {expires_ms}"),
        );
    }

    // (d) the failpoint form
    let long = |mid: usize| format!("{}.{}.c", "a".repeat(64), "b".repeat(mid));
    assert_eq!((long(62).len(), long(61).len()), (129, 128));
    for bad in [
        "io.before_commit".to_owned(),
        "IO.w6.before_commit".to_owned(),
        "1o.w6.before_commit".to_owned(),
        long(62),
    ] {
        let mut f = fault(me, 1);
        f.failpoint.clone_from(&bad);
        refused(
            &mut a,
            arm_req(next(), &f),
            err::ERR_MALFORMED_MESSAGE,
            &format!("(d) {bad}"),
        );
    }

    // the paired positives: the valid fault, and the 128-byte name, reach the arming step
    let resp = card.run(&mut a, &arm_req(next(), &fault(me, 1)), at);
    assert_valid_arm_answer(&resp);
    let mut f = fault(me, 2);
    f.failpoint = long(61);
    assert_eq!(
        code_of(&card.run(&mut a, &arm_req(next(), &f), at)),
        Some(err::ERR_UNSUPPORTED),
        "the 128-byte name passes the form and is refused at arming"
    );
}

/// WP-D1-11 ALLOW, default build (per SEAM-17 §3.18.6): a valid arm answers `unsupported_feature`, nothing is armed
/// (a build without `dev-failpoints` has no registry storage) and nothing is written.
#[cfg(not(feature = "dev-failpoints"))]
#[test]
fn without_dev_failpoints_a_valid_arm_is_unsupported_and_arms_nothing() {
    let card = FaultsCard::new("faults-default");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let before = card.written();
    let at = Instant::now();
    let resp = card.run(&mut a, &arm_req(1, &fault(node(LAST), 1)), at);
    assert_valid_arm_answer(&resp);
    assert_eq!(resp.body, BodyDescriptor::Empty);
    assert_eq!(card.armed(at), 0);
    assert_eq!(card.written(), before);
}

/// WP-D1-11 ALLOW, `dev-failpoints` build: a valid arm answers 200 `armed` and the registry holds exactly that entry;
/// a repeat (a new request, the same session and seq, the same fault) answers the same entry and writes nothing; the
/// same key with another fault is `ERR_IDEMPOTENCY_KEY_REUSED`; the entry ends once the injected clock passes its
/// monotonic deadline (receipt + expires_ms) and after `max_hits` hits; a mode change clears the registry.
#[cfg(feature = "dev-failpoints")]
#[test]
fn with_dev_failpoints_an_arm_is_held_until_its_deadline_hits_or_a_mode_change() {
    use nv_stx_console_proto::envelope::{DevFaultArmed, FaultArmState, FaultLifetime};

    use crate::mgmt::console::faults::ArmKey;
    let card = FaultsCard::new("faults-armed");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let me = node(LAST);
    let before = card.written();
    let at = Instant::now();
    let armed = |resp: &nv_stx_console_proto::envelope::ChannelResponse| {
        assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("an inline answer")
        };
        DevFaultArmed::decode(b).unwrap()
    };
    let first = armed(&card.run(&mut a, &arm_req(1, &fault(me, 1)), at));
    assert_eq!(
        (first.armed_id.get(), first.expires_in_ms, first.state),
        (1, 60_000, FaultArmState::Armed)
    );
    let key = ArmKey {
        dev_session: [0x62; 16],
        seq: 1,
    };
    let reg = card.dev.dev.faults();
    assert_eq!(card.armed(at), 1);
    let e = reg.get(&key, at).unwrap();
    assert_eq!(
        (e.armed_id, e.fault.clone(), e.deadline, e.hits),
        (
            first.armed_id,
            fault(me, 1),
            at + Duration::from_millis(60_000),
            0
        )
    );
    // the repeat: the same entry, nothing new
    let later = at + Duration::from_millis(1_000);
    let again = armed(&card.run(&mut a, &arm_req(2, &fault(me, 1)), later));
    assert_eq!(
        (again.armed_id, again.expires_in_ms),
        (first.armed_id, 59_000)
    );
    assert_eq!(card.armed(later), 1);
    // the same key, another fault
    let mut other = fault(me, 1);
    other.failpoint = "mgt.journal.after_append_before_fsync".to_owned();
    assert_eq!(
        code_of(&card.run(&mut a, &arm_req(3, &other), later)),
        Some(err::ERR_IDEMPOTENCY_KEY_REUSED)
    );
    assert_eq!(reg.get(&key, later).unwrap().fault, fault(me, 1));
    // the deadline, on the injected clock
    assert_eq!(card.armed(at + Duration::from_millis(59_999)), 1);
    assert_eq!(card.armed(at + Duration::from_millis(60_000)), 0);
    assert!(!reg.hit(&key, at + Duration::from_millis(60_000)));
    // max_hits: two hits end an entry of max_hits 2
    let mut two = fault(me, 2);
    two.lifetime = FaultLifetime {
        max_hits: 2,
        expires_ms: 60_000,
    };
    let t = Instant::now();
    armed(&card.run(&mut a, &arm_req(4, &two), t));
    let key2 = ArmKey { seq: 2, ..key };
    assert!(reg.hit(&key2, t));
    assert_eq!(reg.get(&key2, t).unwrap().hits, 1);
    assert!(reg.hit(&key2, t));
    assert!(reg.get(&key2, t).is_none());
    assert!(!reg.hit(&key2, t));
    // nothing of it was journalled
    assert_eq!(card.written(), before);
    // a mode change clears the registry
    armed(&card.run(&mut a, &arm_req(5, &fault(me, 3)), t));
    assert_eq!(card.armed(t), 1);
    card.dev
        .dev
        .disable(crate::devmode::tests::ROOT, "done")
        .unwrap();
    assert_eq!(card.armed(t), 0);
    // and the node is no longer in Development at that epoch: check 8 refuses a new arm
    assert_eq!(
        code_of(&card.run(&mut a, &arm_req(6, &fault(me, 4)), t)),
        Some(con::CON_MODE_EPOCH_STALE)
    );
    assert_eq!(card.armed(t), 0);
}

/// WP-D1-11, `dev-failpoints` build: the registry holds at most 64 live entries; the 65th distinct arm is
/// `ERR_LIMIT_EXCEEDED` and arms nothing, while a repeat of an armed one still answers.
#[cfg(feature = "dev-failpoints")]
#[test]
fn with_dev_failpoints_the_65th_distinct_arm_is_refused() {
    use crate::mgmt::console::faults::MAX_ARMED;
    let card = FaultsCard::new("faults-limit");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let me = node(LAST);
    let at = Instant::now();
    assert_eq!(MAX_ARMED, 64);
    for seq in 1..=64u32 {
        let id = u8::try_from(100 + seq).unwrap();
        assert_eq!(
            card.run(&mut a, &arm_req(id, &fault(me, seq)), at)
                .http_status,
            200,
            "seq {seq}"
        );
    }
    assert_eq!(card.armed(at), 64);
    assert_eq!(
        code_of(&card.run(&mut a, &arm_req(170, &fault(me, 65)), at)),
        Some(err::ERR_LIMIT_EXCEEDED)
    );
    assert_eq!(card.armed(at), 64);
    assert_eq!(
        card.run(&mut a, &arm_req(171, &fault(me, 64)), at)
            .http_status,
        200
    );
}

/// WP-D1-11: `dev.capabilities.get` lists `dev.faults.arm` on every build (without `dev-failpoints` the op answers
/// `unsupported_feature`, so it is listed, never hidden), in group `dev`, and names no failpoint.
#[test]
fn capabilities_list_the_arm_op_on_every_build() {
    use nv_stx_console_proto::envelope::DEV_FAULTS_ARM_OP;

    use crate::mgmt::console::dev::{capabilities, lookup};
    let c = capabilities();
    assert!(c.ops.iter().any(|o| o == DEV_FAULTS_ARM_OP), "{:?}", c.ops);
    assert!(c.faults.is_empty());
    assert_eq!(console_op_group(DEV_FAULTS_ARM_OP), Some(ActionGroup::Dev));
    assert!(!lookup(DEV_FAULTS_ARM_OP).unwrap().read);
    // S2.13: dev.faults.disarm likewise, a write in group dev
    use nv_stx_console_proto::envelope::DEV_FAULTS_DISARM_OP;
    assert!(
        c.ops.iter().any(|o| o == DEV_FAULTS_DISARM_OP),
        "{:?}",
        c.ops
    );
    assert_eq!(
        console_op_group(DEV_FAULTS_DISARM_OP),
        Some(ActionGroup::Dev)
    );
    assert!(!lookup(DEV_FAULTS_DISARM_OP).unwrap().read);
}

/// `dev.faults.disarm` of `seq` with request ID byte `id`, as [`arm_req`] builds an arm.
fn disarm_req(id: u8, seq: u32) -> ChannelRequest {
    use nv_stx_console_proto::envelope::{DEV_FAULTS_DISARM_OP, DevFaultDisarm};
    let mut r = dev_req(id);
    r.op = ChannelOp::Named(DEV_FAULTS_DISARM_OP.to_owned());
    r.operation_key = Some(format!("con-disarm-{id:032x}"));
    r.dev.as_mut().unwrap().development_epoch = NonZeroU64::new(2).unwrap();
    r.body = BodyDescriptor::Inline(
        DevFaultDisarm {
            seq: std::num::NonZeroU32::new(seq).unwrap(),
            critical_keys: Vec::new(),
        }
        .encode()
        .unwrap(),
    );
    r
}

/// S2.13 DENY (both builds): a disarm whose body does not decode is `ERR_MALFORMED_MESSAGE`, and one without `dev`
/// delegated `CON_ACTION_NOT_DELEGATED` at check 7; nothing is written.
#[test]
fn dev_faults_disarm_refusals_write_nothing() {
    let card = FaultsCard::new("disarm-deny");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let before = card.written();
    let at = Instant::now();
    let mut bad = disarm_req(1, 1);
    bad.body = BodyDescriptor::Inline(vec![0xa1, 0x01, 0x00]);
    assert_eq!(
        code_of(&card.run(&mut a, &bad, at)),
        Some(err::ERR_MALFORMED_MESSAGE)
    );
    let mut no_dev = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    no_dev.effective = vec![ActionGroup::Observe];
    assert_eq!(
        code_of(&card.run(&mut no_dev, &disarm_req(2, 1), at)),
        Some(con::CON_ACTION_NOT_DELEGATED)
    );
    assert_eq!(card.written(), before);
}

/// S2.13 DENY, a build without `dev-failpoints` (the release core build): arm and disarm both answer
/// `ERR_UNSUPPORTED` (kind `unsupported_feature`), nothing is armed and nothing written.
#[cfg(not(feature = "dev-failpoints"))]
#[test]
fn without_dev_failpoints_arm_and_disarm_are_unsupported() {
    let card = FaultsCard::new("disarm-default");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let before = card.written();
    let at = Instant::now();
    let arm = card.run(&mut a, &arm_req(1, &fault(node(LAST), 1)), at);
    assert_valid_arm_answer(&arm);
    let resp = card.run(&mut a, &disarm_req(2, 1), at);
    assert_eq!(
        (resp.http_status, code_of(&resp)),
        (501, Some(err::ERR_UNSUPPORTED))
    );
    assert_eq!(card.armed(at), 0);
    assert_eq!(card.written(), before);
}

/// `con.channel.drop_mid_op` with `drop_connection` (S3.11), on this card's agent.
fn drop_mid_op_fault(seq: u32) -> nv_stx_console_proto::envelope::DevFaultArm {
    let mut f = fault(node(LAST), seq);
    f.failpoint = "con.channel.drop_mid_op".to_owned();
    f.action = nv_stx_console_proto::envelope::FaultAction::DropConnection;
    f
}

/// S3.11 DENY, a build without `dev-failpoints` (the release core build): the release build does not contain
/// `con.channel.drop_mid_op`, so its arm, with the one action it takes, answers `ERR_UNSUPPORTED` (kind
/// `unsupported_feature`) and nothing is armed or written.
#[cfg(not(feature = "dev-failpoints"))]
#[test]
fn without_dev_failpoints_con_channel_drop_mid_op_is_unsupported() {
    let card = FaultsCard::new("drop-mid-op-default");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let before = card.written();
    let at = Instant::now();
    assert_valid_arm_answer(&card.run(&mut a, &arm_req(1, &drop_mid_op_fault(1)), at));
    assert_eq!(card.armed(at), 0);
    assert_eq!(card.written(), before);
}

/// S3.11 ALLOW, `dev-failpoints` build: `con.channel.drop_mid_op` is registered and arms with `drop_connection`
/// (200 `armed`, one entry); DENY: every action its site does not apply is `ERR_UNSUPPORTED` with nothing armed.
#[cfg(feature = "dev-failpoints")]
#[test]
fn with_dev_failpoints_con_channel_drop_mid_op_arms_with_drop_connection_only() {
    use nv_stx_console_proto::envelope::FaultAction;
    let card = FaultsCard::new("drop-mid-op-armed");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let at = Instant::now();
    for (i, action) in [
        FaultAction::Delay { ms: 5 },
        FaultAction::Error {
            code: "IO_COMMIT_AMBIGUOUS".to_owned(),
        },
        FaultAction::Crash,
        FaultAction::KillProcess,
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = drop_mid_op_fault(1);
        f.action = action.clone();
        let id = u8::try_from(i + 1).unwrap();
        assert_eq!(
            code_of(&card.run(&mut a, &arm_req(id, &f), at)),
            Some(err::ERR_UNSUPPORTED),
            "{action:?}"
        );
    }
    assert_eq!(card.armed(at), 0, "nothing armed");
    let resp = card.run(&mut a, &arm_req(10, &drop_mid_op_fault(1)), at);
    assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
    assert_eq!(card.armed(at), 1);
}

/// S2.13 DENY, `dev-failpoints` build: at the arming step, a failpoint the build does not compile, each action the
/// journal's sites do not apply, and a target service other than the point's process are refused (`ERR_UNSUPPORTED`,
/// `CON_TARGET_MISMATCH`) with nothing armed; once the node leaves `Development`, a disarm is `CON_MODE_EPOCH_STALE`
/// at check 8 and the entry the session armed before is gone with the transition. Paired with the ALLOW below.
#[cfg(feature = "dev-failpoints")]
#[test]
fn with_dev_failpoints_unregistered_points_actions_and_services_are_refused() {
    use nv_stx_console_proto::envelope::FaultAction;
    let card = FaultsCard::new("faults-registry");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let me = node(LAST);
    let at = Instant::now();
    let mut id = 0u8;
    let mut next = || {
        id += 1;
        id
    };
    let mut f = fault(me, 1);
    f.failpoint = "io.w6.before_commit".to_owned();
    assert_eq!(
        code_of(&card.run(&mut a, &arm_req(next(), &f), at)),
        Some(err::ERR_UNSUPPORTED),
        "a point the build does not compile"
    );
    for action in [
        FaultAction::KillProcess,
        FaultAction::DropConnection,
        FaultAction::ExhaustBudget {
            resource: "journal".to_owned(),
        },
        FaultAction::WithholdDestination,
        FaultAction::Reorder { window: 2 },
    ] {
        let mut f = fault(me, 1);
        f.action = action.clone();
        assert_eq!(
            code_of(&card.run(&mut a, &arm_req(next(), &f), at)),
            Some(err::ERR_UNSUPPORTED),
            "{action:?}"
        );
    }
    let mut f = fault(me, 1);
    f.target.service = "nv-stx-storage".to_owned();
    assert_eq!(
        code_of(&card.run(&mut a, &arm_req(next(), &f), at)),
        Some(con::CON_TARGET_MISMATCH),
        "another service"
    );
    assert_eq!(card.armed(at), 0, "nothing armed");
    // the paired positive at the same step, then the mode leaves Development
    assert_eq!(
        card.run(&mut a, &arm_req(next(), &fault(me, 1)), at)
            .http_status,
        200
    );
    assert_eq!(card.armed(at), 1);
    card.dev
        .dev
        .disable(crate::devmode::tests::ROOT, "done")
        .unwrap();
    assert_eq!(
        code_of(&card.run(&mut a, &disarm_req(next(), 1), at)),
        Some(con::CON_MODE_EPOCH_STALE)
    );
    assert_eq!(card.armed(at), 0);
}

/// S2.13 ALLOW, `dev-failpoints` build: arm `mgt.journal.after_persist_before_reply` (`delay{5}`, `always`, 10 hits),
/// the journal's site fires it twice ([`FaultRegistry::fire`] as `journal_point` calls it: the action and the count),
/// a point nobody armed fires nothing, and the disarm answers `disarmed` with 2 hits; the entry is gone, so a second
/// disarm answers `absent`. An entry of `max_hits` 1 ends at its hit and its disarm answers `ended` with 1. No frame is
/// journalled by any of it.
///
/// [`FaultRegistry::fire`]: crate::mgmt::console::faults::FaultRegistry::fire
#[cfg(feature = "dev-failpoints")]
#[test]
fn with_dev_failpoints_arm_fire_disarm_reports_the_hits() {
    use nv_stx_console_proto::envelope::{
        DevFaultDisarmed, FaultAction, FaultDisarmState, FaultLifetime,
    };

    use crate::mgmt::console::faults::{
        MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC, MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY,
    };
    let card = FaultsCard::new("faults-fire");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let me = node(LAST);
    let before = card.written();
    let at = Instant::now();
    let disarmed = |resp: &nv_stx_console_proto::envelope::ChannelResponse| {
        assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("an inline answer")
        };
        let d = DevFaultDisarmed::decode(b).unwrap();
        (d.state, d.hits)
    };
    assert_eq!(
        card.run(&mut a, &arm_req(1, &fault(me, 1)), at).http_status,
        200
    );
    let reg = card.dev.dev.faults();
    assert!(
        reg.fire(MGT_JOURNAL_AFTER_APPEND_BEFORE_FSYNC, at)
            .is_none()
    );
    for n in 1..=2 {
        let f = reg
            .fire(MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY, at)
            .unwrap();
        assert_eq!(
            (f.key.dev_session, f.key.seq, f.action, f.hits),
            ([0x62; 16], 1, FaultAction::Delay { ms: 5 }, n)
        );
    }
    assert_eq!(
        disarmed(&card.run(&mut a, &disarm_req(2, 1), at)),
        (FaultDisarmState::Disarmed, 2)
    );
    assert_eq!(card.armed(at), 0);
    assert!(
        reg.fire(MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY, at)
            .is_none()
    );
    assert_eq!(
        disarmed(&card.run(&mut a, &disarm_req(3, 1), at)),
        (FaultDisarmState::Absent, 0)
    );
    // ended at max_hits: the count is kept for the disarm
    let mut once = fault(me, 2);
    once.lifetime = FaultLifetime {
        max_hits: 1,
        expires_ms: 60_000,
    };
    assert_eq!(card.run(&mut a, &arm_req(4, &once), at).http_status, 200);
    assert_eq!(
        reg.fire(MGT_JOURNAL_AFTER_PERSIST_BEFORE_REPLY, at)
            .map(|f| f.hits),
        Some(1)
    );
    assert_eq!(card.armed(at), 0);
    assert_eq!(
        disarmed(&card.run(&mut a, &disarm_req(5, 2), at)),
        (FaultDisarmState::Ended, 1)
    );
    assert_eq!(card.written(), before, "nothing journalled");
}

/// `op` (`dev.workspace.reset` or `…reseed`) at workspace `generation` with request ID byte `id`: group `dev`, an
/// operation key, key 14 for this card at g 1 and development epoch 2 (the epoch `FaultsCard`'s enable reached).
fn workspace_req(id: u8, op: &str, generation: u64) -> ChannelRequest {
    use nv_stx_console_proto::envelope::DevWorkspaceReset;
    let mut r = dev_req(id);
    r.op = ChannelOp::Named(op.to_owned());
    r.operation_key = Some(format!("con-workspace-{id:032x}"));
    r.dev.as_mut().unwrap().development_epoch = NonZeroU64::new(2).unwrap();
    r.body = BodyDescriptor::Inline(
        DevWorkspaceReset {
            generation: NonZeroU64::new(generation).unwrap(),
            critical_keys: Vec::new(),
        }
        .encode()
        .unwrap(),
    );
    r
}

/// WP-D1-04 task 5 DENY (both builds; SEAM-17 §3.18.4 authz of a card op), each refused with nothing written: a
/// session without `channel.dev`, a binding without group `dev` delegated, a request without an operation key, a
/// development binding at another epoch, and a body that does not decode. The paired ALLOW is the next test.
#[test]
fn dev_workspace_refusals_replace_nothing_and_write_nothing() {
    use nv_stx_console_proto::envelope::{DEV_WORKSPACE_RESEED_OP, DEV_WORKSPACE_RESET_OP};
    let card = FaultsCard::new("workspace-deny");
    let before = card.written();
    let at = Instant::now();
    for (i, op) in [DEV_WORKSPACE_RESET_OP, DEV_WORKSPACE_RESEED_OP]
        .into_iter()
        .enumerate()
    {
        let base = 10 * u8::try_from(i).unwrap();
        let refused = |a: &mut SessionAuth, r: ChannelRequest, want: ErrorCode, what: &str| {
            let resp = card.run(a, &r, at);
            assert_eq!(code_of(&resp), Some(want), "{op} {what}");
            assert_eq!(card.written(), before, "{op} {what}: nothing written");
        };
        let mut no_channel_dev = card.deleg.dev_auth(ConsoleRole::Pdk, false);
        refused(
            &mut no_channel_dev,
            workspace_req(base + 1, op, 2),
            con::CON_ACTION_NOT_DELEGATED,
            "channel.dev not negotiated",
        );
        let mut no_dev = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        no_dev.effective = vec![ActionGroup::Observe];
        refused(
            &mut no_dev,
            workspace_req(base + 2, op, 2),
            con::CON_ACTION_NOT_DELEGATED,
            "group dev not delegated",
        );
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let mut r = workspace_req(base + 3, op, 2);
        r.operation_key = None;
        refused(
            &mut a,
            r,
            err::ERR_IDEMPOTENCY_KEY_REQUIRED,
            "no operation key",
        );
        let mut r = workspace_req(base + 4, op, 2);
        r.dev.as_mut().unwrap().development_epoch = NonZeroU64::new(3).unwrap();
        refused(&mut a, r, con::CON_MODE_EPOCH_STALE, "another epoch");
        let mut r = workspace_req(base + 5, op, 2);
        r.body = BodyDescriptor::Inline(vec![0xa1, 0x01, 0x01]);
        refused(&mut a, r, err::ERR_MALFORMED_MESSAGE, "generation 1");
    }
}

/// WP-D1-04 task 5 ALLOW (both builds): on a `pdk` binding with `dev` delegated, in `Development` at the binding's
/// epoch, reset then reseed answer 200 naming their generation with nothing journalled (the binding and the
/// development state write no frame: identity, generations, delegation and floors are as they were); a build without
/// `dev-failpoints` holds no armed failpoint, so none is cleared, and no fixture set exists, so none is reseeded.
#[test]
fn dev_workspace_reset_and_reseed_answer_their_generation_and_write_nothing() {
    use nv_stx_console_proto::envelope::{
        DEV_WORKSPACE_RESEED_OP, DEV_WORKSPACE_RESET_OP, DevWorkspaceResult,
    };
    let card = FaultsCard::new("workspace-allow");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let target = card
        .deleg
        .store
        .current(DelegationCard::binding_id())
        .unwrap();
    let before = card.written();
    let at = Instant::now();
    for (id, op, generation) in [
        (1, DEV_WORKSPACE_RESET_OP, 2),
        (2, DEV_WORKSPACE_RESEED_OP, 3),
    ] {
        let resp = card.run(&mut a, &workspace_req(id, op, generation), at);
        assert_eq!((resp.http_status, resp.error.as_ref()), (200, None), "{op}");
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("an inline answer")
        };
        assert_eq!(
            DevWorkspaceResult::decode(b).unwrap(),
            DevWorkspaceResult {
                generation: NonZeroU64::new(generation).unwrap(),
                faults_cleared: 0,
                fixtures_reseeded: 0,
                critical_keys: Vec::new(),
            },
            "{op}"
        );
    }
    assert_eq!(card.written(), before, "nothing journalled");
    let after = card
        .deleg
        .store
        .current(DelegationCard::binding_id())
        .unwrap();
    assert_eq!(
        (
            after.g,
            after.credential_generation,
            after.delegation_revision,
            after.key_epoch,
            after.journal_high_seq
        ),
        (
            target.g,
            target.credential_generation,
            target.delegation_revision,
            target.key_epoch,
            target.journal_high_seq
        ),
        "the binding and its floors are untouched"
    );
}

/// WP-D1-04 task 5 ALLOW, `dev-failpoints` build: a reset drops exactly the failpoints its own development session
/// armed (two), keeps another session's (one), and a second reset clears none.
#[cfg(feature = "dev-failpoints")]
#[test]
fn with_dev_failpoints_a_workspace_reset_drops_only_its_sessions_faults() {
    use nv_stx_console_proto::envelope::{DEV_WORKSPACE_RESET_OP, DevWorkspaceResult};
    let card = FaultsCard::new("workspace-faults");
    let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
    let me = node(LAST);
    let at = Instant::now();
    for (id, seq) in [(1, 1), (2, 2)] {
        let resp = card.run(&mut a, &arm_req(id, &fault(me, seq)), at);
        assert_eq!(resp.http_status, 200);
    }
    let mut other = arm_req(3, &fault(me, 1));
    other.dev.as_mut().unwrap().dev_session_id = DevSessionId::from_bytes([0x63; 16]).unwrap();
    assert_eq!(card.run(&mut a, &other, at).http_status, 200);
    assert_eq!(card.armed(at), 3);
    let cleared = |a: &mut SessionAuth, id: u8, generation: u64| {
        let resp = card.run(
            a,
            &workspace_req(id, DEV_WORKSPACE_RESET_OP, generation),
            at,
        );
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("an inline answer: {resp:?}")
        };
        DevWorkspaceResult::decode(b).unwrap().faults_cleared
    };
    assert_eq!(cleared(&mut a, 4, 2), 2);
    assert_eq!(card.armed(at), 1, "another session's fault stays");
    assert_eq!(cleared(&mut a, 5, 3), 0);
}

// ---- S2.13 PR-3: storage failpoints relayed to nv-stx-storage over the SCC (the SEAM-17/19 owner's ruling of 13
// November 2026; nv-stx's SEAM-05 §3.29 conditions)

#[cfg(feature = "dev-failpoints")]
mod storage_faults {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use nv_stx_config::instance_token::InstanceToken;
    use nv_stx_console_proto::envelope::{
        DevFaultArm, DevFaultDisarmed, FaultAction, FaultDisarmState, FaultSelector, FaultTrigger,
    };
    use nv_stx_mgmt_api::scc::{
        self, CAP_DEV_FAULTS_V1, FaultRelayError, FaultRequest, FaultResult, FaultState, HelloAck,
        Role, ScBody, SccTransport,
    };
    use nv_stx_telemetry::audit::kinds::{DEV_MODE_DISABLE, MGT_DEV_FAULT};
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    use nv_stx_telemetry::audit::proto::mode_stamp::Mode;
    use nv_stx_telemetry::audit::proto::{AuditEvent, MgtDevFault};
    use nv_stx_types::id::{BucketId, NamespaceId};

    use super::*;
    use crate::mgmt::console::faults::StorageFaults;

    fn token_bytes() -> Vec<u8> {
        (1u8..=32).collect()
    }

    /// One scripted SCC session: the answers, and what the agent sent.
    struct Script {
        answers: VecDeque<Vec<u8>>,
        sent: Vec<Vec<u8>>,
    }

    impl SccTransport for Script {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
            self.sent.push(packet.to_vec());
            Ok(())
        }
        fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.answers.pop_front())
        }
    }

    /// nv-stx-storage as the agent sees it: each relay is a fresh session through the REAL `scc::relay_fault`, whose
    /// HelloAck offers this session's `caps`; storage answers each request with `next` (default: ARMED for an arm,
    /// DISARMED for a disarm, with `hits`). Records every fault message that left the agent, in order.
    struct Storage {
        caps: Mutex<Vec<String>>,
        next: Mutex<Option<(FaultState, u64)>>,
        sent: Mutex<Vec<ScBody>>,
        /// The count the next disarm-all answers (then 0: storage holds nothing more).
        holds: Mutex<u32>,
        /// Unreachable: every relay fails with `Unavailable` and nothing is sent.
        down: Mutex<bool>,
    }

    impl Storage {
        fn new(offers: bool) -> Arc<Self> {
            Arc::new(Self {
                caps: Mutex::new(if offers {
                    vec![CAP_DEV_FAULTS_V1.to_owned()]
                } else {
                    vec!["mgmt-handler.v1:metadata".to_owned()]
                }),
                next: Mutex::new(None),
                sent: Mutex::new(Vec::new()),
                holds: Mutex::new(0),
                down: Mutex::new(false),
            })
        }
        fn sent(&self) -> Vec<ScBody> {
            self.sent.lock().unwrap().clone()
        }
        fn arms(&self) -> Vec<scc::FaultArm> {
            self.sent()
                .into_iter()
                .filter_map(|b| match b {
                    ScBody::FaultArm(a) => Some(a),
                    _ => None,
                })
                .collect()
        }
        fn disarms(&self) -> Vec<scc::FaultDisarm> {
            self.sent()
                .into_iter()
                .filter_map(|b| match b {
                    ScBody::FaultDisarm(d) => Some(d),
                    _ => None,
                })
                .collect()
        }
    }

    impl StorageFaults for Storage {
        fn relay(
            &self,
            request: FaultRequest,
            audit: &mut dyn FnMut() -> bool,
        ) -> Result<FaultResult, FaultRelayError> {
            if *self.down.lock().unwrap() {
                return Err(FaultRelayError::Unavailable);
            }
            let (id, default, all) = match &request {
                FaultRequest::Arm(a) => (a.id.clone(), FaultState::Armed, false),
                FaultRequest::Disarm(d) => (d.id.clone(), FaultState::Disarmed, d.all),
            };
            let cleared = if all {
                std::mem::take(&mut *self.holds.lock().unwrap())
            } else {
                0
            };
            let (state, hits) = self.next.lock().unwrap().take().unwrap_or((default, 0));
            let ack = HelloAck {
                protocol_major: 1,
                protocol_minor: 0,
                role: i32::from(Role::Storage),
                pid: 77,
                instance_token: token_bytes(),
                loaded_artifact_digest: vec![0xd1; 32],
                release_version: "0.1.0".into(),
                capabilities: self.caps.lock().unwrap().clone(),
            };
            let result = FaultResult {
                id,
                state: state as i32,
                hits,
                cleared,
                ..FaultResult::default()
            };
            let mut t = Script {
                answers: [
                    scc::encode_packet(ScBody::HelloAck(ack)).unwrap(),
                    scc::encode_packet(ScBody::FaultResult(result)).unwrap(),
                ]
                .into(),
                sent: Vec::new(),
            };
            let token = InstanceToken::from_wire(&token_bytes()).unwrap();
            let r = scc::relay_fault(&mut t, &token, request, audit);
            self.sent.lock().unwrap().extend(
                t.sent
                    .iter()
                    .map(|p| scc::decode_packet(p).unwrap())
                    .filter(|b| !matches!(b, ScBody::Hello(_))),
            );
            r
        }
    }

    /// A storage fault on `io.w6.before_commit` for namespace 0x4E.., bucket 0x14.., prefix `fp-`.
    fn storage_fault(n: NodeId, seq: u32) -> DevFaultArm {
        let mut f = fault(n, seq);
        f.failpoint = "io.w6.before_commit".to_owned();
        f.target.service = "nv-stx-storage".to_owned();
        f.action = FaultAction::Error {
            code: "IO_COMMIT_AMBIGUOUS".to_owned(),
        };
        f.selector = Some(FaultSelector {
            namespace_id: NamespaceId::from_bytes([0x4E; 16]).unwrap(),
            bucket_id: BucketId::from_bytes([0x14; 16]).unwrap(),
            key_prefix: b"fp-".to_vec(),
        });
        f
    }

    /// A card in Development at epoch 2 with `storage` attached (the attach's own disarm-all is dropped from it).
    fn card_with(tag: &str, storage: &Arc<Storage>) -> FaultsCard {
        let card = FaultsCard::new(tag);
        card.dev
            .dev
            .attach_storage_faults(Arc::clone(storage) as Arc<dyn StorageFaults>);
        storage.sent.lock().unwrap().clear();
        card
    }

    /// The card's J1 audit events in journal order, decoded.
    fn audit_events(card: &FaultsCard) -> Vec<AuditEvent> {
        card.dev
            .frames()
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .clone()
            })
            .collect()
    }

    fn dev_fault(ev: &AuditEvent) -> Option<MgtDevFault> {
        (ev.kind_code == MGT_DEV_FAULT).then(|| {
            match ev.details.as_ref().and_then(|x| x.details.clone()) {
                Some(Details::MgtDevFault(c)) => c,
                other => panic!("{other:?}"),
            }
        })
    }

    /// The card's `mgt.dev.fault` J1 records of an arm or disarm, decoded.
    fn relay_records(card: &FaultsCard) -> Vec<MgtDevFault> {
        audit_events(card)
            .iter()
            .filter_map(dev_fault)
            .filter(|m| m.action != 3)
            .collect()
    }

    /// The card's `mgt.dev.fault` disarm-all records: (journal position among the audit events, the record, its
    /// development epoch stamp).
    fn disarm_all_records(card: &FaultsCard) -> Vec<(usize, MgtDevFault, Option<u64>)> {
        audit_events(card)
            .iter()
            .enumerate()
            .filter_map(|(i, ev)| {
                let m = dev_fault(ev).filter(|m| m.action == 3)?;
                let epoch = match ev.mode.as_ref().and_then(|s| s.mode.clone()) {
                    Some(Mode::Development(d)) => Some(d.epoch),
                    _ => None,
                };
                Some((i, m, epoch))
            })
            .collect()
    }

    /// The position of the card's first `dev.mode.disable` audit event (the Disabling transition's commit).
    fn disable_position(card: &FaultsCard) -> usize {
        audit_events(card)
            .iter()
            .position(|ev| ev.kind_code == DEV_MODE_DISABLE)
            .expect("no disable record")
    }

    /// Condition 1 DENY: a storage build without dev-failpoints (its HelloAck offers no `dev.faults.v1`) gets nothing:
    /// the arm answers `ERR_UNSUPPORTED`, no fault message left the agent, no audit record was written, nothing stays
    /// armed. Re-read on reconnect: a session that offered it before does not carry over.
    #[test]
    fn s213_deny_a_storage_without_the_capability_gets_nothing() {
        let storage = Storage::new(false);
        let card = card_with("s213-nocap", &storage);
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        let before = card.written();
        let resp = card.run(&mut a, &arm_req(1, &storage_fault(node(LAST), 1)), at);
        assert_eq!(code_of(&resp), Some(err::ERR_UNSUPPORTED));
        assert!(storage.sent().is_empty(), "a fault message left the agent");
        assert_eq!(card.written(), before, "an audit record was written");
        assert_eq!(card.armed(at), 0);
        // the next session offers it: the same arm now goes through (the ALLOW pair); then a reconnect without it
        *storage.caps.lock().unwrap() = vec![CAP_DEV_FAULTS_V1.to_owned()];
        assert_eq!(
            card.run(&mut a, &arm_req(2, &storage_fault(node(LAST), 1)), at)
                .http_status,
            200
        );
        storage.caps.lock().unwrap().clear();
        let resp = card.run(&mut a, &arm_req(3, &storage_fault(node(LAST), 2)), at);
        assert_eq!(code_of(&resp), Some(err::ERR_UNSUPPORTED));
        assert_eq!(
            storage.arms().len(),
            1,
            "only the offered session's arm left"
        );
        assert_eq!(card.armed(at), 1, "the refused arm stays unarmed");
    }

    /// Condition 1 DENY: a card out of Development refuses at the agent (`CON_MODE_EPOCH_STALE`) and sends no arm;
    /// nv-stx condition 2/5 and the SEAM-17/18/19 owner's item 1: the disable sent storage a disarm of every entry
    /// BEFORE its transition was committed, while still in Development, and recorded the count storage removed in ONE
    /// `mgt.dev.fault` disarm-all record (stamped with the Development epoch, ahead of the `dev.mode.disable` record);
    /// the later transitions' disarm-alls removed nothing and recorded nothing.
    #[test]
    fn s213_disable_disarms_storage_before_the_commit_then_refuses_arms() {
        let storage = Storage::new(true);
        let card = card_with("s213-mode", &storage);
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        assert_eq!(
            card.run(&mut a, &arm_req(1, &storage_fault(node(LAST), 1)), at)
                .http_status,
            200
        );
        let epoch = card.dev.dev.state().epoch.get();
        *storage.holds.lock().unwrap() = 1;
        card.dev
            .dev
            .disable(crate::devmode::tests::ROOT, "done")
            .unwrap();
        let all = storage.disarms();
        assert!(
            all.iter().any(|d| d.all && d.id.is_empty()),
            "no disarm-all at the disable: {all:?}"
        );
        let recs = disarm_all_records(&card);
        assert_eq!(recs.len(), 1, "one record per disarm-all that removed arms");
        let (pos, rec, stamp) = &recs[0];
        assert_eq!((rec.removed, rec.seq, rec.key_prefix_len), (1, 0, 0));
        assert!(rec.session_id.is_empty() && rec.request_id.is_empty());
        assert_eq!(*stamp, Some(epoch), "sent while still in Development");
        assert_eq!(
            audit_events(&card)[*pos].action,
            6,
            "local.development.disable"
        );
        assert!(
            *pos < disable_position(&card),
            "the disarm-all was not before the disable's commit"
        );
        let before = storage.arms().len();
        let resp = card.run(&mut a, &arm_req(2, &storage_fault(node(LAST), 2)), at);
        assert_ne!(resp.http_status, 200);
        assert_eq!(
            storage.arms().len(),
            before,
            "an arm left a card out of development"
        );
    }

    /// The owner's item 1 DENY: an unreachable storage never blocks the disable (best effort): the node reaches
    /// `production_ineligible` and no disarm-all record is written (storage answered nothing).
    #[test]
    fn s213_deny_an_unreachable_storage_never_blocks_the_disable() {
        let storage = Storage::new(true);
        let card = card_with("s213-down", &storage);
        *storage.down.lock().unwrap() = true;
        let after = card
            .dev
            .dev
            .disable(crate::devmode::tests::ROOT, "done")
            .unwrap();
        assert_eq!(
            after.mode,
            nv_stx_config::devmode::NodeMode::ProductionIneligible
        );
        assert!(storage.sent().is_empty());
        assert!(disarm_all_records(&card).is_empty());
    }

    /// The owner's item 1: one record per disarm-all whose count is above 0, none for a no-op. The agent's start
    /// (attach) removed 2 arms an earlier process left: one record of 2. The disable's disarm-all then removes nothing:
    /// it is sent, and no record is added.
    #[test]
    fn s213_disarm_all_audits_a_count_above_zero_and_never_a_no_op() {
        let storage = Storage::new(true);
        let card = FaultsCard::new("s213-count");
        *storage.holds.lock().unwrap() = 2;
        card.dev
            .dev
            .attach_storage_faults(Arc::clone(&storage) as Arc<dyn StorageFaults>);
        let recs = disarm_all_records(&card);
        assert_eq!(recs.len(), 1);
        assert_eq!(
            (
                recs[0].1.removed,
                recs[0].1.common.as_ref().unwrap().operation_name.as_str()
            ),
            (2, "dev.faults.disarm_all_at_start")
        );
        // the start's own non-route audit code (94), never the disable route's 6
        assert_eq!(audit_events(&card)[recs[0].0].action, 94);
        let sent_before = storage.disarms().len();
        card.dev
            .dev
            .disable(crate::devmode::tests::ROOT, "done")
            .unwrap();
        assert!(
            storage.disarms().len() > sent_before,
            "the disable sent no disarm-all"
        );
        assert_eq!(disarm_all_records(&card).len(), 1, "a no-op was recorded");
    }

    /// DENY at the agent, nothing sent: a storage point the card does not register, a storage fault without its
    /// selector, an agent point with one, a trigger other than `always`, and an `error` code other than the W6 outcome.
    #[test]
    fn s213_deny_malformed_or_unregistered_storage_faults_send_nothing() {
        let storage = Storage::new(true);
        let card = card_with("s213-form", &storage);
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        let me = node(LAST);
        let mut unknown = storage_fault(me, 1);
        unknown.failpoint = "io.w6.nope".to_owned();
        let mut no_selector = storage_fault(me, 2);
        no_selector.selector = None;
        let mut agent_with_selector = fault(me, 3);
        agent_with_selector.selector = storage_fault(me, 3).selector;
        let mut nth = storage_fault(me, 4);
        nth.trigger = FaultTrigger::Nth { n: 2 };
        let mut other_code = storage_fault(me, 5);
        other_code.action = FaultAction::Error {
            code: "ERR_INTERNAL".to_owned(),
        };
        for (i, (f, want)) in [
            (unknown, err::ERR_UNSUPPORTED),
            (no_selector, err::ERR_MALFORMED_MESSAGE),
            (agent_with_selector, err::ERR_MALFORMED_MESSAGE),
            (nth, err::ERR_UNSUPPORTED),
            (other_code, err::ERR_UNSUPPORTED),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = card.run(&mut a, &arm_req(10 + i as u8, &f), at);
            assert_eq!(code_of(&resp), Some(want), "{}", f.failpoint);
        }
        assert!(storage.sent().is_empty());
        assert_eq!(card.armed(at), 0);
    }

    /// S3.9 P3 (CT-ERR-29): the run-time arm of `ext.worker.kill` with a hit count.
    /// DENY at the agent, nothing sent: an action other than `kill_process` (`crash`, `error`), a trigger other than
    /// `always`, and no selector. ALLOW: in Development, `kill_process`, `always`, `max_hits` 1 and a selector: exactly
    /// one `FaultArm` leaves the agent, naming `ext.worker.kill` with `max_hits` 1 and the selector (storage then kills
    /// one call: `exec::failpoint` and `committed_feed::resolver_deliver` tests). DENY: once the card leaves
    /// Development, the same arm is refused and nothing more is sent.
    #[test]
    fn s39_ext_worker_kill_is_armed_in_storage_with_a_count_in_development_only() {
        let storage = Storage::new(true);
        let card = card_with("s39-kill", &storage);
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        let me = node(LAST);
        let kill = |seq: u32| {
            let mut f = storage_fault(me, seq);
            f.failpoint = "ext.worker.kill".to_owned();
            f.action = FaultAction::KillProcess;
            f.lifetime.max_hits = 1;
            f
        };
        let mut crash = kill(1);
        crash.action = FaultAction::Crash;
        let mut error = kill(2);
        error.action = FaultAction::Error {
            code: "IO_COMMIT_AMBIGUOUS".to_owned(),
        };
        let mut nth = kill(3);
        nth.trigger = FaultTrigger::Nth { n: 1 };
        let mut no_selector = kill(4);
        no_selector.selector = None;
        for (i, (f, want)) in [
            (crash, err::ERR_UNSUPPORTED),
            (error, err::ERR_UNSUPPORTED),
            (nth, err::ERR_UNSUPPORTED),
            (no_selector, err::ERR_MALFORMED_MESSAGE),
        ]
        .into_iter()
        .enumerate()
        {
            let resp = card.run(&mut a, &arm_req(10 + i as u8, &f), at);
            assert_eq!(code_of(&resp), Some(want), "case {i}");
        }
        assert!(storage.sent().is_empty(), "a refused arm left the agent");
        assert_eq!(card.armed(at), 0);

        let resp = card.run(&mut a, &arm_req(20, &kill(5)), at);
        assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
        let arms = storage.arms();
        assert_eq!(arms.len(), 1);
        assert_eq!(
            (arms[0].failpoint.as_str(), arms[0].max_hits),
            ("ext.worker.kill", 1)
        );
        let s = arms[0].selector.as_ref().unwrap();
        assert_eq!(
            (
                s.namespace_id.clone(),
                s.bucket_id.clone(),
                s.key_prefix.clone()
            ),
            (vec![0x4E; 16], vec![0x14; 16], b"fp-".to_vec())
        );

        card.dev
            .dev
            .disable(crate::devmode::tests::ROOT, "done")
            .unwrap();
        let resp = card.run(&mut a, &arm_req(21, &kill(6)), at);
        assert_ne!(resp.http_status, 200);
        assert_eq!(
            storage.arms().len(),
            1,
            "an arm left a card out of development"
        );
    }

    /// Condition 1 DENY: an audit record the journal refuses means no send; nothing stays armed.
    #[test]
    fn s213_deny_no_audit_record_no_send() {
        let storage = Storage::new(true);
        let card = card_with("s213-audit", &storage);
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        card.dev.journal.lock().unwrap().audit_full = true;
        let resp = card.run(&mut a, &arm_req(1, &storage_fault(node(LAST), 1)), at);
        assert_eq!(code_of(&resp), Some(err::ERR_INTERNAL));
        assert!(
            storage.arms().is_empty(),
            "an arm left without its audit record"
        );
        assert_eq!(card.armed(at), 0);
    }

    /// ALLOW (conditions 1, 4): Development at the pinned epoch, the bound, the capability: one J1 record (who, point,
    /// selector with the prefix's LENGTH) is written, then exactly one `FaultArm` carrying the selector, the id
    /// (session, seq), the lifetime and the request id; the disarm writes its record and answers storage's hits.
    /// A disarm after a storage restart (storage answers NOT_ARMED) reports the entry ended with no hits.
    #[test]
    fn s213_allow_audit_then_arm_then_disarm_with_storage_hits() {
        let storage = Storage::new(true);
        let card = card_with("s213-allow", &storage);
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        let f = storage_fault(node(LAST), 1);
        let resp = card.run(&mut a, &arm_req(7, &f), at);
        assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
        let arms = storage.arms();
        assert_eq!(arms.len(), 1);
        let sent = &arms[0];
        let dev = arm_req(7, &f).dev.unwrap();
        assert_eq!(
            sent.id,
            scc::fault_id(*dev.dev_session_id.as_bytes(), 1).to_vec()
        );
        assert_eq!(sent.failpoint, "io.w6.before_commit");
        let s = sent.selector.as_ref().unwrap();
        assert_eq!(
            (
                s.namespace_id.clone(),
                s.bucket_id.clone(),
                s.key_prefix.clone()
            ),
            (vec![0x4E; 16], vec![0x14; 16], b"fp-".to_vec())
        );
        assert_eq!(sent.max_hits, 10);
        assert!((1..=60_000).contains(&sent.expires_ms));
        assert_eq!(sent.request_id, vec![7; 16]);
        let recs = relay_records(&card);
        assert_eq!(recs.len(), 1, "one audit record before the send");
        let r = &recs[0];
        assert_eq!(
            (r.action, r.seq, r.failpoint.as_str(), r.key_prefix_len),
            (1, 1, "io.w6.before_commit", 3)
        );
        assert_eq!(
            (r.namespace_id.clone(), r.bucket_id.clone()),
            (vec![0x4E; 16], vec![0x14; 16])
        );
        assert_eq!(
            (r.expires_ms, r.max_hits, r.request_id.clone(), r.removed),
            (sent.expires_ms, 10, vec![7; 16], 0)
        );
        // the disarm: storage held 3 hits
        *storage.next.lock().unwrap() = Some((FaultState::Disarmed, 3));
        let resp = card.run(&mut a, &disarm_req(8, 1), at);
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("{resp:?}")
        };
        let d = DevFaultDisarmed::decode(b).unwrap();
        assert_eq!((d.state, d.hits), (FaultDisarmState::Disarmed, 3));
        assert_eq!(storage.disarms().len(), 1);
        assert_eq!(relay_records(&card).len(), 2);
        assert_eq!(card.armed(at), 0);
        // a storage restart since the arm: storage answers NOT_ARMED, the card reports the entry ended
        assert_eq!(
            card.run(&mut a, &arm_req(9, &storage_fault(node(LAST), 2)), at)
                .http_status,
            200
        );
        *storage.next.lock().unwrap() = Some((FaultState::NotArmed, 0));
        let resp = card.run(&mut a, &disarm_req(10, 2), at);
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("{resp:?}")
        };
        let d = DevFaultDisarmed::decode(b).unwrap();
        assert_eq!((d.state, d.hits), (FaultDisarmState::Ended, 0));
    }

    /// nv-stx-storage behind the agent's real storage SCC handle's dial: it answers the `Hello` with a `HelloAck` of
    /// launch `token_bytes()` offering `dev.faults.v1`, and each fault message with its `FaultResult` (ARMED,
    /// DISARMED); every fault message that reached it is recorded.
    struct Answering {
        reached: Arc<Mutex<Vec<ScBody>>>,
        answers: VecDeque<Vec<u8>>,
    }

    impl SccTransport for Answering {
        fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
            let answer = match scc::decode_packet(packet).unwrap() {
                ScBody::Hello(_) => ScBody::HelloAck(HelloAck {
                    protocol_major: 1,
                    protocol_minor: 0,
                    role: i32::from(Role::Storage),
                    pid: 77,
                    instance_token: token_bytes(),
                    loaded_artifact_digest: vec![0xd1; 32],
                    release_version: "0.1.0".into(),
                    capabilities: vec![CAP_DEV_FAULTS_V1.to_owned()],
                }),
                b @ (ScBody::FaultArm(_) | ScBody::FaultDisarm(_)) => {
                    let (id, state) = match &b {
                        ScBody::FaultArm(a) => (a.id.clone(), FaultState::Armed),
                        ScBody::FaultDisarm(d) => (d.id.clone(), FaultState::Disarmed),
                        _ => unreachable!(),
                    };
                    self.reached.lock().unwrap().push(b);
                    ScBody::FaultResult(FaultResult {
                        id,
                        state: state as i32,
                        ..FaultResult::default()
                    })
                }
                other => panic!("unexpected {other:?}"),
            };
            self.answers.push_back(scc::encode_packet(answer).unwrap());
            Ok(())
        }
        fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(self.answers.pop_front())
        }
    }

    /// The agent's one storage launch-token handle (`SupervisorStorageScc`, as `lifecycle::serve` builds it), with no
    /// launch held, attached as the card's storage-faults end; its dial count and what reached storage.
    #[allow(clippy::type_complexity)]
    fn card_with_launch_handle(
        tag: &str,
    ) -> (
        FaultsCard,
        Arc<crate::mgmt::cluster_session::SupervisorStorageScc>,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<Mutex<Vec<ScBody>>>,
    ) {
        let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reached = Arc::new(Mutex::new(Vec::new()));
        let (d, r) = (Arc::clone(&dials), Arc::clone(&reached));
        let scc = Arc::new(
            crate::mgmt::cluster_session::SupervisorStorageScc::launched(
                InstanceToken::from_wire(&token_bytes()).unwrap(),
                move || {
                    d.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(Box::new(Answering {
                        reached: Arc::clone(&r),
                        answers: VecDeque::new(),
                    }) as Box<dyn SccTransport + Send>)
                },
            ),
        );
        scc.release();
        let card = FaultsCard::new(tag);
        card.dev
            .dev
            .attach_storage_faults(Arc::clone(&scc) as Arc<dyn StorageFaults>);
        (card, scc, dials, reached)
    }

    /// B1 DENY: the storage launch-token handle with no launch held (no storage launched yet) dials nothing, sends
    /// nothing and the storage arm answers `ERR_DEPENDENCY_UNAVAILABLE`; nothing stays armed.
    #[test]
    fn s213_deny_storage_arm_without_a_held_launch_is_dependency_unavailable() {
        let (card, scc, dials, reached) = card_with_launch_handle("s213-nolaunch");
        assert!(!scc.holds_launch());
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        let resp = card.run(&mut a, &arm_req(1, &storage_fault(node(LAST), 1)), at);
        assert_eq!(code_of(&resp), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(reached.lock().unwrap().is_empty());
        assert_eq!(card.armed(at), 0);
    }

    /// B1 ALLOW: once the storage launch holds its token on that same handle (`hold`, as `storage_launch` does), the
    /// storage arm reaches storage (its `FaultArm` with the selector), answers 200, and the disarm reaches it too.
    #[test]
    fn s213_allow_storage_arm_reaches_storage_once_the_launch_holds_its_token() {
        let (card, scc, dials, reached) = card_with_launch_handle("s213-launch");
        scc.hold(InstanceToken::from_wire(&token_bytes()).unwrap());
        let mut a = card.deleg.dev_auth(ConsoleRole::Pdk, true);
        let at = Instant::now();
        let resp = card.run(&mut a, &arm_req(1, &storage_fault(node(LAST), 1)), at);
        assert_eq!((resp.http_status, resp.error.as_ref()), (200, None));
        assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1);
        let got = reached.lock().unwrap().clone();
        assert!(
            matches!(&got[..], [ScBody::FaultArm(f)] if f.failpoint == "io.w6.before_commit"
                && f.selector.as_ref().is_some_and(|s| s.key_prefix == b"fp-")),
            "{got:?}"
        );
        assert_eq!(card.armed(at), 1);
        let resp = card.run(&mut a, &disarm_req(2, 1), at);
        assert_eq!(resp.http_status, 200);
        assert!(matches!(
            reached.lock().unwrap().last(),
            Some(ScBody::FaultDisarm(_))
        ));
        assert_eq!(card.armed(at), 0);
    }
}

// ---- SEAM-06 test-clock slice (c): dev.test_clock.set and dev.test_clock.get (nv-stx3's rulings (i), (iv)(b))

mod test_clock {
    use std::sync::{Arc, Mutex};

    use nv_stx_console_proto::envelope::{
        ChannelResponse, DEV_TEST_CLOCK_GET_OP, DEV_TEST_CLOCK_SET_OP, DevTestClock,
        DevTestClockStep,
    };
    use nv_stx_errors::mgt;

    use super::*;
    use nv_stx_telemetry::audit::kinds::MGT_DEVMODE_TEST_CLOCK_SCRIPT_SET;
    use nv_stx_telemetry::audit::proto::{
        AuditEvent, actor::Actor as ActorForm, audit_details::Details, mode_stamp::Mode,
    };

    use crate::devmode::test_clock::{ScriptSink, ScriptSpec, SpecStep};
    use crate::mgmt::console::delegation::refusal;

    /// Storage's script operation: holds one script and records each call; `refuse` set, a set is refused with it
    /// (storage's own fail-closed answer) and nothing changes.
    #[derive(Default)]
    struct FakeScripts {
        held: Mutex<Option<ScriptSpec>>,
        calls: Mutex<Vec<String>>,
        refuse: Mutex<Option<ErrorCode>>,
        /// Set: what storage holds (and answers) for a set instead of the script sent.
        holds: Mutex<Option<ScriptSpec>>,
    }

    impl FakeScripts {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ScriptSink for FakeScripts {
        fn set(&self, epoch: NonZeroU64, spec: &ScriptSpec) -> Result<ScriptSpec, ErrorCode> {
            self.calls.lock().unwrap().push(format!("set {epoch}"));
            if let Some(code) = *self.refuse.lock().unwrap() {
                return Err(code);
            }
            let held = self
                .holds
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| spec.clone());
            *self.held.lock().unwrap() = Some(held.clone());
            Ok(held)
        }
        fn get(&self) -> Result<Option<ScriptSpec>, ErrorCode> {
            self.calls.lock().unwrap().push("get".into());
            Ok(self.held.lock().unwrap().clone())
        }
        fn clear(&self) -> Option<bool> {
            self.calls.lock().unwrap().push("clear".into());
            Some(self.held.lock().unwrap().take().is_some())
        }
    }

    /// A card in `Development` at epoch 2 (the faults tests' card) whose storage script operation is `scripts`.
    fn card(tag: &str) -> (FaultsCard, Arc<FakeScripts>) {
        let c = FaultsCard::new(tag);
        let scripts = Arc::new(FakeScripts::default());
        c.dev
            .dev
            .set_test_clock_scripts(Arc::clone(&scripts) as Arc<dyn ScriptSink>);
        (c, scripts)
    }

    fn script(steps: Vec<(u64, i64)>, uncertainty_ms: u32) -> DevTestClock {
        DevTestClock {
            offset_ms: -5,
            uncertainty_ms,
            steps: steps
                .into_iter()
                .map(|(at_ms, jump_ms)| DevTestClockStep { at_ms, jump_ms })
                .collect(),
            critical_keys: Vec::new(),
        }
    }

    /// `dev.test_clock.set` of `body` (a mutation: an operation key) at epoch 2.
    fn set_req(id: u8, body: BodyDescriptor) -> ChannelRequest {
        let mut r = dev_req(id);
        r.op = ChannelOp::Named(DEV_TEST_CLOCK_SET_OP.to_owned());
        r.operation_key = Some(format!("con-tclk-{id:032x}"));
        r.dev.as_mut().unwrap().development_epoch = NonZeroU64::new(2).unwrap();
        r.body = body;
        r
    }

    /// `dev.test_clock.get` (a read) at epoch 2.
    fn get_req(id: u8) -> ChannelRequest {
        let mut r = dev_req(id);
        r.op = ChannelOp::Named(DEV_TEST_CLOCK_GET_OP.to_owned());
        r.dev.as_mut().unwrap().development_epoch = NonZeroU64::new(2).unwrap();
        r
    }

    /// `r` through the §3.12 checks with `a` and, if they pass, the card's `dev::test_clock`, as the channel runs it.
    async fn run(c: &FaultsCard, a: &mut SessionAuth, r: &ChannelRequest) -> ChannelResponse {
        let at = Instant::now();
        match a.authorize(r, at, at, c.mode()) {
            Ok(ConsoleOp::Dev(op)) => {
                crate::mgmt::console::dev::test_clock(op, r, Some(Arc::clone(&c.dev.dev))).await
            }
            Ok(other) => panic!("not a dev op: {other:?}"),
            Err(code) => refusal(r.request_id, code),
        }
    }

    fn answered(resp: &ChannelResponse) -> DevTestClock {
        assert_eq!(
            (resp.http_status, resp.error.as_ref()),
            (200, None),
            "{resp:?}"
        );
        let BodyDescriptor::Inline(b) = &resp.body else {
            panic!("an inline answer")
        };
        DevTestClock::decode(b).unwrap()
    }

    /// ALLOW: a dev session (a negotiated `pdk` binding, `dev` delegated) on a card in `Development` at the session's
    /// epoch sets the script (storage is asked once, naming that epoch) and is answered with it; a get round-trips it;
    /// with no script held, the get is `ERR_CONCEALED_NOT_FOUND` (404).
    #[tokio::test]
    async fn tclk_c_allow_a_dev_session_in_its_epoch_sets_and_gets_the_script() {
        let (c, scripts) = card("tclk-c-allow");
        let mut a = c.deleg.dev_auth(ConsoleRole::Pdk, true);
        let sent = script(vec![(1_000, -2_000), (3_000, 120_000)], 250);
        let resp = run(
            &c,
            &mut a,
            &set_req(1, BodyDescriptor::Inline(sent.encode().unwrap())),
        )
        .await;
        assert_eq!(answered(&resp), sent);
        assert_eq!(scripts.calls(), ["set 2"]);
        assert_eq!(answered(&run(&c, &mut a, &get_req(2)).await), sent);
        assert_eq!(scripts.clear(), Some(true));
        let resp = run(&c, &mut a, &get_req(3)).await;
        assert_eq!(
            (resp.http_status, code_of(&resp)),
            (404, Some(err::ERR_CONCEALED_NOT_FOUND))
        );
    }

    /// DENY, each before storage is asked (its calls stay empty): a production card (the card disabled: check 8's
    /// `CON_MODE_EPOCH_STALE`, and the handler's own recheck answers the same when called past the checks); a non-dev
    /// session (`channel.dev` not negotiated, or a `production` console binding: `CON_ACTION_NOT_DELEGATED`); a
    /// malformed body (not CBOR, no body, a missing key) and a body out of the script's bounds (17 steps, an
    /// uncertainty above 60 000 ms, a zero jump, steps out of order), each `MGT_FIELD_INVALID`.
    #[tokio::test]
    async fn tclk_c_deny_production_a_non_dev_session_and_bad_bodies_before_storage() {
        let (c, scripts) = card("tclk-c-deny");
        let ok_body = || BodyDescriptor::Inline(script(vec![], 1).encode().unwrap());
        // a non-dev session
        for (role, negotiated) in [(ConsoleRole::Pdk, false), (ConsoleRole::Production, true)] {
            let mut d = c.deleg.dev_auth(role, negotiated);
            for r in [set_req(10, ok_body()), get_req(11)] {
                let resp = run(&c, &mut d, &r).await;
                assert_eq!(
                    code_of(&resp),
                    Some(con::CON_ACTION_NOT_DELEGATED),
                    "{role:?} {negotiated}"
                );
            }
        }
        // a malformed or out-of-bounds body
        let mut a = c.deleg.dev_auth(ConsoleRole::Pdk, true);
        let seventeen: Vec<(u64, i64)> = (1..=17).map(|i| (i, 1)).collect();
        // another op's body: key 1 only, so keys 2 and 3 are missing
        let missing = nv_stx_console_proto::envelope::DevWorkspaceReset {
            generation: NonZeroU64::new(2).unwrap(),
            critical_keys: Vec::new(),
        }
        .encode()
        .unwrap();
        let mut id = 20u8;
        for body in [
            BodyDescriptor::Inline(b"not cbor".to_vec()),
            BodyDescriptor::Empty,
            BodyDescriptor::Inline(missing),
            BodyDescriptor::Inline(script(seventeen, 1).encode().unwrap()),
            BodyDescriptor::Inline(script(vec![], 60_001).encode().unwrap()),
            BodyDescriptor::Inline(script(vec![(1, 0)], 1).encode().unwrap()),
            BodyDescriptor::Inline(script(vec![(2, 1), (1, 1)], 1).encode().unwrap()),
        ] {
            id += 1;
            let resp = run(&c, &mut a, &set_req(id, body)).await;
            assert_eq!(code_of(&resp), Some(mgt::MGT_FIELD_INVALID), "body {id}");
        }
        assert!(scripts.calls().is_empty(), "{:?}", scripts.calls());
        // production: the card leaves development
        c.dev
            .dev
            .disable(crate::devmode::tests::ROOT, "done")
            .unwrap();
        for r in [set_req(40, ok_body()), get_req(41)] {
            let resp = run(&c, &mut a, &r).await;
            assert_eq!(code_of(&resp), Some(con::CON_MODE_EPOCH_STALE));
            // past the checks, the handler's own recheck of the mode refuses the same
            let op = crate::mgmt::console::dev::lookup(match &r.op {
                ChannelOp::Named(n) => n,
                _ => panic!(),
            })
            .unwrap();
            let resp =
                crate::mgmt::console::dev::test_clock(op, &r, Some(Arc::clone(&c.dev.dev))).await;
            assert_eq!(code_of(&resp), Some(con::CON_MODE_EPOCH_STALE));
        }
        assert!(scripts.calls().is_empty(), "{:?}", scripts.calls());
        // owner ruling "(C)", condition 3: no refused set is audited
        assert!(script_set_records(&c).is_empty());
    }

    /// The card's `mgt.devmode.test_clock_script_set` records in journal order, decoded.
    fn script_set_records(c: &FaultsCard) -> Vec<AuditEvent> {
        c.dev
            .frames()
            .iter()
            .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
            .map(|f| {
                nv_stx_telemetry::audit::decode(&f.payload)
                    .unwrap()
                    .event()
                    .clone()
            })
            .filter(|ev| ev.kind_code == MGT_DEVMODE_TEST_CLOCK_SCRIPT_SET)
            .collect()
    }

    /// ALLOW (owner ruling "(C)", 19 November 2026): an accepted set writes exactly one
    /// `mgt.devmode.test_clock_script_set` record before it is answered, saying only what storage confirmed (storage
    /// here holds a script other than the one sent, and the record and the answer carry storage's): the node, the epoch
    /// storage accepted, the held script's step count and offset; actor the development session's principal with its
    /// session (request key 14), action 143, the nvcc/1 request, mode `Development` at the epoch. A get writes none.
    #[tokio::test]
    async fn tclk_c_allow_an_accepted_set_writes_one_audit_record_of_what_storage_holds() {
        let (c, scripts) = card("tclk-c-audit-allow");
        let mut a = c.deleg.dev_auth(ConsoleRole::Pdk, true);
        let holds = ScriptSpec {
            offset_ms: 7,
            uncertainty_ms: 250,
            steps: vec![SpecStep {
                at_ms: 1_000,
                jump_ms: -2_000,
            }],
        };
        *scripts.holds.lock().unwrap() = Some(holds);
        let sent = script(vec![(1_000, -2_000), (3_000, 120_000)], 250);
        let resp = run(
            &c,
            &mut a,
            &set_req(1, BodyDescriptor::Inline(sent.encode().unwrap())),
        )
        .await;
        let got = answered(&resp);
        assert_eq!((got.offset_ms, got.steps.len()), (7, 1));
        let recs = script_set_records(&c);
        assert_eq!(recs.len(), 1, "{recs:?}");
        let ev = &recs[0];
        match ev.details.as_ref().and_then(|d| d.details.clone()) {
            Some(Details::MgtDevmodeTestClockScriptSet(m)) => {
                assert_eq!(
                    (m.node, m.epoch, m.step_count, m.offset_ms),
                    (crate::devmode::tests::NODE.to_vec(), 2, 1, 7)
                );
            }
            other => panic!("{other:?}"),
        }
        match ev.actor.as_ref().and_then(|x| x.actor.clone()) {
            Some(ActorForm::Principal(p)) => {
                assert_eq!(
                    (p.principal_id, p.session_id),
                    (vec![0x61; 16], vec![0x62; 16])
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!((ev.action, ev.request_id.clone()), (143, vec![1; 16]));
        match ev.mode.as_ref().and_then(|m| m.mode.clone()) {
            Some(Mode::Development(d)) => assert_eq!(d.epoch, 2),
            other => panic!("{other:?}"),
        }
        // a read is never audited
        let _ = answered(&run(&c, &mut a, &get_req(2)).await);
        assert_eq!(script_set_records(&c).len(), 1);
    }

    /// DENY (owner ruling "(C)", condition 3): a set storage refuses (outside its own development epoch,
    /// `MGT_DEV_MODE_REQUIRED`, its fail-closed answer) is answered with storage's code, writes no record and leaves the
    /// script storage holds as it was. (The sets refused before storage write none either: the test above.)
    #[tokio::test]
    async fn tclk_c_deny_a_set_storage_refuses_writes_no_record_and_leaves_the_clock() {
        let (c, scripts) = card("tclk-c-audit-deny");
        let mut a = c.deleg.dev_auth(ConsoleRole::Pdk, true);
        let first = script(vec![(1_000, 5)], 1);
        let resp = run(
            &c,
            &mut a,
            &set_req(1, BodyDescriptor::Inline(first.encode().unwrap())),
        )
        .await;
        assert_eq!(answered(&resp), first);
        assert_eq!(script_set_records(&c).len(), 1);
        *scripts.refuse.lock().unwrap() = Some(mgt::MGT_DEV_MODE_REQUIRED);
        let resp = run(
            &c,
            &mut a,
            &set_req(
                2,
                BodyDescriptor::Inline(script(vec![], 9).encode().unwrap()),
            ),
        )
        .await;
        assert_eq!(code_of(&resp), Some(mgt::MGT_DEV_MODE_REQUIRED));
        assert_eq!(script_set_records(&c).len(), 1, "no record of the refusal");
        assert_eq!(scripts.calls(), ["set 2", "set 2"]);
        *scripts.refuse.lock().unwrap() = None;
        assert_eq!(answered(&run(&c, &mut a, &get_req(3)).await), first);
    }

    /// No unaudited script stays installed (owner ruling "(C)", condition 2): storage accepted the set but the audit
    /// record cannot be written (the journal's audit share is full), so storage is sent the clear at once, the set is
    /// answered `ERR_DEPENDENCY_UNAVAILABLE` and no record exists.
    #[tokio::test]
    async fn tclk_c_an_unwritten_audit_record_clears_storages_script_and_answers_unavailable() {
        let (c, scripts) = card("tclk-c-audit-fail");
        let mut a = c.deleg.dev_auth(ConsoleRole::Pdk, true);
        c.dev.journal.lock().unwrap().audit_full = true;
        let resp = run(
            &c,
            &mut a,
            &set_req(
                1,
                BodyDescriptor::Inline(script(vec![(1_000, 5)], 1).encode().unwrap()),
            ),
        )
        .await;
        assert_eq!(code_of(&resp), Some(err::ERR_DEPENDENCY_UNAVAILABLE));
        assert_eq!(scripts.calls(), ["set 2", "clear"]);
        assert!(scripts.held.lock().unwrap().is_none());
        c.dev.journal.lock().unwrap().audit_full = false;
        assert!(script_set_records(&c).is_empty());
    }
}
