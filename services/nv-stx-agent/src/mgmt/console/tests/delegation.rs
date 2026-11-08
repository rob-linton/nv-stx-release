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

use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, ChannelResponse, DELEGATION_UPDATE_OP,
    DelegationUpdate, HttpMethod, TRANSFER_OFFER_OP,
};
use nv_stx_errors::{ErrorCode, con, err};
use nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S;
use nv_stx_telemetry::audit::kinds::CON_DELEGATION_UPDATED;
use nv_stx_types::id::{ConsoleId, RequestId};
use tokio::time::Instant;

use super::*;
use crate::mgmt::console::channel_routes::ChannelRoutes;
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
        )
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
    a.authorize(r, now, now)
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
        a.authorize(&r, received, received + Duration::from_millis(30_001)),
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

/// The channel glue of `console_channel`: the §3.12 checks, then the admitted card route's handler, else the refusal.
fn serve(a: &mut SessionAuth, routes: &ChannelRoutes, r: &ChannelRequest) -> ChannelResponse {
    match check(a, r) {
        Ok(ConsoleOp::Route(op)) => routes.answer(r.request_id, op),
        Ok(other) => panic!("not a card route: {other:?}"),
        Err(code) => crate::mgmt::console::delegation::refusal(r.request_id, code),
    }
}

fn route_req(id: u8, method: HttpMethod, path: &str, group: ActionGroup) -> ChannelRequest {
    let mut r = request(id, DELEGATION_UPDATE_OP, group, 1, &[ActionGroup::Observe]);
    r.op = ChannelOp::Http {
        method,
        path: path.to_owned(),
        query: None,
    };
    r.body = BodyDescriptor::Empty;
    r
}

/// CT-MGT-69 (off-card half; SEAM-23 §3.12 checks 6-7, INV-CON-14): a card route is served over the channel only
/// when its compiled registry row is node authority, `channel_delegable` and tagged with the request's group.
/// ALLOW: `GET /v1/system/trust` in `observe` runs the trust handler (200, the trust view). DENY, each
/// `CON_ACTION_NOT_DELEGATED` with no handler run and nothing journalled: `PUT /v1/system/trust` (not delegable),
/// the trust `GET` in another delegated group (`dev`), an undelegable row (`GET /v1/capabilities`), a `/local/v1`
/// row, a path no row serves, and the trust `GET` once `observe` is outside the effective set. (No cluster-only row
/// exists on main, so the `CON_AUTHORITY_MISMATCH` arm is untested here.)
#[test]
fn ct_mgt_69_a_channel_request_is_served_only_for_a_delegable_row_in_its_group() {
    use nv_stx_mgmt_api::trust::TRUST_PATH;
    let card = DelegationCard::new("chan-routes");
    let mut a = card.auth();
    let routes = ChannelRoutes::new(None);
    let before = card.frames();

    // ALLOW
    let get = route_req(1, HttpMethod::Get, TRUST_PATH, ActionGroup::Observe);
    assert_eq!(
        check(&mut a, &get),
        Ok(ConsoleOp::Route("system.trust.get"))
    );
    let get = route_req(2, HttpMethod::Get, TRUST_PATH, ActionGroup::Observe);
    let resp = serve(&mut a, &routes, &get);
    assert_eq!((resp.http_status, resp.error.is_none()), (200, true));
    let BodyDescriptor::Inline(body) = &resp.body else {
        panic!("an inline trust view")
    };
    let view: nv_stx_mgmt_api::trust::TrustView = serde_json::from_slice(body).unwrap();
    assert_eq!(view.source, nv_stx_mgmt_api::trust::TrustSourceWire::None);

    // DENY
    let mut put = route_req(3, HttpMethod::Put, TRUST_PATH, ActionGroup::Observe);
    put.expected_revision = Some("\"7\"".to_owned());
    put.body = BodyDescriptor::Inline(b"{}".to_vec());
    let denied = [
        put,
        route_req(4, HttpMethod::Get, TRUST_PATH, ActionGroup::Dev),
        route_req(5, HttpMethod::Get, "/v1/capabilities", ActionGroup::Observe),
        route_req(
            6,
            HttpMethod::Post,
            "/local/v1/node/claim",
            ActionGroup::Observe,
        ),
        route_req(
            7,
            HttpMethod::Get,
            "/v1/system/no-such-route",
            ActionGroup::Observe,
        ),
    ];
    for r in &denied {
        let resp = serve(&mut a, &routes, r);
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
    let outside = route_req(8, HttpMethod::Get, TRUST_PATH, ActionGroup::Observe);
    assert_eq!(check(&mut a, &outside), Err(con::CON_ACTION_NOT_DELEGATED));
    // a refused request runs no handler and writes nothing
    assert_eq!(card.frames(), before);
}
