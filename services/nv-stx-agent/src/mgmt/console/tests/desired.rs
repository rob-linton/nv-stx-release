//! WP-D1-01 T5 (card half): `con.desired_state.put` (SEAM-23 §3.15.3, INV-CON-51) without h2, on a card with an
//! active binding at g 1 whose pinned desired-state key (`0x8021` key 17) is the double's `desired` key, effective set
//! {observe}.
//!
//! - DENY, each refused with nothing journalled: an unsigned receipt (the bare payload, and a COSE_Sign1 whose signature
//!   is all zeros), one signed by another key, a payload altered after signing (`ID_KEY_POSSESSION_FAILED`); another
//!   `console_id`, `node_id` or `binding_generation` (`CON_BINDING_STALE`); a `revision` at or below the last accepted
//!   one (`CON_REPLAY_REJECTED`).
//! - ALLOW: a valid receipt is accepted, journalled as key 19 `[revision, digest]` with every other key kept, and the
//!   next HELLO reports it in key 24; a later revision is accepted after it.
//! - The §3.12 gate (check 6 with the feature, check 7 with the group): refused without `channel.desired-state-receipt`
//!   negotiated or without `observe` delegated, served with both.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;

use nv_stx_console_proto::binding::{ConsoleRole, DesiredSeen};
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, DESIRED_STATE_PUT_OP,
};
use nv_stx_console_proto::hello::ModeCode;
use nv_stx_console_proto::receipt::{DesiredStatePut, DesiredStateReceipt};
use nv_stx_errors::{ErrorCode, con, err, id};
use nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S;
use nv_stx_types::id::{ConsoleId, RequestId};
use tokio::time::Instant;

use super::*;
use crate::mgmt::console::delegation::{ConsoleOp, SessionAuth};
use crate::mgmt::console::desired::accept_receipt;
use crate::mgmt::console::renew::RenewStore;
use crate::mgmt::console_channel::hello;
use crate::mgmt::console_double::{CONSOLE, Pki, mk_store};

const IDENTITY: &str = "127.0.0.1";
const LAST: u8 = 0x5d;
const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x5d];

/// A card with an active binding at g 1, revision 1, effective {observe}, pinning the double's `desired` key.
struct ReceiptCard {
    _d: TmpDir,
    journal: Arc<Mutex<dyn Journal>>,
    store: RenewStore,
    pki: Pki,
}

impl ReceiptCard {
    fn new(tag: &str) -> Self {
        let d = tmp(tag);
        let store_j = Store::open_settled(&jdir(&d.0), *node(LAST).as_bytes()).unwrap();
        let journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(store_j));
        let keys = mk_store(&d.0.join("mk"));
        let pki = Pki::create(&d.0.join("pki"));
        let mk = keys.public_key_spki(MK_KEY_NAME).unwrap();
        let at = WALL_MS / 1000 - 3600;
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
                delegated_actions: vec![ActionGroup::Observe],
                delegation_revision: 1,
                console_role: ConsoleRole::Production,
                desired_state_key: pki.spki("desired"),
                established_at: 1,
            }),
            card_ceiling: vec![ActionGroup::Observe],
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
            pki,
        }
    }

    fn binding_id() -> ConsoleBindingId {
        ConsoleBindingId::from_bytes(BINDING).unwrap()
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

    /// `r` signed by the double's key `key`.
    fn signed(&self, r: &DesiredStateReceipt, key: &str) -> Vec<u8> {
        r.sign(|tbs| Some(self.pki.sign_fixed(key, tbs))).unwrap()
    }

    fn put(&self, receipt: Vec<u8>) -> Result<u64, ErrorCode> {
        accept_receipt(
            &self.store,
            Self::binding_id(),
            &DesiredStatePut {
                receipt,
                critical_keys: Vec::new(),
            },
        )
    }

    /// `put`, and the journal unchanged when it is refused.
    fn refused(&self, receipt: Vec<u8>) -> ErrorCode {
        let before = self.frames();
        let code = self.put(receipt).expect_err("refused");
        assert_eq!(self.frames(), before, "a refusal journals nothing");
        code
    }
}

/// The receipt of `revision` for this card's binding.
fn receipt(revision: u64) -> DesiredStateReceipt {
    DesiredStateReceipt {
        console_id: ConsoleId::from_bytes(CONSOLE).unwrap(),
        node_id: node(LAST),
        binding_generation: NonZeroU64::MIN,
        revision: NonZeroU64::new(revision).unwrap(),
        issued_at_ms: WALL_MS,
        digest: [u8::try_from(revision).unwrap(); 32],
    }
}

#[test]
fn a_receipt_not_signed_by_the_pinned_key_or_not_for_this_binding_journals_nothing() {
    let card = ReceiptCard::new("receipt-deny");
    let r = receipt(1);

    // unsigned: the signed receipt with its signature removed (its last item, bstr(64) = 0x58 0x40 + 64 bytes, made
    // the empty bstr 0x40), a COSE_Sign1 whose signature is zeros, and bytes that are no COSE_Sign1 at all (the bare
    // payload case is the codec's unit test)
    let signed = card.signed(&r, "desired");
    let (head, sig) = signed.split_at(signed.len() - 66);
    assert_eq!(
        &sig[..2],
        &[0x58, 0x40],
        "harness: the signature is the last item"
    );
    let mut unsigned = head.to_vec();
    unsigned.push(0x40);
    assert_eq!(card.refused(unsigned), id::ID_KEY_POSSESSION_FAILED);
    assert_eq!(card.refused(vec![0xa0]), id::ID_KEY_POSSESSION_FAILED);
    let zeros = r.sign(|_| Some(vec![0; 64])).unwrap();
    assert_eq!(card.refused(zeros), id::ID_KEY_POSSESSION_FAILED);
    // signed by another key (the double's stranger, and its device-management CA: separate roots, INV-CON-48)
    assert_eq!(
        card.refused(card.signed(&r, "stranger")),
        id::ID_KEY_POSSESSION_FAILED
    );
    assert_eq!(
        card.refused(card.signed(&r, "ca1")),
        id::ID_KEY_POSSESSION_FAILED
    );
    // a payload altered after signing: revision 1's signature over revision 9's payload, and a flipped digest byte
    let mut sig = Vec::new();
    let _ = r.sign(|tbs| {
        sig = card.pki.sign_fixed("desired", tbs);
        Some(sig.clone())
    });
    let altered = receipt(9).sign(|_| Some(sig.clone())).unwrap();
    assert_eq!(card.refused(altered), id::ID_KEY_POSSESSION_FAILED);
    let mut flipped = card.signed(&r, "desired");
    let at = flipped
        .windows(32)
        .position(|w| w == [1u8; 32])
        .expect("the digest in the payload");
    flipped[at] ^= 1;
    assert_eq!(card.refused(flipped), id::ID_KEY_POSSESSION_FAILED);

    // correctly signed, but for another console, node or binding generation
    let mut other_console = receipt(1);
    other_console.console_id = ConsoleId::from_bytes([0xc7; 16]).unwrap();
    let mut other_node = receipt(1);
    other_node.node_id = node(LAST + 1);
    let mut other_g = receipt(1);
    other_g.binding_generation = NonZeroU64::new(2).unwrap();
    for r in [other_console, other_node, other_g] {
        assert_eq!(
            card.refused(card.signed(&r, "desired")),
            con::CON_BINDING_STALE,
            "{r:?}"
        );
    }

    // nothing above changed the binding: key 19 is still absent, and HELLO key 24 too
    assert_eq!(card.latest().last_desired_revision, None);
    let t = card.store.current(ReceiptCard::binding_id()).unwrap();
    assert_eq!(hello(&t).desired_state_revision_seen, None);
}

#[test]
fn a_valid_receipt_is_journalled_at_key_19_reported_in_hello_and_never_replayed() {
    let card = ReceiptCard::new("receipt-allow");
    let before = card.latest();

    // ALLOW: revision 2 (the first receipt need not be revision 1)
    let frames = card.frames();
    assert_eq!(card.put(card.signed(&receipt(2), "desired")), Ok(2));
    assert_eq!(card.frames(), frames + 1, "one batch, one frame");
    let after = card.latest();
    assert_eq!(
        after.last_desired_revision,
        Some(DesiredSeen {
            revision: 2,
            digest: [2; 32]
        })
    );
    // every other key kept
    assert_eq!(
        ConsoleBinding {
            last_desired_revision: None,
            ..after.clone()
        },
        before
    );
    let t = card.store.current(ReceiptCard::binding_id()).unwrap();
    assert_eq!(hello(&t).desired_state_revision_seen, Some(2));

    // DENY: the same revision again, and an older one, journal nothing
    assert_eq!(
        card.refused(card.signed(&receipt(2), "desired")),
        con::CON_REPLAY_REJECTED
    );
    assert_eq!(
        card.refused(card.signed(&receipt(1), "desired")),
        con::CON_REPLAY_REJECTED
    );
    // ALLOW: the next revision moves key 19 and key 24
    assert_eq!(card.put(card.signed(&receipt(3), "desired")), Ok(3));
    assert_eq!(
        card.latest().last_desired_revision.map(|d| d.revision),
        Some(3)
    );
    let t = card.store.current(ReceiptCard::binding_id()).unwrap();
    assert_eq!(hello(&t).desired_state_revision_seen, Some(3));
}

/// A `con.desired_state.put` request carrying `receipt`, request ID byte `id`.
fn put_request(id: u8, receipt: Vec<u8>) -> ChannelRequest {
    ChannelRequest {
        request_id: RequestId::from_bytes([id; 16]).unwrap(),
        seq: NonZeroU64::new(u64::from(id)).unwrap(),
        target: node(LAST),
        binding_generation: NonZeroU64::MIN,
        credential_generation: NonZeroU64::MIN,
        delegation_revision: 1,
        action_group: ActionGroup::Observe,
        op: ChannelOp::Named(DESIRED_STATE_PUT_OP.to_owned()),
        operation_key: Some(format!("con-desired-g1-r{id:016}")),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: 30_000,
        dev: None,
        body: BodyDescriptor::Inline(
            DesiredStatePut {
                receipt,
                critical_keys: Vec::new(),
            }
            .encode()
            .unwrap(),
        ),
        critical_keys: Vec::new(),
    }
}

#[test]
fn the_receipt_op_needs_the_negotiated_feature_and_observe_delegated() {
    let card = ReceiptCard::new("receipt-gate");
    let t = card.store.current(ReceiptCard::binding_id()).unwrap();
    let signed = card.signed(&receipt(1), "desired");
    let now = Instant::now();
    let check = |a: &mut SessionAuth, r: &ChannelRequest| {
        a.authorize(r, now, now, (ModeCode::Production, 1))
    };
    // DENY: channel.desired-state-receipt not negotiated on the session (check 6)
    let mut off = SessionAuth::new(&t, false);
    assert_eq!(
        check(&mut off, &put_request(1, signed.clone())),
        Err(con::CON_ACTION_NOT_DELEGATED)
    );
    // ALLOW: negotiated, observe delegated
    let mut on = SessionAuth::new(&t, false).with_receipts(true);
    assert_eq!(
        check(&mut on, &put_request(2, signed.clone())),
        Ok(ConsoleOp::DesiredStatePut(DesiredStatePut {
            receipt: signed.clone(),
            critical_keys: Vec::new(),
        }))
    );
    // DENY: observe not in the effective set (check 7: the op is not exempt like con.delegation.update)
    on.effective = vec![ActionGroup::Dev];
    assert_eq!(
        check(&mut on, &put_request(3, signed.clone())),
        Err(con::CON_ACTION_NOT_DELEGATED)
    );
    // DENY: a body that is not a desired-state put is malformed
    on.effective = vec![ActionGroup::Observe];
    let mut bad = put_request(4, signed);
    bad.body = BodyDescriptor::Inline(vec![0xa0]);
    assert_eq!(check(&mut on, &bad), Err(err::ERR_MALFORMED_MESSAGE));
}
