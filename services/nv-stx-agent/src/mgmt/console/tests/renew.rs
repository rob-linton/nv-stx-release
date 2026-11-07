//! S1.9 C2c (RN-7, card half): [`RenewStore::install`] without h2. Each DENY (keys) runs on its own fresh card with an
//! active binding at credential generation 1, leaves the journal unchanged and the binding at generation 1, and is
//! paired with the ALLOW of the same install on a valid response on that same card. Responses are built with the
//! identity issuer the way the console builds them (`issue_device_mgmt_ca` + `issue_mgmt_credential`, through the
//! double's PKI): a CA certificate re-issued per call (same key, new serial), so the ALLOW also proves the CA is
//! compared by key, never by DER.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;

use nv_stx_console_proto::envelope::RenewResponse;
use nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_types::id::ConsoleId;

use super::*;
use crate::mgmt::console::renew::{RenewRefusal, RenewStore, check_renewed};
use crate::mgmt::console_double::{CONSOLE, Pki, mk_store};

const IDENTITY: &str = "127.0.0.1";
const LAST: u8 = 0x51;
const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x51];

/// The card's clock, Unix seconds.
fn now_s() -> u64 {
    WALL_MS / 1000
}

/// A card with an active binding at g 1, credential generation 1 under the PKI's `ca1`.
struct RenewCard {
    _d: TmpDir,
    journal: Arc<Mutex<dyn Journal>>,
    keys: Keys,
    pki: Pki,
    store: RenewStore,
}

impl RenewCard {
    fn new(tag: &str) -> Self {
        let d = tmp(tag);
        let store_j = Store::open_settled(&jdir(&d.0), *node(LAST).as_bytes()).unwrap();
        let journal: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(store_j));
        let keys = mk_store(&d.0.join("mk"));
        let pki = Pki::create(&d.0.join("pki"));
        let mk = keys.public_key_spki(MK_KEY_NAME).unwrap();
        let at = now_s() - 3600;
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
            Arc::clone(&keys),
            std::time::Instant::now(),
            WALL_MS,
        );
        Self {
            _d: d,
            journal,
            keys,
            pki,
            store,
        }
    }

    fn mk(&self) -> Vec<u8> {
        self.keys.public_key_spki(MK_KEY_NAME).unwrap()
    }

    /// A renew body at `generation`: a chain from CA key `ca` over `spki` for binding generation `g`, issued at `at`.
    fn response(&self, generation: u64, ca: &str, spki: &[u8], g: u64, at: u64) -> RenewResponse {
        RenewResponse {
            credential_generation: NonZeroU64::new(generation).unwrap(),
            credential_chain: self.pki.issue(ca, spki, IDENTITY, &node(LAST), g, at),
            credential_not_after: at + MGMT_CREDENTIAL_TTL_S,
            critical_keys: Vec::new(),
        }
    }

    /// The valid renewal: generation 2, `ca1` (a new CA certificate, same key), this MK, g 1, issued now.
    fn valid(&self) -> RenewResponse {
        self.response(2, "ca1", &self.mk(), 1, now_s())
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

    fn install(&self, r: &RenewResponse) -> Result<NonZeroU64, RenewRefusal> {
        self.store.install(
            ConsoleBindingId::from_bytes(BINDING).unwrap(),
            NonZeroU64::MIN,
            r,
        )
    }

    /// DENY `r` with `want`: nothing journalled, the binding still at generation 1; then the paired ALLOW on this card.
    fn deny_then_allow(&self, r: &RenewResponse, want: RenewRefusal) {
        let n = self.frames();
        let before = self.latest();
        assert_eq!(self.install(r), Err(want));
        assert_eq!(self.frames(), n, "a refused renewal journals nothing");
        assert_eq!(self.latest(), before);
        assert_eq!(self.latest().established.unwrap().credential_generation, 1);
        self.allow(n, &before);
    }

    /// ALLOW: the valid renewal installs generation 2 as exactly one more `0x8021`, every other key kept.
    fn allow(&self, n: usize, before: &ConsoleBinding) {
        let ok = self.valid();
        assert_eq!(self.install(&ok), Ok(NonZeroU64::new(2).unwrap()));
        assert_eq!(self.frames(), n + 1, "one 0x8021");
        let after = self.latest();
        let e = after.established.clone().unwrap();
        assert_eq!(e.credential_generation, 2);
        assert_eq!(e.credential_chain, ok.credential_chain);
        assert_eq!(e.credential_not_after, ok.credential_not_after);
        assert_eq!(leaf_spki(&e.credential_chain[0]).unwrap(), self.mk());
        let mut kept = before.clone();
        if let Some(k) = kept.established.as_mut() {
            k.credential_generation = 2;
            k.credential_chain = ok.credential_chain.clone();
            k.credential_not_after = ok.credential_not_after;
        }
        assert_eq!(after, kept, "every other key kept");
    }
}

/// DENY: a leaf for another MK (the console certified a key that is not this card's): `ID_CERT_CHAIN_INVALID`.
#[test]
fn renew_deny_a_leaf_for_another_mk() {
    let c = RenewCard::new("renew-other-mk");
    let stranger = c.pki.spki("stranger");
    let r = c.response(2, "ca1", &stranger, 1, now_s());
    c.deny_then_allow(&r, RenewRefusal::Credential("ID_CERT_CHAIN_INVALID"));
}

/// DENY: generation + 2 (a skipped generation).
#[test]
fn renew_deny_generation_plus_two() {
    let c = RenewCard::new("renew-gen-2");
    let r = c.response(3, "ca1", &c.mk(), 1, now_s());
    c.deny_then_allow(&r, RenewRefusal::Generation);
}

/// DENY: another binding generation in the SAN: `CON_OWNER_CONFLICT`.
#[test]
fn renew_deny_another_binding_generation_in_the_san() {
    let c = RenewCard::new("renew-other-g");
    let r = c.response(2, "ca1", &c.mk(), 2, now_s());
    c.deny_then_allow(&r, RenewRefusal::Credential("CON_OWNER_CONFLICT"));
}

/// DENY: a chain under another CA key, delivered with that CA (`CaKey`), and the same leaf presented with the stored CA
/// certificate instead (the stored CA did not sign it: `ID_CERT_CHAIN_INVALID`).
#[test]
fn renew_deny_a_chain_under_another_ca_key() {
    let c = RenewCard::new("renew-other-ca");
    let r = c.response(2, "ca2", &c.mk(), 1, now_s());
    c.deny_then_allow(&r, RenewRefusal::CaKey);

    let c = RenewCard::new("renew-other-ca-stored");
    let mut r = c.response(2, "ca2", &c.mk(), 1, now_s());
    let stored_ca = c.latest().established.unwrap().credential_chain[1].clone();
    r.credential_chain[1] = stored_ca;
    c.deny_then_allow(&r, RenewRefusal::Credential("ID_CERT_CHAIN_INVALID"));
}

/// DENY (#1187 MED-1): a delivered CA with the stored CA's key but another subject. The key check and
/// `check_mgmt_credential` under the stored CA both pass, but the delivered `[leaf, CA]` yields no validity window:
/// refused, nothing journalled (paired with the ALLOW on the same card).
#[test]
fn renew_deny_a_delivered_ca_with_the_same_key_and_another_subject() {
    let c = RenewCard::new("renew-ca-other-subject");
    let mut r = c.valid();
    r.credential_chain[1] = c.pki.ca_other_subject("ca1", now_s());
    assert_eq!(
        leaf_spki(&r.credential_chain[1]),
        leaf_spki(&c.latest().established.unwrap().credential_chain[1]),
        "the same CA key"
    );
    c.deny_then_allow(&r, RenewRefusal::Validity);
}

/// DENY: an expired leaf (issued 8 days before the card's clock, so past its notAfter): `ID_CERT_EXPIRED`.
#[test]
fn renew_deny_an_expired_leaf() {
    let c = RenewCard::new("renew-expired");
    let r = c.response(
        2,
        "ca1",
        &c.mk(),
        1,
        now_s() - MGMT_CREDENTIAL_TTL_S - 86_400,
    );
    c.deny_then_allow(&r, RenewRefusal::Credential("ID_CERT_EXPIRED"));
}

/// The pure check agrees with the install, and a `credential_not_after` other than the leaf's is refused.
#[test]
fn check_renewed_refuses_a_not_after_that_is_not_the_leafs() {
    let c = RenewCard::new("renew-not-after");
    let b = c.latest();
    let e = b.established.clone().unwrap();
    let ok = c.valid();
    assert_eq!(
        check_renewed(&b, &e, &c.mk(), &node(LAST), &ok, now_s()),
        Ok(NonZeroU64::new(2).unwrap())
    );
    let mut r = ok.clone();
    r.credential_not_after += 1;
    c.deny_then_allow(&r, RenewRefusal::NotAfter);
}
