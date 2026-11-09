//! SEAM-23 CT-CON-51, card half (§3.15.3, INV-CON-51; nv-stx3's rulings D1-D7 and the owner addendum, 9 November
//! 2026): `con.desired_state.put` through [`accept_receipt`] and the §3.12 checks, without h2, on a card with an active
//! binding at binding generation 2 whose key 17 is a P-256 test key drawn here.
//!
//! Receipts are forged in this file with aws-lc-rs keys and a hand CBOR encoder (never the console-proto encoder), so
//! the card's decoder is checked against an independent writer. Every DENY asserts its exact code and that the journal
//! is byte-unchanged (frames, seq, payloads and the journal files) with no audit record, and each DENY group is paired
//! with an ALLOW on the same card:
//!
//! - replay: a revision equal to key 19 (the identical resend included) or below it is `CON_REPLAY_REJECTED`;
//! - binding: another node, another console, binding generation − 1 and + 1, or an unknown binding is
//!   `CON_BINDING_STALE`;
//! - binding state: a latest frame `transferring`, `revoked` or `removed` with key 17 still pinned, or `removed` or
//!   `pending` with no established keys, under an otherwise valid receipt, is `CON_BINDING_STALE`;
//! - key possession: a flipped signature byte, a stranger key, an ES384 header, payload alg ≠ −7, a wrong or empty AAD
//!   and a digest mismatch are `ID_KEY_POSSESSION_FAILED`;
//! - shape: a DER signature, an unknown payload key, payload key 0, a body key 0 naming an unknown key, a tagged
//!   COSE, an unprotected entry and a missing body key are `ERR_MALFORMED_MESSAGE`;
//! - ALLOW: rev 1 then 3 journal one batch each of exactly {0x8021 with only key 19 changed, one
//!   `con.desired_state.accepted`}, nothing else on the node changes, and the view and the next HELLO show 3.
//!
//! The golden half runs the console-proto vectors (`tools/fixture-ref/con_channel_ref.py`, Python `cryptography`)
//! through the card's own aws-lc-rs ES256 verifier.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::PathBuf;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm, KeyPair,
};
use nv_stx_console_proto::envelope::{
    BodyDescriptor, ChannelOp, ChannelRequest, DESIRED_STATE_AAD, DESIRED_STATE_PUT_OP,
    verify_receipt,
};
use nv_stx_console_proto::hello::feature;
use nv_stx_errors::{ErrorCode, con, err, id};
use nv_stx_identity::cert::MGMT_CREDENTIAL_TTL_S;
use nv_stx_telemetry::audit::kinds::CON_DESIRED_STATE_ACCEPTED;
use nv_stx_types::id::{ConsoleId, RequestId};
use tokio::time::Instant;

use super::*;
use crate::mgmt::console::delegation::{ConsoleOp, SessionAuth};
use crate::mgmt::console::receipt::{accept_receipt, es256_verifies};
use crate::mgmt::console::renew::RenewStore;
use crate::mgmt::console_channel::hello;
use crate::mgmt::console_contact::P256_SPKI_PREFIX;
use crate::mgmt::console_double::{CONSOLE, FixedEpoch, Pki, mk_store};

const IDENTITY: &str = "127.0.0.1";
const LAST: u8 = 0x53;
const BINDING: [u8; 16] = [0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x5e, 0x53];
/// Key 6 of the test binding.
const G: u64 = 2;
/// Payload key 5 (never checked).
const ISSUED_MS: u64 = 1_793_000_000_123;

// ---- an independent CBOR writer (RFC 8949 shortest heads, definite lengths; uint map keys in ascending order)

fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    if n < 24 {
        vec![m | u8::try_from(n).unwrap()]
    } else if n <= 0xff {
        vec![m | 24, u8::try_from(n).unwrap()]
    } else if n <= 0xffff {
        [
            vec![m | 25],
            u16::try_from(n).unwrap().to_be_bytes().to_vec(),
        ]
        .concat()
    } else if n <= 0xffff_ffff {
        [
            vec![m | 26],
            u32::try_from(n).unwrap().to_be_bytes().to_vec(),
        ]
        .concat()
    } else {
        [vec![m | 27], n.to_be_bytes().to_vec()].concat()
    }
}

fn c_uint(n: u64) -> Vec<u8> {
    head(0, n)
}

fn c_int(v: i64) -> Vec<u8> {
    if v >= 0 {
        head(0, v.unsigned_abs())
    } else {
        head(1, v.unsigned_abs() - 1)
    }
}

fn c_bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}

fn c_text(s: &str) -> Vec<u8> {
    [head(3, s.len() as u64), s.as_bytes().to_vec()].concat()
}

fn c_array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

fn c_map(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    assert!(
        entries.windows(2).all(|w| w[0].0 < w[1].0),
        "harness: map keys ascending"
    );
    let body: Vec<u8> = entries
        .iter()
        .flat_map(|(k, v)| [c_uint(*k), v.clone()].concat())
        .collect();
    [head(5, entries.len() as u64), body].concat()
}

// ---- receipts

/// A receipt payload's fields; `extra` adds keys (an unknown key, key 0).
#[derive(Clone)]
struct Fields {
    console: [u8; 16],
    node: [u8; 16],
    bg: u64,
    rev: u64,
    digest: [u8; 32],
    alg: i64,
    extra: Vec<(u64, Vec<u8>)>,
}

impl Fields {
    fn payload(&self) -> Vec<u8> {
        let mut e = vec![
            (1, c_bytes(&self.console)),
            (2, c_bytes(&self.node)),
            (3, c_uint(self.bg)),
            (4, c_uint(self.rev)),
            (5, c_uint(ISSUED_MS)),
            (6, c_bytes(&self.digest)),
            (7, c_int(self.alg)),
        ];
        e.extend(self.extra.iter().cloned());
        e.sort_by_key(|(k, _)| *k);
        c_map(&e)
    }
}

fn keypair(alg: &'static EcdsaSigningAlgorithm) -> Vec<u8> {
    EcdsaKeyPair::generate_pkcs8(alg, &SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec()
}

fn spki_of(p: &EcdsaKeyPair) -> Vec<u8> {
    [P256_SPKI_PREFIX.to_vec(), p.public_key().as_ref().to_vec()].concat()
}

/// How a COSE object is built around a payload.
struct Cose<'a> {
    key: &'a EcdsaKeyPair,
    prot_alg: i64,
    aad: &'a [u8],
    flip: bool,
    unprotected: bool,
    tagged: bool,
}

impl Cose<'_> {
    fn build(&self, payload: &[u8]) -> Vec<u8> {
        let prot = c_map(&[(1, c_int(self.prot_alg))]);
        let tbs = c_array(&[
            c_text("Signature1"),
            c_bytes(&prot),
            c_bytes(self.aad),
            c_bytes(payload),
        ]);
        let mut sig = self
            .key
            .sign(&SystemRandom::new(), &tbs)
            .unwrap()
            .as_ref()
            .to_vec();
        if self.flip {
            *sig.last_mut().unwrap() ^= 1;
        }
        let unprotected = if self.unprotected {
            c_map(&[(4, c_bytes(b"kid"))])
        } else {
            c_map(&[])
        };
        let cose = c_array(&[c_bytes(&prot), unprotected, c_bytes(payload), c_bytes(&sig)]);
        if self.tagged {
            [vec![0xd2], cose].concat()
        } else {
            cose
        }
    }
}

fn put_body(cose: &[u8], state: &[u8]) -> Vec<u8> {
    c_map(&[(1, c_bytes(cose)), (2, c_bytes(state))])
}

/// The desired-state document the receipts name: opaque to the card, which hashes it and never decodes it.
fn state() -> Vec<u8> {
    c_map(&[
        (1, c_text("nv-stx.device-desired-state.v1")),
        (2, c_uint(7)),
    ])
}

fn sha256(b: &[u8]) -> [u8; 32] {
    digest(&SHA256, b).as_ref().try_into().unwrap()
}

/// What the journal holds and the files in the card's directory: equal before and after a refusal.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    frames: Vec<nv_stx_journal::frame::Frame>,
    files: BTreeMap<PathBuf, Vec<u8>>,
}

fn files_under(root: &std::path::Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for e in std::fs::read_dir(root).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            files_under(&p, out);
        } else {
            out.insert(p.clone(), std::fs::read(&p).unwrap());
        }
    }
}

/// A card with an active binding at g 2, credential generation 1, delegation revision 1, ceiling and effective
/// {observe, dev}, key 17 = the P-256 key `signer`, key 19 absent.
struct ReceiptCard {
    d: TmpDir,
    journal: Arc<Mutex<dyn Journal>>,
    store: RenewStore,
    keys: Keys,
    pkcs8: Vec<u8>,
    signer: EcdsaKeyPair,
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
        let both = vec![ActionGroup::Observe, ActionGroup::Dev];
        let pkcs8 = keypair(&ECDSA_P256_SHA256_FIXED_SIGNING);
        let signer = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8).unwrap();
        let active = ConsoleBinding {
            binding_id: ConsoleBindingId::from_bytes(BINDING).unwrap(),
            console_url: format!("https://{IDENTITY}:8443"),
            console_identity: IDENTITY.to_owned(),
            console_pin: ConsolePin {
                trust: TrustRef::CaSha256([7; 32]),
                spki_sha256: None,
            },
            binding_generation: G,
            established: Some(Established {
                console_id: ConsoleId::from_bytes(CONSOLE).unwrap(),
                credential_generation: 1,
                key_epoch: KEY_EPOCH,
                credential_chain: pki.issue("ca1", &mk, IDENTITY, &node(LAST), G, at),
                credential_not_after: at + MGMT_CREDENTIAL_TTL_S,
                delegated_actions: both.clone(),
                delegation_revision: 1,
                console_role: ConsoleRole::Production,
                desired_state_key: spki_of(&signer),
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
            Arc::clone(&keys),
            std::time::Instant::now(),
            WALL_MS,
        );
        Self {
            d,
            journal,
            store,
            keys,
            pkcs8,
            signer,
        }
    }

    fn binding_id() -> ConsoleBindingId {
        ConsoleBindingId::from_bytes(BINDING).unwrap()
    }

    /// The fields of a valid receipt of revision `rev` over [`state`].
    fn fields(rev: u64) -> Fields {
        Fields {
            console: CONSOLE,
            node: *node(LAST).as_bytes(),
            bg: G,
            rev,
            digest: sha256(&state()),
            alg: -7,
            extra: Vec::new(),
        }
    }

    /// The conforming COSE builder: key 17, ES256, the receipt AAD.
    fn cose(&self) -> Cose<'_> {
        Cose {
            key: &self.signer,
            prot_alg: -7,
            aad: DESIRED_STATE_AAD,
            flip: false,
            unprotected: false,
            tagged: false,
        }
    }

    fn body(&self, f: &Fields) -> Vec<u8> {
        put_body(&self.cose().build(&f.payload()), &state())
    }

    fn accept(&self, body: &[u8]) -> Result<u64, ErrorCode> {
        accept_receipt(&self.store, Self::binding_id(), body)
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

    /// Journals a new `0x8021` frame of the test binding: the latest one changed by `edit` (the fold keeps the latest).
    fn rebind(&self, edit: impl FnOnce(&mut ConsoleBinding)) {
        let mut b = self.latest();
        edit(&mut b);
        self.journal
            .lock()
            .unwrap()
            .append_batch(&[(
                BINDING_RECORD_TYPE,
                PAYLOAD_VERSION,
                binding::encode_binding(&b).unwrap(),
            )])
            .unwrap();
    }

    fn audit_records(&self) -> usize {
        self.journal
            .lock()
            .unwrap()
            .frames()
            .iter()
            .filter(|f| f.record_type == AUDIT_RECORD)
            .count()
    }

    fn snapshot(&self) -> Snapshot {
        let frames = self.journal.lock().unwrap().frames().to_vec();
        let mut files = BTreeMap::new();
        files_under(&self.d.0, &mut files);
        Snapshot { frames, files }
    }

    /// DENY: `body` is refused with `code`, and the journal, key 19 and every file of the card are unchanged.
    fn refused(&self, label: &str, body: &[u8], code: ErrorCode) {
        let before = self.snapshot();
        let key19 = self.latest().last_desired_revision;
        assert_eq!(self.accept(body), Err(code), "{label}");
        assert_eq!(
            self.snapshot(),
            before,
            "{label}: the journal and the card's files moved"
        );
        assert_eq!(self.latest().last_desired_revision, key19, "{label}");
    }
}

/// ALLOW: a valid receipt (rev 1, then rev 3) journals exactly one batch of {the `0x8021` record with only key 19
/// changed, one `con.desired_state.accepted` record with the digest and alg}; nothing else on the node changes (the
/// delegation, the credential, the session's view and every non-journal file); the channel target, the next HELLO
/// (key 24, bit 5) and the binding view show the revision.
#[test]
fn ct_con_51_a_valid_receipt_journals_key_19_and_its_audit_record_and_nothing_else() {
    let card = ReceiptCard::new("receipt-allow");
    let target_before = card.store.current(ReceiptCard::binding_id()).unwrap();
    assert_eq!(target_before.desired_state_revision, None);
    assert_eq!(hello(&target_before).desired_state_revision_seen, None);
    let session_before = SessionAuth::new(&target_before);

    for (rev, from) in [(1, 0), (3, 1)] {
        let before = card.snapshot();
        let old = card.latest();
        assert_eq!(card.accept(&card.body(&ReceiptCard::fields(rev))), Ok(rev));
        let after = card.snapshot();
        // exactly two new frames, one batch: the binding then its audit record
        assert_eq!(after.frames.len(), before.frames.len() + 2, "rev {rev}");
        assert_eq!(
            after.frames[..before.frames.len()],
            before.frames[..],
            "rev {rev}: history moved"
        );
        let (b, audit) = (
            &after.frames[before.frames.len()],
            &after.frames[before.frames.len() + 1],
        );
        assert_eq!(
            (b.record_type, audit.record_type),
            (BINDING_RECORD_TYPE, AUDIT_RECORD)
        );
        assert!(
            b.flags & FLAG_BATCH_START != 0 && audit.flags & FLAG_BATCH_END != 0,
            "one batch"
        );
        // the new 0x8021 equals the old except key 19
        let new = binding::decode_binding(&b.payload, b.payload_version).unwrap();
        assert_eq!(
            new,
            ConsoleBinding {
                last_desired_revision: Some(rev),
                ..old
            }
        );
        let ev = decode_audit(&audit.payload).unwrap();
        assert_eq!(ev.event().kind_code, CON_DESIRED_STATE_ACCEPTED);
        let Some(Details::ConDesiredStateAccepted(det)) =
            ev.event().details.as_ref().and_then(|x| x.details.clone())
        else {
            panic!("the con.desired_state.accepted details");
        };
        assert_eq!(det.binding_id, BINDING.to_vec());
        assert_eq!(det.binding_generation, G);
        assert_eq!((det.from_revision, det.to_revision), (from, rev));
        assert_eq!(det.digest, sha256(&state()).to_vec());
        assert_eq!(det.alg, -7);
        // nothing executes: no file of the card other than the journal's changed (no helper request, package or
        // installation file, key store untouched)
        let journal_dir = jdir(&card.d.0);
        let outside = |s: &Snapshot| {
            s.files
                .iter()
                .filter(|(p, _)| !p.starts_with(&journal_dir))
                .map(|(p, b)| (p.clone(), b.clone()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            outside(&after),
            outside(&before),
            "rev {rev}: a file outside the journal moved"
        );
    }

    // the delegation, the credential and the session's checks are what they were
    let e = card.latest().established.unwrap();
    assert_eq!(
        (
            e.delegation_revision,
            e.delegated_actions.clone(),
            e.credential_generation
        ),
        (1, vec![ActionGroup::Observe, ActionGroup::Dev], 1)
    );
    let t = card.store.current(ReceiptCard::binding_id()).unwrap();
    let session_after = SessionAuth::new(&t);
    assert_eq!(
        (
            session_after.delegation_revision,
            session_after.effective.clone()
        ),
        (
            session_before.delegation_revision,
            session_before.effective.clone()
        )
    );
    assert_eq!(
        (t.credential_generation, t.delegation_revision, t.g),
        (
            target_before.credential_generation,
            target_before.delegation_revision,
            target_before.g
        )
    );
    // ruling D6: the next HELLO reports key 19 in key 24 and offers bit 5
    assert_eq!(t.desired_state_revision, Some(3));
    let h = hello(&t);
    assert_eq!(h.desired_state_revision_seen, Some(3));
    assert!(
        h.features_supported
            .contains(feature::CHANNEL_DESIRED_STATE_RECEIPT)
    );
    // ruling D7: the binding view (what `nv-stxctl console bindings show` prints) carries the revision
    let host = open_console(
        &card.journal,
        &card.keys,
        Arc::new(FixedEpoch(KEY_EPOCH)),
        WALL_MS,
        QUIET,
    )
    .unwrap();
    let v = host.view(&ReceiptCard::binding_id().to_text()).unwrap();
    assert_eq!(v.desired_state_revision.as_deref(), Some("3"));
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["desired_state_revision"], "3");
}

/// DENY: a revision equal to key 19 (the identical resend of the accepted body included) or below it is
/// `CON_REPLAY_REJECTED`; another node, another console, binding generation − 1 or + 1, or an unknown binding is
/// `CON_BINDING_STALE`; each journals nothing. ALLOW: the next revision is still accepted.
#[test]
fn ct_con_51_replays_and_stale_bindings_are_refused_with_nothing_journalled() {
    let card = ReceiptCard::new("receipt-replay");
    let accepted = card.body(&ReceiptCard::fields(3));
    assert_eq!(card.accept(&accepted), Ok(3));

    card.refused("identical resend", &accepted, con::CON_REPLAY_REJECTED);
    for rev in [3, 2, 1] {
        card.refused(
            &format!("revision {rev}"),
            &card.body(&ReceiptCard::fields(rev)),
            con::CON_REPLAY_REJECTED,
        );
    }
    let stale = |f: Fields| card.body(&f);
    let base = ReceiptCard::fields(4);
    card.refused(
        "another node",
        &stale(Fields {
            node: *node(LAST + 1).as_bytes(),
            ..base.clone()
        }),
        con::CON_BINDING_STALE,
    );
    card.refused(
        "another console",
        &stale(Fields {
            console: [0x45; 16],
            ..base.clone()
        }),
        con::CON_BINDING_STALE,
    );
    for bg in [G - 1, G + 1] {
        card.refused(
            &format!("binding generation {bg}"),
            &stale(Fields { bg, ..base.clone() }),
            con::CON_BINDING_STALE,
        );
    }
    let before = card.snapshot();
    assert_eq!(
        accept_receipt(
            &card.store,
            ConsoleBindingId::from_bytes([0x41; 16]).unwrap(),
            &card.body(&base)
        ),
        Err(con::CON_BINDING_STALE),
        "an unknown binding"
    );
    assert_eq!(card.snapshot(), before);

    // the paired ALLOW on the same card
    assert_eq!(card.accept(&card.body(&base)), Ok(4));
    assert_eq!(card.latest().last_desired_revision, Some(4));
}

/// DENY (§3.12 check 1, the `BindingState::Active` filter): the binding's latest `0x8021` frame is `transferring`,
/// `revoked` or `removed` with key 17 still the pinned key, or `removed` / `pending` with no established keys at all,
/// and the receipt is otherwise valid (signed by that key 17, for this console, node and binding generation, at
/// revision key 19 + 1): each is `CON_BINDING_STALE` with the journal byte-unchanged and no audit record. ALLOW: the
/// same receipt is accepted once the binding is `active` again, on the same card.
#[test]
fn ct_con_51_a_receipt_on_a_binding_that_is_not_active_is_con_binding_stale() {
    let card = ReceiptCard::new("receipt-not-active");
    let established = card.latest().established.clone();
    let valid = card.body(&ReceiptCard::fields(1));
    let cases: [(&str, BindingState, bool); 5] = [
        (
            "transferring, key 17 pinned",
            BindingState::Transferring,
            true,
        ),
        ("revoked, key 17 pinned", BindingState::Revoked, true),
        ("removed, key 17 pinned", BindingState::Removed, true),
        ("removed, not established", BindingState::Removed, false),
        ("pending, not established", BindingState::Pending, false),
    ];
    for (label, state, keyed) in cases {
        card.rebind(|b| {
            b.state = state;
            b.established = if keyed { established.clone() } else { None };
            // a pending frame carries its reservation (keys 22, 23) and only a pending frame does
            b.reservation = (state == BindingState::Pending).then(|| {
                nv_stx_console_proto::binding::Reservation {
                    binding_floor: G - 1,
                    clamps: Vec::new(),
                }
            });
        });
        let b = card.latest();
        assert_eq!(b.state, state, "harness: {label}");
        assert_eq!(b.last_desired_revision, None, "harness: {label}");
        if keyed {
            // the pinned key would verify the receipt: only the state refuses it
            assert_eq!(
                b.established.as_ref().map(|e| e.desired_state_key.clone()),
                Some(spki_of(&card.signer)),
                "harness: {label}"
            );
        }
        let audits = card.audit_records();
        card.refused(label, &valid, con::CON_BINDING_STALE);
        assert_eq!(card.audit_records(), audits, "{label}: an audit record");
    }

    // the paired ALLOW on the same card: the identical receipt, once the binding is active with key 17 again
    card.rebind(|b| {
        b.state = BindingState::Active;
        b.established = established.clone();
        b.reservation = None;
    });
    let audits = card.audit_records();
    assert_eq!(card.accept(&valid), Ok(1));
    assert_eq!(card.latest().last_desired_revision, Some(1));
    assert_eq!(card.audit_records(), audits + 1);
}

/// DENY: a flipped signature byte, a stranger key, an ES384 header (a P-384 key's 96-byte signature), payload alg −35
/// or +7 (signed by key 17), a wrong or empty AAD, and a desired-state document one byte off its digest are each
/// `ID_KEY_POSSESSION_FAILED` with nothing journalled. ALLOW: the conforming receipt is accepted.
#[test]
fn ct_con_51_bad_signatures_keys_algs_and_digests_are_id_key_possession_failed() {
    let card = ReceiptCard::new("receipt-sig");
    let f = ReceiptCard::fields(1);
    let payload = f.payload();
    let refused = |label: &str, cose: Vec<u8>| {
        card.refused(
            label,
            &put_body(&cose, &state()),
            id::ID_KEY_POSSESSION_FAILED,
        );
    };

    refused(
        "flipped signature byte",
        Cose {
            flip: true,
            ..card.cose()
        }
        .build(&payload),
    );
    let stranger_pkcs8 = keypair(&ECDSA_P256_SHA256_FIXED_SIGNING);
    let stranger =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &stranger_pkcs8).unwrap();
    refused(
        "stranger key",
        Cose {
            key: &stranger,
            ..card.cose()
        }
        .build(&payload),
    );
    let p384_pkcs8 = keypair(&ECDSA_P384_SHA384_FIXED_SIGNING);
    let p384 = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &p384_pkcs8).unwrap();
    refused(
        "ES384 header",
        Cose {
            key: &p384,
            prot_alg: -35,
            ..card.cose()
        }
        .build(&payload),
    );
    for alg in [-35, 7] {
        refused(
            &format!("payload alg {alg}"),
            card.cose().build(&Fields { alg, ..f.clone() }.payload()),
        );
    }
    for aad in [&b"nv-stx/con/redeem/v1"[..], &b""[..]] {
        refused("wrong AAD", Cose { aad, ..card.cose() }.build(&payload));
    }
    // the digest mismatch: key 2 one byte changed under a receipt that names the original
    let mut other = state();
    *other.last_mut().unwrap() ^= 1;
    card.refused(
        "digest mismatch",
        &put_body(&card.cose().build(&payload), &other),
        id::ID_KEY_POSSESSION_FAILED,
    );

    // the paired ALLOW on the same card
    assert_eq!(card.accept(&card.body(&f)), Ok(1));
}

/// DENY: a DER signature (key 17's own), an unknown payload key, payload key 0, a body key 0 naming key 3, a body that
/// is not a map, a missing body key, a tagged COSE and an unprotected entry are each `ERR_MALFORMED_MESSAGE` with
/// nothing journalled. ALLOW: the conforming receipt is accepted.
#[test]
fn ct_con_51_malformed_bodies_and_receipts_are_err_malformed_message() {
    let card = ReceiptCard::new("receipt-shape");
    let f = ReceiptCard::fields(1);
    let payload = f.payload();
    let refused =
        |label: &str, body: Vec<u8>| card.refused(label, &body, err::ERR_MALFORMED_MESSAGE);

    let der = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &card.pkcs8).unwrap();
    refused(
        "DER signature",
        put_body(
            &Cose {
                key: &der,
                ..card.cose()
            }
            .build(&payload),
            &state(),
        ),
    );
    refused(
        "unknown payload key 8",
        card.body(&Fields {
            extra: vec![(8, c_uint(1))],
            ..f.clone()
        }),
    );
    refused(
        "payload key 0",
        card.body(&Fields {
            extra: vec![(0, c_array(&[c_uint(1)]))],
            ..f.clone()
        }),
    );
    let cose = card.cose().build(&payload);
    refused(
        "body key 0 names key 3",
        c_map(&[
            (0, c_array(&[c_uint(3)])),
            (1, c_bytes(&cose)),
            (2, c_bytes(&state())),
        ]),
    );
    refused("body not a map", c_array(&[c_bytes(&cose)]));
    refused("body without state", c_map(&[(1, c_bytes(&cose))]));
    refused(
        "tagged COSE",
        put_body(
            &Cose {
                tagged: true,
                ..card.cose()
            }
            .build(&payload),
            &state(),
        ),
    );
    refused(
        "unprotected entry",
        put_body(
            &Cose {
                unprotected: true,
                ..card.cose()
            }
            .build(&payload),
            &state(),
        ),
    );

    // the paired ALLOW on the same card: an unlisted unknown body key is ignored (§3.9.3)
    let with_unknown = c_map(&[(1, c_bytes(&cose)), (2, c_bytes(&state())), (3, c_uint(1))]);
    assert_eq!(card.accept(&with_unknown), Ok(1));
}

fn put_request(id: u8, group: ActionGroup, body: BodyDescriptor) -> ChannelRequest {
    ChannelRequest {
        request_id: RequestId::from_bytes([id; 16]).unwrap(),
        seq: NonZeroU64::new(u64::from(id)).unwrap(),
        target: node(LAST),
        binding_generation: NonZeroU64::new(G).unwrap(),
        credential_generation: NonZeroU64::MIN,
        delegation_revision: 1,
        action_group: group,
        op: ChannelOp::Named(DESIRED_STATE_PUT_OP.to_owned()),
        operation_key: Some(format!("con-desired-state-{id:032x}")),
        expected_revision: None,
        headers: Vec::new(),
        ttl_ms: 30_000,
        body,
        critical_keys: Vec::new(),
    }
}

/// The §3.12 checks for `con.desired_state.put`: served in group observe with its inline body handed through
/// unchanged; DENY: a session whose effective set lacks observe (check 7), the wrong group (check 6), no operation key
/// (check 9) and an empty body.
#[test]
fn ct_con_51_the_put_passes_the_section_3_12_checks_only_with_observe() {
    let card = ReceiptCard::new("receipt-checks");
    let mut a = SessionAuth::new(&card.store.current(ReceiptCard::binding_id()).unwrap());
    let body = card.body(&ReceiptCard::fields(1));
    let check = |a: &mut SessionAuth, r: &ChannelRequest| {
        let now = Instant::now();
        a.authorize(r, now, now)
    };
    assert_eq!(
        check(
            &mut a,
            &put_request(
                1,
                ActionGroup::Observe,
                BodyDescriptor::Inline(body.clone())
            )
        ),
        Ok(ConsoleOp::DesiredStatePut(body.clone()))
    );
    assert_eq!(
        check(
            &mut a,
            &put_request(2, ActionGroup::Dev, BodyDescriptor::Inline(body.clone()))
        ),
        Err(con::CON_ACTION_NOT_DELEGATED)
    );
    let mut no_key = put_request(
        3,
        ActionGroup::Observe,
        BodyDescriptor::Inline(body.clone()),
    );
    no_key.operation_key = None;
    assert_eq!(
        check(&mut a, &no_key),
        Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED)
    );
    assert_eq!(
        check(
            &mut a,
            &put_request(4, ActionGroup::Observe, BodyDescriptor::Empty)
        ),
        Err(err::ERR_MALFORMED_MESSAGE)
    );
    a.effective = vec![ActionGroup::Dev];
    assert_eq!(
        check(
            &mut a,
            &put_request(5, ActionGroup::Observe, BodyDescriptor::Inline(body))
        ),
        Err(con::CON_ACTION_NOT_DELEGATED)
    );
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("harness: hex"))
        .collect()
}

/// Golden: the reference's receipts (Python `cryptography`, RFC 6979) verify under the card's aws-lc-rs ES256 verifier
/// with the `key` line's SPKI, every refusal keeps its class under the real verifier, the `state` line's digest is the
/// card's SHA-256, and a key that is not a P-256 SPKI verifies nothing.
#[test]
fn ct_con_51_the_reference_receipts_verify_under_the_cards_es256_verifier() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/nv-stx-console-proto/tests/vectors/desired-state-receipt-con-v1.txt"
    );
    let text = std::fs::read_to_string(path).expect("harness: the CT-CON-51 vectors");
    let lines: Vec<Vec<&str>> = text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split(' ').collect())
        .collect();
    let field = |verb: &'static str| lines.iter().filter(move |l| l[0] == verb);
    let spki = unhex(field("key").next().expect("harness: the key line")[1]);
    let st = field("state").next().expect("harness: the state line");
    assert_eq!(sha256(&unhex(st[1])).to_vec(), unhex(st[2]));
    let mut n = 0;
    for l in field("accept") {
        let r = verify_receipt(&unhex(l[6]), |t, s| es256_verifies(&spki, t, s));
        assert!(r.is_ok(), "{}: {r:?}", l[1]);
        n += 1;
    }
    assert!(n >= 3, "harness: the accept lines");
    let mut m = 0;
    for l in field("refuse") {
        let r = verify_receipt(&unhex(l[5]), |t, s| es256_verifies(&spki, t, s));
        assert_eq!(r.map_err(|e| e.class()), Err(l[2]), "{}", l[1]);
        m += 1;
    }
    assert!(m >= 20, "harness: the refuse lines");
    // the verifier's key form: a P-256 SPKI only
    let accept = field("accept").next().unwrap();
    let cose = unhex(accept[6]);
    let mut wrong_prefix = spki.clone();
    wrong_prefix[0] ^= 1;
    for bad in [wrong_prefix, spki[..90].to_vec(), Vec::new()] {
        assert!(
            verify_receipt(&cose, |t, s| es256_verifies(&bad, t, s)).is_err(),
            "a key that is not a P-256 SPKI verified"
        );
    }
}
