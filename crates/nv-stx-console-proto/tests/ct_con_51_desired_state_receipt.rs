//! SEAM-23 CT-CON-51, codec half (golden): the §3.15.3 desired-state receipt and the `con.desired_state.put` body
//! (nv-stx3's rulings D1-D4, 9 November 2026).
//!
//! The vectors come from `tools/fixture-ref/con_channel_ref.py --print-receipt`, a stdlib CBOR encoder plus Python
//! `cryptography` (RFC 6979 deterministic ES256, published test-only scalars), never from this crate;
//! `python3 -I tools/fixture-ref/con_channel_ref.py --check` holds the file to it. This crate holds no key, so the
//! pinned key is stood in for by a verifier that accepts exactly the (Sig_structure, `r || s`) pair the reference's
//! receipt key signed for that object: a refusal whose bytes the key never signed, or signed under another AAD, cannot
//! pass it. The agent's test (`services/nv-stx-agent/src/mgmt/console/tests/receipt.rs`) runs the same lines through
//! aws-lc-rs ES256 under the `key` line's SPKI. Every refusal class has accepted partners, so a decoder that refused
//! everything fails the suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::num::NonZeroU64;

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::envelope::{
    DESIRED_STATE_AAD, DESIRED_STATE_PUT_OP, DesiredStatePut, DesiredStateReceipt,
    RECEIPT_ALG_ES256, ReceiptError, console_op_group, sign_receipt, verify_receipt,
};
use nv_stx_types::id::{ConsoleId, NodeId};

const VECTORS: &str = include_str!("vectors/desired-state-receipt-con-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn lines(verb: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == verb)
        .collect()
}

fn expect(r: &DesiredStateReceipt) -> String {
    format!(
        "console={};node={};bg={};rev={};issued={};digest={};alg={}",
        hex(r.console_id.as_bytes()),
        hex(r.node_id.as_bytes()),
        r.binding_generation,
        r.revision,
        r.issued_at_ms,
        hex(&r.digest),
        r.alg
    )
}

/// The receipt an `expect` string names (built from the fields, never decoded from the vector's bytes).
fn from_expect(e: &str) -> DesiredStateReceipt {
    let f = |name: &str| {
        e.split(';')
            .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{name} in {e}"))
    };
    DesiredStateReceipt {
        console_id: ConsoleId::from_bytes(unhex(f("console")).try_into().unwrap()).unwrap(),
        node_id: NodeId::from_bytes(unhex(f("node")).try_into().unwrap()).unwrap(),
        binding_generation: NonZeroU64::new(f("bg").parse().unwrap()).unwrap(),
        revision: NonZeroU64::new(f("rev").parse().unwrap()).unwrap(),
        issued_at_ms: f("issued").parse().unwrap(),
        digest: unhex(f("digest")).try_into().unwrap(),
        alg: f("alg").parse().unwrap(),
    }
}

/// The verifier standing in for the pinned key: exactly the pair the reference's receipt key signed.
fn pinned(ok_tbs: Vec<u8>, ok_sig: Vec<u8>) -> impl FnOnce(&[u8], &[u8]) -> bool {
    move |tbs, sig| !ok_tbs.is_empty() && tbs == ok_tbs.as_slice() && sig == ok_sig.as_slice()
}

/// Every accept line: the payload's canonical bytes, the Sig_structure, the deterministic COSE object (rebuilt by
/// `sign_receipt` from the fields with the reference's signature) and its verification back to the same fields.
#[test]
fn ct_con_51_receipts_encode_byte_identically_and_verify_under_the_pinned_key() {
    let acc = lines("accept");
    assert!(acc.len() >= 3, "harness: the accept lines");
    for l in acc {
        let [_, label, e, payload, tbs, sig, cose] = l[..] else {
            panic!("harness: accept line shape {l:?}");
        };
        let r = from_expect(e);
        assert_eq!(expect(&r), e, "{label}");
        assert_eq!(r.alg, RECEIPT_ALG_ES256, "{label}");
        assert_eq!(hex(&r.encode().unwrap()), payload, "{label}: payload bytes");
        assert_eq!(
            DesiredStateReceipt::decode(&unhex(payload)).unwrap(),
            r,
            "{label}"
        );
        let mut seen = Vec::new();
        let built = sign_receipt(&r, |t| {
            seen = t.to_vec();
            Some(unhex(sig))
        })
        .unwrap();
        assert_eq!(hex(&seen), tbs, "{label}: Sig_structure");
        assert_eq!(hex(&built), cose, "{label}: COSE_Sign1 bytes");
        assert!(
            hex(&seen).contains(&hex(DESIRED_STATE_AAD)),
            "{label}: the AAD is in the Sig_structure"
        );
        assert_eq!(
            verify_receipt(&unhex(cose), pinned(unhex(tbs), unhex(sig))),
            Ok(r),
            "{label}"
        );
    }
}

/// Every refuse line is refused with its class; the classes present cover both D4 codes.
#[test]
fn ct_con_51_refusals_carry_their_class() {
    let refs = lines("refuse");
    assert!(refs.len() >= 20, "harness: the refuse lines");
    let mut classes = std::collections::BTreeSet::new();
    for l in refs {
        let [_, label, class, ok_tbs, ok_sig, cose] = l[..] else {
            panic!("harness: refuse line shape {l:?}");
        };
        let got = verify_receipt(&unhex(cose), pinned(unhex(ok_tbs), unhex(ok_sig)));
        let Err(e) = got else {
            panic!("{label}: accepted {got:?}");
        };
        assert_eq!(e.class(), class, "{label}: {e}");
        classes.insert(class);
    }
    assert_eq!(
        classes.into_iter().collect::<Vec<_>>(),
        ["Malformed", "Signature"]
    );
}

/// The paired positive of the stand-in verifier: the golden object under a verifier that refuses everything is a
/// Signature refusal, so the accept test's pass depends on the signature.
#[test]
fn ct_con_51_the_golden_receipt_needs_its_signature() {
    let l = &lines("accept")[0];
    assert_eq!(
        verify_receipt(&unhex(l[6]), |_, _| false),
        Err(ReceiptError::Signature("the signature does not verify"))
    );
}

/// The signer side refuses what the verifier refuses: a payload alg other than ES256 and a DER or failed signature.
#[test]
fn ct_con_51_sign_refuses_a_non_es256_payload_and_a_bad_signer() {
    let r = from_expect(lines("accept")[0][2]);
    let es384 = DesiredStateReceipt {
        alg: -35,
        ..r.clone()
    };
    assert!(matches!(
        sign_receipt(&es384, |_| Some(vec![0; 64])),
        Err(ReceiptError::Signature(_))
    ));
    assert!(matches!(
        sign_receipt(&r, |_| Some(vec![0x30; 70])),
        Err(ReceiptError::Signature(_))
    ));
    assert!(matches!(
        sign_receipt(&r, |_| None),
        Err(ReceiptError::Signature(_))
    ));
    assert!(sign_receipt(&r, |_| Some(vec![1; 64])).is_ok());
}

/// The put body: accept lines decode to their fields and re-encode byte-identically; an unlisted unknown key is
/// ignored; refusals carry their `BodyError` class.
#[test]
fn ct_con_51_put_bodies_follow_the_section_3_9_3_rules() {
    for l in lines("put-accept") {
        let [_, label, receipt, state, crit, body] = l[..] else {
            panic!("harness: put-accept line shape {l:?}");
        };
        let p = DesiredStatePut::decode(&unhex(body)).unwrap();
        let crit = if crit == "-" {
            Vec::new()
        } else {
            crit.split(',').map(|k| k.parse().unwrap()).collect()
        };
        assert_eq!(
            p,
            DesiredStatePut {
                receipt: unhex(receipt),
                state: unhex(state),
                critical_keys: crit,
            },
            "{label}"
        );
        assert_eq!(hex(&p.encode().unwrap()), body, "{label}");
    }
    for l in lines("put-ignore") {
        let [_, label, canonical, body] = l[..] else {
            panic!("harness: put-ignore line shape {l:?}");
        };
        let p = DesiredStatePut::decode(&unhex(body)).unwrap();
        assert_eq!(hex(&p.encode().unwrap()), canonical, "{label}");
    }
    let refs = lines("put-refuse");
    assert!(refs.len() >= 5, "harness: the put-refuse lines");
    for l in refs {
        let [_, label, class, body] = l[..] else {
            panic!("harness: put-refuse line shape {l:?}");
        };
        let e = DesiredStatePut::decode(&unhex(body)).expect_err(label);
        assert_eq!(e.class(), class, "{label}: {e}");
    }
    // the operation's fixed group stays observe (§3.13)
    assert_eq!(
        console_op_group(DESIRED_STATE_PUT_OP),
        Some(ActionGroup::Observe)
    );
}

/// The `state` line pins SHA-256 of the state document the accept receipts name (the card's digest compare).
#[test]
fn ct_con_51_the_receipts_name_the_state_digest() {
    let s = &lines("state")[0];
    for l in lines("accept") {
        assert_eq!(hex(&from_expect(l[2]).digest), s[2]);
    }
    let put = &lines("put-accept")[0];
    assert_eq!(put[3], s[1]);
}
