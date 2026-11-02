//! CT-RPC-03 (SEAM-08 §10, golden-fixture), negotiation half: the HELLO negotiation matrix
//! `schemas/rpc/v1/fixtures/negotiation.v1/cases.tsv`, written by the independent reference
//! `tools/fixture-ref/nvrpc_negotiation.py` from §3.6 and §5 (M0 rule F24), run through `negotiate_major`,
//! `Offer::new` (ours), `Offer::from_peer` (theirs, §5 staged rollout), `negotiate_features` and `agree_limits` in the
//! reference's evaluation order. The HELLO body half
//! follows the protobuf schema (P3b).
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_rpc::features::FeatureSet;
use nv_stx_rpc::session::{
    Limits, NegotiationError, Offer, Versions, agree_limits, negotiate_features, negotiate_major,
};

const CASES: &str = include_str!("../../../schemas/rpc/v1/fixtures/negotiation.v1/cases.tsv");

struct Side {
    sup: FeatureSet,
    req: FeatureSet,
    ver: Versions,
    lim: Limits,
}

fn set(hex: &str) -> FeatureSet {
    FeatureSet::from_bits(u128::from_str_radix(hex, 16).expect("hex u128"))
}

fn triple(s: &str) -> [u32; 3] {
    let v: Vec<u32> = s.split(',').map(|x| x.parse().expect("number")).collect();
    v.try_into().expect("three numbers")
}

fn side(cols: &[&str]) -> Side {
    let [sup, req, ver, lim] = cols else {
        panic!("four columns")
    };
    let [major_min, major_max, minor] = triple(ver).map(|x| u16::try_from(x).expect("u16"));
    let [max_frame_body, max_streams, initial_event_credits] = triple(lim);
    Side {
        sup: set(sup),
        req: set(req),
        ver: Versions {
            major_min,
            major_max,
            minor,
        },
        lim: Limits {
            max_frame_body,
            max_streams,
            initial_event_credits,
        },
    }
}

fn reason(e: NegotiationError) -> &'static str {
    match e {
        NegotiationError::ReservedBit { .. } => "ReservedBit",
        NegotiationError::RequiredNotSupported { .. } => "RequiredNotSupported",
        NegotiationError::RequiredFeatureUnknown { .. } => "RequiredFeatureUnknown",
        NegotiationError::PeerLacksRequired { .. } => "PeerLacksRequired",
        NegotiationError::BadVersionRange => "BadVersionRange",
        NegotiationError::NoCommonMajor => "NoCommonMajor",
    }
}

/// The whole HELLO decision, in the reference's order.
fn evaluate(o: &Side, t: &Side) -> Result<(FeatureSet, u16, Limits), NegotiationError> {
    let major = negotiate_major(o.ver, t.ver)?;
    let ours = Offer::new(o.sup, o.req)?;
    let theirs = Offer::from_peer(t.sup, t.req)?;
    let enabled = negotiate_features(ours, theirs)?;
    Ok((enabled, major, agree_limits(o.lim, t.lim)))
}

#[test]
fn ct_rpc_03_hello_negotiation_matrix() {
    let mut reasons = std::collections::BTreeSet::new();
    let mut ok = 0usize;
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 10, "{line:?}");
        let name = cols[0];
        let (o, t, expect) = (side(&cols[1..5]), side(&cols[5..9]), cols[9]);
        match (evaluate(&o, &t), expect.strip_prefix("err ")) {
            (Err(e), Some(want)) => {
                assert_eq!(reason(e), want, "{name}");
                reasons.insert(want);
            }
            (Ok((enabled, major, lim)), None) => {
                let got = format!(
                    "ok enabled={:x} major={major} limits={},{},{}",
                    enabled.to_bits(),
                    lim.max_frame_body,
                    lim.max_streams,
                    lim.initial_event_credits
                );
                assert_eq!(got, expect, "{name}");
                // §3.6 is symmetric for a successful session between two members of this release: the peer reaches
                // the same enabled set and major. A row whose peer carries bits this release does not know is a newer
                // member (§5 staged rollout); swapped, those bits would be our own build defect, so it is not mirrored.
                let known = |s: &Side| s.sup.union(s.req).unregistered().is_empty();
                if known(&o) && known(&t) {
                    let (e2, m2, l2) =
                        evaluate(&t, &o).unwrap_or_else(|e| panic!("{name} swapped: {e:?}"));
                    assert_eq!((e2, m2, l2), (enabled, major, lim), "{name} swapped");
                }
                assert!(enabled.unregistered().is_empty(), "{name}: never enabled");
                ok += 1;
            }
            (got, _) => panic!("{name}: got {got:?}, expected {expect}"),
        }
    }
    assert!(ok >= 10, "{ok} ok rows");
    for r in [
        "ReservedBit",
        "RequiredNotSupported",
        "RequiredFeatureUnknown",
        "PeerLacksRequired",
        "BadVersionRange",
        "NoCommonMajor",
    ] {
        assert!(reasons.contains(r), "no row for {r}");
    }
}
