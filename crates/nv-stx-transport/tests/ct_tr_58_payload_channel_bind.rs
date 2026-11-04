//! CT-TR-58 (SEAM-09 §10, golden-fixture, M0): `PayloadChannelBind` v1 encode/decode against the independent reference
//! vectors `schemas/formats/fixtures/payload-channel-bind.v1/cases.tsv` (written by
//! `tools/fixture-ref/payload_channel_bind.py` from the format table, never from this codec), and the decoded frame
//! feeding the acceptor's ledger `ChannelSet::bind` (§3.13 "Channel set").
#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_transport::local_ipc::bind::{
    BIND_LEN, BindError, HEADER_VERSION_1, PayloadChannelBind,
};
use nv_stx_transport::local_ipc::channels::{BindRefusal, ChannelSet};
use nv_stx_transport::local_ipc::peer::PeerCred;
use nv_stx_types::id::NamespaceId;

const CASES: &str =
    include_str!("../../../schemas/formats/fixtures/payload-channel-bind.v1/cases.tsv");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

fn field<'a>(expect: &'a str, key: &str) -> &'a str {
    expect
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('=')))
        .unwrap_or_else(|| panic!("fixture field {key} missing"))
}

fn reason(e: BindError) -> &'static str {
    match e {
        BindError::Short => "Short",
        BindError::Trailing => "Trailing",
        BindError::BadMagic => "BadMagic",
        BindError::UnknownVersion(_) => "UnknownVersion",
        BindError::BadFrameLen(_) => "BadFrameLen",
        BindError::ReservedNonZero => "ReservedNonZero",
        BindError::NoCommonHeaderVersion(_) => "NoCommonHeaderVersion",
        BindError::ZeroNamespace => "ZeroNamespace",
        BindError::ZeroToken => "ZeroToken",
    }
}

#[test]
fn ct_tr_58_bind_golden() {
    let (mut ok, mut err) = (0, 0);
    let mut reasons = std::collections::BTreeSet::new();
    for line in CASES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 3, "malformed fixture line: {line}");
        let (name, bytes, expect) = (cols[0], hex(cols[1]), cols[2]);
        let got = PayloadChannelBind::decode(&bytes);
        if let Some(e) = expect.strip_prefix("err ") {
            let got = got.expect_err(name);
            assert_eq!(reason(got), e, "{name}");
            reasons.insert(e.to_owned());
            err += 1;
        } else {
            let f = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(
                f.namespace.as_bytes().to_vec(),
                hex(field(expect, "namespace")),
                "{name}"
            );
            assert_eq!(f.token.to_vec(), hex(field(expect, "token")), "{name}");
            assert_eq!(
                f.header_versions.to_string(),
                field(expect, "header_versions"),
                "{name}"
            );
            // Re-encoding reproduces the reference bytes exactly.
            assert_eq!(f.encode().to_vec(), bytes, "{name}: re-encode");
            ok += 1;
        }
    }
    // Non-vacuity: both halves, and every refusal reason, are exercised by the reference's vectors.
    assert!(ok >= 4 && err >= 19, "ok={ok} err={err}");
    assert_eq!(
        reasons.len(),
        9,
        "every BindError reason has a vector: {reasons:?}"
    );
}

const UID: u32 = 1234;

fn peer() -> PeerCred {
    PeerCred {
        pid: 42,
        uid: UID,
        gid: 1234,
    }
}

fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).expect("non-zero")
}

fn frame(namespace: NamespaceId, token: [u8; 32]) -> [u8; BIND_LEN] {
    PayloadChannelBind {
        token,
        namespace,
        header_versions: HEADER_VERSION_1,
    }
    .encode()
}

/// PRESERVE: a frame the dialler encoded for (N, T) decodes, and the acceptor's ledger binds T for N. DENY on the same
/// set: the same frame presented again is refused (single use), and a decoded frame naming another namespace is
/// refused, so a bind frame alone can never select a namespace (INV-TR-28).
#[test]
fn ct_tr_58_bind_feeds_the_channel_set() {
    let (n, m) = (ns(1), ns(2));
    let (t, u) = ([0x11; 32], [0x22; 32]);
    let mut set = ChannelSet::new(n, UID, peer(), 4).expect("valid max");
    set.issue(t, 10_000, 0);
    set.issue(u, 10_000, 0);

    let wire = frame(n, t);
    let f = PayloadChannelBind::decode(&wire).expect("valid frame");
    assert!(set.bind(&f.token, f.namespace, peer(), 1).is_ok());
    assert_eq!(set.open_channels(), 1);

    let again = PayloadChannelBind::decode(&wire).expect("still a valid frame");
    assert_eq!(
        set.bind(&again.token, again.namespace, peer(), 2),
        Err(BindRefusal::UnknownToken)
    );

    let other = PayloadChannelBind::decode(&frame(m, u)).expect("valid frame");
    assert_eq!(
        set.bind(&other.token, other.namespace, peer(), 3),
        Err(BindRefusal::NamespaceMismatch)
    );
    assert_eq!(set.open_channels(), 1, "refusals open nothing");
}

/// The token is a bearer secret: a decoded frame's `Debug` shows the namespace and never the token.
#[test]
fn ct_tr_58_bind_debug_never_prints_the_token() {
    let token = [0xC3; 32];
    let f = PayloadChannelBind::decode(&frame(ns(9), token)).expect("valid frame");
    let s = format!("{f:?}");
    let ns_dbg = format!("{:?}", f.namespace);
    assert!(s.contains(&ns_dbg), "{s}");
    // Whatever the namespace's own form, the rest of the output never carries the token.
    let rest = s.replace(&ns_dbg, "");
    assert!(!rest.contains("195"), "token bytes as decimal: {s}");
    assert!(
        !rest.to_ascii_lowercase().contains("c3c3"),
        "token bytes as hex: {s}"
    );
}
