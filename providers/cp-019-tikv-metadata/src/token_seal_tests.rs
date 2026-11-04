// CP-019's token sealing and opening (SEAM-03 §3.10 "Sealing in code", 0.19). Golden vectors from the independent
// tools/fixture-ref/md_token_envelope.py (schemas/records/md/fixtures/token-envelope/v1/sealed.hex); every DENY is
// paired with the PRESERVE case it differs from by one field.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use nv_stx_types::id::{ClusterId, NamespaceId, NodeId, TenantId};

use core::num::NonZeroU64;

const SEALED: &str =
    include_str!("../../../schemas/records/md/fixtures/token-envelope/v1/sealed.hex");
const NOW: u64 = 1_700_000_000_000;
const EXPIRES: u64 = 1_800_000_000_000;

struct Ring(
    Vec<(u32, RingKeyState, u64, Zeroizing<[u8; 32]>)>,
    Option<u32>,
);

impl TokenRootRing for Ring {
    fn key(&self, key_id: u32) -> Option<RingKey<'_>> {
        self.0
            .iter()
            .find(|(id, ..)| *id == key_id)
            .map(|(_, state, not_after_ms, secret)| RingKey {
                secret,
                state: *state,
                not_after_ms: *not_after_ms,
            })
    }
    fn active(&self) -> Option<u32> {
        self.1
    }
}

fn key1() -> Zeroizing<[u8; 32]> {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    Zeroizing::new(k)
}

fn key2() -> Zeroizing<[u8; 32]> {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = 0x40 + i as u8;
    }
    Zeroizing::new(k)
}

/// Key 1 Active, key 2 VerifyOnly, key 3 Retired; key 1 seals.
fn ring() -> Ring {
    Ring(
        vec![
            (1, RingKeyState::Active, u64::MAX, key1()),
            (2, RingKeyState::VerifyOnly, u64::MAX, key2()),
            (3, RingKeyState::Retired, u64::MAX, key1()),
        ],
        Some(1),
    )
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn cluster() -> AuthorityScope {
    AuthorityScope::Cluster(ClusterId::from_bytes([0xC1; 16]).unwrap())
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x42; 16]).unwrap()
}

fn header(kind: TokenKind, scope: NamespaceScope) -> TokenHeader {
    TokenHeader {
        kind,
        authority: cluster(),
        scope,
        bucket: Some(bucket()),
        scope_generation: 7,
        expires_at_ms: NonZeroU64::new(EXPIRES).unwrap(),
        sealing_key_id: 0, // replaced by the ring's active key
    }
}

fn expect(kind: TokenKind, scope: NamespaceScope) -> Expect {
    Expect {
        kind,
        authority: cluster(),
        scope,
        bucket: Some(bucket()),
        scope_generation: 7,
        now_ms: NOW,
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    name: String,
    key_id: u32,
    nonce: [u8; 12],
    payload: Vec<u8>,
    token: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    SEALED
        .split("\n\n")
        .filter(|b| b.contains("# name:"))
        .map(|b| {
            let mut v = Vector {
                name: String::new(),
                key_id: 0,
                nonce: [0; 12],
                payload: Vec::new(),
                token: Vec::new(),
            };
            let mut tok = String::new();
            for line in b.lines() {
                if let Some(x) = line.strip_prefix("# name: ") {
                    v.name = x.to_string();
                } else if let Some(x) = line.strip_prefix("# key-id: ") {
                    v.key_id = x.parse().unwrap();
                } else if let Some(x) = line.strip_prefix("# nonce: ") {
                    v.nonce = hex(x).try_into().unwrap();
                } else if let Some(x) = line.strip_prefix("# payload: ") {
                    v.payload = if x == "-" { Vec::new() } else { hex(x) };
                } else if !line.starts_with('#') {
                    tok.push_str(line.trim());
                }
            }
            v.token = hex(&tok);
            v
        })
        .collect()
}

fn code(e: &MdError) -> nv_stx_errors::ErrorCode {
    e.code()
}

// Golden: the Rust sealer reproduces the independent reference byte for byte (same nonce), and opens it.
#[test]
fn ct_md_17_sealed_vectors_match_the_independent_reference() {
    let all = vectors();
    assert_eq!(all.len(), 4, "vector set changed");
    for v in all {
        let s = token::split(&v.token).unwrap();
        let h = s.header;
        // the vector's own ring: its key ID is the active one
        let r = Ring(
            vec![(
                v.key_id,
                RingKeyState::Active,
                u64::MAX,
                if v.key_id == 1 { key1() } else { key2() },
            )],
            Some(v.key_id),
        );
        let sealer = TokenSealer::new();
        let t = sealer
            .seal_with_nonce(&r, &h, &v.payload, NOW, v.nonce)
            .unwrap();
        assert_eq!(t, v.token, "{}", v.name);
        let e = Expect {
            kind: h.kind,
            authority: h.authority,
            scope: h.scope,
            bucket: h.bucket,
            scope_generation: h.scope_generation,
            now_ms: NOW,
        };
        assert_eq!(
            sealer.open(&r, &v.token, &e).unwrap().as_slice(),
            v.payload.as_slice(),
            "{}",
            v.name
        );
    }
}

// PRESERVE: seal then open, kinds 1 and 8, up to the 2,048-byte maximum; a VerifyOnly key still opens
#[test]
fn preserve_round_trip_and_verify_only_opens() {
    let s = TokenSealer::new();
    for (kind, n) in [
        (TokenKind::ReadPlan, 64),
        (TokenKind::ListContinuation, 2048),
    ] {
        let payload = vec![0x5A; n];
        let t = s
            .seal(&ring(), &header(kind, ns(0x22)), &payload, NOW)
            .unwrap();
        assert_eq!(
            s.open(&ring(), &t, &expect(kind, ns(0x22)))
                .unwrap()
                .as_slice(),
            payload.as_slice()
        );
    }
    // a token sealed under key 2 while it was Active opens after key 2 became VerifyOnly
    let then = Ring(vec![(2, RingKeyState::Active, u64::MAX, key2())], Some(2));
    let t = s
        .seal(&then, &header(TokenKind::ReadPlan, ns(0x22)), b"p", NOW)
        .unwrap();
    assert_eq!(
        s.open(&ring(), &t, &expect(TokenKind::ReadPlan, ns(0x22)))
            .unwrap()
            .as_slice(),
        b"p"
    );
}

// DENY: every scope, kind, time and integrity mismatch is the one uniform MD_TOKEN_INVALID
#[test]
fn deny_every_mismatch_is_one_uniform_refusal() {
    let s = TokenSealer::new();
    let t = s
        .seal(
            &ring(),
            &header(TokenKind::ReadPlan, ns(0x22)),
            b"plan",
            NOW,
        )
        .unwrap();
    let ok = expect(TokenKind::ReadPlan, ns(0x22));
    // PRESERVE pair
    assert!(s.open(&ring(), &t, &ok).is_ok());
    let other_tenant = NamespaceScope {
        tenant: TenantId::from_bytes([0x12; 16]).unwrap(),
        namespace: ns(0x22).namespace,
    };
    let cases: Vec<(&str, Expect)> = vec![
        (
            "other namespace",
            Expect {
                scope: ns(0x23),
                ..ok
            },
        ),
        (
            "other tenant",
            Expect {
                scope: other_tenant,
                ..ok
            },
        ),
        (
            "other bucket",
            Expect {
                bucket: Some(BucketId::from_bytes([0x43; 16]).unwrap()),
                ..ok
            },
        ),
        ("no bucket expected", Expect { bucket: None, ..ok }),
        (
            "other kind",
            Expect {
                kind: TokenKind::ListContinuation,
                ..ok
            },
        ),
        (
            "other authority",
            Expect {
                authority: AuthorityScope::Node(NodeId::from_bytes([0xC1; 16]).unwrap()),
                ..ok
            },
        ),
        (
            "expired",
            Expect {
                now_ms: EXPIRES,
                ..ok
            },
        ),
        (
            "stale scope generation",
            Expect {
                scope_generation: 8,
                ..ok
            },
        ),
    ];
    for (why, e) in cases {
        assert_eq!(
            code(&s.open(&ring(), &t, &e).unwrap_err()),
            md::MD_TOKEN_INVALID,
            "{why}"
        );
    }
    // integrity: a flipped byte in the header, the ciphertext, the nonce or the tag. Bytes 80 (`expires_at_ms`, a later
    // expiry still in the future) and 88 (`sealing_key_id` 1 -> 0) are covered by no explicit field check, only by the
    // header being the associated data
    for at in [
        10usize,
        30,
        50,
        70,
        80,
        88,
        90,
        HEADER_LEN + 1,
        t.len() - 20,
        t.len() - 1,
    ] {
        let mut x = t.clone();
        x[at] ^= 0x01;
        assert_eq!(
            code(&s.open(&ring(), &x, &ok).unwrap_err()),
            md::MD_TOKEN_INVALID,
            "byte {at}"
        );
    }
    // a token sealed under key 3 (now Retired) or under a key the ring does not know
    for id in [3u32, 9] {
        let then = Ring(vec![(id, RingKeyState::Active, u64::MAX, key1())], Some(id));
        let x = s
            .seal(&then, &header(TokenKind::ReadPlan, ns(0x22)), b"plan", NOW)
            .unwrap();
        assert_eq!(
            code(&s.open(&ring(), &x, &ok).unwrap_err()),
            md::MD_TOKEN_INVALID,
            "key {id}"
        );
    }
    // the same bytes presented in another namespace: the refusal is identical to the tenant case (no disclosure)
    let a = s
        .open(
            &ring(),
            &t,
            &Expect {
                scope: ns(0x23),
                ..ok
            },
        )
        .unwrap_err();
    let b = s
        .open(
            &ring(),
            &t,
            &Expect {
                scope: other_tenant,
                ..ok
            },
        )
        .unwrap_err();
    assert_eq!(format!("{a}"), format!("{b}"));
}

// DENY: a namespace's token never opens under another namespace even when every header field is rewritten to match,
// because the key is per namespace (the AEAD fails)
#[test]
fn deny_a_rewritten_header_fails_the_per_namespace_key() {
    let s = TokenSealer::new();
    let t = s
        .seal(
            &ring(),
            &header(TokenKind::ReadPlan, ns(0x22)),
            b"plan",
            NOW,
        )
        .unwrap();
    let mut x = t.clone();
    x[37..53].copy_from_slice(&[0x23; 16]);
    assert_eq!(
        code(
            &s.open(&ring(), &x, &expect(TokenKind::ReadPlan, ns(0x23)))
                .unwrap_err()
        ),
        md::MD_TOKEN_INVALID
    );
}

// Seal refusals are ERR_INTERNAL, never MD_TOKEN_INVALID (the client sent no token); paired with the PRESERVE seal
#[test]
fn seal_refusals_are_internal_errors() {
    let s = TokenSealer::new();
    let h = header(TokenKind::ReadPlan, ns(0x22));
    assert!(s.seal(&ring(), &h, b"p", NOW).is_ok());
    let refusals: Vec<(&str, Ring, usize)> = vec![
        (
            "no active key",
            Ring(vec![(1, RingKeyState::Active, u64::MAX, key1())], None),
            1,
        ),
        (
            "active key unknown",
            Ring(vec![(1, RingKeyState::Active, u64::MAX, key1())], Some(5)),
            1,
        ),
        (
            "active key VerifyOnly",
            Ring(
                vec![(1, RingKeyState::VerifyOnly, u64::MAX, key1())],
                Some(1),
            ),
            1,
        ),
        (
            "active key Retired",
            Ring(vec![(1, RingKeyState::Retired, u64::MAX, key1())], Some(1)),
            1,
        ),
        (
            "active key past not_after",
            Ring(vec![(1, RingKeyState::Active, NOW, key1())], Some(1)),
            1,
        ),
        ("payload above 2,048 bytes", ring(), 2049),
    ];
    for (why, r, n) in refusals {
        let e = s.seal(&r, &h, &vec![0; n], NOW).unwrap_err();
        assert_eq!(code(&e), err::ERR_INTERNAL, "{why}");
        assert_ne!(code(&e), md::MD_TOKEN_INVALID, "{why}");
    }
    // the kinds CP-019 does not issue (2-5 have their own rings, SEAM-02 OD-DM-08 (d)) are never sealed with this ring,
    // and never opened with it either; PRESERVE pair: kinds 1, 6, 7 and 8 seal
    for kind in [
        TokenKind::ObjectReference,
        TokenKind::WriterLock,
        TokenKind::RestoreHandle,
        TokenKind::ManagementCursor,
    ] {
        let e = s
            .seal(&ring(), &header(kind, ns(0x22)), b"p", NOW)
            .unwrap_err();
        assert_eq!(code(&e), err::ERR_INTERNAL, "{kind:?}");
        let t = s.seal(&ring(), &h, b"p", NOW).unwrap();
        let e = s.open(
            &ring(),
            &t,
            &Expect {
                kind,
                ..expect(TokenKind::ReadPlan, ns(0x22))
            },
        );
        assert_eq!(code(&e.unwrap_err()), md::MD_TOKEN_INVALID, "{kind:?}");
    }
    for kind in [
        TokenKind::ListContinuation,
        TokenKind::SearchCursor,
        TokenKind::CatalogSnapshotCursor,
        TokenKind::ReadPlan,
    ] {
        assert!(
            s.seal(&ring(), &header(kind, ns(0x22)), b"p", NOW).is_ok(),
            "{kind:?}"
        );
    }
}

/// A test-only subscriber recording every ERROR event's fields.
#[derive(Default)]
struct ErrorLog(Mutex<Vec<String>>);

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn core::fmt::Debug) {
        self.0.push_str(&format!("{}={v:?};", f.name()));
    }
}

impl tracing::Subscriber for ErrorLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        if *e.metadata().level() == tracing::Level::ERROR {
            let mut f = Fields(String::new());
            e.record(&mut f);
            self.0.lock().unwrap().push(f.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

// The seal counter alarms once per derived key at its threshold, and another namespace's key counts on its own
#[test]
fn the_seal_counter_alarms_once_per_derived_key() {
    let log = std::sync::Arc::new(ErrorLog::default());
    let s = TokenSealer::with_alarm_at(3);
    tracing::subscriber::with_default(std::sync::Arc::clone(&log), || {
        // tracing caches callsite interest globally: rebuild it under this subscriber (parallel tests)
        tracing::callsite::rebuild_interest_cache();
        let a = header(TokenKind::ReadPlan, ns(0x22));
        let b = header(TokenKind::ReadPlan, ns(0x23));
        for _ in 0..2 {
            s.seal(&ring(), &a, b"p", NOW).unwrap();
        }
        s.seal(&ring(), &b, b"p", NOW).unwrap();
        s.seal(&ring(), &a, b"p", NOW).unwrap(); // the third under namespace 0x22's key: the alarm
        s.seal(&ring(), &a, b"p", NOW).unwrap(); // the fourth: no second alarm
    });
    let lines = log.0.lock().unwrap();
    let alarms: Vec<_> = lines.iter().filter(|l| l.contains("seals=")).collect();
    assert_eq!(alarms.len(), 1, "{lines:?}");
    assert!(alarms[0].contains("seals=3"), "{alarms:?}");
    // the key bytes never reach the log
    assert!(!alarms[0].contains("secret"), "{alarms:?}");
}

// A kind-8 read plan is always bucket-bound (SEAM-03 §3.16). The sealer never issues one without a bucket (an internal
// error), and a bucketless kind-8 token, correctly sealed by hand, is refused on open even when the caller expects no
// bucket; PRESERVE pairs: a bucketless kind-1 token seals and opens, and a kind-8 token with its bucket opens
#[test]
fn a_read_plan_token_is_always_bucket_bound() {
    let s = TokenSealer::new();
    let bucketless = |kind| TokenHeader {
        bucket: None,
        ..header(kind, ns(0x22))
    };
    let e = s
        .seal(&ring(), &bucketless(TokenKind::ReadPlan), b"p", NOW)
        .unwrap_err();
    assert_eq!(code(&e), err::ERR_INTERNAL);
    // the same AEAD and derivation the sealer uses, applied by hand to a header the sealer refuses
    let h = TokenHeader {
        sealing_key_id: 1,
        ..bucketless(TokenKind::ReadPlan)
    };
    let aad = h.encode(4).unwrap();
    let key = namespace_key(&key1(), &h.scope).unwrap();
    let mut body = b"plan".to_vec();
    let nonce = [7u8; NONCE_LEN];
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut body,
        )
        .unwrap();
    let mut forged = aad.to_vec();
    forged.extend_from_slice(&body);
    forged.extend_from_slice(&nonce);
    forged.extend_from_slice(tag.as_ref());
    let no_bucket = Expect {
        bucket: None,
        ..expect(TokenKind::ReadPlan, ns(0x22))
    };
    assert_eq!(
        code(&s.open(&ring(), &forged, &no_bucket).unwrap_err()),
        md::MD_TOKEN_INVALID
    );
    // PRESERVE pairs
    let t = s
        .seal(
            &ring(),
            &bucketless(TokenKind::ListContinuation),
            b"list",
            NOW,
        )
        .unwrap();
    let e = Expect {
        bucket: None,
        ..expect(TokenKind::ListContinuation, ns(0x22))
    };
    assert_eq!(s.open(&ring(), &t, &e).unwrap().as_slice(), b"list");
    let t = s
        .seal(
            &ring(),
            &header(TokenKind::ReadPlan, ns(0x22)),
            b"plan",
            NOW,
        )
        .unwrap();
    assert!(
        s.open(&ring(), &t, &expect(TokenKind::ReadPlan, ns(0x22)))
            .is_ok()
    );
}

/// Lane nv-stx's A1 on #565: the count map stays bounded. Past `PRUNE_AT` entries, a new derived key drops the counts
/// of keys that can no longer seal (out of the ring, or Retired), and keeps every key that still can.
#[test]
fn a1_the_count_map_drops_keys_that_can_no_longer_seal_and_keeps_live_ones() {
    let sc = |i: usize| {
        let mut b = [1u8; 16];
        b[..8].copy_from_slice(&(i as u64).to_be_bytes());
        NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes(b).unwrap(),
        }
    };
    let s = TokenSealer::new();
    let r1 = Ring(vec![(1, RingKeyState::Active, u64::MAX, key1())], Some(1));
    for i in 0..PRUNE_AT {
        s.seal(&r1, &header(TokenKind::ListContinuation, sc(i)), b"p", NOW)
            .unwrap();
    }
    assert_eq!(s.counted_keys(), PRUNE_AT);
    // PRESERVE: after a rotation key 1 is VerifyOnly, still in the ring, so its counts survive the prune
    let r2 = Ring(
        vec![
            (1, RingKeyState::VerifyOnly, u64::MAX, key1()),
            (2, RingKeyState::Active, u64::MAX, key2()),
        ],
        Some(2),
    );
    s.seal(&r2, &header(TokenKind::ListContinuation, sc(0)), b"p", NOW)
        .unwrap();
    assert_eq!(s.counted_keys(), PRUNE_AT + 1);
    // DENY: once key 1 has left the ring, the next new derived key prunes its counts
    let r3 = Ring(vec![(2, RingKeyState::Active, u64::MAX, key2())], Some(2));
    s.seal(&r3, &header(TokenKind::ListContinuation, sc(1)), b"p", NOW)
        .unwrap();
    assert_eq!(s.counted_keys(), 2, "only key 2's two derived keys remain");
    // a seal under an already-counted key never prunes (the GET path's common case costs no scan)
    s.seal(&r3, &header(TokenKind::ListContinuation, sc(1)), b"p", NOW)
        .unwrap();
    assert_eq!(s.counted_keys(), 2);
}

/// The prune's other condition: a key still listed in the ring but `Retired` can no longer seal (or open), so its
/// counts go like those of a key that left the ring; a `VerifyOnly` key's counts stay.
#[test]
fn a1_a_retired_key_still_in_the_ring_is_pruned() {
    let sc = |i: usize| {
        let mut b = [1u8; 16];
        b[..8].copy_from_slice(&(i as u64).to_be_bytes());
        NamespaceScope {
            tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
            namespace: NamespaceId::from_bytes(b).unwrap(),
        }
    };
    let s = TokenSealer::new();
    let r1 = Ring(vec![(1, RingKeyState::Active, u64::MAX, key1())], Some(1));
    for i in 0..PRUNE_AT {
        s.seal(&r1, &header(TokenKind::ListContinuation, sc(i)), b"p", NOW)
            .unwrap();
    }
    assert_eq!(s.counted_keys(), PRUNE_AT);
    // PRESERVE pair: key 1 VerifyOnly beside an Active key 2, so a new derived key keeps key 1's counts
    let verify_only = Ring(
        vec![
            (1, RingKeyState::VerifyOnly, u64::MAX, key1()),
            (2, RingKeyState::Active, u64::MAX, key2()),
        ],
        Some(2),
    );
    s.seal(
        &verify_only,
        &header(TokenKind::ListContinuation, sc(0)),
        b"p",
        NOW,
    )
    .unwrap();
    assert_eq!(s.counted_keys(), PRUNE_AT + 1);
    // DENY: key 1 is still in the ring but Retired; the next new derived key drops its counts
    let retired = Ring(
        vec![
            (1, RingKeyState::Retired, u64::MAX, key1()),
            (2, RingKeyState::Active, u64::MAX, key2()),
        ],
        Some(2),
    );
    assert!(retired.key(1).is_some(), "key 1 is still listed");
    s.seal(
        &retired,
        &header(TokenKind::ListContinuation, sc(1)),
        b"p",
        NOW,
    )
    .unwrap();
    assert_eq!(s.counted_keys(), 2, "only key 2's two derived keys remain");
}
