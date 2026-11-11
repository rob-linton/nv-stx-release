//! SEAM-25 §3.8/§3.9/§3.21 evidence identity: `metering-evidence.v1.proto` equals the seam's own protobuf blocks
//! (each parsed independently); [`nv_stx_billing::evidence`] encodes the golden samples to the bytes the independent
//! Python reference (`tools/fixture-ref/bil_evidence.py`, which lays proto3 wire bytes from the `.proto` file) wrote,
//! and decodes them back; and the file's refusals.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_billing::evidence::{
    AttributionTransfer, Body, BucketLevels, CounterCheckpoint, EvidenceError, LevelDelta,
    LifecycleDelta, MAX_EVIDENCE_BYTES, MeteringBoundary, MeteringEvidence, ReconcileDelta,
    SeriesDelta, decode, encode,
};

const PROTO: &str = include_str!("../../../schemas/records/bil/metering-evidence.v1.proto");
const SEAM: &str = include_str!("../../../PLANS/architecture/seams/SEAM-25-billing-metering.md");
const GOLDEN: &str = include_str!("../../../schemas/records/bil/fixtures/evidence/v1-golden.txt");

/// message -> field name -> (type, number, repeated)
type Schema = BTreeMap<String, BTreeMap<String, (String, u32, bool)>>;

fn parse(text: &str) -> Schema {
    let stripped: String = text
        .lines()
        .map(|l| l.split("//").next().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let spaced = stripped
        .replace('{', " { ")
        .replace('}', " } ")
        .replace(';', " ; ")
        .replace('=', " = ");
    let t: Vec<&str> = spaced.split_whitespace().collect();
    let mut out = Schema::new();
    let mut stack: Vec<Option<String>> = Vec::new();
    let mut i = 0;
    while i < t.len() {
        let cur = || {
            stack
                .iter()
                .rev()
                .flatten()
                .next()
                .cloned()
                .expect("a field outside a message")
        };
        match t[i] {
            "message" => {
                stack.push(Some(t[i + 1].to_owned()));
                out.entry(t[i + 1].to_owned()).or_default();
                i += 3;
            }
            "oneof" => {
                stack.push(None);
                i += 3;
            }
            "}" => {
                stack.pop();
                i += 1;
            }
            "repeated" if !stack.is_empty() => {
                let m = cur();
                out.get_mut(&m).unwrap().insert(
                    t[i + 2].to_owned(),
                    (t[i + 1].to_owned(), t[i + 4].parse().unwrap(), true),
                );
                i += 6;
            }
            ty if !stack.is_empty() && t.get(i + 2) == Some(&"=") => {
                let m = cur();
                out.get_mut(&m).unwrap().insert(
                    t[i + 1].to_owned(),
                    (ty.to_owned(), t[i + 3].parse().unwrap(), false),
                );
                i += 5;
            }
            _ => i += 1,
        }
    }
    out
}

#[test]
fn the_schema_file_equals_the_seam_blocks() {
    let file = parse(PROTO);
    assert_eq!(file.len(), 9, "{:?}", file.keys());
    let blocks: String = SEAM
        .split("```protobuf")
        .skip(1)
        .map(|b| b.split("```").next().unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    let seam = parse(&blocks);
    for (name, fields) in &file {
        assert_eq!(seam.get(name), Some(fields), "message {name}");
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn ld(m: u32, d: i64) -> LevelDelta {
    LevelDelta {
        meter_ordinal: m,
        delta: d,
    }
}

const B: [u8; 16] = [0xB1; 16];
const O: [u8; 16] = [0x01; 16];
const A: [u8; 16] = [0xAC; 16];
const P: [u8; 16] = [0x9D; 16];
const R: [u8; 16] = [0x8E; 16];
const X: [u8; 16] = [0x7C; 16];

fn ev(body: Body) -> MeteringEvidence {
    MeteringEvidence {
        schema_version: 1,
        body: Some(body),
    }
}

fn counter() -> CounterCheckpoint {
    CounterCheckpoint {
        producer_id: P.to_vec(),
        producer_kind: 1,
        producer_index: 3,
        boot_epoch: (7 << 32) | 0xDEAD_BEEF,
        seq: 42,
        interval_start_ms: 1_790_812_800_000,
        interval_end_ms: 1_790_812_860_000,
        monotonic_elapsed_ms: 60_000,
        time_quality: 1,
        r#final: true,
        part: 0,
        parts: 1,
        topology_generation: 9,
        series: vec![
            SeriesDelta {
                bucket_id: B.to_vec(),
                principal_id: A.to_vec(),
                principal_kind: 1,
                binding_id: Vec::new(),
                binding_generation: 0,
                meter_ordinal: 0x10,
                delta: 1234,
                cumulative: 5678,
            },
            SeriesDelta {
                bucket_id: B.to_vec(),
                principal_id: Vec::new(),
                principal_kind: 2,
                binding_id: X.to_vec(),
                binding_generation: 3,
                meter_ordinal: 0x20,
                delta: 1 << 40,
                cumulative: (1 << 40) + 1,
            },
        ],
    }
}

fn samples() -> Vec<(&'static str, MeteringEvidence)> {
    vec![
        (
            "lifecycle-put",
            ev(Body::Lifecycle(LifecycleDelta {
                bucket_id: B.to_vec(),
                owner_principal: O.to_vec(),
                actor_principal: A.to_vec(),
                transition: 1,
                deltas: vec![ld(1, 5_000_000), ld(3, 1)],
                effective_ms: 1_790_812_800_123,
                time_quality: 1,
                commit_ref: (0..16).collect(),
            })),
        ),
        (
            "lifecycle-delete-anonymous",
            ev(Body::Lifecycle(LifecycleDelta {
                bucket_id: B.to_vec(),
                owner_principal: O.to_vec(),
                actor_principal: Vec::new(),
                transition: 4,
                deltas: vec![ld(1, -5_000_000), ld(3, -1)],
                effective_ms: 1_790_812_900_000,
                time_quality: 2,
                commit_ref: Vec::new(),
            })),
        ),
        ("counter", ev(Body::Counter(counter()))),
        (
            "transfer",
            ev(Body::Transfer(AttributionTransfer {
                bucket_id: B.to_vec(),
                from_owner: O.to_vec(),
                to_owner: A.to_vec(),
                effective_ms: 1_790_816_400_000,
                time_quality: 1,
                levels: vec![ld(1, 9_000_000_000), ld(2, 0)],
                transfer_operation: X.to_vec(),
            })),
        ),
        (
            "boundary-enabled",
            ev(Body::Boundary(MeteringBoundary {
                kind: 1,
                effective_ms: 1_790_812_800_000,
                time_quality: 1,
                config_generation: 12,
                restore_id: Vec::new(),
                levels: Vec::new(),
            })),
        ),
        (
            "boundary-restored",
            ev(Body::Boundary(MeteringBoundary {
                kind: 4,
                effective_ms: 1_790_820_000_000,
                time_quality: 1,
                config_generation: 0,
                restore_id: R.to_vec(),
                levels: vec![BucketLevels {
                    bucket_id: B.to_vec(),
                    owner_principal: O.to_vec(),
                    levels: vec![ld(1, 77)],
                }],
            })),
        ),
        (
            "reconcile",
            ev(Body::Reconcile(ReconcileDelta {
                bucket_id: B.to_vec(),
                owner_principal: O.to_vec(),
                reconciliation_id: R.to_vec(),
                reconciliation_generation: 5,
                effective_ms: 1_790_823_600_000,
                time_quality: 1,
                drift: vec![ld(1, -4096), ld(2, 512)],
            })),
        ),
    ]
}

#[test]
fn the_samples_match_the_reference_bytes_both_ways() {
    let golden: BTreeMap<&str, Vec<u8>> = GOLDEN
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f[0], "case");
            (f[1], hex(f[2]))
        })
        .collect();
    let ours = samples();
    assert_eq!(golden.len(), ours.len());
    for (name, e) in ours {
        let want = &golden[name];
        assert_eq!(&encode(&e).unwrap(), want, "{name}");
        assert_eq!(decode(want).unwrap(), e, "{name}");
    }
}

#[test]
fn refusals() {
    let ok = encode(&samples()[0].1).unwrap();
    let unsupported = |b: &[u8]| matches!(decode(b), Err(EvidenceError::Unsupported(_)));
    // an unknown schema_version, no body, an unknown (later) body member: the cursor stops
    assert!(unsupported(&[0x08, 0x02, 0x12, 0x00]));
    assert!(unsupported(&[0x08, 0x01]));
    assert!(unsupported(&[0x08, 0x01, 0x3A, 0x00]));
    // a v2 whose field 2 is no longer a message: not v1 wire, still Unsupported (schema_version read first)
    let v2 = [0x08, 0x02, 0x10, 0x05];
    assert!(<MeteringEvidence as prost::Message>::decode(&v2[..]).is_err());
    assert!(unsupported(&v2));
    // a top level that is not protobuf at all
    assert_eq!(decode(&[0x08]).unwrap_err().code(), "BIL_EVIDENCE_REJECTED");
    assert_eq!(
        decode(&[0x08, 0x01]).unwrap_err().code(),
        "BIL_EVIDENCE_UNSUPPORTED"
    );
    // an unknown field inside v1 is additive (§5): ignored
    let mut extra = ok.clone();
    extra.extend_from_slice(&[0xF8, 0x06, 0x01]); // field 111, varint 1
    assert_eq!(decode(&extra).unwrap(), samples()[0].1);
    // undecodable and oversized bytes
    assert_eq!(
        decode(&ok[..ok.len() - 1]).unwrap_err().code(),
        "BIL_EVIDENCE_REJECTED"
    );
    assert_eq!(
        decode(&vec![0; MAX_EVIDENCE_BYTES + 1]).unwrap_err().code(),
        "BIL_EVIDENCE_REJECTED"
    );
    // the file's bounds, refused by encode and decode alike
    let rejected = |e: MeteringEvidence| {
        assert!(
            matches!(encode(&e), Err(EvidenceError::Rejected(_))),
            "{e:?}"
        );
        let bytes = prost::Message::encode_to_vec(&e);
        assert!(
            matches!(decode(&bytes), Err(EvidenceError::Rejected(_))),
            "{e:?}"
        );
    };
    let with = |f: &dyn Fn(&mut CounterCheckpoint)| {
        let mut c = counter();
        f(&mut c);
        ev(Body::Counter(c))
    };
    rejected(with(&|c| c.producer_kind = 3));
    rejected(with(&|c| c.producer_index = 0x1_0000));
    rejected(with(&|c| c.boot_epoch = 0));
    rejected(with(&|c| c.seq = 0));
    rejected(with(&|c| c.parts = 0));
    rejected(with(&|c| c.part = 1));
    rejected(with(&|c| {
        c.parts = 53;
        c.part = 0;
    }));
    rejected(with(&|c| c.series = vec![c.series[0].clone(); 161]));
    rejected(with(&|c| c.producer_id.pop().map(drop).unwrap()));
    rejected(with(&|c| c.series[1].binding_id = vec![1; 15]));
    let lifecycle = |f: &dyn Fn(&mut LifecycleDelta)| {
        let Body::Lifecycle(mut l) = samples()[0].1.body.clone().unwrap() else {
            panic!()
        };
        f(&mut l);
        ev(Body::Lifecycle(l))
    };
    rejected(lifecycle(&|l| l.deltas = vec![ld(1, 1); 5]));
    rejected(lifecycle(&|l| l.bucket_id.clear()));
    rejected(lifecycle(&|l| l.actor_principal = vec![1; 17]));
    // owner review of #983: meters outside the catalogue stop the cursor; each body carries only its kind of meter
    let unsupported_ev = |e: MeteringEvidence| {
        assert!(
            matches!(encode(&e), Err(EvidenceError::Unsupported(_))),
            "{e:?}"
        );
        let bytes = prost::Message::encode_to_vec(&e);
        assert_eq!(
            decode(&bytes).unwrap_err().code(),
            "BIL_EVIDENCE_UNSUPPORTED"
        );
    };
    unsupported_ev(lifecycle(&|l| l.deltas = vec![ld(0x7777, 1)]));
    unsupported_ev(lifecycle(&|l| l.deltas = vec![ld(0x1_0001, 1)]));
    unsupported_ev(with(&|c| c.series[0].meter_ordinal = 0x7777));
    rejected(lifecycle(&|l| l.transition = 0));
    rejected(lifecycle(&|l| l.deltas = vec![ld(0x10, 1)]));
    rejected(with(&|c| c.series[0].meter_ordinal = 0x0001));
    let transfer = |f: &dyn Fn(&mut AttributionTransfer)| {
        let Body::Transfer(mut t) = samples()[3].1.body.clone().unwrap() else {
            panic!()
        };
        f(&mut t);
        ev(Body::Transfer(t))
    };
    rejected(transfer(&|t| t.levels = vec![ld(3, 1)]));
    rejected(transfer(&|t| t.levels = vec![ld(1, -1)]));
    assert!(encode(&transfer(&|t| t.levels = vec![ld(1, 0), ld(2, 7)])).is_ok());
    let Body::Boundary(mut restored) = samples()[5].1.body.clone().unwrap() else {
        panic!()
    };
    restored.levels[0].levels = vec![ld(3, 5)];
    rejected(ev(Body::Boundary(restored)));
    let reconcile = |d: Vec<LevelDelta>| {
        let Body::Reconcile(mut r) = samples()[6].1.body.clone().unwrap() else {
            panic!()
        };
        r.drift = d;
        ev(Body::Reconcile(r))
    };
    rejected(reconcile(vec![ld(3, 1)]));
    rejected(reconcile(vec![ld(0x10, 1)]));
    assert!(encode(&reconcile(vec![ld(1, -9), ld(2, 9)])).is_ok());
    let Body::Boundary(mut b) = samples()[4].1.body.clone().unwrap() else {
        panic!()
    };
    b.restore_id = R.to_vec();
    rejected(ev(Body::Boundary(b.clone())));
    b.restore_id.clear();
    b.kind = 4;
    rejected(ev(Body::Boundary(b.clone())));
    b.kind = 5;
    assert!(matches!(
        encode(&ev(Body::Boundary(b))),
        Err(EvidenceError::Unsupported(_))
    ));
    // the largest checkpoint part (160 series of the widest form) fits the 16 KiB limit
    let widest = with(&|c| {
        c.series = vec![
            SeriesDelta {
                bucket_id: B.to_vec(),
                principal_id: A.to_vec(),
                principal_kind: u32::MAX,
                binding_id: X.to_vec(),
                binding_generation: u64::MAX,
                meter_ordinal: 0x20,
                delta: u64::MAX,
                cumulative: u64::MAX,
            };
            160
        ];
    });
    assert!(encode(&widest).unwrap().len() <= MAX_EVIDENCE_BYTES);
}

/// CT-BIL-06 (SEAM-25 owner ruling STOP-1, nv-stx3, 9 November 2026): every body's `time_quality` is a SEAM-06 code.
/// DENY: 0 (no quality, never read as Qualified), 4 and `u32::MAX` are `BIL_EVIDENCE_REJECTED` by encode and decode
/// alike, in every body that carries one. ALLOW: 1 (Qualified), 2 (Unqualified) and 3 (test clock) encode and decode.
#[test]
fn ct_bil_06_time_quality_must_be_a_seam_06_code() {
    fn set(e: &MeteringEvidence, tq: u32) -> MeteringEvidence {
        let mut e = e.clone();
        match e.body.as_mut().unwrap() {
            Body::Lifecycle(l) => l.time_quality = tq,
            Body::Counter(c) => c.time_quality = tq,
            Body::Transfer(t) => t.time_quality = tq,
            Body::Boundary(b) => b.time_quality = tq,
            Body::Reconcile(r) => r.time_quality = tq,
        }
        e
    }
    let samples = samples();
    assert_eq!(samples.len(), 7, "every body kind is covered");
    for (name, sample) in &samples {
        for bad in [0, 4, u32::MAX] {
            let e = set(sample, bad);
            assert_eq!(
                encode(&e).unwrap_err().code(),
                "BIL_EVIDENCE_REJECTED",
                "{name} {bad}"
            );
            let bytes = prost::Message::encode_to_vec(&e);
            assert_eq!(
                decode(&bytes).unwrap_err().code(),
                "BIL_EVIDENCE_REJECTED",
                "{name} {bad}"
            );
        }
        for good in 1..=3 {
            let e = set(sample, good);
            let bytes = encode(&e).unwrap_or_else(|x| panic!("{name} {good}: {x:?}"));
            assert_eq!(decode(&bytes).unwrap(), e, "{name} {good}");
        }
    }
}
