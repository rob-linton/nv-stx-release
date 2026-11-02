//! CP-012's caller-buffer calls (D36: no copy and no per-stripe output allocation on the provider path; SEAM-16
//! INV-EXT-41). The oracle is the independent vectors of `tools/fixture-ref/cp012_ref.py`: `encode_into` writes the
//! vector parity into the caller's buffers, `reconstruct_into` rebuilds the vector data, and a healthy read reports
//! `DataPresent` without touching the caller's buffers (sentinel bytes survive).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_012_ec::{EcError, EngineChoice, Field, ParityMatrix, Reconstruction, select_engine};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");
const SENTINEL: u8 = 0xA5;

struct Vector {
    case: String,
    k: u8,
    m: u8,
    coefficients: Vec<u8>,
    data: Vec<Vec<u8>>,
    parity: Vec<Vec<u8>>,
    singular: bool,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    for block in VECTORS.split("\n\n") {
        let fields: Vec<(&str, &str)> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split_once(" = ").unwrap())
            .collect();
        if fields.is_empty() {
            continue;
        }
        let get = |k: &str| fields.iter().find(|(n, _)| *n == k).map(|f| f.1);
        let list = |k: &str| get(k).unwrap().split(',').map(unhex).collect::<Vec<_>>();
        out.push(Vector {
            case: get("case").unwrap().to_owned(),
            k: get("k").unwrap().parse().unwrap(),
            m: get("m").unwrap().parse().unwrap(),
            coefficients: list("coefficients").concat(),
            data: list("data"),
            parity: list("parity"),
            singular: get("singular_erasures").is_some(),
        });
    }
    assert_eq!(out.len(), 8, "harness: the vector file is present");
    out
}

fn matrix(v: &Vector) -> ParityMatrix {
    ParityMatrix::new(Field::Gf256Poly11D, v.k, v.m, v.coefficients.clone()).unwrap()
}

fn sentinels(n: usize, len: usize) -> Vec<Vec<u8>> {
    vec![vec![SENTINEL; len]; n]
}

#[test]
fn encode_into_writes_the_vector_parity_into_the_callers_buffers() {
    let engine = select_engine(EngineChoice::Software).unwrap();
    for v in vectors() {
        let data: Vec<&[u8]> = v.data.iter().map(Vec::as_slice).collect();
        let mut parity = sentinels(v.parity.len(), v.data[0].len());
        let mut out: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
        engine.encode_into(&matrix(&v), &data, &mut out).unwrap();
        assert_eq!(parity, v.parity, "{}", v.case);
    }
}

#[test]
fn reconstruct_into_rebuilds_every_single_and_double_loss_of_data() {
    let engine = select_engine(EngineChoice::Software).unwrap();
    let mut rebuilt = 0usize;
    for v in vectors().iter().filter(|v| !v.singular) {
        let n = v.data.len() + v.parity.len();
        let all: Vec<&[u8]> = v.data.iter().chain(&v.parity).map(Vec::as_slice).collect();
        let losses: Vec<Vec<usize>> = (0..n)
            .map(|i| vec![i])
            .chain((0..n).flat_map(|i| (i + 1..n).map(move |j| vec![i, j])))
            .filter(|l| l.len() <= usize::from(v.m) && l.iter().any(|i| *i < v.data.len()))
            .collect();
        for lost in losses {
            let frags: Vec<Option<&[u8]>> = all
                .iter()
                .enumerate()
                .map(|(i, f)| (!lost.contains(&i)).then_some(*f))
                .collect();
            let mut data = sentinels(v.data.len(), v.data[0].len());
            let mut out: Vec<&mut [u8]> = data.iter_mut().map(Vec::as_mut_slice).collect();
            let r = engine
                .reconstruct_into(&matrix(v), &frags, &mut out)
                .unwrap();
            assert_eq!(r, Reconstruction::Rebuilt, "{} {lost:?}", v.case);
            assert_eq!(data, v.data, "{} {lost:?}", v.case);
            rebuilt += 1;
        }
    }
    assert!(rebuilt > 100, "harness: only {rebuilt} patterns rebuilt");
}

#[test]
fn a_healthy_read_reports_data_present_and_touches_no_buffer() {
    let engine = select_engine(EngineChoice::Software).unwrap();
    for v in vectors() {
        let mut frags: Vec<Option<&[u8]>> = v
            .data
            .iter()
            .chain(&v.parity)
            .map(|f| Some(f.as_slice()))
            .collect();
        // a missing parity fragment does not make the read degraded
        frags[v.data.len()] = None;
        let mut data = sentinels(v.data.len(), v.data[0].len());
        let mut out: Vec<&mut [u8]> = data.iter_mut().map(Vec::as_mut_slice).collect();
        let r = engine
            .reconstruct_into(&matrix(&v), &frags, &mut out)
            .unwrap();
        assert_eq!(r, Reconstruction::DataPresent, "{}", v.case);
        assert!(
            data.iter().flatten().all(|b| *b == SENTINEL),
            "{}: out was written",
            v.case
        );
    }
}

#[test]
fn wrong_output_buffers_are_refused_before_any_write() {
    let engine = select_engine(EngineChoice::Software).unwrap();
    let v = &vectors()[0];
    let data: Vec<&[u8]> = v.data.iter().map(Vec::as_slice).collect();
    let len = v.data[0].len();
    // one parity buffer too few, and one a byte short: refused, nothing written
    let mut few = sentinels(v.parity.len() - 1, len);
    let mut out: Vec<&mut [u8]> = few.iter_mut().map(Vec::as_mut_slice).collect();
    assert_eq!(
        engine.encode_into(&matrix(v), &data, &mut out),
        Err(EcError::FragmentCount)
    );
    let mut short = sentinels(v.parity.len(), len);
    short[1].pop();
    let mut out: Vec<&mut [u8]> = short.iter_mut().map(Vec::as_mut_slice).collect();
    assert_eq!(
        engine.encode_into(&matrix(v), &data, &mut out),
        Err(EcError::FragmentLength)
    );
    assert!(
        short.iter().flatten().all(|b| *b == SENTINEL),
        "written before refusing"
    );
    // the degraded read: a short output buffer is refused before the rebuild
    let all: Vec<&[u8]> = v.data.iter().chain(&v.parity).map(Vec::as_slice).collect();
    let frags: Vec<Option<&[u8]>> = all
        .iter()
        .enumerate()
        .map(|(i, f)| (i != 0).then_some(*f))
        .collect();
    let mut rb = sentinels(v.data.len(), len);
    rb[0].pop();
    let mut out: Vec<&mut [u8]> = rb.iter_mut().map(Vec::as_mut_slice).collect();
    assert_eq!(
        engine.reconstruct_into(&matrix(v), &frags, &mut out),
        Err(EcError::FragmentLength)
    );
    assert!(rb.iter().flatten().all(|b| *b == SENTINEL));
    // paired positive: the right buffers pass
    let mut ok = sentinels(v.parity.len(), len);
    let mut out: Vec<&mut [u8]> = ok.iter_mut().map(Vec::as_mut_slice).collect();
    assert!(engine.encode_into(&matrix(v), &data, &mut out).is_ok());
}
