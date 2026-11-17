//! CP-012 software engine against the independent golden vectors (D35 item 3c; SEAM-16 §3.32 interchangeable outputs,
//! R-J).
//!
//! The vectors come from `tools/fixture-ref/cp012_ref.py` (carry-less GF(2^8) arithmetic and per-column Gaussian
//! elimination, standard library only), which shares no code with this crate's log/exp tables and matrix inverse. One
//! case, `qr-1m-annex-i`, is the ISO/IEC 18004 Annex I Reed-Solomon example, whose parity bytes are published outside
//! nv-stx. Every refusal is paired with the case it refuses beside one that passes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_012_ec::{
    EcError, Engine, EngineChoice, Field, Kernel, MAX_FRAGMENT_LEN, MAX_FRAGMENTS, ParityMatrix,
    Reconstruction, SoftwareEngine, gf_exp, select_engine,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");

struct Vector {
    case: String,
    k: u8,
    m: u8,
    coefficients: Vec<u8>,
    data: Vec<Vec<u8>>,
    parity: Vec<Vec<u8>>,
    singular: Option<Vec<usize>>,
    recoverable: Option<Vec<usize>>,
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_list(s: &str) -> Vec<Vec<u8>> {
    s.split(',').map(unhex).collect()
}

fn index_list(s: &str) -> Vec<usize> {
    s.split(',').map(|i| i.parse().unwrap()).collect()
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
        assert_eq!(get("field"), Some("gf256-0x11d"), "an unknown field");
        out.push(Vector {
            case: get("case").unwrap().to_owned(),
            k: get("k").unwrap().parse().unwrap(),
            m: get("m").unwrap().parse().unwrap(),
            coefficients: hex_list(get("coefficients").unwrap()).concat(),
            data: hex_list(get("data").unwrap()),
            parity: hex_list(get("parity").unwrap()),
            singular: get("singular_erasures").map(index_list),
            recoverable: get("recoverable_erasures").map(index_list),
        });
    }
    out
}

fn matrix(v: &Vector) -> ParityMatrix {
    ParityMatrix::new(Field::Gf256Poly11D, v.k, v.m, v.coefficients.clone()).unwrap()
}

fn software() -> Engine {
    select_engine(EngineChoice::Software).unwrap()
}

fn refs(frags: &[Vec<u8>]) -> Vec<&[u8]> {
    frags.iter().map(Vec::as_slice).collect()
}

/// The k + m fragments with the slots in `lost` erased.
fn erased<'a>(v: &'a Vector, lost: &[usize]) -> Vec<Option<&'a [u8]>> {
    v.data
        .iter()
        .chain(&v.parity)
        .enumerate()
        .map(|(i, f)| (!lost.contains(&i)).then_some(f.as_slice()))
        .collect()
}

/// Every subset of `0..n` with at most `max` members, in a fixed order.
fn patterns(n: usize, max: usize) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new()];
    for i in 0..n {
        let grown: Vec<Vec<usize>> = out
            .iter()
            .filter(|p| p.len() < max)
            .map(|p| {
                let mut q = p.clone();
                q.push(i);
                q
            })
            .collect();
        out.extend(grown);
    }
    out
}

#[test]
fn the_vector_file_is_the_expected_set() {
    let vs = vectors();
    let cases: Vec<&str> = vs.iter().map(|v| v.case.as_str()).collect();
    assert_eq!(
        cases,
        [
            "cauchy-4+2",
            "cauchy-2+1",
            "cauchy-8+3",
            "cauchy-1+1",
            "one-byte-4+2",
            "page-4+2",
            "non-mds-4+2",
            "qr-1m-annex-i",
        ]
    );
    for v in &vs {
        assert_eq!(v.data.len(), usize::from(v.k), "{}", v.case);
        assert_eq!(v.parity.len(), usize::from(v.m), "{}", v.case);
        assert_eq!(v.coefficients.len(), usize::from(v.k) * usize::from(v.m));
    }
    let page = vs.iter().find(|v| v.case == "page-4+2").unwrap();
    assert!(page.data.iter().all(|d| d.len() == 4096));
}

#[test]
fn the_field_is_gf256_0x11d_by_the_published_qr_constants() {
    // ISO/IEC 18004 log/antilog table for x^8 + x^4 + x^3 + x^2 + 1 with alpha = 2
    assert_eq!(gf_exp(0), 1);
    assert_eq!(gf_exp(1), 2);
    assert_eq!(gf_exp(8), 0x1D);
    assert_eq!(gf_exp(12), 0xCD);
    assert_eq!(gf_exp(13), 0x87);
    assert_eq!(gf_exp(14), 0x13);
    // alpha has order 255: every non-zero element appears exactly once in alpha^0..alpha^254
    let mut seen = [false; 256];
    for n in 0..255u8 {
        let x = gf_exp(n);
        assert!(x != 0 && !seen[usize::from(x)], "alpha^{n} repeats");
        seen[usize::from(x)] = true;
    }
}

#[test]
fn every_vector_encodes_to_the_reference_parity() {
    let engine = software();
    for v in vectors() {
        let parity = engine.encode(&matrix(&v), &refs(&v.data)).unwrap();
        assert_eq!(parity, v.parity, "{}", v.case);
    }
}

#[test]
fn the_qr_annex_i_example_reproduces_its_published_codewords() {
    let v = vectors()
        .into_iter()
        .find(|v| v.case == "qr-1m-annex-i")
        .unwrap();
    // the codewords printed in ISO/IEC 18004 Annex I, typed here independently of the vector file
    let published: Vec<Vec<u8>> = [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]
        .iter()
        .map(|b| vec![*b])
        .collect();
    assert_eq!(v.parity, published);
    let parity = software().encode(&matrix(&v), &refs(&v.data)).unwrap();
    assert_eq!(parity, published);
}

#[test]
fn every_erasure_pattern_up_to_m_reconstructs_an_mds_case() {
    let engine = software();
    let mut walked = 0usize;
    for v in vectors().iter().filter(|v| v.singular.is_none()) {
        let n = usize::from(v.k) + usize::from(v.m);
        let all = if v.case == "qr-1m-annex-i" {
            // about 8 million patterns of up to 10 losses among 26 is too many for a unit test: every single and
            // double loss, and the loss of the first 10 data fragments (the reference checks the same set)
            let mut p = patterns(n, 2);
            p.push((0..10).collect());
            p
        } else {
            patterns(n, usize::from(v.m))
        };
        if v.case == "cauchy-4+2" {
            // the harness walks what it claims: 1 + 6 + 15 patterns of at most two losses among six fragments
            assert_eq!(all.len(), 22);
            assert_eq!(all.iter().filter(|p| p.len() == 2).count(), 15);
        }
        for lost in all {
            let got = engine
                .reconstruct(&matrix(v), &erased(v, &lost))
                .unwrap_or_else(|e| panic!("{} lost {lost:?}: {e}", v.case));
            assert_eq!(got, v.data, "{} lost {lost:?}", v.case);
            walked += 1;
        }
    }
    // 22 (4+2) + 4 (2+1) + 232 (8+3) + 3 (1+1) + 22 (one-byte) + 22 (page) + 1 + 26 + 325 + 1 (qr)
    assert_eq!(walked, 22 + 4 + 232 + 3 + 22 + 22 + 1 + 26 + 325 + 1);
}

#[test]
fn the_non_mds_case_refuses_its_singular_pattern_and_recovers_another() {
    let engine = software();
    let v = vectors()
        .into_iter()
        .find(|v| v.case == "non-mds-4+2")
        .unwrap();
    let singular = v.singular.clone().unwrap();
    let recoverable = v.recoverable.clone().unwrap();
    assert_eq!(
        engine
            .reconstruct(&matrix(&v), &erased(&v, &singular))
            .unwrap_err(),
        EcError::Singular
    );
    assert_eq!(
        engine
            .reconstruct(&matrix(&v), &erased(&v, &recoverable))
            .unwrap(),
        v.data
    );
}

#[test]
fn a_healthy_read_returns_the_data_fragments_unchanged() {
    let v = &vectors()[0];
    // with every data fragment present, the parity slots do not matter, even when one is missing
    let mut frags = erased(v, &[]);
    frags[usize::from(v.k)] = None;
    assert_eq!(software().reconstruct(&matrix(v), &frags).unwrap(), v.data);
}

#[test]
fn matrix_shape_refusals() {
    let ok = ParityMatrix::new(Field::Gf256Poly11D, 4, 2, vec![1; 8]);
    assert!(ok.is_ok());
    for (k, m, len) in [(0u8, 2u8, 0usize), (4, 0, 0)] {
        assert_eq!(
            ParityMatrix::new(Field::Gf256Poly11D, k, m, vec![1; len]).unwrap_err(),
            EcError::Shape
        );
    }
    // k + m = 255 is the largest code GF(2^8) allows; 256 is refused
    assert_eq!(MAX_FRAGMENTS, 255);
    assert!(ParityMatrix::new(Field::Gf256Poly11D, 254, 1, vec![1; 254]).is_ok());
    assert_eq!(
        ParityMatrix::new(Field::Gf256Poly11D, 254, 2, vec![1; 508]).unwrap_err(),
        EcError::Shape
    );
    assert_eq!(
        ParityMatrix::new(Field::Gf256Poly11D, 4, 2, vec![1; 7]).unwrap_err(),
        EcError::MatrixSize
    );
    let mut zero = vec![1u8; 8];
    zero[6] = 0;
    assert_eq!(
        ParityMatrix::new(Field::Gf256Poly11D, 4, 2, zero).unwrap_err(),
        EcError::ZeroCoefficient { row: 1, col: 2 }
    );
}

#[test]
fn encode_refusals() {
    let v = &vectors()[0];
    let (engine, mx) = (software(), matrix(v));
    let good = refs(&v.data);
    assert!(engine.encode(&mx, &good).is_ok());
    // wrong count
    assert_eq!(
        engine.encode(&mx, &good[..3]).unwrap_err(),
        EcError::FragmentCount
    );
    // unequal lengths
    let short = &v.data[1][..v.data[1].len() - 1];
    let unequal = [good[0], short, good[2], good[3]];
    assert_eq!(
        engine.encode(&mx, &unequal).unwrap_err(),
        EcError::FragmentLength
    );
    // empty fragments
    let empty: [&[u8]; 4] = [&[], &[], &[], &[]];
    assert_eq!(
        engine.encode(&mx, &empty).unwrap_err(),
        EcError::FragmentLength
    );
    // oversized, refused before any allocation of parity
    let big = vec![0u8; MAX_FRAGMENT_LEN + 1];
    let at_limit = vec![0u8; MAX_FRAGMENT_LEN];
    let mx1 = ParityMatrix::new(Field::Gf256Poly11D, 1, 1, vec![1]).unwrap();
    assert_eq!(
        engine.encode(&mx1, &[big.as_slice()]).unwrap_err(),
        EcError::FragmentTooLarge(MAX_FRAGMENT_LEN + 1)
    );
    assert_eq!(
        engine.encode(&mx1, &[at_limit.as_slice()]).unwrap()[0].len(),
        MAX_FRAGMENT_LEN
    );
}

#[test]
fn reconstruct_refusals() {
    let v = &vectors()[0];
    let (engine, mx) = (software(), matrix(v));
    assert!(engine.reconstruct(&mx, &erased(v, &[0, 1])).is_ok());
    // more than m losses
    assert_eq!(
        engine.reconstruct(&mx, &erased(v, &[0, 1, 2])).unwrap_err(),
        EcError::TooFewFragments { present: 3, k: 4 }
    );
    // wrong slot count
    let frags = erased(v, &[]);
    assert_eq!(
        engine.reconstruct(&mx, &frags[..5]).unwrap_err(),
        EcError::FragmentCount
    );
    // unequal lengths among the present fragments
    let mut unequal = erased(v, &[0]);
    let short = &v.parity[0][..v.parity[0].len() - 1];
    unequal[usize::from(v.k)] = Some(short);
    assert_eq!(
        engine.reconstruct(&mx, &unequal).unwrap_err(),
        EcError::FragmentLength
    );
}

#[test]
fn engine_selection_fails_closed() {
    // every choice, so a new variant cannot be added without a decision here
    for choice in [EngineChoice::Software, EngineChoice::Doca] {
        match choice {
            EngineChoice::Software => {
                let e = select_engine(choice).unwrap();
                assert_eq!(e.choice(), EngineChoice::Software);
            }
            EngineChoice::Doca => {
                // SEAM-16 INV-EXT-39: the missing DOCA engine is refused, never answered by software
                assert_eq!(
                    select_engine(choice).unwrap_err(),
                    EcError::Unavailable(EngineChoice::Doca)
                );
            }
        }
    }
    // the engine and the bare software engine agree byte for byte
    let v = &vectors()[2];
    assert_eq!(
        software().encode(&matrix(v), &refs(&v.data)).unwrap(),
        SoftwareEngine.encode(&matrix(v), &refs(&v.data)).unwrap()
    );
}

/// The XO's GO of 17 November 2026 (cp-012 SIMD kernels): every golden vector encodes to the reference parity, and
/// every erasure pattern the MDS walk above covers rebuilds the data, on EVERY kernel this CPU runs; the oracle is the
/// independent reference (`tools/fixture-ref/cp012_ref.py`), not the scalar code. A kernel the CPU lacks is refused
/// by name (`KernelUnavailable`, never another kernel) and reported NOT RUN.
#[test]
#[allow(clippy::print_stderr)]
fn every_vector_encodes_and_rebuilds_on_every_kernel() {
    let mut ran = Vec::new();
    for kernel in Kernel::ALL {
        let v0 = &vectors()[0];
        let mut p = vec![vec![0u8; v0.data[0].len()]; usize::from(v0.m)];
        let mut out: Vec<&mut [u8]> = p.iter_mut().map(Vec::as_mut_slice).collect();
        if !kernel.available() {
            assert_eq!(
                SoftwareEngine
                    .encode_into_with(kernel, &matrix(v0), &refs(&v0.data), &mut out)
                    .unwrap_err(),
                EcError::KernelUnavailable(kernel)
            );
            eprintln!("NOT RUN: kernel {} (this CPU lacks it)", kernel.name());
            continue;
        }
        for v in vectors() {
            let mut parity = vec![vec![0u8; v.data[0].len()]; usize::from(v.m)];
            let mut out: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
            SoftwareEngine
                .encode_into_with(kernel, &matrix(&v), &refs(&v.data), &mut out)
                .unwrap();
            assert_eq!(parity, v.parity, "{} on {}", v.case, kernel.name());
            if v.singular.is_some() {
                continue;
            }
            let n = usize::from(v.k) + usize::from(v.m);
            let all = if v.case == "qr-1m-annex-i" {
                patterns(n, 2)
            } else {
                patterns(n, usize::from(v.m))
            };
            for lost in all {
                let mut data = vec![vec![0u8; v.data[0].len()]; usize::from(v.k)];
                let mut out: Vec<&mut [u8]> = data.iter_mut().map(Vec::as_mut_slice).collect();
                let r = SoftwareEngine
                    .reconstruct_into_with(kernel, &matrix(&v), &erased(&v, &lost), &mut out)
                    .unwrap();
                if lost.iter().any(|i| *i < usize::from(v.k)) {
                    assert_eq!(r, Reconstruction::Rebuilt);
                    assert_eq!(
                        data,
                        v.data,
                        "{} lost {lost:?} on {}",
                        v.case,
                        kernel.name()
                    );
                }
            }
        }
        ran.push(kernel.name());
    }
    eprintln!("RAN: kernels {ran:?}");
    assert!(ran.contains(&"scalar"));
}
