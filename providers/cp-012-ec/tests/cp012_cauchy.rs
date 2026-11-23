//! S4.12 slice 1: [`ParityMatrix::cauchy`], the matrix of coding scheme 0x8001 v1 (registered, SEAM-04 owner ruling
//! 21 Nov; its own 4+2 KAT is `ct_pf_ec_8001_kat.rs`), against the independent golden vectors. The oracle is the
//! fixture's `coefficients` lines, written by `tools/fixture-ref/cp012_ref.py` (`cauchy_example`, carry-less GF
//! arithmetic), which shares no code with this crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_012_ec::{
    CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, EcError,
    Field, MAX_FRAGMENTS, ParityMatrix, SoftwareEngine,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `(case, k, m, coefficients, data, parity)` of one fixture case.
type Case = (String, u8, u8, Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Every fixture case.
fn cases() -> Vec<Case> {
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
        let get = |k: &str| fields.iter().find(|(n, _)| *n == k).map(|f| f.1).unwrap();
        let list = |k: &str| get(k).split(',').map(unhex).collect::<Vec<_>>();
        out.push((
            get("case").to_owned(),
            get("k").parse().unwrap(),
            get("m").parse().unwrap(),
            list("coefficients").concat(),
            list("data"),
            list("parity"),
        ));
    }
    out
}

/// The fixture's Cauchy cases (`cauchy-*`, `one-byte-4+2`, `page-4+2`) are the cases `ParityMatrix::cauchy` reproduces
/// coefficient for coefficient, 4+2 among them, and its parity of the fixture's data is the fixture's parity. The two
/// non-Cauchy cases (`non-mds-4+2`, the QR example) differ from it, so the comparison is not vacuous.
#[test]
fn cauchy_reproduces_the_fixture_coefficients_and_parity() {
    let mut matched = Vec::new();
    for (case, k, m, coefficients, data, parity) in cases() {
        let built = ParityMatrix::cauchy(Field::Gf256Poly11D, k, m).unwrap();
        let fixture = ParityMatrix::new(Field::Gf256Poly11D, k, m, coefficients);
        let cauchy_case =
            case.starts_with("cauchy-") || case == "one-byte-4+2" || case == "page-4+2";
        if cauchy_case {
            assert_eq!(Ok(built.clone()), fixture, "{case}");
            let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
            assert_eq!(
                SoftwareEngine.encode(&built, &refs).unwrap(),
                parity,
                "{case}"
            );
            matched.push(case);
        } else {
            assert_ne!(Ok(built), fixture, "{case} is not a Cauchy case");
        }
    }
    assert_eq!(
        matched,
        [
            "cauchy-4+2",
            "cauchy-2+1",
            "cauchy-8+3",
            "cauchy-1+1",
            "one-byte-4+2",
            "page-4+2"
        ]
    );
}

/// The 4+2 coefficients typed here from the fixture line `coefficients = 47a77aba,a747ba7a`, independently of the parser.
#[test]
fn cauchy_4_2_is_the_published_fixture_line() {
    let want = ParityMatrix::new(
        Field::Gf256Poly11D,
        4,
        2,
        vec![0x47, 0xa7, 0x7a, 0xba, 0xa7, 0x47, 0xba, 0x7a],
    )
    .unwrap();
    assert_eq!(
        ParityMatrix::cauchy(Field::Gf256Poly11D, 4, 2).unwrap(),
        want
    );
    assert_eq!(CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 0x8001);
    assert_eq!(CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL, 1);
}

/// DENY: a shape the code cannot have is refused, never answered with a smaller matrix. ALLOW: the largest shape builds.
#[test]
fn cauchy_refuses_impossible_shapes() {
    for (k, m) in [(0u8, 2u8), (4, 0), (200, 56)] {
        assert_eq!(
            ParityMatrix::cauchy(Field::Gf256Poly11D, k, m),
            Err(EcError::Shape),
            "{k}+{m}"
        );
    }
    let k = u8::try_from(MAX_FRAGMENTS - 1).unwrap();
    assert!(ParityMatrix::cauchy(Field::Gf256Poly11D, k, 1).is_ok());
}
