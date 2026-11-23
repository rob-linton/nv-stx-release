//! S4.12 slice 2: CP-012's `nv-stx.ec.v1` export (feature `cabi-export`) through its safe `CAbiProvider` face, the
//! exact code the shim's trampolines call. ALLOW: the query reports 0x8001 v1; an encode writes the golden fixture's
//! parity (`schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt`, from the independent
//! `tools/fixture-ref/cp012_ref.py`) into the caller's outputs; a reconstruct rebuilds the data from the last k members
//! and, with every data member given, answers them unchanged. DENY: another scheme (`NVSTX_E_UNSUPPORTED`), a malformed
//! request, a count or length the op does not take, a present set that disagrees with the inputs, configuration bytes
//! (`NVSTX_E_INVALID_ARGUMENT`); nothing is written on a refusal. The loaded library's behaviour is storage's test
//! (`services/nv-stx-storage/src/ec/cabi/tests.rs`).
#![cfg(feature = "cabi-export")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_cp_012_ec::Kernel;
use nv_stx_cp_012_ec::cabi_export::CabiEc;
use nv_stx_provider_abi::abi::{
    self, EC_OP_ENCODE, EC_OP_QUERY, EC_OP_RECONSTRUCT, EcReqV1, NVSTX_OK, Status,
};
use nv_stx_provider_abi::{CAbiProvider, Submitted};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn req(op: u32, k: u8, m: u8, present: u64, len: usize) -> [u8; 48] {
    let mut r = EcReqV1::new(op);
    r.coding_scheme = 0x8001;
    r.coding_matrix_version = 1;
    r.k = k;
    r.m = m;
    r.present = present;
    r.fragment_len = len as u64;
    r.to_bytes()
}

fn submit(p: &CabiEc, head: &[u8], ins: &[Vec<u8>], outs: &mut [Vec<u8>]) -> Result<u32, Status> {
    let mut inputs: Vec<&[u8]> = vec![head];
    inputs.extend(ins.iter().map(Vec::as_slice));
    let mut outputs: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
    match p.submit(7, &inputs, &mut outputs)? {
        Submitted::Completed { status, out_len } => {
            assert_eq!(status, NVSTX_OK);
            Ok(out_len)
        }
        Submitted::Pending => panic!("the export completes inside submit"),
    }
}

#[test]
fn the_export_codes_the_golden_cauchy_cases_and_refuses_what_it_does_not_take() {
    let p = CabiEc::init(&[]).unwrap();
    assert_eq!(<CabiEc as CAbiProvider>::FAMILY, "nv-stx.ec.v1");
    // the query
    let mut out = vec![vec![0u8; 4]];
    let q = EcReqV1::new(EC_OP_QUERY).to_bytes();
    assert_eq!(submit(&p, &q, &[], &mut out), Ok(4));
    assert_eq!(out[0], [0x01, 0x80, 0x01, 0x00]);

    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt"),
    )
    .unwrap();
    let mut seen = 0;
    for block in text.split("\n\n") {
        let fields: Vec<(&str, &str)> = block
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once(" = "))
            .collect();
        let get = |n: &str| fields.iter().find(|(k, _)| *k == n).map(|f| f.1);
        let Some(case) = get("case") else { continue };
        if !(case.starts_with("cauchy-") || case == "one-byte-4+2" || case == "page-4+2") {
            continue;
        }
        let k: u8 = get("k").unwrap().parse().unwrap();
        let m: u8 = get("m").unwrap().parse().unwrap();
        let data: Vec<Vec<u8>> = get("data").unwrap().split(',').map(unhex).collect();
        let want: Vec<Vec<u8>> = get("parity").unwrap().split(',').map(unhex).collect();
        let len = data[0].len();
        let mut parity = vec![vec![0u8; len]; usize::from(m)];
        let n = submit(&p, &req(EC_OP_ENCODE, k, m, 0, len), &data, &mut parity).unwrap();
        assert_eq!(n as usize, usize::from(m) * len, "{case}");
        assert_eq!(parity, want, "{case}: parity");
        // the last k members (every data member lost that m allows)
        let all: Vec<Vec<u8>> = data.iter().chain(&want).cloned().collect();
        let total = usize::from(k) + usize::from(m);
        let first = total - usize::from(k);
        let present = (first..total).fold(0u64, |s, i| s | 1 << i);
        let mut back = vec![vec![0u8; len]; usize::from(k)];
        submit(
            &p,
            &req(EC_OP_RECONSTRUCT, k, m, present, len),
            &all[first..],
            &mut back,
        )
        .unwrap();
        assert_eq!(back, data, "{case}: rebuilt");
        // every data member given: answered unchanged
        let mut same = vec![vec![0u8; len]; usize::from(k)];
        let present = (0..usize::from(k)).fold(0u64, |s, i| s | 1 << i);
        submit(
            &p,
            &req(EC_OP_RECONSTRUCT, k, m, present, len),
            &data,
            &mut same,
        )
        .unwrap();
        assert_eq!(same, data, "{case}: data present");
        seen += 1;
    }
    assert_eq!(seen, 6, "harness: the fixture's six Cauchy cases");

    // DENY
    let data = vec![vec![1u8; 8]; 4];
    let untouched = |outs: &[Vec<u8>]| outs.iter().all(|o| o.iter().all(|b| *b == 0));
    let mut parity = vec![vec![0u8; 8]; 2];
    let mut other = EcReqV1::from_bytes(&req(EC_OP_ENCODE, 4, 2, 0, 8)).unwrap();
    other.coding_scheme = 0x8002;
    assert_eq!(
        submit(&p, &other.to_bytes(), &data, &mut parity),
        Err(abi::NVSTX_E_UNSUPPORTED)
    );
    let mut flagged = req(EC_OP_ENCODE, 4, 2, 0, 8);
    flagged[15] = 0x80;
    // (why, request bytes, inputs, output count)
    type Case = (&'static str, Vec<u8>, Vec<Vec<u8>>, usize);
    let cases: Vec<Case> = vec![
        (
            "a short request",
            req(EC_OP_ENCODE, 4, 2, 0, 8)[..47].to_vec(),
            data.clone(),
            2,
        ),
        (
            "an unknown required flag",
            flagged.to_vec(),
            data.clone(),
            2,
        ),
        (
            "an unknown op",
            req(9, 4, 2, 0, 8).to_vec(),
            data.clone(),
            2,
        ),
        (
            "k + m above 64",
            req(EC_OP_ENCODE, 60, 5, 0, 8).to_vec(),
            data.clone(),
            2,
        ),
        (
            "three data for k 4",
            req(EC_OP_ENCODE, 4, 2, 0, 8).to_vec(),
            data[..3].to_vec(),
            2,
        ),
        (
            "one parity for m 2",
            req(EC_OP_ENCODE, 4, 2, 0, 8).to_vec(),
            data.clone(),
            1,
        ),
        (
            "a length not the request's",
            req(EC_OP_ENCODE, 4, 2, 0, 9).to_vec(),
            data.clone(),
            2,
        ),
        (
            "a present set on an encode",
            req(EC_OP_ENCODE, 4, 2, 1, 8).to_vec(),
            data.clone(),
            2,
        ),
        (
            "a present set of 5 with 4 inputs",
            req(EC_OP_RECONSTRUCT, 4, 2, 0b1_1111, 8).to_vec(),
            data.clone(),
            4,
        ),
        (
            "a present set beyond k + m",
            req(EC_OP_RECONSTRUCT, 4, 2, 0b100_0000_0111, 8).to_vec(),
            data.clone(),
            4,
        ),
    ];
    for (why, head, ins, n_out) in cases {
        let mut outs = vec![vec![0u8; 8]; n_out];
        assert_eq!(
            submit(&p, &head, &ins, &mut outs),
            Err(abi::NVSTX_E_INVALID_ARGUMENT),
            "{why}"
        );
        assert!(untouched(&outs), "{why}: nothing written");
    }
    assert!(
        CabiEc::init(b"cfg").is_err(),
        "the family takes no configuration"
    );
}

/// The cp-012 SIMD A/B's attribution (22 November 2026): `describe` is the S4.12 text byte for byte, then
/// `; kernel=<name>` of [`Kernel::active`], the kernel the engine runs; a default (`simd-active`, since 23 November
/// 2026) build names the CPU's best kernel, a `--no-default-features` build `scalar`. The names are written out in `describe`'s arms, apart from `Kernel::name`, so an arm
/// that names another kernel fails here.
#[test]
fn describe_names_the_active_kernel_after_the_unchanged_s412_text() {
    let text = std::str::from_utf8(<CabiEc as CAbiProvider>::describe()).unwrap();
    assert_eq!(
        text,
        format!(
            "CP-012 software erasure coding: coding_scheme 0x8001 matrix 1 \
             (registered, SEAM-04 owner ruling 21 Nov); kernel={}",
            Kernel::active().name()
        )
    );
    if cfg!(feature = "simd-active") {
        assert_eq!(Kernel::active(), Kernel::best());
    } else {
        assert!(text.ends_with("; kernel=scalar"), "{text}");
    }
}
