//! CT-PF-01 (golden pin) and CT-PF-02 (byte identity on x86_64 and aarch64) for SEAM-04 coding scheme 0x8001
//! (software Cauchy over GF(2^8)/0x11D, `coding_matrix_version` 1), 4+2: the known-answer test of the SEAM-04 owner's
//! ruling of 21 November 2026, condition (a) (`PLANS/implementation/notes/S4.32-cross-server-protection/DESIGN.md`,
//! "v8 re-confirmation: nv-stx5", item 4). 0x8001 v1 is registered persistent product data, readable forever.
//!
//! The KAT is a fixed input (four data fragments of 67 bytes, so every SIMD kernel's vector body and its tail run) with
//! the parity bytes pinned below. The pinned bytes are what this crate's codec computes; when they were pinned they were
//! cross-checked against the independent reference `tools/fixture-ref/cp012_ref.py` (`cauchy_example(4, 2)` and
//! `encode`, carry-less GF arithmetic sharing no code with this crate), which gives the same bytes.
//!
//! NEVER EDIT THE PINNED BYTES OR THE MATRIX. Stripes coded under 0x8001 v1 are read and repaired for as long as they
//! exist. A change to the matrix construction, the coefficient order, the parity or data fragment order, the field or
//! the byte order is a new `coding_matrix_version` or a new `coding_scheme` code with its own KAT, never an edit of
//! 0x8001 v1. Any other engine (the DOCA engine included) may serve 0x8001 v1 only when its parity equals this KAT byte
//! for byte (condition (c)).
//!
//! - ALLOW: `ParityMatrix::cauchy(4, 2)` equals the pinned coefficients; every kernel this CPU runs (and the engine's
//!   active kernel, and with feature `cabi-export` the exported `nv-stx.ec.v1` provider storage loads) writes the pinned
//!   parity and rebuilds the pinned data from every pattern of up to two lost members.
//! - DENY: the KAT check refuses a transposed matrix (the layout BF3 device parity showed for m >= 2, row 50s09-r2), the
//!   parity rows swapped, one coefficient changed, the data fragments in another order and each fragment's bytes
//!   reversed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_cp_012_ec::{
    CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL, CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, Field,
    Kernel, ParityMatrix, Reconstruction, SoftwareEngine,
};

/// The 0x8001 v1 parity coefficients of 4+2, row-major (row `i` computes parity fragment `i`): `1 / ((4 + i) ^ j)`.
const COEFFICIENTS_4P2: [u8; 8] = [0x47, 0xa7, 0x7a, 0xba, 0xa7, 0x47, 0xba, 0x7a];

/// The KAT's fixed data fragments, in fragment order (an LCG seeded with 0x8001; pinned as bytes, never regenerated).
const DATA: [&str; 4] = [
    concat!(
        "fcb3dcf46af7658cdb3be7f8ea2933a8d8142c87148f32f88dcb5191b8b42e9a",
        "60cbad4331c163a902d9bf87e6fbf7bcf197b481ca3f7c66f503e311dd8b71b6a4f752"
    ),
    concat!(
        "55ab77c0b7e0a93126cab640ef562a5c985f9732e2ffeadb7d9888c58ea03063",
        "e1309094ee4ca4d48df0d22579dfc7bb862b0f6aa28376d08d3f2242582d6d779f1984"
    ),
    concat!(
        "f7861ec14174afc8bf9265636a02861e3ddf59a25bf92cd2ff4d21a72746bdcc",
        "00b62ff81093600f2672bef801c3c83cc3d25a641479b60f15a656d50b9074dfc8b855"
    ),
    concat!(
        "43d9a259207150c47d18834ae213b15cb492c535519c99a3f0bb33963667c36a",
        "973358f472b9664eeb46f8638846b5398b6e940111ab5fe0efcee97b48f40e45eeb76f"
    ),
];

/// The pinned 0x8001 v1 parity of [`DATA`], in parity order.
const PARITY: [&str; 2] = [
    concat!(
        "0f38c1610bdafa84dd1494637fe0006df010815dd127d887966698697999e83a",
        "1ca0b7e6f769838d174c1fc394293cb06c4ad7d11cce1752b7fcc1845047f42e047b15"
    ),
    concat!(
        "be2fe377ed01a65786bf3135e220d611483f20c674fa1cd8ae8277b3a87d608e",
        "d7b1dd4891d25846f030080db8ac91cda7543d9d5b4bec4905dec3f8597d86ee02cc58"
    ),
];

const FRAGMENT_LEN: usize = 67;

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "harness: odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn data() -> Vec<Vec<u8>> {
    let d: Vec<Vec<u8>> = DATA.iter().map(|s| unhex(s)).collect();
    assert!(
        d.iter().all(|f| f.len() == FRAGMENT_LEN),
        "harness: data length"
    );
    d
}

fn parity() -> Vec<Vec<u8>> {
    let p: Vec<Vec<u8>> = PARITY.iter().map(|s| unhex(s)).collect();
    assert!(
        p.iter().all(|f| f.len() == FRAGMENT_LEN),
        "harness: parity length"
    );
    p
}

fn matrix() -> ParityMatrix {
    ParityMatrix::cauchy(Field::Gf256Poly11D, 4, 2).unwrap()
}

/// The KAT check: the parity `coefficients` (a 2 × 4 row-major matrix) compute from `data` equals the pinned parity
/// byte for byte. This is the check an engine must pass before it may serve 0x8001 v1.
fn kat_holds(coefficients: &[u8], data: &[Vec<u8>]) -> bool {
    let Ok(m) = ParityMatrix::new(Field::Gf256Poly11D, 4, 2, coefficients.to_vec()) else {
        return false;
    };
    let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    SoftwareEngine.encode(&m, &refs).unwrap() == parity()
}

/// The kernels this CPU runs; the scalar reference always among them.
fn kernels() -> Vec<Kernel> {
    let k: Vec<Kernel> = Kernel::ALL.into_iter().filter(|k| k.available()).collect();
    assert!(k.contains(&Kernel::Scalar), "harness: no scalar kernel");
    k
}

#[test]
fn ct_pf_kat_8001_v1_scheme_ids_and_matrix_are_pinned() {
    assert_eq!(CODING_SCHEME_SOFTWARE_CAUCHY_PROVISIONAL, 0x8001);
    assert_eq!(CODING_MATRIX_VERSION_CAUCHY_PROVISIONAL, 1);
    assert_eq!(
        Ok(matrix()),
        ParityMatrix::new(Field::Gf256Poly11D, 4, 2, COEFFICIENTS_4P2.to_vec())
    );
}

#[test]
fn ct_pf_kat_8001_v1_4p2_parity_is_the_pinned_bytes_on_every_kernel() {
    let d = data();
    let refs: Vec<&[u8]> = d.iter().map(Vec::as_slice).collect();
    let want = parity();
    // the engine's active kernel (what the provider runs)
    assert_eq!(
        SoftwareEngine.encode(&matrix(), &refs).unwrap(),
        want,
        "active kernel {}",
        Kernel::active().name()
    );
    // every kernel this CPU runs (CT-PF-02: the same bytes on x86_64 and on aarch64's NEON)
    for kernel in kernels() {
        let mut out = vec![vec![0u8; FRAGMENT_LEN]; 2];
        let mut slots: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
        SoftwareEngine
            .encode_into_with(kernel, &matrix(), &refs, &mut slots)
            .unwrap();
        assert_eq!(out, want, "kernel {}", kernel.name());
    }
}

#[test]
fn ct_pf_kat_8001_v1_4p2_rebuilds_the_pinned_data_from_every_two_member_loss() {
    let d = data();
    let all: Vec<Vec<u8>> = d.iter().chain(parity().iter()).cloned().collect();
    let mut rebuilt_patterns = 0;
    for kernel in kernels() {
        for a in 0..6 {
            for b in a..6 {
                // {a, b}: two members lost, or one when a == b
                let slots: Vec<Option<&[u8]>> = (0..6)
                    .map(|i| (i != a && i != b).then(|| all[i].as_slice()))
                    .collect();
                let mut out = vec![vec![0u8; FRAGMENT_LEN]; 4];
                let mut outs: Vec<&mut [u8]> = out.iter_mut().map(Vec::as_mut_slice).collect();
                let r = SoftwareEngine
                    .reconstruct_into_with(kernel, &matrix(), &slots, &mut outs)
                    .unwrap();
                match r {
                    Reconstruction::Rebuilt => {
                        assert_eq!(out, d, "kernel {} lost {a},{b}", kernel.name());
                        rebuilt_patterns += 1;
                    }
                    // only parity was lost: the stored data is read as it is
                    Reconstruction::DataPresent => assert!(a >= 4 && b >= 4, "lost {a},{b}"),
                }
            }
        }
    }
    // 21 patterns per kernel, 3 of them parity-only: the rebuild ran, it was not answered from the stored data
    assert_eq!(rebuilt_patterns, 18 * kernels().len());
}

#[test]
fn ct_pf_kat_8001_v1_refuses_a_matrix_or_byte_order_change() {
    let d = data();
    // PRESERVE: the registered matrix over the fixed input passes
    assert!(kat_holds(&COEFFICIENTS_4P2, &d));
    // DENY: the same coefficients read column-major (the transposed layout BF3 device parity showed for m >= 2,
    // row 50s09-r2)
    let transposed: Vec<u8> = (0..2)
        .flat_map(|i| (0..4).map(move |j| COEFFICIENTS_4P2[j * 2 + i]))
        .collect();
    assert_ne!(
        transposed, COEFFICIENTS_4P2,
        "harness: the transpose differs"
    );
    assert!(!kat_holds(&transposed, &d), "transposed matrix");
    // DENY: the parity rows swapped (parity fragment order)
    let swapped: Vec<u8> = COEFFICIENTS_4P2[4..]
        .iter()
        .chain(&COEFFICIENTS_4P2[..4])
        .copied()
        .collect();
    assert!(!kat_holds(&swapped, &d), "parity rows swapped");
    // DENY: one coefficient changed
    let mut one = COEFFICIENTS_4P2;
    one[5] ^= 0x01;
    assert!(!kat_holds(&one, &d), "one coefficient changed");
    // DENY: the data fragments in another order (fragment order)
    let reordered: Vec<Vec<u8>> = d.iter().rev().cloned().collect();
    assert!(
        !kat_holds(&COEFFICIENTS_4P2, &reordered),
        "data fragment order"
    );
    // DENY: each fragment's bytes reversed (byte order)
    let reversed: Vec<Vec<u8>> = d
        .iter()
        .map(|f| f.iter().rev().copied().collect())
        .collect();
    assert!(!kat_holds(&COEFFICIENTS_4P2, &reversed), "byte order");
}

/// The exported `nv-stx.ec.v1` provider, the code storage loads through the provider C ABI, gives the KAT's bytes.
#[cfg(feature = "cabi-export")]
#[test]
fn ct_pf_kat_8001_v1_4p2_through_the_exported_provider() {
    use nv_stx_cp_012_ec::cabi_export::CabiEc;
    use nv_stx_provider_abi::abi::{EC_OP_ENCODE, EC_OP_RECONSTRUCT, EcReqV1, NVSTX_OK};
    use nv_stx_provider_abi::{CAbiProvider, Submitted};

    fn req(op: u32, present: u64) -> [u8; 48] {
        let mut r = EcReqV1::new(op);
        r.coding_scheme = 0x8001;
        r.coding_matrix_version = 1;
        r.k = 4;
        r.m = 2;
        r.present = present;
        r.fragment_len = FRAGMENT_LEN as u64;
        r.to_bytes()
    }
    fn submit(p: &CabiEc, head: &[u8], ins: &[Vec<u8>], outs: &mut [Vec<u8>]) {
        let mut inputs: Vec<&[u8]> = vec![head];
        inputs.extend(ins.iter().map(Vec::as_slice));
        let mut outputs: Vec<&mut [u8]> = outs.iter_mut().map(Vec::as_mut_slice).collect();
        match p.submit(1, &inputs, &mut outputs).unwrap() {
            Submitted::Completed { status, .. } => assert_eq!(status, NVSTX_OK),
            Submitted::Pending => panic!("the export completes inside submit"),
        }
    }

    let p = CabiEc::init(&[]).unwrap();
    let d = data();
    let mut got = vec![vec![0u8; FRAGMENT_LEN]; 2];
    submit(&p, &req(EC_OP_ENCODE, 0), &d, &mut got);
    assert_eq!(got, parity(), "exported encode");
    // members 2..6 present: data 0 and 1 lost
    let all: Vec<Vec<u8>> = d.iter().chain(parity().iter()).cloned().collect();
    let mut back = vec![vec![0u8; FRAGMENT_LEN]; 4];
    submit(&p, &req(EC_OP_RECONSTRUCT, 0b11_1100), &all[2..], &mut back);
    assert_eq!(back, d, "exported reconstruct");
}
