//! S4.12 slice 1: the `ec_layout` rules, the start's refusal without an injected coder, and the test-only parity coder
//! the storage tests inject (no CP-012 edge: the XO's zero-plugin core). The coder's oracle is CP-012's golden file,
//! `schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt`, written by the independent
//! `tools/fixture-ref/cp012_ref.py` and read here from disk.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::sync::Arc;

use nv_stx_errors::{NvStxError, err};
use nv_stx_object_io::pipeline::ec::{CoderBufs, ParityCoder};

use super::{
    EcLayout, EcProviderConfig, at_start, decoder, holds_ec_members, parse_layout,
    read_coder_at_start, setup,
};

/// GF(2^8)/0x11D multiplication, carry-less with reduction (test code only; shares nothing with CP-012's tables).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    p
}

/// `c × x` for every byte `x`, so the per-byte loops below do a table lookup, not a field multiplication (S4.12b A1:
/// the multi-stripe tests rebuild up to 64 MiB per GET in a debug build).
fn mul_table(c: u8) -> [u8; 256] {
    let mut t = [0u8; 256];
    for (x, v) in (0..=255u8).zip(t.iter_mut()) {
        *v = gmul(c, x);
    }
    t
}

/// `out ^= c × f`, byte by byte.
fn mul_add(out: &mut [u8], c: u8, f: &[u8]) {
    let t = mul_table(c);
    for (o, x) in out.iter_mut().zip(f) {
        *o ^= t[usize::from(*x)];
    }
}

/// a⁻¹ = a^254 for a ≠ 0.
fn ginv(a: u8) -> u8 {
    let (mut r, mut base, mut e) = (1u8, a, 254u32);
    while e > 0 {
        if e & 1 == 1 {
            r = gmul(r, base);
        }
        base = gmul(base, base);
        e >>= 1;
    }
    r
}

/// The test-only coder: software Cauchy over GF(2^8)/0x11D, `c_ij = 1 / ((k + i) ^ j)`, scheme 0x8001 v1. Test code
/// only, never a product path.
pub(crate) struct TestCauchy;

fn bad() -> NvStxError {
    NvStxError::builder(err::ERR_INTERNAL).build()
}

impl TestCauchy {
    /// Row `r` of the generator `[I_k; P]`.
    fn row(k: u8, r: usize) -> Vec<u8> {
        let k_us = usize::from(k);
        if r < k_us {
            (0..k_us).map(|c| u8::from(c == r)).collect()
        } else {
            let x = k + u8::try_from(r - k_us).unwrap();
            (0..k).map(|y| ginv(x ^ y)).collect()
        }
    }
}

/// The trait over the borrowed computations below: the lent buffers are borrowed for the call and given back.
impl ParityCoder for TestCauchy {
    fn scheme(&self) -> (u16, u16) {
        (0x8001, 1)
    }

    fn encode(&self, k: u8, m: u8, mut bufs: CoderBufs) -> Result<CoderBufs, NvStxError> {
        {
            let data: Vec<&[u8]> = bufs.inputs.iter().map(|b| &b[..]).collect();
            let mut out: Vec<&mut [u8]> = bufs.outputs.iter_mut().map(|b| &mut b[..]).collect();
            self.encode_into(k, m, &data, &mut out)?;
        }
        Ok(bufs)
    }

    fn reconstruct(
        &self,
        k: u8,
        m: u8,
        present: u64,
        mut bufs: CoderBufs,
    ) -> Result<CoderBufs, NvStxError> {
        {
            let n = usize::from(k) + usize::from(m);
            if n > 64 || (n < 64 && present >> n != 0) {
                return Err(bad());
            }
            let mut given = bufs.inputs.iter();
            let slots: Vec<Option<&[u8]>> = (0..n)
                .map(|i| {
                    (present >> i & 1 == 1)
                        .then(|| given.next().map(|b| &b[..]))
                        .flatten()
                })
                .collect();
            if given.next().is_some() {
                return Err(bad());
            }
            let mut out: Vec<&mut [u8]> = bufs.outputs.iter_mut().map(|b| &mut b[..]).collect();
            self.reconstruct_into(k, m, &slots, &mut out)?;
        }
        Ok(bufs)
    }
}

impl TestCauchy {
    pub(crate) fn encode_into(
        &self,
        k: u8,
        m: u8,
        data: &[&[u8]],
        parity: &mut [&mut [u8]],
    ) -> Result<(), NvStxError> {
        let len = data.first().map(|d| d.len()).ok_or_else(bad)?;
        if data.len() != usize::from(k)
            || parity.len() != usize::from(m)
            || data.iter().any(|d| d.len() != len)
            || parity.iter().any(|p| p.len() != len)
        {
            return Err(bad());
        }
        for (i, p) in parity.iter_mut().enumerate() {
            let row = Self::row(k, usize::from(k) + i);
            p.fill(0);
            for (c, d) in row.iter().zip(data) {
                mul_add(p, *c, d);
            }
        }
        Ok(())
    }

    pub(crate) fn reconstruct_into(
        &self,
        k: u8,
        m: u8,
        fragments: &[Option<&[u8]>],
        out: &mut [&mut [u8]],
    ) -> Result<(), NvStxError> {
        let k_us = usize::from(k);
        if fragments.len() != k_us + usize::from(m) || out.len() != k_us {
            return Err(bad());
        }
        let chosen: Vec<(usize, &[u8])> = fragments
            .iter()
            .enumerate()
            .filter_map(|(i, f)| f.map(|b| (i, b)))
            .take(k_us)
            .collect();
        if chosen.len() < k_us {
            return Err(bad());
        }
        let len = chosen[0].1.len();
        if chosen.iter().any(|(_, f)| f.len() != len) || out.iter().any(|o| o.len() != len) {
            return Err(bad());
        }
        // Gauss-Jordan over GF(2^8) on [A | I], A the chosen generator rows
        let mut a: Vec<Vec<u8>> = chosen.iter().map(|(r, _)| Self::row(k, *r)).collect();
        let mut inv: Vec<Vec<u8>> = (0..k_us)
            .map(|i| (0..k_us).map(|j| u8::from(i == j)).collect())
            .collect();
        for col in 0..k_us {
            let p = (col..k_us).find(|&r| a[r][col] != 0).ok_or_else(bad)?;
            a.swap(col, p);
            inv.swap(col, p);
            let s = ginv(a[col][col]);
            for c in 0..k_us {
                a[col][c] = gmul(a[col][c], s);
                inv[col][c] = gmul(inv[col][c], s);
            }
            for r in 0..k_us {
                let f = a[r][col];
                if r != col && f != 0 {
                    for c in 0..k_us {
                        a[r][c] ^= gmul(f, a[col][c]);
                        inv[r][c] ^= gmul(f, inv[col][c]);
                    }
                }
            }
        }
        for (j, o) in out.iter_mut().enumerate() {
            o.fill(0);
            for (i, (_, f)) in chosen.iter().enumerate() {
                mul_add(o, inv[j][i], f);
            }
        }
        Ok(())
    }
}

/// The test coder as the storage tests inject it.
pub(crate) fn test_coder() -> Arc<dyn ParityCoder> {
    Arc::new(TestCauchy)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The independent oracle: every Cauchy case of CP-012's golden file, read from disk. The test coder computes each
/// case's parity byte for byte, and rebuilds the data from the last k fragments (every data fragment lost that m allows).
#[test]
fn the_test_coder_matches_the_cp012_golden_cauchy_cases() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt");
    let text = std::fs::read_to_string(&path).expect("the CP-012 fixture");
    let mut seen = Vec::new();
    for block in text.split("\n\n") {
        let fields: Vec<(&str, &str)> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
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
        // the fixture's coefficient line is the test coder's matrix
        let coefficients: Vec<u8> = get("coefficients")
            .unwrap()
            .split(',')
            .flat_map(unhex)
            .collect();
        let rows: Vec<u8> = (0..usize::from(m))
            .flat_map(|i| TestCauchy::row(k, usize::from(k) + i))
            .collect();
        assert_eq!(rows, coefficients, "{case}: coefficients");
        let len = data[0].len();
        let mut parity = vec![vec![0u8; len]; usize::from(m)];
        {
            let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
            let mut outs: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
            TestCauchy.encode_into(k, m, &refs, &mut outs).unwrap();
        }
        assert_eq!(parity, want, "{case}: parity");
        // lose the first min(m, k) data fragments and rebuild them from the rest
        let lost = usize::from(m.min(k));
        let all: Vec<Option<&[u8]>> = data
            .iter()
            .chain(&parity)
            .enumerate()
            .map(|(i, f)| (i >= lost).then_some(f.as_slice()))
            .collect();
        let mut back = vec![vec![0u8; len]; usize::from(k)];
        {
            let mut outs: Vec<&mut [u8]> = back.iter_mut().map(Vec::as_mut_slice).collect();
            TestCauchy.reconstruct_into(k, m, &all, &mut outs).unwrap();
        }
        assert_eq!(back, data, "{case}: rebuilt");
        seen.push(case.to_owned());
    }
    assert_eq!(
        seen,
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

/// Config rows of `ec_layout`. DENY: malformed values, k = 0, m = 0, k + m above 16, no `drive_writers`, fewer pool
/// roots than k + m. ALLOW: 4+2 with drive_writers and 6 roots (and the 16-member edge).
#[test]
fn ec_layout_rules() {
    for raw in [
        "", "4", "4+", "+2", "4-2", "a+b", "4+2+1", " 4+2", "4+2 ", "0004+2",
    ] {
        assert!(parse_layout(raw, true, 16).is_err(), "{raw:?} is malformed");
    }
    assert_eq!(parse_layout("0+2", true, 16), Err("k must be at least 1"));
    assert!(
        parse_layout("4+0", true, 16)
            .unwrap_err()
            .starts_with("m must")
    );
    assert_eq!(
        parse_layout("15+2", true, 16),
        Err("k + m must be at most 16")
    );
    assert!(
        parse_layout("4+2", false, 6)
            .unwrap_err()
            .contains("drive_writers")
    );
    assert!(
        parse_layout("4+2", true, 5)
            .unwrap_err()
            .contains("pool roots")
    );
    assert_eq!(parse_layout("4+2", true, 6), Ok(EcLayout { k: 4, m: 2 }));
    assert_eq!(parse_layout("14+2", true, 16), Ok(EcLayout { k: 14, m: 2 }));
    // q125 (#2413 review M1): m + 1 copies must fit one directory entry's placements. DENY: m = 8 (8+8, inside the
    // 16-member bound) is refused at config load; ALLOW: m = 7 is the largest m whose m + 1 copies fit
    let max = nv_stx_metadata::records::record_directory::MAX_PLACEMENTS;
    assert_eq!(max, 8, "the SEAM-03 directory bound this rule derives from");
    assert!(
        parse_layout("8+8", true, 16)
            .unwrap_err()
            .starts_with("m must be at most 7")
    );
    assert_eq!(parse_layout("9+7", true, 16), Ok(EcLayout { k: 9, m: 7 }));
}

/// The setup of a layout with its coder. DENY: a layout with no coder refuses the start, naming the keys; a coder of
/// another scheme is refused too. ALLOW: no layout needs no coder; a layout with the 0x8001 coder starts.
#[test]
fn a_layout_without_a_coder_refuses_the_start() {
    let l = EcLayout { k: 4, m: 2 };
    let e = setup(Some(l), None).unwrap_err();
    assert!(
        e.contains("ec_layout") && e.contains("no parity coder") && e.contains("ec_provider"),
        "{e}"
    );
    assert!(setup(None, None).unwrap().is_none());
    let s = setup(Some(l), Some(test_coder())).unwrap().unwrap();
    assert_eq!(s.layout, l);
    struct Other;
    impl ParityCoder for Other {
        fn scheme(&self) -> (u16, u16) {
            (0x8002, 1)
        }
        fn encode(&self, _: u8, _: u8, _: CoderBufs) -> Result<CoderBufs, NvStxError> {
            Err(bad())
        }
        fn reconstruct(&self, _: u8, _: u8, _: u64, _: CoderBufs) -> Result<CoderBufs, NvStxError> {
            Err(bad())
        }
    }
    assert!(setup(Some(l), Some(Arc::new(Other))).is_err());
}

/// S4.12 slice 2, XO condition 3: with the key off the write setup never calls the loader. [`at_start`] with
/// `[ec_provider]` naming a library that does not exist and no `ec_layout` builds no write setup (an open would fail:
/// nothing was opened; since S4.32 S4e-3 that provider is the read/repair-only decoder's, [`read_coder_at_start`], tested
/// in `s432_s4e3_the_decoder_is_loaded_whatever_the_write_layout`); the same provider with the layout set is opened,
/// and its absence refuses the start, naming the key. A layout without a provider is refused.
#[test]
fn the_key_off_never_calls_the_loader() {
    let l = EcLayout { k: 4, m: 2 };
    let absent = EcProviderConfig {
        library: std::path::PathBuf::from("/nonexistent/nvstx-s412/libnv_stx_cp_012_ec.so"),
        sha256: [0x5A; 32],
    };
    assert!(at_start(None, Some(&absent)).unwrap().is_none());
    assert!(at_start(None, None).unwrap().is_none());
    let e = at_start(Some(l), Some(&absent)).unwrap_err();
    assert!(
        e.contains("ec_provider") && e.contains("cannot open"),
        "{e}"
    );
    let e = at_start(Some(l), None).unwrap_err();
    assert!(e.contains("no parity coder"), "{e}");
}

/// S4.32 S4e-3 (SEAM-04 owner ruling OD-PF-14 (b), 21 November 2026): the decoder the GET engine and the reclaimer take
/// ([`decoder`], as `ExecHost`'s spawn computes it from both starts' [`at_start`] and [`read_coder_at_start`]).
/// - DENY: without `[ec_provider]` nothing is loaded and there is no decoder, with or without `ec_layout` (the layout
///   alone is refused by `at_start`, as before).
/// - ALLOW (fail closed): `[ec_provider]` without `ec_layout` opens the library, so one that cannot be loaded refuses
///   the start naming the key; it is never skipped. The real library decodes in
///   `ec_tests::s4e3::s432_s4e3_allow_a_node_switched_back_to_copies_still_decodes_and_repairs_its_stripes`.
/// - PRESERVE: with `ec_layout` set the read path takes the write setup's coder and nothing is loaded a second time
///   (the absent library is not opened by `read_coder_at_start`).
#[test]
fn s432_s4e3_the_decoder_is_loaded_whatever_the_write_layout() {
    let l = EcLayout { k: 4, m: 2 };
    let absent = EcProviderConfig {
        library: std::path::PathBuf::from("/nonexistent/nvstx-s4e3/libnv_stx_cp_012_ec.so"),
        sha256: [0x5A; 32],
    };
    // DENY
    assert!(!holds_ec_members(None) && holds_ec_members(Some(&absent)));
    assert!(read_coder_at_start(None, None).unwrap().is_none());
    assert!(read_coder_at_start(Some(l), None).unwrap().is_none());
    assert!(decoder(None, None).is_none());
    // ALLOW, fail closed: the named decoder is opened without a layout
    let e = read_coder_at_start(None, Some(&absent))
        .err()
        .expect("a named decoder is loaded");
    assert!(
        e.contains("ec_provider") && e.contains("cannot open"),
        "{e}"
    );
    let read = test_coder();
    let d = decoder(None, Some(&read)).expect("the read/repair-only decoder");
    assert!(Arc::ptr_eq(&d, &read));
    // PRESERVE: the write layout's coder serves reads; nothing else is loaded
    assert!(
        read_coder_at_start(Some(l), Some(&absent))
            .unwrap()
            .is_none()
    );
    let write = setup(Some(l), Some(test_coder())).unwrap().unwrap();
    let d = decoder(Some(&write), None).expect("the write coder");
    assert!(Arc::ptr_eq(&d, &write.coder));
}

/// S4.32 S5 (XO, 22 Nov 2026): the start-up protection line. Without `ec_layout`, one copy on this node and no pool or
/// server loss tolerated; with `4+2` (parsed as the operator writes it) and `2+1`, the configured k and m, `m + 1`
/// copies of an uncoded body (Rob q125) and `m` pool losses, still on this node with no server loss tolerated. The
/// message the S6.29 kit greps for is pinned.
#[test]
fn s432_s5_the_startup_line_names_the_protection_in_effect() {
    use super::{PROTECTION_LINE, Protection, protection};
    assert_eq!(PROTECTION_LINE, "storage protection in effect");
    assert_eq!(
        protection(None),
        Protection {
            layout: "copies",
            copies: 1,
            ec_k: 0,
            ec_m: 0,
            pools_tolerated: 0,
            servers_tolerated: 0,
            domain: "node",
        }
    );
    let four_two = parse_layout("4+2", true, 6).unwrap();
    assert_eq!(
        protection(Some(four_two)),
        Protection {
            layout: "ec",
            copies: 3,
            ec_k: 4,
            ec_m: 2,
            pools_tolerated: 2,
            servers_tolerated: 0,
            domain: "node",
        }
    );
    let p = protection(Some(EcLayout { k: 2, m: 1 }));
    assert_eq!(
        (p.layout, p.copies, p.ec_k, p.ec_m, p.pools_tolerated),
        ("ec", 2, 2, 1, 1)
    );
    assert_eq!((p.servers_tolerated, p.domain), (0, "node"));
}

/// S4.32 S4e, CP-012 for the cluster layout when its effective layout is EC (the gate open AND an EC key value), and,
/// S4e-3 (SEAM-04 owner ruling OD-PF-14 (b), nv-stx5's MED-1 on #3996), whenever the node holds EC members
/// (`[ec_provider]`), whatever the cluster layout. `[ec_provider]` names a library that does not exist, so an open
/// fails: the oracle of whether the loader is reached.
/// - PRESERVE / DENY (no EC members): without `[ec_provider]`, the gate closed (main's constant) under every key value
///   and the gate open with `replica3` load nothing and refuse nothing; a 1-member `local-dev` start without
///   `ec_layout` and without `[ec_provider]` (main's `at_start`, then this) is not refused and installs no coder.
/// - ALLOW (S4e-3): with `[ec_provider]`, the gate closed or `replica3` still gives the cluster coder: the node's
///   decoder when one is loaded (reused, no second load), else the loader is reached (the absent library refuses the
///   start, naming the key: never skipped).
/// - DENY: the gate open under `ec4p2` or `ec4p2-from6` reaches the loader (the absent library refuses the start, naming
///   the key), and without `[ec_provider]` refuses the start. ALLOW: with `ec_layout` loaded, its coder is reused (one
///   load per process).
#[test]
fn s432_s4e_cp012_is_loaded_only_when_the_cluster_layout_is_ec() {
    use nv_stx_topology::layout::DefaultLayout::{Ec4p2, Ec4p2From6, Replica3};

    use super::{EC_GATE_OPEN, cluster_coder_at_start, cluster_layout_is_ec};
    let absent = EcProviderConfig {
        library: std::path::PathBuf::from("/nonexistent/nvstx-s4e/libnv_stx_cp_012_ec.so"),
        sha256: [0x5A; 32],
    };
    assert!(
        !std::hint::black_box(EC_GATE_OPEN),
        "the EC gate is closed on main"
    );
    let refused = |ec: bool| match cluster_coder_at_start(ec, None, Some(&absent)) {
        Err(e) => e,
        Ok(_) => panic!("the absent library loaded"),
    };
    let decoder = test_coder();
    let not_ec = [Ec4p2, Ec4p2From6, Replica3]
        .map(|key| (key, cluster_layout_is_ec(key, EC_GATE_OPEN)))
        .into_iter()
        .chain([(Replica3, cluster_layout_is_ec(Replica3, true))]);
    for (key, ec) in not_ec {
        assert!(!ec, "{key:?}: gate closed, or open with no EC key value");
        // no EC members: nothing loaded, nothing refused
        assert!(cluster_coder_at_start(ec, None, None).unwrap().is_none());
        assert!(
            cluster_coder_at_start(ec, Some(&decoder), None)
                .unwrap()
                .is_none()
        );
        // S4e-3: EC members ([ec_provider]): the node's decoder, else the loader is reached
        let kept = cluster_coder_at_start(ec, Some(&decoder), Some(&absent))
            .unwrap()
            .expect("the decoder of the members the node holds");
        assert!(Arc::ptr_eq(&kept, &decoder), "{key:?}: reused");
        let e = refused(ec);
        assert!(
            e.contains("ec_provider") && e.contains("cannot open"),
            "{key:?}: {e}"
        );
    }
    // the 1-member local-dev start of main: no ec_layout, no [ec_provider]
    let local = at_start(None, None).unwrap();
    assert!(local.is_none());
    assert!(
        cluster_coder_at_start(
            cluster_layout_is_ec(Ec4p2, EC_GATE_OPEN),
            super::decoder(local.as_ref(), None).as_ref(),
            None
        )
        .unwrap()
        .is_none()
    );
    for key in [Ec4p2, Ec4p2From6] {
        let ec = cluster_layout_is_ec(key, true);
        assert!(ec, "{key:?}: gate open");
        let e = match cluster_coder_at_start(ec, None, Some(&absent)) {
            Err(e) => e,
            Ok(_) => panic!("{key:?}: the absent library loaded"),
        };
        assert!(
            e.contains("ec_provider") && e.contains("cannot open"),
            "{e}"
        );
        let e = match cluster_coder_at_start(ec, None, None) {
            Err(e) => e,
            Ok(_) => panic!("{key:?}: no provider, yet a coder"),
        };
        assert!(e.contains("no parity coder"), "{e}");
    }
    let node_local = setup(Some(EcLayout { k: 4, m: 2 }), Some(test_coder()))
        .unwrap()
        .unwrap();
    let reused = cluster_coder_at_start(true, Some(&node_local.coder), Some(&absent))
        .unwrap()
        .unwrap();
    assert!(Arc::ptr_eq(&reused, &node_local.coder));
}

/// S4.32 S5e part 2 item 1: ONE EC gate. A source scan of this crate's `src/`: exactly one file defines
/// `const EC_GATE_OPEN` (code, not comments), and it is `src/ec.rs`; S5's W1 placement (`exec/cross_server.rs`) imports
/// that constant, so flipping it opens the write layout and the placement together.
/// - DENY: a second `const EC_GATE_OPEN` anywhere in `src/` (a test module too) fails the scan.
/// - ALLOW: `src/ec.rs` defines it and `exec/cross_server.rs` names `crate::ec::EC_GATE_OPEN`.
#[test]
fn s432_s5e_one_ec_gate() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    // non-vacuity: the walk saw this crate's tree
    assert!(
        files.len() > 50,
        "{} files under {}",
        files.len(),
        src.display()
    );
    let code = |text: &str, needle: &str| {
        text.lines()
            .any(|l| l.split("//").next().unwrap_or("").contains(needle))
    };
    // built, so this scan's own source is not a match
    let definition = ["const ", "EC_GATE_OPEN"].concat();
    let mut defining: Vec<String> = files
        .iter()
        .filter(|f| code(&std::fs::read_to_string(f).unwrap(), &definition))
        .map(|f| f.strip_prefix(&src).unwrap().display().to_string())
        .collect();
    defining.sort();
    assert_eq!(
        defining,
        vec!["ec.rs".to_string()],
        "exactly one EC gate, in src/ec.rs"
    );
    let cross = std::fs::read_to_string(src.join("exec/cross_server.rs")).unwrap();
    assert!(
        code(&cross, "use crate::ec::EC_GATE_OPEN;"),
        "S5's W1 placement reads THE gate"
    );
}
