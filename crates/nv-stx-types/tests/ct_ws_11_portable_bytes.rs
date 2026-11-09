//! CT-WS-11 (SEAM-01): portable codecs produce byte-identical output on aarch64 and x86_64.
//!
//! Two halves:
//! - **Cross-architecture bytes.** [`manifest`] encodes a fixed set of DM-CBE/1 values (SEAM-02 §3.16: integers
//!   big-endian, length-prefixed names and byte strings, struct headers, options, sorted sets, typed IDs, object keys,
//!   principal homes, action IDs, artifact digests) and compares the lines with `tests/vectors/ct-ws-11-manifest.txt`.
//!   That golden file was produced on the x86_64 builder; the oracle is the other architecture: the same test run on
//!   the native aarch64 builder (`offcard_build.py test --package nv-stx-types --test ct_ws_11_portable_bytes`) must
//!   reproduce it byte for byte. With `NVSTX_CT_WS_11_OUT` set (the runner's `--sample`), the test also writes the
//!   lines it computed, so the two architectures' outputs can be compared as files. Every other portable crate's
//!   golden tests run on both architectures through the train (x86_64) and `train.sh arm-main` (aarch64).
//! - **The negative.** A fixture field written in host byte order is caught: the DM-CBE writer gives the big-endian
//!   golden on every host, while a host-endian writer matches it only on a big-endian host, so on x86_64 and aarch64
//!   (both little-endian) the host-endian field fails the golden, and the bytes it would have on the other byte order
//!   differ from what this host wrote.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use nv_stx_types::ArtifactDigest;
use nv_stx_types::action::ActionId;
use nv_stx_types::canon::{Cbe, StructCode, Writer};
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::PrincipalHome;

const GOLDEN: &str = include_str!("vectors/ct-ws-11-manifest.txt");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn id16(seed: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    for (i, x) in b.iter_mut().enumerate() {
        *x = seed.wrapping_mul(31).wrapping_add(u8::try_from(i).unwrap());
    }
    b
}

fn one(f: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::new();
    f(&mut w);
    w.into_bytes()
}

/// `name hex` lines, in a fixed order.
fn manifest() -> Vec<String> {
    let tenant = TenantId::from_bytes(id16(1)).unwrap();
    let ns = NamespaceId::from_bytes(id16(2)).unwrap();
    let principals: Vec<PrincipalId> = [9u8, 3, 7]
        .iter()
        .map(|s| PrincipalId::from_bytes(id16(*s)).unwrap())
        .collect();
    let rows: Vec<(&str, Vec<u8>)> = vec![
        ("u8", one(|w| w.u8(0xA5))),
        ("u16", one(|w| w.u16(0x0102))),
        ("u16-max", one(|w| w.u16(u16::MAX))),
        ("u32", one(|w| w.u32(0x0A0B_0C0D))),
        ("u64", one(|w| w.u64(0x0102_0304_0506_0708))),
        ("u64-max", one(|w| w.u64(u64::MAX))),
        ("i64-minus-one", one(|w| w.i64(-1))),
        ("i64-min", one(|w| w.i64(i64::MIN))),
        ("i64-positive", one(|w| w.i64(0x0102_0304_0506_0708))),
        (
            "bool",
            one(|w| {
                w.bool(true);
                w.bool(false);
            }),
        ),
        (
            "name8-utf8",
            one(|w| w.name8("bücket-ü".as_bytes()).unwrap()),
        ),
        ("bytes16", one(|w| w.bytes16(&[0xFF, 0x00, 0x7F]).unwrap())),
        (
            "struct-header",
            one(|w| w.struct_header(StructCode::new(0x0201).unwrap(), 3)),
        ),
        ("option-none", one(|w| w.option::<u32>(None))),
        ("option-some", one(|w| w.option(Some(&0xDEAD_BEEF_u32)))),
        ("set-sorted", one(|w| w.set(&[3u64, 1, 2]).unwrap())),
        ("tenant-id", tenant.to_cbe_vec()),
        ("namespace-id", ns.to_cbe_vec()),
        ("principal-set", one(|w| w.set(&principals).unwrap())),
        (
            "object-key",
            ObjectKey::from_wire_bytes("reports/2026/q3 ✓.csv".as_bytes())
                .unwrap()
                .to_cbe_vec(),
        ),
        ("home-system", PrincipalHome::System.to_cbe_vec()),
        ("home-tenant", PrincipalHome::Tenant(tenant).to_cbe_vec()),
        (
            "action-id",
            "mgmt:system.console_bindings.create"
                .parse::<ActionId>()
                .unwrap()
                .to_cbe_vec(),
        ),
        (
            "artifact-digest",
            ArtifactDigest(id16(5).repeat(2).try_into().unwrap()).to_cbe_vec(),
        ),
    ];
    rows.into_iter()
        .map(|(n, b)| format!("{n} {}", hex(&b)))
        .collect()
}

#[test]
fn ct_ws_11_dm_cbe_bytes_match_the_x86_64_golden() {
    let got = manifest();
    if let Some(path) = std::env::var_os("NVSTX_CT_WS_11_OUT") {
        std::fs::write(path, got.join("\n") + "\n").expect("write the sample");
    }
    let want: Vec<&str> = GOLDEN
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        got.len(),
        want.len(),
        "row count; computed:\n{}",
        got.join("\n")
    );
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w, "on {}", std::env::consts::ARCH);
    }
}

#[test]
fn ct_ws_11_a_host_endian_field_is_caught() {
    const FIELD: u32 = 0x0A0B_0C0D;
    let golden = [0x0A, 0x0B, 0x0C, 0x0D]; // DM-CBE: big-endian on every host
    assert_eq!(one(|w| w.u32(FIELD)), golden);
    // a fixture written with the host's byte order
    let host_endian = FIELD.to_ne_bytes();
    assert_eq!(
        host_endian == golden,
        cfg!(target_endian = "big"),
        "on {}",
        std::env::consts::ARCH
    );
    // what a host of the other byte order would have written for the same field: never the same bytes
    let other_order = FIELD.swap_bytes().to_ne_bytes();
    assert_ne!(host_endian, other_order);
    // x86_64 and aarch64 (Linux) are both little-endian: the host-endian fixture fails the golden on both
    if matches!(std::env::consts::ARCH, "x86_64" | "aarch64") {
        assert_ne!(host_endian, golden);
    }
}
