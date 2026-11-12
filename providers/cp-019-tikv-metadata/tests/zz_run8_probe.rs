//! Scratch probe (lane nv-stx7, S1.23 run 8; never committed): does CP-019's product door accept run 8's catalog N+1
//! under storage's own trust bundle and root pin, as storage's start does (`catalog_source::load`)?
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use nv_stx_cp_019_tikv_metadata::catalog::{Catalog, SignedCatalog};
use std::path::Path;

#[test]
fn run8_catalog_n1_loads_under_storage_s_bundle() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../probe-run8");
    let pin_hex = "085c2232f68d35fca4e1dd8a48403dd221b82097b4459d2d675b035d14263f1f";
    let mut pin = [0u8; 32];
    for (i, b) in pin.iter_mut().enumerate() {
        *b = u8::from_str_radix(&pin_hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    let bundle_bytes = std::fs::read(dir.join("trust-bundle.cbor")).unwrap();
    let bundle = nv_stx_identity::trust::verify_trust_bundle(&bundle_bytes, &pin);
    println!("PROBE bundle: {:?}", bundle.as_ref().map(|_| "verified"));
    let bundle = bundle.unwrap();
    for floor in [1u64, 2] {
        match Catalog::load_signed(&dir.join("catalog-n1.cbor"), &bundle, floor) {
            Ok(c) => {
                println!("PROBE floor {floor}: OK generation {:?}", c.generation());
                println!("PROBE endpoints {:?}", c.endpoints());
                println!("PROBE assignments {:?}", c.assignments());
            }
            Err(e) => println!("PROBE floor {floor}: REFUSED {e} / {e:?}"),
        }
    }
}
