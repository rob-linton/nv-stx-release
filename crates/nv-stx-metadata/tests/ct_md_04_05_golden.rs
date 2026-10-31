//! CT-MD-04 / CT-MD-05 (key and value-header parts): golden fixtures under `schemas/records/md/fixtures/`, hand-laid
//! from SEAM-03 §3.4/§3.5 by the independent reference in `tools/fixture-ref/md.py` (F24). Every `ok` fixture must
//! decode, every negative fixture must be rejected with its `expect:` code, and the loader must find every fixture
//! (an empty directory never passes).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_metadata::key::{KeyBuf, prefix_range, read_header};
use nv_stx_metadata::value::{ValueProtection, decode_value};
use std::path::PathBuf;

struct Fixture {
    name: String,
    meta: Vec<(String, String)>,
    bytes: Vec<u8>,
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect()
}

fn load(dir: &str) -> Vec<Fixture> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures")
        .join(dir);
    let mut out = Vec::new();
    for e in std::fs::read_dir(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display())) {
        let p = e.unwrap().path();
        let text = std::fs::read_to_string(&p).unwrap();
        let mut meta = Vec::new();
        let mut bytes = Vec::new();
        for line in text.lines() {
            if let Some(m) = line.strip_prefix("# ") {
                if let Some((k, v)) = m.split_once(": ") {
                    meta.push((k.to_string(), v.to_string()));
                }
            } else {
                bytes.extend(hex(line.split('#').next().unwrap()));
            }
        }
        out.push(Fixture {
            name: p.file_name().unwrap().to_string_lossy().into(),
            meta,
            bytes,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn get<'a>(f: &'a Fixture, k: &str) -> &'a str {
    &f.meta
        .iter()
        .find(|(mk, _)| mk == k)
        .unwrap_or_else(|| panic!("{}: no {k}", f.name))
        .1
}

#[test]
fn ct_md_04_key_fixtures() {
    let fx = load("key/v1");
    assert_eq!(fx.len(), 5, "fixture set changed or missing");
    for f in &fx {
        let res = (|| {
            let (h, mut r) = read_header(&f.bytes)?;
            match get(f, "tuple") {
                "header-only" => {}
                _ => {
                    r.id()?;
                    r.esc()?;
                }
            }
            r.finish().map(|()| h)
        })();
        match get(f, "expect") {
            "ok" => {
                let h = res.unwrap_or_else(|e| panic!("{}: {e}", f.name));
                assert_eq!(h.family, 0x10);
            }
            code => assert_eq!(res.err().map(|e| e.code()), Some(code), "{}", f.name),
        }
    }
    // the encoder reproduces the worked example byte for byte (SEAM-03 §3.4.8)
    let mut k = KeyBuf::namespace(&[0x11; 16], &[0x22; 16], 0x10).unwrap();
    k.id(&[0x33; 16]).unwrap();
    let h = k.as_bytes().to_vec();
    k.esc(b"a/b\0c");
    let worked = fx
        .iter()
        .find(|f| f.name == "object-head-worked-example.hex")
        .unwrap();
    assert_eq!(k.finish().unwrap(), worked.bytes);
    // and the LIST range the example states for prefix a/: [... 61 2F, ... 61 30)
    let r = prefix_range(&h, b"a/").unwrap();
    assert_eq!(r.start, [&h[..], &[0x61, 0x2F][..]].concat());
    assert_eq!(r.end, [&h[..], &[0x61, 0x30][..]].concat());
}

#[test]
fn ct_md_05_value_header_fixtures() {
    let fx = load("value-header/v1");
    assert_eq!(fx.len(), 5, "fixture set changed or missing");
    let mut ok = 0;
    for f in &fx {
        let key = hex(get(f, "key"));
        let (kh, _) = read_header(&key).unwrap();
        let res = decode_value(&kh, &f.bytes, &[]);
        match get(f, "expect") {
            "ok" => {
                let v = res.unwrap_or_else(|e| panic!("{}: {e}", f.name));
                assert_eq!(v.header.protection, ValueProtection::None);
                assert_eq!((v.header.schema_id, v.header.record_revision), (0x0301, 7));
                assert_eq!(v.body, vec![0x08, 0x07]);
                ok += 1;
            }
            code => assert_eq!(res.err().map(|e| e.code()), Some(code), "{}", f.name),
        }
    }
    assert_eq!(ok, 1, "the positive control must decode");
}
