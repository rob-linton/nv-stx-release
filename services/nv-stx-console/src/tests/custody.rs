//! WP-D3-29 task 7a, console key custody (SEAM-23 INV-CON-48; nv-stx3's rulings D329k-K1..K4).
//!
//! - K1 DENY: a state directory where one console key file is a byte copy of another (written by the test at 0600:
//!   `console-tls` = `device-mgmt-ca`, `console-tls-anchor` = `console-tls`, `desired-state` = `console-tls-anchor`,
//!   and the issuer's own pair `desired-state` = `device-mgmt-ca`) makes `serve` refuse with exit 78, naming both keys
//!   and no key bytes, before any certificate file changes.
//! - K1 ALLOW: `init` then `serve` serves, and a restart serves again.
//! - K2 ALLOW: after `init` and one `serve` start, `keys show` prints the four keys with distinct SPKI hashes (the TLS
//!   and anchor hashes equal those of the certificates `serve` wrote, an independent source), `distinct: yes`, exit 0,
//!   and none of the key files' bytes in base64 or hex, and no path.
//! - K2 DENY: a duplicate is `distinct: no (..)` and 78; a 0644 key file and a symlinked key file are custody refusals
//!   (the store's rule) and 78, the files left as they were; on an `init`-only directory the anchor is `absent` and
//!   nothing is created (the directory listing is unchanged).

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_identity::keystore::{FileKeyStore, key_path};
use nv_stx_identity::peer_binding::leaf_spki_sha256;

use super::PASSWORD;
use crate::api::enroll::b64;
use crate::api::issuer::{DESIRED_STATE_KEY, DEVICE_CA_KEY};
use crate::custody::{CONSOLE_KEYS, show};
use crate::store::tests::scratch;
use crate::{
    ANCHOR_KEY, ANCHOR_META_FILE, EX_CONFIG, Failure, KEYS_DIR, LEAF_CERT_FILE, TLS_CERT_FILE,
    TLS_KEY, init, prepare,
};

/// `prepare` binds nothing, so any non-zero port does.
fn addr() -> SocketAddr {
    "127.0.0.1:18443".parse().unwrap()
}

fn key_file(d: &Path, name: &str) -> PathBuf {
    key_path(&FileKeyStore::open(d.join(KEYS_DIR)).unwrap(), name)
}

/// `init`, and with `serve_once` one `serve` start (which creates the anchor key and writes the certificates).
fn bed(tag: &str, serve_once: bool) -> PathBuf {
    let d = scratch(tag);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    if serve_once {
        assert!(
            prepare(&d, addr(), None, PasswordPolicy::FLOOR).is_ok(),
            "the first serve"
        );
    }
    d
}

/// Replaces key `dst` with a byte copy of key `src`, written by the test at 0600.
fn plant_copy(d: &Path, src: &str, dst: &str) {
    let bytes = std::fs::read(key_file(d, src)).unwrap();
    let to = key_file(d, dst);
    std::fs::remove_file(&to).unwrap();
    std::fs::write(&to, &bytes).unwrap();
    std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every encoding of every console key file's bytes a report could leak: standard and URL base64, lower and upper hex.
fn key_encodings(d: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for name in CONSOLE_KEYS {
        if let Ok(bytes) = std::fs::read(key_file(d, name)) {
            let h = hex(&bytes);
            out.extend([b64(&bytes, false), b64(&bytes, true), h.to_uppercase(), h]);
        }
    }
    out
}

/// The state directory's tree: every entry's relative path, size and mode.
fn listing(d: &Path) -> Vec<(PathBuf, u64, u32)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, u64, u32)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            out.push((
                p.strip_prefix(root).unwrap().to_path_buf(),
                m.len(),
                m.permissions().mode(),
            ));
            if m.is_dir() {
                walk(root, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(d, d, &mut out);
    out.sort();
    out
}

/// The bytes of the files `serve` writes, to prove a refusal changed none of them.
fn cert_files(d: &Path) -> Vec<Option<Vec<u8>>> {
    [TLS_CERT_FILE, ANCHOR_META_FILE, LEAF_CERT_FILE]
        .iter()
        .map(|f| std::fs::read(d.join(f)).ok())
        .collect()
}

#[test]
fn serve_refuses_any_two_console_keys_that_are_the_same_key() {
    // (copied from, copied over, the pair the refusal names in check order)
    for (src, dst, pair) in [
        (DEVICE_CA_KEY, TLS_KEY, (TLS_KEY, DEVICE_CA_KEY)),
        (TLS_KEY, ANCHOR_KEY, (TLS_KEY, ANCHOR_KEY)),
        (
            ANCHOR_KEY,
            DESIRED_STATE_KEY,
            (ANCHOR_KEY, DESIRED_STATE_KEY),
        ),
        // the issuer's own pair, through the same rule
        (
            DEVICE_CA_KEY,
            DESIRED_STATE_KEY,
            (DEVICE_CA_KEY, DESIRED_STATE_KEY),
        ),
    ] {
        let d = bed("custody-k1-deny", true);
        plant_copy(&d, src, dst);
        let before = cert_files(&d);
        let leaks = key_encodings(&d);
        let Err(Failure(code, msg)) = prepare(&d, addr(), None, PasswordPolicy::FLOOR) else {
            panic!("{dst} = {src}: serve must refuse");
        };
        assert_eq!(code, EX_CONFIG, "{dst} = {src}: exit 78 ({msg})");
        assert!(
            msg.contains(&format!(
                "the {} and {} keys are the same key",
                pair.0, pair.1
            )),
            "{dst} = {src}: names the pair: {msg}"
        );
        for l in &leaks {
            assert!(
                !msg.contains(l.as_str()),
                "{dst} = {src}: no key bytes in {msg}"
            );
        }
        assert_eq!(
            cert_files(&d),
            before,
            "{dst} = {src}: no certificate written before the refusal"
        );
        assert!(
            prepare(&d, addr(), None, PasswordPolicy::FLOOR).is_err(),
            "{dst} = {src}: a second serve refuses too"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn a_fresh_console_serves_and_restarts_with_distinct_keys() {
    let d = bed("custody-k1-allow", true);
    assert!(
        prepare(&d, addr(), None, PasswordPolicy::FLOOR).is_ok(),
        "restart"
    );
    let (_, verdict) = show(&d);
    assert!(verdict.is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn keys_show_prints_each_key_once_with_distinct_hashes_and_no_key_bytes() {
    let d = bed("custody-k2-allow", true);
    let leaks = key_encodings(&d);
    let (out, verdict) = show(&d);
    assert!(verdict.is_ok(), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    let mut hashes = Vec::new();
    for (line, name) in lines.iter().zip(CONSOLE_KEYS) {
        let w: Vec<&str> = line.split(' ').collect();
        assert_eq!(w.len(), 6, "{line}");
        assert_eq!(
            (w[0], w[1], w[2], w[4], w[5]),
            (name, "ecdsa-p256-sha256", "spki_sha256", "custody", "ok"),
            "{line}"
        );
        assert!(
            w[3].len() == 64
                && w[3]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{line}"
        );
        hashes.push(w[3].to_owned());
    }
    assert_eq!(lines[4], "distinct: yes");
    let mut unique = hashes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 4, "four distinct hashes: {out}");
    // the independent source: the certificates serve wrote carry the TLS key (leaf) and the anchor key (anchor)
    let leaf = std::fs::read(d.join(LEAF_CERT_FILE)).unwrap();
    let anchor = std::fs::read(d.join(TLS_CERT_FILE)).unwrap();
    assert_eq!(
        hashes[0],
        hex(&leaf_spki_sha256(&leaf).unwrap()),
        "console-tls = the leaf's key"
    );
    assert_eq!(
        hashes[1],
        hex(&leaf_spki_sha256(&anchor).unwrap()),
        "anchor = the anchor's key"
    );
    // no private bytes, in any encoding, and no path
    assert_eq!(leaks.len(), 16, "four key files, four encodings each");
    for l in &leaks {
        assert!(
            !out.contains(l.as_str()),
            "a key file's bytes in the report"
        );
    }
    assert!(!out.contains('/'), "no path in the report: {out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn keys_show_refuses_a_duplicate_a_loose_mode_and_a_symlink() {
    // a duplicate: every key is readable, the pair is named, exit 78
    let d = bed("custody-k2-dup", true);
    plant_copy(&d, DEVICE_CA_KEY, TLS_KEY);
    let (out, verdict) = show(&d);
    assert!(
        out.ends_with("distinct: no (console-tls = device-mgmt-ca)\n"),
        "{out}"
    );
    assert_eq!(out.matches(" custody ok\n").count(), 4, "{out}");
    assert!(matches!(verdict, Err(Failure(EX_CONFIG, _))), "{out}");
    let _ = std::fs::remove_dir_all(&d);

    // a 0644 key file: the store's custody refusal, never repaired
    let d = bed("custody-k2-mode", true);
    let tls = key_file(&d, TLS_KEY);
    std::fs::set_permissions(&tls, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (out, verdict) = show(&d);
    assert!(out.starts_with("console-tls custody refused: "), "{out}");
    assert!(out.contains("not mode 0600"), "{out}");
    assert!(
        out.ends_with("distinct: unknown (custody refused)\n"),
        "{out}"
    );
    assert!(matches!(verdict, Err(Failure(EX_CONFIG, _))), "{out}");
    let mode = std::fs::metadata(&tls).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "the file is left as it was");
    let _ = std::fs::remove_dir_all(&d);

    // a symlinked key file (to another console key): refused, never followed
    let d = bed("custody-k2-link", true);
    let ds = key_file(&d, DESIRED_STATE_KEY);
    std::fs::remove_file(&ds).unwrap();
    std::os::unix::fs::symlink(key_file(&d, DEVICE_CA_KEY), &ds).unwrap();
    let (out, verdict) = show(&d);
    assert!(out.contains("desired-state custody refused: "), "{out}");
    assert!(out.contains("not a regular file"), "{out}");
    assert!(!out.contains("distinct: yes"), "{out}");
    assert!(matches!(verdict, Err(Failure(EX_CONFIG, _))), "{out}");
    assert!(
        std::fs::symlink_metadata(&ds)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn keys_show_on_an_init_only_console_reports_the_anchor_absent_and_creates_nothing() {
    let d = bed("custody-k2-fresh", false);
    let before = listing(&d);
    let (out, verdict) = show(&d);
    assert!(verdict.is_ok(), "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    assert_eq!(lines[1], "console-tls-anchor absent");
    for i in [0, 2, 3] {
        assert!(lines[i].ends_with(" custody ok"), "{out}");
    }
    assert_eq!(lines[4], "distinct: yes");
    assert_eq!(listing(&d), before, "keys show creates nothing");
    assert!(!key_file(&d, ANCHOR_KEY).exists());
    let _ = std::fs::remove_dir_all(&d);

    // no key store at all: refused, and still nothing created
    let d = scratch("custody-k2-none");
    let (out, verdict) = show(&d);
    assert!(out.is_empty());
    assert!(matches!(verdict, Err(Failure(EX_CONFIG, _))));
    assert!(!d.join(KEYS_DIR).exists());
    let _ = std::fs::remove_dir_all(&d);
}
