//! `--webhook-destinations` loading (S4.23 slice 2 piece A). DENY: a key file with group or other access, a key outside
//! 24-64 bytes, an unknown key, a bad namespace, name or URL and unusable trust anchors are refused, and no refusal
//! shows the key. The accepted file's HTTPS delivery is CT-level (`nv-stx-scenarios`, which may make certificates).

use std::os::unix::fs::PermissionsExt;

use super::*;

/// A fresh directory with `files` written at the given modes.
fn dir(tag: &str, files: &[(&str, &[u8], u32)]) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-plugin-webhook-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for (name, bytes, mode) in files {
        let p = d.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*mode)).unwrap();
    }
    d
}

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

fn refused(d: &Path) -> String {
    match webhook_destinations(&d.join("d.toml")) {
        Ok(_) => panic!("{} was accepted", d.display()),
        Err(f) => {
            let text = format!("{f:?}");
            assert!(
                !text.contains("0123456789abcdef"),
                "a refusal shows the key: {text}"
            );
            text
        }
    }
}

const ONE: &str = r#"trust_anchors = "ca.pem"
[[destination]]
name = "ops-hook"
url = "https://hooks.example.com/in"
key_file = "k"
"#;

#[test]
fn key_files_with_group_or_other_access_are_refused() {
    for mode in [0o644, 0o640, 0o604, 0o660, 0o606] {
        let d = dir(
            &format!("mode{mode:o}"),
            &[
                ("d.toml", ONE.as_bytes(), 0o644),
                ("k", KEY, mode),
                ("ca.pem", b"x", 0o644),
            ],
        );
        let t = refused(&d);
        assert!(t.contains("group or others"), "{mode:o}: {t}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn bad_files_and_destinations_are_refused() {
    let short = b"0123456789abcdef0123456"; // 23 bytes
    let long = [b'k'; 65];
    let cases: Vec<(&str, String, &[u8], &str)> = vec![
        ("short", ONE.to_owned(), &short[..], "signing key"),
        ("long", ONE.to_owned(), &long[..], "signing key"),
        (
            "unknown",
            format!("{ONE}token = \"x\"\n"),
            KEY,
            "unknown field",
        ),
        (
            "ns",
            format!("{ONE}namespace = \"tn_00000000000000000000000001\"\n"),
            KEY,
            "namespace",
        ),
        ("name", ONE.replace("ops-hook", "Ops Hook"), KEY, "name"),
        ("url", ONE.replace("https://", "http://"), KEY, "URL"),
        ("query", ONE.replace("/in", "/in?token=1"), KEY, "URL"),
    ];
    for (tag, toml, key, needle) in cases {
        let d = dir(
            tag,
            &[
                ("d.toml", toml.as_bytes(), 0o644),
                ("k", key, 0o600),
                ("ca.pem", b"x", 0o644),
            ],
        );
        let t = refused(&d);
        assert!(t.contains(needle), "{tag}: {t}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// DENY: trust anchors that are not PEM certificates refuse the file: the broker never falls back to the OS store.
#[test]
fn unusable_trust_anchors_are_refused() {
    let d = dir(
        "anchors",
        &[
            ("d.toml", ONE.as_bytes(), 0o644),
            ("k", KEY, 0o600),
            ("ca.pem", b"not pem", 0o644),
        ],
    );
    assert!(refused(&d).contains("trust_anchors"));
    let _ = std::fs::remove_dir_all(&d);
}
