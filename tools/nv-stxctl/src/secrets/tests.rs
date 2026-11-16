//! The secret sources' tests (S2.19 slice 2; plan §2 rule 6, D3). Key handling, so each source has its DENY half (the
//! protected case refused) and its ALLOW half (the legitimate case works).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

static N: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvstxctl-secrets-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// An executable stand-in for the SSM helper with `body` as its shell script; its argv goes to `<d>/argv` and the
/// names of its environment to `<d>/env`.
fn helper(d: &Path, body: &str) -> PathBuf {
    let p = d.join("helper.sh");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nenv > '{}'\n{body}\n",
        d.join("argv").display(),
        d.join("env").display()
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    p
}

fn r(helper: &Path, name: &str) -> SsmRef {
    SsmRef {
        helper: helper.to_owned(),
        name: name.to_owned(),
    }
}

const VALUE: &str = "ssm-value-fake-not-a-secret";

/// ALLOW: the helper is run as `<helper> get <name> --out -`; its stdout (one trailing newline stripped) is the secret;
/// the value is on neither its argv nor its environment.
#[test]
fn the_helper_s_stdout_is_the_secret() {
    let d = tmp("ok");
    let h = helper(&d, &format!("printf '%s\\n' '{VALUE}'"));
    let w = fetch(&r(&h, "/nottracked/lab/pw")).unwrap();
    assert_eq!(w.0, VALUE.as_bytes());
    let argv = std::fs::read_to_string(d.join("argv")).unwrap();
    assert_eq!(argv, "get\n/nottracked/lab/pw\n--out\n-\n");
    let env = std::fs::read_to_string(d.join("env")).unwrap();
    assert!(!env.contains(VALUE) && !argv.contains(VALUE));
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: a failing helper, an empty answer, an oversized one, a helper that never finishes (killed at the limit) and
/// a relative helper path are refused; every message names the parameter, never a value.
#[test]
fn a_failing_or_unbounded_helper_is_refused() {
    let name = "/nottracked/lab/pw";
    // `Wiped` has no `Debug` (it holds a secret), so the refusal is taken by hand
    let refused = |r: Result<Wiped, String>| match r {
        Ok(_) => panic!("the source was accepted"),
        Err(e) => e,
    };
    for (body, needle) in [
        (format!("printf '%s\\n' '{VALUE}'; exit 1"), "failed"),
        ("exit 0".to_owned(), "empty"),
        (
            "head -c 5000 /dev/zero | tr '\\0' 'a'".to_owned(),
            "larger than",
        ),
    ] {
        // a helper of its own per case, never one rewritten in place
        let d = tmp("deny");
        let h = helper(&d, &body);
        let e = refused(fetch(&r(&h, name)));
        assert!(e.contains(name) && e.contains(needle), "{body}: {e}");
        assert!(!e.contains(VALUE), "{e}");
        let _ = std::fs::remove_dir_all(d);
    }
    let d = tmp("slow");
    let h = helper(&d, "sleep 5");
    let e = refused(fetch_within(&r(&h, name), Duration::from_millis(300)));
    assert!(e.contains("did not finish"), "{e}");
    let e = refused(fetch(&r(Path::new("bin/helper.sh"), name)));
    assert!(e.contains("ssm_helper"), "{e}");
    let _ = std::fs::remove_dir_all(d);
}

/// DENY: a name that could be read as an option or looks like a token is refused and not echoed. ALLOW: an SSM path.
#[test]
fn a_parameter_name_is_checked_and_never_echoed() {
    assert_eq!(
        ssm_name("--password-ssm", "/nottracked/lab/pw").unwrap(),
        "/nottracked/lab/pw"
    );
    for bad in ["", "-x", "--out", "nvx1a_hunter2fake", "a b", "a;b", "a\nb"] {
        assert!(ssm_name("--password-ssm", bad).is_err(), "{bad:?}");
    }
    let e = ssm_name("--password-ssm", "nvx1a_hunter2fake").unwrap_err();
    assert!(!e.contains("hunter2fake"), "{e}");
}

/// `--secret-out`. DENY: an existing file or symlink (dangling or not) is refused and left as it was. ALLOW: a new
/// path is created 0600 and holds exactly the secret and a newline; a reservation never written is removed.
#[test]
fn secret_out_is_a_new_0600_file_only() {
    let d = tmp("out");
    let taken = d.join("taken");
    std::fs::write(&taken, "x").unwrap();
    let dangling = d.join("dangling");
    std::os::unix::fs::symlink(d.join("nowhere"), &dangling).unwrap();
    let to_file = d.join("to-file");
    std::os::unix::fs::symlink(&taken, &to_file).unwrap();
    for p in [&taken, &dangling, &to_file] {
        let e = SecretOut::create(p).unwrap_err();
        assert!(e.contains("existing path is refused"), "{e}");
    }
    assert_eq!(std::fs::read(&taken).unwrap(), b"x");
    assert!(!d.join("nowhere").exists());
    let p = d.join("secret");
    let s = SecretOut::create(&p).unwrap();
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    s.write(VALUE.as_bytes()).unwrap();
    assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("{VALUE}\n"));
    let unused = d.join("unused");
    drop(SecretOut::create(&unused).unwrap());
    assert!(!unused.exists(), "an unwritten reservation is removed");
    let _ = std::fs::remove_dir_all(d);
}
