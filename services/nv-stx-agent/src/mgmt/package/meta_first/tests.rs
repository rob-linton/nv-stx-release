//! The pure parts of the TPR first install: the inference table, systemd's reply, the rendered bytes, the
//! configuration write and readiness.

use std::sync::Mutex;

use super::*;

fn present() -> Option<String> {
    Some("seen".into())
}

/// Every combination of the five signals: all absent is a first install; (a), (b) and (c) present is a live member
/// whatever (d) and (e) say; every other combination is mixed.
#[test]
fn the_inference_table() {
    for bits in 0u8..32 {
        let on = |i: u8| present().filter(|_| bits & (1 << i) != 0);
        let s = Signals {
            activation: on(0),
            link: on(1),
            unit: on(2),
            broker: on(3),
            endpoints: on(4),
        };
        let want = match bits {
            0 => Inferred::FirstInstall,
            b if b & 0b111 == 0b111 => Inferred::LiveMember,
            _ => {
                assert!(matches!(infer(&s), Inferred::Mixed(_)), "{bits:05b}");
                continue;
            }
        };
        assert_eq!(infer(&s), want, "{bits:05b}");
    }
    let Inferred::Mixed(why) = infer(&Signals {
        broker: present(),
        ..Signals::default()
    }) else {
        panic!("mixed")
    };
    assert!(why.contains("(d) broker answer"), "{why}");
}

/// A unit is absent only when systemd does not find it and no fragment names it; a masked, hand-laid or loaded unit
/// counts; a missing or repeated property does not parse.
#[test]
fn systemd_reply() {
    let seen = |s: &str| unit_seen(s);
    assert_eq!(
        seen("LoadState=not-found\nActiveState=inactive\nFragmentPath=\n"),
        Some(UnitSeen {
            loaded: false,
            active: false
        })
    );
    assert_eq!(
        seen(
            "LoadState=loaded\nActiveState=active\nFragmentPath=/etc/systemd/system/nv-stx-pd.service\n"
        ),
        Some(UnitSeen {
            loaded: true,
            active: true
        })
    );
    assert_eq!(
        seen("LoadState=masked\nActiveState=inactive\nFragmentPath=\n").map(|u| u.loaded),
        Some(true)
    );
    assert_eq!(seen("LoadState=loaded\nActiveState=active\n"), None);
    assert_eq!(
        seen("LoadState=loaded\nLoadState=loaded\nActiveState=active\nFragmentPath=\n"),
        None
    );
}

/// The rendered bytes: loopback only, this member only, the helper-owned data directory, no `[security]`.
#[test]
fn rendered_configuration() {
    let (name, pd) = render(MetaRollTarget::Pd);
    assert_eq!(name, "pd.toml");
    for line in [
        "data-dir = \"/var/lib/nv-stx/pd\"",
        "client-urls = \"http://127.0.0.1:2379\"",
        "peer-urls = \"http://127.0.0.1:2380\"",
        "initial-cluster = \"nv-stx-pd=http://127.0.0.1:2380\"",
        "max-replicas = 1",
    ] {
        assert!(pd.lines().any(|l| l == line), "{line}");
    }
    let (name, tikv) = render(MetaRollTarget::Tikv);
    assert_eq!(name, "tikv.toml");
    for line in [
        "addr = \"127.0.0.1:20160\"",
        "status-addr = \"127.0.0.1:20180\"",
        "endpoints = [\"127.0.0.1:2379\"]",
        "data-dir = \"/var/lib/nv-stx/tikv\"",
    ] {
        assert!(tikv.lines().any(|l| l == line), "{line}");
    }
    for text in [pd, tikv] {
        assert!(!text.contains("[security]"), "{text}");
        assert!(!text.contains("https"), "{text}");
        // every address is loopback
        for (i, _) in text.match_indices("://") {
            assert!(text[i..].starts_with("://127.0.0.1:"), "{text}");
        }
    }
}

/// The write: 0440, the exact bytes, no temporary name left; the same bytes again change nothing; other bytes replace.
#[test]
fn configuration_write() {
    let d = std::env::temp_dir().join(format!("nvstx-meta-first-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    write_config(&d, "pd.toml", b"one\n").unwrap();
    let f = d.join("pd.toml");
    assert_eq!(std::fs::read(&f).unwrap(), b"one\n");
    assert_eq!(
        std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
        0o440
    );
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&f).unwrap());
    write_config(&d, "pd.toml", b"one\n").unwrap();
    assert_eq!(
        std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&f).unwrap()),
        ino
    );
    write_config(&d, "pd.toml", b"two\n").unwrap();
    assert_eq!(std::fs::read(&f).unwrap(), b"two\n");
    assert_eq!(
        std::fs::read_dir(&d).unwrap().count(),
        1,
        "no temporary name left"
    );
    // the directory is never created here
    assert!(write_config(&d.join("absent"), "pd.toml", b"x").is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

/// A unit whose states are read in order (the last one repeats).
struct Script(Mutex<Vec<bool>>);

impl MetaHost for Script {
    fn role_link(&self, _: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn unit(&self, _: &str) -> Result<UnitSeen, String> {
        let mut v = self.0.lock().unwrap();
        let active = if v.len() > 1 { v.remove(0) } else { v[0] };
        Ok(UnitSeen {
            loaded: true,
            active,
        })
    }
    fn services_root(&self) -> PathBuf {
        PathBuf::new()
    }
    fn wait(&self, _: u64) {}
    fn unit_enabled(&self, _: &str) -> Option<bool> {
        None
    }
}

/// Readiness: [`READY_STABLE`] consecutive active polls; a drop resets the count; never stable is refused.
#[test]
fn readiness_needs_the_unit_to_stay_active() {
    assert!(ready(&Script(Mutex::new(vec![true])), PD_UNIT).is_ok());
    let mut flapping = vec![true; usize::try_from(READY_STABLE).unwrap() - 1];
    flapping.push(false);
    flapping.push(true);
    assert!(ready(&Script(Mutex::new(flapping)), PD_UNIT).is_ok());
    let mut crash_loop = Vec::new();
    for _ in 0..READY_POLLS {
        crash_loop.extend([true, true, false]);
    }
    assert!(ready(&Script(Mutex::new(crash_loop)), PD_UNIT).is_err());
    assert!(ready(&Script(Mutex::new(vec![false])), PD_UNIT).is_err());
}

fn sh(script: &str) -> std::process::Command {
    let mut c = std::process::Command::new("/bin/sh");
    c.args(["-c", script]);
    c
}

/// `member_enabled`'s production read, over stand-in children: `enabled` is true; `disabled`, `static`, `masked` are
/// false (whatever the exit status, as `systemctl is-enabled` exits 1 for them); no output, a missing program and a
/// child past the bound are `None`, and the bound kills the child (the call returns well before it would end).
#[test]
fn is_enabled_maps_words_and_kills_at_the_bound() {
    let b = std::time::Duration::from_secs(2);
    assert_eq!(bounded_word(sh("echo enabled"), b), Some(true));
    for w in ["disabled", "static", "masked"] {
        assert_eq!(
            bounded_word(sh(&format!("echo {w}; exit 1")), b),
            Some(false),
            "{w}"
        );
    }
    assert_eq!(bounded_word(sh("exit 1"), b), None);
    assert_eq!(
        bounded_word(std::process::Command::new("/nonexistent/systemctl"), b),
        None
    );
    let t = std::time::Instant::now();
    assert_eq!(
        bounded_word(sh("exec sleep 30"), std::time::Duration::from_millis(200)),
        None
    );
    assert!(
        t.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(enabled_word("enabled\n"), Some(true));
    assert_eq!(enabled_word("  \n"), None);
    assert_eq!(IS_ENABLED_BOUND, std::time::Duration::from_secs(2));
}
