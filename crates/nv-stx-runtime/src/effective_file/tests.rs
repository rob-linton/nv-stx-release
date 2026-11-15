#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "nvstx-effective-file-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&d).unwrap();
        Self(d)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Generation `g`'s bytes: large enough that a torn write would show, and self-describing so a reader can check it.
fn body(g: u64) -> Vec<u8> {
    let mut b = format!("gen={g};").into_bytes();
    b.resize(256 * 1024, b'a' + (g % 26) as u8);
    b
}

fn is_complete(read: &[u8]) -> bool {
    let Some(end) = read.iter().position(|&c| c == b';') else {
        return false;
    };
    let Some(g) = std::str::from_utf8(&read[..end])
        .ok()
        .and_then(|s| s.strip_prefix("gen="))
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return false;
    };
    read == body(g).as_slice()
}

#[test]
fn installs_the_generation_and_points_current_at_it() {
    let s = Scratch::new("layout");
    assert_eq!(current_generation(&s.0).unwrap(), None);
    let p = install(&s.0, 1, b"one", 0o640, None).unwrap();
    assert_eq!(p, s.0.join("effective-1.json"));
    assert_eq!(
        fs::read_link(s.0.join(CURRENT)).unwrap(),
        PathBuf::from("effective-1.json")
    );
    assert_eq!(fs::read(s.0.join(CURRENT)).unwrap(), b"one");
    use std::os::unix::fs::PermissionsExt;
    // the mode is set on the file, never left to the umask (review M1)
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o640
    );
    install(&s.0, 2, b"two", 0o640, None).unwrap();
    assert_eq!(current_generation(&s.0).unwrap(), Some(2));
    assert_eq!(fs::read(s.0.join(CURRENT)).unwrap(), b"two");
    // the earlier generation stays, unchanged, and no temporary name is left
    assert_eq!(fs::read(s.0.join("effective-1.json")).unwrap(), b"one");
    let mut names: Vec<String> = fs::read_dir(&s.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["current.json", "effective-1.json", "effective-2.json"]
    );
}

#[test]
fn the_mode_and_group_are_set_on_the_file_whatever_the_umask() {
    // review M1: the agent runs with UMask=0077; the role's group must still read its 0440 file
    use std::os::unix::fs::MetadataExt;
    let s = Scratch::new("mode");
    let gid = fs::metadata(&s.0).unwrap().gid();
    let p = install(&s.0, 1, b"one", 0o440, Some(gid)).unwrap();
    let m = fs::metadata(&p).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o440);
    assert_eq!(m.gid(), gid);
}

#[test]
fn concurrent_installs_are_serialised() {
    // review M2: several writers on one directory never publish a partial file or roll current back
    let s = Scratch::new("concurrent");
    let dir = s.0.clone();
    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let (dir, done) = (dir.clone(), done.clone());
        std::thread::spawn(move || {
            let mut last = 0u64;
            while !done.load(Ordering::Acquire) {
                if let Ok(b) = fs::read(dir.join(CURRENT)) {
                    assert!(
                        is_complete(&b),
                        "a partial current.json ({} bytes)",
                        b.len()
                    );
                }
                if let Ok(Some(g)) = current_generation(&dir) {
                    assert!(g >= last, "current went back from {last} to {g}");
                    last = g;
                }
            }
        })
    };
    let writers: Vec<_> = (0..4)
        .map(|_| {
            let dir = dir.clone();
            std::thread::spawn(move || {
                for g in 1..=40 {
                    // a lower generation than another writer's is refused, never applied
                    if let Err(e) = install(&dir, g, &body(g), 0o640, None) {
                        assert_eq!(e.kind(), ErrorKind::AlreadyExists, "{e}");
                    }
                }
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }
    done.store(true, Ordering::Release);
    reader.join().unwrap();
    assert_eq!(current_generation(&dir).unwrap(), Some(40));
    assert_eq!(fs::read(dir.join(CURRENT)).unwrap(), body(40));
}

#[test]
fn resolve_config_follows_only_the_sibling_generation_link() {
    let s = Scratch::new("resolve");
    install(&s.0, 7, b"seven", 0o640, None).unwrap();
    let cur = s.0.join(CURRENT);
    assert_eq!(resolve_config(&cur).unwrap(), s.0.join("effective-7.json"));
    // a regular file is itself
    let plain = s.0.join("plain.json");
    fs::write(&plain, b"x").unwrap();
    assert_eq!(resolve_config(&plain).unwrap(), plain);
    // every other link is refused
    for (n, t) in [
        (
            "abs.json",
            s.0.join("effective-7.json").to_str().unwrap().to_owned(),
        ),
        ("up.json", "../effective-7.json".to_owned()),
        ("other.json", "plain.json".to_owned()),
        ("chain.json", CURRENT.to_owned()),
    ] {
        symlink(&t, s.0.join(n)).unwrap();
        assert_eq!(
            resolve_config(&s.0.join(n)).unwrap_err().kind(),
            ErrorKind::InvalidData,
            "{n} -> {t}"
        );
    }
}

#[test]
fn a_reader_never_sees_a_partial_file() {
    // XO, 14 Nov 2026: the switch is crash-safe; a reader of current.json sees one complete generation or another
    let s = Scratch::new("reader");
    let dir = s.0.clone();
    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let (dir, done) = (dir.clone(), done.clone());
        std::thread::spawn(move || {
            let (mut reads, mut seen_any) = (0u64, false);
            while !done.load(Ordering::Acquire) {
                match fs::read(dir.join(CURRENT)) {
                    Ok(b) => {
                        assert!(
                            is_complete(&b),
                            "a partial or foreign current.json ({} bytes)",
                            b.len()
                        );
                        seen_any = true;
                        reads += 1;
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound && !seen_any => {}
                    Err(e) => panic!("current.json unreadable after the first install: {e}"),
                }
            }
            reads
        })
    };
    for g in 1..=150 {
        install(&dir, g, &body(g), 0o640, None).unwrap();
    }
    done.store(true, Ordering::Release);
    let reads = reader.join().unwrap();
    assert!(reads > 0, "the reader read nothing");
    assert_eq!(fs::read(dir.join(CURRENT)).unwrap(), body(150));
}

#[test]
fn a_generation_is_immutable_and_never_rolls_back() {
    let s = Scratch::new("immutable");
    install(&s.0, 3, b"three", 0o640, None).unwrap();
    // an idempotent retry of the current generation
    install(&s.0, 3, b"three", 0o640, None).unwrap();
    let e = install(&s.0, 3, b"other", 0o640, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(s.0.join("effective-3.json")).unwrap(), b"three");
    let e = install(&s.0, 2, b"two", 0o640, None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists, "{e}");
    assert!(!s.0.join("effective-2.json").exists());
    assert_eq!(current_generation(&s.0).unwrap(), Some(3));
    assert_eq!(
        install(&s.0, 0, b"zero", 0o640, None).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
fn crash_leftovers_are_replaced_never_read() {
    let s = Scratch::new("crash");
    install(&s.0, 1, b"one", 0o640, None).unwrap();
    // a crash between steps left a torn generation file and a half-made link under their temporary names
    fs::write(s.0.join(".effective-2.json.tmp"), b"tor").unwrap();
    symlink("effective-9.json", s.0.join(".current.json.tmp")).unwrap();
    assert_eq!(
        fs::read(s.0.join(CURRENT)).unwrap(),
        b"one",
        "current is untouched"
    );
    install(&s.0, 2, b"two", 0o640, None).unwrap();
    assert_eq!(fs::read(s.0.join(CURRENT)).unwrap(), b"two");
    assert!(!s.0.join(".effective-2.json.tmp").exists());
    assert!(!s.0.join(".current.json.tmp").exists());
    // a crash after step 2 (the generation file durable, the link not yet switched): the retry switches it
    fs::write(s.0.join("effective-3.json"), b"three").unwrap();
    // and another generation's leftover (review L2) goes too; a foreign dot-file stays
    fs::write(s.0.join(".effective-8.json.tmp"), b"tor").unwrap();
    fs::write(s.0.join(".keep.tmp"), b"not ours").unwrap();
    install(&s.0, 3, b"three", 0o640, None).unwrap();
    assert_eq!(current_generation(&s.0).unwrap(), Some(3));
    assert!(!s.0.join(".effective-8.json.tmp").exists());
    assert!(s.0.join(".keep.tmp").exists());
}

#[test]
fn a_current_json_it_did_not_write_is_never_replaced() {
    let s = Scratch::new("foreign");
    fs::write(s.0.join(CURRENT), b"hand-written").unwrap();
    let e = install(&s.0, 1, b"one", 0o640, None).unwrap_err();
    // readlink(2) on a regular file is EINVAL
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e}");
    assert_eq!(fs::read(s.0.join(CURRENT)).unwrap(), b"hand-written");
    for bad in [
        "effective-01.json",
        "effective-.json",
        "../effective-1.json",
        "effective-1.json.tmp",
    ] {
        assert_eq!(generation_of(Path::new(bad)), None, "{bad}");
    }
    assert_eq!(generation_of(Path::new("effective-12.json")), Some(12));
}
