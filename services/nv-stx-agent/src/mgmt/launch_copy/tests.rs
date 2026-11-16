//! The agent's launch-token copies (SEAM-19 §3.11 step 8; ruling R14): a copy is trusted only when it and its
//! directory are the agent's, exactly as the module doc says. Oracles independent of the code under test: the file's
//! bytes and metadata read with `std::fs`, and copies written here by hand.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

static N: AtomicU32 = AtomicU32::new(0);

const A: ArtifactDigest = ArtifactDigest([0xa1; 32]);

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A state directory (0700) of this process.
fn state() -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "nvstx-launch-copy-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    TmpDir(d)
}

fn ids() -> ProcessIds {
    proc_ids::current().unwrap()
}

fn mode(p: &Path) -> u32 {
    std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
}

/// ALLOW: a launch's copy is written as 0600 in a 0700 directory it creates, holds the token then the release, and
/// reads back as the same token and release; a later launch's copy replaces it; no temporary file is left. With no
/// directory, or no file, there is no copy (a first launch).
#[test]
fn copy_round_trip_and_layout() {
    let s = state();
    let copies = LaunchCopies::below(&s.0, Some(ids()));
    assert_eq!(copies.read(STORAGE).unwrap().map(|(_, r)| r), None);
    let t = InstanceToken::generate().unwrap();
    copies.write(STORAGE, &t, A).unwrap();
    let dir = s.0.join("launch");
    let file = dir.join("storage.token");
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&file), 0o600);
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(&bytes[..32], t.wire_bytes());
    assert_eq!(&bytes[32..], &A.0);
    let (back, release) = copies.read(STORAGE).unwrap().unwrap();
    assert!(back.matches_wire(t.wire_bytes()));
    assert_eq!(release, A);
    // kms has none yet
    assert!(copies.read(KMS).unwrap().is_none());
    // a later launch replaces it (a stale temporary file from a crash is not in the way)
    std::fs::write(dir.join(".storage.token.tmp"), b"crash").unwrap();
    let t2 = InstanceToken::generate().unwrap();
    copies.write(STORAGE, &t2, A).unwrap();
    let (back, _) = copies.read(STORAGE).unwrap().unwrap();
    assert!(back.matches_wire(t2.wire_bytes()));
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["storage.token"]);
    // removed: no copy, and removing again is fine
    copies.remove(STORAGE);
    assert!(copies.read(STORAGE).unwrap().is_none());
    copies.remove(STORAGE);
}

/// DENY (the SEAM-19 co-owner's addendum (1), (3)): a copy that is not the agent's is refused, never trusted: the file
/// with any mode but 0600 (0640, 0644, 0400, 0000), owned by another uid, a symlink, a directory, of the wrong length;
/// the directory with any mode but 0700 or owned by another uid, a symlink, or inside a group- or other-writable
/// parent; an agent uid that cannot be read, or that is the overflow uid. Writing is refused in the same directories.
#[test]
fn copy_refused_unless_the_agents() {
    let t = InstanceToken::generate().unwrap();
    let me = ids();
    // (case, how the good copy is spoiled, the ids the store trusts)
    type Spoil = fn(&Path);
    let cases: Vec<(&str, Spoil, Option<ProcessIds>)> = vec![
        (
            "file 0640",
            |d| chmod(&d.join("launch/storage.token"), 0o640),
            Some(me),
        ),
        (
            "file 0644",
            |d| chmod(&d.join("launch/storage.token"), 0o644),
            Some(me),
        ),
        (
            "file 0400",
            |d| chmod(&d.join("launch/storage.token"), 0o400),
            Some(me),
        ),
        (
            "file 0000",
            |d| chmod(&d.join("launch/storage.token"), 0o000),
            Some(me),
        ),
        (
            "file a symlink",
            |d| {
                std::fs::rename(d.join("launch/storage.token"), d.join("launch/real")).unwrap();
                std::os::unix::fs::symlink("real", d.join("launch/storage.token")).unwrap();
            },
            Some(me),
        ),
        (
            "file a directory",
            |d| {
                std::fs::remove_file(d.join("launch/storage.token")).unwrap();
                std::fs::create_dir(d.join("launch/storage.token")).unwrap();
                chmod(&d.join("launch/storage.token"), 0o600);
            },
            Some(me),
        ),
        (
            "file 32 bytes",
            |d| {
                let p = d.join("launch/storage.token");
                let b = std::fs::read(&p).unwrap();
                std::fs::write(&p, &b[..32]).unwrap();
            },
            Some(me),
        ),
        (
            "directory 0750",
            |d| chmod(&d.join("launch"), 0o750),
            Some(me),
        ),
        (
            "directory 0755",
            |d| chmod(&d.join("launch"), 0o755),
            Some(me),
        ),
        (
            "directory a symlink",
            |d| {
                std::fs::rename(d.join("launch"), d.join("elsewhere")).unwrap();
                std::os::unix::fs::symlink("elsewhere", d.join("launch")).unwrap();
            },
            Some(me),
        ),
        ("parent group-writable", |d| chmod(d, 0o770), Some(me)),
        ("parent other-writable", |d| chmod(d, 0o703), Some(me)),
        (
            "owned by another uid",
            |_| {},
            Some(ProcessIds {
                euid: me.euid.wrapping_add(1),
                overflow: me.overflow,
            }),
        ),
        ("uid unreadable", |_| {}, None),
        (
            "uid unmapped",
            |_| {},
            Some(ProcessIds {
                euid: me.overflow,
                overflow: me.overflow,
            }),
        ),
    ];
    for (case, spoil, trusted) in cases {
        let s = state();
        LaunchCopies::below(&s.0, Some(me))
            .write(STORAGE, &t, A)
            .unwrap();
        spoil(&s.0);
        let copies = LaunchCopies::below(&s.0, trusted);
        let read = copies.read(STORAGE);
        assert!(read.is_err(), "{case}: an untrusted copy was read");
        let why = read.err().unwrap_or_default();
        assert!(
            !why.contains(&t.env_value()),
            "{case}: the token reached the refusal"
        );
        // restore what the cleanup needs
        chmod(&s.0, 0o700);
        let _ = std::fs::set_permissions(
            s.0.join("launch/storage.token"),
            std::fs::Permissions::from_mode(0o600),
        );
    }
    // a file of another uid: only root can make one; as root the file-owner rule itself is exercised
    if me.euid == 0 {
        let s = state();
        let copies = LaunchCopies::below(&s.0, Some(me));
        copies.write(STORAGE, &t, A).unwrap();
        std::os::unix::fs::chown(s.0.join("launch/storage.token"), Some(1), None).unwrap();
        assert!(copies.read(STORAGE).is_err(), "a copy of uid 1 was read");
    }
    // writing: refused into a directory that is not the agent's (0755) and by an agent whose uid cannot be read
    let s = state();
    std::fs::create_dir(s.0.join("launch")).unwrap();
    chmod(&s.0.join("launch"), 0o755);
    assert!(
        LaunchCopies::below(&s.0, Some(me))
            .write(STORAGE, &t, A)
            .is_err()
    );
    assert!(!s.0.join("launch/storage.token").exists());
    assert!(LaunchCopies::below(&s.0, None).write(KMS, &t, A).is_err());
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
