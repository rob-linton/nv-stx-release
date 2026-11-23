//! S4.23 T2 P3 (the XO's q134: no operator step; MINOR-LOG 2026-11-21 "the product install path ships no worker-unit
//! plumbing"; SEAM-19 §3.5 OD-DEP-06): InstallRelease of a storage data-service release installs storage's role unit
//! and worker-unit plumbing from the helper's compiled rows, then reloads systemd once, enabling and starting nothing.
//!
//! The oracles are written out here, not read from `role_files::STORAGE_ROLE_FILES`: each file's path in the release,
//! its destination and both modes, and the expected bytes are the `packaging/` files read from the tree at test time.
//! The systemctl stand-in records every call and runs nothing. Every DENY is paired with a PRESERVE on the same bed.

use super::*;

/// storage's role files, written out: (path in the release, `packaging/` file, absolute destination, release mode,
/// destination mode).
const ROLE_FILES: [(&str, &str, &str, &str, u32); 7] = [
    (
        "role-files/nv-stx-storage.service",
        "storage/systemd/nv-stx-storage.service",
        "/usr/local/lib/systemd/system/nv-stx-storage.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-slots.service",
        "storage/systemd/nv-stx-worker-slots.service",
        "/usr/local/lib/systemd/system/nv-stx-worker-slots.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-ctl-storage.socket",
        "storage/systemd/nv-stx-worker-ctl-storage.socket",
        "/usr/local/lib/systemd/system/nv-stx-worker-ctl-storage.socket",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-ctl-storage+.service",
        "storage/systemd/nv-stx-worker-ctl-storage@.service",
        "/usr/local/lib/systemd/system/nv-stx-worker-ctl-storage@.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nvstx-worker+.service",
        "storage/systemd/nvstx-worker@.service",
        "/usr/local/lib/systemd/system/nvstx-worker@.service",
        "0444",
        0o444,
    ),
    (
        "role-files/50-nv-stx-worker.rules",
        "storage/polkit-1/rules.d/50-nv-stx-worker.rules",
        "/usr/share/polkit-1/rules.d/50-nv-stx-worker.rules",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-slots-userdb",
        "storage/libexec/nv-stx-worker-slots-userdb",
        "/usr/lib/nv-stx/storage/libexec/nv-stx-worker-slots-userdb",
        "0555",
        0o755,
    ),
];

/// The directories the destinations sit in, created root 0755 on a fresh root.
const DEST_DIRS: [&str; 3] = [
    "/usr/local/lib/systemd/system",
    "/usr/share/polkit-1/rules.d",
    "/usr/lib/nv-stx/storage/libexec",
];

/// The `packaging/` file `rel`, read from the tree.
fn packaging(rel: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../packaging/{rel}"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// `dest` (absolute) beneath the bed's root.
fn at(b: &Bed, dest: &str) -> PathBuf {
    b.dir.join(dest.trim_start_matches('/'))
}

/// No destination of a role file exists beneath the bed's root.
fn no_destination(b: &Bed, why: &str) {
    for (_, _, dest, _, _) in ROLE_FILES {
        assert!(!at(b, dest).exists(), "{why}: {dest} was written");
    }
}

/// Records every call and runs nothing.
#[derive(Default)]
struct Recorder {
    calls: Vec<Call>,
}

impl Systemctl for Recorder {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        self.calls.push(call);
        Ok(ChildStatus::Exited(0))
    }
}

fn run_rec(b: &Bed, id: &str, action: &Value, sys: &mut Recorder) -> Result<Done, Refusal> {
    put(b, id, action);
    drain_queue_with(&b.host, sys, &mut Epoch(3), &mut NoFailpoints)
}

/// The role files of a release, as staged files: each `packaging/` file at its release mode.
fn role_files() -> Vec<F> {
    ROLE_FILES
        .iter()
        .map(|(path, src, _, mode, _)| (*path, packaging(src), *mode))
        .collect()
}

/// Stages a release of `(kind, class)` with entrypoint `ep`, its unit file `unit` at `units/<unit>` listed in `units[]`,
/// and `extra` files.
fn stage_unit(
    b: &Bed,
    (kind, class): (&str, &str),
    ep: &'static str,
    unit: &'static str,
    extra: Vec<F>,
) -> ArtifactDigest {
    let unit_path: &'static str = Box::leak(format!("units/{unit}").into_boxed_str());
    let text = format!("[Unit]\nDescription={ep}\n").into_bytes();
    let mut fs = files(ep);
    fs.push((unit_path, text.clone(), "0444"));
    fs.extend(extra);
    let mut v: Value = serde_json::from_slice(&manifest(kind, class, ep, &fs)).unwrap();
    v["units"] = json!([{"unit": unit, "path": unit_path, "sha256": hex(&sha256(&text))}]);
    stage_as(b, &jcs(&v).unwrap(), &fs)
}

/// A storage data-service release carrying `role` as its role files.
fn stage_storage(b: &Bed, role: Vec<F>) -> ArtifactDigest {
    stage_unit(
        b,
        ("data-service", "data-service"),
        "nv-stx-storage",
        "nv-stx-storage.service",
        role,
    )
}

/// ALLOW: on a fresh node (no `/usr` at all beneath the root) InstallRelease of the storage release carrying its role
/// files leaves the five units and the polkit rule at their destinations, root 0444, and the userdb generator root
/// 0755, each byte for byte its `packaging/` file; their missing parent directories are root 0755; systemd is reloaded
/// exactly once and nothing is enabled or started (the only call is `daemon-reload`). Re-installing the same release is
/// idempotent: every file is rewritten identically (a destination changed meanwhile gets the compiled bytes back) and
/// there is again exactly one `daemon-reload`.
#[test]
fn s423_p3_a_fresh_nodes_storage_install_writes_the_role_files_and_reloads_once() {
    let b = bed();
    assert!(!b.dir.join("usr").exists());
    let mut s = Recorder::default();
    let d = stage_storage(&b, role_files());
    executed(&b, &op(1), run_rec(&b, &op(1), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload]);
    assert_eq!(
        Call::DaemonReload.argv(),
        ["/usr/bin/systemctl", "daemon-reload"]
    );
    for (_, src, dest, _, want) in ROLE_FILES {
        let p = at(&b, dest);
        assert_eq!(std::fs::read(&p).unwrap(), packaging(src), "{dest}");
        assert_eq!(perm(&p), want, "{dest}");
        let md = std::fs::symlink_metadata(&p).unwrap();
        assert!(md.file_type().is_file(), "{dest}");
        assert_eq!((md.uid(), md.gid()), (b.uid, b.gid), "{dest} is not root's");
    }
    for dir in DEST_DIRS {
        assert_eq!(perm(&at(&b, dir)), 0o755, "{dir}");
    }
    // no temporary file is left beside a destination
    for dir in DEST_DIRS {
        for e in std::fs::read_dir(at(&b, dir)).unwrap() {
            let n = e.unwrap().file_name().into_string().unwrap();
            assert!(!n.starts_with('.'), "{dir}/{n} was left");
        }
    }
    // the release keeps its own copies beneath releases/<hex>/role-files/
    for (path, src, _, _, _) in ROLE_FILES {
        assert_eq!(
            std::fs::read(release(&b, &d).join(path)).unwrap(),
            packaging(src)
        );
    }
    // idempotent, and a destination changed meanwhile is rewritten with the compiled bytes
    let tampered = at(&b, ROLE_FILES[4].2);
    mode(&tampered, 0o644);
    std::fs::write(&tampered, b"[Install]\nWantedBy=multi-user.target\n").unwrap();
    executed(&b, &op(2), run_rec(&b, &op(2), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload, Call::DaemonReload]);
    for (_, src, dest, _, want) in ROLE_FILES {
        let p = at(&b, dest);
        assert_eq!(std::fs::read(&p).unwrap(), packaging(src), "{dest}");
        assert_eq!(perm(&p), want, "{dest}");
    }
}

/// DENY (a): one byte changed in one role file of the release (listed and staged with the changed bytes, so the release
/// is self-consistent), for each of the seven, or the generator listed 0444, refuses the whole install
/// `DEP_HELPER_REFUSED`; no release tree and none of the seven destinations exists afterwards, and nothing runs.
/// PRESERVE: the intact release on the same bed installs.
#[test]
fn s423_p3_deny_one_byte_changed_in_a_role_file_writes_nothing() {
    let b = bed();
    let mut s = Recorder::default();
    let mut n = 1u32;
    for i in 0..ROLE_FILES.len() {
        let mut role = role_files();
        role[i].1[0] ^= 0x01;
        let d = stage_storage(&b, role);
        let r = run_rec(&b, &op(n), &install(&d), &mut s);
        refused(
            &b,
            &op(n),
            r,
            "DEP_HELPER_REFUSED",
            &format!("{} is not storage's compiled role file", ROLE_FILES[i].0),
        );
        no_release(&b, &d);
        no_destination(&b, ROLE_FILES[i].0);
        assert!(s.calls.is_empty(), "{}: {:?}", ROLE_FILES[i].0, s.calls);
        n += 1;
    }
    let mut role = role_files();
    role[6].2 = "0444";
    let d = stage_storage(&b, role);
    let r = run_rec(&b, &op(n), &install(&d), &mut s);
    refused(
        &b,
        &op(n),
        r,
        "DEP_HELPER_REFUSED",
        "its mode, size or SHA-256",
    );
    no_release(&b, &d);
    no_destination(&b, "the generator listed 0444");
    assert!(s.calls.is_empty());
    // PRESERVE
    let d = stage_storage(&b, role_files());
    executed(&b, &op(50), run_rec(&b, &op(50), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload]);
}

/// DENY (b): an extra file under `role-files/` refuses the whole install and writes nothing: one the manifest lists
/// that is not a compiled row, one the staged tree carries beside the rows that the manifest does not list, and one
/// the staged tree carries for a storage release that lists no role file. PRESERVE: the release with exactly the rows
/// installs on the same bed.
#[test]
fn s423_p3_deny_an_unlisted_file_under_the_prefix_writes_nothing() {
    let b = bed();
    let mut s = Recorder::default();
    // listed, not a row
    let mut role = role_files();
    role.push((
        "role-files/nv-stx-extra.service",
        b"[Unit]\n".to_vec(),
        "0444",
    ));
    let d = stage_storage(&b, role);
    let r = run_rec(&b, &op(1), &install(&d), &mut s);
    refused(
        &b,
        &op(1),
        r,
        "DEP_HELPER_REFUSED",
        "role-files/nv-stx-extra.service is under role-files/ but is not one of storage's compiled role files",
    );
    no_release(&b, &d);
    no_destination(&b, "listed, not a row");
    // staged beside the rows, unlisted
    let d = stage_storage(&b, role_files());
    let extra = b.state.join(format!(
        "packages/staged/{d}/role-files/nv-stx-extra.service"
    ));
    std::fs::write(&extra, b"[Unit]\n").unwrap();
    mode(&extra, 0o640);
    let r = run_rec(&b, &op(2), &install(&d), &mut s);
    refused(
        &b,
        &op(2),
        r,
        "DEP_HELPER_REFUSED",
        "role-files/nv-stx-extra.service is not one of storage's compiled role files",
    );
    no_release(&b, &d);
    no_destination(&b, "staged, unlisted");
    // staged under the prefix of a storage release that lists no role file
    let d = stage_storage(&b, Vec::new());
    let dir = b.state.join(format!("packages/staged/{d}/role-files"));
    std::fs::create_dir(&dir).unwrap();
    mode(&dir, 0o750);
    let f = dir.join("nv-stx-storage.service");
    std::fs::write(&f, packaging("storage/systemd/nv-stx-storage.service")).unwrap();
    mode(&f, 0o640);
    let r = run_rec(&b, &op(3), &install(&d), &mut s);
    refused(
        &b,
        &op(3),
        r,
        "DEP_HELPER_REFUSED",
        "the release's manifest lists no role file",
    );
    no_release(&b, &d);
    no_destination(&b, "staged, none listed");
    assert!(s.calls.is_empty(), "{:?}", s.calls);
    // PRESERVE: the same release, once the planted file is gone, installs
    std::fs::remove_file(&extra).unwrap();
    let d = stage_storage(&b, role_files());
    executed(&b, &op(50), run_rec(&b, &op(50), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload]);
}

/// DENY (c): a storage release listing its role files but one row missing (each of the seven in turn) refuses the
/// whole install and writes nothing. PRESERVE: the full set installs on the same bed.
#[test]
fn s423_p3_deny_a_missing_role_file_writes_nothing() {
    let b = bed();
    let mut s = Recorder::default();
    for (n, i) in (1u32..).zip(0..ROLE_FILES.len()) {
        let mut role = role_files();
        role.remove(i);
        let d = stage_storage(&b, role);
        let r = run_rec(&b, &op(n), &install(&d), &mut s);
        refused(
            &b,
            &op(n),
            r,
            "DEP_HELPER_REFUSED",
            &format!("the release lists role files but not {}", ROLE_FILES[i].0),
        );
        no_release(&b, &d);
        no_destination(&b, ROLE_FILES[i].0);
    }
    assert!(s.calls.is_empty(), "{:?}", s.calls);
    // PRESERVE
    let d = stage_storage(&b, role_files());
    executed(&b, &op(50), run_rec(&b, &op(50), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload]);
}

/// A kms-service release installs as before and writes none of the seven destinations, even carrying the same
/// `role-files/` bytes, and nothing runs (no `daemon-reload`); (S5.8) so does an lb data-service release listing no
/// role file (an lb release carrying storage's is refused: `s58_deny_...` below). PRESERVE (an older storage release
/// still installs): a storage release listing no role file installs inertly, writes none of them and runs nothing.
#[test]
fn s423_p3_kms_lb_and_an_older_storage_release_write_no_role_file() {
    let b = bed();
    let mut s = Recorder::default();
    let kms = stage_unit(
        &b,
        ("kms-service", "kms-service"),
        "nv-stx-kms",
        "nv-stx-kms.service",
        role_files(),
    );
    let lb = stage_unit(
        &b,
        ("data-service", "data-service"),
        "nv-stx-lb",
        "nv-stx-lb.service",
        Vec::new(),
    );
    let older = stage_storage(&b, Vec::new());
    for (n, (what, d)) in (1u32..).zip([("kms", kms), ("lb", lb), ("older storage", older)]) {
        executed(&b, &op(n), run_rec(&b, &op(n), &install(&d), &mut s));
        assert!(release(&b, &d).is_dir(), "{what}");
        no_destination(&b, what);
        assert!(s.calls.is_empty(), "{what}: {:?}", s.calls);
    }
    assert!(!b.dir.join("usr").exists());
}

// ---- S5.8 (the XO's G1: no product path installed nv-stx-lb.service): the lb's role unit and worker-unit plumbing ----

/// The lb's role files, written out (not read from `role_files::LB_ROLE_FILES`): (path in the release, `packaging/`
/// file, absolute destination, release mode, destination mode). The generator is the one source in
/// `packaging/storage/libexec/`, installed below the lb's own libexec (`packaging/README.md` `lb/`).
const LB_FILES: [(&str, &str, &str, &str, u32); 8] = [
    (
        "role-files/nv-stx-lb.service",
        "lb/systemd/nv-stx-lb.service",
        "/usr/local/lib/systemd/system/nv-stx-lb.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-lbworker-slots.service",
        "lb/systemd/nv-stx-lbworker-slots.service",
        "/usr/local/lib/systemd/system/nv-stx-lbworker-slots.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-ctl-lb.socket",
        "lb/systemd/nv-stx-worker-ctl-lb.socket",
        "/usr/local/lib/systemd/system/nv-stx-worker-ctl-lb.socket",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-ctl-lb+.service",
        "lb/systemd/nv-stx-worker-ctl-lb@.service",
        "/usr/local/lib/systemd/system/nv-stx-worker-ctl-lb@.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nvstx-lbworker+.service",
        "lb/systemd/nvstx-lbworker@.service",
        "/usr/local/lib/systemd/system/nvstx-lbworker@.service",
        "0444",
        0o444,
    ),
    (
        "role-files/nvstx-data-workers-lb.slice",
        "lb/systemd/nvstx-data-workers-lb.slice",
        "/usr/local/lib/systemd/system/nvstx-data-workers-lb.slice",
        "0444",
        0o444,
    ),
    (
        "role-files/51-nv-stx-lbworker.rules",
        "lb/polkit-1/rules.d/51-nv-stx-lbworker.rules",
        "/usr/share/polkit-1/rules.d/51-nv-stx-lbworker.rules",
        "0444",
        0o444,
    ),
    (
        "role-files/nv-stx-worker-slots-userdb",
        "storage/libexec/nv-stx-worker-slots-userdb",
        "/usr/lib/nv-stx/lb/libexec/nv-stx-worker-slots-userdb",
        "0555",
        0o755,
    ),
];

/// The directories the lb's destinations sit in, created root 0755 on a fresh root.
const LB_DEST_DIRS: [&str; 3] = [
    "/usr/local/lib/systemd/system",
    "/usr/share/polkit-1/rules.d",
    "/usr/lib/nv-stx/lb/libexec",
];

/// No destination of an lb role file exists beneath the bed's root.
fn no_lb_destination(b: &Bed, why: &str) {
    for (_, _, dest, _, _) in LB_FILES {
        assert!(!at(b, dest).exists(), "{why}: {dest} was written");
    }
}

/// The lb's role files as staged files: each `packaging/` file at its release mode.
fn lb_role_files() -> Vec<F> {
    LB_FILES
        .iter()
        .map(|(path, src, _, mode, _)| (*path, packaging(src), *mode))
        .collect()
}

/// An lb data-service release carrying `role` as its role files.
fn stage_lb(b: &Bed, role: Vec<F>) -> ArtifactDigest {
    stage_unit(
        b,
        ("data-service", "data-service"),
        "nv-stx-lb",
        "nv-stx-lb.service",
        role,
    )
}

/// S5.8 ALLOW: on a fresh node InstallRelease of the lb release carrying its role files leaves `nv-stx-lb.service`
/// byte for byte `packaging/lb/systemd/nv-stx-lb.service` at `/usr/local/lib/systemd/system/`, and the other seven lb
/// files byte for byte their `packaging/` files: units, slice and polkit rule root 0444, the generator root 0755, their
/// missing parents root 0755. systemd is reloaded exactly once and nothing is enabled or started (the only call is
/// `daemon-reload`, and no `.wants/` link exists); none of storage's destinations is written. The installed unit's
/// `ReadWritePaths=` still names the lb's catalog floor directory `/var/lib/nv-stx/lb`. Re-installing is idempotent
/// and restores a tampered destination, again with exactly one `daemon-reload`.
#[test]
fn s58_a_fresh_nodes_lb_install_writes_the_lb_role_files_and_reloads_once() {
    let b = bed();
    assert!(!b.dir.join("usr").exists());
    let mut s = Recorder::default();
    let d = stage_lb(&b, lb_role_files());
    executed(&b, &op(1), run_rec(&b, &op(1), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload]);
    let unit = at(&b, "/usr/local/lib/systemd/system/nv-stx-lb.service");
    assert_eq!(
        std::fs::read(&unit).unwrap(),
        packaging("lb/systemd/nv-stx-lb.service")
    );
    for (_, src, dest, _, want) in LB_FILES {
        let p = at(&b, dest);
        assert_eq!(std::fs::read(&p).unwrap(), packaging(src), "{dest}");
        assert_eq!(perm(&p), want, "{dest}");
        let md = std::fs::symlink_metadata(&p).unwrap();
        assert!(md.file_type().is_file(), "{dest}");
        assert_eq!((md.uid(), md.gid()), (b.uid, b.gid), "{dest} is not root's");
    }
    for dir in LB_DEST_DIRS {
        assert_eq!(perm(&at(&b, dir)), 0o755, "{dir}");
        for e in std::fs::read_dir(at(&b, dir)).unwrap() {
            let n = e.unwrap().file_name().into_string().unwrap();
            assert!(!n.starts_with('.'), "{dir}/{n} was left");
            assert!(!n.ends_with(".wants"), "{dir}/{n}: a unit was enabled");
        }
    }
    assert!(!b.dir.join("etc/systemd").exists(), "a unit was enabled");
    no_destination(&b, "an lb install");
    let text = String::from_utf8(std::fs::read(&unit).unwrap()).unwrap();
    assert!(
        text.lines()
            .filter_map(|l| l.strip_prefix("ReadWritePaths="))
            .any(|l| l.split_whitespace().any(|p| p == "/var/lib/nv-stx/lb")),
        "the installed lb unit no longer lets the lb write its catalog floor directory"
    );
    for (path, src, _, _, _) in LB_FILES {
        assert_eq!(
            std::fs::read(release(&b, &d).join(path)).unwrap(),
            packaging(src)
        );
    }
    mode(&unit, 0o644);
    std::fs::write(&unit, b"[Install]\nWantedBy=multi-user.target\n").unwrap();
    executed(&b, &op(2), run_rec(&b, &op(2), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload, Call::DaemonReload]);
    for (_, src, dest, _, want) in LB_FILES {
        let p = at(&b, dest);
        assert_eq!(std::fs::read(&p).unwrap(), packaging(src), "{dest}");
        assert_eq!(perm(&p), want, "{dest}");
    }
}

/// `r` is a refusal, recorded, whose detail names `cause`, whatever its code.
fn refused_any(b: &Bed, id: &str, r: Result<Done, Refusal>, cause: &str) {
    let e = r.unwrap_err();
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert_eq!(result(b, id)["outcome"], "refused");
}

/// S5.8 DENY: each refuses the whole install before anything is written (no release tree, none of the lb's or storage's
/// destinations, no systemctl call): one byte changed in each of the eight lb files (the helper holds the release to
/// its own compiled bytes); the generator listed 0444; a storage row (`nv-stx-storage.service`) beside the lb's rows,
/// and storage's whole set on an lb release; a file nested below the prefix; a path escaping it (`..`, refused by the
/// manifest's path rule); each lb row missing in turn; a file the staged tree carries under the prefix unlisted; the
/// lb's set on a storage release. PRESERVE: the intact lb release then installs on the same bed with one reload.
#[test]
fn s58_deny_an_lb_release_with_a_changed_foreign_or_escaping_role_file_writes_nothing() {
    let b = bed();
    let mut s = Recorder::default();
    let mut n = 1u32;
    let check = |b: &Bed, d: &ArtifactDigest, why: &str| {
        no_release(b, d);
        no_lb_destination(b, why);
        no_destination(b, why);
    };
    // one byte changed, each file
    for i in 0..LB_FILES.len() {
        let mut role = lb_role_files();
        role[i].1[0] ^= 0x01;
        let d = stage_lb(&b, role);
        let r = run_rec(&b, &op(n), &install(&d), &mut s);
        let cause = format!("{} is not lb's compiled role file", LB_FILES[i].0);
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", &cause);
        check(&b, &d, LB_FILES[i].0);
        n += 1;
    }
    // the generator at the wrong mode
    let mut role = lb_role_files();
    role[7].2 = "0444";
    let d = stage_lb(&b, role);
    let r = run_rec(&b, &op(n), &install(&d), &mut s);
    refused(
        &b,
        &op(n),
        r,
        "DEP_HELPER_REFUSED",
        "its mode, size or SHA-256",
    );
    check(&b, &d, "the generator listed 0444");
    n += 1;
    // another role's row, and another role's whole set
    let mut role = lb_role_files();
    role.push((
        "role-files/nv-stx-storage.service",
        packaging("storage/systemd/nv-stx-storage.service"),
        "0444",
    ));
    for (what, role) in [("a storage row", role), ("storage's set", role_files())] {
        let d = stage_lb(&b, role);
        let r = run_rec(&b, &op(n), &install(&d), &mut s);
        let cause = "role-files/nv-stx-storage.service is under role-files/ but is not one of lb's \
                     compiled role files";
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", cause);
        check(&b, &d, what);
        n += 1;
    }
    // nested below the prefix: not a row
    let mut role = lb_role_files();
    role.push((
        "role-files/nested/nv-stx-lb.service",
        packaging("lb/systemd/nv-stx-lb.service"),
        "0444",
    ));
    let d = stage_lb(&b, role);
    let r = run_rec(&b, &op(n), &install(&d), &mut s);
    let cause = "role-files/nested/nv-stx-lb.service is under role-files/ but is not one of lb's";
    refused(&b, &op(n), r, "DEP_HELPER_REFUSED", cause);
    check(&b, &d, "nested");
    n += 1;
    // a path escaping the prefix
    let mut role = lb_role_files();
    role.push((
        "role-files/../nv-stx-lb.service",
        packaging("lb/systemd/nv-stx-lb.service"),
        "0444",
    ));
    let d = stage_lb(&b, role);
    let r = run_rec(&b, &op(n), &install(&d), &mut s);
    refused_any(&b, &op(n), r, "files[].path");
    check(&b, &d, "an escaping path");
    n += 1;
    // each row missing
    for (i, file) in LB_FILES.iter().enumerate() {
        let mut role = lb_role_files();
        role.remove(i);
        let d = stage_lb(&b, role);
        let r = run_rec(&b, &op(n), &install(&d), &mut s);
        let cause = format!("the release lists role files but not {}", file.0);
        refused(&b, &op(n), r, "DEP_HELPER_REFUSED", &cause);
        check(&b, &d, file.0);
        n += 1;
    }
    // staged beside the rows, unlisted
    let d = stage_lb(&b, lb_role_files());
    let extra = b.state.join(format!(
        "packages/staged/{d}/role-files/nv-stx-extra.service"
    ));
    std::fs::write(&extra, b"[Unit]\n").unwrap();
    mode(&extra, 0o640);
    let r = run_rec(&b, &op(n), &install(&d), &mut s);
    let cause = "role-files/nv-stx-extra.service is not one of lb's compiled role files";
    refused(&b, &op(n), r, "DEP_HELPER_REFUSED", cause);
    check(&b, &d, "staged, unlisted");
    std::fs::remove_file(&extra).unwrap();
    n += 1;
    // the lb's set on a storage release
    let d = stage_storage(&b, lb_role_files());
    let r = run_rec(&b, &op(n), &install(&d), &mut s);
    let cause = "role-files/nv-stx-lb.service is under role-files/ but is not one of storage's";
    refused(&b, &op(n), r, "DEP_HELPER_REFUSED", cause);
    check(&b, &d, "the lb's set on storage");
    assert!(s.calls.is_empty(), "{:?}", s.calls);
    assert!(!b.dir.join("usr").exists());
    // PRESERVE
    let d = stage_lb(&b, lb_role_files());
    executed(&b, &op(90), run_rec(&b, &op(90), &install(&d), &mut s));
    assert_eq!(s.calls, [Call::DaemonReload]);
    assert_eq!(
        std::fs::read(at(&b, LB_FILES[0].2)).unwrap(),
        packaging(LB_FILES[0].1)
    );
}
