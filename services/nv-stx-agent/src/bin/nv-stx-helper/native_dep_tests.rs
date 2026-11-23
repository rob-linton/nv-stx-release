//! CT-DEP-40 (unit half) for the native-dependency kind (SEAM-19 joint ruling of the owner nv-stx and the co-owner
//! nv-stx3, accepted by the XO on 12 November 2026): InstallRelease writes `releases/native-deps/<name>/<release_id>/`
//! (directories 0755, files 0644, no entrypoint, no execute bit, nothing under `bin/`), and a provider that pins it is
//! bound at its ActivateGeneration through `installations/<instance>/native-deps/<name>`, before the `active` switch.
//! Every DENY is paired with a PRESERVE on the same bed. The oracles are independent of the writer: link texts and
//! paths are written out here, and the kernel's own resolution (`canonicalize`) checks where a link lands.

use super::*;

/// The bed's native-dependency name and release IDs, spelled out (the oracle does not read the writer's constants).
const LIBQ: &str = "libq";
const LIBQ_1: &str = "libq-1.0.0";
const LIBQ_2: &str = "libq-2.0.0";

/// A native-dependency's files: a shared object and the descriptor and SBOM every manifest lists, all `0444`.
fn nd_files(lib: &[u8]) -> Vec<F> {
    vec![
        ("lib/libq.so.1", lib.to_vec(), "0444"),
        ("share/config.json", b"{}".to_vec(), "0444"),
        ("share/sbom.json", b"{}".to_vec(), "0444"),
    ]
}

/// The JCS bytes of a native-dependency manifest: no entrypoint, `name` and `release_id` as given.
fn nd_manifest(name: &str, release_id: &str, fs: &[F]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(&manifest(
        "native-dependency",
        "third-party-runtime",
        "unused",
        fs,
    ))
    .unwrap();
    v["name"] = json!(name);
    v["release_id"] = json!(release_id);
    v["entrypoints"] = json!([]);
    jcs(&v).unwrap()
}

/// Stages a native-dependency and returns its digest.
fn stage_nd(b: &Bed, name: &str, release_id: &str, fs: &[F]) -> ArtifactDigest {
    stage_as(b, &nd_manifest(name, release_id, fs), fs)
}

/// Stages a CP-023 provider whose manifest pins `deps` (`(name, kind, digest)`), and returns its digest.
fn stage_pinning(b: &Bed, deps: &[(&str, &str, &ArtifactDigest)]) -> ArtifactDigest {
    let fs = files(CP023.1);
    let mut v: Value = serde_json::from_slice(&manifest(
        "provider",
        "product-service-provider",
        CP023.1,
        &fs,
    ))
    .unwrap();
    v["dependencies"] = deps
        .iter()
        .map(|(n, k, d)| json!({"name": n, "artifact_kind": k, "artifact_digest": d.to_string()}))
        .collect();
    let m = jcs(&v).unwrap();
    stage_as(b, &m, &fs)
}

fn nd_tree(b: &Bed, name: &str, release_id: &str) -> PathBuf {
    b.state
        .join(format!("releases/native-deps/{name}/{release_id}"))
}

/// `installations/cp-023/native-deps/<name>`.
fn bind_path(b: &Bed, name: &str) -> PathBuf {
    b.state
        .join(format!("installations/cp-023/native-deps/{name}"))
}

fn bind_text(b: &Bed, name: &str) -> Option<String> {
    std::fs::read_link(bind_path(b, name))
        .ok()
        .map(|p| p.to_str().unwrap().to_owned())
}

/// Nothing under `releases/native-deps/` was created.
fn no_native_deps(b: &Bed) {
    assert!(
        !b.state.join("releases/native-deps").exists(),
        "releases/native-deps was created"
    );
}

// ------------------------------------------------------------------------------------------------- InstallRelease

#[test]
fn ct_dep_40_nd_install_writes_the_native_deps_tree_0644_and_a_rerun_is_idempotent() {
    let b = bed();
    let fs = nd_files(b"shared object bytes");
    let d = stage_nd(&b, LIBQ, LIBQ_1, &fs);
    // staged modes the writer must not copy: setuid and execute on the shared object
    mode(
        &b.state.join(format!("packages/staged/{d}/lib/libq.so.1")),
        0o4755,
    );
    executed(&b, &op(1), run(&b, &op(1), &install(&d)));
    let t = nd_tree(&b, LIBQ, LIBQ_1);
    for (p, bytes, _) in &fs {
        let md = std::fs::symlink_metadata(t.join(p)).unwrap();
        assert!(md.file_type().is_file(), "{p}");
        assert_eq!(md.mode() & 0o7777, 0o644, "{p}: no execute bit, no setuid");
        assert_eq!((md.uid(), md.gid()), (b.uid, b.gid), "{p}");
        assert_eq!(&std::fs::read(t.join(p)).unwrap(), bytes, "{p}");
    }
    for dir in [
        b.state.join("releases/native-deps"),
        b.state.join("releases/native-deps/libq"),
        t.clone(),
        t.join("lib"),
        t.join("share"),
    ] {
        assert_eq!(perm(&dir), 0o755, "{}", dir.display());
    }
    assert!(
        !b.state
            .join("releases/native-deps/libq/.tmp-libq-1.0.0")
            .exists()
    );
    // nothing went to releases/<hex>: the tree is named only by the manifest's name and release ID
    assert!(!release(&b, &d).exists());
    // ruling B2 applies to digest-named release trees only: a native-dependency tree carries no manifest.json
    assert!(!t.join("manifest.json").exists());
    // a re-run is verified in place and Executed, nothing rewritten
    let ino = std::fs::metadata(t.join("lib/libq.so.1")).unwrap().ino();
    executed(&b, &op(2), run(&b, &op(2), &install(&d)));
    assert!(
        result(&b, &op(2))["detail"]
            .as_str()
            .unwrap()
            .contains("already installed")
    );
    assert_eq!(
        std::fs::metadata(t.join("lib/libq.so.1")).unwrap().ino(),
        ino
    );
    // an existing tree that differs is refused and never overwritten
    let lib = t.join("lib/libq.so.1");
    std::fs::write(&lib, b"shared object bytez").unwrap();
    refused(
        &b,
        &op(3),
        run(&b, &op(3), &install(&d)),
        "DEP_HELPER_REFUSED",
        "never overwritten",
    );
    assert_eq!(std::fs::read(&lib).unwrap(), b"shared object bytez");
    // PRESERVE: a provider installs and activates beside native-deps/, and the reader never takes it for a release
    let (p, _) = stage(&b, CP023);
    executed(&b, &op(4), run(&b, &op(4), &install(&p)));
    executed(&b, &op(5), run(&b, &op(5), &activate("cp-023", &p, 0)));
    assert_eq!(reader(&b, CP023), Ok(p));
    assert!(crate::release::release_dir_digest("native-deps").is_err());
}

/// One refused InstallRelease: case, manifest bytes, staged files, code, a word of the detail.
type DenyCase = (&'static str, Vec<u8>, Vec<F>, &'static str, &'static str);

#[test]
fn ct_dep_40_nd_install_refuses_an_x_bit_an_entrypoint_bin_and_path_like_names() {
    let lib = b"shared object bytes";
    let mut cases: Vec<DenyCase> = Vec::new();
    // a 0555 file
    let mut fs = nd_files(lib);
    fs[0].2 = "0555";
    cases.push((
        "x-bit",
        nd_manifest(LIBQ, LIBQ_1, &fs),
        fs,
        "DEP_HELPER_REFUSED",
        "no execute bit",
    ));
    // an entrypoint (which the manifest rules require to be a listed 0555 file)
    let mut fs = nd_files(lib);
    fs.push(("lib/run", b"abc".to_vec(), "0555"));
    let mut v: Value = serde_json::from_slice(&nd_manifest(LIBQ, LIBQ_1, &fs)).unwrap();
    v["entrypoints"] = json!([{"name": "run", "path": "lib/run", "kind": "tool"}]);
    cases.push((
        "entrypoint",
        jcs(&v).unwrap(),
        fs,
        "DEP_HELPER_REFUSED",
        "lists no entrypoint",
    ));
    // a read-only file under bin/
    let mut fs = nd_files(lib);
    fs.push(("bin/tool", b"abc".to_vec(), "0444"));
    cases.push((
        "bin",
        nd_manifest(LIBQ, LIBQ_1, &fs),
        fs,
        "DEP_HELPER_REFUSED",
        "under bin/",
    ));
    // a release ID the manifest grammar admits but that is not one plain component: refused by the helper
    for rid in ["..", ".", ".tmp-libq-1.0.0"] {
        let fs = nd_files(lib);
        cases.push((
            rid,
            nd_manifest(LIBQ, rid, &fs),
            fs,
            "DEP_HELPER_REFUSED",
            "not one plain path component",
        ));
    }
    // a name or release ID with a `/`, or a `..` name: the pinned manifest's own grammar refuses it first
    for (name, rid) in [("..", LIBQ_1), ("a/b", LIBQ_1), (LIBQ, "a/b")] {
        let fs = nd_files(lib);
        cases.push((
            "grammar",
            nd_manifest(name, rid, &fs),
            fs,
            "DEP_MANIFEST_UNKNOWN_REQUIRED",
            "the staged manifest",
        ));
    }
    for (case, m, fs, code, cause) in cases {
        let b = bed();
        let d = stage_as(&b, &m, &fs);
        let r = run(&b, &op(1), &install(&d));
        assert!(r.is_err(), "{case}: installed");
        refused(&b, &op(1), r, code, cause);
        no_native_deps(&b);
        no_release(&b, &d);
        // PRESERVE: the well-formed native-dependency installs on the same bed
        let ok = stage_nd(&b, LIBQ, LIBQ_1, &nd_files(lib));
        executed(&b, &op(2), run(&b, &op(2), &install(&ok)));
        assert!(
            nd_tree(&b, LIBQ, LIBQ_1).join("lib/libq.so.1").is_file(),
            "{case}"
        );
    }
}

// --------------------------------------------------------------------------------------------- ActivateGeneration

#[test]
fn ct_dep_40_nd_a_provider_pinning_it_activates_and_binds_its_link() {
    let b = bed();
    let nd = stage_nd(&b, LIBQ, LIBQ_1, &nd_files(b"shared object bytes"));
    executed(&b, &op(1), run(&b, &op(1), &install(&nd)));
    let p = stage_pinning(&b, &[(LIBQ, "native-dependency", &nd)]);
    executed(&b, &op(2), run(&b, &op(2), &install(&p)));
    executed(&b, &op(3), run(&b, &op(3), &activate("cp-023", &p, 0)));
    assert_eq!(reader(&b, CP023), Ok(p));
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("1\n"));
    // the link text, written out here, and where the kernel resolves it: the installed tree
    assert_eq!(
        bind_text(&b, LIBQ).as_deref(),
        Some("../../../releases/native-deps/libq/libq-1.0.0")
    );
    assert_eq!(
        std::fs::canonicalize(bind_path(&b, LIBQ)).unwrap(),
        std::fs::canonicalize(nd_tree(&b, LIBQ, LIBQ_1)).unwrap()
    );
    assert_eq!(
        perm(&b.state.join("installations/cp-023/native-deps")),
        0o755
    );
    assert!(
        !b.state
            .join("installations/cp-023/native-deps/libq.tmp")
            .exists()
    );
    // a re-run is already active, the link left as it is
    let ino = std::fs::symlink_metadata(bind_path(&b, LIBQ))
        .unwrap()
        .ino();
    executed(&b, &op(4), run(&b, &op(4), &activate("cp-023", &p, 0)));
    assert!(
        result(&b, &op(4))["detail"]
            .as_str()
            .unwrap()
            .contains("already active")
    );
    assert_eq!(
        std::fs::symlink_metadata(bind_path(&b, LIBQ))
            .unwrap()
            .ino(),
        ino
    );
    // a dependency upgrade: another release of libq, pinned by the next provider release, replaces the link
    let nd2 = stage_nd(&b, LIBQ, LIBQ_2, &nd_files(b"shared object two"));
    executed(&b, &op(5), run(&b, &op(5), &install(&nd2)));
    let p2 = stage_pinning(&b, &[(LIBQ, "native-dependency", &nd2)]);
    executed(&b, &op(6), run(&b, &op(6), &install(&p2)));
    executed(&b, &op(7), run(&b, &op(7), &activate("cp-023", &p2, 1)));
    assert_eq!(reader(&b, CP023), Ok(p2));
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("2\n"));
    assert_eq!(
        bind_text(&b, LIBQ).as_deref(),
        Some("../../../releases/native-deps/libq/libq-2.0.0")
    );
    // the old release's tree stays; only the link moved
    assert!(nd_tree(&b, LIBQ, LIBQ_1).join("lib/libq.so.1").is_file());
}

#[test]
fn ct_dep_40_nd_a_missing_or_tampered_dependency_refuses_the_activation_unchanged() {
    let lib = b"shared object bytes";
    // (i) staged and verified, never installed: no installation directory, no link
    let b = bed();
    let nd = stage_nd(&b, LIBQ, LIBQ_1, &nd_files(lib));
    let p = stage_pinning(&b, &[(LIBQ, "native-dependency", &nd)]);
    executed(&b, &op(1), run(&b, &op(1), &install(&p)));
    refused(
        &b,
        &op(2),
        run(&b, &op(2), &activate("cp-023", &p, 0)),
        "DEP_DEPENDENCY_MISSING",
        "is not installed",
    );
    assert!(!b.state.join("installations/cp-023").exists());
    // (ii) its staged manifest gone as well
    std::fs::remove_file(b.state.join(format!("packages/staged/{nd}.manifest.json"))).unwrap();
    refused(
        &b,
        &op(3),
        run(&b, &op(3), &activate("cp-023", &p, 0)),
        "DEP_DEPENDENCY_MISSING",
        "staged manifest",
    );
    assert!(!b.state.join("installations/cp-023").exists());
    // (iii) installed, then a byte changed, under an active generation 1: active and generation unchanged
    let (b, a) = installed(true);
    let nd = stage_nd(&b, LIBQ, LIBQ_1, &nd_files(lib));
    executed(&b, &op(1), run(&b, &op(1), &install(&nd)));
    let p = stage_pinning(&b, &[(LIBQ, "native-dependency", &nd)]);
    executed(&b, &op(2), run(&b, &op(2), &install(&p)));
    let f = nd_tree(&b, LIBQ, LIBQ_1).join("lib/libq.so.1");
    std::fs::write(&f, b"shared object bytez").unwrap();
    let to_a = format!("../../releases/{}", hex(&a.0));
    refused(
        &b,
        &op(3),
        run(&b, &op(3), &activate("cp-023", &p, 1)),
        "DEP_ARTIFACT_DIGEST_MISMATCH",
        "not the verified dependency",
    );
    unchanged(&b, "cp-023", Some(&to_a), Some("1\n"));
    assert!(!b.state.join("installations/cp-023/native-deps").exists());
    // (iv) a pin whose digest is not a native-dependency of its name: another name, or a plugin
    let plugin_fs = files("nv-stx-plug");
    let plugin = stage_as(
        &b,
        &manifest("plugin", "processing-worker", "nv-stx-plug", &plugin_fs),
        &plugin_fs,
    );
    for (i, (name, kind, d)) in [
        ("libz", "native-dependency", nd),
        (LIBQ, "native-dependency", plugin),
    ]
    .into_iter()
    .enumerate()
    {
        let bad = stage_pinning(&b, &[(name, kind, &d)]);
        let n = 10 + 2 * u32::try_from(i).unwrap();
        executed(&b, &op(n), run(&b, &op(n), &install(&bad)));
        refused(
            &b,
            &op(n + 1),
            run(&b, &op(n + 1), &activate("cp-023", &bad, 1)),
            "DEP_ARTIFACT_DIGEST_MISMATCH",
            "not a native-dependency of that name",
        );
        unchanged(&b, "cp-023", Some(&to_a), Some("1\n"));
    }
    // PRESERVE: the verified bytes put back, the pinning provider activates at 2 with its link
    std::fs::write(&f, lib).unwrap();
    executed(&b, &op(4), run(&b, &op(4), &activate("cp-023", &p, 1)));
    assert_eq!(reader(&b, CP023), Ok(p));
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("2\n"));
    assert_eq!(
        bind_text(&b, LIBQ).as_deref(),
        Some("../../../releases/native-deps/libq/libq-1.0.0")
    );
}

#[test]
fn ct_dep_40_nd_a_dependency_of_another_kind_is_not_bound() {
    let b = bed();
    let plugin_fs = files("nv-stx-plug");
    let plugin = stage_as(
        &b,
        &manifest("plugin", "processing-worker", "nv-stx-plug", &plugin_fs),
        &plugin_fs,
    );
    let p = stage_pinning(&b, &[("nv-stx-plug", "plugin", &plugin)]);
    executed(&b, &op(1), run(&b, &op(1), &install(&p)));
    executed(&b, &op(2), run(&b, &op(2), &activate("cp-023", &p, 0)));
    assert_eq!(reader(&b, CP023), Ok(p));
    assert!(!b.state.join("installations/cp-023/native-deps").exists());
}

#[test]
fn ct_dep_40_nd_a_planted_bind_entry_is_refused_and_never_followed() {
    // each bed: provider A active at generation 1, libq installed, provider B pinning libq installed
    let setup = || {
        let (b, a) = installed(true);
        let nd = stage_nd(&b, LIBQ, LIBQ_1, &nd_files(b"shared object bytes"));
        executed(&b, &op(1), run(&b, &op(1), &install(&nd)));
        let p = stage_pinning(&b, &[(LIBQ, "native-dependency", &nd)]);
        executed(&b, &op(2), run(&b, &op(2), &install(&p)));
        let nds = b.state.join("installations/cp-023/native-deps");
        std::fs::create_dir(&nds).unwrap();
        mode(&nds, 0o755);
        (b, a, p)
    };
    let victim_text: &[u8] = b"victim";
    for case in [
        "file",
        "dir",
        "absolute",
        "extra-dotdot",
        "other-root",
        "other-name",
        "tmp-dir",
    ] {
        let (b, a, p) = setup();
        let l = bind_path(&b, LIBQ);
        let victim = b.dir.join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("lib"), victim_text).unwrap();
        let (cause, planted_link) = match case {
            "file" => {
                std::fs::write(&l, b"planted").unwrap();
                ("not a root-owned symlink", None)
            }
            "dir" => {
                std::fs::create_dir(&l).unwrap();
                ("not a root-owned symlink", None)
            }
            "absolute" => ("points at", Some(victim.to_str().unwrap().to_owned())),
            "extra-dotdot" => (
                "points at",
                Some("../../../releases/native-deps/libq/../../../../victim".to_owned()),
            ),
            "other-root" => (
                "points at",
                Some("../../../../nv-stx/releases/native-deps/libq/libq-1.0.0".to_owned()),
            ),
            "other-name" => (
                "points at",
                Some("../../../releases/native-deps/libz/libq-1.0.0".to_owned()),
            ),
            _ => {
                std::fs::create_dir(bind_path(&b, "libq.tmp")).unwrap();
                ("libq.tmp", None)
            }
        };
        if let Some(t) = &planted_link {
            symlink(t, &l).unwrap();
        }
        refused(
            &b,
            &op(3),
            run(&b, &op(3), &activate("cp-023", &p, 1)),
            "DEP_HELPER_REFUSED",
            cause,
        );
        // nothing changed: active, generation, the planted entry and the victim behind it
        let to_a = format!("../../releases/{}", hex(&a.0));
        unchanged(&b, "cp-023", Some(&to_a), Some("1\n"));
        assert_eq!(reader(&b, CP023), Ok(a), "{case}");
        match case {
            "file" => assert_eq!(std::fs::read(&l).unwrap(), b"planted"),
            "dir" => assert!(std::fs::symlink_metadata(&l).unwrap().is_dir()),
            "tmp-dir" => assert!(!l.exists()),
            _ => assert_eq!(bind_text(&b, LIBQ), planted_link, "{case}"),
        }
        assert_eq!(std::fs::read(victim.join("lib")).unwrap(), victim_text);
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 1, "{case}");
        // PRESERVE: the planted entry removed, the same request activates and binds
        if case == "dir" {
            std::fs::remove_dir(&l).unwrap();
        } else if case == "tmp-dir" {
            std::fs::remove_dir(bind_path(&b, "libq.tmp")).unwrap();
        } else {
            std::fs::remove_file(&l).unwrap();
        }
        executed(&b, &op(4), run(&b, &op(4), &activate("cp-023", &p, 1)));
        assert_eq!(reader(&b, CP023), Ok(p), "{case}");
        assert_eq!(
            bind_text(&b, LIBQ).as_deref(),
            Some("../../../releases/native-deps/libq/libq-1.0.0"),
            "{case}"
        );
    }
    // installations/<instance>/native-deps itself a symlink to elsewhere: refused, nothing written there
    let (b, a, p) = setup();
    let nds = b.state.join("installations/cp-023/native-deps");
    std::fs::remove_dir(&nds).unwrap();
    let elsewhere = b.dir.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    mode(&elsewhere, 0o755);
    symlink(&elsewhere, &nds).unwrap();
    refused(
        &b,
        &op(3),
        run(&b, &op(3), &activate("cp-023", &p, 1)),
        "DEP_HELPER_REFUSED",
        "without a symlink",
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    assert_eq!(reader(&b, CP023), Ok(a));
    assert_eq!(generation(&b, "cp-023").as_deref(), Some("1\n"));
}

// ----------------------------------------------------------------------- the bind-time vendor check (core kinds)
//
// The owner ruling (SEAM-19 owner nv-stx, proposal (i), XO-approved, 12 November 2026): a native-dependency bind for
// a dependent whose own pinned manifest is a core kind on generic-host reads the installed tree with the verifier's
// step-7 reader and refuses a vendor-pinned link with DEP_PRIVILEGE_EXCEEDED. ActivateGeneration takes only providers today, so the
// core-kind cases drive its step 4 (`native_dependencies`, the call site) directly; the provider case runs the verb.

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;

fn u(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

/// A minimal aarch64 ELF64 shared object: one `PT_LOAD` over the file and a `PT_DYNAMIC` with `needed`, `soname`,
/// `DT_STRTAB` and `DT_STRSZ` (the pattern of `nv-stx-package`'s step-7 `stub_so`, built here, not by the reader).
fn elf(needed: &[&str], soname: Option<&str>) -> Vec<u8> {
    let mut b = vec![0u8; 64 + 2 * 56];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1;
    b[0x12..0x14].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes());
    let strtab = b.len();
    b.push(0);
    let mut offs = Vec::new();
    for n in needed.iter().copied().chain(soname) {
        offs.push(u(b.len() - strtab));
        b.extend_from_slice(n.as_bytes());
        b.push(0);
    }
    let strsz = u(b.len() - strtab);
    while !b.len().is_multiple_of(8) {
        b.push(0);
    }
    let dyn_off = b.len();
    let mut ent = |t: u64, v: u64| {
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(&v.to_le_bytes());
    };
    for (i, o) in offs.iter().enumerate() {
        ent(
            if i < needed.len() {
                DT_NEEDED
            } else {
                DT_SONAME
            },
            *o,
        );
    }
    ent(DT_STRTAB, u(strtab));
    ent(DT_STRSZ, strsz);
    ent(DT_NULL, 0);
    let (total, dyn_len) = (u(b.len()), u(b.len() - dyn_off));
    for (i, (t, off, sz)) in [(1u32, 0, total), (2u32, u(dyn_off), dyn_len)]
        .into_iter()
        .enumerate()
    {
        let h = 64 + i * 56;
        b[h..h + 4].copy_from_slice(&t.to_le_bytes());
        b[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
        b[h + 16..h + 24].copy_from_slice(&off.to_le_bytes());
        b[h + 32..h + 40].copy_from_slice(&sz.to_le_bytes());
    }
    b
}

/// A dependent's manifest (`kind`, `class`), its target declaring `profile` (absent when `None`), pinning `deps` as
/// native-dependencies.
fn dependent(
    kind: &str,
    class: &str,
    profile: Option<&str>,
    deps: &[(&str, &ArtifactDigest)],
) -> nv_stx_package::pinned::PinnedManifest {
    let fs = files(CP023.1);
    let mut v: Value = serde_json::from_slice(&manifest(kind, class, CP023.1, &fs)).unwrap();
    if let Some(p) = profile {
        v["target"]["deployment_profile"] = json!(p);
    }
    v["dependencies"] = deps
        .iter()
        .map(|(n, d)| json!({"name": n, "artifact_kind": "native-dependency", "artifact_digest": d.to_string()}))
        .collect();
    let m = jcs(&v).unwrap();
    nv_stx_package::pinned::PinnedManifest::open(&m, &artifact_digest(&m)).unwrap()
}

/// A generic-host data-service pinning `deps`.
fn data_service(deps: &[(&str, &ArtifactDigest)]) -> nv_stx_package::pinned::PinnedManifest {
    dependent("data-service", "data-service", Some("generic-host"), deps)
}

/// ActivateGeneration's step 4 on `b` for the dependent `m`: the number of binds it would write, or its refusal.
fn bind_step(b: &Bed, m: &nv_stx_package::pinned::PinnedManifest) -> Result<usize, Refusal> {
    let own = Owners {
        root_uid: b.uid,
        root_gid: b.gid,
        agent_uid: b.uid,
    };
    let state = crate::install::state_dir(&b.host.root, &own).unwrap();
    let releases = crate::install::dir_at(&state, "releases", own.root_uid).unwrap();
    crate::install::native_dependencies(&b.host.root, &own, m, &releases).map(|v| v.len())
}

/// Installs a native-dependency `name` whose `lib/libq.so.1` is `lib`, and returns its digest.
pub(crate) fn installed_nd(
    b: &Bed,
    n: u32,
    name: &str,
    release_id: &str,
    lib: &[u8],
) -> ArtifactDigest {
    let d = stage_nd(b, name, release_id, &nd_files(lib));
    executed(b, &op(n), run(b, &op(n), &install(&d)));
    d
}

fn privilege_exceeded(r: Result<usize, Refusal>, case: &str) {
    let e = r.unwrap_err();
    assert_eq!(e.code, "DEP_PRIVILEGE_EXCEEDED", "{case}: {}", e.detail);
    assert!(e.detail.contains("vendor-pinned"), "{case}: {}", e.detail);
}

#[test]
fn ct_dep_40_nd_a_core_dependent_refuses_a_tree_needing_libibverbs_or_with_a_pinned_soname() {
    let b = bed();
    let needs = installed_nd(
        &b,
        1,
        LIBQ,
        LIBQ_1,
        &elf(&["libc.so.6", "libibverbs.so.1"], Some("libq.so.1")),
    );
    let soname = installed_nd(
        &b,
        2,
        "libr",
        "libr-1.0.0",
        &elf(&["libc.so.6"], Some("libibverbs.so.1")),
    );
    privilege_exceeded(bind_step(&b, &data_service(&[(LIBQ, &needs)])), "DT_NEEDED");
    privilege_exceeded(
        bind_step(&b, &data_service(&[("libr", &soname)])),
        "DT_SONAME",
    );
    // PRESERVE on the same trees: the same data-service on bluefield (declared, or absent = bluefield) is not checked
    for profile in [Some("bluefield"), None] {
        let m = dependent(
            "data-service",
            "data-service",
            profile,
            &[(LIBQ, &needs), ("libr", &soname)],
        );
        assert_eq!(bind_step(&b, &m), Ok(2), "{profile:?}");
    }
}

#[test]
fn ct_dep_40_nd_a_provider_still_activates_and_binds_a_tree_needing_libibverbs() {
    let b = bed();
    let nd = installed_nd(
        &b,
        1,
        LIBQ,
        LIBQ_1,
        &elf(&["libc.so.6", "libibverbs.so.1"], None),
    );
    // not a core kind, even on generic-host: no check
    let m = dependent(
        "provider",
        "product-service-provider",
        Some("generic-host"),
        &[(LIBQ, &nd)],
    );
    assert_eq!(bind_step(&b, &m), Ok(1));
    // through the verb: the provider activates and its link is bound
    let p = stage_pinning(&b, &[(LIBQ, "native-dependency", &nd)]);
    executed(&b, &op(2), run(&b, &op(2), &install(&p)));
    executed(&b, &op(3), run(&b, &op(3), &activate("cp-023", &p, 0)));
    assert_eq!(reader(&b, CP023), Ok(p));
    assert_eq!(
        bind_text(&b, LIBQ).as_deref(),
        Some("../../../releases/native-deps/libq/libq-1.0.0")
    );
}

#[test]
fn ct_dep_40_nd_a_core_dependent_binds_a_tree_needing_only_libnuma() {
    let b = bed();
    let nd = installed_nd(
        &b,
        1,
        LIBQ,
        LIBQ_1,
        &elf(&["libc.so.6", "libnuma.so.1"], Some("libq.so.1")),
    );
    assert_eq!(bind_step(&b, &data_service(&[(LIBQ, &nd)])), Ok(1));
}

#[test]
fn ct_dep_40_nd_a_core_dependent_refuses_an_unparseable_elf_fail_closed() {
    let b = bed();
    // an ELF32 header: its names cannot be read, so it counts as linked
    let mut bad = b"\x7fELF\x01\x01\x01".to_vec();
    bad.resize(64, 0);
    let nd = installed_nd(&b, 1, LIBQ, LIBQ_1, &bad);
    privilege_exceeded(bind_step(&b, &data_service(&[(LIBQ, &nd)])), "ELF32");
    // PRESERVE: a file that is not an ELF at all is clean
    let plain = installed_nd(&b, 2, "libr", "libr-1.0.0", b"shared object bytes");
    assert_eq!(bind_step(&b, &data_service(&[("libr", &plain)])), Ok(1));
}

#[test]
fn ct_dep_40_nd_the_core_dependent_mapping_is_the_kind_and_the_generic_host_profile() {
    for (kind, class, profile, want) in [
        ("data-service", "data-service", Some("generic-host"), true),
        ("core", "core", Some("generic-host"), true),
        ("kms-service", "kms-service", Some("generic-host"), true),
        (
            "management-service",
            "management-service",
            Some("generic-host"),
            true,
        ),
        (
            "provider",
            "product-service-provider",
            Some("generic-host"),
            false,
        ),
        ("plugin", "processing-worker", Some("generic-host"), false),
        ("data-service", "data-service", Some("bluefield"), false),
        ("core", "core", None, false),
    ] {
        let m = dependent(kind, class, profile, &[]);
        assert_eq!(
            crate::install::core_dependent(m.manifest()),
            want,
            "{kind} {profile:?}"
        );
    }
}
