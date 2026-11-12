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
