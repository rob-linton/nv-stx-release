//! S1.4 (a), CT-DEP-26 (drop-in rendering, helper half): `drain-queue`'s `install_unit` in the card bed of
//! `unit_control_tests.rs` (its host journal persists epoch 10), with the recording [`Systemctl`].
//!
//! ALLOW: the service of a compiled provider row, values a preset admits, CPUs online: exactly
//! `<service>.d/50-nv-stx-preset.conf` appears, root 0644, holding the text written out below (the oracle is the
//! literal, not the renderer), and the only systemctl call is `daemon-reload`. DENY (zero systemctl calls, no
//! preset drop-in): a unit outside the grammar or not of the compiled table, values a preset refuses, a CPU the node
//! does not have, an unreadable online-CPU list, a stale epoch, and a request carrying a path or file text.

use super::*;

/// The preset drop-in of `unit` in the bed.
fn preset_file(b: &Bed, unit: &str) -> PathBuf {
    b.dir.join(format!(
        "usr/local/lib/systemd/system/{unit}.d/50-nv-stx-preset.conf"
    ))
}

/// Writes the node's online-CPU list beneath the bed's root.
fn online(b: &Bed, list: &str) {
    let d = b.dir.join("sys/devices/system/cpu");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("online"), list).unwrap();
    mode(&d.join("online"), 0o444);
}

fn values() -> serde_json::Value {
    serde_json::json!({"preset": "dev-combined-bf3-b3220@2", "allowed_cpus": "5-6", "cpu_weight": 10,
        "cpu_quota_milli": 1250, "memory_high_bytes": 469762048_u64, "memory_max_bytes": 536870912_u64,
        "memlock_bytes": 0, "tasks_max": 128, "nofile_max": 4096, "io_weight": 50})
}

fn install_unit(unit: &str, dropin: serde_json::Value, epoch: u64) -> serde_json::Value {
    serde_json::json!({"schema": "nv-stx.helper-request.v1", "request_id": OP, "node_id": ND, "journal_seq": 1,
        "expected_development_epoch": epoch,
        "action": {"verb": "install_unit", "unit": unit, "dropin": dropin}})
}

/// Every file below the unit directory, relative to it.
fn unit_tree(b: &Bed) -> Vec<String> {
    fn walk(base: &Path, d: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                out.push(p.strip_prefix(base).unwrap().display().to_string());
            }
        }
    }
    let base = b.dir.join("usr/local/lib/systemd/system");
    let mut out = Vec::new();
    walk(&base, &base, &mut out);
    out.sort();
    out
}

/// A parsed request refused by the helper's authority: zero systemctl calls, a `refused` result with `code` naming
/// `cause`, and nothing written below the unit directory.
fn refused(b: &Bed, code: &str, cause: &str) {
    let mut r = rec(b);
    let e = run(b, &mut r).unwrap_err();
    assert_eq!(e.code, code, "{}", e.detail);
    assert!(
        e.detail.contains(cause),
        "{} does not name {cause}",
        e.detail
    );
    assert!(r.calls.is_empty(), "systemctl ran: {:?}", r.calls);
    let res = result(b);
    assert_eq!(res["outcome"], "refused");
    assert_eq!(res["code"], code);
    assert!(unit_tree(b).is_empty(), "{:?}", unit_tree(b));
}

#[test]
fn s14a_allow_install_unit_writes_the_rendered_preset_drop_in_and_reloads() {
    let b = bed();
    online(&b, "0-7\n");
    put(&b, &install_unit(SERVICE, values(), EPOCH));
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload]);
    assert_eq!(r.drained_when_called, [true]);
    let p = preset_file(&b, SERVICE);
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        "# nv-stx preset=dev-combined-bf3-b3220@2\n[Service]\nAllowedCPUs=5-6\nCPUWeight=10\nCPUQuota=125%\n\
         MemoryHigh=469762048\nMemoryMax=536870912\nLimitMEMLOCK=0\nTasksMax=128\nLimitNOFILE=4096\nIOWeight=50\n"
    );
    let m = std::fs::metadata(&p).unwrap();
    assert_eq!(m.mode() & 0o7777, 0o644);
    assert_eq!(m.uid(), b.host.root_uid);
    // the one file written, under the compiled row's service (no temporary name left, no 50-nv-stx.conf touched)
    assert_eq!(
        unit_tree(&b),
        [format!("{SERVICE}.d/50-nv-stx-preset.conf")]
    );
    let res = result(&b);
    assert_eq!(res["outcome"], "executed");
    assert!(res.get("code").is_none());
    // a rewrite with other values replaces the file whole; with no CPU list, no online read is needed
    std::fs::remove_file(b.dir.join("sys/devices/system/cpu/online")).unwrap();
    let mut v = values();
    let o = v.as_object_mut().unwrap();
    o.remove("allowed_cpus");
    o.remove("cpu_quota_milli");
    // a fresh request ID: the done ring answers a re-delivered one with its recorded result
    let mut req = install_unit(SERVICE, v, EPOCH);
    let op2 = "op_01h00000000000000000000001";
    req["request_id"] = serde_json::json!(op2);
    put_bytes(
        &b,
        &format!("{op2}.json"),
        &serde_json::to_vec(&req).unwrap(),
        0o600,
    );
    let mut r = rec(&b);
    assert_eq!(run(&b, &mut r), Ok(Done::Executed));
    assert_eq!(r.calls, [Call::DaemonReload]);
    assert_eq!(
        std::fs::read_to_string(preset_file(&b, SERVICE)).unwrap(),
        "# nv-stx preset=dev-combined-bf3-b3220@2\n[Service]\nCPUWeight=10\nMemoryHigh=469762048\n\
         MemoryMax=536870912\nLimitMEMLOCK=0\nTasksMax=128\nLimitNOFILE=4096\nIOWeight=50\n"
    );
}

/// OQ-D0-17 (B) slice 3, review L4. ALLOW: the metadata members' units take their preset drop-in (the rows
/// `META_ROLE_UNITS`), here with the SEAM-19 §3.8 starting budgets the agent falls back to (`meta_role_default`), each
/// rendered whole: `CPUQuota=400%`/`100%`, `MemoryMax` 6 GiB/1 GiB, memlock 0, and TiKV's `LimitNOFILE` above the
/// 13,288 the pinned TiKV demands at start.
#[test]
fn meta_allow_install_unit_writes_each_members_budget() {
    for (unit, text) in [
        (
            "nv-stx-tikv.service",
            "# nv-stx preset=seam19-dev-start@1\n[Service]\nCPUWeight=100\nCPUQuota=400%\nMemoryHigh=6442450944\n\
             MemoryMax=6442450944\nLimitMEMLOCK=0\nTasksMax=4096\nLimitNOFILE=16384\nIOWeight=100\n",
        ),
        (
            "nv-stx-pd.service",
            "# nv-stx preset=seam19-dev-start@1\n[Service]\nCPUWeight=100\nCPUQuota=100%\nMemoryHigh=1073741824\n\
             MemoryMax=1073741824\nLimitMEMLOCK=0\nTasksMax=1024\nLimitNOFILE=8192\nIOWeight=100\n",
        ),
    ] {
        let b = bed();
        let d = nv_stx_config::preset::meta_role_default(unit).unwrap();
        assert!(d.nofile_max >= 13_288 || unit == "nv-stx-pd.service");
        let v = serde_json::json!({"preset": d.preset, "cpu_weight": d.cpu_weight,
            "cpu_quota_milli": d.cpu_quota_milli, "memory_high_bytes": d.memory_high_bytes,
            "memory_max_bytes": d.memory_max_bytes, "memlock_bytes": d.memlock_bytes, "tasks_max": d.tasks_max,
            "nofile_max": d.nofile_max, "io_weight": d.io_weight});
        put(&b, &install_unit(unit, v, EPOCH));
        let mut r = rec(&b);
        assert_eq!(run(&b, &mut r), Ok(Done::Executed), "{unit}");
        assert_eq!(r.calls, [Call::DaemonReload]);
        assert_eq!(
            std::fs::read_to_string(preset_file(&b, unit)).unwrap(),
            text
        );
    }
    assert!(nv_stx_config::preset::meta_role_default("nv-stx-storage.service").is_none());
}

/// DENY: a unit of the grammar that is not the service of a compiled provider row, role row or metadata member (a
/// service of no table, the agent, a provider instance off the table) is refused by the authority. (S4.27 PR-2: the lb
/// role's unit, once listed here, is a `ROLE_UNITS` row that takes its preset drop-in; `s427_p2_*` below.)
#[test]
fn s14a_deny_a_unit_that_is_not_a_compiled_provider_service() {
    for unit in [
        "nv-stx-console.service",
        "nv-stx-agent.service",
        "nv-stx-provider@cp-099.service",
        "nv-stx-provider@.service",
    ] {
        let b = bed();
        online(&b, "0-7\n");
        put(&b, &install_unit(unit, values(), EPOCH));
        refused(&b, "DEP_HELPER_REFUSED", "not the service of a compiled");
    }
}

/// DENY: a unit outside the grammar, a socket, values a preset refuses, and a request carrying a path or file text
/// never parse: no result, no systemctl call, nothing written.
#[test]
fn s14a_deny_a_request_that_does_not_parse() {
    let mut cases = vec![
        install_unit("sshd.service", values(), EPOCH),
        install_unit("nv-stx-x/../y.service", values(), EPOCH),
        install_unit("nv-stx-provider@cp-023.socket", values(), EPOCH),
    ];
    for (k, bad) in [
        ("memory_max_bytes", serde_json::json!(0)),
        ("memory_high_bytes", serde_json::json!(536870913_u64)),
        ("cpu_weight", serde_json::json!(0)),
        ("tasks_max", serde_json::json!(0)),
        ("allowed_cpus", serde_json::json!("6-5")),
        ("preset", serde_json::json!("../x")),
        ("text", serde_json::json!("[Service]\nUser=root\n")),
    ] {
        let mut v = values();
        v[k] = bad;
        cases.push(install_unit(SERVICE, v, EPOCH));
    }
    for (k, bad) in [
        (
            "path",
            serde_json::json!("/etc/systemd/system/sshd.service.d"),
        ),
        (
            "artifact",
            serde_json::json!(format!("sha256:{}", "ab".repeat(32))),
        ),
    ] {
        let mut req = install_unit(SERVICE, values(), EPOCH);
        req["action"][k] = bad;
        cases.push(req);
    }
    for (i, c) in cases.iter().enumerate() {
        let b = bed();
        online(&b, "0-7\n");
        put(&b, c);
        denied_unparsed(&b);
        assert!(
            unit_tree(&b).is_empty(),
            "case {i} wrote {:?}",
            unit_tree(&b)
        );
    }
}

/// DENY: a CPU the node does not have, or an online-CPU list that cannot be read, is refused before anything is
/// written; a stale epoch is `DEP_MODE_EPOCH_STALE`.
#[test]
fn s14a_deny_cpus_off_the_node_an_unknown_cpu_list_and_a_stale_epoch() {
    let b = bed();
    online(&b, "0-3\n");
    put(&b, &install_unit(SERVICE, values(), EPOCH));
    refused(&b, "DEP_HELPER_REFUSED", "CPU 5, which is not online");
    let b = bed();
    put(&b, &install_unit(SERVICE, values(), EPOCH));
    refused(&b, "DEP_HELPER_REFUSED", "/sys/devices/system/cpu/online");
    let b = bed();
    online(&b, "garbage\n");
    put(&b, &install_unit(SERVICE, values(), EPOCH));
    refused(&b, "DEP_HELPER_REFUSED", "is not a CPU list");
    let b = bed();
    online(&b, "0-7\n");
    put(&b, &install_unit(SERVICE, values(), EPOCH + 1));
    refused(&b, MODE_EPOCH_STALE, "is not the persisted epoch");
}

/// The shipped `dev-combined-bf3-b3220@3` preset, read from `packaging/` (the file the agent loads on fsp01).
fn s427_p2_shipped_at_3() -> nv_stx_config::preset::ResourcePreset {
    let p = format!(
        "{}/../../packaging/core/share/presets/dev-combined-bf3-b3220@3.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {p} is not readable (NO DATA): {e}"));
    nv_stx_config::preset::ResourcePreset::from_json(&text).unwrap()
}

/// The request JSON of `d`'s values, field by field (the agent's request carries exactly these).
fn s427_p2_values(d: &nv_stx_config::preset::PresetDropIn) -> serde_json::Value {
    let mut v = serde_json::json!({"preset": d.preset, "cpu_weight": d.cpu_weight,
        "memory_high_bytes": d.memory_high_bytes, "memory_max_bytes": d.memory_max_bytes,
        "memlock_bytes": d.memlock_bytes, "tasks_max": d.tasks_max, "nofile_max": d.nofile_max,
        "io_weight": d.io_weight});
    if let Some(c) = &d.allowed_cpus {
        v["allowed_cpus"] = serde_json::json!(nv_stx_config::preset::cpu_list(c.cpus()));
    }
    if let Some(q) = d.cpu_quota_milli {
        v["cpu_quota_milli"] = serde_json::json!(q);
    }
    v
}

/// S4.27 PR-2. ALLOW: each role unit of `ROLE_UNITS` takes its preset row's drop-in, exactly as a provider's: the lb
/// and storage rows of the shipped `dev-combined-bf3-b3220@3`, and a KMS row built here (no shipped preset on main
/// budgets `nv-stx-kms.service` yet). Each file is exactly the literal written from the preset JSON by hand (the
/// oracle is not the renderer): `MemoryMax` and `LimitMEMLOCK` of the row, root 0644, the only file below the unit
/// directory, and the only systemctl call `daemon-reload`.
#[test]
fn s427_p2_allow_install_unit_writes_each_role_units_preset_row() {
    let shipped = s427_p2_shipped_at_3().dropins();
    let kms = nv_stx_config::preset::PresetDropIn {
        preset: "s427-test-kms@1".to_owned(),
        allowed_cpus: None,
        cpu_weight: 100,
        cpu_quota_milli: Some(500),
        memory_high_bytes: 469_762_048,
        memory_max_bytes: 536_870_912,
        memlock_bytes: 16_777_216,
        tasks_max: 128,
        nofile_max: 4096,
        io_weight: 100,
    };
    for (unit, dropin, text) in [
        (
            "nv-stx-lb.service",
            shipped.get("nv-stx-lb.service").unwrap().clone(),
            "# nv-stx preset=dev-combined-bf3-b3220@3\n[Service]\nAllowedCPUs=6-7\nCPUWeight=100\nCPUQuota=100%\n\
             MemoryHigh=1610612736\nMemoryMax=2147483648\nLimitMEMLOCK=205520896\nTasksMax=512\nLimitNOFILE=65536\n\
             IOWeight=100\n",
        ),
        (
            "nv-stx-storage.service",
            shipped.get("nv-stx-storage.service").unwrap().clone(),
            "# nv-stx preset=dev-combined-bf3-b3220@3\n[Service]\nAllowedCPUs=5-6\nCPUWeight=100\nCPUQuota=150%\n\
             MemoryHigh=3221225472\nMemoryMax=4294967296\nLimitMEMLOCK=335544320\nTasksMax=512\nLimitNOFILE=69632\n\
             IOWeight=100\n",
        ),
        (
            "nv-stx-kms.service",
            kms.clone(),
            "# nv-stx preset=s427-test-kms@1\n[Service]\nCPUWeight=100\nCPUQuota=50%\nMemoryHigh=469762048\n\
             MemoryMax=536870912\nLimitMEMLOCK=16777216\nTasksMax=128\nLimitNOFILE=4096\nIOWeight=100\n",
        ),
    ] {
        let b = bed();
        online(&b, "0-7\n");
        put(&b, &install_unit(unit, s427_p2_values(&dropin), EPOCH));
        let mut r = rec(&b);
        assert_eq!(run(&b, &mut r), Ok(Done::Executed), "{unit}");
        assert_eq!(r.calls, [Call::DaemonReload], "{unit}");
        let p = preset_file(&b, unit);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text, "{unit}");
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o644, "{unit}");
        assert_eq!(m.uid(), b.host.root_uid, "{unit}");
        assert_eq!(
            unit_tree(&b),
            [format!("{unit}.d/50-nv-stx-preset.conf")],
            "{unit}"
        );
        assert_eq!(result(&b)["outcome"], "executed", "{unit}");
    }
}

/// S4.27 PR-2. DENY: a role unit the admitted preset has no row for gets no drop-in values, and an `install_unit`
/// without them never parses: no result, no systemctl call, nothing written. The shipped `@3` budgets no
/// `nv-stx-kms.service` (the agent's `role_preset_request` refuses to ask, `DEP_PRESET_UNFIT`); a role request whose
/// values a preset refuses is refused the same way.
#[test]
fn s427_p2_deny_a_role_unit_without_its_preset_row_writes_nothing() {
    assert!(
        !s427_p2_shipped_at_3()
            .dropins()
            .contains_key("nv-stx-kms.service")
    );
    let mut no_row = install_unit("nv-stx-kms.service", values(), EPOCH);
    no_row["action"].as_object_mut().unwrap().remove("dropin");
    let mut zero_max = values();
    zero_max["memory_max_bytes"] = serde_json::json!(0);
    for c in [
        no_row,
        install_unit("nv-stx-lb.service", zero_max.clone(), EPOCH),
        install_unit("nv-stx-storage.service", zero_max, EPOCH),
    ] {
        let b = bed();
        online(&b, "0-7\n");
        put(&b, &c);
        denied_unparsed(&b);
        assert!(unit_tree(&b).is_empty(), "{:?}", unit_tree(&b));
    }
    // a stale epoch refuses a role unit's drop-in as it does a provider's
    let b = bed();
    online(&b, "0-7\n");
    put(&b, &install_unit("nv-stx-lb.service", values(), EPOCH + 1));
    refused(&b, MODE_EPOCH_STALE, "is not the persisted epoch");
}

/// S4.27 PR-2. DENY: a unit of the grammar outside the provider, role and metadata tables is still refused by the
/// authority, a role unit's look-alikes included.
#[test]
fn s427_p2_deny_a_unit_outside_every_compiled_table_is_still_refused() {
    for unit in [
        "nv-stx-verifier.service",
        "nv-stx-kms@1.service",
        "nv-stx-lb-x.service",
        "nv-stx-storages.service",
        "nv-stx-agent.service",
    ] {
        let b = bed();
        online(&b, "0-7\n");
        put(&b, &install_unit(unit, values(), EPOCH));
        refused(&b, "DEP_HELPER_REFUSED", "not the service of a compiled");
    }
}
