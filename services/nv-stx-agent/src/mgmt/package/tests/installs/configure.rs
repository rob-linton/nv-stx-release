//! EX-D0-04 "configure", the storage half (owner conditions of 24 November 2026: nv-stx (1)-(8), nv-stx3 (SEAM-18),
//! nv-stx6 (a)-(f)): a plugin installation's `system`-scope settings through the real routes, `POST
//! /v1/system/plugin-installations` with `initial_config` and `PATCH …/{installation_id}` with `config`, over a real
//! packages store and host journal. The fixture is tests-only: a staged plugin release whose packed descriptor
//! declares one `system`-scope setting, `label` (a string of at most 65,536 characters), built here with its manifest,
//! `files[]` entry and `schema_digest` so `staged_view`'s re-check reads it as V9 admitted it.
//!
//! - ALLOW: a create with `initial_config` journals the `0x8032` version-6 record with `ext.installation.installed` and
//!   `ext.installation.configured` (action 73, revision 0 to 1) in its batch; a PATCH `set` then `unset` each write a
//!   version-6 record and `ext.installation.configured` (action 74, old and new digest, the path, never a value); the
//!   view reads `config`, `config_digest`, `config_schema_digest` and `config_applied: false`, read back equal, the
//!   ETag moving `"r1"`, `"r2"`, `"r3"`; the same key and body replay; `{}` and a set to the stored value are no-ops
//!   (same ETag, no record, no event); a restarted host reads the same view.
//! - DENY: the restricted claim session (403); an undeclared key, a wrong type, a configless installation (cp-023's
//!   shape) with a set, a secret-typed key (a descriptor `staged_view` refuses: 500, nothing read) and settings over 16
//!   KiB, each with the record count, the ETag and the audit unchanged, the problem naming the request's pointer; no
//!   `If-Match` 428, a stale one 412; a refused `initial_config` creates nothing. The problem `field` is the declared
//!   path, the undeclared path as sent, or the fixed placeholder for an over-long or invalid pointer.
//! - nv-stx3's log rule: a distinctive value, accepted and refused, is in no captured log line, no problem body and no
//!   audit record.

use nv_stx_config::installation_record::{PAYLOAD_VERSION_PLUGIN, PAYLOAD_VERSION_SETTINGS};
use nv_stx_telemetry::audit::proto::ExtInstallationConfigured;
use serde_json::{Value, json};

use super::updates::{patch, view};
use super::*;
use crate::mgmt::local::FIELD_POINTER_PLACEHOLDER;

const CFG_KEY: &str = "ik_install_configure_01";

/// The fixture's `system` scope: two declared settings, `label` and `note` (long strings, so two changes, each inside
/// the 16 KiB request body, can pass the 16 KiB settings bound together).
fn label_schema() -> Value {
    json!({"type": "object", "additionalProperties": false,
           "properties": {"label": {"type": "string", "maxLength": 65536},
                          "note": {"type": "string", "maxLength": 65536}}})
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Every event field logged while `f` runs on this thread, as `name=value` text (the route runs on this thread's
/// runtime, so its events are seen; a copy of `console/tests/reauth.rs`'s helper).
fn captured<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone)]
    struct Capture(Arc<Mutex<String>>);
    struct V<'a>(&'a mut String);
    impl tracing::field::Visit for V<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut s = self.0.lock().unwrap();
            event.record(&mut V(&mut s));
            s.push('\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }
    let c = Capture(Arc::default());
    let out = tracing::subscriber::with_default(c.clone(), f);
    let text = c.0.lock().unwrap().clone();
    (out, text)
}

/// cp-023's configless shape (`tools/xtask/src/provider_nvx.rs` `configless_release_descriptor`).
fn configless_schema() -> Value {
    json!({"additionalProperties": false, "type": "object"})
}

/// Stages a production-verified plugin release of package `name` (before the test's host opens) whose packed
/// descriptor's `system` scope is `schema`. Returns its digest and the descriptor's
/// `schema_digest` text.
fn stage_configurable(
    d: &Path,
    schema: &Value,
    configless: bool,
    name: &str,
) -> (ArtifactDigest, String) {
    let scopes = json!([{"schema": schema, "scope": "system"}]);
    let schema_hex = hex(&sha256(&nv_stx_package::json::jcs(&scopes).unwrap()));
    let descriptor = serde_json::to_vec(&json!({
        "callbacks": [], "configless": configless, "descriptor_version": "1", "fields": [],
        "package_id": name, "required_features": [],
        "schema_digest": format!("sha256:{schema_hex}"), "schema_version": "1", "scopes": scopes,
    }))
    .unwrap();
    let manifest = serde_json::to_vec(&json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": "plugin",
        "name": name,
        "version": "0.3.0",
        "release_id": format!("{name}-0.3.0"),
        "publisher": {"display": "nv-stx golden fixtures", "id": "fixture-publisher"},
        "execution_class": "processing-worker",
        "target": {"bsp": [], "cards": [], "cpu_features": ["neon"], "glibc_max": "2.35", "kernel_min": "5.15",
                   "os": [], "triple": "aarch64-unknown-linux-gnu"},
        "abi": {},
        "files": [{"encoding": "none", "mode": "0444", "path": "share/config.schema.json",
                   "sha256": hex(&sha256(&descriptor)), "size": descriptor.len()}],
        "dependencies": [],
        "privileges": {},
        "resources": {"cpu_milli": 0, "disk_bytes": 0, "hugepages_2m": 0, "memlock_bytes": 0, "memory_bytes": 0},
        "config": {"descriptor_path": "share/config.schema.json", "schema_sha256": schema_hex},
        "build": {"lockfile_sha256": "2".repeat(64), "records": [],
                  "source_revision": "0123456789abcdef0123456789abcdef01234567",
                  "source_tree_sha256": "1".repeat(64), "toolchain_rustc": "rustc 1.98.1"},
        "sbom": {"format": "cyclonedx-json", "path": "share/sbom.cdx.json"},
        "license": {"redistribution": false, "spdx": "LicenseRef-nv-stx-fixture"},
        "development_only": false,
        "security_version": 1,
        "total_size_bytes": descriptor.len()
    }))
    .unwrap();
    stage_named(d, &[(ArtifactKind::Plugin, &manifest, "0.3.0")], name);
    let digest = ArtifactDigest(sha256(&manifest));
    let share = d
        .join("packages/staged")
        .join(digest.to_string())
        .join("share");
    fs::create_dir_all(&share).unwrap();
    fs::write(share.join("config.schema.json"), &descriptor).unwrap();
    (digest, format!("sha256:{schema_hex}"))
}

/// The plugin form of the create body with `initial_config` `changes` (`None`: absent).
fn create_with(digest: &ArtifactDigest, changes: Option<Value>) -> Vec<u8> {
    let mut v = json!({
        "release": {"artifact_digest": digest.to_string()},
        "expected_generation": "0",
        "desired_state": "active",
    });
    if let Some(c) = changes {
        v["initial_config"] = json!({ "changes": c });
    }
    serde_json::to_vec(&v).unwrap()
}

/// A PATCH body `{"config":{"changes": changes}}` (`changes` `None`: `{"config":{}}`).
fn config(changes: Option<Value>) -> Vec<u8> {
    let c = changes.map_or_else(|| json!({}), |c| json!({ "changes": c }));
    serde_json::to_vec(&json!({ "config": c })).unwrap()
}

fn set(path: &str, value: Value) -> Value {
    json!([{"op": "set", "path": path, "value": value}])
}

/// `sha256:<hex>` of the canonical settings text `json`.
fn digest_of(json: &str) -> String {
    format!("sha256:{}", hex(&sha256(json.as_bytes())))
}

/// The journal's `ext.installation.configured` records: (action, details), in order.
fn configured(h: &Arc<ClaimHost>) -> Vec<(u32, ExtInstallationConfigured)> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .filter_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).unwrap();
            let e = ev.event();
            match e.details.as_ref().and_then(|d| d.details.as_ref()) {
                Some(Details::ExtInstallationConfigured(c)) => {
                    assert_eq!(e.kind_code, kinds::EXT_INSTALLATION_CONFIGURED);
                    Some((e.action, c.clone()))
                }
                _ => None,
            }
        })
        .collect()
}

/// The `0x8032` frames' payload versions, in order.
fn versions(h: &Arc<ClaimHost>) -> Vec<u16> {
    journal_frames(h)
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| f.payload_version)
        .collect()
}

/// The view's body and ETag for `id` (`token` an administrator's).
fn read(h: &Arc<ClaimHost>, token: &str, id: &str) -> (Value, String) {
    let (s, head, body) = view(h, token, id);
    assert_eq!(s, 200, "{body}");
    let tag = head
        .lines()
        .find_map(|l| l.strip_prefix("etag: "))
        .unwrap_or_else(|| panic!("no ETag: {head}"))
        .trim()
        .to_owned();
    (json(&body), tag)
}

/// Creates a plugin installation of `digest` (no `initial_config`), settled; returns its ID.
fn plugin_installed(h: &Arc<ClaimHost>, admin: &str, key: &str, digest: &ArtifactDigest) -> String {
    let (s, _, r) = create(h, admin, key, &create_with(digest, None));
    assert_eq!(s, 201, "{r}");
    let v = json(&r);
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(h, &op).state, OperationState::Succeeded);
    v["installation_id"].as_str().unwrap().to_owned()
}

/// A 4xx/5xx problem with `detail_code` `code` whose first field names `field`.
fn names(s: u16, r: &str, status: u16, code: &str, field: &str) {
    let p = json(r);
    assert_eq!((s, p["detail_code"].as_str()), (status, Some(code)), "{r}");
    assert_eq!(p["field_errors"][0]["field_id"], field, "{r}");
    assert_eq!(p["field_errors"][0]["pointer"], field, "{r}");
}

/// ALLOW (nv-stx6 (f), nv-stx (5)(7)(8), nv-stx3): the create's `initial_config`, a PATCH set then unset, the view read
/// back equal with `config_applied: false` and the ETag moving, one `ext.installation.configured` per accepted change
/// with the old and new digests and the path and no value; the replay, `{}` and a set to the stored value are no-ops.
#[test]
fn a_plugin_installation_takes_settings_at_create_and_by_patch() {
    let d = tmp("install-configure");
    let (digest, schema_digest) =
        stage_configurable(&d.0, &label_schema(), false, "nv-stx-fixture");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    // POST with initial_config: 201 installed, one version-6 record, installed + configured in its batch
    let (s, _, r) = create(
        &h,
        &admin,
        CFG_KEY,
        &create_with(&digest, Some(set("/label", json!("first")))),
    );
    assert_eq!(s, 201, "{r}");
    let v = json(&r);
    let id = v["installation_id"].as_str().unwrap().to_owned();
    let op = v["operation"]["id"].as_str().unwrap().to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    assert_eq!(versions(&h), [PAYLOAD_VERSION_SETTINGS]);
    let audits = configured(&h);
    assert_eq!(audits.len(), 1);
    let (action, c) = &audits[0];
    assert_eq!(
        *action,
        super::updates::registry_action("system.plugin_installations.create")
    );
    assert_eq!((c.old_revision, c.new_revision), (0, 1));
    assert!(c.old_settings_digest.is_empty());
    assert_eq!(
        format!("sha256:{}", hex(&c.new_settings_digest)),
        digest_of(r#"{"label":"first"}"#)
    );
    assert_eq!(format!("sha256:{}", hex(&c.schema_digest)), schema_digest);
    assert_eq!(
        (c.changed_paths.as_str(), c.paths_truncated),
        ("/label", false)
    );
    assert_eq!(
        c.installation_id,
        InstallationId::parse_text(&id).unwrap().as_bytes().to_vec()
    );
    // the same batch: record, operation, installed, configured (consecutive frames)
    let frames = journal_frames(&h);
    let rec_at = frames
        .iter()
        .position(|f| f.record_type == irec::RECORD_TYPE)
        .unwrap();
    let kinds_after: Vec<u32> = frames[rec_at + 2..rec_at + 4]
        .iter()
        .map(|f| {
            assert_eq!(f.record_type, crate::journal::store::AUDIT_RECORD);
            nv_stx_telemetry::audit::decode(&f.payload)
                .unwrap()
                .event()
                .kind_code
        })
        .collect();
    assert_eq!(
        kinds_after,
        [
            kinds::EXT_INSTALLATION_INSTALLED,
            kinds::EXT_INSTALLATION_CONFIGURED
        ]
    );
    let seqs: Vec<u64> = frames[rec_at..rec_at + 4].iter().map(|f| f.seq).collect();
    assert_eq!(seqs, (seqs[0]..seqs[0] + 4).collect::<Vec<_>>());
    // GET: the stored settings, read back equal, not applied
    let (v, tag) = read(&h, &admin, &id);
    assert_eq!(tag, "\"r1\"");
    assert_eq!(v["config"], json!({"label": "first"}));
    assert_eq!(v["config_digest"], digest_of(r#"{"label":"first"}"#));
    assert_eq!(v["config_schema_digest"], schema_digest.as_str());
    assert_eq!(v["config_applied"], false);
    // PATCH set: a new version-6 record, the ETag moves, one configured event (action 74, r1 -> r2)
    let body = config(Some(set("/label", json!("second"))));
    let (s, _, first) = patch(
        &h,
        &admin,
        Some("ik_cfg_patch_set_01"),
        &id,
        Some("\"r1\""),
        &body,
    );
    assert_eq!(s, 202, "{first}");
    assert_eq!(json(&first)["revision"], "2", "{first}");
    assert_eq!(
        versions(&h),
        [PAYLOAD_VERSION_SETTINGS, PAYLOAD_VERSION_SETTINGS]
    );
    let audits = configured(&h);
    assert_eq!(audits.len(), 2);
    let (action, c) = &audits[1];
    assert_eq!(
        *action,
        super::updates::registry_action("system.plugin_installations.update")
    );
    assert_eq!((c.old_revision, c.new_revision), (1, 2));
    assert_eq!(
        format!("sha256:{}", hex(&c.old_settings_digest)),
        digest_of(r#"{"label":"first"}"#)
    );
    assert_eq!(
        format!("sha256:{}", hex(&c.new_settings_digest)),
        digest_of(r#"{"label":"second"}"#)
    );
    assert_eq!(c.changed_paths, "/label");
    let (v, tag) = read(&h, &admin, &id);
    assert_eq!(
        (tag.as_str(), &v["config"]),
        ("\"r2\"", &json!({"label": "second"}))
    );
    // the same key and body replay: the first answer, nothing journalled
    let n = journal_frames(&h).len();
    let (s, head, again) = patch(
        &h,
        &admin,
        Some("ik_cfg_patch_set_01"),
        &id,
        Some("\"r1\""),
        &body,
    );
    assert_eq!((s, json(&again)), (202, json(&first)), "{again}");
    assert!(
        head.to_ascii_lowercase()
            .contains("idempotent-replayed: true"),
        "{head}"
    );
    assert_eq!(journal_frames(&h).len(), n);
    // {} and a set to the stored value: accepted no-ops, same ETag, no record, no event
    for (key, b) in [
        ("ik_cfg_patch_noop_01", config(None)),
        ("ik_cfg_patch_noop_02", config(Some(json!([])))),
        (
            "ik_cfg_patch_noop_03",
            config(Some(set("/label", json!("second")))),
        ),
    ] {
        let (s, _, r) = patch(&h, &admin, Some(key), &id, Some("\"r2\""), &b);
        assert_eq!(s, 202, "{key}: {r}");
        assert_eq!(json(&r)["revision"], "2", "{key}: {r}");
        assert_eq!(journal_frames(&h).len(), n, "{key}");
        assert_eq!(read(&h, &admin, &id).1, "\"r2\"");
    }
    assert_eq!(configured(&h).len(), 2);
    // PATCH unset: version 6 with the empty settings, r3, one more event
    let unset = config(Some(json!([{"op": "unset", "path": "/label"}])));
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_cfg_patch_unset_1"),
        &id,
        Some("\"r2\""),
        &unset,
    );
    assert_eq!(s, 202, "{r}");
    let (v, tag) = read(&h, &admin, &id);
    assert_eq!((tag.as_str(), &v["config"]), ("\"r3\"", &json!({})));
    assert_eq!(v["config_digest"], digest_of("{}"));
    let audits = configured(&h);
    assert_eq!(audits.len(), 3);
    assert_eq!(
        (audits[2].1.old_revision, audits[2].1.changed_paths.as_str()),
        (2, "/label")
    );
    drop(helper);
    // a restarted host reads the same view
    drop(h);
    let h = install_host(&d.0, Duration::from_secs(10));
    let admin = login(&h);
    let (v2, tag2) = read(&h, &admin, &id);
    assert_eq!((tag2, v2), (tag, v));
}

/// DENY (nv-stx6 (f), nv-stx (3)(5)(6), nv-stx3's 16 KiB bound, the coordinator's field terms): each refusal journals
/// nothing (the `0x8032` record count, the ETag and the configured events unchanged) and names the request's pointer,
/// never the value.
#[test]
fn configure_refusals_journal_nothing_and_name_the_pointer() {
    let d = tmp("install-configure-deny");
    let (digest, _) = stage_configurable(&d.0, &label_schema(), false, "nv-stx-fixture");
    let (configless, _) = stage_configurable(
        &d.0,
        &configless_schema(),
        true,
        "nv-stx-fixture-configless",
    );
    let secret_schema = json!({"type": "object", "additionalProperties": false,
                               "properties": {"label": {"type": "string", "maxLength": 64, "writeOnly": true}}});
    let (secret, _) = stage_configurable(&d.0, &secret_schema, false, "nv-stx-fixture-secret");
    let (near_full, _) = stage_configurable(&d.0, &label_schema(), false, "nv-stx-fixture-full");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (restricted, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = plugin_installed(&h, &admin, "ik_cfg_deny_create_1", &digest);
    let bare = plugin_installed(&h, &admin, "ik_cfg_deny_create_2", &configless);
    let hidden = plugin_installed(&h, &admin, "ik_cfg_deny_create_3", &secret);
    let full = plugin_installed(&h, &admin, "ik_cfg_deny_create_5", &near_full);
    drop(helper);
    // a near-full installation: `full` takes a 9,000-character note at r2 (accepted), so a second 9,000-character
    // change passes 16 KiB of settings while each body stays inside the route's 16 KiB body bound
    let note = config(Some(set("/note", json!("z".repeat(9000)))));
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_cfg_deny_note_001"),
        &full,
        Some("\"r1\""),
        &note,
    );
    assert_eq!(s, 202, "{r}");
    let n = versions(&h).len();
    let audits = configured(&h).len();
    let unchanged = |h: &Arc<ClaimHost>, what: &str| {
        assert_eq!(versions(h).len(), n, "{what}: a record was journalled");
        assert_eq!(
            configured(h).len(),
            audits,
            "{what}: an audit event was journalled"
        );
        for (i, tag) in [
            (&id, "\"r1\""),
            (&bare, "\"r1\""),
            (&hidden, "\"r1\""),
            (&full, "\"r2\""),
        ] {
            assert_eq!(read(h, &admin, i).1, tag, "{what}: the ETag moved");
        }
    };
    let over_long = format!("/{}", "x".repeat(300));
    let big = "y".repeat(9000);
    for (target, tag, key, b, code, field) in [
        // a declared key with a wrong type: the declared path
        (
            &id,
            "\"r1\"",
            "ik_cfg_deny_type_001",
            config(Some(set("/label", json!(5)))),
            "MGT_FIELD_INVALID",
            "/label",
        ),
        // an undeclared key: the path as sent
        (
            &id,
            "\"r1\"",
            "ik_cfg_deny_undecl_01",
            config(Some(set("/nope", json!(1)))),
            "MGT_PATCH_PATH_INVALID",
            "/nope",
        ),
        // an over-long undeclared path and a pointer that is not one: the placeholder, never the input cut short
        (
            &id,
            "\"r1\"",
            "ik_cfg_deny_long_001",
            config(Some(set(&over_long, json!(1)))),
            "MGT_PATCH_PATH_INVALID",
            FIELD_POINTER_PLACEHOLDER,
        ),
        (
            &id,
            "\"r1\"",
            "ik_cfg_deny_bad_ptr_1",
            config(Some(set("label", json!("x")))),
            "MGT_PATCH_PATH_INVALID",
            FIELD_POINTER_PLACEHOLDER,
        ),
        // a configless installation (cp-023's shape) with a set
        (
            &bare,
            "\"r1\"",
            "ik_cfg_deny_bare_001",
            config(Some(set("/label", json!("x")))),
            "MGT_PATCH_PATH_INVALID",
            "/label",
        ),
        // settings past 16 KiB of canonical text (nv-stx3's bound): the request's path
        (
            &full,
            "\"r2\"",
            "ik_cfg_deny_big_0001",
            config(Some(set("/label", json!(big)))),
            "ERR_LIMIT_EXCEEDED",
            "/label",
        ),
    ] {
        let (s, _, r) = patch(&h, &admin, Some(key), target, Some(tag), &b);
        let want = if code == "ERR_LIMIT_EXCEEDED" { s } else { 422 };
        assert!((400..500).contains(&s), "{key}: {s} {r}");
        names(s, &r, want, code, field);
        assert!(
            !r.contains("xxxxxxxx") && !r.contains("yyyyyyyy"),
            "{key}: a value or long input is echoed: {r}"
        );
        unchanged(&h, key);
    }
    // a secret-typed key: the staged descriptor's re-check (V9 refuses writeOnly) refuses it before any key is read
    let x = config(Some(set("/label", json!("x"))));
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_cfg_deny_secret_1"),
        &hidden,
        Some("\"r1\""),
        &x,
    );
    assert_eq!((s, detail(&r)), (500, "ERR_INTERNAL".to_owned()), "{r}");
    unchanged(&h, "secret");
    // not node.admin: the claim's restricted session
    let (s, _, r) = patch(
        &h,
        &restricted,
        Some("ik_cfg_deny_auth_001"),
        &id,
        Some("\"r1\""),
        &x,
    );
    assert_eq!((s, detail(&r)), (403, "AUZ_DENIED".to_owned()), "{r}");
    unchanged(&h, "restricted");
    // If-Match: missing 428, stale 412
    let (s, _, r) = patch(&h, &admin, Some("ik_cfg_deny_nomatch_1"), &id, None, &x);
    assert_eq!(
        (s, detail(&r)),
        (428, "ERR_PRECONDITION_REQUIRED".to_owned()),
        "{r}"
    );
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_cfg_deny_stale_001"),
        &id,
        Some("\"r9\""),
        &x,
    );
    assert_eq!(
        (s, detail(&r)),
        (412, "ERR_REVISION_CONFLICT".to_owned()),
        "{r}"
    );
    unchanged(&h, "if-match");
    // a refused initial_config creates nothing
    let before = journal_frames(&h).len();
    let (s, _, r) = create(
        &h,
        &admin,
        "ik_cfg_deny_create_4",
        &create_with(&digest, Some(set("/nope", json!(1)))),
    );
    names(s, &r, 422, "MGT_PATCH_PATH_INVALID", "/nope");
    assert_eq!(journal_frames(&h).len(), before);
    unchanged(&h, "initial_config");
    // PRESERVE: the legitimate change on the same installation is still accepted
    let (s, _, r) = patch(
        &h,
        &admin,
        Some("ik_cfg_deny_ok_00001"),
        &id,
        Some("\"r1\""),
        &x,
    );
    assert_eq!(s, 202, "{r}");
    assert_eq!(configured(&h).len(), audits + 1);
}

/// nv-stx3's log rule: a distinctive value set (accepted) and set where it is refused is in no captured log field, no
/// problem body and no audit record; the accepted one is stored (the record holds it).
#[test]
fn no_log_problem_or_audit_carries_a_settings_value() {
    const SENTINEL: &str = "SENTINEL-q7v9-do-not-log";
    let d = tmp("install-configure-log");
    let (digest, _) = stage_configurable(&d.0, &label_schema(), false, "nv-stx-fixture");
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let ((s, _, created), log_create) = captured(|| {
        create(
            &h,
            &admin,
            CFG_KEY,
            &create_with(&digest, Some(set("/label", json!(format!("{SENTINEL}-0"))))),
        )
    });
    assert_eq!(s, 201, "{created}");
    let id = json(&created)["installation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let op = json(&created)["operation"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(settled_op(&h, &op).state, OperationState::Succeeded);
    drop(helper);
    let ((s, _, accepted), log_set) = captured(|| {
        patch(
            &h,
            &admin,
            Some("ik_cfg_log_set_00001"),
            &id,
            Some("\"r1\""),
            &config(Some(set("/label", json!(format!("{SENTINEL}-1"))))),
        )
    });
    assert_eq!(s, 202, "{accepted}");
    let ((s, _, refused), log_refused) = captured(|| {
        patch(
            &h,
            &admin,
            Some("ik_cfg_log_refuse_001"),
            &id,
            Some("\"r2\""),
            &config(Some(set("/nope", json!(format!("{SENTINEL}-2"))))),
        )
    });
    assert_eq!(s, 422, "{refused}");
    // the refusal logged its path and code
    assert!(
        log_refused.contains("/nope") && log_refused.contains("MGT_PATCH_PATH_INVALID"),
        "{log_refused}"
    );
    for (what, text) in [
        ("create log", &log_create),
        ("set log", &log_set),
        ("refusal log", &log_refused),
        ("create answer", &created),
        ("set answer", &accepted),
        ("problem", &refused),
    ] {
        assert!(
            !text.contains(SENTINEL),
            "{what} carries a settings value: {text}"
        );
    }
    let audits: Vec<u8> = journal_frames(&h)
        .iter()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        .flat_map(|f| f.payload.clone())
        .collect();
    assert_eq!(configured(&h).len(), 2);
    assert!(
        !audits
            .windows(SENTINEL.len())
            .any(|w| w == SENTINEL.as_bytes()),
        "an audit record carries a value"
    );
    // the value itself is stored: the view reads it back
    assert_eq!(
        read(&h, &admin, &id).0["config"]["label"],
        format!("{SENTINEL}-1")
    );
}

/// PRESERVE (nv-stx's PRESERVE condition): a configless installation's view has no config member, and its `0x8032`
/// record stays version 5 until a change stores settings.
#[test]
fn a_configless_view_is_unchanged() {
    let d = tmp("install-configure-preserve");
    let (configless, _) = stage_configurable(
        &d.0,
        &configless_schema(),
        true,
        "nv-stx-fixture-configless",
    );
    let h = install_host(&d.0, Duration::from_secs(10));
    let (_, admin) = tokens(&h);
    let helper = FakeHelper::start(&d.0, executes);
    let id = plugin_installed(&h, &admin, "ik_cfg_preserve_00001", &configless);
    drop(helper);
    assert_eq!(versions(&h), [PAYLOAD_VERSION_PLUGIN]);
    let (v, tag) = read(&h, &admin, &id);
    assert_eq!(tag, "\"r1\"");
    for k in [
        "config",
        "config_digest",
        "config_schema_digest",
        "config_applied",
    ] {
        assert!(v.get(k).is_none(), "{k}: {v}");
    }
}
