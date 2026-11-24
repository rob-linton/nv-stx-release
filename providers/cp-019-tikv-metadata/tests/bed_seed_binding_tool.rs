//! The bed binding seed tool (`examples/bed-seed-binding`) end to end without a metadata store (WP-D1-07 task 3
//! (2b); SEAM-03 §3.6.11 R22/R23, OD-MD-29). The recording writer runs the library's own transaction
//! (`bed_source::seed_binding_in`) over the in-memory store, after the credential and bucket seeds' own transactions
//! wrote the namespace and bucket (the bed's real order). Stored values are read back with nv-stx-metadata's decoders.
//!
//! Like `bed_seed_bucket`, the key-file checks judge files by this process's own uid view, so these tests need a
//! harness whose uid is mapped.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[allow(dead_code)]
#[path = "../examples/bed-seed-binding/seed.rs"]
mod seed;
mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_cp_019_tikv_metadata::bed_source::{
    BindingChange, BindingChangeOutcome, BindingEvent, BindingSeed, BindingSeedOutcome, BucketSeed,
    BucketSeedOutcome, GrantSeed, GrantSeedOutcome, NamespaceStripes, PolicyStripes,
    change_binding_in, seed_binding_in, seed_bucket_in, seed_credential_in, seed_grant_in,
};
use nv_stx_metadata::authority::{
    NamespaceKey, OutboxEventKey, OutboxPartitionHeadKey, PluginBindingKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, OutboxPartitionHead, event_type};
use nv_stx_metadata::records::plugin_binding::{
    BindingChanged, BindingSetHead, DesiredState, DisableMode, EffectiveState, HookMode,
    PluginBinding,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BindingId, BucketEncryptionProfileId, BucketId, NamespaceId, PrincipalId, SecurityDomainId,
    TenantId,
};
use support::{Dir, MemTxn, Stored, block_on, decode, pki_files};

const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x91; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x92; 16]).unwrap(),
    }
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0x93; 16]).unwrap()
}

/// Writes the namespace (credential seed) and `bucket()` (bucket seed) through their own transactions.
fn seed_bucket(store: &mut Stored) {
    let principal = PrincipalId::from_bytes([0x94; 16]).unwrap();
    let rec = support::credential(scope(), principal, [0x95; 16], 'C');
    let mut t = MemTxn::new(store);
    assert_eq!(
        block_on(seed_credential_in(&mut t, &rec, PolicyStripes::BED_DEFAULT)).unwrap(),
        NamespaceStripes::Written,
        "harness: the namespace seed"
    );
    t.commit();
    let b = BucketSeed {
        scope: scope(),
        bucket: bucket(),
        name: b"gated-bucket".to_vec(),
        owner: principal,
        encryption_profile: BucketEncryptionProfileId::from_bytes([0x96; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([0x97; 16]).unwrap(),
        created_at_ns: 1,
        policy_stripes: PolicyStripes::BED_DEFAULT,
        compression: nv_stx_types::Selection::None,
    };
    let mut t = MemTxn::new(store);
    assert_eq!(
        block_on(seed_bucket_in(&mut t, &b)).unwrap(),
        BucketSeedOutcome::Written,
        "harness: the bucket seed"
    );
    t.commit();
}

/// Counts its calls and runs the library transaction over its in-memory store; commits only a `Written` outcome.
#[derive(Default)]
struct Recording {
    calls: AtomicUsize,
    seeds: Mutex<Vec<BindingSeed>>,
    /// The events of the committed writes, in commit order.
    events: Mutex<Vec<BindingEvent>>,
    store: Mutex<Stored>,
}

impl Recording {
    fn seeded() -> Self {
        let r = Self::default();
        seed_bucket(&mut r.store.lock().unwrap());
        r
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn snapshot(&self) -> Stored {
        self.store.lock().unwrap().clone()
    }
}

impl seed::BindingWriter for Recording {
    fn create(
        &self,
        _a: &seed::Args,
        s: &BindingSeed,
        event: BindingEvent,
    ) -> Result<BindingSeedOutcome, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seeds.lock().unwrap().push(s.clone());
        let mut store = self.store.lock().unwrap();
        let mut t = MemTxn::new(&mut store);
        let out = block_on(seed_binding_in(&mut t, s, event))
            .map_err(|e| format!("the store refused: {:?}", e.code()))?;
        if out == BindingSeedOutcome::Written {
            t.commit();
            self.events.lock().unwrap().push(event);
        }
        Ok(out)
    }
    fn change(
        &self,
        a: &seed::Args,
        binding: BindingId,
        change: BindingChange,
        event: BindingEvent,
    ) -> Result<BindingChangeOutcome, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut store = self.store.lock().unwrap();
        let mut t = MemTxn::new(&mut store);
        let out = block_on(change_binding_in(
            &mut t, &a.scope, a.bucket, binding, change, event,
        ))
        .map_err(|e| format!("the store refused: {:?}", e.code()))?;
        if matches!(out, BindingChangeOutcome::Changed { .. }) {
            t.commit();
            self.events.lock().unwrap().push(event);
        }
        Ok(out)
    }
    fn grant(&self, _a: &seed::Args, s: &GrantSeed) -> Result<GrantSeedOutcome, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut store = self.store.lock().unwrap();
        let mut t = MemTxn::new(&mut store);
        let out = block_on(seed_grant_in(&mut t, s))
            .map_err(|e| format!("the store refused: {:?}", e.code()))?;
        if out == GrantSeedOutcome::Written {
            t.commit();
        }
        Ok(out)
    }
}

/// The committed `binding.changed` events of partition 0, in commit order, each read at the key its recorded event ID
/// and order name: `(event row, its payload)`. Also checks the partition head names the last one.
fn binding_events(rec: &Recording) -> Vec<(OutboxEvent, BindingChanged)> {
    let store = rec.snapshot();
    let events = rec.events.lock().unwrap().clone();
    let out: Vec<_> = events
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let k = OutboxEventKey {
                partition: 0,
                commit_order: i as u64 + 1,
                event: e.id,
            }
            .encode_in(&scope())
            .unwrap();
            let row: OutboxEvent = decode(&k, &store[&k]);
            assert_eq!(row.id, e.id.as_bytes().to_vec());
            assert_eq!(row.time_ns, e.time_ns);
            let data = BindingChanged::decode(&row.data).unwrap();
            (row, data)
        })
        .collect();
    let hk = OutboxPartitionHeadKey { partition: 0 }
        .encode_in(&scope())
        .unwrap();
    if let Some(last) = events.last() {
        let head: OutboxPartitionHead = decode(&hk, &store[&hk]);
        assert_eq!(head.next_order, events.len() as u64 + 1);
        assert_eq!(head.last_event_id, last.id.as_bytes().to_vec());
        assert_eq!(revision_at(&store, &hk), events.len() as u64);
    } else {
        assert!(!store.contains_key(&hk), "an event head with no event");
    }
    out
}

struct Inputs {
    _d: Dir,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn inputs(tag: &str, domain: &str) -> Inputs {
    let d = Dir::new(&format!("binding-{tag}"));
    let (ca, cert, key) = pki_files(&d, domain);
    Inputs {
        _d: d,
        ca,
        cert,
        key,
    }
}

/// The arguments of a valid run for `scope()` and `bucket()`; `extra` replaces or adds flags, and a flag given with
/// the value `"-"` is dropped.
fn argv(i: &Inputs, extra: &[(&str, &str)]) -> Vec<OsString> {
    let p = |x: &Path| x.display().to_string();
    let mut v: Vec<(&str, String)> = vec![
        ("--pd", "127.0.0.1:1".to_string()),
        ("--ca", p(&i.ca)),
        ("--cert", p(&i.cert)),
        ("--key", p(&i.key)),
        ("--tenant", scope().tenant.to_text()),
        ("--namespace", scope().namespace.to_text()),
        ("--bucket", bucket().to_text()),
        ("--release-digest", DIGEST.to_string()),
    ];
    for (k, val) in extra {
        if let Some(e) = v.iter_mut().find(|(f, _)| f == k) {
            e.1 = (*val).to_string();
        } else {
            v.push((k, (*val).to_string()));
        }
    }
    v.into_iter()
        .filter(|(_, val)| val != "-")
        .flat_map(|(f, val)| [OsString::from(f), OsString::from(val)])
        .collect()
}

fn run_with(args: Vec<OsString>, w: &dyn seed::BindingWriter) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(args, &mut out, &mut err, w);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn report(out: &str) -> serde_json::Value {
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "{out}");
    serde_json::from_str(lines[0]).unwrap()
}

/// The stored binding the report names, and the bucket's head row.
fn stored(store: &Stored, binding: &str) -> (PluginBinding, BindingSetHead) {
    let id: BindingId = binding.parse().unwrap();
    let kb = PluginBindingKey::binding(bucket(), id, 1)
        .unwrap()
        .encode_in(&scope())
        .unwrap();
    let kh = PluginBindingKey::head(bucket())
        .encode_in(&scope())
        .unwrap();
    (decode(&kb, &store[&kb]), decode(&kh, &store[&kh]))
}

#[test]
fn usage_errors_exit_2_and_never_reach_the_writer() {
    let rec = Recording::seeded();
    let i = inputs("usage", "dev-t1");
    let upper = DIGEST.to_uppercase();
    let zero = "0".repeat(64);
    let short = &DIGEST[..62];
    for extra in [
        vec![("--release-digest", "-")],
        vec![("--release-digest", upper.as_str())],
        vec![("--release-digest", zero.as_str())],
        vec![("--release-digest", short)],
        vec![("--schema-digest", "xyz")],
        vec![("--bucket", "gated-bucket")],
        vec![("--hooks", "get.admit")],
        vec![("--hooks", "put.admit,put.admit")],
        vec![("--gate", "maybe")],
        vec![("--deadline-ms", "0")],
        vec![("--deadline-ms", "30001")],
    ] {
        let (code, out, err) = run_with(argv(&i, &extra), &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{extra:?}: {err}");
        assert!(out.is_empty(), "{extra:?}");
    }
    assert_eq!(rec.calls(), 0, "a usage error reached the writer");
}

/// C2 through the tool: `--settings` under the digest a configless plugin's binding pins (the configless release
/// descriptor's scopes digest, written out here as `nv-stx-plugin pack` prints it) is refused before any write; the
/// same settings under a real settings schema's digest are written.
#[test]
fn settings_under_the_configless_scopes_digest_are_refused_and_under_a_real_digest_written() {
    const CONFIGLESS_SCOPES: &str =
        "36066ae01d28413ffb79c58f40ce1a90ec798991f918d7a5aa4332c06b905324";
    let rec = Recording::seeded();
    let before = rec.snapshot();
    let i = inputs("settings", "dev-t1");
    let settings = i._d.file("settings.json", br#"{"mode":"enforce"}"#, 0o600);
    let path = settings.display().to_string();
    // DENY
    let (code, out, err) = run_with(
        argv(
            &i,
            &[
                ("--schema-digest", CONFIGLESS_SCOPES),
                ("--settings", path.as_str()),
            ],
        ),
        &rec,
    );
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("--settings is refused"), "{err}");
    assert!(out.is_empty());
    assert_eq!(rec.calls(), 0, "the writer was called");
    assert_eq!(rec.snapshot(), before);
    // ALLOW
    let real = "bb".repeat(32);
    let (code, out, err) = run_with(
        argv(
            &i,
            &[
                ("--schema-digest", real.as_str()),
                ("--settings", path.as_str()),
            ],
        ),
        &rec,
    );
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    // read back by a reader that knows `md.binding-settings` (0x0004; the shared `decode` knows no capability)
    use nv_stx_metadata::authority::Record as _;
    let id: BindingId = report(&out)["binding"].as_str().unwrap().parse().unwrap();
    let kb = PluginBindingKey::binding(bucket(), id, 1)
        .unwrap()
        .encode_in(&scope())
        .unwrap();
    let (kh, _) = nv_stx_metadata::families::validate_key(&kb).unwrap();
    let v = nv_stx_metadata::value::decode_value(&kh, &rec.snapshot()[&kb], &[0x0004]).unwrap();
    let b = PluginBinding::decode_body(&v.body, v.header.schema_version).unwrap();
    assert_eq!(b.schema_digest, vec![0xBB; 32]);
    assert_eq!(b.settings.as_deref(), Some(&br#"{"mode":"enforce"}"#[..]));
}

#[test]
fn no_flag_carries_a_secret() {
    for f in seed::FLAGS {
        assert!(
            !f.contains("secret") && !f.contains("seal") && !f.contains("token"),
            "{f}"
        );
    }
}

#[test]
fn a_production_leaf_is_refused_before_any_write() {
    let rec = Recording::seeded();
    let before = rec.snapshot();
    let i = inputs("prod", "prod");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(out.is_empty());
    assert_eq!(rec.calls(), 0, "the writer was called");
    assert_eq!(rec.snapshot(), before);
}

#[test]
fn an_absent_bucket_is_refused_and_once_seeded_is_bound() {
    // DENY: an empty store has no such bucket
    let rec = Recording::default();
    let i = inputs("absent", "dev-t1");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("bed-seed-bucket"), "{err}");
    assert!(out.is_empty());
    assert!(rec.snapshot().is_empty(), "the refused run wrote");
    // ALLOW: once the bucket seed wrote it, the same arguments bind it
    seed_bucket(&mut rec.store.lock().unwrap());
    let (code, _, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
}

#[test]
fn a_seeded_bucket_gets_its_first_binding_and_a_second_run_writes_nothing() {
    let rec = Recording::seeded();
    let before = rec.snapshot().len();
    let i = inputs("bind", "dev-t1");
    let (code, out, err) = run_with(argv(&i, &[("--trust-domain", "dev-t1")]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let r = report(&out);
    assert_eq!(r["bucket"], bucket().to_text().as_str());
    assert_eq!(r["release_digest"], DIGEST);
    assert_eq!(
        r["hooks"],
        serde_json::json!(["put.admit", "object.committed"])
    );
    let store = rec.snapshot();
    // exactly the binding, its head row, its binding.changed event and the outbox partition head
    assert_eq!(store.len(), before + 4);
    let events = binding_events(&rec);
    assert_eq!(events.len(), 1);
    assert_eq!(
        r["event"],
        rec.events.lock().unwrap()[0].id.to_text().as_str()
    );
    let (b, h) = stored(&store, r["binding"].as_str().unwrap());
    assert_eq!(h.binding_set_generation, 1);
    assert_eq!(b.generation, 1);
    assert_eq!(b.bucket().unwrap(), bucket());
    assert_eq!(b.release().unwrap(), [0xAA; 32]);
    assert_eq!(b.schema_digest, vec![0u8; 32]);
    assert_eq!(b.desired_state, DesiredState::Enabled as i32);
    assert_eq!(b.effective().unwrap(), EffectiveState::Active);
    assert_eq!(
        b.installation().unwrap().to_text(),
        r["installation"].as_str().unwrap()
    );
    let admit = b.subscription(1).unwrap();
    assert_eq!(admit.mode, HookMode::Sync as i32);
    assert!(admit.required, "put.admit is a required gate by default");
    assert_eq!(admit.deadline_ms, seed::DEFAULT_DEADLINE_MS);
    let committed = b.subscription(8).unwrap();
    assert_eq!(committed.mode, HookMode::Async as i32);
    assert!(!committed.required);
    // DENY: the bucket is bound now; a second run writes nothing
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("bound before"), "{err}");
    assert!(out.is_empty());
    assert_eq!(rec.snapshot(), store, "the second run wrote");
}

#[test]
fn an_optional_put_admit_only_binding_is_written_as_asked() {
    let rec = Recording::seeded();
    let i = inputs("optional", "dev-t1");
    let (code, out, err) = run_with(
        argv(
            &i,
            &[
                ("--hooks", "put.admit"),
                ("--gate", "optional"),
                ("--deadline-ms", "750"),
            ],
        ),
        &rec,
    );
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let r = report(&out);
    assert_eq!(r["hooks"], serde_json::json!(["put.admit"]));
    let (b, _) = stored(&rec.snapshot(), r["binding"].as_str().unwrap());
    assert_eq!(b.subscriptions.len(), 1);
    let s = b.subscription(1).unwrap();
    assert!(!s.required);
    assert_eq!(s.deadline_ms, 750);
    assert!(b.subscription(8).is_none());
    // the seed the tool built is the one stored: one call, the drawn binding ID reported
    assert_eq!(rec.calls(), 1);
    assert_eq!(
        rec.seeds.lock().unwrap()[0].binding.to_text(),
        r["binding"].as_str().unwrap()
    );
}

/// The stored row of `binding` at `generation`, `None` when absent.
fn row_at(store: &Stored, binding: &str, generation: u64) -> Option<PluginBinding> {
    let id: BindingId = binding.parse().unwrap();
    let k = PluginBindingKey::binding(bucket(), id, generation)
        .unwrap()
        .encode_in(&scope())
        .unwrap();
    store.get(&k).map(|v| decode(&k, v))
}

fn head_generation(store: &Stored) -> u64 {
    let k = PluginBindingKey::head(bucket())
        .encode_in(&scope())
        .unwrap();
    decode::<BindingSetHead>(&k, &store[&k]).binding_set_generation
}

/// The stored §3.5 `record_revision` of the value at `k`.
fn revision_at(store: &Stored, k: &[u8]) -> u64 {
    let (kh, _) = nv_stx_metadata::families::validate_key(k).unwrap();
    nv_stx_metadata::value::decode_value(&kh, &store[k], &[])
        .unwrap()
        .header
        .record_revision
}

/// The binding-set head row's stored §3.5 `record_revision`.
fn head_revision(store: &Stored) -> u64 {
    let k = PluginBindingKey::head(bucket())
        .encode_in(&scope())
        .unwrap();
    revision_at(store, &k)
}

/// `verb` with the common flags of a valid run (no `--release-digest`) and `extra`.
fn verb_args(i: &Inputs, verb: &str, extra: &[(&str, &str)]) -> Vec<OsString> {
    let mut a = vec![OsString::from(verb)];
    a.extend(argv(i, &[&[("--release-digest", "-")], extra].concat()));
    a
}

#[test]
fn disable_and_enable_replace_the_binding_s_row_and_advance_the_head() {
    let rec = Recording::seeded();
    let i = inputs("change", "dev-t1");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let id = report(&out)["binding"].as_str().unwrap().to_string();
    let created = rec.snapshot();
    let first = row_at(&created, &id, 1).unwrap();
    assert_eq!(head_revision(&created), 1);
    let change = |verb: &str, extra: &[(&str, &str)]| {
        let b = [("--binding", id.as_str())];
        run_with(verb_args(&i, verb, &[&b[..], extra].concat()), &rec)
    };
    // disable (drain by default): generation 2 replaces generation 1, and the head moves to 2
    let (code, out, err) = change("disable", &[]);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let r = report(&out);
    assert_eq!(r["changed"], true);
    assert_eq!(r["binding_generation"], 2);
    assert_eq!(r["binding_set_generation"], 2);
    let s = rec.snapshot();
    assert_eq!(
        s.len(),
        created.len() + 1,
        "one live row per binding, plus the change's event"
    );
    assert_eq!(
        r["event"],
        rec.events.lock().unwrap()[1].id.to_text().as_str()
    );
    assert!(
        row_at(&s, &id, 1).is_none(),
        "the old generation is still stored"
    );
    let b = row_at(&s, &id, 2).unwrap();
    assert_eq!(b.desired_state, DesiredState::Disabled as i32);
    assert_eq!(b.disable_mode, DisableMode::Drain as i32);
    assert_eq!(b.effective().unwrap(), EffectiveState::Disabled);
    // everything but the state and the generation is carried over
    assert_eq!(b.subscriptions, first.subscriptions);
    assert_eq!(b.release().unwrap(), first.release().unwrap());
    assert_eq!(b.installation_id, first.installation_id);
    assert_eq!(head_generation(&s), 2);
    // §3.5: the rewritten head carries the stored record_revision plus one
    assert_eq!(head_revision(&s), 2);
    // the same disable again: unchanged, nothing written
    let (code, out, err) = change("disable", &[("--disable-mode", "drain")]);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_eq!(report(&out)["changed"], false);
    assert!(report(&out)["event"].is_null());
    assert_eq!(rec.snapshot(), s, "an unchanged run wrote");
    // another disable mode is a change
    let (code, _, err) = change("disable", &[("--disable-mode", "cancel")]);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let b = row_at(&rec.snapshot(), &id, 3).unwrap();
    assert_eq!(b.disable_mode, DisableMode::Cancel as i32);
    // enable: generation 4, Active, no disable mode, head 4
    let (code, out, err) = change("enable", &[]);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_eq!(report(&out)["binding_generation"], 4);
    let s = rec.snapshot();
    let b = row_at(&s, &id, 4).unwrap();
    assert_eq!(b.desired_state, DesiredState::Enabled as i32);
    assert_eq!(b.disable_mode, 0);
    assert_eq!(b.effective().unwrap(), EffectiveState::Active);
    assert!(b.subscription(1).unwrap().required);
    assert_eq!(head_generation(&s), 4);
    assert_eq!(head_revision(&s), 4);
    assert_eq!(s.len(), created.len() + 3);
    // every write emitted one binding.changed event, in order, naming the state it wrote
    let id: BindingId = id.parse().unwrap();
    let want = [
        (1, DesiredState::Enabled, DisableMode::Unspecified),
        (2, DesiredState::Disabled, DisableMode::Drain),
        (3, DesiredState::Disabled, DisableMode::Cancel),
        (4, DesiredState::Enabled, DisableMode::Unspecified),
    ];
    let events = binding_events(&rec);
    assert_eq!(events.len(), want.len());
    for ((row, data), (generation, desired, disable_mode)) in events.iter().zip(want) {
        assert_eq!(row.r#type, event_type(EventClass::BindingChanged));
        assert_eq!(row.partition, 0);
        assert!(row.commit_id.is_empty());
        // the namespace's policy generation (the credential seed's stripes, generation 1)
        assert_eq!(row.policy_generation, 1);
        assert_eq!(
            *data,
            BindingChanged {
                bucket: bucket(),
                binding: id,
                binding_generation: generation,
                binding_set_generation: generation,
                desired,
                disable_mode,
            }
        );
    }
}

#[test]
fn a_change_of_an_unknown_binding_or_an_unbound_bucket_writes_nothing() {
    let rec = Recording::seeded();
    let i = inputs("unknown", "dev-t1");
    let stranger = BindingId::from_bytes([0x9A; 16]).unwrap().to_text();
    let b = [("--binding", stranger.as_str())];
    // DENY: the bucket has never been bound
    let before = rec.snapshot();
    let (code, out, err) = run_with(verb_args(&i, "disable", &b), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("no such binding"), "{err}");
    assert!(out.is_empty());
    assert_eq!(rec.snapshot(), before);
    // DENY: a bound bucket, another binding
    let (code, _, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let bound = rec.snapshot();
    let (code, _, err) = run_with(verb_args(&i, "enable", &b), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("no such binding"), "{err}");
    assert_eq!(rec.snapshot(), bound);
}

#[test]
fn a_flag_of_another_verb_is_a_usage_error() {
    let rec = Recording::seeded();
    let i = inputs("verbs", "dev-t1");
    let id = BindingId::from_bytes([0x9B; 16]).unwrap().to_text();
    let id = id.as_str();
    for (verb, extra) in [
        // enable and disable need --binding and take no create flag
        ("enable", vec![]),
        ("disable", vec![("--binding", id), ("--hooks", "put.admit")]),
        (
            "enable",
            vec![("--binding", id), ("--disable-mode", "drain")],
        ),
        (
            "disable",
            vec![("--binding", id), ("--disable-mode", "pause")],
        ),
    ] {
        let (code, out, err) = run_with(verb_args(&i, verb, &extra), &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{verb} {extra:?}: {err}");
        assert!(out.is_empty());
    }
    // create takes no --binding or --disable-mode, with or without the verb
    let (code, _, err) = run_with(argv(&i, &[("--binding", id)]), &rec);
    assert_eq!(code, seed::EXIT_USAGE, "{err}");
    let mut a = vec![OsString::from("create")];
    a.extend(argv(&i, &[("--disable-mode", "drain")]));
    let (code, _, err) = run_with(a, &rec);
    assert_eq!(code, seed::EXIT_USAGE, "{err}");
    // enable with a create flag
    let mut a = vec![OsString::from("enable")];
    a.extend(argv(&i, &[("--binding", id)]));
    let (code, _, err) = run_with(a, &rec);
    assert_eq!(
        code,
        seed::EXIT_USAGE,
        "--release-digest given to enable: {err}"
    );
    assert_eq!(rec.calls(), 0, "a usage error reached the writer");
    // PRESERVE: the explicit create verb is the default's run
    let mut a = vec![OsString::from("create")];
    a.extend(argv(&i, &[]));
    let (code, _, err) = run_with(a, &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
}

/// s39cp8 step 8: `--output-grant` through the tool (SEAM-03 owner condition 7).
mod output_grant {
    use super::*;
    use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
    use nv_stx_metadata::authority::{DestinationGrantKey, Record as _};
    use nv_stx_metadata::records::destination_grant::{
        ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
    };
    use nv_stx_types::id::DestinationGrantId;

    const GRANT: &str = "d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8d8";

    /// Stores an active grant `[0xD8; 16]` of `owner` covering an output of the run's release into `bucket()`.
    fn plant(rec: &Recording, owner: &NamespaceScope) {
        let body = DestinationGrant {
            grant_id: vec![0xD8; 16],
            bucket: bucket().as_bytes().to_vec(),
            release_digest: vec![0xAA; 32],
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![ACTION_DERIVED_CREATE.to_string()],
            granted_by: vec![0x94; 16],
            created_ms: 1,
            expires_at_ms: 0,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
            source_bucket: Vec::new(),
            grantee: Vec::new(),
        };
        let k = DestinationGrantKey {
            grant: DestinationGrantId::from_bytes([0xD8; 16]).unwrap(),
        }
        .encode_in(owner)
        .unwrap();
        let v = encode_owned(owner, &k, &body).unwrap();
        rec.store.lock().unwrap().insert(k, v);
    }

    fn head_key() -> Vec<u8> {
        PluginBindingKey::head(bucket())
            .encode_in(&scope())
            .unwrap()
    }

    /// DENY: an all-zero grant ID and malformed hex (short, long, upper case, non-hex) are usage errors, refused before
    /// the writer is called: nothing is written and the bucket has no binding.
    #[test]
    fn deny_all_zero_and_malformed_hex_are_refused_before_any_write() {
        let rec = Recording::seeded();
        plant(&rec, &scope());
        let before = rec.snapshot();
        let i = inputs("outgrant-usage", "dev-t1");
        let zero = "0".repeat(32);
        let short = &GRANT[..31];
        let long = format!("{GRANT}d");
        let even_short = &GRANT[..30];
        let upper = GRANT.to_uppercase();
        let non_hex = format!("{}g", &GRANT[..31]);
        for bad in [
            zero.as_str(),
            short,
            long.as_str(),
            even_short,
            upper.as_str(),
            non_hex.as_str(),
            "",
        ] {
            let (code, out, err) = run_with(argv(&i, &[("--output-grant", bad)]), &rec);
            assert_eq!(code, seed::EXIT_USAGE, "{bad:?}: {err}");
            assert!(err.contains("--output-grant"), "{bad:?}: {err}");
            assert!(out.is_empty(), "{bad:?}");
        }
        assert_eq!(rec.calls(), 0, "a malformed grant reached the writer");
        assert_eq!(rec.snapshot(), before);
        assert!(!rec.snapshot().contains_key(&head_key()));
        // enable and disable take no --output-grant
        let (code, _, err) = run_with(
            verb_args(
                &i,
                "enable",
                &[("--binding", "bd_x"), ("--output-grant", GRANT)],
            ),
            &rec,
        );
        assert_eq!(code, seed::EXIT_USAGE, "{err}");
        assert!(
            err.contains("--output-grant is not a flag of enable"),
            "{err}"
        );
    }

    /// DENY: another namespace's grant under the same ID is refused by the store step, nothing written; ALLOW: once
    /// the binding's own namespace holds the grant, the same arguments write the binding with that output.
    #[test]
    fn a_foreign_grant_is_refused_and_a_same_namespace_grant_is_written() {
        let rec = Recording::seeded();
        let other = NamespaceScope {
            namespace: NamespaceId::from_bytes([0x9C; 16]).unwrap(),
            ..scope()
        };
        plant(&rec, &other);
        let before = rec.snapshot();
        let i = inputs("outgrant", "dev-t1");
        let args = || argv(&i, &[("--output-grant", GRANT)]);
        // DENY
        let (code, out, err) = run_with(args(), &rec);
        assert_eq!(code, seed::EXIT_REFUSED, "{err}");
        assert!(
            err.contains("no DestinationGrant of this namespace"),
            "{err}"
        );
        assert!(out.is_empty());
        assert_eq!(rec.snapshot(), before, "the refused run wrote");
        assert!(!rec.snapshot().contains_key(&head_key()));
        // ALLOW
        plant(&rec, &scope());
        let (code, out, err) = run_with(args(), &rec);
        assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
        let r = report(&out);
        assert_eq!(r["output_grant"], GRANT);
        let id: BindingId = r["binding"].as_str().unwrap().parse().unwrap();
        let kb = PluginBindingKey::binding(bucket(), id, 1)
            .unwrap()
            .encode_in(&scope())
            .unwrap();
        let (kh, _) = nv_stx_metadata::families::validate_key(&kb).unwrap();
        let v = nv_stx_metadata::value::decode_value(&kh, &rec.snapshot()[&kb], &[0x0008]).unwrap();
        let b = PluginBinding::decode_body(&v.body, v.header.schema_version).unwrap();
        assert_eq!(
            b.output.unwrap().grant().unwrap(),
            DestinationGrantId::from_bytes([0xD8; 16]).unwrap()
        );
        // PRESERVE: a run without the flag reports no output grant
        let rec = Recording::seeded();
        let (code, out, err) = run_with(argv(&i, &[]), &rec);
        assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
        assert!(report(&out)["output_grant"].is_null());
    }
}

/// s39cp8 step 8: the `grant` verb seeds the DestinationGrant `create --output-grant` names, as the product create
/// writes it.
mod grant_verb {
    use super::*;
    use nv_stx_metadata::authority::DestinationGrantKey;
    use nv_stx_metadata::records::destination_grant::{
        ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
    };
    use nv_stx_types::id::DestinationGrantId;

    const GRANT: &str = "e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7";

    fn grant_key(ns: &NamespaceScope) -> Vec<u8> {
        DestinationGrantKey {
            grant: DestinationGrantId::from_bytes([0xE7; 16]).unwrap(),
        }
        .encode_in(ns)
        .unwrap()
    }

    fn other() -> NamespaceScope {
        NamespaceScope {
            namespace: NamespaceId::from_bytes([0x9D; 16]).unwrap(),
            ..scope()
        }
    }

    /// `grant` with the common flags, `--release-digest` and `extra`.
    fn grant_args(i: &Inputs, extra: &[(&str, &str)]) -> Vec<OsString> {
        let mut a = vec![OsString::from("grant")];
        a.extend(argv(i, &[&[("--grant-id", GRANT)], extra].concat()));
        a
    }

    /// ALLOW: the seeded grant decodes through nv-stx-metadata's decoder (the body's own rules included) as the
    /// product create's shape, and covers an output of the release into the bucket (`DestinationGrant::covers`, the
    /// rule the storage-side publication applies to the row it reads); `create --output-grant` then names it, end to
    /// end through the tool.
    #[test]
    fn allow_a_seeded_grant_is_named_by_create_output_grant() {
        let rec = Recording::seeded();
        let before = rec.snapshot().len();
        let i = inputs("grant", "dev-t1");
        let (code, out, err) = run_with(grant_args(&i, &[]), &rec);
        assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
        let r = report(&out);
        assert_eq!(r["grant"], GRANT);
        assert_eq!(r["release_digest"], DIGEST);
        let store = rec.snapshot();
        assert_eq!(store.len(), before + 1, "exactly the grant row");
        let g: DestinationGrant = decode(&grant_key(&scope()), &store[&grant_key(&scope())]);
        assert_eq!(g.grant_id, vec![0xE7; 16]);
        assert_eq!(g.bucket, bucket().as_bytes().to_vec());
        assert_eq!(g.release_digest, vec![0xAA; 32]);
        assert_eq!(g.actions, vec![ACTION_DERIVED_CREATE.to_string()]);
        assert!(g.binding_id.is_empty() && g.binding_generation == 0);
        assert_eq!(g.grant_state(), Some(GrantState::Active));
        assert_eq!((g.generation, g.expires_at_ms, g.revoked_ms), (1, 0, 0));
        // the bucket owner (the bucket seed's principal) is the grantor
        assert_eq!(g.granted_by, vec![0x94; 16]);
        assert_eq!(r["created_ms"].as_u64(), Some(g.created_ms));
        assert!(g.source_bucket.is_empty() && g.grantee.is_empty());
        g.covers(bucket().as_bytes(), &[0xAA; 32], g.created_ms)
            .unwrap();
        // the binding names it
        let (code, out, err) = run_with(argv(&i, &[("--output-grant", GRANT)]), &rec);
        assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
        assert_eq!(report(&out)["output_grant"], GRANT);
    }

    /// `--help` lists every verb, `grant` with its pinned flags, on stdout with exit 0, and never reaches the writer.
    #[test]
    fn help_lists_the_grant_verb_and_writes_nothing() {
        let rec = Recording::seeded();
        let before = rec.snapshot();
        for args in [vec!["--help"], vec!["grant", "--help"], vec!["-h"]] {
            let (code, out, err) = run_with(args.iter().map(OsString::from).collect(), &rec);
            assert_eq!(code, 0, "{args:?}: {err}");
            assert!(err.is_empty(), "{args:?}");
            for want in [
                "bed-seed-binding grant <common> --release-digest <64 hex> --grant-id <32 hex>",
                "--namespace <ns_",
                "--bucket <bk_",
                "bed-seed-binding enable",
                "bed-seed-binding disable",
                "bed-seed-binding [create]",
            ] {
                assert!(out.contains(want), "{args:?} lacks {want}: {out}");
            }
        }
        assert_eq!(rec.calls(), 0);
        assert_eq!(rec.snapshot(), before);
    }

    /// DENY: a bucket of another namespace is refused (the bucket exists only in `scope()`), nothing written in
    /// either namespace.
    #[test]
    fn deny_a_bucket_of_another_namespace_is_refused_and_nothing_written() {
        let rec = Recording::seeded();
        let before = rec.snapshot();
        let i = inputs("grant-ns", "dev-t1");
        let ns = other().namespace.to_text();
        let (code, out, err) = run_with(grant_args(&i, &[("--namespace", ns.as_str())]), &rec);
        assert_eq!(code, seed::EXIT_REFUSED, "{err}");
        assert!(err.contains("no such active bucket"), "{err}");
        assert!(out.is_empty());
        assert_eq!(rec.calls(), 1);
        assert_eq!(rec.snapshot(), before, "the refused run wrote");
        assert!(!rec.snapshot().contains_key(&grant_key(&other())));
        assert!(!rec.snapshot().contains_key(&grant_key(&scope())));
    }

    /// DENY (nv-stx7's MED): a bucket of the namespace that is not `Active` (`Deleting`, `Tombstoned`) is refused,
    /// nothing written; PRESERVE: the same bucket back at `Active` is granted.
    #[test]
    fn deny_a_bucket_that_is_not_active_is_refused_and_nothing_written() {
        use nv_stx_cp_019_tikv_metadata::record_value::encode_owned;
        use nv_stx_metadata::authority::BucketRecordKey;
        use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
        let i = inputs("grant-state", "dev-t1");
        let rk = BucketRecordKey { bucket: bucket() }
            .encode_in(&scope())
            .unwrap();
        let set_state = |rec: &Recording, state: BucketState| {
            let mut store = rec.store.lock().unwrap();
            let mut b: BucketRecord = decode(&rk, &store[&rk]);
            b.state = state as i32;
            let v = encode_owned(&scope(), &rk, &b).unwrap();
            store.insert(rk.clone(), v);
        };
        for state in [BucketState::Deleting, BucketState::Tombstoned] {
            let rec = Recording::seeded();
            set_state(&rec, state);
            let before = rec.snapshot();
            let (code, out, err) = run_with(grant_args(&i, &[]), &rec);
            assert_eq!(code, seed::EXIT_REFUSED, "{state:?}: {err}");
            assert!(err.contains("no such active bucket"), "{state:?}: {err}");
            assert!(out.is_empty());
            assert_eq!(rec.snapshot(), before, "{state:?}: the refused run wrote");
            assert!(!rec.snapshot().contains_key(&grant_key(&scope())));
            // PRESERVE: the harness's rewrite is the only difference
            set_state(&rec, BucketState::Active);
            let (code, _, err) = run_with(grant_args(&i, &[]), &rec);
            assert_eq!(code, seed::EXIT_WRITTEN, "{state:?} restored: {err}");
        }
    }

    /// DENY: the same namespace ID and bucket ID under another tenant is another namespace; the bucket is not found
    /// there, nothing written under either tenant.
    #[test]
    fn deny_the_same_namespace_and_bucket_ids_under_another_tenant() {
        let rec = Recording::seeded();
        let before = rec.snapshot();
        let i = inputs("grant-tenant", "dev-t1");
        let foreign = NamespaceScope {
            tenant: TenantId::from_bytes([0x9E; 16]).unwrap(),
            ..scope()
        };
        let tn = foreign.tenant.to_text();
        let (code, out, err) = run_with(grant_args(&i, &[("--tenant", tn.as_str())]), &rec);
        assert_eq!(code, seed::EXIT_REFUSED, "{err}");
        assert!(err.contains("no such active bucket"), "{err}");
        assert!(out.is_empty());
        assert_eq!(rec.snapshot(), before);
        assert!(!rec.snapshot().contains_key(&grant_key(&foreign)));
        assert!(!rec.snapshot().contains_key(&grant_key(&scope())));
    }

    /// DENY: a grant ID the namespace already holds is refused and the stored grant is left byte for byte.
    #[test]
    fn deny_an_existing_grant_id_is_refused_and_nothing_written() {
        let rec = Recording::seeded();
        let i = inputs("grant-dup", "dev-t1");
        let (code, _, err) = run_with(grant_args(&i, &[]), &rec);
        assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
        let before = rec.snapshot();
        // another release under the same ID: never an overwrite
        let other_release = "ab".repeat(32);
        let (code, out, err) = run_with(
            grant_args(&i, &[("--release-digest", other_release.as_str())]),
            &rec,
        );
        assert_eq!(code, seed::EXIT_REFUSED, "{err}");
        assert!(err.contains("already has a grant"), "{err}");
        assert!(out.is_empty());
        assert_eq!(rec.snapshot(), before, "the refused run wrote");
    }

    /// DENY: an all-zero or malformed `--grant-id`, a missing one, and a flag of another verb are usage errors that
    /// never reach the writer; `create` takes no `--grant-id`.
    #[test]
    fn deny_malformed_or_all_zero_grant_ids_are_usage_errors() {
        let rec = Recording::seeded();
        let before = rec.snapshot();
        let i = inputs("grant-usage", "dev-t1");
        let zero = "0".repeat(32);
        let upper = GRANT.to_uppercase();
        let non_hex = format!("{}z", &GRANT[..31]);
        let long = format!("{GRANT}e");
        for bad in [
            zero.as_str(),
            &GRANT[..31],
            &GRANT[..30],
            long.as_str(),
            upper.as_str(),
            non_hex.as_str(),
            "",
            "-",
        ] {
            let (code, out, err) = run_with(grant_args(&i, &[("--grant-id", bad)]), &rec);
            assert_eq!(code, seed::EXIT_USAGE, "{bad:?}: {err}");
            assert!(err.contains("--grant-id"), "{bad:?}: {err}");
            assert!(out.is_empty());
        }
        for extra in [
            vec![("--hooks", "put.admit")],
            vec![("--output-grant", GRANT)],
            vec![("--binding", "bd_x")],
            vec![("--release-digest", "-")],
        ] {
            let (code, _, err) = run_with(grant_args(&i, &extra), &rec);
            assert_eq!(code, seed::EXIT_USAGE, "{extra:?}: {err}");
        }
        let (code, _, err) = run_with(argv(&i, &[("--grant-id", GRANT)]), &rec);
        assert_eq!(code, seed::EXIT_USAGE, "{err}");
        assert!(err.contains("--grant-id is not a flag of create"), "{err}");
        assert_eq!(rec.calls(), 0, "a usage error reached the writer");
        assert_eq!(rec.snapshot(), before);
    }
}
