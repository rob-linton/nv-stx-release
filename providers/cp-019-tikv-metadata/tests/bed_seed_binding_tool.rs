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
    BindingSeed, BindingSeedOutcome, BucketSeed, BucketSeedOutcome, NamespaceStripes,
    PolicyStripes, seed_binding_in, seed_bucket_in, seed_credential_in,
};
use nv_stx_metadata::authority::{NamespaceKey, PluginBindingKey};
use nv_stx_metadata::records::plugin_binding::{
    BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding,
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
    fn write(&self, _a: &seed::Args, s: &BindingSeed) -> Result<BindingSeedOutcome, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seeds.lock().unwrap().push(s.clone());
        let mut store = self.store.lock().unwrap();
        let mut t = MemTxn::new(&mut store);
        let out = block_on(seed_binding_in(&mut t, s))
            .map_err(|e| format!("the store refused: {:?}", e.code()))?;
        if out == BindingSeedOutcome::Written {
            t.commit();
        }
        Ok(out)
    }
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
    // exactly the binding and its head row
    assert_eq!(store.len(), before + 2);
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
