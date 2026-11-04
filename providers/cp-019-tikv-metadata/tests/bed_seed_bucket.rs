//! The bed bucket seed (`examples/bed-seed-bucket`), both halves, without a metadata store (D36 P5-3d Q9 PR-1, T1;
//! SEAM-03 OD-MD-29). The recording writer counts its calls and runs the library's own transaction
//! (`bed_source::seed_bucket_in`) over an in-memory store, so the namespace and name checks under test are the
//! product's; the namespace is seeded first by the credential seed's own transaction (`seed_credential_in`), the bed's
//! real order. Stored values are read back with nv-stx-metadata's decoders, never the seed's encoder. The real-TiKV
//! half is scenario S12 of `tikv-pd-fit`.
//!
//! Like `bed_seed`, the key-file checks judge files by this process's own uid view, so these tests need a harness
//! whose uid is mapped.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[allow(dead_code)]
#[path = "../examples/bed-seed-bucket/seed.rs"]
mod seed;
mod support;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_stx_cp_019_tikv_metadata::bed_source::{
    BucketSeed, BucketSeedOutcome, NamespaceStripes, seed_bucket_in, seed_credential_in,
};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, NamespaceKey, PolicyStripeKey,
    StripeScope,
};
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, PolicyDocument, Versioning, assemble_bucket,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::profile::Selection;
use nv_stx_types::{EncryptionSummary, NamespaceScope};
use support::{Dir, MemTxn, Stored, block_on, decode, key_header, pd_stub, pki_files, settle};

/// The owner-only document, spelled here independently of the seed's constant: SEAM-14 `bucket-policy.v1` with no
/// statement.
const NO_STATEMENT_POLICY: &[u8] = br#"{"version":"nv-stx-bucket-policy/1","statements":[]}"#;

fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([0x71; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x72; 16]).unwrap(),
    }
}

fn principal() -> PrincipalId {
    PrincipalId::from_bytes([0x73; 16]).unwrap()
}

/// Writes `scope`'s credential through the credential seed's own transaction, as `bed-seed-credential` does on the
/// bed, and commits it: the namespace then exists, with its NsPolicy stripes.
fn seed_namespace(store: &mut Stored, scope: NamespaceScope, tag: char) {
    let rec = support::credential(scope, principal(), [0x74; 16], tag);
    let mut t = MemTxn::new(store);
    assert_eq!(
        block_on(seed_credential_in(&mut t, &rec)).unwrap(),
        NamespaceStripes::Written,
        "harness: the namespace seed"
    );
    t.commit();
}

/// Counts its calls and runs the library transaction over its in-memory store; commits only a `Written` outcome.
#[derive(Default)]
struct Recording {
    calls: AtomicUsize,
    seeds: Mutex<Vec<BucketSeed>>,
    store: Mutex<Stored>,
}

impl Recording {
    fn seeded() -> Self {
        let r = Self::default();
        seed_namespace(&mut r.store.lock().unwrap(), scope(), 'A');
        r
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    fn snapshot(&self) -> Stored {
        self.store.lock().unwrap().clone()
    }
}

impl seed::BucketWriter for Recording {
    fn write(&self, _a: &seed::Args, s: &BucketSeed) -> Result<BucketSeedOutcome, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seeds.lock().unwrap().push(s.clone());
        let mut store = self.store.lock().unwrap();
        let mut t = MemTxn::new(&mut store);
        let out = block_on(seed_bucket_in(&mut t, s))
            .map_err(|e| format!("the store refused: {:?}", e.code()))?;
        if out == BucketSeedOutcome::Written {
            t.commit();
        }
        Ok(out)
    }
}

struct Inputs {
    d: Dir,
    pd: String,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

fn inputs(tag: &str, domain: &str, pd: &str) -> Inputs {
    let d = Dir::new(&format!("bucket-{tag}"));
    let (ca, cert, key) = pki_files(&d, domain);
    Inputs {
        d,
        pd: pd.to_string(),
        ca,
        cert,
        key,
    }
}

/// The arguments of a valid run for `scope()` and `principal()`; `extra` replaces or adds flags, and a flag given
/// with the value `"-"` is dropped.
fn argv(i: &Inputs, extra: &[(&str, &str)]) -> Vec<OsString> {
    let p = |x: &Path| x.display().to_string();
    let mut v: Vec<(&str, String)> = vec![
        ("--pd", i.pd.clone()),
        ("--ca", p(&i.ca)),
        ("--cert", p(&i.cert)),
        ("--key", p(&i.key)),
        ("--tenant", scope().tenant.to_text()),
        ("--namespace", scope().namespace.to_text()),
        ("--principal", principal().to_text()),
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

fn run_with(args: Vec<OsString>, w: &dyn seed::BucketWriter) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = seed::run_with(args, &mut out, &mut err, w);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn usage_errors_exit_2_and_never_reach_the_writer() {
    let rec = Recording::seeded();
    let i = inputs("usage", "dev-t1", "127.0.0.1:1");
    assert_eq!(run_with(vec![], &rec).0, seed::EXIT_USAGE);
    // DENY: a missing principal is usage, never a default owner
    let (code, out, err) = run_with(argv(&i, &[("--principal", "-")]), &rec);
    assert_eq!(code, seed::EXIT_USAGE, "{err}");
    assert!(err.contains("--principal is required"), "{err}");
    assert!(out.is_empty());
    for (what, a) in [
        ("unknown flag", argv(&i, &[("--secret", "x")])),
        ("missing --tenant", argv(&i, &[("--tenant", "-")])),
        ("principal not an ID", argv(&i, &[("--principal", "pi_x")])),
        (
            "a namespace ID as the principal",
            argv(&i, &[("--principal", &scope().namespace.to_text())]),
        ),
        ("bucket too short", argv(&i, &[("--bucket", "ab")])),
        ("bucket uppercase", argv(&i, &[("--bucket", "Ab-c")])),
        ("bucket dot dot", argv(&i, &[("--bucket", "a..b")])),
        ("bucket dash edge", argv(&i, &[("--bucket", "-abc")])),
        ("bucket underscore", argv(&i, &[("--bucket", "a_bc")])),
        ("bucket as IPv4", argv(&i, &[("--bucket", "192.168.1.1")])),
    ] {
        assert_eq!(run_with(a, &rec).0, seed::EXIT_USAGE, "{what}");
    }
    let mut twice = argv(&i, &[]);
    twice.extend([OsString::from("--pd"), OsString::from("127.0.0.1:2")]);
    assert_eq!(run_with(twice, &rec).0, seed::EXIT_USAGE, "a flag twice");
    assert_eq!(rec.calls(), 0, "a usage error reached the writer");
    // PRESERVE pair: the rule admits the default and dotted names
    for ok in [seed::DEFAULT_BUCKET, "a.b-c", "abc", "1st.bucket"] {
        assert!(seed::is_bucket_name(ok), "{ok}");
    }
}

#[test]
fn c5_no_flag_carries_a_secret() {
    // the only secret input, the TLS key, is a file path; no flag takes key material
    for f in seed::FLAGS {
        assert!(
            !f.contains("secret") && !f.contains("seal") && !f.contains("token"),
            "{f}"
        );
    }
}

#[test]
fn deny_a_production_or_bare_dev_leaf_before_any_write() {
    for (tag, domain) in [("prod", "prod"), ("bare", "dev")] {
        let rec = Recording::seeded();
        let before = rec.snapshot();
        let i = inputs(tag, domain, "127.0.0.1:1");
        let (code, out, err) = run_with(argv(&i, &[]), &rec);
        assert_eq!(code, seed::EXIT_REFUSED, "{domain}: {err}");
        assert_eq!(rec.calls(), 0, "{domain}: the writer was called");
        assert!(out.is_empty(), "{domain}");
        assert_eq!(rec.snapshot(), before, "{domain}: the store changed");
        // the real writer: no connection is ever attempted
        let (pd, conns) = pd_stub();
        let i = inputs(&format!("{tag}-tikv"), domain, &pd);
        let (code, _, err) = run_with(argv(&i, &[]), &seed::TikvWriter);
        settle();
        assert_eq!(code, seed::EXIT_REFUSED, "{domain}: {err}");
        assert_eq!(conns.load(Ordering::SeqCst), 0, "{domain}: connected");
    }
}

#[test]
fn deny_a_mismatched_trust_domain_before_any_write() {
    let rec = Recording::seeded();
    let i = inputs("td", "dev-t1", "127.0.0.1:1");
    let (code, _, err) = run_with(argv(&i, &[("--trust-domain", "dev-t2")]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("--trust-domain differs"), "{err}");
    assert_eq!(rec.calls(), 0);
}

#[test]
fn deny_a_0644_key_file_before_any_write() {
    let rec = Recording::seeded();
    let (pd, conns) = pd_stub();
    let i = inputs("keyfile", "dev-t1", &pd);
    let key = std::fs::read(&i.key).unwrap();
    let open = i.d.file("open-key.pem", &key, 0o644);
    for w in [&rec as &dyn seed::BucketWriter, &seed::TikvWriter] {
        let (code, out, err) = run_with(argv(&i, &[("--key", &open.display().to_string())]), w);
        assert_eq!(code, seed::EXIT_REFUSED, "{err}");
        assert!(
            err.contains("must be mode 0600 or tighter"),
            "refused for another reason: {err}"
        );
        assert!(out.is_empty());
    }
    settle();
    assert_eq!(rec.calls(), 0, "the writer was called");
    assert_eq!(conns.load(Ordering::SeqCst), 0, "a refused run connected");
}

#[test]
fn preserve_a_dev_leaf_with_a_0600_key_passes_every_gate_and_only_then_connects() {
    let (pd, conns) = pd_stub();
    let i = inputs("connects", "dev-t1", &pd);
    let (code, out, err) = run_with(argv(&i, &[("--trust-domain", "dev-t1")]), &seed::TikvWriter);
    settle();
    // the stub is not PD: the write fails after connecting, so nothing is reported
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(
        conns.load(Ordering::SeqCst) >= 1,
        "the gate passed but no connection was made: {err}"
    );
    assert!(err.contains("metadata store"), "{err}");
    assert!(out.is_empty());
}

#[test]
fn deny_a_namespace_the_credential_seed_never_wrote() {
    // an empty store: no namespace at all
    let rec = Recording::default();
    let i = inputs("unseeded", "dev-t1", "127.0.0.1:1");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(err.contains("bed-seed-credential"), "{err}");
    assert!(out.is_empty());
    assert_eq!(rec.calls(), 1, "the namespace is checked in the store");
    // nothing written: in particular the tool never writes the namespace's NsPolicy record itself
    assert!(rec.snapshot().is_empty(), "the refused run wrote");
    // another namespace's seed does not seed this one
    seed_namespace(
        &mut rec.store.lock().unwrap(),
        NamespaceScope {
            tenant: scope().tenant,
            namespace: NamespaceId::from_bytes([0x7F; 16]).unwrap(),
        },
        'B',
    );
    let before = rec.snapshot();
    let (code, _, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert_eq!(rec.snapshot(), before, "the refused run wrote");
    // PRESERVE pair: once the credential seed writes this namespace, the same arguments write the bucket
    seed_namespace(&mut rec.store.lock().unwrap(), scope(), 'A');
    let (code, _, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
}

fn report(out: &str) -> serde_json::Value {
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 1, "{out}");
    serde_json::from_str(lines[0]).unwrap()
}

#[test]
fn deny_an_existing_bucket_name_names_it_and_writes_nothing() {
    let rec = Recording::seeded();
    let i = inputs("taken", "dev-t1", "127.0.0.1:1");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let first = report(&out)["bucket"].as_str().unwrap().to_string();
    let before = rec.snapshot();
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_REFUSED, "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains(&first),
        "the refusal does not name the existing bucket {first}: {err}"
    );
    assert_eq!(rec.snapshot(), before, "the taken name was written over");
    // PRESERVE pair: another name in the same namespace is written
    let (code, out, err) = run_with(argv(&i, &[("--bucket", "p5-3d-seed-2")]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert_ne!(report(&out)["bucket"], first.as_str());
}

#[test]
fn preserve_a_seeded_namespace_gets_exactly_the_bucket_records() {
    let rec = Recording::seeded();
    let before = rec.snapshot();
    let i = inputs("ok", "dev-t1", "127.0.0.1:1");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    assert!(err.is_empty(), "{err}");
    assert_eq!(rec.calls(), 1);
    // the report: exactly these IDs
    let r = report(&out);
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "bucket",
            "bucket_name",
            "namespace",
            "owner",
            "tenant",
            "trust_domain"
        ]
    );
    assert_eq!(r["bucket_name"], seed::DEFAULT_BUCKET);
    assert_eq!(r["owner"], principal().to_text());
    assert_eq!(r["tenant"], scope().tenant.to_text());
    assert_eq!(r["namespace"], scope().namespace.to_text());
    assert_eq!(r["trust_domain"], "dev-t1");
    let bucket: BucketId = r["bucket"].as_str().unwrap().parse().unwrap();
    let seeds = rec.seeds.lock().unwrap();
    let s = &seeds[0];
    assert_eq!((s.bucket, s.owner), (bucket, principal()));
    // the namespace's own records are untouched
    let after = rec.snapshot();
    for (k, v) in &before {
        assert_eq!(after.get(k), Some(v), "a namespace record changed");
    }
    // exactly the new keys: catalog, record, the 16 bucket stripes, the document; every one in this namespace
    let sc = scope();
    let name_key = BucketNameKey {
        name: seed::DEFAULT_BUCKET.as_bytes().to_vec(),
    }
    .encode_in(&sc)
    .unwrap();
    let record_key = BucketRecordKey { bucket }.encode_in(&sc).unwrap();
    let doc_key = BucketPolicyDocumentKey { bucket }.encode_in(&sc).unwrap();
    let stripe_keys: Vec<Vec<u8>> = (0..16)
        .map(|stripe| {
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe,
            }
            .encode_in(&sc)
            .unwrap()
        })
        .collect();
    let mut want: Vec<&Vec<u8>> = vec![&name_key, &record_key, &doc_key];
    want.extend(stripe_keys.iter());
    want.sort();
    let mut new: Vec<&Vec<u8>> = after.keys().filter(|k| !before.contains_key(*k)).collect();
    new.sort();
    assert_eq!(new, want, "the written key set");
    for k in &new {
        let h = key_header(k);
        assert_eq!(h.domain, DomainClass::Namespace);
        assert_eq!(h.tenant, Some(*sc.tenant.as_bytes()));
        assert_eq!(h.namespace, Some(*sc.namespace.as_bytes()));
        // no BucketEncryptionProfile 0xC1 or BucketTransformConfig 0xC2 record: neither has a body schema
        assert!(
            h.family != 0xC1 && h.family != 0xC2,
            "family {:#x}",
            h.family
        );
    }
    // the catalog entry and the record: owner = --principal, generation 1, Unversioned, Active
    let catalog: BucketNameEntry = decode(&name_key, &after[&name_key]);
    let record: BucketRecord = decode(&record_key, &after[&record_key]);
    assert_eq!(catalog.bucket_id, bucket.as_bytes().to_vec());
    assert_eq!(catalog.owner_principal, principal().as_bytes().to_vec());
    assert_eq!(record.owner_principal, principal().as_bytes().to_vec());
    assert_eq!(catalog.generation, 1);
    assert_eq!(record.name, seed::DEFAULT_BUCKET.as_bytes());
    assert_eq!(record.versioning, Versioning::Unversioned as i32);
    assert_eq!(record.state, BucketState::Active as i32);
    assert_eq!(
        (record.pipeline_generation, record.bucket_policy_generation),
        (1, 1)
    );
    // the read-time oracle accepts the pair and names the principal as the owner
    let assembled = assemble_bucket(seed::DEFAULT_BUCKET.as_bytes(), &catalog, &record).unwrap();
    assert_eq!(assembled.owner, principal());
    // the context: explicit none everywhere, encryption with its security domain (SEAM-02 INV-DM-13, INV-DM-14)
    let ctx = record.bucket_context().unwrap();
    assert_eq!(ctx, assembled.context);
    assert_eq!(ctx.bucket, bucket);
    assert_eq!(ctx.bucket_generation.get(), 1);
    assert_eq!(ctx.pipeline_generation.get(), 1);
    assert_eq!(ctx.deduplication, Selection::None);
    assert_eq!(ctx.compression, Selection::None);
    assert_eq!(ctx.encryption.mode, EncryptionSummary::None);
    assert_eq!(ctx.encryption.id, s.encryption_profile);
    assert_eq!(
        ctx.encryption.id.as_bytes().as_slice(),
        catalog.encryption_profile.as_slice()
    );
    assert_eq!(ctx.encryption.security_domain, s.security_domain);
    assert_ne!(
        ctx.encryption.security_domain.as_bytes(),
        ctx.encryption.id.as_bytes(),
        "the security domain is its own ID"
    );
    // every bucket stripe at generation 1 (the record's bucket_policy_generation)
    for k in &stripe_keys {
        let st: PolicyStripe = decode(k, &after[k]);
        assert_eq!(st.policy_generation, 1);
    }
    // the owner-only document: no statement, nothing permissive
    let doc: PolicyDocument = decode(&doc_key, &after[&doc_key]);
    assert_eq!(doc.document, NO_STATEMENT_POLICY);
    assert!(!String::from_utf8_lossy(&doc.document).contains("allow"));
    // the principal the writer saw is the argument's, unchanged
    let p: PrincipalId = r["owner"].as_str().unwrap().parse().unwrap();
    assert_eq!(p, principal());
}
