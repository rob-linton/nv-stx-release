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
    BucketSeed, BucketSeedOutcome, NamespaceStripes, PolicyStripes, seed_bucket_in,
    seed_credential_in,
};
use nv_stx_metadata::authority::{
    BucketNameKey, BucketPolicyDocumentKey, BucketRecordKey, NamespaceKey, PolicyStripeKey,
    StripeScope, UsageCounterShardKey,
};
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, PolicyDocument, Versioning, assemble_bucket,
};
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::quota::{
    COVERAGE_SINCE_CREATE, SCOPE_KIND_BUCKET, UsageCounterShard,
};
use nv_stx_types::id::{
    BucketEncryptionProfileId, BucketId, NamespaceId, PrincipalId, SecurityDomainId, TenantId,
};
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
        block_on(seed_credential_in(&mut t, &rec, PolicyStripes::BED_DEFAULT)).unwrap(),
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
    // exactly the new keys: catalog, record, the 16 bucket stripes, the document and (S4.20 f7) the usage shard 0;
    // every one in this namespace
    let sc = scope();
    let name_key = BucketNameKey {
        name: seed::DEFAULT_BUCKET.as_bytes().to_vec(),
    }
    .encode_in(&sc)
    .unwrap();
    let record_key = BucketRecordKey { bucket }.encode_in(&sc).unwrap();
    let doc_key = BucketPolicyDocumentKey { bucket }.encode_in(&sc).unwrap();
    let shard_key = usage_shard0_key(&sc, bucket);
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
    let mut want: Vec<&Vec<u8>> = vec![&name_key, &record_key, &doc_key, &shard_key];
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
    assert_seeded_shard0(&shard_key, &after[&shard_key], bucket);
    // the principal the writer saw is the argument's, unchanged
    let p: PrincipalId = r["owner"].as_str().unwrap().parse().unwrap();
    assert_eq!(p, principal());
}

/// S6.21 T1 (the compressed-bucket bench): ALLOW `--compression lz4` writes the bucket's context with the built-in
/// CP-010 selection, read back with nv-stx-metadata's decoder, encryption still explicit `none` (SEAM-05 INV-IO-09);
/// `--compression none` is the default's explicit `none`. DENY: any other value is a usage error that never reaches the
/// writer.
#[test]
fn s621_compression_lz4_seeds_a_compressed_bucket_and_a_bad_value_is_usage() {
    use nv_stx_types::profile::{BUILTIN_CP010_CODEC, BUILTIN_CP010_PROVIDER, CodecSelection};
    let i = inputs("lz4", "dev-t1", "127.0.0.1:1");
    let rec = Recording::seeded();
    for bad in ["zstd", "LZ4", ""] {
        assert_eq!(
            run_with(argv(&i, &[("--compression", bad)]), &rec).0,
            seed::EXIT_USAGE,
            "{bad:?}"
        );
    }
    assert_eq!(rec.calls(), 0, "a bad --compression reached the writer");
    let want = Selection::Selected(
        CodecSelection::new(BUILTIN_CP010_PROVIDER, BUILTIN_CP010_CODEC).unwrap(),
    );
    for (value, expect) in [("lz4", want), ("none", Selection::None)] {
        let rec = Recording::seeded();
        let before = rec.snapshot();
        let (code, out, err) = run_with(argv(&i, &[("--compression", value)]), &rec);
        assert_eq!(code, seed::EXIT_WRITTEN, "{value}: {err}");
        let bucket: BucketId = report(&out)["bucket"].as_str().unwrap().parse().unwrap();
        let record_key = BucketRecordKey { bucket }.encode_in(&scope()).unwrap();
        let after = rec.snapshot();
        assert!(!before.contains_key(&record_key));
        let record: BucketRecord = decode(&record_key, &after[&record_key]);
        let ctx = record.bucket_context().unwrap();
        assert_eq!(ctx.compression, expect, "{value}");
        assert_eq!(ctx.encryption.mode, EncryptionSummary::None, "{value}");
        assert_eq!(ctx.deduplication, Selection::None, "{value}");
    }
}

/// A bucket of `scope` with fixed IDs, owned by `owner`, for a namespace of `S` = `s`.
fn bucket_seed(scope: NamespaceScope, owner: PrincipalId, b: u8, s: u16) -> BucketSeed {
    BucketSeed {
        scope,
        bucket: BucketId::from_bytes([b; 16]).unwrap(),
        name: format!("bucket-{b:02x}").into_bytes(),
        owner,
        encryption_profile: BucketEncryptionProfileId::from_bytes([b ^ 0x10; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([b ^ 0x20; 16]).unwrap(),
        created_at_ns: 1,
        policy_stripes: PolicyStripes::new(s).unwrap(),
        compression: nv_stx_types::Selection::None,
    }
}

/// The bucket seed's transaction over `store`, committed only on `Written`: the outcome (or the refusal's code) and the
/// keys an insert was attempted on.
fn bucket_in(
    store: &mut Stored,
    seed: &BucketSeed,
) -> (
    Result<BucketSeedOutcome, nv_stx_errors::ErrorCode>,
    Vec<Vec<u8>>,
) {
    let mut t = MemTxn::new(store);
    let got = block_on(seed_bucket_in(&mut t, seed));
    let inserts = t.inserts.clone();
    if matches!(got, Ok(BucketSeedOutcome::Written)) {
        t.commit();
    }
    (got.map_err(|e| e.code()), inserts)
}

/// Stores NsPolicy stripes `stripes` of `scope` at generation 1, through the store's own encoder (never the seed's).
fn plant_ns(store: &mut Stored, scope: &NamespaceScope, stripes: &[u16]) {
    plant_ns_at(store, scope, stripes, 1);
}

/// [`plant_ns`] at `generation`, over any stripe already stored.
fn plant_ns_at(store: &mut Stored, scope: &NamespaceScope, stripes: &[u16], generation: u64) {
    for &stripe in stripes {
        let k = PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe,
        }
        .encode_in(scope)
        .unwrap();
        let v = nv_stx_cp_019_tikv_metadata::record_value::encode_owned(
            scope,
            &k,
            &PolicyStripe {
                policy_generation: generation,
            },
        )
        .unwrap();
        store.insert(k, v);
    }
}

/// The bucket stripe keys `0..n` of `bucket` in `scope`.
/// The bucket's UsageCounterShard `0x61` shard 0 key of `logical_total_bytes`.
fn usage_shard0_key(scope: &NamespaceScope, bucket: BucketId) -> Vec<u8> {
    UsageCounterShardKey::bucket(
        bucket,
        nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0,
        0,
    )
    .encode_in(scope)
    .unwrap()
}

/// S4.20 f7 (SEAM-21 INV-ADM-03; SEAM-21 owner approval, 24 November 2026): the seeded bucket's shard 0, decoded with
/// nv-stx-metadata's own decoder, is the row S3 CreateBucket writes with metering on: this bucket's, nothing counted
/// or reserved, coverage SINCE_CREATE (so a metered DELETE there may take `decrement_fast`, never the 8-shard lock), not
/// sealed. RED before the fix: the seed wrote no shard 0 (the fold later made one with coverage unknown).
fn assert_seeded_shard0(key: &[u8], value: &[u8], bucket: BucketId) {
    let z: UsageCounterShard = decode(key, value);
    assert_eq!(z.scope_kind, SCOPE_KIND_BUCKET);
    assert_eq!(z.scope_id, bucket.as_bytes().to_vec());
    assert_eq!(
        z.dimension,
        u32::from(nv_stx_admission::DimensionCode::LOGICAL_TOTAL_BYTES.0)
    );
    assert_eq!((z.shard, z.committed, z.reserved), (0, 0, 0));
    assert_eq!(
        z.coverage, COVERAGE_SINCE_CREATE,
        "counted from its first byte"
    );
    assert!(!z.sealed);
}

fn bucket_stripe_keys(scope: &NamespaceScope, bucket: BucketId, n: u16) -> Vec<Vec<u8>> {
    (0..n)
        .map(|stripe| {
            PolicyStripeKey {
                scope: StripeScope::Bucket(bucket),
                stripe,
            }
            .encode_in(scope)
            .unwrap()
        })
        .collect()
}

#[test]
fn deny_a_namespace_with_a_mix_of_present_and_absent_stripes_gets_no_bucket() {
    // the symmetric rule (nv-stx's Q9 correction 2): stripe 0 alone, stripe 0 absent with another present, and all but
    // one; each is malformed state, refused before any insert, and nothing is written
    let sc = scope();
    let all: Vec<u16> = (0..16).collect();
    let mut fifteen = all.clone();
    fifteen.remove(9);
    for (n, present) in [vec![0u16], vec![3], fifteen].into_iter().enumerate() {
        let mut store = Stored::new();
        plant_ns(&mut store, &sc, &present);
        let before = store.clone();
        let (got, inserts) = bucket_in(&mut store, &bucket_seed(sc, principal(), 0xA1, 16));
        assert_eq!(
            got,
            Err(nv_stx_errors::md::MD_VALUE_MALFORMED),
            "mix {n}: {present:?}"
        );
        assert!(inserts.is_empty(), "mix {n}: an insert was attempted");
        assert_eq!(store, before, "mix {n}: the refused seed wrote");
    }
    // PRESERVE pair: all sixteen present is a seeded namespace, and the bucket is written
    let mut store = Stored::new();
    plant_ns(&mut store, &sc, &all);
    let (got, _) = bucket_in(&mut store, &bucket_seed(sc, principal(), 0xA1, 16));
    assert_eq!(got, Ok(BucketSeedOutcome::Written));
    // and none present stays the unseeded answer, with nothing written
    let mut empty = Stored::new();
    let (got, inserts) = bucket_in(&mut empty, &bucket_seed(sc, principal(), 0xA1, 16));
    assert_eq!(got, Ok(BucketSeedOutcome::NamespaceUnseeded));
    assert!(inserts.is_empty() && empty.is_empty());
}

#[test]
fn deny_a_namespace_of_4_stripes_gets_no_bucket_and_a_seeded_one_gets_16() {
    // S is 16 at load (R-3): a namespace stored with stripes 0..4 is malformed state for the bucket seed
    let sc = scope();
    let mut store = Stored::new();
    plant_ns(&mut store, &sc, &[0, 1, 2, 3]);
    let before = store.clone();
    let (got, inserts) = bucket_in(&mut store, &bucket_seed(sc, principal(), 0xA3, 16));
    assert_eq!(got, Err(nv_stx_errors::md::MD_VALUE_MALFORMED));
    assert!(inserts.is_empty());
    assert_eq!(store, before);
    // PRESERVE pair: a namespace the credential seed wrote gets a bucket of exactly 16 stripes
    let mut store = Stored::new();
    seed_namespace(&mut store, sc, 'C');
    let before = store.clone();
    let seed = bucket_seed(sc, principal(), 0xA2, 16);
    let (got, _) = bucket_in(&mut store, &seed);
    assert_eq!(got, Ok(BucketSeedOutcome::Written));
    let stripes: Vec<Vec<u8>> = store
        .keys()
        .filter(|k| !before.contains_key(*k) && key_header(k).family == 0x05)
        .cloned()
        .collect();
    assert_eq!(stripes, bucket_stripe_keys(&sc, seed.bucket, 16));
}

#[test]
fn preserve_the_bucket_seed_writes_only_bucket_records_and_nothing_for_its_principal() {
    // the owner is a principal the namespace has never seen: no credential, mirror or membership of it exists, and the
    // bucket seed creates none (nv-stx's Q9 correction 5)
    let sc = scope();
    let stranger = PrincipalId::from_bytes([0x7E; 16]).unwrap();
    let mut store = Stored::new();
    seed_namespace(&mut store, sc, 'D');
    let before = store.clone();
    let seed = bucket_seed(sc, stranger, 0xA4, 16);
    let (got, inserts) = bucket_in(&mut store, &seed);
    assert_eq!(got, Ok(BucketSeedOutcome::Written));
    // the write set, from the typed builders: catalog, record, the S bucket stripes, the document and (S4.20 f7) the
    // bucket's usage shard 0, which names the bucket only; nothing else
    let mut want = vec![
        usage_shard0_key(&sc, seed.bucket),
        BucketNameKey {
            name: seed.name.clone(),
        }
        .encode_in(&sc)
        .unwrap(),
        BucketRecordKey {
            bucket: seed.bucket,
        }
        .encode_in(&sc)
        .unwrap(),
        BucketPolicyDocumentKey {
            bucket: seed.bucket,
        }
        .encode_in(&sc)
        .unwrap(),
    ];
    want.extend(bucket_stripe_keys(&sc, seed.bucket, 16));
    want.sort();
    let mut attempted = inserts.clone();
    attempted.sort();
    assert_eq!(attempted, want, "the attempted write set");
    let new: Vec<&Vec<u8>> = store.keys().filter(|k| !before.contains_key(*k)).collect();
    assert_eq!(
        new,
        want.iter().collect::<Vec<_>>(),
        "the committed write set"
    );
    // where a principal's state could live: the PolicyStripe family's principal-mirror kind (SEAM-03 §3.4.4: 0x05
    // kind 0x03), a membership row or any key naming the principal. The kind byte follows the 35-byte header and
    // family; the typed builder confirms the offset on a bucket stripe (kind 0x02) and a namespace stripe (0x01)
    let b0 = &bucket_stripe_keys(&sc, seed.bucket, 1)[0];
    assert_eq!((b0[34], b0[35]), (0x05, 0x02));
    let n0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&sc)
    .unwrap();
    assert_eq!((n0[34], n0[35]), (0x05, 0x01));
    for k in &new {
        let family = key_header(k).family;
        assert!(
            [0x02, 0x03, 0x05, 0x06, 0x61].contains(&family),
            "family {family:#x}"
        );
        if family == 0x05 {
            assert_eq!(
                k[35], 0x02,
                "a PolicyStripe of another kind than the bucket's"
            );
        }
        assert!(
            !k.windows(16).any(|w| w == stranger.as_bytes().as_slice()),
            "a key names the principal"
        );
    }
    // the principal appears only as the bucket's owner, in the catalog entry and the record
    let ck = want_key(&want, 0x02);
    let catalog: BucketNameEntry = decode(&ck, &store[&ck]);
    assert_eq!(catalog.owner_principal, stranger.as_bytes().to_vec());
    let rk = want_key(&want, 0x03);
    let record: BucketRecord = decode(&rk, &store[&rk]);
    assert_eq!(record.owner_principal, stranger.as_bytes().to_vec());
    let sk = usage_shard0_key(&sc, seed.bucket);
    assert_seeded_shard0(&sk, &store[&sk], seed.bucket);
}

#[test]
fn deny_a_namespace_whose_stripes_carry_two_generations_gets_no_bucket() {
    // Rule (SEAM-03 §3.16 0.25): every NsPolicy stripe equals the namespace's one policy_generation, never "newer
    // wins"; all 16 present with stripe 7 at 2 is malformed state, refused before any insert
    let sc = scope();
    let all: Vec<u16> = (0..16).collect();
    let mut store = Stored::new();
    plant_ns_at(&mut store, &sc, &all, 1);
    plant_ns_at(&mut store, &sc, &[7], 2);
    let before = store.clone();
    let (got, inserts) = bucket_in(&mut store, &bucket_seed(sc, principal(), 0xA5, 16));
    assert_eq!(got, Err(nv_stx_errors::md::MD_VALUE_MALFORMED));
    assert!(inserts.is_empty(), "an insert was attempted: {inserts:?}");
    assert_eq!(store, before, "the refused seed wrote");
    // PRESERVE pair: all 16 at one later generation is a seeded namespace, and the bucket is written
    let mut store = Stored::new();
    plant_ns_at(&mut store, &sc, &all, 2);
    let (got, _) = bucket_in(&mut store, &bucket_seed(sc, principal(), 0xA5, 16));
    assert_eq!(got, Ok(BucketSeedOutcome::Written));
}

#[test]
fn deny_a_bucket_name_outside_seam_02_in_the_library_before_any_read() {
    // the library checks the SEAM-02 §3.3 BucketName rule itself, not only the tool's parser: a library caller with
    // an invalid name is refused, nothing is read or written
    let sc = scope();
    let long = "a".repeat(64);
    // the empty name last: the key encoder already refuses it (MD_KEY_MALFORMED), the rule's check comes first
    for bad in [
        "ab",
        "Upper",
        "a_bc",
        "a..b",
        "a.-b",
        "a-.b",
        "-abc",
        "abc-",
        ".abc",
        "1.2.3.4",
        long.as_str(),
        "",
    ] {
        let mut store = Stored::new();
        seed_namespace(&mut store, sc, 'E');
        let before = store.clone();
        let mut seed = bucket_seed(sc, principal(), 0xA6, 16);
        seed.name = bad.as_bytes().to_vec();
        let (got, inserts) = bucket_in(&mut store, &seed);
        assert_eq!(got, Err(nv_stx_errors::md::MD_VALUE_MALFORMED), "{bad:?}");
        assert!(inserts.is_empty(), "{bad:?}: an insert was attempted");
        assert_eq!(store, before, "{bad:?}: the refused seed wrote");
    }
    // PRESERVE pair: the shortest and longest legal names, and a dotted one, are written
    for (b, ok) in [
        (0xA7u8, "abc".to_string()),
        (0xA8, "z".repeat(63)),
        (0xA9, "1st.b-c".into()),
    ] {
        let mut store = Stored::new();
        seed_namespace(&mut store, sc, 'E');
        let mut seed = bucket_seed(sc, principal(), b, 16);
        seed.name = ok.as_bytes().to_vec();
        let (got, _) = bucket_in(&mut store, &seed);
        assert_eq!(got, Ok(BucketSeedOutcome::Written), "{ok}");
    }
}

#[test]
fn the_owner_only_evaluator_allows_the_seeded_owner_and_denies_a_second_member() {
    // The owner-only evaluator (SEAM-14 §3.11.1, INV-AUZ-62) over what the seed wrote, read back with
    // nv-stx-metadata's decoders and `assemble_bucket` (the oracle ReadPolicyState uses), shaped as nv-stx-lb's
    // PolicySnapshot: the bucket owner, the bucket policy and the namespace policy generation as stored. The
    // evaluator never reads the document (rule 5), so the document is checked here on its own: no statement. The
    // real-TiKV twin is S12.
    use nv_stx_auth::decision::{
        AuthorizationEvaluator, AuthzRequest, AuthzTarget, DecisionEffect, DenyReason,
        OwnerOnlyEvaluator, PolicySnapshot,
    };
    use nv_stx_types::ActionId;
    use nv_stx_types::generation::PolicyGeneration;
    use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
    use nv_stx_types::name::ObjectKey;
    use std::num::NonZeroU64;
    let rec = Recording::seeded();
    // a second principal of the same namespace, with its own credential there (the namespace exists: Kept)
    let member = PrincipalId::from_bytes([0x75; 16]).unwrap();
    {
        let mut store = rec.store.lock().unwrap();
        let cred = support::credential(scope(), member, [0x76; 16], 'F');
        let mut t = MemTxn::new(&mut store);
        assert_eq!(
            block_on(seed_credential_in(
                &mut t,
                &cred,
                PolicyStripes::BED_DEFAULT
            ))
            .unwrap(),
            NamespaceStripes::Kept
        );
        t.commit();
    }
    let i = inputs("authz", "dev-t1", "127.0.0.1:1");
    let (code, out, err) = run_with(argv(&i, &[]), &rec);
    assert_eq!(code, seed::EXIT_WRITTEN, "{err}");
    let bucket: BucketId = report(&out)["bucket"].as_str().unwrap().parse().unwrap();
    let store = rec.snapshot();
    let sc = scope();
    let name_key = BucketNameKey {
        name: seed::DEFAULT_BUCKET.as_bytes().to_vec(),
    }
    .encode_in(&sc)
    .unwrap();
    let record_key = BucketRecordKey { bucket }.encode_in(&sc).unwrap();
    let doc_key = BucketPolicyDocumentKey { bucket }.encode_in(&sc).unwrap();
    let ns0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode_in(&sc)
    .unwrap();
    let catalog: BucketNameEntry = decode(&name_key, &store[&name_key]);
    let record: BucketRecord = decode(&record_key, &store[&record_key]);
    let doc: PolicyDocument = decode(&doc_key, &store[&doc_key]);
    let ns_policy: PolicyStripe = decode(&ns0, &store[&ns0]);
    let bucket0 = PolicyStripeKey {
        scope: StripeScope::Bucket(bucket),
        stripe: 0,
    }
    .encode_in(&sc)
    .unwrap();
    let bucket_policy: PolicyStripe = decode(&bucket0, &store[&bucket0]);
    assert_eq!(
        bucket_policy.policy_generation, record.bucket_policy_generation,
        "the bucket guard is the record's bucket policy generation"
    );
    let assembled = assemble_bucket(seed::DEFAULT_BUCKET.as_bytes(), &catalog, &record).unwrap();
    // the document grants nothing: SEAM-14 bucket-policy.v1 with an empty statement list
    let parsed: serde_json::Value = serde_json::from_slice(&doc.document).unwrap();
    assert_eq!(parsed["version"], "nv-stx-bucket-policy/1");
    assert_eq!(parsed["statements"], serde_json::json!([]), "a statement");
    // The guard pairs, as ReadPolicyState answers them `Present` (SEAM-14 §3.12). NsPolicy stripe 0 and the bucket's
    // stripe 0 (its BucketPolicy guard) come from the records the seeds wrote. The two OD-MD-24 mirrors have no record
    // to read: on the bed, ReadPolicyState answers them from the bed file's stand-ins (SEAM-03 OD-MD-29). This harness
    // has no bed file, so `mirrors` models that stand-in answer at generation 1 for each, and says so here. Without
    // the mirrors the evaluator denies `GuardMissing` (asserted below): it never allows on a partial read.
    let guards = |p: PrincipalId, mirrors: bool| {
        let mut pairs = vec![
            (
                PolicyGuardKey::NsPolicy { stripe: 0 },
                NonZeroU64::new(ns_policy.policy_generation).unwrap(),
            ),
            (
                PolicyGuardKey::BucketPolicy { bucket },
                NonZeroU64::new(bucket_policy.policy_generation).unwrap(),
            ),
        ];
        if mirrors {
            pairs.push((
                PolicyGuardKey::PrincipalMirror { principal: p },
                NonZeroU64::MIN,
            ));
            pairs.push((PolicyGuardKey::TenantMirror, NonZeroU64::MIN));
        }
        PolicyGuardSet::new(pairs).unwrap()
    };
    let snapshot_with = |p: PrincipalId, mirrors: bool| PolicySnapshot {
        role_grants: None,
        scope: sc,
        bucket: Some(bucket),
        policy_generation: PolicyGeneration::new(ns_policy.policy_generation).unwrap(),
        bucket_owner: Some(assembled.owner),
        // the seed serves no namespace owner (the bed file's stand-in does); no bucket action needs it
        namespace_owner: None,
        bucket_policy: Some((record.bucket_policy_generation, doc.document.clone())),
        // the snapshot is read for the requesting principal, whose credential is in this namespace
        namespace_member: Some(p),
        guards: guards(p, mirrors),
    };
    let snapshot = |p: PrincipalId| snapshot_with(p, true);
    let key = ObjectKey::from_wire_bytes(b"seeded/object").unwrap();
    let asks = [
        ("s3:GetObject", AuthzTarget::Object(bucket, key.clone())),
        ("s3:PutObject", AuthzTarget::Object(bucket, key)),
        ("s3:ListBucket", AuthzTarget::Bucket(bucket)),
    ];
    let decide = |p: PrincipalId, action: &str, target: &AuthzTarget| {
        let req = AuthzRequest {
            scope: sc,
            principal: p,
            action: action.parse::<ActionId>().unwrap(),
            target: target.clone(),
        };
        OwnerOnlyEvaluator
            .evaluate(&req, &snapshot(p))
            .unwrap()
            .effect
    };
    for (action, target) in &asks {
        // PRESERVE: the seeded owner, the bucket's owner_principal
        assert_eq!(
            decide(principal(), action, target),
            DecisionEffect::Allow,
            "{action}"
        );
        // DENY: a second principal of the same namespace is not the owner
        assert_eq!(
            decide(member, action, target),
            DecisionEffect::Deny(DenyReason::NotOwner),
            "{action}"
        );
        // DENY (P5-3d-3a): the owner over only the two record-backed guards, without the mirrors, is refused
        let req = AuthzRequest {
            scope: sc,
            principal: principal(),
            action: action.parse::<ActionId>().unwrap(),
            target: target.clone(),
        };
        assert_eq!(
            OwnerOnlyEvaluator
                .evaluate(&req, &snapshot_with(principal(), false))
                .unwrap()
                .effect,
            DecisionEffect::Deny(DenyReason::GuardMissing),
            "{action}"
        );
    }
}

/// The one key of `family` in the write set `want`.
fn want_key(want: &[Vec<u8>], family: u8) -> Vec<u8> {
    let mut it = want.iter().filter(|k| key_header(k).family == family);
    let k = it.next().unwrap().clone();
    assert!(it.next().is_none());
    k
}
