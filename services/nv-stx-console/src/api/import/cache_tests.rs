//! WP-D3-29 task 2 slice 3b (nv-stx3's rulings D329h-R1..R8 of 8 November 2026): an import ends in the console cache.
//! These drive the task's step after staging ([`super::cache_import`]) on a staged file over a real console store, in
//! both console roles; the end-to-end path over loopback TLS is `crate::tests::import`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

use std::path::PathBuf;
use std::sync::Arc;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_types::ArtifactDigest;

use super::{AUDIT_PACKAGE_IMPORTED, Imported, Settled, cache_import, staging_dir};
use crate::api::Console;
use crate::api::packages::{self, Expected};
use crate::store::import_op::{self, Created, ImportOperation, ImportState};
use crate::store::{CacheEntry, Enrollment, Rec};

/// OD-CON-17's default capacity, as `packages` holds it.
const CAPACITY: u64 = 20 * 1024 * 1024 * 1024;

/// The unsigned `dev-local` core artifact #1382's tests use, and its digest.
fn artifact() -> (Vec<u8>, ArtifactDigest) {
    artifact_with(Vec::new())
}

/// [`artifact`] with its manifest declaring `dependencies` (WP-D1-02 task 8's profile tests): each list gives another
/// manifest, so another digest.
pub(crate) fn artifact_with(
    dependencies: Vec<nv_stx_package::manifest::Dependency>,
) -> (Vec<u8>, ArtifactDigest) {
    use nv_stx_package::assemble::{DevPackOptions, DistInputs, dev_package_from_dist};
    use nv_stx_package::{ArtifactWriter, WriterFile, sha256};
    let mut bin = vec![0u8; 64];
    bin[..4].copy_from_slice(b"\x7fELF");
    bin[4] = 2;
    bin[5] = 1;
    bin[6] = 1;
    bin[16..18].copy_from_slice(&2u16.to_le_bytes());
    bin[18..20].copy_from_slice(&183u16.to_le_bytes());
    let rec = serde_json::json!({
        "schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl", "package": "nv-stxctl",
        "version": "0.1.0", "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu",
        "cpu_baseline": "neon", "features": [],
        "source": {"revision": "0123456789abcdef0123456789abcdef01234567", "dirty": false, "tree_sha256": "11".repeat(32)},
        "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
        "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                      "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
        "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
        "binary": {"sha256": nv_stx_package::digest::hex(&sha256(&bin)), "size_bytes": bin.len(),
                   "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                   "needed": ["libc.so.6", "libgcc_s.so.1"]},
        "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
        "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
        "checks": {"elf": "pass"}
    });
    let rec = serde_json::to_vec(&rec).unwrap();
    let (sbom, inv) = (
        b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
        b"{\"blocks\":[]}".to_vec(),
    );
    let o = DevPackOptions {
        artifact_kind: "core".into(),
        execution_class: "core".into(),
        entry_kind: "tool".into(),
        kernel_min: "6.8".into(),
        memory_bytes: 64 << 20,
        cpu_milli: 100,
        security_version: 0,
        license_spdx: "LicenseRef-nv-stx-development".into(),
        force_development_only: false,
    };
    let d = DistInputs {
        artifact: "nv-stxctl",
        binary: &bin,
        build_record: &rec,
        sbom: &sbom,
        unsafe_inventory: &inv,
    };
    let mut p = dev_package_from_dist(&d, &o).unwrap();
    p.manifest.dependencies = dependencies;
    let files: Vec<WriterFile<'_>> = p
        .files
        .iter()
        .map(|(path, mode, b)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: b,
        })
        .collect();
    let w = ArtifactWriter::new(p.manifest, files).unwrap();
    let mut out = Vec::new();
    w.write_to(&mut out, &[]).unwrap();
    (out, w.artifact_digest())
}

/// A console as `init` makes it, its state directory and its administrator's principal text.
struct Bed {
    d: PathBuf,
    c: Arc<Console>,
    owner: String,
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.d);
    }
}

fn bed(tag: &str) -> Bed {
    let d = crate::store::tests::scratch(tag);
    let (_, admin) = crate::init(
        &d,
        "root-admin",
        b"correct horse battery staple",
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    let (c, _, _) = crate::prepare_serving(
        &d,
        "127.0.0.1:0".parse().unwrap(),
        Some("localhost"),
        PasswordPolicy::FLOOR,
    )
    .unwrap();
    Bed {
        d,
        c,
        owner: admin.to_text(),
    }
}

/// The owner's durable `pending` import operation `n`, as the POST creates it.
fn pending(b: &Bed, n: u8, digest: &ArtifactDigest) -> ImportOperation {
    let rec = ImportOperation {
        op: format!("op_{n:026}"),
        owner: b.owner.clone(),
        source_id: "po_00000000000000000000000001".to_owned(),
        reference: "core-0.1.0.nvx".to_owned(),
        expected_artifact_digest: digest.to_string(),
        expected_size: None,
        key_sha256: None,
        body_sha256: "00".repeat(32),
        state: ImportState::Pending,
        created_at_unix_ms: u64::from(n),
        updated_at_unix_ms: u64::from(n),
        result: None,
        failure: None,
        removed: false,
    };
    match import_op::create(&b.c.store, &rec) {
        Ok(Created::New(r)) => r,
        _ => panic!("the pending record was not created"),
    }
}

fn hex_of(d: &ArtifactDigest) -> String {
    d.to_string().trim_start_matches("sha256:").to_owned()
}

/// `bytes` staged as the fetch leaves them: `<state>/sources/staging/<hex>.nvx`.
fn stage(b: &Bed, digest: &ArtifactDigest, bytes: &[u8]) -> Imported {
    let staged = staging_dir(&b.c.state_dir)
        .unwrap()
        .join(format!("{}.nvx", hex_of(digest)));
    std::fs::write(&staged, bytes).unwrap();
    Imported {
        digest: *digest,
        size: u64::try_from(bytes.len()).unwrap(),
        staged,
    }
}

fn staging_files(b: &Bed) -> usize {
    std::fs::read_dir(staging_dir(&b.c.state_dir).unwrap())
        .unwrap()
        .count()
}

fn cache_file(b: &Bed, d: &ArtifactDigest) -> PathBuf {
    b.d.join("packages")
        .join("cache")
        .join(format!("{}.nvx", hex_of(d)))
}

/// What `GET /v1/system/package-cache` lists: the store's `0xC00D` entries.
fn entries(b: &Bed) -> Vec<CacheEntry> {
    b.c.store.read(|e: &Enrollment| e.cache.clone()).unwrap()
}

fn audits(b: &Bed) -> Vec<String> {
    b.c.store
        .read(|e: &Enrollment| {
            e.audit
                .iter()
                .filter(|r| r.kind == AUDIT_PACKAGE_IMPORTED)
                .map(|r| r.outcome.clone())
                .collect()
        })
        .unwrap()
}

fn journaled(b: &Bed, op: &str) -> ImportOperation {
    b.c.store
        .read(|e: &Enrollment| e.import_operation(op).cloned())
        .unwrap()
        .unwrap()
}

fn fill(b: &Bed, entry: &CacheEntry) {
    assert!(
        b.c.store
            .transact(|_: &Enrollment| Ok::<_, ()>((vec![Rec::Cache(entry.clone())], ())))
            .is_ok()
    );
}

/// Slice 3b test 1 (D329h-R1, R3-R5): on a PDK console an unsigned development import ends `cached`; the entry
/// (`source: "import"`, the digest, the size, the stream's SHA-256, the owner), the `cached` record and the
/// `cached:<digest>` audit are durable together, the bytes are the cached file and staging is empty.
#[test]
fn ct_con_slice3b_1_a_pdk_console_caches_an_unsigned_import_in_one_batch_and_empties_staging() {
    let b = bed("imp-cache-pdk");
    let (nvx, digest) = artifact();
    let rec = pending(&b, 1, &digest);
    let Settled::Cached(done) = cache_import(&b.c, &rec, &stage(&b, &digest, &nvx), true) else {
        panic!("not cached");
    };
    let done = *done;
    assert_eq!(
        journaled(&b, &rec.op),
        done,
        "the record is the journaled one"
    );
    assert_eq!(done.state, ImportState::Cached);
    let sha = nv_stx_package::digest::hex(&nv_stx_package::sha256(&nvx));
    let size = u64::try_from(nvx.len()).unwrap();
    let r = done.result.unwrap();
    assert_eq!(
        (r.artifact_digest.clone(), r.size, r.stream_sha256.clone()),
        (digest.to_string(), size, sha.clone())
    );
    assert_eq!(
        (r.kind.as_str(), r.signature_status.as_str()),
        ("core", "not_required_development")
    );
    assert!(!r.package_id.is_empty() && !r.release_id.is_empty() && !r.version.is_empty());
    assert!(!r.provenance_status.is_empty());
    let e = entries(&b);
    assert_eq!(e.len(), 1, "one entry");
    assert_eq!(
        (e[0].source.as_str(), e[0].artifact.clone(), e[0].size),
        ("import", digest.to_string(), size)
    );
    assert_eq!(
        (e[0].stream_sha256.clone(), e[0].uploaded_by.clone()),
        (sha, b.owner.clone())
    );
    assert_eq!(e[0].visibility, "development");
    assert_eq!(std::fs::read(cache_file(&b, &digest)).unwrap(), nvx);
    assert_eq!(staging_files(&b), 0, "staging is empty");
    assert_eq!(audits(&b), vec![format!("cached:{digest}")]);
}

/// Slice 3b test 2 (D329h-R2): DENY, a production console refuses the same unsigned artifact with
/// `CON_UNSIGNED_REJECTED`; no entry, no cached file, nothing left in staging, and nothing written by the step (the task
/// then writes the `failed` record). ALLOW, the same bytes on a PDK console are cached.
#[test]
fn ct_con_slice3b_2_a_production_console_refuses_the_unsigned_import_and_caches_nothing() {
    let b = bed("imp-cache-prod");
    let (nvx, digest) = artifact();
    let rec = pending(&b, 1, &digest);
    let Settled::Refused(code) = cache_import(&b.c, &rec, &stage(&b, &digest, &nvx), false) else {
        panic!("not refused");
    };
    assert_eq!(code, "CON_UNSIGNED_REJECTED");
    assert!(entries(&b).is_empty(), "no cache entry");
    assert!(!cache_file(&b, &digest).exists());
    assert_eq!(staging_files(&b), 0, "nothing left in staging");
    assert_eq!(journaled(&b, &rec.op).state, ImportState::Pending);
    assert!(audits(&b).is_empty());
    let failed = rec.failed_with(&code, 9);
    assert!(failed.valid());
    assert_eq!(
        (failed.state, failed.failure.map(|f| f.code)),
        (
            ImportState::Failed,
            Some("CON_UNSIGNED_REJECTED".to_owned())
        )
    );
    let again = pending(&b, 2, &digest);
    assert!(matches!(
        cache_import(&b.c, &again, &stage(&b, &digest, &nvx), true),
        Settled::Cached(_)
    ));
    assert_eq!(entries(&b).len(), 1);
}

/// Slice 3b test 3 (D329h-R4): a re-import of a digest already cached with its file ends `cached` with exactly the
/// first entry, unchanged, and the cached file's bytes unchanged; the second staged file is dropped.
#[test]
fn ct_con_slice3b_3_a_re_import_keeps_the_one_entry_and_its_bytes() {
    let b = bed("imp-cache-again");
    let (nvx, digest) = artifact();
    let first = pending(&b, 1, &digest);
    assert!(matches!(
        cache_import(&b.c, &first, &stage(&b, &digest, &nvx), true),
        Settled::Cached(_)
    ));
    let file = cache_file(&b, &digest);
    let (bytes, before) = (
        std::fs::read(&file).unwrap(),
        serde_json::to_value(entries(&b)).unwrap(),
    );
    let second = pending(&b, 2, &digest);
    let Settled::Cached(done) = cache_import(&b.c, &second, &stage(&b, &digest, &nvx), true) else {
        panic!("not cached");
    };
    let done = *done;
    assert_eq!(journaled(&b, &second.op), done);
    assert_eq!(done.state, ImportState::Cached);
    assert_eq!(
        serde_json::to_value(entries(&b)).unwrap(),
        before,
        "exactly the first entry"
    );
    assert_eq!(
        std::fs::read(&file).unwrap(),
        bytes,
        "the cached bytes are unchanged"
    );
    assert_eq!(staging_files(&b), 0, "the second staged file is dropped");
    assert_eq!(audits(&b), vec![format!("cached:{digest}"); 2]);
}

/// Slice 3b test 4 (D329h-R3): DENY, with the cache pre-filled through the store to 20 GiB an import fails with
/// `ERR_LIMIT_EXCEEDED`, no entry and nothing written; ALLOW, with exactly this import's size of room it is cached.
#[test]
fn ct_con_slice3b_4_an_import_over_the_cache_capacity_is_err_limit_exceeded() {
    let b = bed("imp-cache-full");
    let (nvx, digest) = artifact();
    let staged = stage(&b, &digest, &nvx);
    // the filler is this artifact's verified entry under another digest
    let x = Expected {
        digest,
        total_size: staged.size,
        release: None,
    };
    let mut filler =
        packages::verify(1, &staged.staged, &x, true, None, "upload", &b.owner).unwrap();
    filler.artifact = format!("sha256:{}", "ab".repeat(32));
    filler.size = CAPACITY;
    fill(&b, &filler);
    let rec = pending(&b, 1, &digest);
    let Settled::Refused(code) = cache_import(&b.c, &rec, &staged, true) else {
        panic!("not refused");
    };
    assert_eq!(code, "ERR_LIMIT_EXCEEDED");
    let names: Vec<String> = entries(&b).into_iter().map(|e| e.artifact).collect();
    assert_eq!(
        names,
        vec![filler.artifact.clone()],
        "no entry for the import"
    );
    assert!(!cache_file(&b, &digest).exists());
    assert_eq!(staging_files(&b), 0);
    assert_eq!(journaled(&b, &rec.op).state, ImportState::Pending);
    assert!(audits(&b).is_empty());

    filler.size = CAPACITY - staged.size;
    fill(&b, &filler);
    let again = pending(&b, 2, &digest);
    assert!(matches!(
        cache_import(&b.c, &again, &stage(&b, &digest, &nvx), true),
        Settled::Cached(_)
    ));
    assert_eq!(entries(&b).len(), 2);
}
