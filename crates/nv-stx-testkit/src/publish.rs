//! Evidence publication (WP-M0-03 task 6): writes one run's record and raw files to `evidence/runs/<run_id>/`.
//!
//! - Files over 1 MiB go under `evidence/runs/<run_id>/lfs/`, which `.gitattributes` routes to Git LFS in this
//!   repository (SEAM-01 INV-WS-39; OD-WS-10 closed (c)).
//! - Every text file and the record are scanned with the shared deny patterns (`crate::secrets`, M0 §6.2). Any hit
//!   refuses publication and names the file and line, never the match. `secrets_removed` is set only after a clean
//!   scan. Since SEAM-01 0.22 the same holds for the identifier patterns (`crate::secrets::IDENTIFIER_PATTERNS`,
//!   INV-WS-58), with no grandfathering for a new run. A six-octet MAC address refuses it too
//!   (`crate::secrets::scan_hardware_ids`, the XO's redaction ruling of 4 November 2026); other MAC-derived forms
//!   and serials are not checked here.
//! - A published run directory is never rewritten (M0 F76). The directory is staged and renamed into place, so a
//!   failure leaves nothing half-published.
//! - The final record must pass `evidence::validate`.

use crate::evidence::{BlobRef, RunRecord, validate};
use crate::runner::sha256_hex;
use std::path::{Path, PathBuf};

/// Records one refusal per deny-pattern hit (M0 §6.2) and per identifier-pattern hit (SEAM-01 INV-WS-58: a new run has
/// no grandfathering) in `text`, naming `file`, the line and the pattern, never the match.
fn refuse_matches(e: &mut Vec<String>, file: &str, text: &str) {
    for (pat, line) in crate::secrets::scan(text) {
        e.push(format!("{file}:{line}: deny pattern `{pat}`"));
    }
    for (pat, line) in crate::secrets::scan_identifiers(text) {
        e.push(format!(
            "{file}:{line}: identifier pattern `{pat}` (name the machine by role, for example `x86-builder`)"
        ));
    }
    // the XO's redaction ruling of 4 November 2026 (M0 §6.2): a six-octet MAC address never leaves in a published run
    for (pat, line) in crate::secrets::scan_hardware_ids(text) {
        e.push(format!(
            "{file}:{line}: hardware identifier `{pat}` (redact it before publication)"
        ));
    }
}

/// Files larger than this go to Git LFS (INV-WS-39; OD-WS-10 closed (c): "files over 1 MiB in Git LFS").
pub const LFS_THRESHOLD_BYTES: u64 = 1 << 20;

/// One raw file of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    /// File name (`[A-Za-z0-9._-]+`).
    pub name: String,
    /// Content.
    pub bytes: Vec<u8>,
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Repository-relative path a blob is published at.
pub fn blob_path(run_id: &str, b: &Blob) -> String {
    // SEAM-01 INV-WS-39 OD-WS-10: files over 1 MiB in Git LFS of this repository (OD-WS-10 closed (c)).
    if b.bytes.len() as u64 > LFS_THRESHOLD_BYTES {
        format!("evidence/runs/{run_id}/lfs/{}", b.name)
    } else {
        format!("evidence/runs/{run_id}/{}", b.name)
    }
}

/// Publishes a run under `root`. Returns the run directory.
pub fn publish(root: &Path, mut rec: RunRecord, blobs: &[Blob]) -> Result<PathBuf, Vec<String>> {
    let mut e = Vec::new();
    if !safe_name(&rec.run_id) {
        e.push(format!("run_id `{}` is not [A-Za-z0-9._-]+", rec.run_id));
    }
    for b in blobs {
        // SEAM-01 INV-WS-39: raw JSON is published as `<name>.json.raw`, as `publish_bundle` does, so `cargo xtask
        // evidence validate` never has to tell a raw file from a record by name (SEAM-01 0.65).
        if !safe_name(&b.name) || b.name == "run-record.json" || b.name.ends_with(".json") {
            e.push(format!(
                "blob name `{}` is invalid, reserved, or ends in .json (publish raw JSON as .json.raw)",
                b.name
            ));
        }
    }
    if !e.is_empty() {
        return Err(e);
    }
    let runs = root.join("evidence/runs");
    let dir = runs.join(&rec.run_id);
    if dir.exists() {
        return Err(vec![format!(
            "{} exists: a published run is never rewritten (M0 F76)",
            dir.display()
        )]);
    }
    // M0 §6.2 deny patterns and the SEAM-01 INV-WS-58 identifier patterns over every blob, then the record itself.
    for b in blobs {
        let text = String::from_utf8_lossy(&b.bytes);
        refuse_matches(&mut e, &b.name, &text);
    }
    rec.raw_results = blobs
        .iter()
        .map(|b| BlobRef {
            path: blob_path(&rec.run_id, b),
            sha256: sha256_hex(&b.bytes),
            bytes: b.bytes.len() as u64,
        })
        .collect();
    rec.secrets_removed = e.is_empty();
    let body = match serde_json::to_string_pretty(&rec) {
        Ok(s) => s,
        Err(err) => return Err(vec![format!("record: {err}")]),
    };
    refuse_matches(&mut e, "run-record.json", &body);
    if !e.is_empty() {
        return Err(e);
    }
    let v = validate(&rec);
    if !v.is_valid() {
        return Err(v.errors);
    }
    // Stage, then rename into place.
    let stage = runs.join(format!(".{}.staging", rec.run_id));
    let write = || -> std::io::Result<()> {
        let _ = std::fs::remove_dir_all(&stage);
        std::fs::create_dir_all(&stage)?;
        for (b, r) in blobs.iter().zip(&rec.raw_results) {
            let rel = r
                .path
                .strip_prefix(&format!("evidence/runs/{}/", rec.run_id))
                .unwrap_or(&b.name);
            let p = stage.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(p, &b.bytes)?;
        }
        std::fs::write(stage.join("run-record.json"), format!("{body}\n"))?;
        std::fs::rename(&stage, &dir)
    };
    if let Err(err) = write() {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(vec![format!("write: {err}")]);
    }
    Ok(dir)
}

/// Publishes a qualification bundle: raw files that are not run records (for example the WP-M0-03 `card-guard`
/// qualification's guard results and build provenance) under `evidence/runs/<name>/`, with the same deny-pattern scan,
/// LFS routing, staging and never-rewrite rules as `publish`. A `.json` name is refused: `cargo xtask evidence validate`
/// reads every `.json` under `evidence/` by its `schema` ID, and raw tool output is not a SEAM-01 record, so raw JSON is
/// published byte-exact as `<name>.json.raw`. Returns the bundle directory and each file's repository path and digest.
pub fn publish_bundle(
    root: &Path,
    name: &str,
    blobs: &[Blob],
) -> Result<(PathBuf, Vec<BlobRef>), Vec<String>> {
    let mut e = Vec::new();
    if !safe_name(name) {
        e.push(format!("bundle name `{name}` is not [A-Za-z0-9._-]+"));
    }
    for b in blobs {
        if !safe_name(&b.name) || b.name.ends_with(".json") {
            e.push(format!(
                "blob name `{}` is invalid, or ends in .json (publish raw JSON as .json.raw)",
                b.name
            ));
        }
        refuse_matches(&mut e, &b.name, &String::from_utf8_lossy(&b.bytes));
    }
    if !e.is_empty() {
        return Err(e);
    }
    let runs = root.join("evidence/runs");
    let dir = runs.join(name);
    if dir.exists() {
        return Err(vec![format!(
            "{} exists: a published bundle is never rewritten (M0 F76)",
            dir.display()
        )]);
    }
    let refs: Vec<BlobRef> = blobs
        .iter()
        .map(|b| BlobRef {
            path: blob_path(name, b),
            sha256: sha256_hex(&b.bytes),
            bytes: b.bytes.len() as u64,
        })
        .collect();
    let stage = runs.join(format!(".{name}.staging"));
    let write = || -> std::io::Result<()> {
        let _ = std::fs::remove_dir_all(&stage);
        std::fs::create_dir_all(&stage)?;
        for (b, r) in blobs.iter().zip(&refs) {
            let rel = r
                .path
                .strip_prefix(&format!("evidence/runs/{name}/"))
                .unwrap_or(&b.name);
            let p = stage.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(p, &b.bytes)?;
        }
        std::fs::rename(&stage, &dir)
    };
    if let Err(err) = write() {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(vec![format!("write: {err}")]);
    }
    Ok((dir, refs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Outcome, parse};

    fn record() -> RunRecord {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/evidence/fixtures/run-record.valid.json");
        let mut r =
            parse(&serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()).unwrap();
        r.run_id = "fx-publish".into();
        r.raw_results.clear();
        r.secrets_removed = false;
        r
    }

    fn root(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-publish-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("evidence/runs")).unwrap();
        d
    }

    #[test]
    fn large_blob_goes_to_lfs_small_stays() {
        let r = root("lfs");
        let big = Blob {
            name: "samples.jsonl".into(),
            bytes: vec![b'x'; 2 << 20],
        };
        let small = Blob {
            name: "result.json.raw".into(),
            bytes: b"{}".to_vec(),
        };
        // DENY: a bare .json blob would be read as a record by `evidence validate`; nothing is written.
        let bare = Blob {
            name: "result.json".into(),
            bytes: b"{}".to_vec(),
        };
        let err = publish(&r, record(), &[bare]).unwrap_err();
        assert!(err[0].contains("ends in .json"), "{err:?}");
        assert!(!r.join("evidence/runs/fx-publish").exists());
        let dir = publish(&r, record(), &[big.clone(), small]).unwrap();
        assert!(
            dir.join("lfs/samples.jsonl").is_file(),
            "2 MiB goes to lfs/"
        );
        assert!(
            dir.join("result.json.raw").is_file(),
            "small stays outside lfs/"
        );
        let rec: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("run-record.json")).unwrap())
                .unwrap();
        assert_eq!(
            rec["raw_results"][0]["path"],
            "evidence/runs/fx-publish/lfs/samples.jsonl"
        );
        assert_eq!(rec["raw_results"][0]["sha256"], sha256_hex(&big.bytes));
        assert_eq!(rec["secrets_removed"], true);
        assert_eq!(parse(&rec).unwrap().outcome, Outcome::Pass);
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn lfs_path_matches_the_gitattributes_rule() {
        // Harness check (V0): git is part of the test environment.
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let out = std::process::Command::new("git")
            .current_dir(&repo)
            .args([
                "check-attr",
                "filter",
                "--",
                "evidence/runs/x/lfs/samples.jsonl",
                "evidence/runs/x/result.json",
            ])
            .output()
            .expect("git is part of the test harness");
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            s.contains("evidence/runs/x/lfs/samples.jsonl: filter: lfs"),
            "{s}"
        );
        assert!(
            s.contains("evidence/runs/x/result.json: filter: unspecified"),
            "{s}"
        );
    }

    #[test]
    fn secret_in_a_blob_refuses_publication() {
        let r = root("secret");
        let bad = Blob {
            name: "workload.stdout".into(),
            bytes: b"ok\npassword=hunter2\n".to_vec(),
        };
        let err = publish(&r, record(), &[bad]).unwrap_err();
        assert!(
            err.iter()
                .any(|e| e == "workload.stdout:2: deny pattern `password-assignment`"),
            "DENY: {err:?}"
        );
        assert!(
            err.iter().all(|e| !e.contains("hunter2")),
            "the match is never printed"
        );
        assert!(
            !r.join("evidence/runs/fx-publish").exists(),
            "nothing published"
        );
        let good = Blob {
            name: "workload.stdout".into(),
            bytes: b"ok\n".to_vec(),
        };
        assert!(
            publish(&r, record(), &[good]).is_ok(),
            "PRESERVE: the clean blob publishes"
        );
        let _ = std::fs::remove_dir_all(r);
    }

    /// A planted MAC address in a run's blob refuses publication and writes nothing (EX-D0-02 step 01 published 14
    /// card MACs with `secrets_removed: true`); the same output with the MAC masked publishes.
    #[test]
    fn mac_address_in_a_blob_refuses_publication() {
        let r = root("mac");
        // an RFC 7042 documentation value, never a capture
        let mac = ["00", "00", "5e", "00", "53", "01"].join(":");
        let bad = Blob {
            name: "workload.stdout".into(),
            bytes: format!("EX02 inventory OBSERVED platform: nic p0 {mac}\n").into_bytes(),
        };
        let err = publish(&r, record(), &[bad]).unwrap_err();
        assert!(
            err.iter()
                .any(|e| e == "workload.stdout:1: hardware identifier `mac-address` (redact it before publication)"),
            "DENY: {err:?}"
        );
        assert!(
            err.iter().all(|e| !e.contains(&mac)),
            "the match is never printed"
        );
        assert!(
            !r.join("evidence/runs/fx-publish").exists(),
            "nothing published"
        );
        let good = Blob {
            name: "workload.stdout".into(),
            bytes: b"EX02 inventory OBSERVED platform: nic p0 <redacted-mac>\n".to_vec(),
        };
        assert!(
            publish(&r, record(), &[good]).is_ok(),
            "PRESERVE: the masked blob publishes"
        );
        let _ = std::fs::remove_dir_all(r);
    }

    /// CT-WS-57 (publisher half): an instance ID in a run's blob or a bundle's blob refuses publication and writes
    /// nothing; the same content naming the machine by role publishes.
    #[test]
    fn ct_ws_57_instance_id_refuses_publication_and_role_labels_publish() {
        let r = root("iid");
        let id = format!("i-{}", "0123456789abcdef0");
        let bad = Blob {
            name: "host.json.raw".into(),
            bytes: format!("{{\n\"builder\": \"{id}\"\n}}\n").into_bytes(),
        };
        let want = "host.json.raw:2: identifier pattern `ec2-instance-id`";
        let err = publish(&r, record(), std::slice::from_ref(&bad)).unwrap_err();
        assert!(err.iter().any(|e| e.starts_with(want)), "DENY run: {err:?}");
        assert!(
            err.iter().all(|e| !e.contains(&id)),
            "the match is never printed"
        );
        let err = publish_bundle(&r, "fx-iid", &[bad]).unwrap_err();
        assert!(
            err.iter().any(|e| e.starts_with(want)),
            "DENY bundle: {err:?}"
        );
        assert!(
            !r.join("evidence/runs/fx-publish").exists()
                && !r.join("evidence/runs/fx-iid").exists(),
            "nothing published"
        );
        let good = Blob {
            name: "host.json.raw".into(),
            bytes: b"{\n\"builder\": \"x86-builder\", \"instance_type\": \"c7i.16xlarge\"\n}\n"
                .to_vec(),
        };
        assert!(
            publish(&r, record(), std::slice::from_ref(&good)).is_ok(),
            "PRESERVE: the run with a role label publishes"
        );
        assert!(
            publish_bundle(&r, "fx-iid", &[good]).is_ok(),
            "PRESERVE: the bundle with a role label publishes"
        );
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn bundle_publishes_raw_files_with_the_same_rules() {
        let r = root("bundle");
        let raw = Blob {
            name: "r1-result.json.raw".into(),
            bytes: br#"{"end":{"kind":"Completed"}}"#.to_vec(),
        };
        let big = Blob {
            name: "r1-samples.jsonl".into(),
            bytes: vec![b'{'; 2 << 20],
        };
        let (dir, refs) = publish_bundle(&r, "fx-qual", &[raw.clone(), big]).unwrap();
        assert!(
            dir.join("r1-result.json.raw").is_file(),
            "PRESERVE: raw file published byte-exact"
        );
        assert_eq!(
            std::fs::read(dir.join("r1-result.json.raw")).unwrap(),
            raw.bytes
        );
        assert!(
            dir.join("lfs/r1-samples.jsonl").is_file(),
            "over 1 MiB goes to lfs/"
        );
        assert_eq!(refs[0].sha256, sha256_hex(&raw.bytes));
        assert!(publish_bundle(&r, "fx-qual", &[]).unwrap_err()[0].contains("never rewritten"));
        let json = Blob {
            name: "result.json".into(),
            bytes: b"{}".to_vec(),
        };
        assert!(
            publish_bundle(&r, "fx-qual-2", &[json]).is_err(),
            "DENY: raw .json would be read as a record"
        );
        let secret = Blob {
            name: "x.txt".into(),
            bytes: b"password=hunter2\n".to_vec(),
        };
        let err = publish_bundle(&r, "fx-qual-3", &[secret]).unwrap_err();
        assert!(
            err.iter().any(|e| e.contains("deny pattern"))
                && err.iter().all(|e| !e.contains("hunter2"))
        );
        assert!(!r.join("evidence/runs/fx-qual-3").exists());
        let _ = std::fs::remove_dir_all(r);
    }

    #[test]
    fn published_run_is_never_rewritten_and_invalid_records_refused() {
        let r = root("again");
        publish(&r, record(), &[]).unwrap();
        let err = publish(&r, record(), &[]).unwrap_err();
        assert!(err[0].contains("never rewritten"));
        let mut bad = record();
        bad.run_id = "fx-invalid".into();
        bad.health_post.clear(); // Pass without post-health: §3.20 rejects it
        assert!(publish(&r, bad, &[]).is_err());
        assert!(!r.join("evidence/runs/fx-invalid").exists());
        let _ = std::fs::remove_dir_all(r);
    }
}
