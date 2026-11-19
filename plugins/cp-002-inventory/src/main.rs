//! CP-002 inventory (WP-D3-24, S4.24 slice 1): an authorised inventory request (`job.requested`, POST N/jobs) writes
//! the job's bucket's current objects as one JSON Lines derived output, read from one snapshot (CPD §3).
//!
//! The job opens a catalog snapshot of its own bucket (0x0010 `catalog_snapshot`, capability `catalog.snapshot`; the
//! host chooses the bucket, the worker never names it), pages it in key order, and writes one line per object:
//! `{"etag","key","last_modified_ns","size","storage_class"}` (members in RFC 8785 order; the ETag as the S3 ETag text
//! without its surrounding quotes, as S3 Inventory writes it: `d41d8cd9…`, or `…-N` for a multipart object).
//! The output is the job's one derived output under the grant the host names, at
//! `.nvstx-derived/cp-002/<request key>/v<seq>.inventory.jsonl`. Every refusal is an author error and writes nothing:
//! an inventory is never partial. A snapshot that expires mid-read (`ERR_SNAPSHOT_EXPIRED`) fails the job, which the
//! host retries. [DESIGN] slice 1: one output of at most 1 MiB; a larger bucket fails explicitly (multi-part outputs
//! and resume across attempts are M2).
#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::digest::{Sha256, sha256};
use nv_stx_plugin_sdk::prelude::*;

/// The generated prefix every derived output key starts with (SEAM-16 §3.15).
const GENERATED_PREFIX: &str = ".nvstx-derived/";
/// This package's directory under the generated prefix.
const OUTPUT_DIR: &str = "cp-002/";
/// The output key's suffix after the version ordinal.
const OUTPUT_SUFFIX: &str = ".inventory.jsonl";
/// The output's content type.
const CONTENT_TYPE: &str = "application/x-ndjson";
/// The rows asked for per page.
const PAGE_ROWS: u32 = 256;
/// The largest inventory this slice writes (the host's one-output bound).
const INVENTORY_MAX: usize = nv_stx_plugin_sdk::host::OUTPUT_MAX;
/// Pages between heartbeats.
const PAGES_PER_HEARTBEAT: u32 = 16;

/// Writes the job's bucket's inventory as its derived output.
#[hook("job.requested")]
fn inventory(ev: &CommittedEvent) -> Result<(), Reason> {
    let Some(job) = ev.job() else {
        return Err(Reason::new(
            "not delivered as a job: no inventory can be written",
        ));
    };
    let Some(grant) = ev.output_grant() else {
        return Err(Reason::new("the job names no destination grant"));
    };
    let Some((seq, _)) = ev.version() else {
        return Err(Reason::new("the request names no version: no output key"));
    };
    let body = read_inventory(job)?;
    let key = output_key(ev.key(), seq);
    let mut idem = Sha256::new();
    idem.update(OUTPUT_DIR.as_bytes());
    idem.update(&[0]);
    idem.update(&key);
    idem.update(&[0]);
    idem.update(body.as_bytes());
    let output = job
        .begin_output(grant, &key, CONTENT_TYPE, &idem.finish())
        .map_err(refused)?;
    job.write_output(&output, body.as_bytes())
        .map_err(refused)?;
    job.finish_output(&output, &sha256(body.as_bytes()))
        .map_err(refused)?;
    Ok(())
}

nv_stx_plugin_sdk::plugin!("nv-stx-cp-002-inventory", inventory);

/// A host refusal as the hook's reason: its registered code only, never object data.
fn refused(e: HostError) -> Reason {
    Reason::new(&format!("inventory refused: {}", e.code()))
}

/// Every current object of the job's bucket, from one snapshot, as JSON Lines.
fn read_inventory(job: &JobHandle) -> Result<String, Reason> {
    let snap = job.catalog_open().map_err(refused)?;
    let mut body = String::new();
    let mut pages = 0u32;
    loop {
        let (rows, done) = match snap.scan(PAGE_ROWS) {
            Ok(p) => p,
            Err(e) => {
                let _ = snap.close();
                return Err(refused(e));
            }
        };
        for r in &rows {
            let Some(line) = line(r) else {
                let _ = snap.close();
                return Err(Reason::new("an object key or ETag is not UTF-8"));
            };
            if body.len().saturating_add(line.len()) > INVENTORY_MAX {
                let _ = snap.close();
                return Err(Reason::new("the inventory exceeds 1 MiB: nothing written"));
            }
            body.push_str(&line);
        }
        if done {
            break;
        }
        pages = pages.saturating_add(1);
        if pages.is_multiple_of(PAGES_PER_HEARTBEAT)
            && let Err(e) = job.heartbeat()
        {
            let _ = snap.close();
            return Err(refused(e));
        }
    }
    snap.close().map_err(refused)?;
    Ok(body)
}

fn output_key(key: &str, seq: u64) -> Vec<u8> {
    format!("{GENERATED_PREFIX}{OUTPUT_DIR}{key}/v{seq}{OUTPUT_SUFFIX}").into_bytes()
}

/// One object's line (members in RFC 8785 order), or `None` for a key or ETag that is not UTF-8. The host's ETag is the
/// S3 ETag text (`"` + lower-case hex + `"`, `-N` for a multipart object); its one surrounding pair of quotes is dropped.
fn line(r: &CatalogEntry) -> Option<String> {
    let key = std::str::from_utf8(&r.key).ok()?;
    let mut out = String::with_capacity(key.len() + 128);
    let etag = std::str::from_utf8(&r.etag).ok()?;
    let etag = etag
        .strip_prefix('"')
        .and_then(|e| e.strip_suffix('"'))
        .unwrap_or(etag);
    out.push_str("{\"etag\":");
    push_string(&mut out, etag);
    out.push_str(",\"key\":");
    push_string(&mut out, key);
    out.push_str(",\"last_modified_ns\":");
    out.push_str(&r.last_modified_ns.to_string());
    out.push_str(",\"size\":");
    out.push_str(&r.size.to_string());
    out.push_str(",\"storage_class\":");
    out.push_str(&r.storage_class.to_string());
    out.push_str("}\n");
    Some(out)
}

/// `s` as a JCS string (RFC 8785 §3.2.2.2).
fn push_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Unit tests of this worker's own logic (SEAM-16 INV-EXT-58), never host or integration evidence (INV-EXT-68).
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn unit_a_line_is_one_jcs_object_with_the_s3_etag_text() {
        let r = CatalogEntry {
            key: "a \"b\"/c.txt".as_bytes().to_vec(),
            size: 42,
            etag: b"\"d41d8cd98f00b204e9800998ecf8427e\"".to_vec(),
            last_modified_ns: 1_700_000_000_000_000_000,
            storage_class: 0,
        };
        assert_eq!(
            line(&r).unwrap(),
            "{\"etag\":\"d41d8cd98f00b204e9800998ecf8427e\",\"key\":\"a \\\"b\\\"/c.txt\",\"last_modified_ns\":1700000000000000000,\"size\":42,\"storage_class\":0}\n"
        );
        let multipart = CatalogEntry {
            etag: b"\"9b2cf535f27731c974343645a3985328-3\"".to_vec(),
            ..r.clone()
        };
        assert!(
            line(&multipart)
                .unwrap()
                .starts_with("{\"etag\":\"9b2cf535f27731c974343645a3985328-3\",\"key\"")
        );
        let bad = CatalogEntry {
            key: vec![0xff],
            ..r.clone()
        };
        assert!(line(&bad).is_none());
        let bad_etag = CatalogEntry {
            etag: vec![0xff],
            ..r
        };
        assert!(line(&bad_etag).is_none());
    }

    #[test]
    fn unit_output_key_is_under_the_generated_prefix() {
        assert_eq!(
            output_key("reports/req", 3),
            b".nvstx-derived/cp-002/reports/req/v3.inventory.jsonl"
        );
    }
}
