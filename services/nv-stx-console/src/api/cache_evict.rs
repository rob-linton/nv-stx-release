//! `DELETE /v1/system/package-cache/{digest}` (WP-D3-29; SEAM-23 §3.16.4, the §11 `S/package-cache` row,
//! `console:packages.admin`): an administrator evicts one unpinned package-cache entry.
//!
//! - `{digest}` is exactly the entry's `artifact` text, `sha256:<64 lowercase hex>`. A malformed or unknown digest, an
//!   extra path segment or another method is the concealed 404 (`ERR_CONCEALED_NOT_FOUND`), so a repeat is 404 too.
//! - The session is unrestricted and not under `must_change` ([`super::grants::admit`], `AUZ_DENIED`), checked before
//!   the digest is looked at. No `If-Match`: a cache entry carries no revision.
//! - An entry whose `pinned_by` names a deployment job is refused with `CON_TARGET_INELIGIBLE` (409, retry after a
//!   change), and its entry and bytes stay: an entry a non-terminal job or an in-flight transfer references is never
//!   evicted (§3.16.4, DIST §4 L119). Nothing sets `pinned_by` until jobs exist.
//! - The `0xC014` eviction record and its interim `con.package.evicted` audit record (action 36) commit in one durable
//!   store batch before the answer, 200 `{"artifact": "<digest>", "evicted": true}`. Only then is
//!   `packages/cache/<hex>.nvx` unlinked and the directory synced; a crash between leaves a file with no entry, which
//!   the next start removes ([`super::packages::Packages::open`]). A failed unlink is logged and does not fail the
//!   answer (the entry is gone).
//!
//! Ordering with an upload's complete of the same digest: both hold `Packages::cache_lock`, the complete around its
//! cache-entry commit and the eviction across its commit AND its unlink. Without it, an eviction could commit, a
//! complete then commit a new entry and rename its bytes into place, and the eviction's unlink then remove those bytes:
//! an entry without its file. With it, either the complete commits first (the eviction then removes that entry and its
//! file together) or the eviction finishes first (the complete then finds no entry and writes both). An open upload
//! session of the digest does not pin the entry.

use std::fs::{self, File};
use std::io;
use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{con, err};

use super::enroll::{json, store_answer};
use super::grants::admit;
use super::{Answer, Console, Head};
use crate::store::{AuditRecord, CacheEviction, Enrollment, Rec, canonical_digest_hex};

/// The audit kind of an eviction (interim on the `0xC00C` path; kind 0x000B0015 once the C1 path carries it).
pub(crate) const AUDIT_PACKAGE_EVICTED: &str = "con.package.evicted";
/// Its shared audit action code.
pub(crate) const AUDIT_PACKAGE_EVICTED_ACTION: u16 = 36;

/// Why an eviction was refused.
enum Refusal {
    NotFound,
    Pinned,
}

/// Routes `DELETE …/package-cache/{rest}`; `rest` is the target after the collection path and its `/`.
pub(super) async fn route(
    head: &Head,
    rest: &str,
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    // SEAM-17 INV-MGT-09: a malformed digest, an extra segment or a query answers like an unknown entry
    if head.method != "DELETE" || canonical_digest_hex(rest).is_none() {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    }
    let (c, artifact, actor) = (
        Arc::clone(console),
        rest.to_owned(),
        session.principal_id.to_text(),
    );
    tokio::task::spawn_blocking(move || evict(&c, &artifact, &actor))
        .await
        .unwrap_or(Answer::Problem(err::ERR_INTERNAL, None))
}

fn evict(c: &Console, artifact: &str, actor: &str) -> Answer {
    let Some(hex) = canonical_digest_hex(artifact) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    let file = c.packages.cache.join(format!("{hex}.nvx"));
    // held across the commit and the unlink (see the module comment)
    let Ok(_cache_lock) = c.packages.cache_lock.lock() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = c.wall_ms();
    let done = c.store.transact(|e: &Enrollment| {
        let Some(entry) = e.cache.iter().find(|x| x.artifact == artifact) else {
            return Err(Refusal::NotFound);
        };
        // SEAM-23 INV-CON-21: a pinned entry's bytes may be what a job's transfer resumes from; never evicted
        if !entry.pinned_by.is_empty() {
            return Err(Refusal::Pinned);
        }
        let eviction = CacheEviction {
            artifact: artifact.to_owned(),
            evicted_by: actor.to_owned(),
            evicted_at_unix_ms: now,
        };
        // SEAM-18 INV-TEL-02: the audit record is in the eviction's own batch, so neither is durable without the other
        let audit = AuditRecord {
            kind: AUDIT_PACKAGE_EVICTED.to_owned(),
            at_unix_ms: now,
            principal: Some(actor.to_owned()),
            grant: None,
            device_authorization: None,
            node_id: None,
            outcome: format!("evicted:{artifact}"),
            target_principal: None,
            action: Some(AUDIT_PACKAGE_EVICTED_ACTION),
        };
        // interim: con.package.evicted (0x000B0015) has no registered C1 kind yet
        Ok((
            vec![Rec::CacheEvicted(eviction), Rec::InterimAudit(audit)],
            (),
        ))
    });
    // SEAM-17 INV-MGT-07: no 200 before the batch is durable; a store failure or an outcome-unknown leaves the file
    if let Err(e) = done {
        return store_answer(e, |r| match r {
            Refusal::NotFound => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
            Refusal::Pinned => Answer::Problem(con::CON_TARGET_INELIGIBLE, None),
        });
    }
    match fs::remove_file(&file) {
        Ok(()) => {
            if let Err(e) = File::open(&c.packages.cache).and_then(|d| d.sync_all()) {
                tracing::warn!(f.path = %file.display(), error = %e, "the package cache directory was not synced after an eviction");
            }
        }
        // an entry whose file was already gone (the next upload of the digest would have restored it)
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            tracing::warn!(f.path = %file.display(), error = %e, "an evicted package's cached file was not removed; the next start removes it");
        }
    }
    json(
        200,
        &serde_json::json!({ "artifact": artifact, "evicted": true }),
    )
}
