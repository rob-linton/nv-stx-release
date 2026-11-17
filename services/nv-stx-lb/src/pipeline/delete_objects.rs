//! DeleteObjects past authentication (XO task, 6 November 2026): `aws s3 rm --recursive` and `aws s3 sync --delete`.
//!
//! 1. The body (at most 8 MiB, bounded by CP-021's `delete_objects_args` before any lookup) through CP-021's body
//!    validator, so a signed payload hash is checked; then the `Content-MD5` or `x-amz-checksum-*` the request named
//!    (SEAM-07 §3.14, `400 BadDigest` on a mismatch); then the bounded parse (at most 1,000 keys, `400 MalformedXML`).
//!    Nothing is decided or deleted for a refused body.
//! 2. Each key exactly as a `DELETE /{bucket}/{key}` (an entry with a `VersionId` as `DELETE ?versionId=`: decided as
//!    `s3:DeleteObjectVersion`, resolved first, that version removed; S4.6), the first alone (the bucket gate, item 3), then the rest at most
//!    [`ENTRY_WINDOW`] at a time, each on the EXEC pool's least-loaded session, results in document order (one at a
//!    time, a 1,000-key batch took ~30 s on the card: nv-stx2, 10 November 2026). Each: its own decision (`s3:DeleteObject` on the
//!    object, its policy stripe; SEAM-07 INV-S3-15 "authorization per object"), `from_s3`, then the relay's key DELETE
//!    (`ResolveRead`, one kind `ObjectDelete` capability for the resolved generation, one unary EXEC `Dispatch`). Each
//!    entry runs under its own `RequestId` (minted by the lb kernel), since the storage worker deduplicates dispatches
//!    by request (SEAM-08 §3.9); the trace stays the request's (SEAM-18 INV-TEL-45: its root is the client request).
//!    (S4.7 folder ACL slice A) Each entry sends its key's candidate folder chain and the version it names on read #2,
//!    and is decided as a `DELETE` of that key is: `DELETE` on the object OR `FILE_DELETE_CHILD` on its parent
//!    (SEAM-14 §3.10 L1504 [PROPOSED]), at the request's trusted-time window; a current-version entry's `ResolveRead`
//!    carries the owner pin. A bucket that never had a folder reads and decides exactly as before.
//! 3. The bucket gate: until one entry's decision has been accepted, a decision refusal answers the whole request.
//!    Another owner's bucket is therefore `403 AccessDenied` and a bucket outside the endpoint's namespace `404
//!    NoSuchBucket`, as for any request on that bucket, never a `200` listing a refusal per key. After that, a key's
//!    refusal is its `<Error>` entry; the request is not atomic (§3.14). (S4.7 folder ACL slice A) A folder ACL deny
//!    (SEAM-14 §3.10 L3) of an entry the product decision allowed is always that entry's own `AccessDenied`, the first
//!    entry's included: the product layer let the caller delete in this bucket, so it passes the gate.
//! 4. CP-021 renders `200` with the `DeleteResult` document, `Quiet` honoured.
//!
//! Each entry has its own deadline: the budget the request had left when its first entry started, counted again from
//! the entry's start, as if each key were its own `DELETE` request. One shared deadline ran out part way through a
//! large batch: on the card, a 1,000-key cleanup by warp answered its tail keys `ERR_DEADLINE_TOO_SHORT` and left those
//! objects behind (nv-stx2's t5-put run, 7 November 2026).

use nv_stx_cp_021_s3::delete::{self, DeleteArgs, DeleteEntry, KeyOutcome};
use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_errors::{ErrorCode, dep, err};
use nv_stx_kernel::authority::AuthenticatedNamespaceAuthority;
use nv_stx_locks::time::MonotonicClock;
use nv_stx_s3::adapter::{
    ParsedRequest, S3Error, S3ProtocolAdapter as _, S3Response, SuccessOutcome,
};
use nv_stx_s3::op::{S3OperationId, VerifiedRequestEvidence};
use nv_stx_s3::sigv4::{CredentialRestrictionView, EndpointBindingRef};
use nv_stx_types::id::{RequestId, RequestKind};
use tokio::io::{AsyncBufRead, AsyncWrite};

use super::authn::GrantFacts;
use super::{Pipeline, Stage, authz, create_bucket, relay};
use crate::meta::MetaHeader;
use crate::serve::respond::Entropy;

/// What one DeleteObjects carries past authentication.
pub(super) struct Batch<'r, 'p> {
    /// The parsed request.
    pub(super) p: &'r ParsedRequest<'p>,
    /// The verified request.
    pub(super) ev: &'r VerifiedRequestEvidence,
    /// The endpoint the request arrived on.
    pub(super) endpoint: &'r EndpointBindingRef,
    /// The verified grant's binding.
    pub(super) grant: GrantFacts,
    /// The verified grant's restriction.
    pub(super) restriction: Option<&'r CredentialRestrictionView>,
    /// The request's META header.
    pub(super) header: &'r MetaHeader,
    /// CP-021's head checks' result.
    pub(super) args: &'r DeleteArgs,
    /// (S4.7 folder ACL slice A) The request's trusted-time window (SEAM-06 `QualifiedNow`), each entry's Windows layer's.
    pub(super) lower_ms: u64,
    /// See `lower_ms`.
    pub(super) upper_ms: u64,
}

/// Why one entry was not deleted.
enum Failed {
    /// Its decision refused it (the bucket gate while no decision has been accepted).
    Decision(S3Error),
    /// Authorized, and no EXEC client: the not-ready 503 (the whole request while no decision has been accepted).
    NotReady,
    /// Its delete, after an accepted decision.
    Delete(S3Error),
    /// (S4.7 folder ACL slice A) The folder ACL layer denied what the product decision allowed: this entry's own
    /// `AccessDenied`, never the bucket gate's.
    Denied(S3Error),
}

/// The most DeleteObjects entries in flight at once after the first (the bucket gate's) entry: the lb's EXEC pool size
/// on the card (32 sessions), so a 1,000-key batch costs about 32 round trips' worth of time, not 1,000.
pub(super) const ENTRY_WINDOW: usize = 32;

/// The tests' count of DeleteObjects entries in flight (#1855): entered with an entry, left when it ends however.
#[cfg(test)]
struct LiveEntry<'a>(&'a std::sync::atomic::AtomicUsize);

#[cfg(test)]
impl<'a> LiveEntry<'a> {
    fn enter(probe: &'a super::Probe) -> Self {
        use std::sync::atomic::Ordering;
        let now = probe.entries_live.fetch_add(1, Ordering::SeqCst) + 1;
        probe.entries_peak.fetch_max(now, Ordering::SeqCst);
        Self(&probe.entries_live)
    }
}

#[cfg(test)]
impl Drop for LiveEntry<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One boxed unit of [`windowed`] work.
pub(super) type Unit<'f, T> = core::pin::Pin<Box<dyn core::future::Future<Output = T> + Send + 'f>>;

/// Runs `start(0)` .. `start(n - 1)` with at most `window` in flight, starting the next as one finishes; the outputs in
/// index order (each slot `Some`). Polled on the caller's task: no spawn, so the units may borrow the caller's state.
pub(super) async fn windowed<'f, T>(
    n: usize,
    window: usize,
    mut start: impl FnMut(usize) -> Unit<'f, T>,
) -> Vec<Option<T>> {
    use core::task::Poll;
    let mut out: Vec<Option<T>> = (0..n).map(|_| None).collect();
    let mut running: Vec<(usize, Unit<'f, T>)> = Vec::with_capacity(window.min(n));
    let mut next = 0;
    loop {
        while running.len() < window.max(1) && next < n {
            running.push((next, start(next)));
            next += 1;
        }
        if running.is_empty() {
            return out;
        }
        let (at, r) = core::future::poll_fn(|cx| {
            for (at, (_, f)) in running.iter_mut().enumerate() {
                if let Poll::Ready(r) = f.as_mut().poll(cx) {
                    return Poll::Ready((at, r));
                }
            }
            Poll::Pending
        })
        .await;
        let (i, _) = running.swap_remove(at);
        if let Some(slot) = out.get_mut(i) {
            *slot = Some(r);
        }
    }
}

fn internal(what: &str) -> S3Error {
    tracing::error!(what, "a DeleteObjects cannot be formed");
    S3Error::code(err::ERR_INTERNAL)
}

impl<C: MonotonicClock> Pipeline<C> {
    /// One DeleteObjects answer; `body` is the connection after the head.
    ///
    /// # Errors
    /// The whole request's refusal and its stage: the body's, the bucket gate's (403, 404), or the not-ready 503.
    pub(super) async fn delete_objects<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        b: Batch<'_, '_>,
        body: &mut R,
    ) -> Result<S3Response, (S3Error, Stage)> {
        let parse = |e| (e, Stage::Parse);
        let validator = self
            .adapter
            .body_validator(b.p, b.ev, &self.keys)
            .map_err(parse)?;
        let raw = create_bucket::read_body(b.p, b.header, validator, body)
            .await
            .map_err(parse)?;
        // SEAM-07 INV-S3-20: (§3.14) the digest is checked over the whole body before any byte of it counts
        delete::check_digest(&b.args.digest, &raw).map_err(parse)?;
        let doc = delete::parse_delete(&raw).map_err(parse)?;
        drop(raw);
        let Some(bucket) = b.p.bucket() else {
            return Err((internal("bucket"), Stage::Authz));
        };
        // SEAM-20 INV-ERR-19: each entry forwards its own budget, never the batch's remainder
        let entry_budget = b
            .header
            .deadline
            .remaining(Instant::now())
            .unwrap_or(Duration::ZERO);
        // each entry's outcome: Ok(the delete marker it created or removed, if any) or its refusal
        let mut results: Vec<Result<Option<String>, S3Error>> =
            Vec::with_capacity(doc.entries.len());
        let Some((first, rest)) = doc.entries.split_first() else {
            return Err((internal("an empty key list"), Stage::Parse));
        };
        // the bucket gate: the first entry alone. Its decision refused (or no EXEC client) answers the whole request;
        // any other outcome accepted a decision, so every later refusal is that key's own `<Error>` entry
        // boxed as the later entries are (S3.5 slice 3b-i's relay caller took it past clippy::large_futures' 16 KiB)
        match Box::pin(self.entry(&b, bucket, first, entry_budget)).await {
            Ok(marker) => results.push(Ok(marker)),
            Err(Failed::Decision(e)) => return Err((e, Stage::Authz)),
            Err(Failed::NotReady) => {
                // SEAM-07 INV-S3-22: no EXEC client is the explicit not-ready 503, never a fake success
                return Err((S3Error::code(dep::DEP_NOT_READY), Stage::Authorized));
            }
            Err(Failed::Delete(e) | Failed::Denied(e)) => results.push(Err(e)),
        }
        // nv-stx2's card run (10 November 2026): 1,000 entries one after another took ~30 s (each ~32 ms of round
        // trips); the rest run ENTRY_WINDOW at a time, each on the pool's least-loaded session, answered in document order
        results.extend(
            self.entries(&b, bucket, rest, entry_budget)
                .await
                .into_iter()
                .map(|r| match r {
                    Ok(marker) => Ok(marker),
                    Err(Failed::NotReady) => Err(S3Error::code(dep::DEP_NOT_READY)),
                    Err(Failed::Decision(e) | Failed::Delete(e) | Failed::Denied(e)) => Err(e),
                }),
        );
        let outcomes: Vec<KeyOutcome<'_>> = doc
            .entries
            .iter()
            .zip(&results)
            .map(|(entry, r)| KeyOutcome {
                key: &entry.key,
                version: entry.version.as_deref(),
                error: r.as_ref().err().map(S3Error::error),
                marker: r.as_ref().ok().and_then(Option::as_deref),
            })
            .collect();
        let failed = results.iter().filter(|r| r.is_err()).count();
        tracing::info!(
            keys = doc.entries.len(),
            failed,
            quiet = doc.quiet,
            "s3: DeleteObjects answered"
        );
        let document = delete::delete_result_document(doc.quiet, &outcomes);
        Ok(self.adapter.render_success(
            SuccessOutcome::DeleteObjects { document },
            &b.header.request_id,
        ))
    }

    /// One entry on the pool's least-loaded session, or its key's holder on a multi-target pool (D9-4c: its capability
    /// is minted under its key for that session; E4b).
    /// A key DELETE never reads the body, so the entry gets an empty one of its own.
    async fn entry(
        &self,
        b: &Batch<'_, '_>,
        bucket: &[u8],
        entry: &DeleteEntry,
        budget: Duration,
    ) -> Result<Option<String>, Failed> {
        let mut none = tokio::io::join(tokio::io::empty(), tokio::io::sink());
        self.delete_entry(b, bucket, entry, self.exec.as_ref(), budget, &mut none)
            .await
    }

    /// `entries`, at most [`ENTRY_WINDOW`] in flight; the results in `entries`' order.
    async fn entries(
        &self,
        b: &Batch<'_, '_>,
        bucket: &[u8],
        entries: &[DeleteEntry],
        budget: Duration,
    ) -> Vec<Result<Option<String>, Failed>> {
        windowed(entries.len(), ENTRY_WINDOW, |i| match entries.get(i) {
            Some(entry) => Box::pin(self.entry(b, bucket, entry, budget)),
            None => Box::pin(async { Err(Failed::Delete(internal("an entry"))) }),
        })
        .await
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(Failed::Delete(internal("an entry's result")))))
        .collect()
    }

    /// One entry: its decision, its authority, and the relay's DELETE (of the key, or with a `VersionId` of that
    /// version, S4.6), under the entry's own `RequestId`. `Ok` carries the delete marker's version ID when the DELETE
    /// created or removed one (its answer's `x-amz-delete-marker: true` and `x-amz-version-id`).
    async fn delete_entry<R: AsyncBufRead + AsyncWrite + Unpin>(
        &self,
        b: &Batch<'_, '_>,
        bucket: &[u8],
        entry: &DeleteEntry,
        pool: Option<&super::exec::ExecPool>,
        budget: Duration,
        body: &mut R,
    ) -> Result<Option<String>, Failed> {
        let key = entry.key.as_slice();
        #[cfg(test)]
        let _live = LiveEntry::enter(&self.probe);
        // SEAM-02 INV-DM-24: kernel-minted and random; an entropy failure is an error, never a substitute
        let request_id: RequestId =
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, RequestKind>(&mut Entropy::new())
                .map_err(|_| Failed::Decision(internal("an entry's request id")))?;
        let header = MetaHeader {
            request_id,
            deadline: Deadline::after(Instant::now(), budget),
            ..b.header.clone()
        };
        tracing::debug!(entry = %request_id.to_text(), "s3: a DeleteObjects entry");
        // SEAM-07 INV-S3-15: authorization per object: the entry's own decision, read at its key's policy stripe.
        // nv-stx2's card profile (10 November 2026: two serial reads per key, 41.6 ms): the entries share the PutObject
        // bucket hint, so the first entry's read #1 names the bucket and every later entry makes one read, of exactly
        // read #2's keys at its own stripe; the hint decides nothing (authz::read_policy_state_hinted)
        let refused = |code: ErrorCode| Failed::Decision(S3Error::code(code));
        // (S4.7 task 3) the answer lives only until the decision, so no field it grows by (task 3's field 12) is held
        // across the relay below, where the entry's future sits at the `large_futures` bound; (S4.7 folder ACL slice A)
        // likewise the entry's folder ask, boxed so the future holds a pointer to it
        let decided = {
            // the entry's candidate folder chain and the version it names (an entry with a VersionId CP-021 refuses
            // leaves the owner unknown; normalize_entry refuses it after the decision)
            let (ask, too_long) = authz::folder_ask_of(
                key,
                delete::entry_version(entry.version.as_deref()).map(authz::FolderAsk::version_of),
            );
            let ask = Box::new(ask);
            let parts = authz::DecideParts {
                endpoint: b.endpoint,
                cluster: self.cluster,
                op: S3OperationId::DeleteObject,
                key: Some(key),
                evidence: b.ev,
                grant: b.grant,
                restriction: b.restriction,
                // S4.6: an entry naming a version removes it permanently, so it is decided as `DELETE ?versionId=` is:
                // `s3:DeleteObjectVersion` (authz::action_for), never as a key DELETE
                version_selected: entry.version.is_some(),
                // S4.6 (SEAM-06 §3.14.2): the request's bypass header, read by CP-021, asks for the GOVERNANCE bypass on
                // each entry naming a version, decided per entry as `DELETE ?versionId=` is
                bypass_requested: entry.version.is_some()
                    && nv_stx_cp_021_s3::retention::bypass_governance(b.p),
                // (S4.7 folder ACL slice A) the entry's Windows layer, as `DELETE /{bucket}/{key}`'s
                windows: Some(authz::WindowsInputs {
                    ask: &ask,
                    too_long,
                    lower_ms: b.lower_ms,
                    upper_ms: b.upper_ms,
                    access: authz::WindowsAccess::Delete,
                }),
            };
            let answer = authz::read_policy_state_hinted(
                &self.bucket_hints,
                &self.meta,
                &header,
                b.ev,
                bucket,
                Some(key),
                &ask,
            )
            .await
            .map_err(refused)?;
            authz::decide_marked(&parts, &answer).map_err(|r| {
                if r.windows {
                    // SEAM-07 INV-S3-03: the entry's AccessDenied, exactly as the product deny's renders
                    Failed::Denied(S3Error::code(r.code))
                } else {
                    refused(r.code)
                }
            })?
        };
        #[cfg(test)]
        self.probe
            .accepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(
                decided
                    .accepted
                    .guards()
                    .pairs()
                    .map(|(k, g)| (k.clone(), g.get()))
                    .collect(),
            );
        let authority = AuthenticatedNamespaceAuthority::from_s3(&decided.input, &decided.accepted)
            .map_err(|r| match authz::authority_code(r) {
                c if c == dep::DEP_NOT_READY => Failed::NotReady,
                c => refused(c),
            })?;
        #[cfg(test)]
        self.probe
            .authorities
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // after the decision, as a key DELETE normalizes after it (a key the parser accepted is always a SEAM-02 key; the
        // bucket answered the decision, so its name is valid)
        let normalized =
            delete::normalize_entry(b.p, b.ev, key, entry.version.as_deref(), request_id)
                .map_err(Failed::Delete)?;
        let Some(pool) = pool else {
            return Err(Failed::NotReady);
        };
        let r = relay::Relay {
            p: b.p,
            ev: b.ev,
            decided: &decided,
            authority: &authority,
            header: &header,
            key: None,
            close: false,
            before_accepted: None,
            resolved: None,
            // a DELETE reads nothing, so no derived version's sources are decided (S3.5 slice 3b-i)
            caller: None,
        };
        // E4b: the entry's session (its key's holder on a multi-target pool), picked after its decision
        let (exec, plan) = self
            .route(pool, &r, S3OperationId::DeleteObject, key)
            .await
            .map_err(Failed::Delete)?;
        let r = relay::Relay {
            resolved: plan.as_ref(),
            ..r
        };
        // the same path as `DELETE /{bucket}/{key}`: an absent key, a current delete marker and a key removed between
        // the resolution and the commit are all deleted (§3.14: idempotent); with a VersionId, the same path as
        // `DELETE ?versionId=` (S4.6 slice 3c: resolved first, a version CP-019 does not find is NoSuchVersion)
        let relayed = self
            .relay_normalized(&exec, r, normalized, key, body)
            .await
            .map_err(Failed::Delete)?;
        Ok(match relayed {
            relay::Relayed::Response(resp)
                if resp.header("x-amz-delete-marker") == Some("true") =>
            {
                resp.header("x-amz-version-id").map(str::to_owned)
            }
            _ => None,
        })
    }
}
