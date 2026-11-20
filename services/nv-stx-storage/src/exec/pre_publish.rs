//! `object.pre-publish` at W5 on a PutObject (WP-D2-02 slice 2; SEAM-16 §3.9 0x0006, §3.10.4, §3.14.1).
//!
//! On a bed built with `dev-gate` whose `[dev_gate]` sets `pre_publish = true`, every PutObject's exact candidate is
//! put to the development gate after its body is staged and its permit verified, and before the commit transaction
//! opens (INV-EXT-17). It is a required gate under the `deny` policy (§3.10.4): nothing is published unless it answers
//! with a proposal that this module's recheck accepts. Every other build runs no pre-publish gate (INV-EXT-38).
//!
//! The answer is a proposal, never a grant (INV-EXT-26). [`recheck`] holds it to the SDK's bounds again, refuses a name
//! the request already carries in the binding's namespace (no last-writer-wins, §3.10 merge rule), prefixes every name
//! with the binding's `x-nvstx-plugin-<binding>-` and holds the merged set to the stored-metadata bound (SEAM-07
//! INV-S3-36, SEAM-03 R3: names plus values at most 2 KiB, the prefix included). The outcome codes are SEAM-16 §6.1's
//! for a required gate: DENY `EXT_HOOK_DENIED`, INDETERMINATE `EXT_HOOK_INDETERMINATE`, an author error or a refused
//! proposal `EXT_HOOK_ERROR`, a missed deadline `EXT_HOOK_TIMEOUT`, a lost worker `EXT_WORKER_CRASHED`, and a missing or
//! failed provider `EXT_PROVIDER_*`.
//!
//! [DESIGN] interim: the bed's development gate stands in for one binding, labelled [`BINDING_LABEL`], until binding
//! records exist, and the candidate's bucket is its ID text (the name does not reach W5 yet). A whole PUT's answers mint
//! receipts (WP-D2-03 task 1, [`super::receipts`]).

use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::{ErrorCode, NvStxError, ext};
use nv_stx_extension_api::dispatch::{CandidateView, HookDispatcher, PrePublishOutcome};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::HookId;
use nv_stx_kernel::publication::release::ReleaseDecision;
use nv_stx_object_io::pipeline::engine::{PutMetadata, PutRequest};
use nv_stx_object_io::pipeline::publication::{GateFacts, PublishGate, ReleaseRecord};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::processing::ReleaseState;

use super::receipts::{PriorGate, check_required_receipts, prior_receipts};

/// SEAM-16 §3.9's default `object.pre-publish` deadline.
pub(crate) const PRE_PUBLISH_DEADLINE: Duration = Duration::from_secs(2);

/// The label of the bed's one development binding, in the proposal prefix.
pub(crate) const BINDING_LABEL: &str = "dev";

/// Every proposed name is stored behind this prefix (SEAM-16 §3.10: `x-nvstx-plugin-<binding>-*`).
pub(crate) const PROPOSAL_PREFIX: &str = "x-nvstx-plugin-dev-";

/// At most this many proposed entries (the SDK's bound, checked again here).
pub(crate) const MAX_PROPOSED_ENTRIES: usize = 16;
/// A proposed name suffix is 1 to this many bytes.
pub(crate) const MAX_PROPOSED_NAME_BYTES: usize = 64;
/// A proposed value is at most this many bytes.
pub(crate) const MAX_PROPOSED_VALUE_BYTES: usize = 256;

/// A configured gate (`object.pre-publish`, and `get.admit` since WP-D2-03): the dispatcher and the release digest its
/// `HELLO` pins (for the `ext.hook` span).
#[derive(Clone)]
pub(crate) struct PrePublishGate {
    pub(crate) gate: Arc<dyn HookDispatcher>,
    pub(crate) package: [u8; 32],
    /// WP-D2-03 task 5: the bed declares this gate optional (`skip-on-timeout`); `false` is required (`deny`).
    pub(crate) optional: bool,
    /// WP-D2-03 task 1: the receipts of this gate's answers on whole PUTs and Completes (object.pre-publish only); `None` mints
    /// none.
    pub(crate) receipts: Option<Arc<super::receipts::ReceiptBook>>,
}

impl core::fmt::Debug for PrePublishGate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrePublishGate").finish_non_exhaustive()
    }
}

/// The candidate a pre-publish gate is shown: a PutObject's, or a CompleteMultipartUpload's assembly (WP-D2-02).
pub(crate) struct Candidate<'a> {
    pub(crate) bucket: BucketId,
    pub(crate) key: &'a ObjectKey,
    pub(crate) len: u64,
    /// The request's own metadata (a Complete's is empty: the upload keeps no requested headers yet).
    pub(crate) metadata: &'a PutMetadata,
}

impl<'a> Candidate<'a> {
    /// A PutObject's candidate.
    pub(crate) fn put(req: &'a PutRequest) -> Self {
        Self {
            bucket: req.bucket,
            key: &req.key,
            len: req.len,
            metadata: &req.metadata,
        }
    }
}

/// Runs `object.pre-publish` on `c` under `ctx`: `Ok` is the metadata the version stores (the request's own plus the
/// accepted proposal), `Err` the refusal's status and registered code. The call is the Dispatch's `ext.hook` span
/// (SEAM-18 §3.14), as `put.admit`'s is.
///
/// WP-D2-03 task 1: `content` is the candidate generation and the digest its receipt binds: a whole PUT's logical-byte
/// SHA-256, or a Complete's ordered-parts digest (task 3 (b), `CompleteCandidate::parts_digest`).
/// With both it and the gate's receipt book, each answer mints a receipt, and an allowing receipt that satisfies the
/// whole §3.16.1 predicate answers in place of the gate (span outcome `reused`), when the bed turns reuse on.
///
/// S3.5: the product calls [`run_released`] on every path (a PUT's and a Complete's release row records the decision);
/// this metadata-only form remains for the tests that check the answer alone.
#[cfg(test)]
pub(crate) fn run(
    g: &PrePublishGate,
    ctx: &RequestContext,
    c: &Candidate<'_>,
    content: Option<(InternalGenerationId, [u8; 32])>,
) -> Result<PutMetadata, (RpcStatus, ErrorCode)> {
    run_released(g, ctx, c, content, &[]).map(|(md, _)| md)
}

/// S3.3 (WP-D2-03): the release row's record of the kernel's decision `d`.
fn record(d: &ReleaseDecision) -> ReleaseRecord {
    ReleaseRecord {
        state: d.state,
        receipts: d.refs.clone(),
        binding_set_generation: d.binding_set_generation(),
    }
}

/// S3.3 G6 (SEAM-05 §3.13, SEAM-16 INV-EXT-18): the release decision of a whole PUT whose plan runs required earlier
/// gates (`put.admit`, `put.inspect`, [`PriorGate`]) and no `object.pre-publish` gate. `Ok(None)` with no prior gate
/// (nothing is required: the ungated row); else the decision that released the candidate on every prior gate's receipt
/// for it, for its version release row, or the refusal of one that did not. A prior gate with no content to bind (no
/// whole digest) refuses.
///
/// # Errors
/// The unreleased decision's refusal ([`unreleased`]), or `ERR_INTERNAL` with no content.
pub(crate) fn release_prior(
    ctx: &RequestContext,
    c: &Candidate<'_>,
    content: Option<(InternalGenerationId, [u8; 32])>,
    prior: &[PriorGate],
) -> Result<Option<ReleaseRecord>, (RpcStatus, ErrorCode)> {
    let Some(first) = prior.first() else {
        return Ok(None);
    };
    let Some((candidate, digest)) = content else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    let earlier = prior_receipts(prior, ctx, c, candidate, digest);
    let d = check_required_receipts(
        first.book.set_generation(),
        earlier.gates,
        candidate,
        &earlier.receipts,
        first.book.now_ms(),
        false,
    );
    match unreleased(d.state) {
        Some(refusal) => Err(refusal),
        None => Ok(Some(record(&d))),
    }
}

/// [`run`], and the kernel's release decision that released the candidate, for its version release row (S3.3). `None`
/// when no decision was taken: no receipt book or no content (the ungated row), or an optional gate skipped.
///
/// S3.3 G6: `prior` are the request's earlier required gates ([`PriorGate`]); the decision needs each one's receipt for
/// this candidate as well as this gate's. With a prior gate and no decision possible (no book or no content) the
/// candidate is refused, never published past a required gate.
pub(crate) fn run_released(
    g: &PrePublishGate,
    ctx: &RequestContext,
    c: &Candidate<'_>,
    content: Option<(InternalGenerationId, [u8; 32])>,
    prior: &[PriorGate],
) -> Result<(PutMetadata, Option<ReleaseRecord>), (RpcStatus, ErrorCode)> {
    let timer = super::spans::Timer::start();
    let facts = match (
        &g.receipts,
        content,
        HookId::from_name("object.pre-publish"),
    ) {
        (Some(book), Some((candidate, digest)), Some(hook)) => Some((
            book,
            book.facts(ctx, c, candidate, digest, hook),
            prior_receipts(prior, ctx, c, candidate, digest),
        )),
        _ => None,
    };
    // SEAM-16 INV-EXT-18: a required earlier gate is never dropped because no decision can be taken here
    if facts.is_none() && !prior.is_empty() {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    }
    // a reused receipt still passes the kernel's release decision, at this candidate and now (task 2)
    if let Some((book, f, earlier)) = &facts
        && let Some((receipt, md)) = book.reuse(f)
        && let Some(d) = Some(book.release(f, Some(&receipt), true, earlier))
            .filter(|d| d.state == ReleaseState::Released)
    {
        timer.end_hook(
            super::spans::HookSpan {
                hook: "object.pre-publish",
                package: g.package,
                mode: "sync",
                outcome: "reused",
                binding_generation: None,
                // S3.7 task 1: the reused receipt, and the decision that released the candidate on it
                receipt: Some("reused"),
                release: Some(release_name(d.state)),
            },
            true,
        );
        tracing::info!(
            receipt = %receipt.receipt,
            "exec: object.pre-publish satisfied by a reused receipt; the gate was not asked"
        );
        // S3.3: the release row records the decision that released the candidate
        return Ok((md, Some(record(&d))));
    }
    let mut out = answer(&*g.gate, ctx, c);
    let mut released = None;
    // S3.7 (WP-D2-07 task 1): the receipt and release steps this call took, for its `ext.hook` line
    let (mut minted, mut decision) = (None, None);
    if let Some((book, f, earlier)) = &facts {
        let receipt = book.record(f, &out.clone().map_err(|(_, code)| code));
        minted = receipt.as_ref().map(|_| "minted");
        // WP-D2-03 task 2 (SEAM-16 INV-EXT-18, SEAM-20 INV-ERR-30): an accepted answer publishes only when the kernel
        // releases the candidate on its receipt; a missing or not-clean required receipt refuses, never a pass
        if out.is_ok() {
            let d = book.release(f, receipt.as_ref(), false, earlier);
            decision = Some(release_name(d.state));
            match unreleased(d.state) {
                Some(refusal) => out = Err(refusal),
                // S3.3: the release row records the decision that released the candidate
                None => released = Some(record(&d)),
            }
        }
    }
    let skipped = super::put_admit::skips(g.optional, &out);
    let outcome = match &out {
        _ if skipped => "skipped",
        Ok(_) => "publish",
        Err((_, c)) => nv_stx_errors::registry::lookup(*c).map_or("ERR_INTERNAL", |e| e.name()),
    };
    timer.end_hook(
        super::spans::HookSpan {
            hook: "object.pre-publish",
            package: g.package,
            mode: "sync",
            outcome,
            binding_generation: None,
            receipt: minted,
            release: decision,
        },
        out.is_ok(),
    );
    if skipped {
        // skip-on-timeout: the request's own metadata, exactly as with no gate bound
        super::put_admit::skipped_warn("object.pre-publish", &out);
        return Ok((c.metadata.clone(), None));
    }
    out.map(|md| (md, released))
}

fn answer(
    gate: &dyn HookDispatcher,
    ctx: &RequestContext,
    c: &Candidate<'_>,
) -> Result<PutMetadata, (RpcStatus, ErrorCode)> {
    let Some(hook) = HookId::from_name("object.pre-publish") else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    let bucket = c.bucket.to_text();
    let md: Vec<(&[u8], &[u8])> = c
        .metadata
        .user_metadata
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    let view = CandidateView {
        bucket: bucket.as_bytes(),
        key: c.key.as_bytes(),
        size: c.len,
        content_type: &c.metadata.content_type,
        user_metadata: &md,
    };
    decide(
        gate.pre_publish(ctx, hook, view, PRE_PUBLISH_DEADLINE),
        c.metadata,
    )
}

/// WP-D2-03 task 4 (SEAM-16 INV-EXT-26 kernel recheck, INV-EXT-16; SEAM-05 INV-IO-05, G2/G5 in their bed form): the
/// recheck of an accepted `object.pre-publish` answer inside the publication. The answer, and the receipt the release
/// decision released, were given under the admission's bucket `pipeline` generation and namespace `policy`
/// generation. Each attempt compares them with its own reads at its start timestamp (the BucketRecord and NsPolicy
/// stripe 0, both read inside the transaction), runs no plugin and does bounded CPU work only. A changed or missing
/// generation refuses the publication with `IO_PUBLISH_CONFLICT` and nothing written: the candidate must be gated again
/// under the new generations, and the old answer is never a grant (INV-EXT-16). `inner` is the publication's other
/// gate (the D36 permit-view fold), run after this one.
pub(crate) struct ProposalGate<'a> {
    pub(crate) pipeline: u64,
    pub(crate) policy: u64,
    pub(crate) inner: Option<&'a dyn PublishGate>,
}

impl core::fmt::Debug for ProposalGate<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProposalGate")
            .field("pipeline", &self.pipeline)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl PublishGate for ProposalGate<'_> {
    fn admit(&self, facts: &GateFacts<'_>) -> Result<(), NvStxError> {
        let pipeline = facts.bucket.map(|b| b.pipeline_generation);
        let policy = facts.policy_stripe0.map(|s| s.policy_generation);
        if pipeline != Some(self.pipeline) || policy != Some(self.policy) {
            tracing::warn!(
                answered_pipeline = self.pipeline,
                answered_policy = self.policy,
                current_pipeline = pipeline,
                current_policy = policy,
                "exec: object.pre-publish answer refused at the commit: its guard generations changed"
            );
            return Err(NvStxError::builder(nv_stx_errors::io::IO_PUBLISH_CONFLICT).build());
        }
        self.inner.map_or(Ok(()), |g| g.admit(facts))
    }
}

/// WP-D2-03 task 4 (Q3): the [`ProposalGate`] for an answer given under `ctx`'s admission, at its bucket's pipeline
/// generation and its policy generation. An admission that names no bucket has no generation to recheck, so it is
/// refused rather than published unchecked (fail closed).
pub(crate) fn proposal_gate<'a>(
    ctx: &RequestContext,
    inner: Option<&'a dyn PublishGate>,
) -> Result<ProposalGate<'a>, NvStxError> {
    let Some(b) = ctx.bucket() else {
        tracing::warn!(
            "exec: object.pre-publish answer names no bucket generation to recheck; refused"
        );
        return Err(NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build());
    };
    Ok(ProposalGate {
        pipeline: b.pipeline_generation.get(),
        policy: ctx.policy_generation().get(),
        inner,
    })
}

/// The span name of a kernel release decision (S3.7, WP-D2-07 task 1: an `object.pre-publish` line's `release`).
pub(crate) const fn release_name(state: ReleaseState) -> &'static str {
    match state {
        ReleaseState::Released => "released",
        ReleaseState::Pending => "pending",
        ReleaseState::Denied => "denied",
        ReleaseState::Indeterminate => "indeterminate",
        ReleaseState::Error => "error",
        ReleaseState::Expired => "expired",
    }
}

/// The refusal for a release state other than `Released` (SEAM-16 §3.16.3). A denial or an indeterminate answer keeps
/// its SEAM-16 §6.1 code. Every other state (a required receipt missing, expired, or recording an error) is an
/// internal fault, never one of the codes an optional gate skips, so no release refusal is ever skipped (task 2 review
/// M3, fail closed). SEAM-05's `IO_VALIDATION_*` stay held until the release row is persisted.
pub(crate) fn unreleased(state: ReleaseState) -> Option<(RpcStatus, ErrorCode)> {
    match state {
        ReleaseState::Released => None,
        ReleaseState::Denied => Some((RpcStatus::Failed, ext::EXT_HOOK_DENIED)),
        ReleaseState::Indeterminate => Some((RpcStatus::Failed, ext::EXT_HOOK_INDETERMINATE)),
        ReleaseState::Error | ReleaseState::Pending | ReleaseState::Expired => {
            Some((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL))
        }
    }
}

/// The publication's metadata for a gate answer, or the refusal (SEAM-16 §3.10.4 `deny` policy; INV-EXT-18).
pub(crate) fn decide(
    answer: Result<PrePublishOutcome, ExtError>,
    request: &PutMetadata,
) -> Result<PutMetadata, (RpcStatus, ErrorCode)> {
    let refuse = |c: ErrorCode| Err((RpcStatus::Failed, c));
    match answer {
        Ok(PrePublishOutcome::Publish { metadata }) => match recheck(request, &metadata) {
            Ok(md) => Ok(md),
            Err(why) => {
                // the reason only: never a name or a value (they are the tenant's and the plugin's)
                tracing::warn!(
                    why,
                    "exec: object.pre-publish proposal refused by the recheck"
                );
                refuse(ext::EXT_HOOK_ERROR)
            }
        },
        Ok(PrePublishOutcome::Deny { .. }) => refuse(ext::EXT_HOOK_DENIED),
        Ok(PrePublishOutcome::Indeterminate { .. }) => refuse(ext::EXT_HOOK_INDETERMINATE),
        Err(ExtError::HookError) => refuse(ext::EXT_HOOK_ERROR),
        // a missed deadline, a lost worker, a missing or failed provider: each keeps its registered cause
        Err(e) => refuse(super::put_admit::gate_failure(e)),
    }
}

/// SEAM-16 INV-EXT-26 (the kernel recheck of a `metadata.propose` proposal): the request's metadata plus the
/// prefixed proposal, in ascending name order, or why the proposal is refused.
pub(crate) fn recheck(
    request: &PutMetadata,
    proposal: &[(Vec<u8>, Vec<u8>)],
) -> Result<PutMetadata, &'static str> {
    if proposal.len() > MAX_PROPOSED_ENTRIES {
        return Err("more than 16 proposed entries");
    }
    // the binding's namespace is the plugin's alone: a request that already writes into it cannot be annotated
    // without one side overwriting the other
    if request
        .user_metadata
        .iter()
        .any(|(n, _)| n.starts_with(PROPOSAL_PREFIX.as_bytes()))
    {
        return Err("the request already carries metadata in the binding's namespace");
    }
    let mut merged = request.user_metadata.clone();
    for (name, value) in proposal {
        if !valid_name(name) {
            return Err(
                "a proposed name is not 1-64 bytes of [a-z0-9][a-z0-9-]* outside x-amz- and x-nvstx-",
            );
        }
        if !valid_value(value) {
            return Err(
                "a proposed value is not 0-256 printable ASCII bytes without an edge space",
            );
        }
        let full = [PROPOSAL_PREFIX.as_bytes(), name.as_slice()].concat();
        if merged.iter().any(|(n, _)| *n == full) {
            return Err("a proposed name is proposed twice");
        }
        merged.push((full, value.clone()));
    }
    merged.sort_by(|a, b| a.0.cmp(&b.0));
    let total: usize = merged.iter().map(|(n, v)| n.len() + v.len()).sum();
    if total > nv_stx_metadata::lb_adapter::USER_METADATA_MAX {
        return Err("the merged user metadata is above 2 KiB, the binding prefix included");
    }
    Ok(PutMetadata {
        content_type: request.content_type.clone(),
        user_metadata: merged,
        tags: request.tags.clone(),
    })
}

fn valid_name(name: &[u8]) -> bool {
    let alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=MAX_PROPOSED_NAME_BYTES).contains(&name.len())
        && name.first().is_some_and(alnum)
        && name.iter().all(|c| alnum(c) || *c == b'-')
        && !name.starts_with(b"x-amz-")
        && !name.starts_with(b"x-nvstx-")
}

/// Printable ASCII, and no space at either end: an HTTP header round trip trims edge spaces, so such a value would
/// not read back as written.
fn valid_value(value: &[u8]) -> bool {
    value.len() <= MAX_PROPOSED_VALUE_BYTES
        && value.iter().all(|b| (0x20..=0x7E).contains(b))
        && value.first() != Some(&b' ')
        && value.last() != Some(&b' ')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)] // a test module; SEAM-01 §3.11 allows these in tests
    use super::*;
    use nv_stx_extension_api::hooks::BoundedReason;

    fn request(md: &[(&str, &str)]) -> PutMetadata {
        PutMetadata {
            content_type: b"text/csv".to_vec(),
            user_metadata: md
                .iter()
                .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect(),
            tags: Vec::new(),
        }
    }

    fn proposal(p: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        p.iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    fn publish(p: &[(&str, &str)]) -> Result<PrePublishOutcome, ExtError> {
        Ok(PrePublishOutcome::Publish {
            metadata: proposal(p),
        })
    }

    #[test]
    fn an_accepted_proposal_is_prefixed_and_merged_in_name_order() {
        let md = decide(
            publish(&[("schema-version", "3"), ("checked", "yes")]),
            &request(&[("dataset-id", "ds-42"), ("zeta", "z")]),
        )
        .unwrap();
        let names: Vec<_> = md
            .user_metadata
            .iter()
            .map(|(n, v)| {
                (
                    String::from_utf8_lossy(n).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("dataset-id".to_owned(), "ds-42".to_owned()),
                ("x-nvstx-plugin-dev-checked".to_owned(), "yes".to_owned()),
                (
                    "x-nvstx-plugin-dev-schema-version".to_owned(),
                    "3".to_owned()
                ),
                ("zeta".to_owned(), "z".to_owned()),
            ]
        );
        assert_eq!(md.content_type, b"text/csv");
        // an empty proposal publishes the request's metadata unchanged
        let req = request(&[("dataset-id", "ds-42")]);
        assert_eq!(decide(publish(&[]), &req), Ok(req));
    }

    #[test]
    fn every_non_publish_answer_refuses_with_its_seam_16_code() {
        let req = request(&[]);
        let r = BoundedReason::new("r");
        let cases: [(Result<PrePublishOutcome, ExtError>, ErrorCode); 7] = [
            (
                Ok(PrePublishOutcome::Deny { reason: r.clone() }),
                ext::EXT_HOOK_DENIED,
            ),
            (
                Ok(PrePublishOutcome::Indeterminate { reason: r }),
                ext::EXT_HOOK_INDETERMINATE,
            ),
            (Err(ExtError::HookError), ext::EXT_HOOK_ERROR),
            (Err(ExtError::HookTimeout), ext::EXT_HOOK_TIMEOUT),
            (Err(ExtError::WorkerCrashed), ext::EXT_WORKER_CRASHED),
            (Err(ExtError::ProviderMissing), ext::EXT_PROVIDER_MISSING),
            (
                Err(ExtError::ProviderUnavailable),
                ext::EXT_PROVIDER_UNAVAILABLE,
            ),
        ];
        for (answer, want) in cases {
            assert_eq!(decide(answer, &req), Err((RpcStatus::Failed, want)));
        }
        // no ExtError at all is ever a publish
        for e in ExtError::ALL {
            assert!(decide(Err(e), &req).is_err(), "{e:?}");
        }
    }

    #[test]
    fn the_recheck_refuses_what_the_sdk_refuses_and_what_only_the_host_can_see() {
        let req = request(&[]);
        let refused: [Vec<(Vec<u8>, Vec<u8>)>; 9] = [
            proposal(&[("Upper", "v")]),
            proposal(&[("x-amz-meta-k", "v")]),
            proposal(&[("x-nvstx-plugin-dev-k", "v")]),
            proposal(&[("k", "a\r\nx-amz-acl: public")]),
            proposal(&[("k", " lead")]),
            proposal(&[("k", "trail ")]),
            proposal(&[("k", "1"), ("k", "2")]),
            (0..=MAX_PROPOSED_ENTRIES)
                .map(|i| (format!("k{i}").into_bytes(), b"v".to_vec()))
                .collect(),
            vec![(b"k".to_vec(), vec![b'v'; MAX_PROPOSED_VALUE_BYTES + 1])],
        ];
        for p in refused {
            assert_eq!(
                decide(
                    Ok(PrePublishOutcome::Publish {
                        metadata: p.clone()
                    }),
                    &req
                ),
                Err((RpcStatus::Failed, ext::EXT_HOOK_ERROR)),
                "{p:?}"
            );
        }
        // the review's L1: within the SDK's 2,048 B of suffixes and values, but above it once prefixed and merged
        // with the request's own metadata
        let at_sdk_cap: Vec<_> = (0..MAX_PROPOSED_ENTRIES)
            .map(|i| (format!("k{i:02}").into_bytes(), vec![b'v'; 125]))
            .collect();
        assert_eq!(
            recheck(&req, &at_sdk_cap),
            Err("the merged user metadata is above 2 KiB, the binding prefix included")
        );
        // the request's metadata counts too: a small proposal on a request near the bound is refused
        let near = PutMetadata {
            content_type: Vec::new(),
            user_metadata: vec![(b"big".to_vec(), vec![b'v'; 2_030])],
            tags: Vec::new(),
        };
        assert!(recheck(&near, &proposal(&[("k", "v")])).is_err());
        assert!(recheck(&near, &[]).is_ok());
        // a request that already writes into the binding's namespace cannot be annotated
        let forged = request(&[("x-nvstx-plugin-dev-checked", "yes")]);
        assert!(recheck(&forged, &[]).is_err());
        // the edges pass: a 64-byte name, an empty value, inner spaces
        assert!(recheck(&req, &proposal(&[(&"k".repeat(64), ""), ("n", "a b")])).is_ok());
    }
}
