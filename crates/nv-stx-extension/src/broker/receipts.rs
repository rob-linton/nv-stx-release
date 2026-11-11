//! Receipt minting (SEAM-16 §3.16.1, §3.12.5; WP-D2-03 task 1, M1).
//!
//! The worker never creates a receipt. The broker turns a gate's answer into a [`ProcessingReceipt`] from three
//! sources, each owning its own fields:
//! - [`SessionAuthorship`] comes from the admitted session the answer arrived on: the broker instance, the worker,
//!   the binding and its generation, the admitted release and the configuration digest;
//! - [`CandidateFacts`] come from the host: namespace, bucket, the exact candidate, its digests and length, the hook,
//!   and the binding-set and policy generations;
//! - [`GateReport`] is all the worker supplies: verdict, inspected bytes, formats and engine versions.
//!
//! [`reuse_query`] builds the §3.16.1 predicate's query from the same sources, so a caller passes every field.

use nv_stx_extension_api::hooks::HookId;
use nv_stx_extension_api::receipts::{
    Coverage, EngineVersion, MAX_ENGINES, ProcessingReceipt, ReuseQuery, Verdict,
};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::{BindingGeneration, BindingSetGeneration, PolicyGeneration};
use nv_stx_types::id::{
    BindingId, BucketId, InternalGenerationId, NamespaceId, ReceiptId, WorkerInstanceId,
};
use nv_stx_types::topology::ServiceInstanceRef;

/// Authorship, read from the admitted session, never from the worker's reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionAuthorship {
    /// The broker instance minting the receipt.
    pub issued_by: ServiceInstanceRef,
    /// The supervised worker that answered; `None` for a provider-channel answer.
    pub worker: Option<WorkerInstanceId>,
    /// The binding that ran the gate.
    pub binding: BindingId,
    /// That binding's generation.
    pub binding_generation: BindingGeneration,
    /// The release the session admitted (HELLO).
    pub release_digest: ArtifactDigest,
    /// Digest of the binding's configuration.
    pub config_digest: [u8; 32],
}

/// The candidate, as the host knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CandidateFacts {
    /// Its namespace.
    pub namespace: NamespaceId,
    /// Its bucket.
    pub bucket: BucketId,
    /// The exact candidate.
    pub candidate: InternalGenerationId,
    /// SHA-256 of its logical bytes.
    pub content_digest: [u8; 32],
    /// Digest of the metadata relevant to the gate.
    pub metadata_digest: [u8; 32],
    /// Its logical length.
    pub total_bytes: u64,
    /// The hook asked.
    pub hook: HookId,
    /// The bucket's binding-set generation.
    pub binding_set_generation: BindingSetGeneration,
    /// The namespace policy generation of the request.
    pub policy_generation: PolicyGeneration,
}

/// What the worker answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateReport {
    /// The verdict.
    pub verdict: Verdict,
    /// Logical bytes inspected.
    pub inspected_bytes: u64,
    /// Author-declared formats.
    pub formats: Vec<String>,
    /// Engine versions.
    pub engines: Vec<EngineVersion>,
}

/// A report the broker refuses to turn into a receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintRefusal {
    /// More than [`MAX_ENGINES`] engine entries.
    TooManyEngines,
    /// More bytes inspected than the candidate has.
    CoverageBeyondCandidate,
}

/// The lifetime a receipt gets when its host names none (XO HIGH, fail closed: every receipt expires, like a lease):
/// 5 minutes, an interim value until binding policy declares one (§3.16.1 `expires_at_ms`).
pub const DEFAULT_RECEIPT_TTL_MS: u64 = 300_000;

/// Mints receipt `receipt` at `now_ms`, expiring `ttl_ms` later. Every minted receipt carries an expiry.
///
/// # Errors
/// [`MintRefusal`] for a report that cannot describe this candidate.
pub fn mint(
    receipt: ReceiptId,
    a: &SessionAuthorship,
    c: &CandidateFacts,
    r: GateReport,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<ProcessingReceipt, MintRefusal> {
    if r.engines.len() > MAX_ENGINES {
        return Err(MintRefusal::TooManyEngines);
    }
    if r.inspected_bytes > c.total_bytes {
        return Err(MintRefusal::CoverageBeyondCandidate);
    }
    // §3.16.2: clean needs the required coverage; a hook that may read no bytes requires none
    let covered =
        !c.hook.descriptor().byte_access.may_read_bytes() || r.inspected_bytes == c.total_bytes;
    Ok(ProcessingReceipt {
        receipt,
        namespace: c.namespace,
        bucket: c.bucket,
        candidate: c.candidate,
        content_digest: c.content_digest,
        metadata_digest: c.metadata_digest,
        binding: a.binding,
        binding_generation: a.binding_generation,
        hook: c.hook,
        binding_set_generation: c.binding_set_generation,
        release_digest: a.release_digest,
        config_digest: a.config_digest,
        engines: r.engines,
        coverage: Coverage {
            inspected_bytes: r.inspected_bytes,
            total_bytes: c.total_bytes,
            formats: r.formats,
        },
        verdict: r.verdict,
        evidence: r.verdict.evidence(covered),
        policy_generation: c.policy_generation,
        issued_by: a.issued_by,
        worker: a.worker,
        issued_at_ms: now_ms,
        expires_at_ms: Some(now_ms.saturating_add(ttl_ms)),
    })
}

/// The §3.16.1 query for candidate `c` under the session `a` would use now, with the coverage and engines the gate
/// would report now. Every compared field comes from `a` and `c`, never a subset.
pub fn reuse_query<'q>(
    a: &SessionAuthorship,
    c: &CandidateFacts,
    coverage: &'q Coverage,
    engines: &'q [EngineVersion],
    now_ms: u64,
) -> ReuseQuery<'q> {
    ReuseQuery {
        namespace: c.namespace,
        bucket: c.bucket,
        hook: c.hook,
        content_digest: c.content_digest,
        metadata_digest: c.metadata_digest,
        coverage,
        binding: a.binding,
        binding_generation: a.binding_generation,
        release_digest: a.release_digest,
        config_digest: a.config_digest,
        engines,
        policy_generation: c.policy_generation,
        now_ms,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests; SEAM-01 §3.11
mod tests {
    use super::*;
    use nv_stx_types::processing::EvidenceState;
    use nv_stx_types::topology::ServiceRole;

    fn id<K: nv_stx_types::id::IdKind>(b: u8) -> nv_stx_types::id::TypedId<K> {
        nv_stx_types::id::TypedId::from_bytes([b; 16]).unwrap()
    }

    fn authorship() -> SessionAuthorship {
        SessionAuthorship {
            issued_by: ServiceInstanceRef {
                node: id(1),
                role: ServiceRole::Storage,
            },
            worker: None,
            binding: id(2),
            binding_generation: BindingGeneration::new(1).unwrap(),
            release_digest: ArtifactDigest([3; 32]),
            config_digest: [4; 32],
        }
    }

    fn candidate(hook: &str) -> CandidateFacts {
        CandidateFacts {
            namespace: id(5),
            bucket: id(6),
            candidate: id(7),
            content_digest: [8; 32],
            metadata_digest: [9; 32],
            total_bytes: 100,
            hook: HookId::from_name(hook).unwrap(),
            binding_set_generation: BindingSetGeneration::new(1).unwrap(),
            policy_generation: PolicyGeneration::new(1).unwrap(),
        }
    }

    fn report(verdict: Verdict, inspected_bytes: u64) -> GateReport {
        GateReport {
            verdict,
            inspected_bytes,
            formats: vec![],
            engines: vec![],
        }
    }

    // ALLOW: authorship from the session, facts from the host, and the minted receipt satisfies its own query
    #[test]
    fn a_minted_receipt_takes_authorship_from_the_session_and_is_reusable_for_its_candidate() {
        let (a, c) = (authorship(), candidate("object.pre-publish"));
        let r = mint(id(0x0A), &a, &c, report(Verdict::Allow, 0), 1_000, 500).unwrap();
        assert_eq!(
            (r.issued_by, r.release_digest, r.binding),
            (a.issued_by, a.release_digest, a.binding)
        );
        assert_eq!(
            (r.namespace, r.candidate, r.coverage.total_bytes),
            (c.namespace, c.candidate, 100)
        );
        // pre-publish may read no bytes, so an Allow is clean without byte coverage
        assert_eq!(r.evidence, EvidenceState::Clean);
        assert_eq!(r.expires_at_ms, Some(1_500));
        let q = reuse_query(&a, &c, &r.coverage, &r.engines, 1_499);
        assert_eq!(r.reusable_for(&q), Ok(()));
        let late = reuse_query(&a, &c, &r.coverage, &r.engines, 1_500);
        assert!(r.reusable_for(&late).is_err());
    }

    // DENY: a worker cannot claim more coverage than the candidate has, or more engines than a receipt holds
    #[test]
    fn a_report_beyond_the_candidate_is_refused() {
        let (a, c) = (authorship(), candidate("put.inspect"));
        assert_eq!(
            mint(id(0x0A), &a, &c, report(Verdict::Allow, 101), 0, 1),
            Err(MintRefusal::CoverageBeyondCandidate)
        );
        let mut many = report(Verdict::Allow, 0);
        many.engines = (0..=MAX_ENGINES)
            .map(|i| EngineVersion {
                name: format!("e{i}"),
                version: "1".into(),
            })
            .collect();
        assert_eq!(
            mint(id(0x0A), &a, &c, many, 0, 1),
            Err(MintRefusal::TooManyEngines)
        );
    }

    // A byte hook's Allow is clean only with every byte inspected
    #[test]
    fn a_byte_hook_s_allow_is_clean_only_with_whole_coverage() {
        let (a, c) = (authorship(), candidate("put.inspect"));
        let ttl = DEFAULT_RECEIPT_TTL_MS;
        let partial = mint(id(0x0A), &a, &c, report(Verdict::Allow, 64), 0, ttl).unwrap();
        assert_eq!(partial.evidence, EvidenceState::Pending);
        // XO HIGH: a partial Allow is minted, but its query refuses it (not clean)
        let q = reuse_query(&a, &c, &partial.coverage, &partial.engines, 1);
        assert!(partial.reusable_for(&q).is_err());
        let whole = mint(id(0x0A), &a, &c, report(Verdict::Allow, 100), 0, ttl).unwrap();
        assert_eq!(whole.evidence, EvidenceState::Clean);
        let deny = mint(id(0x0A), &a, &c, report(Verdict::Deny, 0), 0, ttl).unwrap();
        assert_eq!(deny.evidence, EvidenceState::Malicious);
    }

    // XO HIGH (fail closed): every minted receipt carries an expiry, whatever the verdict, hook or lifetime
    #[test]
    fn every_minted_receipt_carries_an_expiry() {
        let a = authorship();
        for hook in ["object.pre-publish", "put.inspect", "multipart.part-ready"] {
            let c = candidate(hook);
            for v in [
                Verdict::Allow,
                Verdict::Deny,
                Verdict::Indeterminate,
                Verdict::Error,
            ] {
                for (now, ttl) in [(0, DEFAULT_RECEIPT_TTL_MS), (7, 0), (u64::MAX, 1)] {
                    let r = mint(id(0x0A), &a, &c, report(v, 0), now, ttl).unwrap();
                    assert_eq!(
                        r.expires_at_ms,
                        Some(now.saturating_add(ttl)),
                        "{hook} {v:?}"
                    );
                }
            }
        }
    }
}
