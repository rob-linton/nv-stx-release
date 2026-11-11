//! `ProcessingReceipt` and its reuse predicate (SEAM-16 §3.16.1; WP-D2-03 task 1, M1).
//!
//! A receipt records which gate answered what about which exact candidate. The broker mints it
//! (`nv-stx-extension::broker::receipts`). Authorship comes from the session the answer arrived on, never from the
//! worker's reply (§3.12.5). [`ProcessingReceipt::reusable_for`] is the §3.16.1 reuse predicate. A receipt satisfies a
//! gate for a new candidate only if every listed field matches, it has not expired, and it was issued in the same
//! namespace and binding domain. There is no cross-customer cache (INV-EXT-20), and a per-part receipt never covers the
//! whole object. Reuse skips a gate, so a caller passes every field of the new candidate and never a subset.
//!
//! M1 subset: `worker` is `None` when the answer came over a provider channel the broker does not supervise as an
//! `nvwk/1` worker (the development gate), and nothing persists a receipt yet (ProcessingState `0x81`, WP-D2-03 task 2).

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::{BindingGeneration, BindingSetGeneration, PolicyGeneration};
use nv_stx_types::id::{
    BindingId, BucketId, InternalGenerationId, NamespaceId, ReceiptId, WorkerInstanceId,
};
use nv_stx_types::processing::EvidenceState;
use nv_stx_types::topology::ServiceInstanceRef;

use crate::hooks::HookId;

/// The most engine entries one receipt carries (§3.16.1).
pub const MAX_ENGINES: usize = 16;

/// What the gate answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// The candidate may proceed.
    Allow,
    /// The candidate is refused.
    Deny,
    /// The gate could not decide.
    Indeterminate,
    /// The gate failed.
    Error,
}

/// One scanner, model or signature database version the gate reported (§3.12.5 `EngineVersion`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EngineVersion {
    /// The engine's name.
    pub name: String,
    /// Its version or database revision.
    pub version: String,
}

/// What the gate inspected (§3.12.5 `CoverageReport`): bytes seen out of the candidate's length, and the formats the
/// author declared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Coverage {
    /// Logical bytes the gate inspected.
    pub inspected_bytes: u64,
    /// The candidate's logical length.
    pub total_bytes: u64,
    /// Author-declared format coverage.
    pub formats: Vec<String>,
}

/// A receipt minted by the broker for one gate answer on one candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessingReceipt {
    /// Minted by the broker, never the worker.
    pub receipt: ReceiptId,
    /// The namespace the candidate belongs to.
    pub namespace: NamespaceId,
    /// Its bucket.
    pub bucket: BucketId,
    /// The exact candidate or committed version.
    pub candidate: InternalGenerationId,
    /// SHA-256 of the logical bytes (the SEAM-05 permit digest).
    pub content_digest: [u8; 32],
    /// Digest of the metadata fields the gate declared relevant.
    pub metadata_digest: [u8; 32],
    /// The binding that ran the gate.
    pub binding: BindingId,
    /// That binding's generation.
    pub binding_generation: BindingGeneration,
    /// The hook answered.
    pub hook: HookId,
    /// The bucket's binding-set generation (OD-EXT-18).
    pub binding_set_generation: BindingSetGeneration,
    /// The admitted release of the code that answered.
    pub release_digest: ArtifactDigest,
    /// Digest of the binding's configuration.
    pub config_digest: [u8; 32],
    /// Engine versions, at most [`MAX_ENGINES`].
    pub engines: Vec<EngineVersion>,
    /// What was inspected.
    pub coverage: Coverage,
    /// The answer.
    pub verdict: Verdict,
    /// The evidence state the answer established.
    pub evidence: EvidenceState,
    /// The namespace policy generation the answer was given under.
    pub policy_generation: PolicyGeneration,
    /// The broker instance that minted it (authorship).
    pub issued_by: ServiceInstanceRef,
    /// The worker instance that answered; `None` for a provider-channel answer (M1, module doc).
    pub worker: Option<WorkerInstanceId>,
    /// When it was minted, Unix ms.
    pub issued_at_ms: u64,
    /// When it stops satisfying a gate, Unix ms; `None` never expires.
    pub expires_at_ms: Option<u64>,
}

/// The new candidate a receipt is asked to satisfy: every field the §3.16.1 predicate compares.
#[derive(Clone, Copy, Debug)]
pub struct ReuseQuery<'a> {
    /// The candidate's namespace.
    pub namespace: NamespaceId,
    /// Its bucket.
    pub bucket: BucketId,
    /// The hook to satisfy.
    pub hook: HookId,
    /// SHA-256 of its logical bytes.
    pub content_digest: [u8; 32],
    /// Digest of its relevant metadata.
    pub metadata_digest: [u8; 32],
    /// The coverage the gate would have now.
    pub coverage: &'a Coverage,
    /// The binding that would run the gate now.
    pub binding: BindingId,
    /// Its current generation.
    pub binding_generation: BindingGeneration,
    /// The release admitted for it now.
    pub release_digest: ArtifactDigest,
    /// Its configuration digest now.
    pub config_digest: [u8; 32],
    /// The engines it would report now.
    pub engines: &'a [EngineVersion],
    /// The namespace policy generation now.
    pub policy_generation: PolicyGeneration,
    /// Now, Unix ms.
    pub now_ms: u64,
}

/// Why a receipt does not satisfy a gate for a candidate: the first field that failed the predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReuseRefusal {
    /// Only an allowing receipt satisfies a gate.
    NotAllow,
    /// Only a receipt whose evidence is `clean` satisfies a gate (an Allow without the required coverage is `pending`).
    NotClean,
    /// A per-part receipt never covers the whole object.
    PartScoped,
    /// Another hook.
    Hook,
    /// Another namespace: no cross-customer reuse (INV-EXT-20).
    Namespace,
    /// Another bucket.
    Bucket,
    /// Another binding (INV-EXT-20).
    Binding,
    /// Another binding generation.
    BindingGeneration,
    /// Other bytes.
    Content,
    /// Other relevant metadata.
    Metadata,
    /// Other coverage.
    Coverage,
    /// Another release.
    Release,
    /// Another configuration.
    Config,
    /// Other engine versions.
    Engines,
    /// Another policy generation.
    PolicyGeneration,
    /// The receipt expired.
    Expired,
}

impl Verdict {
    /// The evidence state this verdict establishes (§3.16.2): `Allow` is `clean` only with whole coverage of the
    /// candidate the gate was shown; otherwise it stays `pending`.
    pub fn evidence(self, whole: bool) -> EvidenceState {
        match self {
            Verdict::Allow if whole => EvidenceState::Clean,
            Verdict::Allow => EvidenceState::Pending,
            Verdict::Deny => EvidenceState::Malicious,
            Verdict::Indeterminate => EvidenceState::Indeterminate,
            Verdict::Error => EvidenceState::Error,
        }
    }
}

/// Whether `hook` answers for one part only (`multipart.part-ready`, 0x0004).
pub fn part_scoped(hook: HookId) -> bool {
    hook.code() == 0x0004
}

impl ProcessingReceipt {
    /// Whether this receipt covers the whole object: never for a per-part hook, and only when every byte of the
    /// candidate was inspected (§3.16.1, MKT §6 L237).
    pub fn covers_whole_object(&self) -> bool {
        !part_scoped(self.hook) && self.coverage.inspected_bytes == self.coverage.total_bytes
    }

    /// The §3.16.1 reuse predicate.
    ///
    /// # Errors
    /// The first field that does not match, or [`ReuseRefusal::Expired`] at or after `expires_at_ms` or with no expiry.
    pub fn reusable_for(&self, q: &ReuseQuery<'_>) -> Result<(), ReuseRefusal> {
        // SEAM-16 INV-EXT-20: reuse only inside the same namespace and binding domain, never across customers
        let checks = [
            (self.verdict == Verdict::Allow, ReuseRefusal::NotAllow),
            // XO HIGH (fail closed): an Allow that never reached `clean` (partial coverage) satisfies nothing
            (
                self.evidence == EvidenceState::Clean,
                ReuseRefusal::NotClean,
            ),
            (
                part_scoped(self.hook) == part_scoped(q.hook),
                ReuseRefusal::PartScoped,
            ),
            (self.hook == q.hook, ReuseRefusal::Hook),
            (self.namespace == q.namespace, ReuseRefusal::Namespace),
            (self.bucket == q.bucket, ReuseRefusal::Bucket),
            (self.binding == q.binding, ReuseRefusal::Binding),
            (
                self.binding_generation == q.binding_generation,
                ReuseRefusal::BindingGeneration,
            ),
            (
                self.content_digest == q.content_digest,
                ReuseRefusal::Content,
            ),
            (
                self.metadata_digest == q.metadata_digest,
                ReuseRefusal::Metadata,
            ),
            (self.coverage == *q.coverage, ReuseRefusal::Coverage),
            (
                self.release_digest == q.release_digest,
                ReuseRefusal::Release,
            ),
            (self.config_digest == q.config_digest, ReuseRefusal::Config),
            (self.engines == q.engines, ReuseRefusal::Engines),
            (
                self.policy_generation == q.policy_generation,
                ReuseRefusal::PolicyGeneration,
            ),
            // XO HIGH (fail closed): a receipt without an expiry is never reused, like a lease that never ends
            (
                self.expires_at_ms.is_some_and(|t| q.now_ms < t),
                ReuseRefusal::Expired,
            ),
        ];
        match checks.into_iter().find(|(ok, _)| !ok) {
            Some((_, why)) => Err(why),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)] // tests; SEAM-01 §3.11
mod tests {
    use super::*;
    use nv_stx_types::topology::ServiceRole;

    fn id<K: nv_stx_types::id::IdKind>(b: u8) -> nv_stx_types::id::TypedId<K> {
        nv_stx_types::id::TypedId::from_bytes([b; 16]).unwrap()
    }

    fn receipt() -> ProcessingReceipt {
        ProcessingReceipt {
            receipt: id(1),
            namespace: id(2),
            bucket: id(3),
            candidate: id(4),
            content_digest: [5; 32],
            metadata_digest: [6; 32],
            binding: id(7),
            binding_generation: BindingGeneration::new(3).unwrap(),
            hook: HookId::from_name("object.pre-publish").unwrap(),
            binding_set_generation: BindingSetGeneration::new(1).unwrap(),
            release_digest: ArtifactDigest([8; 32]),
            config_digest: [9; 32],
            engines: vec![EngineVersion {
                name: "sig".into(),
                version: "2026-11-09".into(),
            }],
            coverage: Coverage {
                inspected_bytes: 10,
                total_bytes: 10,
                formats: vec![],
            },
            verdict: Verdict::Allow,
            evidence: EvidenceState::Clean,
            policy_generation: PolicyGeneration::new(4).unwrap(),
            issued_by: ServiceInstanceRef {
                node: id(10),
                role: ServiceRole::Storage,
            },
            worker: None,
            issued_at_ms: 1_000,
            expires_at_ms: Some(2_000),
        }
    }

    fn query(r: &ProcessingReceipt) -> ReuseQuery<'_> {
        ReuseQuery {
            namespace: r.namespace,
            bucket: r.bucket,
            hook: r.hook,
            content_digest: r.content_digest,
            metadata_digest: r.metadata_digest,
            coverage: &r.coverage,
            binding: r.binding,
            binding_generation: r.binding_generation,
            release_digest: r.release_digest,
            config_digest: r.config_digest,
            engines: &r.engines,
            policy_generation: r.policy_generation,
            now_ms: 1_500,
        }
    }

    // CT-EXT-25 unit half, ALLOW: the same candidate in the same namespace and binding domain, unexpired
    #[test]
    fn an_unexpired_receipt_satisfies_the_identical_candidate() {
        let r = receipt();
        assert_eq!(r.reusable_for(&query(&r)), Ok(()));
    }

    // DENY (XO HIGH, fail closed): a receipt with no expiry is never reused, at any time
    #[test]
    fn a_receipt_without_an_expiry_is_never_reused() {
        let mut forever = receipt();
        forever.expires_at_ms = None;
        for now_ms in [0, 1_500, u64::MAX] {
            assert_eq!(
                forever.reusable_for(&ReuseQuery {
                    now_ms,
                    ..query(&forever)
                }),
                Err(ReuseRefusal::Expired)
            );
        }
    }

    // DENY (XO HIGH, fail closed): an Allow whose evidence is not clean (partial coverage: pending) satisfies nothing
    #[test]
    fn an_allow_that_is_not_clean_is_never_reused() {
        for evidence in [
            EvidenceState::Pending,
            EvidenceState::Expired,
            EvidenceState::Error,
        ] {
            let mut r = receipt();
            r.evidence = evidence;
            assert_eq!(
                r.reusable_for(&query(&r)),
                Err(ReuseRefusal::NotClean),
                "{evidence:?}"
            );
        }
    }

    // CT-EXT-25 unit half, DENY: each compared field alone refuses reuse, by name
    #[test]
    fn every_predicate_field_alone_refuses_reuse() {
        let r = receipt();
        let other_cov = Coverage {
            inspected_bytes: 9,
            total_bytes: 10,
            formats: vec![],
        };
        let other_eng = vec![EngineVersion {
            name: "sig".into(),
            version: "2026-11-10".into(),
        }];
        let base = query(&r);
        let cases: Vec<(ReuseQuery<'_>, ReuseRefusal)> = vec![
            (
                ReuseQuery {
                    hook: HookId::from_name("put.admit").unwrap(),
                    ..base
                },
                ReuseRefusal::Hook,
            ),
            (
                ReuseQuery {
                    namespace: id(0x22),
                    ..base
                },
                ReuseRefusal::Namespace,
            ),
            (
                ReuseQuery {
                    bucket: id(0x33),
                    ..base
                },
                ReuseRefusal::Bucket,
            ),
            (
                ReuseQuery {
                    binding: id(0x77),
                    ..base
                },
                ReuseRefusal::Binding,
            ),
            (
                ReuseQuery {
                    binding_generation: BindingGeneration::new(4).unwrap(),
                    ..base
                },
                ReuseRefusal::BindingGeneration,
            ),
            (
                ReuseQuery {
                    content_digest: [0x55; 32],
                    ..base
                },
                ReuseRefusal::Content,
            ),
            (
                ReuseQuery {
                    metadata_digest: [0x66; 32],
                    ..base
                },
                ReuseRefusal::Metadata,
            ),
            (
                ReuseQuery {
                    coverage: &other_cov,
                    ..base
                },
                ReuseRefusal::Coverage,
            ),
            (
                ReuseQuery {
                    release_digest: ArtifactDigest([0x88; 32]),
                    ..base
                },
                ReuseRefusal::Release,
            ),
            (
                ReuseQuery {
                    config_digest: [0x99; 32],
                    ..base
                },
                ReuseRefusal::Config,
            ),
            (
                ReuseQuery {
                    engines: &other_eng,
                    ..base
                },
                ReuseRefusal::Engines,
            ),
            (
                ReuseQuery {
                    policy_generation: PolicyGeneration::new(5).unwrap(),
                    ..base
                },
                ReuseRefusal::PolicyGeneration,
            ),
            (
                ReuseQuery {
                    now_ms: 2_000,
                    ..base
                },
                ReuseRefusal::Expired,
            ),
        ];
        for (q, why) in cases {
            assert_eq!(r.reusable_for(&q), Err(why));
        }
    }

    // DENY: only an Allow satisfies a gate
    #[test]
    fn a_non_allow_receipt_never_satisfies_a_gate() {
        for v in [Verdict::Deny, Verdict::Indeterminate, Verdict::Error] {
            let mut r = receipt();
            r.verdict = v;
            assert_eq!(r.reusable_for(&query(&r)), Err(ReuseRefusal::NotAllow));
        }
    }

    // DENY: a per-part receipt never covers the whole object, even with every byte of its part inspected
    #[test]
    fn a_part_receipt_never_covers_the_whole_object() {
        let mut r = receipt();
        r.hook = HookId::from_name("multipart.part-ready").unwrap();
        assert!(!r.covers_whole_object());
        let pre = HookId::from_name("object.pre-publish").unwrap();
        assert_eq!(
            r.reusable_for(&ReuseQuery {
                hook: pre,
                ..query(&r)
            }),
            Err(ReuseRefusal::PartScoped)
        );
        let mut partial = receipt();
        partial.coverage.inspected_bytes = 9;
        assert!(!partial.covers_whole_object());
        assert!(receipt().covers_whole_object());
    }

    #[test]
    fn verdicts_map_to_the_seam_s_evidence_states() {
        assert_eq!(Verdict::Allow.evidence(true), EvidenceState::Clean);
        assert_eq!(Verdict::Allow.evidence(false), EvidenceState::Pending);
        assert_eq!(Verdict::Deny.evidence(true), EvidenceState::Malicious);
        assert_eq!(
            Verdict::Indeterminate.evidence(true),
            EvidenceState::Indeterminate
        );
        assert_eq!(Verdict::Error.evidence(true), EvidenceState::Error);
    }
}
