//! Receipts for the bed's `object.pre-publish` gate (WP-D2-03 task 1, M1; SEAM-16 §3.16.1, INV-EXT-20).
//!
//! Every answer the gate gives a whole PUT becomes a [`ProcessingReceipt`], minted by the extension host in this
//! process (`ReceiptId` from the kernel's storage marker) through `nv-stx-extension::broker::receipts`. Authorship comes
//! from the gate's admitted session (the release digest its HELLO pins), never from the answer. Each receipt is logged
//! with one `tracing` line.
//!
//! With `[dev_gate] receipt_reuse_ms` set (default off), an allowing receipt is kept for that long, and a later
//! candidate that satisfies the §3.16.1 predicate in full reuses it instead of asking the gate again. "In full" means
//! the same namespace, bucket, binding and generation, bytes, relevant metadata, coverage, release, configuration,
//! engines and policy generation, and no expiry. Reuse skips a gate, so it is an authorization shortcut: every field
//! of the query comes from [`reuse_query`], never a subset. The keep is in memory, bounded, and never authority: losing
//! it only means the gate is asked again.
//!
//! [DESIGN] M1 stand-ins, until binding records exist: the bed's one binding's ID is derived from the release digest,
//! its generation and the binding-set generation are both `[dev_gate] binding_generation`, the relevant metadata is
//! everything the gate is shown (bucket, key, content type and every user metadata pair), and the gate reports no
//! engines and inspects no bytes (pre-publish declares no byte access). Nothing persists a receipt (ProcessingState
//! `0x81`). A CompleteMultipartUpload's receipt binds its ordered-parts digest (task 3 (b)) in place of a byte digest.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_errors::{ErrorCode, ext};
use nv_stx_extension::broker::receipts::{
    CandidateFacts, DEFAULT_RECEIPT_TTL_MS, GateReport, SessionAuthorship, mint, reuse_query,
};
use nv_stx_extension_api::hooks::HookId;
use nv_stx_extension_api::receipts::{Coverage, ProcessingReceipt, Verdict};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_kernel::publication::release::{
    GateReceipt, ReleaseDecision, RequiredGate, RequiredReceiptSet, decide,
};
use nv_stx_object_io::pipeline::engine::PutMetadata;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::{BindingGeneration, BindingSetGeneration};
use nv_stx_types::id::{BindingId, InternalGenerationId, NodeId, ReceiptKind};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::pre_publish::Candidate;

/// The most allowing receipts kept for reuse; the oldest goes first.
pub(crate) const KEEP_MAX: usize = 256;

/// The bed gate's receipts: authorship, the reuse window, and the kept allowing receipts with the metadata each one's
/// candidate published.
pub(crate) struct ReceiptBook {
    authorship: SessionAuthorship,
    binding_set_generation: BindingSetGeneration,
    reuse_ms: Option<u64>,
    clock: fn() -> u64,
    kept: Mutex<VecDeque<(ProcessingReceipt, PutMetadata, Instant)>>,
}

impl core::fmt::Debug for ReceiptBook {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceiptBook")
            .field("reuse_ms", &self.reuse_ms)
            .finish_non_exhaustive()
    }
}

/// The receipt's `issued_at_ms` and `expires_at_ms`: the bed's wall clock (informational, [`super::spans::now_unix_ns`]).
/// The reuse window is also held to a monotonic deadline per kept receipt, so a wall clock stepped back never stretches
/// it.
#[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
fn unix_ms() -> u64 {
    super::spans::now_unix_ns() / 1_000_000
}

/// SHA-256 over `domain` and each part, every part prefixed with its u32 big-endian length.
fn framed(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut c = Context::new(&SHA256);
    c.update(domain);
    for p in parts {
        c.update(&u32::try_from(p.len()).unwrap_or(u32::MAX).to_be_bytes());
        c.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

/// The dev gate's interim binding identity for the release `package` under binding generation `generation`: its
/// BindingId bytes and its configuration digest, as the receipts' authorship and (S3.5 slice 3b-ii) a derived output's
/// lineage record name them.
#[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
pub(crate) fn dev_gate_binding(package: &[u8; 32], generation: u64) -> ([u8; 16], [u8; 32]) {
    let id = framed(b"nv-stx.dev-gate.binding.v0", &[package]);
    let mut b = [0u8; 16];
    b.copy_from_slice(&id[..16]);
    let config_digest = framed(
        b"nv-stx.dev-gate.config.v0",
        &[package, &generation.to_be_bytes()],
    );
    (b, config_digest)
}

impl ReceiptBook {
    /// The book for the gate whose HELLO pins `package`, minted on `node` under binding generation `generation`
    /// (at least 1), keeping allowing receipts for `reuse_ms` (`None`: no reuse). `None` for a zero generation.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    pub(crate) fn new(
        node: NodeId,
        package: [u8; 32],
        generation: u64,
        reuse_ms: Option<u64>,
    ) -> Option<Self> {
        Self::with_clock(node, package, generation, reuse_ms, unix_ms)
    }

    /// [`Self::new`] with `clock` as the Unix-ms clock.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    pub(crate) fn with_clock(
        node: NodeId,
        package: [u8; 32],
        generation: u64,
        reuse_ms: Option<u64>,
        clock: fn() -> u64,
    ) -> Option<Self> {
        let (b, config_digest) = dev_gate_binding(&package, generation);
        Some(Self {
            authorship: SessionAuthorship {
                issued_by: ServiceInstanceRef {
                    node,
                    role: ServiceRole::Storage,
                },
                worker: None,
                binding: BindingId::from_bytes(b).ok()?,
                binding_generation: BindingGeneration::new(generation)?,
                release_digest: ArtifactDigest(package),
                config_digest,
            },
            binding_set_generation: BindingSetGeneration::new(generation)?,
            reuse_ms,
            clock,
            kept: Mutex::new(VecDeque::new()),
        })
    }

    /// S3.3 (WP-D2-03 tasks 1-2, SEAM-16 §3.16.1): the receipts of a stored binding's `object.pre-publish` gate on a
    /// resolving host, minted on `node`. Authorship is the binding the bucket's records name, never the gate's answer:
    /// its ID, its generation and the release it pins, at the binding-set generation of the head row read with it; the
    /// configuration digest frames the binding's validated settings. Reuse is off. `None` when an ID or a generation is
    /// not valid (a binding-set generation of 0, a binding not named by a stored read, included).
    pub(crate) fn for_binding(node: NodeId, b: &super::binding_gate::Bound) -> Option<Self> {
        let settings: &[u8] = b.settings.as_deref().unwrap_or_default();
        let config_digest = framed(
            b"nv-stx.binding.config.v1",
            &[&b.release, &b.generation.to_be_bytes(), settings],
        );
        Some(Self {
            authorship: SessionAuthorship {
                issued_by: ServiceInstanceRef {
                    node,
                    role: ServiceRole::Storage,
                },
                worker: None,
                binding: BindingId::from_bytes(b.binding).ok()?,
                binding_generation: BindingGeneration::new(b.generation)?,
                release_digest: ArtifactDigest(b.release),
                config_digest,
            },
            binding_set_generation: BindingSetGeneration::new(b.set_generation)?,
            reuse_ms: None,
            clock: unix_ms,
            kept: Mutex::new(VecDeque::new()),
        })
    }

    /// The facts of candidate `c` (generation `candidate`, logical bytes digesting to `content_digest`) under `ctx`.
    pub(crate) fn facts(
        &self,
        ctx: &RequestContext,
        c: &Candidate<'_>,
        candidate: InternalGenerationId,
        content_digest: [u8; 32],
        hook: HookId,
    ) -> CandidateFacts {
        let bucket = c.bucket.to_text();
        let mut parts: Vec<&[u8]> = vec![
            bucket.as_bytes(),
            c.key.as_bytes(),
            &c.metadata.content_type,
        ];
        for (n, v) in &c.metadata.user_metadata {
            parts.push(n);
            parts.push(v);
        }
        CandidateFacts {
            namespace: ctx.scope().namespace,
            bucket: c.bucket,
            candidate,
            content_digest,
            metadata_digest: framed(b"nv-stx.dev-gate.metadata.v0", &parts),
            total_bytes: c.len,
            hook,
            binding_set_generation: self.binding_set_generation,
            policy_generation: ctx.policy_generation(),
        }
    }

    /// A kept receipt that satisfies `f` in full, and the metadata its candidate published; `None` with reuse off.
    pub(crate) fn reuse(&self, f: &CandidateFacts) -> Option<(ProcessingReceipt, PutMetadata)> {
        self.reuse_ms?;
        let coverage = Coverage {
            inspected_bytes: 0,
            total_bytes: f.total_bytes,
            formats: Vec::new(),
        };
        // SEAM-16 INV-EXT-20: the whole §3.16.1 query, every field from the session and the candidate
        let q = reuse_query(&self.authorship, f, &coverage, &[], (self.clock)());
        let kept = self.kept.lock().ok()?;
        let now = Instant::now();
        kept.iter()
            .rev()
            .find(|(r, _, until)| now < *until && r.reusable_for(&q).is_ok())
            .map(|(r, md, _)| (r.clone(), md.clone()))
    }

    /// WP-D2-03 task 2: the kernel's release decision for `f` (SEAM-05 §3.13, `validate-before-publication`). The
    /// required set is `prior`'s gates (S3.3 G6: the request's earlier required gates, [`prior_receipts`]) and this
    /// book's binding's `f.hook` gate, at the book's binding-set generation; `receipt` is the receipt that answered this
    /// gate, if one was minted. A `reused` receipt counts for `f`'s candidate, because the whole §3.16.1 predicate has
    /// just matched it to that candidate. Logged with one line.
    pub(crate) fn release(
        &self,
        f: &CandidateFacts,
        receipt: Option<&ProcessingReceipt>,
        reused: bool,
        prior: &Prior,
    ) -> ReleaseDecision {
        let mut gates = prior.gates.clone();
        gates.push(self.gate(f.hook));
        let mut receipts = prior.receipts.clone();
        receipts.extend(receipt.map(|r| GateReceipt {
            candidate: if reused { f.candidate } else { r.candidate },
            ..gate_receipt(r)
        }));
        check_required_receipts(
            self.binding_set_generation,
            gates,
            f.candidate,
            &receipts,
            (self.clock)(),
            reused,
        )
    }

    /// The required gate this book's binding answers for `hook` (S3.3 G6).
    pub(crate) fn gate(&self, hook: HookId) -> RequiredGate {
        RequiredGate {
            binding: self.authorship.binding,
            hook: hook.code(),
        }
    }

    /// The binding-set generation this book's receipts are minted at.
    pub(crate) fn set_generation(&self) -> BindingSetGeneration {
        self.binding_set_generation
    }

    /// This book's clock, Unix ms.
    pub(crate) fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// Mints the receipt for the gate's answer on `f` (`Ok` the published metadata, `Err` the refusal's code), logs it,
    /// and keeps it when it allows and reuse is on. `None` when the kernel could not draw an ID or the report does not
    /// fit the candidate; the release decision then finds the required receipt missing and refuses (task 2).
    pub(crate) fn record(
        &self,
        f: &CandidateFacts,
        answer: &Result<PutMetadata, ErrorCode>,
    ) -> Option<ProcessingReceipt> {
        let verdict = match answer {
            Ok(_) => Verdict::Allow,
            Err(c) if *c == ext::EXT_HOOK_DENIED => Verdict::Deny,
            Err(c) if *c == ext::EXT_HOOK_INDETERMINATE => Verdict::Indeterminate,
            Err(_) => Verdict::Error,
        };
        let r = self.mint_answer(f, verdict, 0)?;
        if let (Ok(md), Some(ms)) = (answer, self.reuse_ms)
            && let Some(until) = Instant::now().checked_add(Duration::from_millis(ms))
            && let Ok(mut kept) = self.kept.lock()
        {
            if kept.len() == KEEP_MAX {
                kept.pop_front();
            }
            kept.push_back((r.clone(), md.clone(), until));
        }
        Some(r)
    }

    /// Mints and logs the receipt of `verdict` on `f`, the gate having inspected `inspected_bytes` of the candidate's
    /// bytes (a gate that may read bytes is `clean` only when it covered all of them, §3.16.2). `None` as [`Self::record`].
    fn mint_answer(
        &self,
        f: &CandidateFacts,
        verdict: Verdict,
        inspected_bytes: u64,
    ) -> Option<ProcessingReceipt> {
        let id = ids::mint::<Storage, ReceiptKind>(&mut super::entropy::OsEntropy::new()).ok()?;
        let report = GateReport {
            verdict,
            inspected_bytes,
            formats: Vec::new(),
            engines: Vec::new(),
        };
        let r = mint(
            id,
            &self.authorship,
            f,
            report,
            (self.clock)(),
            // XO HIGH (fail closed): every receipt expires; with reuse off, after the broker's fixed default
            self.reuse_ms.unwrap_or(DEFAULT_RECEIPT_TTL_MS),
        )
        .ok()?;
        tracing::info!(
            receipt = %r.receipt,
            hook = r.hook.name(),
            verdict = ?r.verdict,
            evidence = ?r.evidence,
            candidate = %r.candidate,
            binding = %r.binding,
            binding_generation = r.binding_generation.get(),
            expires_at_ms = r.expires_at_ms,
            "exec: receipt minted for a gate answer"
        );
        Some(r)
    }
}

/// The facts the kernel aggregates from receipt `r` (SEAM-05 §3.13).
fn gate_receipt(r: &ProcessingReceipt) -> GateReceipt {
    GateReceipt {
        receipt: r.receipt,
        binding: r.binding,
        hook: r.hook.code(),
        candidate: r.candidate,
        binding_set_generation: r.binding_set_generation,
        evidence: r.evidence,
        expires_at_ms: r.expires_at_ms,
    }
}

/// S3.3 (WP-D2-03; SEAM-05 §3.13 G6, SEAM-16 INV-EXT-18): a required gate a whole PUT's plan runs before its release
/// decision (`put.admit`, `put.inspect`), with the receipt book of the stored binding that answers it. `answered` is how
/// many of the candidate's bytes the gate inspected when it answered Continue; `None` until it has. A gate in the plan
/// that never continued stays in the required set with no receipt, so the release refuses: a required gate is never
/// dropped because it did not run.
#[derive(Clone, Debug)]
pub(crate) struct PriorGate {
    pub(crate) book: std::sync::Arc<ReceiptBook>,
    pub(crate) hook: HookId,
    pub(crate) answered: Option<u64>,
}

/// The required gates and receipts of a request's [`PriorGate`]s for one candidate ([`prior_receipts`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct Prior {
    pub(crate) gates: Vec<RequiredGate>,
    pub(crate) receipts: Vec<GateReceipt>,
}

/// S3.3 G6: the required gates of `prior`, and the receipt of each one that continued, minted now for candidate `c`
/// (generation `candidate`, logical bytes digesting to `content_digest`) under `ctx`, authored by its binding. A gate's
/// answer is the one it gave this same request earlier; it covers this candidate because no other candidate exists for
/// the request. A receipt the kernel cannot mint is missing, and the release refuses.
pub(crate) fn prior_receipts(
    prior: &[PriorGate],
    ctx: &RequestContext,
    c: &Candidate<'_>,
    candidate: InternalGenerationId,
    content_digest: [u8; 32],
) -> Prior {
    let mut out = Prior::default();
    for p in prior {
        out.gates.push(p.book.gate(p.hook));
        if let Some(inspected) = p.answered {
            let f = p.book.facts(ctx, c, candidate, content_digest, p.hook);
            out.receipts.extend(
                p.book
                    .mint_answer(&f, Verdict::Allow, inspected)
                    .as_ref()
                    .map(gate_receipt),
            );
        }
    }
    out
}

/// Guard G6 (SEAM-05 §3.13, SEAM-16 §3.15 `check_required_receipts`, INV-EXT-18): the kernel's release decision for
/// `candidate` over every gate in `gates` at binding-set generation `set`. It releases only when each gate has a clean,
/// unexpired receipt bound to this exact candidate at `set`; a missing receipt, one for another candidate or a stale
/// generation leaves its gate pending, and one gate's success never releases another's. Logged with one line.
pub(crate) fn check_required_receipts(
    set: BindingSetGeneration,
    gates: Vec<RequiredGate>,
    candidate: InternalGenerationId,
    receipts: &[GateReceipt],
    now_ms: u64,
    reused: bool,
) -> ReleaseDecision {
    let required = RequiredReceiptSet {
        binding_set_generation: set,
        gates,
    };
    let d = decide(required, candidate, receipts, now_ms);
    tracing::info!(
        candidate = %candidate,
        state = ?d.state,
        evidence = ?d.evidence,
        gates = d.required.gates.len(),
        receipts = d.receipts.len(),
        reused,
        "exec: release decision"
    );
    d
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // tests; SEAM-01 §3.11
mod tests {
    use super::*;
    use nv_stx_extension_api::receipts::ReuseRefusal;
    use nv_stx_types::generation::PolicyGeneration;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NOW: AtomicU64 = AtomicU64::new(1_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }

    fn id<K: nv_stx_types::id::IdKind>(b: u8) -> nv_stx_types::id::TypedId<K> {
        nv_stx_types::id::TypedId::from_bytes([b; 16]).unwrap()
    }

    fn book(reuse_ms: Option<u64>, generation: u64) -> ReceiptBook {
        ReceiptBook::with_clock(id(1), [0x5A; 32], generation, reuse_ms, now).unwrap()
    }

    fn facts(b: &ReceiptBook) -> CandidateFacts {
        CandidateFacts {
            namespace: id(2),
            bucket: id(3),
            candidate: id(4),
            content_digest: [5; 32],
            metadata_digest: [6; 32],
            total_bytes: 3,
            hook: HookId::from_name("object.pre-publish").unwrap(),
            binding_set_generation: b.binding_set_generation,
            policy_generation: PolicyGeneration::new(1).unwrap(),
        }
    }

    fn published() -> PutMetadata {
        PutMetadata {
            content_type: b"text/plain".to_vec(),
            user_metadata: vec![(b"x-nvstx-plugin-dev-checked".to_vec(), b"yes".to_vec())],
            tags: Vec::new(),
        }
    }

    // One test owns the shared clock, so the cases run in order.
    #[test]
    fn reuse_needs_the_whole_predicate_and_stays_off_by_default() {
        NOW.store(1_000, Ordering::SeqCst);
        // ALLOW: an allowing answer is minted with the session's authorship and reused for the identical candidate,
        // with the metadata its candidate published
        let b = book(Some(500), 1);
        let f = facts(&b);
        let r = b.record(&f, &Ok(published())).unwrap();
        assert!(r.receipt.to_text().starts_with("rp_"));
        assert_eq!(r.release_digest, ArtifactDigest([0x5A; 32]));
        assert_eq!(r.expires_at_ms, Some(1_500));
        let (got, md) = b.reuse(&f).unwrap();
        assert_eq!((got.receipt, md), (r.receipt, published()));
        // a later candidate (a new generation) with the same bytes and metadata reuses it too
        assert!(
            b.reuse(&CandidateFacts {
                candidate: id(0x44),
                ..f
            })
            .is_some()
        );

        // DENY: another namespace (no cross-customer reuse, INV-EXT-20), a bumped policy generation, other bytes or
        // other metadata each ask the gate again
        for other in [
            CandidateFacts {
                namespace: id(0x22),
                ..f
            },
            CandidateFacts {
                policy_generation: PolicyGeneration::new(2).unwrap(),
                ..f
            },
            CandidateFacts {
                content_digest: [0x55; 32],
                ..f
            },
            CandidateFacts {
                metadata_digest: [0x66; 32],
                ..f
            },
        ] {
            assert!(b.reuse(&other).is_none(), "{other:?}");
        }
        // DENY: a bumped binding generation is another binding domain; the old receipt does not satisfy its query
        let bumped = book(Some(500), 2);
        assert_eq!(
            r.reusable_for(&reuse_query(
                &bumped.authorship,
                &f,
                &r.coverage,
                &[],
                now()
            )),
            Err(ReuseRefusal::BindingGeneration)
        );
        // DENY: an expired receipt is never reused
        NOW.store(1_500, Ordering::SeqCst);
        assert!(b.reuse(&f).is_none());
        NOW.store(1_000, Ordering::SeqCst);

        // DENY: a refusal is minted but never kept, so it never satisfies a gate
        let d = book(Some(500), 1);
        let deny = d.record(&f, &Err(ext::EXT_HOOK_DENIED)).unwrap();
        assert_eq!(deny.verdict, Verdict::Deny);
        assert_eq!(
            d.record(&f, &Err(ext::EXT_HOOK_TIMEOUT)).unwrap().verdict,
            Verdict::Error
        );
        assert!(d.reuse(&f).is_none());

        // PRESERVE: reuse off (the default) mints and logs and keeps nothing; XO HIGH: the receipt still expires, after
        // the fixed default
        let off = book(None, 1);
        let r = off.record(&f, &Ok(published())).unwrap();
        assert_eq!(r.expires_at_ms, Some(now() + DEFAULT_RECEIPT_TTL_MS));
        assert!(off.reuse(&f).is_none());
    }

    // WP-D2-03 task 2, ALLOW and DENY: the release decision on the bed's one required gate
    #[test]
    fn the_release_decision_needs_the_gate_s_clean_receipt_for_this_candidate() {
        use nv_stx_types::processing::ReleaseState;
        let b = ReceiptBook::with_clock(id(1), [0x5A; 32], 1, Some(500), || 1_000).unwrap();
        let f = facts(&b);
        // DENY: no receipt (the kernel could not mint one) leaves the gate pending
        assert_eq!(
            b.release(&f, None, false, &Prior::default()).state,
            ReleaseState::Pending
        );
        // ALLOW: the gate's clean receipt for this candidate releases it
        let clean = b.record(&f, &Ok(published())).unwrap();
        let d = b.release(&f, Some(&clean), false, &Prior::default());
        assert_eq!(
            (d.state, d.receipts.clone()),
            (ReleaseState::Released, vec![clean.receipt])
        );
        // DENY: a receipt that is not clean refuses with its own state
        let deny = b.record(&f, &Err(ext::EXT_HOOK_DENIED)).unwrap();
        assert_eq!(
            b.release(&f, Some(&deny), false, &Prior::default()).state,
            ReleaseState::Denied
        );
        let error = b.record(&f, &Err(ext::EXT_HOOK_TIMEOUT)).unwrap();
        assert_eq!(
            b.release(&f, Some(&error), false, &Prior::default()).state,
            ReleaseState::Error
        );
        // DENY: a fresh receipt for another candidate is missing for this one
        let other = CandidateFacts {
            candidate: id(0x44),
            ..f
        };
        assert_eq!(
            b.release(&other, Some(&clean), false, &Prior::default())
                .state,
            ReleaseState::Pending
        );
        // ALLOW: a reused receipt counts for the candidate the predicate matched it to
        assert_eq!(
            b.release(&other, Some(&clean), true, &Prior::default())
                .state,
            ReleaseState::Released
        );
        // DENY: a clean receipt past its expiry is expired
        let late = ReceiptBook::with_clock(id(1), [0x5A; 32], 1, Some(500), || 1_500).unwrap();
        assert_eq!(
            late.release(&f, Some(&clean), false, &Prior::default())
                .state,
            ReleaseState::Expired
        );
    }

    // S3.3 G6 (SEAM-05 §3.13, SEAM-16 INV-EXT-18), ALLOW and DENY: a required non-pre-publish gate (put.admit, then
    // put.inspect) answered by its own binding before the pre-publish gate
    #[test]
    fn g6_releases_only_on_every_required_gate_s_receipt_for_this_candidate() {
        use nv_stx_types::processing::ReleaseState;
        let at =
            |generation| ReceiptBook::with_clock(id(1), [0xAD; 32], generation, None, || 1_000);
        let admit = at(1).unwrap();
        let pre = ReceiptBook::with_clock(id(1), [0x5A; 32], 1, None, || 1_000).unwrap();
        let f = facts(&pre);
        let hook = |n| HookId::from_name(n).unwrap();
        let admit_f = CandidateFacts {
            hook: hook("put.admit"),
            ..f
        };
        let pr = pre.record(&f, &Ok(published())).unwrap();
        let prior = |receipts: Vec<GateReceipt>| Prior {
            gates: vec![admit.gate(hook("put.admit"))],
            receipts,
        };
        let ar = gate_receipt(&admit.mint_answer(&admit_f, Verdict::Allow, 0).unwrap());
        // ALLOW: both required gates hold a clean receipt for this candidate: released on both, in gate order
        let d = pre.release(&f, Some(&pr), false, &prior(vec![ar]));
        assert_eq!(
            (d.state, d.receipts.clone(), d.required.gates.len()),
            (ReleaseState::Released, vec![ar.receipt, pr.receipt], 2)
        );
        // DENY: the put.admit receipt is missing; pre-publish's own success does not release the candidate
        assert_eq!(
            pre.release(&f, Some(&pr), false, &prior(Vec::new())).state,
            ReleaseState::Pending
        );
        // DENY: a stale put.admit receipt (another binding-set generation) counts as missing
        let stale = at(2).unwrap();
        let stale_r = gate_receipt(
            &stale
                .mint_answer(
                    &CandidateFacts {
                        binding_set_generation: stale.set_generation(),
                        ..admit_f
                    },
                    Verdict::Allow,
                    0,
                )
                .unwrap(),
        );
        assert_eq!(
            pre.release(&f, Some(&pr), false, &prior(vec![stale_r]))
                .state,
            ReleaseState::Pending
        );
        // DENY: a put.admit receipt for another candidate counts as missing
        let elsewhere = gate_receipt(
            &admit
                .mint_answer(
                    &CandidateFacts {
                        candidate: id(0x44),
                        ..admit_f
                    },
                    Verdict::Allow,
                    0,
                )
                .unwrap(),
        );
        assert_eq!(
            pre.release(&f, Some(&pr), false, &prior(vec![elsewhere]))
                .state,
            ReleaseState::Pending
        );
        // put.inspect may read bytes: DENY on a first window that did not cover the candidate (§3.16.2, no clean verdict
        // without coverage); ALLOW once it covered all 3 bytes, with no pre-publish gate at all
        let inspect_f = CandidateFacts {
            hook: hook("put.inspect"),
            ..f
        };
        let only = |inspected| {
            let r = gate_receipt(
                &admit
                    .mint_answer(&inspect_f, Verdict::Allow, inspected)
                    .unwrap(),
            );
            check_required_receipts(
                admit.set_generation(),
                vec![admit.gate(hook("put.inspect"))],
                f.candidate,
                &[r],
                admit.now_ms(),
                false,
            )
            .state
        };
        assert_ne!(only(1), ReleaseState::Released);
        assert_eq!(only(3), ReleaseState::Released);
    }

    #[test]
    fn every_unreleased_state_refuses_and_is_never_skipped() {
        use crate::exec::pre_publish::unreleased;
        use nv_stx_types::processing::ReleaseState;
        assert_eq!(unreleased(ReleaseState::Released), None);
        for s in [
            ReleaseState::Pending,
            ReleaseState::Denied,
            ReleaseState::Indeterminate,
            ReleaseState::Error,
            ReleaseState::Expired,
        ] {
            let refusal = unreleased(s);
            assert!(refusal.is_some(), "{s:?}");
            // fail closed: no release refusal is ever skipped, even for an optional gate
            let out: Result<(), _> = Err(refusal.unwrap());
            assert!(!crate::exec::put_admit::skips(true, &out), "{s:?}");
        }
    }

    #[test]
    fn the_keep_is_bounded() {
        let b = book(Some(3_600_000), 1);
        let f = facts(&b);
        for i in 0..=KEEP_MAX {
            let mut g = f;
            g.content_digest = [0; 32];
            g.content_digest[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            b.record(&g, &Ok(published())).unwrap();
        }
        assert_eq!(b.kept.lock().unwrap().len(), KEEP_MAX);
        // the oldest went first
        let mut first = f;
        first.content_digest = [0; 32];
        assert!(b.reuse(&first).is_none());
    }

    #[test]
    fn a_zero_generation_has_no_book() {
        assert!(ReceiptBook::new(id(1), [1; 32], 0, None).is_none());
    }
}
