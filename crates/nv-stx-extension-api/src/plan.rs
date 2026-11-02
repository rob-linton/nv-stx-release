//! Pipeline plan types (SEAM-16 §3.10.1, the §3.1 home `plan.rs`).
//!
//! These live in L2 so that `nv-stx-kernel` (guard G5) and `nv-stx-object-io` (W1) can name them without the L4 host.
//! `nv-stx-extension::resolver` builds and caches them.
//!
//! Staging (SEAM-16 0.15): `PlanOperation` and `PlanRef` are complete. `PipelinePlan` and `PlanStep` carry only the
//! fields the resolver prototype builds today; the other §3.10.1 fields (bucket, generations, operation, required gates,
//! byte hooks, worker requirements, release digest, mode, deadline, budget, capabilities, selectors) arrive with the
//! resolver-backed dispatcher (WP-D1-07). The binding identifier is a type parameter, `BindingId` by default, so the
//! resolver's tests and harness can use plain integers.

use std::sync::Arc;

use nv_stx_types::id::BindingId;

use crate::hooks::{FailurePolicy, HookId};

/// The operation a plan is resolved for (SEAM-16 §3.10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlanOperation {
    /// PutObject.
    Put,
    /// CreateMultipartUpload.
    CreateMultipart,
    /// UploadPart.
    UploadPart,
    /// CompleteMultipartUpload.
    Complete,
    /// CopyObject.
    Copy,
    /// GetObject.
    Get,
    /// HeadObject.
    Head,
    /// ListObjects.
    List,
    /// DeleteObject.
    Delete,
    /// A metadata or tag change.
    MutateMetadata,
    /// Publication of a derived output.
    DeriveOutput,
    /// A restore.
    Restore,
    /// An import.
    Import,
}

impl PlanOperation {
    /// Every operation, in §3.10.1 order.
    pub const ALL: [PlanOperation; 13] = [
        PlanOperation::Put,
        PlanOperation::CreateMultipart,
        PlanOperation::UploadPart,
        PlanOperation::Complete,
        PlanOperation::Copy,
        PlanOperation::Get,
        PlanOperation::Head,
        PlanOperation::List,
        PlanOperation::Delete,
        PlanOperation::MutateMetadata,
        PlanOperation::DeriveOutput,
        PlanOperation::Restore,
        PlanOperation::Import,
    ];
}

/// One step of a pipeline plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep<B = BindingId> {
    /// The binding that subscribed.
    pub binding: B,
    /// The hook.
    pub hook: HookId,
    /// Whether the gate is required.
    pub required: bool,
    /// What happens on timeout, error or crash.
    pub failure: FailurePolicy,
}

/// The resolved pipeline plan of one bucket and operation.
#[derive(Debug, PartialEq, Eq)]
pub struct PipelinePlan<B = BindingId> {
    steps: Vec<PlanStep<B>>,
}

impl<B> Default for PipelinePlan<B> {
    fn default() -> Self {
        PipelinePlan { steps: Vec::new() }
    }
}

impl<B> PipelinePlan<B> {
    /// A plan of these steps, in owner order, then hook order. The resolver checks them before it builds one.
    pub fn new(steps: Vec<PlanStep<B>>) -> Self {
        PipelinePlan { steps }
    }

    /// Whether no binding applies.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The steps in owner order, then hook order.
    pub fn steps(&self) -> &[PlanStep<B>] {
        &self.steps
    }
}

/// A resolved plan as `HookDispatcher::plan()` returns it (SEAM-16 0.14 §3.20.2).
#[derive(Debug, PartialEq, Eq)]
pub enum PlanRef<B = BindingId> {
    /// No enabled binding: the empty plan, as a value. It shares no counter with any other request (INV-EXT-77).
    Empty,
    /// A bound bucket's plan.
    Bound(Arc<PipelinePlan<B>>),
}

// by hand: cloning a `PlanRef` clones at most an `Arc`, so it needs no `B: Clone`
impl<B> Clone for PlanRef<B> {
    fn clone(&self) -> Self {
        match self {
            PlanRef::Empty => PlanRef::Empty,
            PlanRef::Bound(p) => PlanRef::Bound(Arc::clone(p)),
        }
    }
}

impl<B> PlanRef<B> {
    /// Whether no binding applies (the empty-plan fast path).
    pub fn is_empty(&self) -> bool {
        matches!(self, PlanRef::Empty)
    }

    /// The steps in owner order, then hook order; none for the empty plan.
    pub fn steps(&self) -> &[PlanStep<B>] {
        match self {
            PlanRef::Empty => &[],
            PlanRef::Bound(p) => p.steps(),
        }
    }
}
