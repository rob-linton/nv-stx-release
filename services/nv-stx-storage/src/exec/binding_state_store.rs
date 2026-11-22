//! S85: the product binding state store, SEAM-16 §3.12.4 `state_get` / `state_compare_exchange` (capability
//! `state.private`) over SEAM-03 MD family 0x85 BindingState, behind the broker's sync [`StateStore`].
//!
//! The product resolver builds one store per binding worker, only for a binding whose grant includes `state.private`
//! ([`super::resolver`]), from the binding as the request scope that resolved it read it: its tenant, namespace,
//! bucket and binding ID. The worker names only a key, never a binding, so it reaches no other binding's state.
//! Rules:
//! - **Scope.** Each call builds a fresh `BindingState` scope (`MetadataScope::for_binding_state`) with a fresh
//!   storage-kernel CommitId (its reconcile identity) and a [`STATE_CALL_DEADLINE`]; this file is the constructor's one
//!   product caller (`cargo xtask ci --only layers`). CP-019 then checks the binding is `Active` in the same transaction
//!   ([`nv_stx_cp_019_tikv_metadata::binding_state`]).
//! - **No nested runtime.** The broker serves state calls synchronously inside an invocation, and workers are invoked
//!   from threads already inside the runtime's `block_on` (the committed feed, the development gate paths). So a call
//!   never blocks on the runtime from the calling thread: it runs its MD future on a scoped helper thread
//!   (`Handle::block_on` there), bounded by [`STATE_CALL_DEADLINE`] plus a margin, and joins it. The process runtime
//!   is multi-threaded, so its I/O driver runs while the calling thread waits.
//! - **Answers.** A version mismatch is `CasOutcome::Mismatch` (0 for an absent key), never an error. A binding that is
//!   not `Active` (or absent, or a row that is not its own) is `EXT_BINDING_SUSPENDED` to the worker: the worker's own
//!   binding, so nothing about another binding is told. A key or value outside the §3.12.4 bounds is
//!   `EXT_WORKER_RESOURCE_EXCEEDED`. Every other failure (quorum, deadline, an undetermined commit that could not be
//!   settled, the helper thread) is `EXT_DEPENDENCY_UNAVAILABLE`, never an absent answer.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::binding_state::{StateCas, compare_exchange_state, get_state};
use nv_stx_errors::{Deadline, ErrorCode, err, md};
use nv_stx_extension::broker::state::{CasOutcome, MAX_STATE_VALUE, StateStore, key_ok};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_metadata::authority::{MdError, MetadataAuthority, MetadataScope};
use nv_stx_types::id::{BindingId, BucketId, CommitId, NamespaceId, TenantId};
use tokio::runtime::Handle;

/// The deadline of one state call's metadata transaction (and of its settling read).
pub(crate) const STATE_CALL_DEADLINE: Duration = Duration::from_secs(2);

/// How long past [`STATE_CALL_DEADLINE`] the helper thread may run before the call is answered unavailable.
const HELPER_MARGIN: Duration = Duration::from_millis(500);

/// The binding a store serves, as the request scope that resolved it read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StateBinding {
    pub(crate) tenant: TenantId,
    pub(crate) namespace: NamespaceId,
    pub(crate) bucket: BucketId,
    pub(crate) binding: BindingId,
}

/// Opens the state store of one binding (the resolver's grant asks it at each worker launch).
pub(crate) trait StateSource: Send + Sync {
    fn open(&self, at: StateBinding) -> Box<dyn StateStore>;
}

/// The product source: the process's one metadata authority and runtime.
pub(crate) struct BindingStates<A> {
    authority: Arc<A>,
    rt: Handle,
}

impl<A> BindingStates<A> {
    pub(crate) fn new(authority: Arc<A>, rt: Handle) -> Self {
        Self { authority, rt }
    }
}

impl<A> StateSource for BindingStates<A>
where
    A: MetadataAuthority + Send + Sync + 'static,
    for<'t> A::Txn<'t>: Send,
{
    fn open(&self, at: StateBinding) -> Box<dyn StateStore> {
        Box::new(BindingStateStore {
            authority: Arc::clone(&self.authority),
            rt: self.rt.clone(),
            at,
        })
    }
}

/// One binding's product state store (module docs).
pub(crate) struct BindingStateStore<A> {
    authority: Arc<A>,
    rt: Handle,
    at: StateBinding,
}

// The state is the binding's data: `Debug` names the binding, never a key or a value.
impl<A> std::fmt::Debug for BindingStateStore<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingStateStore")
            .field("binding", &self.at.binding)
            .finish_non_exhaustive()
    }
}

/// A fresh storage-kernel CommitId (SEAM-02 kind 0x0013): one call's reconcile identity.
fn mint_commit() -> Option<CommitId> {
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
    nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
        &mut entropy,
    )
    .ok()
}

/// The worker's answer for a metadata refusal (module docs).
fn ext_error(code: ErrorCode) -> ExtError {
    if code == err::ERR_CONCEALED_NOT_FOUND {
        tracing::info!("binding state: the binding is not Active; the state call is refused");
        ExtError::BindingSuspended
    } else if code == md::MD_KEY_MALFORMED || code == md::MD_BOUND_EXCEEDED {
        ExtError::WorkerResourceExceeded
    } else {
        tracing::warn!(%code, "binding state: the metadata call failed; the state call is unavailable");
        ExtError::DependencyUnavailable
    }
}

impl<A> BindingStateStore<A>
where
    A: MetadataAuthority + Send + Sync + 'static,
    for<'t> A::Txn<'t>: Send,
{
    /// The `BindingState` scope of one call: this store's binding, a fresh CommitId, a fresh deadline.
    fn scope(&self) -> Result<MetadataScope, ExtError> {
        let commit = mint_commit().ok_or_else(|| {
            tracing::error!(
                "binding state: no CommitId could be minted; the state call is unavailable"
            );
            ExtError::DependencyUnavailable
        })?;
        // SEAM-03 INV-MD-02: the scope is the broker session's verified binding, never a worker's field
        Ok(MetadataScope::for_binding_state(
            self.at.tenant,
            self.at.namespace,
            self.at.bucket,
            self.at.binding,
            commit,
            Deadline::after(Instant::now(), STATE_CALL_DEADLINE),
        ))
    }

    /// Runs `call`'s future to completion on a scoped helper thread, never on the calling thread (module docs).
    fn on_helper<'a, T, F>(&'a self, call: impl FnOnce(&'a A) -> F + Send) -> Result<T, ExtError>
    where
        F: Future<Output = Result<T, MdError>>,
        T: Send,
    {
        let authority: &'a A = &self.authority;
        let rt = &self.rt;
        let ran = std::thread::scope(|s| {
            let helper = std::thread::Builder::new()
                .name("ext-state".into())
                .spawn_scoped(s, move || {
                    rt.block_on(async {
                        tokio::time::timeout(STATE_CALL_DEADLINE + HELPER_MARGIN, call(authority))
                            .await
                    })
                });
            match helper {
                Ok(h) => h.join().ok(),
                Err(_) => None,
            }
        });
        match ran {
            Some(Ok(Ok(v))) => Ok(v),
            Some(Ok(Err(e))) => Err(ext_error(e.code())),
            Some(Err(_)) => {
                tracing::warn!(
                    "binding state: the metadata call outlived its bound; the state call is unavailable"
                );
                Err(ExtError::DependencyUnavailable)
            }
            None => {
                tracing::error!(
                    "binding state: the helper thread failed; the state call is unavailable"
                );
                Err(ExtError::DependencyUnavailable)
            }
        }
    }
}

impl<A> StateStore for BindingStateStore<A>
where
    A: MetadataAuthority + Send + Sync + 'static,
    for<'t> A::Txn<'t>: Send,
{
    fn get(&self, key: &[u8]) -> Result<Option<(u64, Vec<u8>)>, ExtError> {
        if !key_ok(key) {
            return Err(ExtError::WorkerResourceExceeded);
        }
        let scope = self.scope()?;
        self.on_helper(|a| get_state(a, &scope, key))
    }

    fn compare_exchange(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, ExtError> {
        if !key_ok(key) || value.len() > MAX_STATE_VALUE {
            return Err(ExtError::WorkerResourceExceeded);
        }
        let scope = self.scope()?;
        let outcome =
            self.on_helper(|a| compare_exchange_state(a, &scope, key, expected, value))?;
        Ok(match outcome {
            StateCas::Swapped(v) => CasOutcome::Swapped(v),
            StateCas::Mismatch(v) => CasOutcome::Mismatch(v),
        })
    }
}

#[cfg(test)]
mod tests;
