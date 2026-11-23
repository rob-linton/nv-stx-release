//! q192 G5 PR3 (part A; the SEAM-03 owner nv-stx5's and the XO's ruling): the writer of the infrastructure Pool `0x08`
//! record (`nv_stx_metadata::records::pool`), one XFS pool's registration beside the signed catalog's `pools[]` rows,
//! and the [`PoolRecordStore`] port it runs over. The reader is [`crate::infra_registry`] ([`PoolFamily`]).
//!
//! - [`insert_pool_record`]: insert-if-absent in one transaction. An absent key is written; a stored body equal to the
//!   new one is a no-op success ([`PoolInsert::AlreadyPresent`], nothing written); a stored body that differs in any
//!   field is `MD_CONFLICT` with nothing written; a stored value that does not decode is `MD_VALUE_MALFORMED`, never
//!   overwritten. There is no delete and no rewrite: a pool's registration changes only by a new pool.
//! - **Authority.** The caller is a [`PoolCaller`], the admitted identity of the process this broker runs in, built from
//!   its verified SEAM-13 `ServiceIdentity` ([`PoolCaller::of_service`]: the role and node its leaf and admission
//!   decision both name), never from a request field. Only the `storage` role writes, and only a row naming the
//!   caller's own node: a node never registers a pool for another node. Both are checked before any transaction
//!   (`MD_SCOPE_VIOLATION`, nothing read or written).
//! - **Purpose scope.** The port reaches the Pool `0x08` family only: CP-019's [`TikvAuthority`] refuses every other key
//!   (another infrastructure family included) with `MD_SCOPE_VIOLATION` before a transaction opens, as the assignment
//!   store does for its two families. No tenant or namespace `MetadataScope` reaches the family (the body has no
//!   `Record` impl), as CP-019's other infrastructure writers.
//!
//! The record advances no RoutingGeneration `0x06` (CP-019 has no writer of that row yet, as `infra_assign`). The adopt
//! route that calls the writer is a later PR; storage reads the records once at start (`infra_registry`).

use core::future::Future;

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::pool::{
    FAMILY_POOL, PoolRow, decode_pool_record, encode_pool_record, pool_prefix,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;

use crate::authority::TikvAuthority;
use crate::infra_registry::InfraFamily;

/// The store the Pool writer runs over: CP-019's `TikvAuthority` in every product build; a test's in-memory store
/// otherwise.
pub trait PoolRecordStore: Send + Sync {
    /// One transaction: reads `key`, hands its stored value (`None` when absent) to `decide`, writes the value `decide`
    /// answers (`None`: nothing) and commits; answers `decide`'s `T`. `decide`'s error rolls back with nothing written.
    /// A concurrent writer of `key` fails the commit, nothing written. Only a Pool `0x08` key is ever accepted.
    ///
    /// # Errors
    /// `decide`'s; `MD_SCOPE_VIOLATION` for a key outside `0x08`; the store's failure class (`MD_CONFLICT` for a racing
    /// writer).
    fn read_write<T, F>(
        &self,
        key: Vec<u8>,
        decide: F,
    ) -> impl Future<Output = Result<T, MdError>> + Send
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send;
}

/// The admitted identity a Pool write is made as: the role and node of the process's verified SEAM-13 identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolCaller {
    role: ServiceRole,
    node: NodeId,
}

impl PoolCaller {
    /// The caller of the process whose verified identity is `id` (its leaf and admission decision name the role and
    /// node; `nv_stx_identity::service_identity::load` checked both).
    #[must_use]
    pub fn of_service(id: &nv_stx_identity::service_identity::ServiceIdentity) -> Self {
        Self {
            role: id.role(),
            node: id.node_id(),
        }
    }

    /// A caller that no identity load made, for tests only.
    #[cfg(any(test, feature = "test-doubles"))]
    #[must_use]
    pub fn for_test(role: ServiceRole, node: NodeId) -> Self {
        Self { role, node }
    }

    /// The caller's role.
    #[must_use]
    pub fn role(&self) -> ServiceRole {
        self.role
    }

    /// The caller's node.
    #[must_use]
    pub fn node(&self) -> NodeId {
        self.node
    }
}

/// What [`insert_pool_record`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolInsert {
    /// The record was absent and is now stored.
    Inserted,
    /// An identical record was already stored; nothing was written.
    AlreadyPresent,
}

fn scope_violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// Inserts the Pool record of `row` as `caller`, if absent (module docs).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` when `caller` is not a `storage` identity or `row` names another node (nothing read or
/// written); `MD_VALUE_MALFORMED` for a row the body rules refuse, or a stored value that does not decode (never
/// overwritten); `MD_CONFLICT` when a differing record is stored (nothing written) or a racing writer committed first;
/// the store's failure class.
pub async fn insert_pool_record<S: PoolRecordStore + ?Sized>(
    store: &S,
    caller: &PoolCaller,
    row: &PoolRow,
) -> Result<PoolInsert, MdError> {
    // SEAM-03 INV-MD-02: the authority is the caller's verified identity, never the request: only storage writes a pool
    if caller.role != ServiceRole::Storage {
        tracing::warn!(
            role = ?caller.role,
            "q192: a Pool 0x08 write by a non-storage identity is refused (MD_SCOPE_VIOLATION)"
        );
        return Err(scope_violation());
    }
    // SEAM-03 INV-MD-05: the record's node is the caller's own admitted node; a node never registers another's pool
    if row.node != caller.node {
        tracing::warn!(
            field = "node_id",
            "q192: a Pool 0x08 write naming another node than the caller's is refused (MD_SCOPE_VIOLATION)"
        );
        return Err(scope_violation());
    }
    let (key, value) = encode_pool_record(row)?;
    let at = key.clone();
    let want = row.clone();
    store
        .read_write(key, move |stored| match stored {
            None => Ok((Some(value), PoolInsert::Inserted)),
            Some(bytes) => {
                let have = decode_pool_record(&at, bytes)?;
                // SEAM-03 INV-MD-16: written only over the state its writer read; a differing registration is never
                // overwritten
                if have == want {
                    Ok((None, PoolInsert::AlreadyPresent))
                } else {
                    Err(NvStxError::builder(md::MD_CONFLICT).build())
                }
            }
        })
        .await
}

/// The Pool `0x08` family as a registration source reads it ([`crate::infra_registry`]): every stored record decoded
/// into its checked [`PoolRow`].
#[derive(Clone, Copy, Debug)]
pub struct PoolFamily;

impl InfraFamily for PoolFamily {
    const FAMILY: u8 = FAMILY_POOL;
    /// 16 pools per node (the catalog's and storage's `MAX_POOLS`) for up to 1024 nodes.
    const MAX_RECORDS: u32 = 16_384;
    type Row = PoolRow;
    fn decode(key: &[u8], value: &[u8]) -> Result<PoolRow, MdError> {
        Ok(decode_pool_record(key, value)?)
    }
}

/// Whether `key` is one Pool `0x08` record's key (the port's whole purpose): the family prefix and a pool ID, nothing
/// more or less.
pub(crate) fn pool_key_admitted(key: &[u8]) -> bool {
    key.starts_with(&pool_prefix()) && nv_stx_metadata::records::pool::decode_pool_key(key).is_ok()
}

impl PoolRecordStore for TikvAuthority {
    async fn read_write<T, F>(&self, key: Vec<u8>, decide: F) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        // SEAM-03 INV-MD-02: this port's purpose is the Pool family alone; any other key (another infrastructure
        // family included) is refused before a transaction opens
        if !pool_key_admitted(&key) {
            return Err(scope_violation());
        }
        crate::infra_assign::infra_read_write(self, key, decide).await
    }
}

#[cfg(test)]
#[path = "pool_record_tests.rs"]
mod tests;
