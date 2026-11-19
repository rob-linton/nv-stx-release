//! S6.23 (b2), the SEAM-03 owner's yes (nv-stx5, 18 November 2026; XO GO): CP-019's half of the join declaration and
//! the S6.23 floor (`nv_stx_metadata::records::delete_mark`).
//!
//! - **Advertise** ([`TikvAuthority::advertise_md_capabilities`], pure half [`advertise_apply`]): at its start a (b2)
//!   core writes its own NodeMdCapabilities `0x23` row even when it is not a member, at generation 0 ("advertised, no
//!   lease"), but only while its node has no MemberLease `0x21` row (a node with one advertises with its acquire).
//! - **The floor** ([`TikvAuthority::ensure_delete_mark_floor`], pure half [`floor_apply`]): the DeleteMarkFloor `0x24`
//!   singleton is inserted only by a transaction whose own snapshot finds every member advertising both
//!   `md.cleared_at` (0x0006) and `md.delete-mark` (0x0007) at its current lease; insert-only, never deleted. The
//!   transaction locks the ClusterMembership record (an add committed after its snapshot conflicts), and every add
//!   locks the floor key (an add whose snapshot predates the floor's commit conflicts with it).
//! - **The add** ([`join_floor_apply`], in `put_cluster_membership` and the administrator's declare): once the floor
//!   exists, every node a ClusterMembership `0x22` write adds must have, in the same transaction, a `0x23` row listing
//!   both capabilities at generation 0 (no lease row) or at its current lease; else `MD_UNKNOWN_REQUIRED_CAPABILITY`
//!   (retry no) with the detail "joiner does not advertise md.delete-mark under the S6.23 floor", nothing written. An
//!   admitted add writes the row's `added_tso` (field 7), the transaction's start TSO.
//! - **The bound** ([`TikvAuthority::md_absent_bound`]): the record, every member's `0x21` and `0x23` rows and the floor
//!   at ONE snapshot, decided by `absent_bound_of`.

use nv_stx_errors::md;
use nv_stx_metadata::authority::MdError;
use nv_stx_metadata::records::cluster_membership::{
    ClusterMembership, cluster_membership_key, decode_cluster_membership,
};
use nv_stx_metadata::records::delete_mark::{
    DeleteMarkFloor, decode_delete_mark_floor, delete_mark_floor_key, encode_delete_mark_floor,
    floor_admits, joiner_admitted,
};
use nv_stx_metadata::records::member_lease::{MemberLease, decode_member_lease, member_lease_key};
use nv_stx_metadata::records::node_md_capabilities::{
    AbsentBound, NodeMdCapabilities, absent_bound_of, advertised_row, decode_node_md_capabilities,
    encode_node_md_capabilities, node_md_capabilities_key,
};
use tikv_client::{CheckLevel, TimestampExt, TransactionOptions};

use super::{KNOWN_CAPS, KeyValue, PolicySnapshot, TikvAuthority, malformed, map_client_error};

/// The detail of a joiner refused under the floor.
pub const JOINER_REFUSED: &str = "joiner does not advertise md.delete-mark under the S6.23 floor";

/// One member's rows as a gate reads them.
type Rows = Vec<(Option<MemberLease>, Option<NodeMdCapabilities>)>;

fn node_of(b: &[u8]) -> Result<[u8; 16], MdError> {
    b.try_into().map_err(|_| malformed())
}

fn lease_of(node: &[u8; 16], v: Option<&[u8]>) -> Result<Option<MemberLease>, MdError> {
    let key = member_lease_key(node)?;
    Ok(v.map(|v| decode_member_lease(&key, v))
        .transpose()?
        .map(|(l, _)| l))
}

fn caps_of(
    node: &[u8; 16],
    v: Option<&[u8]>,
) -> Result<Option<(NodeMdCapabilities, u64)>, MdError> {
    let key = node_md_capabilities_key(node)?;
    Ok(v.map(|v| decode_node_md_capabilities(&key, v))
        .transpose()?)
}

/// The pure half of [`TikvAuthority::advertise_md_capabilities`]: `node`'s generation-0 row for `instance` and `caps`
/// at `tso`, over its stored MemberLease bytes `lease` and NodeMdCapabilities bytes `stored`; `None` (nothing written)
/// when a lease row exists (generation 0 is valid only without one: the node advertises with its acquire). A stored row
/// that does not decode is refused, never overwritten.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored row the codec refuses or a new row that breaks a rule.
pub(crate) fn advertise_apply(
    node: &[u8; 16],
    instance: &[u8; 16],
    lease: Option<&[u8]>,
    stored: Option<&[u8]>,
    caps: &[u16],
    tso: u64,
) -> Result<Option<KeyValue>, MdError> {
    let key = node_md_capabilities_key(node)?;
    let stored = caps_of(node, stored)?;
    // the stored lease row is decoded too: a row that does not decode is never read as "no lease"
    if lease_of(node, lease)?.is_some() {
        return Ok(None);
    }
    let revision = match &stored {
        None => 1,
        Some((_, rev)) => rev.checked_add(1).ok_or_else(malformed)?,
    };
    let row = advertised_row(node, instance, caps, tso, stored.as_ref().map(|(c, _)| c))?;
    let value = encode_node_md_capabilities(&key, &row, revision)?;
    // SEAM-03 INV-MD-05: a writer never stores what the reader refuses
    decode_node_md_capabilities(&key, &value)?;
    Ok(Some((key, value)))
}

/// The pure half of the floor's insert: over the stored floor bytes `stored` (`Some`: the floor exists, answered with
/// nothing to write) and one snapshot's membership (`record`, `rows`), the floor `{tso}` to insert when
/// [`floor_admits`] (every member advertises 0x0006 and 0x0007 at its current lease), else nothing.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a stored floor that does not decode (never overwritten).
pub(crate) fn floor_apply(
    stored: Option<&[u8]>,
    record: Option<(&ClusterMembership, u64)>,
    rows: &[(Option<MemberLease>, Option<NodeMdCapabilities>)],
    tso: u64,
) -> Result<(Option<u64>, Option<KeyValue>), MdError> {
    let key = delete_mark_floor_key()?;
    if let Some(v) = stored {
        return Ok((Some(decode_delete_mark_floor(&key, v)?.floor_tso), None));
    }
    // SEAM-03 INV-MD-39: the floor is derived from the gate over BOTH capabilities at this snapshot, never from rows
    // existing alone
    if !floor_admits(record, rows) {
        return Ok((None, None));
    }
    let value = encode_delete_mark_floor(&key, &DeleteMarkFloor { floor_tso: tso })?;
    decode_delete_mark_floor(&key, &value)?;
    Ok((Some(tso), Some((key, value))))
}

/// The nodes `new` names that `old` does not (all of them when there is no stored record).
#[must_use]
pub(crate) fn added_nodes(
    old: Option<&ClusterMembership>,
    new: &ClusterMembership,
) -> Vec<Vec<u8>> {
    new.members
        .iter()
        .filter(|m| old.is_none_or(|o| !o.members.iter().any(|p| p.node == m.node)))
        .map(|m| m.node.clone())
        .collect()
}

/// One joiner as the add transaction read it: its node, MemberLease bytes and NodeMdCapabilities bytes.
pub(crate) type Joiner<'a> = (&'a [u8; 16], Option<&'a [u8]>, Option<&'a [u8]>);

/// The owned form of a [`Joiner`] as the transaction's reads return it.
pub(crate) type JoinerRead = ([u8; 16], Option<Vec<u8>>, Option<Vec<u8>>);

/// The pure half of the add's floor rule: with no floor (`floor` `None`) nothing is checked or written; with one, each
/// joiner must be [`joiner_admitted`] (else `MD_UNKNOWN_REQUIRED_CAPABILITY`, [`JOINER_REFUSED`], and nothing is
/// written) and its row is rewritten with `added_tso` = `tso` at the next revision.
///
/// # Errors
/// `MD_UNKNOWN_REQUIRED_CAPABILITY` (retry no) for a joiner the floor refuses; `MD_VALUE_MALFORMED` for a stored floor,
/// lease or capabilities row that does not decode (never overwritten).
pub(crate) fn join_floor_apply(
    floor: Option<&[u8]>,
    joiners: &[Joiner<'_>],
    tso: u64,
) -> Result<Vec<KeyValue>, MdError> {
    let Some(f) = floor else {
        return Ok(Vec::new());
    };
    decode_delete_mark_floor(&delete_mark_floor_key()?, f)?;
    let mut writes = Vec::with_capacity(joiners.len());
    for (node, lease, caps) in joiners {
        let lease = lease_of(node, *lease)?;
        let stored = caps_of(node, *caps)?;
        // SEAM-03 INV-MD-39: under the floor only a joiner that advertises md.delete-mark (and md.cleared_at) is added,
        // so every DELETE it makes without an order stamp writes its bucket's mark
        if !joiner_admitted(stored.as_ref().map(|(c, _)| c), lease.as_ref()) {
            tracing::warn!(
                has_row = stored.is_some(),
                has_lease = lease.is_some(),
                "S6.23 (b2): a joiner that does not advertise md.delete-mark under the S6.23 floor was refused; nothing \
                 written"
            );
            return Err(super::membership_declare::detailed(
                md::MD_UNKNOWN_REQUIRED_CAPABILITY,
                JOINER_REFUSED.to_owned(),
            ));
        }
        let Some((row, rev)) = stored else {
            return Err(malformed());
        };
        let key = node_md_capabilities_key(node)?;
        let next = NodeMdCapabilities {
            added_tso: tso,
            ..row
        };
        let value =
            encode_node_md_capabilities(&key, &next, rev.checked_add(1).ok_or_else(malformed)?)?;
        decode_node_md_capabilities(&key, &value)?;
        writes.push((key, value));
    }
    Ok(writes)
}

impl TikvAuthority {
    /// S6.23 (b2) (module docs "Advertise"): writes `node`'s generation-0 NodeMdCapabilities row for `instance` with this
    /// binary's [`KNOWN_CAPS`], in one optimistic transaction that reads its MemberLease and capabilities rows; nothing
    /// when a lease row exists. Answers whether the row was written.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` (a stored row that does not decode); `MD_CONFLICT` (a racing writer, such as its own
    /// acquire); the metadata store's. Nothing is written on any of them.
    pub async fn advertise_md_capabilities(
        &self,
        node: nv_stx_types::id::NodeId,
        instance: [u8; 16],
    ) -> Result<bool, MdError> {
        let n = *node.as_bytes();
        let lkey = member_lease_key(&n)?;
        let ckey = node_md_capabilities_key(&n)?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let tso = txn.start_timestamp().version();
        if let Some(a) = &active {
            a.started(tso);
        }
        let mut read = Vec::with_capacity(2);
        for k in [&lkey, &ckey] {
            match txn.get(k.clone()).await {
                Ok(v) => read.push(v),
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(map_client_error(&e, None));
                }
            }
        }
        let [l, c] = <[Option<Vec<u8>>; 2]>::try_from(read).map_err(|_| malformed())?;
        let write =
            match advertise_apply(&n, &instance, l.as_deref(), c.as_deref(), KNOWN_CAPS, tso) {
                Ok(w) => w,
                Err(e) => {
                    let _ = txn.rollback().await;
                    return Err(e);
                }
            };
        let Some((k, v)) = write else {
            let _ = txn.rollback().await;
            return Ok(false);
        };
        // a lease written concurrently (its acquire writes the capabilities row too) conflicts on that row at commit
        if let Err(e) = txn.put(k, v).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        match txn.commit().await {
            Ok(_) => Ok(true),
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// S6.23 (b2) (module docs "The floor"): the S6.23 floor's TSO, inserting it when absent and admitted. A cheap
    /// snapshot check of both gates runs first (no locks while a member is not capable); then ONE optimistic
    /// transaction reads the floor, the record and every member's rows at its start timestamp, locks the record key,
    /// and inserts `{floor_tso: start TSO}` when [`floor_admits`]. Answers `None` while the floor may not be written.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` (a row that does not decode); `MD_CONFLICT` (a membership write or another floor writer
    /// racing it: retried by the caller's next pass); the metadata store's. Nothing is written on any of them.
    pub async fn ensure_delete_mark_floor(&self) -> Result<Option<u64>, MdError> {
        use nv_stx_metadata::records::binding_settings::{CLEARED_AT_CAP, DELETE_MARK_CAP};
        let fkey = delete_mark_floor_key()?;
        {
            let (_, mut snap) = self.snapshot_at(None).await?;
            if let Some(v) = PolicySnapshot::get(&mut snap, fkey.clone()).await? {
                return Ok(Some(decode_delete_mark_floor(&fkey, &v)?.floor_tso));
            }
        }
        for cap in [CLEARED_AT_CAP, DELETE_MARK_CAP] {
            if !self.md_capability_gate(cap, None).await?.all_capable {
                return Ok(None);
            }
        }
        let rkey = cluster_membership_key()?;
        let active = self.gc_enter()?;
        let mut txn = self
            .client
            .begin_with_options(TransactionOptions::new_optimistic().drop_check(CheckLevel::Warn))
            .await
            .map_err(|e| map_client_error(&e, None))?;
        let tso = txn.start_timestamp().version();
        if let Some(a) = &active {
            a.started(tso);
        }
        let read = async {
            let floor = txn
                .get(fkey.clone())
                .await
                .map_err(|e| map_client_error(&e, None))?;
            // SEAM-03 INV-MD-16: the record is locked: an add committed after this snapshot conflicts with the floor
            let record = txn
                .get_for_update(rkey.clone())
                .await
                .map_err(|e| map_client_error(&e, None))?;
            let record = record
                .map(|v| decode_cluster_membership(&rkey, &v))
                .transpose()?;
            let mut rows: Rows = Vec::new();
            if let Some((r, _)) = &record {
                for m in &r.members {
                    let node = node_of(&m.node)?;
                    let l = txn
                        .get(member_lease_key(&node)?)
                        .await
                        .map_err(|e| map_client_error(&e, None))?;
                    let c = txn
                        .get(node_md_capabilities_key(&node)?)
                        .await
                        .map_err(|e| map_client_error(&e, None))?;
                    rows.push((
                        lease_of(&node, l.as_deref())?,
                        caps_of(&node, c.as_deref())?.map(|(c, _)| c),
                    ));
                }
            }
            floor_apply(
                floor.as_deref(),
                record.as_ref().map(|(r, rev)| (r, *rev)),
                &rows,
                tso,
            )
        }
        .await;
        let (floor, write) = match read {
            Ok(a) => a,
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        };
        let Some((k, v)) = write else {
            let _ = txn.rollback().await;
            return Ok(floor);
        };
        if let Err(e) = txn.put(k, v).await {
            let _ = txn.rollback().await;
            return Err(map_client_error(&e, None));
        }
        match txn.commit().await {
            Ok(_) => {
                tracing::info!(
                    floor_tso = tso,
                    "S6.23 (b2): the S6.23 floor is written; from now on a joiner must advertise md.delete-mark"
                );
                Ok(floor)
            }
            Err(e) => {
                let _ = txn.rollback().await;
                Err(map_client_error(&e, None))
            }
        }
    }

    /// S6.23 (b2) (module docs "The bound"): the [`AbsentBound`] for `cap` (own `own`), the record, every member's
    /// MemberLease and NodeMdCapabilities rows and the floor read at ONE fresh snapshot. No record: closed. A read only.
    ///
    /// # Errors
    /// A row that does not decode (the caller then holds every such carrier); the metadata store's.
    pub async fn md_absent_bound(
        &self,
        cap: u16,
        own: Option<nv_stx_types::id::NodeId>,
    ) -> Result<AbsentBound, MdError> {
        let rkey = cluster_membership_key()?;
        let fkey = delete_mark_floor_key()?;
        let (_, mut snap) = self.snapshot_at(None).await?;
        let Some(v) = PolicySnapshot::get(&mut snap, rkey.clone()).await? else {
            return Ok(AbsentBound::closed());
        };
        let (record, revision) = decode_cluster_membership(&rkey, &v)?;
        let floor = match PolicySnapshot::get(&mut snap, fkey.clone()).await? {
            None => None,
            Some(v) => Some(decode_delete_mark_floor(&fkey, &v)?.floor_tso),
        };
        let mut rows: Rows = Vec::with_capacity(record.members.len());
        for m in &record.members {
            let node = node_of(&m.node)?;
            let l = PolicySnapshot::get(&mut snap, member_lease_key(&node)?).await?;
            let c = PolicySnapshot::get(&mut snap, node_md_capabilities_key(&node)?).await?;
            rows.push((
                lease_of(&node, l.as_deref())?,
                caps_of(&node, c.as_deref())?.map(|(c, _)| c),
            ));
        }
        Ok(absent_bound_of(
            Some((&record, revision)),
            &rows,
            cap,
            own.as_ref().map(nv_stx_types::id::NodeId::as_bytes),
            floor,
        ))
    }

    /// S6.23 (b2) (module docs "The add"): inside an add's transaction `txn`, the floor key read with a lock (an add
    /// whose snapshot predates the floor's commit conflicts) and, when the floor exists, each node of `added` with its
    /// MemberLease and NodeMdCapabilities rows, then [`join_floor_apply`] at `tso`. Answers the rows to write.
    ///
    /// # Errors
    /// As [`join_floor_apply`]; the store's (the caller rolls back).
    pub(crate) async fn join_floor_writes(
        txn: &mut tikv_client::Transaction,
        added: &[Vec<u8>],
        tso: u64,
    ) -> Result<Vec<KeyValue>, MdError> {
        let (floor, read) = Self::join_floor_reads(txn, added).await?;
        let joiners = joiners_of(&read);
        join_floor_apply(floor.as_deref(), &joiners, tso)
    }

    /// The reads of [`Self::join_floor_writes`] inside `txn`, all locked: the floor key, then (only when the floor
    /// exists) each node of `added` with its MemberLease and NodeMdCapabilities rows. SKEW-STALE-READ: the product
    /// node's own write reads through this and plans its writes purely (`authority::product_membership_floor_apply`).
    ///
    /// # Errors
    /// A zero or malformed node ID; the store's (the caller rolls back).
    pub(crate) async fn join_floor_reads(
        txn: &mut tikv_client::Transaction,
        added: &[Vec<u8>],
    ) -> Result<(Option<Vec<u8>>, Vec<JoinerRead>), MdError> {
        let fkey = delete_mark_floor_key()?;
        let floor = txn
            .get_for_update(fkey)
            .await
            .map_err(|e| map_client_error(&e, None))?;
        if floor.is_none() || added.is_empty() {
            return Ok((floor, Vec::new()));
        }
        let mut read: Vec<JoinerRead> = Vec::with_capacity(added.len());
        for n in added {
            let node = node_of(n)?;
            let l = txn
                .get_for_update(member_lease_key(&node)?)
                .await
                .map_err(|e| map_client_error(&e, None))?;
            let c = txn
                .get_for_update(node_md_capabilities_key(&node)?)
                .await
                .map_err(|e| map_client_error(&e, None))?;
            read.push((node, l, c));
        }
        Ok((floor, read))
    }
}

/// The borrowed [`Joiner`]s of what [`TikvAuthority::join_floor_reads`] read.
pub(crate) fn joiners_of(read: &[JoinerRead]) -> Vec<Joiner<'_>> {
    read.iter()
        .map(|(n, l, c)| (n, l.as_deref(), c.as_deref()))
        .collect()
}

#[cfg(test)]
#[path = "delete_mark_floor_tests.rs"]
mod tests;
