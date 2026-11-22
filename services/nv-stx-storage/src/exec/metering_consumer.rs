//! WP-D3-02 task 2: CP-023's mandatory outbox consumer `cp023.metering` (SEAM-03 §3.12; SEAM-25 §3.10, OD-BIL-11).
//!
//! The consumer is registered for one class, `metering.evidence`, in every partition of every namespace this node
//! serves, once at the node's start: a bed start through `register_at_start` (beside the built-in index pass), a
//! product start through the scoped purpose-49 registration over its assigned namespaces
//! (`scc_metadata::consumer_register`). The registration is this module's constant, never a value a request carries.
//! Its reader is CP-023's intake; until it acknowledges, the registration holds the outbox retention trim at the first
//! `metering.evidence` event it has not acknowledged (object-io `trim_outbox`'s class-held consumers, [`HELD`]), so no
//! evidence is trimmed before CP-023 reads it. Events of other classes before that point are trimmed as before; a
//! partition with no metering evidence trims as it did. A namespace with no row yet (one created or assigned after the
//! start) is held the same way: no row is cursor 0, and the next start registers it.
#[cfg(any(test, feature = "bed-config-source"))]
use nv_stx_errors::NvStxError;
use nv_stx_metadata::outbox::EventClass;
#[cfg(any(test, feature = "bed-config-source"))]
use nv_stx_types::NamespaceScope;

/// The consumer's ID (SEAM-25 §3.10; SEAM-03 `outbox.v1.proto`'s mandatory consumers).
pub(crate) const CONSUMER: &str = "cp023.metering";

/// The classes it registers: `metering.evidence` only (SEAM-25 INV-BIL-29: it never receives object events).
pub(crate) const CLASSES: [EventClass; 1] = [EventClass::MeteringEvidence];

/// The retention trim's class-held consumers: this one holds only events of its class.
pub(crate) const HELD: [(&str, EventClass); 1] = [(CONSUMER, EventClass::MeteringEvidence)];

/// The store side of [`register_at_start`] (the BED start's): registers `consumer` for `classes` in every outbox
/// partition of `ns` (SEAM-03 `consumer_registration`: absent rows written, rows of the same classes kept, other classes
/// `MD_CONFLICT`) and returns how many rows it wrote. The bed's is CP-019's `TikvAuthority::bed_register_outbox_consumer`
/// (no request context exists at start, so no `MetadataScope`). A product start never uses it: it registers through the
/// scoped purpose-49 grant over its assigned namespaces (`scc_metadata::consumer_register`, S4.20 P1b-2a).
#[cfg(any(test, feature = "bed-config-source"))]
pub(crate) trait StartRegister {
    fn register_consumer(
        &self,
        ns: &NamespaceScope,
        consumer: &str,
        mandatory: bool,
        classes: &[EventClass],
        updated_ns: i64,
    ) -> impl core::future::Future<Output = Result<usize, NvStxError>> + Send;
}

#[cfg(feature = "bed-config-source")]
impl StartRegister for nv_stx_cp_019_tikv_metadata::authority::TikvAuthority {
    fn register_consumer(
        &self,
        ns: &NamespaceScope,
        consumer: &str,
        mandatory: bool,
        classes: &[EventClass],
        updated_ns: i64,
    ) -> impl core::future::Future<Output = Result<usize, NvStxError>> + Send {
        self.bed_register_outbox_consumer(ns, consumer, mandatory, classes, updated_ns)
    }
}

/// Run once when the node starts, before it serves: registers [`CONSUMER`] (mandatory, [`CLASSES`]) in every
/// partition of every namespace in `namespaces`. A registration already stored is kept, so a restart writes nothing.
/// `updated_ns` is the rows' advisory write time. Returns how many rows it wrote.
///
/// # Errors
/// The store's, unchanged (`MD_CONFLICT` for a stored registration of other classes); the caller refuses the start.
#[cfg(any(test, feature = "bed-config-source"))]
pub(crate) async fn register_at_start<S: StartRegister>(
    store: &S,
    namespaces: &[NamespaceScope],
    updated_ns: i64,
) -> Result<usize, NvStxError> {
    let mut written = 0usize;
    for ns in namespaces {
        // SEAM-25 INV-BIL-29: the consumer registers metering.evidence only, so it is never served an object event
        let n = store
            .register_consumer(ns, CONSUMER, true, &CLASSES, updated_ns)
            .await?;
        written = written.saturating_add(n);
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
