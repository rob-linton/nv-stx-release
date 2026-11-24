//! `PublicationSink`: the only way derived output is published (SEAM-16 §3.15; INV-EXT-26). WP-D2-05 slice 1.
//!
//! OD-EXT-01 interim (a), 6 November 2026: the trait lives here and `nv-stx-storage` implements and wires it. The
//! kernel side rechecks authority, locks, retention, quota, encryption and fencing and publishes through the ordinary
//! SEAM-05 publication (`PublishDerivedOutput`, the same final gates as a PUT); a provider only proposes.
//!
//! Slice 1 carries one inline output per `object.committed` job, into the source object's bucket under
//! [`GENERATED_PREFIX`]. [`DerivedOutput::check`] holds the bounds both the provider side and the kernel apply before
//! any publication work (nv-stx6's minor-2 conditions, 9 November 2026).

use core::future::Future;
use core::pin::Pin;

use nv_stx_errors::ErrorCode;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, DestinationGrantId, PrincipalId};
use nv_stx_types::name::ObjectKey;

use crate::errors::ExtError;

/// The generated prefix every derived output's key starts with. The `object.committed` feed never dispatches an event
/// under it (SEAM-16 INV-EXT-35, own outputs excluded: an output never re-triggers a binding), and an output key outside
/// it is refused, so no chain source → output → output exists.
pub const GENERATED_PREFIX: &[u8] = b".nvstx-derived/";
/// The largest inline output body. The provider channel's `max_body` bounds the whole reply too, and the smaller wins.
pub const MAX_OUTPUT_BODY: usize = 1 << 20;
/// The largest output `Content-Type`.
pub const MAX_CONTENT_TYPE: usize = 256;

/// Whether `key` is under [`GENERATED_PREFIX`].
pub fn is_generated(key: &[u8]) -> bool {
    key.starts_with(GENERATED_PREFIX)
}

/// One derived output a provider proposed: the key it is published at, its `Content-Type` and its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DerivedOutput {
    /// The output's object key (SEAM-02 `ObjectKey` bytes), under [`GENERATED_PREFIX`].
    pub key: Vec<u8>,
    /// Its `Content-Type`; empty for none.
    pub content_type: Vec<u8>,
    /// Its bytes.
    pub body: Vec<u8>,
}

impl core::fmt::Debug for DerivedOutput {
    /// Never the body (provider output is untrusted data, INV-EXT-62): only its length.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedOutput")
            .field("key_len", &self.key.len())
            .field("content_type_len", &self.content_type.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl DerivedOutput {
    /// The bounds of an output proposed for the object at `source_key`: a valid SEAM-02 `ObjectKey` under
    /// [`GENERATED_PREFIX`] and never `source_key`; a `Content-Type` of at most [`MAX_CONTENT_TYPE`] bytes with no
    /// control character; a body of at most [`MAX_OUTPUT_BODY`] bytes.
    ///
    /// # Errors
    /// `ProviderUnavailable` (a broken provider) for the first bound it breaks; nothing may be published from it.
    pub fn check(&self, source_key: &[u8]) -> Result<(), ExtError> {
        let key_ok = ObjectKey::from_wire_bytes(&self.key).is_ok()
            && is_generated(&self.key)
            && self.key.len() > GENERATED_PREFIX.len()
            && self.key != source_key;
        let type_ok = self.content_type.len() <= MAX_CONTENT_TYPE
            && self.content_type.iter().all(|&b| (0x20..0x7F).contains(&b));
        if key_ok && type_ok && self.body.len() <= MAX_OUTPUT_BODY {
            Ok(())
        } else {
            Err(ExtError::ProviderUnavailable)
        }
    }
}

/// The job a publication runs under and the fence its lease holds (SEAM-16 §3.18.2): the kernel checks it inside the
/// publication transaction (INV-EXT-33), so a cancelled or taken-over job publishes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobFence {
    /// The job's ID bytes (`jb`).
    pub job: [u8; 16],
    /// The fence its lease was claimed at.
    pub fence: u64,
}

/// A derived output proposed for publication (SEAM-16 §3.15 `DerivedOutputProposal`, slice 1 subset: inline bytes,
/// the source object's bucket, key and generation; the sink decides whether a lineage record is written).
#[derive(Clone, Debug)]
pub struct DerivedOutputProposal {
    /// The source object's bucket, from the committed event (kernel authority, never provider input).
    pub bucket: BucketId,
    /// The source object's key.
    pub source_key: Vec<u8>,
    /// (S3.5 slice 3b-ii) The source version's InternalGenerationId, from the committed event (kernel authority, never
    /// provider input): the exact version a lineage record names.
    pub source_generation: [u8; 16],
    /// (S3.9 P5, SEAM-16 owner nv-stx6's ruling (c)) The source version's public S3 `versionId` (SEAM-02 OD-DM-02
    /// form; its kind is the variant), filled by the host from the delivery's own version row (kernel authority, never
    /// provider input); `None` when the row was absent when the event was read (the version was deleted before the
    /// job), which the sink refuses: no output, never another version substituted.
    pub source_version: Option<nv_stx_types::version::PublicVersionId>,
    /// The output.
    pub output: DerivedOutput,
    /// The job's §3.18.3 idempotency key.
    pub idempotency: [u8; 32],
    /// The job and fence it runs under.
    pub job: JobFence,
    /// (S4.7, SEAM-14 §3.16 "invoking or explicitly delegated service principal") The principal whose request caused
    /// the job: the source version's `owner_principal`, read by the kernel with the committed event (never provider
    /// input); `None` when the version names none. In a bucket with folders the kernel decides the output's creation
    /// for it, and `None` is refused there.
    pub invoker: Option<PrincipalId>,
    /// (S3.5 part (c)) Where the output's DestinationGrant pointer comes from: the job's binding as the kernel read it
    /// with the committed event (never provider input), or the host's own when the job runs under no binding record.
    pub grant: OutputGrant,
}

/// (S3.5 part (c), SEAM-16 §3.8 `output`, SEAM-14 §3.16) The source of a derived output's DestinationGrant pointer. A
/// pointer only: the sink reads the grant's record in each publication attempt and the record is the authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputGrant {
    /// The job runs under no PluginBinding record: the sink's own pointer (a development bed's configured one; a
    /// product sink has none, so the output is refused).
    Host,
    /// The job runs under a PluginBinding: its field 17 `output.destination_grant` (`grant`, `None` when the binding
    /// names no output; the host's pointer never stands in for it, so a binding without an output publishes nothing),
    /// with (S4.23 t5 slice 2, nv-stx6's SEAM-16 ruling of 19 November 2026) the binding the job runs under and the
    /// release it pins. The host fills all three from the job's own binding record as its feed read it, never from
    /// anything the worker sends; the sink keys the job principal and the grant check on them.
    Binding {
        /// Field 17 `output.destination_grant`.
        grant: Option<DestinationGrantId>,
        /// The PluginBinding's ID.
        binding: [u8; 16],
        /// The release digest the binding pins.
        release_digest: [u8; 32],
    },
}

/// What a publication came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedVersion {
    /// The published version's internal generation bytes.
    pub generation: [u8; 16],
    /// Its length, counted by the engine over the output bytes.
    pub length: u64,
    /// Its ETag, computed over the output bytes, never the source's (SEAM-07 INV-S3-34).
    pub etag: String,
    /// `true` when the job had already published this output: nothing was published again (MKT §10 L499).
    pub replayed: bool,
}

/// Why nothing was published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishFailure {
    /// The job's fence moved (cancelled or taken over): nothing was published, and the job is not this caller's.
    Fenced,
    /// Refused for good with this registered code (authority, the bounds, a lock or retention, a key, quota): nothing
    /// was published, and a retry would be refused the same way.
    Refused(ErrorCode),
    /// Not decided (metadata unavailable, the conflict budget spent): nothing is known published; retried later.
    Retry(ErrorCode),
}

/// The future [`PublicationSink::publish_derived`] returns.
pub type PublishFuture<'a> =
    Pin<Box<dyn Future<Output = Result<PublishedVersion, PublishFailure>> + Send + 'a>>;

/// (S4.25 task 2) A mutation a job proposes (SEAM-16 §3.15 `MutationProposal`; this slice implements `Delete` only,
/// through host method 0x000E with `mutation.propose:delete`). A proposal is never an effect: the sink rechecks it at
/// apply time and applies it through the ordinary SEAM-05 version delete or not at all (INV-EXT-26).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MutationProposal {
    /// Permanently delete the exact version `generation` of `key` in `bucket`, only while it is still the key's current
    /// version. The bucket is the job's own (kernel authority, never provider input) and `generation` the version the
    /// key had at the job's catalog snapshot, resolved by the host (never named by the worker).
    Delete {
        /// The job's own bucket.
        bucket: BucketId,
        /// The object key.
        key: Vec<u8>,
        /// The version to delete: the key's current version at the snapshot.
        generation: [u8; 16],
        /// Whether that version is the key's null version (S3 `versionId=null`), as the snapshot read it; otherwise it
        /// is named by its version token.
        null_version: bool,
    },
}

/// (S4.25 task 2) One proposal with the authority it is rechecked against, all kernel-read with the job's event and
/// binding (never provider input), as [`DerivedOutputProposal`]'s.
#[derive(Clone, Debug)]
pub struct MutationRequest {
    /// The proposal.
    pub proposal: MutationProposal,
    /// The job and fence it runs under: checked inside the delete transaction (INV-EXT-33).
    pub job: JobFence,
    /// The invoking principal, as [`DerivedOutputProposal::invoker`]: its own rights to the delete are decided.
    pub invoker: Option<PrincipalId>,
    /// The job's DestinationGrant pointer, as [`DerivedOutputProposal::grant`]: the grant must name
    /// `nvstx:mutation.delete` for the bucket and release.
    pub grant: OutputGrant,
}

/// (S4.25 task 2) What applying a proposal came to when it was decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutationOutcome {
    /// The version is deleted.
    Applied,
    /// Nothing to delete: the version is gone (a redelivery's replay of an applied proposal, or another delete).
    Absent,
}

/// The future [`PublicationSink::apply_mutation`] returns. `Err(PublishFailure::Retry(_))` is a deferral: a recheck
/// could not be evaluated now (time not qualified, a moved epoch, a writer lock, a dependency), nothing was deleted.
pub type MutationFuture<'a> =
    Pin<Box<dyn Future<Output = Result<MutationOutcome, PublishFailure>> + Send + 'a>>;

/// Publishes derived output (SEAM-16 §3.15). Implemented by `nv-stx-storage` (OD-EXT-01 (a)); the broker publishes
/// nothing any other way (INV-EXT-26).
pub trait PublicationSink: Send + Sync {
    /// Rechecks and publishes `p` under `ctx` (the namespace the job runs in, kernel-derived): the same final gates as
    /// a PUT, plus the job fence and the job's recorded output, in one publication transaction.
    fn publish_derived<'a>(
        &'a self,
        ctx: &'a RequestContext,
        p: &'a DerivedOutputProposal,
    ) -> PublishFuture<'a>;

    /// (S4.25 task 2) Rechecks `m` under `ctx` (the job's source context: only its tenant, namespace and epoch carry
    /// over) and applies it, or refuses or defers it with nothing deleted. A sink that applies no mutation refuses
    /// every proposal `EXT_UNSUPPORTED` (the default).
    fn apply_mutation<'a>(
        &'a self,
        ctx: &'a RequestContext,
        m: &'a MutationRequest,
    ) -> MutationFuture<'a> {
        let _ = (ctx, m);
        Box::pin(async { Err(PublishFailure::Refused(nv_stx_errors::ext::EXT_UNSUPPORTED)) })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // a test module; SEAM-01 §3.11 allows these in tests
    use super::*;

    fn out(key: &[u8], ct: &[u8], body: usize) -> DerivedOutput {
        DerivedOutput {
            key: key.to_vec(),
            content_type: ct.to_vec(),
            body: vec![0x41; body],
        }
    }

    /// ALLOW: a bounded output under the prefix. DENY: every bound, each alone, is a broken provider.
    #[test]
    fn an_output_is_checked_against_every_bound() {
        let src = b"photos/a.jpg";
        assert_eq!(
            out(b".nvstx-derived/a.txt", b"text/plain", MAX_OUTPUT_BODY).check(src),
            Ok(())
        );
        let long_key = [b".nvstx-derived/".as_slice(), &[b'k'; 1024]].concat();
        for bad in [
            out(b"photos/a.txt", b"", 1),    // outside the prefix: would re-trigger
            out(b".nvstx-derived/", b"", 1), // the prefix alone
            out(&long_key, b"", 1),          // over 1024 bytes
            out(b".nvstx-derived/\xff", b"", 1), // not UTF-8
            out(b".nvstx-derived/a", &[b'a'; 257], 1), // content type too long
            out(b".nvstx-derived/a", b"text/plain\r\nX: y", 1), // header injection
            out(b".nvstx-derived/a", b"", MAX_OUTPUT_BODY + 1), // body too long
        ] {
            assert_eq!(
                bad.check(src),
                Err(ExtError::ProviderUnavailable),
                "{bad:?}"
            );
        }
        // DENY: the source key itself (an output never replaces its source)
        let gen_src = b".nvstx-derived/x";
        assert_eq!(
            out(gen_src, b"", 1).check(gen_src),
            Err(ExtError::ProviderUnavailable)
        );
    }

    /// The body never reaches a log line through `Debug`.
    #[test]
    fn debug_never_prints_the_body() {
        let o = DerivedOutput {
            key: b".nvstx-derived/k".to_vec(),
            content_type: Vec::new(),
            body: b"secret-bytes".to_vec(),
        };
        assert!(!format!("{o:?}").contains("secret"));
    }
}
