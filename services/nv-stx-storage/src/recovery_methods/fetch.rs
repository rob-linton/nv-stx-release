//! S4.18 T2-1e-1a: the served set of one checkpoint attempt, `FetchRecords` (0x0216) and the `rec/` gate of
//! `PutRepositoryObject` (0x0219). The rulings of 17 November 2026 decide every step: nv-stx6's SEAM-16 C1-C12, nv-stx7's
//! SEAM-14 S1-S7, nv-stx's SEAM-05 V1-V4 (V3' and V5' by the XO), and the SEAM-04 and SEAM-24 owner's (b), R-e1..R-e8.
//!
//! Rule (SEAM-16 body exception, recovery 0x0216, interim until SEAM-09 Backup purpose)
//!
//! - **The reference** ([`super::seal::record_ref`]): each live RecordDirectory row a `ReadSnapshot` page names gets an
//!   opaque `record_ref` = record ID ‖ the row's stored key ‖ a tag under the attempt's in-memory MAC key over
//!   (attempt, snapshot `T`, record ID, key) (C2). Another attempt's, another `T`'s or a flipped byte is concealed.
//! - **The fetch**, in this order, nothing read before a refusal: the body within `HARD_MAX_BODY`; the attempt held;
//!   development on (V1, else `BAK_DESTINATION_NOT_QUALIFIED`, distinct); `max_len` 1..=[`fetch_chunk`] (over:
//!   `ERR_LIMIT_EXCEEDED`, never truncated); the reference this attempt's (else concealed); offsets in order from 0, a
//!   resend only at a served offset with its `max_len` (else `ERR_REVISION_CONFLICT`, C4); the caps [`SERVED_MAX`] and
//!   [`BYTES_MAX`] (`ERR_LIMIT_EXCEEDED`, C6). Then CP-019's point read of the row at `T`, lease checked before and
//!   after (fenced: the kernel abandons the attempt and answers `BAK_SNAPSHOT_FENCED`, S4.18 T6-1b); its owner stamp in
//!   key and value is the ticket's (C1, CP-019; and its record ID the reference's, else concealed); a Retired, encrypted, keyed or striped row is
//!   `ERR_FEATURE_PLANNED` before any byte is read (C3, S5). The read is `Drives::read_record` of the whole record
//!   under the namespace's READ scopes, the row's placements in order (GET's failover; SEAM-04 ruling (a)); its header
//!   and payload must be the row's record (else `IO_INTEGRITY_FAILURE`). The image is SEAM-04 `record_image_v1`
//!   (ruling (b)), stored verbatim, never decoded or decrypted (C3); its length is answered in every answer and its
//!   SHA-256 (the kernel's, C4) with the last chunk.
//! - **The served set** ([`Served`], on the [`crate::exec::repository_write::AttemptBinding`]): per record its entry,
//!   image length and digest and each chunk `(offset, max_len, len, sha256)`; a resend is checked byte-identical
//!   against its chunk's digest and changes nothing (C4). The last image read is kept for the next chunk (one per
//!   attempt). A13 holds the proposal's inventory and data to it (`ServedSet`).
//! - **`rec/` parts** ([`Served::check_part`], C10-C11, S1-S5): the key is `rec/<rid[0..2]>/<rid>/<part:08x>.rc`,
//!   derived from a record served to this attempt, part `i` being chunk `i`; the object is an `NXBK` kind-6 container of
//!   the ticket's tenant, namespace and repository, sequence 0, explicit `none`, whose body hashes to that chunk. Then
//!   the ordinary 0x0219 put, create-only (`IfNoneMatchAny`; an existing part is answered only when its bytes are
//!   these, else `BAK_REPOSITORY_INTEGRITY`, logged at error, never overwritten). Each outcome is one audit line (S6).
//! - **Throttle** (V4): a backup-class byte rate, [`FETCH_BYTES_PER_SEC`] per attempt, paced on the session thread (one
//!   fetch in flight per CP-005 session), so a backup never takes the pools' read bandwidth from foreground requests.
//! - **Caps** (V3'): [`SERVED_MAX`] records and [`BYTES_MAX`] image bytes per attempt; the per-namespace retained
//!   `rec/` total is the loopback bucket's durable quota at E8 (`ADM_QUOTA_EXCEEDED`). Orphan parts of an aborted or
//!   expired attempt are kept until the §3.10.4 collector exists (V5', MINOR-LOG).
//!
//! S4.18 T2-1e-2a (the SEAM-04/SEAM-24 owner's rulings and nv-stx7's SEAM-15 P2-P6, 17 November 2026): an encrypted
//! or keyed row is served too, its ciphertext verbatim (never decrypted, no KMS or `KeyProvider` call: P4). Its header
//! must be sealed exactly (each key TLV once, the row's encryption code), its KEY_CONTEXT and WRAPPED_DEK must parse
//! strictly with `nv-stx-kms-proto`'s parsers (the edge: SEAM-15 §3.1 dependency rules (L139: lb/storage link
//! nv-stx-kms-client and nv-stx-kms-proto)), its scope must be the ticket's and the row's (P3), and a non-empty
//! `key_ref` must agree with them (P6); else `IO_INTEGRITY_FAILURE`. The answer carries the record's envelope (its
//! WRAPPED_DEK value) and its [`KeyDependency`] beside the image; the `env/` gate ([`check_env_part`]) admits a
//! kind-13 part only when its body is exactly envelopes served to this attempt, each in one part; A13 holds the
//! proposal's keys and envelopes to them.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nv_stx_backup::container::{self, ObjectKind};
use nv_stx_backup::envelope::{self, EnvelopeEntry};
use nv_stx_backup::inventory::{Entry, EnvObject, OP_PRESENT, RecObject, ServedRecord};
use nv_stx_backup::proposal::KeyDependency;
use nv_stx_encoded_store::store::{EncodedStore, ReadRequest, StoreScope};
use nv_stx_errors::{ErrorCode, bak, err, io};
use nv_stx_format::record::{
    ENCRYPTION_NONE, RecordHeaderV1, TLV_AEAD_PARAMS, TLV_KEY_CONTEXT, TLV_WRAPPED_DEK,
    record_envelope_v1, record_image_v1,
};
use nv_stx_kms_proto::envelope::{KeyContext, WrappedDek};
use nv_stx_kms_proto::keyref::KeyRef;
use nv_stx_metadata::records::record_directory::{ProtectionState, RecordDirectoryEntry};
use nv_stx_types::id::{RecordId, SecurityDomainId};
use nv_stx_types::scope::NamespaceScope;

use crate::exec::repository_write::object_bound;

/// The most records one attempt is served (§3.20 development row, C6): 65,536.
pub(crate) const SERVED_MAX: usize = 65_536;
/// The most image bytes one attempt is served, resends not counted (§3.20 development row, C6): 1 GiB.
pub(crate) const BYTES_MAX: u64 = 1 << 30;
/// V4: the backup-class read rate per attempt: 64 MiB/s of new image bytes.
pub(crate) const FETCH_BYTES_PER_SEC: u64 = 64 << 20;
/// A kind-6 `rec/` object's bytes besides its body: the smallest `NXBK` header and `object_sha256`.
const REC_OVERHEAD: usize = container::HEADER_LEN_MIN + 32;

/// The largest chunk one `FetchRecords` answers under inline bound `inline_max`: a whole chunk fits one `rec/` part
/// (the object bound, `min(960 KiB, B4)`, less the `NXBK` overhead).
pub(crate) fn fetch_chunk(inline_max: u64) -> usize {
    object_bound(inline_max).saturating_sub(REC_OVERHEAD)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    super::sha256(b)
}

/// One served chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Chunk {
    offset: u64,
    max_len: u32,
    len: u32,
    sha256: [u8; 32],
}

/// (S4.18 T2-1e-2) A sealed record's key version and envelope, taken from its header (never a KMS call, P4).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Keyed {
    /// The key version its header names.
    pub(crate) key: KeyDependency,
    /// Its stored `WRAPPED_DEK` value, verbatim.
    pub(crate) envelope: Vec<u8>,
}

impl core::fmt::Debug for Keyed {
    // SEAM-15 INV-KEY-27: (P5) a wrapped DEK and a key ID are never printed
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keyed")
            .field("envelope_len", &self.envelope.len())
            .finish_non_exhaustive()
    }
}

impl Keyed {
    /// Its envelope entry for record `rid`.
    fn entry(&self, rid: [u8; 16]) -> EnvelopeEntry {
        EnvelopeEntry {
            record_id: rid,
            envelope: self.envelope.clone(),
        }
    }
}

/// One served record.
#[derive(Clone, Debug)]
struct Served1 {
    entry: Entry,
    keyed: Option<Keyed>,
    image_len: u64,
    chunks: Vec<Chunk>,
}

impl Served1 {
    fn served_len(&self) -> u64 {
        self.chunks.iter().map(|c| u64::from(c.len)).sum()
    }
}

/// One served chunk's answer: its bytes, the image length and, on the last chunk, the image's SHA-256.
pub(crate) type Answered = (Vec<u8>, u64, Option<[u8; 32]>);

/// Which chunk a fetch asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Offset 0 of a record not served yet.
    First,
    /// The next chunk of a record being served.
    Next,
    /// A resend of served chunk `i`.
    Resend(usize),
}

/// One `env/` part put: its object SHA-256, size and the records whose envelopes it holds.
type EnvPut = ([u8; 32], u64, Vec<[u8; 16]>);

/// The served set of one attempt (module docs).
#[derive(Debug)]
pub(crate) struct Served {
    records: BTreeMap<[u8; 16], Served1>,
    /// New image bytes served (resends not counted).
    bytes: u64,
    /// The last image read: its record and bytes.
    image: Option<([u8; 16], Arc<Vec<u8>>)>,
    /// Every `rec/` part this attempt put: key → (object SHA-256, size).
    rec: BTreeMap<String, ([u8; 32], u64)>,
    /// (T2-1e-2) Every `env/` part this attempt put: key → (object SHA-256, size, the records whose envelopes it holds).
    env: BTreeMap<String, EnvPut>,
    /// V4: the current one-second window's start and its new bytes.
    window: Option<(Instant, u64)>,
    /// C6: the caps ([`SERVED_MAX`], [`BYTES_MAX`]).
    max_records: usize,
    max_bytes: u64,
}

impl Default for Served {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            bytes: 0,
            image: None,
            rec: BTreeMap::new(),
            env: BTreeMap::new(),
            window: None,
            max_records: SERVED_MAX,
            max_bytes: BYTES_MAX,
        }
    }
}

impl Served {
    /// (tests) Lower caps, to reach them.
    #[cfg(test)]
    pub(crate) fn set_caps(&mut self, records: usize, bytes: u64) {
        (self.max_records, self.max_bytes) = (records, bytes);
    }

    /// Which chunk `(rid, offset, max_len)` is, before anything is read (module docs).
    ///
    /// # Errors
    /// `ERR_REVISION_CONFLICT` out of order or another `max_len` at a served offset; `ERR_LIMIT_EXCEEDED` at a cap.
    pub(crate) fn plan(
        &self,
        rid: &[u8; 16],
        offset: u64,
        max_len: u32,
    ) -> Result<Plan, ErrorCode> {
        // SEAM-21 INV-ADM-02: (C6) a cap refuses before anything is read, never truncates
        let over_bytes = self.bytes.saturating_add(u64::from(max_len)) > self.max_bytes;
        let Some(r) = self.records.get(rid) else {
            // SEAM-16 INV-EXT-81: (C4) offsets run in order from 0
            if offset != 0 {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            if self.records.len() >= self.max_records || over_bytes {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            return Ok(Plan::First);
        };
        if let Some(i) = r.chunks.iter().position(|c| c.offset == offset) {
            return if r.chunks[i].max_len == max_len {
                Ok(Plan::Resend(i))
            } else {
                Err(err::ERR_REVISION_CONFLICT)
            };
        }
        if offset != r.served_len() || offset >= r.image_len {
            return Err(err::ERR_REVISION_CONFLICT);
        }
        if over_bytes {
            return Err(err::ERR_LIMIT_EXCEEDED);
        }
        Ok(Plan::Next)
    }

    /// The kept image of `rid` (the last one read), with its served entry and key: what the next chunk answers.
    pub(crate) fn kept(&self, rid: &[u8; 16]) -> Option<Kept> {
        let image = self
            .image
            .as_ref()
            .filter(|(r, _)| r == rid)
            .map(|(_, i)| Arc::clone(i))?;
        let r = self.records.get(rid)?;
        Some((image, r.entry, r.keyed.clone()))
    }

    /// Serves `(offset, max_len)` of `entry`'s `image` under `plan` (re-checked here): the chunk's bytes and, on the last
    /// chunk, the image's SHA-256.
    ///
    /// # Errors
    /// As [`Self::plan`]; `IO_INTEGRITY_FAILURE` when the image is not the one served before (the record at a fixed
    /// `T` cannot change) or a resend is not byte-identical.
    pub(crate) fn serve(
        &mut self,
        (image, entry, keyed): Kept,
        offset: u64,
        max_len: u32,
    ) -> Result<Answered, ErrorCode> {
        let rid = entry.record_id;
        let plan = self.plan(&rid, offset, max_len)?;
        let image_len = u64::try_from(image.len()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
        let digest = entry.sha256;
        // SEAM-24 INV-BAK-29: the bytes of one record at T never change; a second read that differs is integrity
        if self
            .records
            .get(&rid)
            .is_some_and(|r| r.entry != entry || r.image_len != image_len || r.keyed != keyed)
        {
            tracing::error!(record = ?RecordId::from_bytes(rid).ok(), "recovery: a record's image changed between two reads at one T; refused");
            return Err(io::IO_INTEGRITY_FAILURE);
        }
        // SEAM-15 INV-KEY-10: (nv-stx7's P6) one dependency per (key_id, key_version): two records naming one key
        // version with any other field different is a header no writer of one key wrote
        if let Some(k) = keyed.as_ref().map(|k| k.key)
            && self.records.values().any(|r| {
                r.keyed.as_ref().is_some_and(|o| {
                    o.key.key_id == k.key_id && o.key.key_version == k.key_version && o.key != k
                })
            })
        {
            tracing::error!(record = ?RecordId::from_bytes(rid).ok(), "recovery: two records name one key version with different key fields; refused");
            return Err(io::IO_INTEGRITY_FAILURE);
        }
        let start = usize::try_from(offset).map_err(|_| err::ERR_REVISION_CONFLICT)?;
        let end = start
            .saturating_add(usize::try_from(max_len).unwrap_or(usize::MAX))
            .min(image.len());
        let bytes = image
            .get(start..end)
            .ok_or(err::ERR_REVISION_CONFLICT)?
            .to_vec();
        let chunk = Chunk {
            offset,
            max_len,
            len: u32::try_from(bytes.len()).map_err(|_| err::ERR_LIMIT_EXCEEDED)?,
            sha256: sha256(&bytes),
        };
        let r = self.records.entry(rid).or_insert_with(|| Served1 {
            entry,
            keyed,
            image_len,
            chunks: Vec::new(),
        });
        match plan {
            // SEAM-16 INV-EXT-81: (C4) a resend is byte-identical and changes nothing
            Plan::Resend(i) => {
                if r.chunks.get(i) != Some(&chunk) {
                    tracing::error!(record = ?RecordId::from_bytes(rid).ok(), offset, "recovery: a resent chunk differs from the served one; refused");
                    return Err(io::IO_INTEGRITY_FAILURE);
                }
            }
            Plan::First | Plan::Next => {
                r.chunks.push(chunk);
                self.bytes = self.bytes.saturating_add(u64::from(chunk.len));
                self.pace(u64::from(chunk.len));
            }
        }
        self.image = Some((rid, image));
        let last = offset.saturating_add(u64::from(chunk.len)) == image_len;
        Ok((bytes, image_len, last.then_some(digest)))
    }

    /// V4: charges `n` new bytes to the current one-second window.
    fn pace(&mut self, n: u64) {
        let now = Instant::now();
        let (start, used) = match self.window {
            Some((s, u)) if now.duration_since(s) < Duration::from_secs(1) => (s, u),
            _ => (now, 0),
        };
        self.window = Some((start, used.saturating_add(n)));
    }

    /// The pause the last [`Self::serve`] owes the throttle (taken outside the lock).
    pub(crate) fn owed_pause(&self) -> Option<Duration> {
        let (start, used) = self.window?;
        (used > FETCH_BYTES_PER_SEC)
            .then(|| Duration::from_secs(1).saturating_sub(start.elapsed()))
            .filter(|d| !d.is_zero())
    }

    /// The served chunk `part` of `rid` (its digest), for the `rec/` gate; `None` when `rid` was not served to this
    /// attempt or has no chunk `part`.
    pub(crate) fn chunk_digest(&self, rid: &[u8; 16], part: u32) -> Option<[u8; 32]> {
        let r = self.records.get(rid)?;
        r.chunks.get(usize::try_from(part).ok()?).map(|c| c.sha256)
    }

    /// Records a `rec/` part this attempt put (stored, or found identical).
    pub(crate) fn note_rec(&mut self, key: &str, sha256: [u8; 32], size: u64) {
        self.rec.insert(key.to_owned(), (sha256, size));
    }

    /// (T2-1e-2) The `env/` gate on the served set: `entries` (part `key`'s body, decoded) are exactly envelopes served
    /// to this attempt, byte for byte, none of them already held by another part. Returns their record IDs.
    ///
    /// # Errors
    /// The condition that refused: `E1` an entry whose record was not served sealed or whose bytes are not its served
    /// envelope; `E2` an envelope another `env/` part of this attempt already holds.
    pub(crate) fn check_env(
        &self,
        key: &str,
        entries: &[EnvelopeEntry],
    ) -> Result<Vec<[u8; 16]>, &'static str> {
        let mut ids = Vec::with_capacity(entries.len());
        for e in entries {
            // SEAM-24 INV-BAK-10: (the owner's ruling) only the envelope the kernel served for this record, verbatim
            let served = self
                .records
                .get(&e.record_id)
                .and_then(|r| r.keyed.as_ref())
                .is_some_and(|k| k.envelope == e.envelope);
            if !served {
                return Err("E1");
            }
            if self
                .env
                .iter()
                .any(|(k, (_, _, held))| k != key && held.contains(&e.record_id))
            {
                return Err("E2");
            }
            ids.push(e.record_id);
        }
        Ok(ids)
    }

    /// (T2-1e-2) Records an `env/` part this attempt put and the records whose envelopes it holds.
    pub(crate) fn note_env(&mut self, key: &str, sha256: [u8; 32], size: u64, ids: Vec<[u8; 16]>) {
        self.env.insert(key.to_owned(), (sha256, size, ids));
    }

    /// The set A13 checks: every served record (ascending, with its key and envelope leaf), every `rec/` part put and
    /// every `env/` part put (each ascending by key).
    pub(crate) fn snapshot(&self) -> (Vec<ServedRecord>, Vec<RecObject>, Vec<EnvObject>) {
        let sha = |b: &[u8]| sha256(b);
        let records = self
            .records
            .iter()
            .map(|(rid, r)| ServedRecord {
                entry: r.entry,
                parts: u32::try_from(r.chunks.len()).unwrap_or(u32::MAX),
                complete: r.served_len() == r.image_len,
                key: r.keyed.as_ref().map(|k| k.key),
                envelope: r.keyed.as_ref().and_then(|k| k.entry(*rid).leaf_hash(&sha)),
            })
            .collect();
        let rec = self
            .rec
            .iter()
            .map(|(k, (d, n))| (k.clone(), *d, *n))
            .collect();
        let env = self
            .env
            .iter()
            .map(|(k, (d, n, ids))| EnvObject {
                key: k.clone(),
                sha256: *d,
                size: *n,
                records: ids.clone(),
            })
            .collect();
        (records, rec, env)
    }

    /// C7: the records and new image bytes served.
    pub(crate) fn summary(&self) -> (usize, u64) {
        (self.records.len(), self.bytes)
    }
}

/// C3 on the row, before any byte is read: a live, unstriped record is served (T2-1e-2 lifts encrypted and keyed rows:
/// their ciphertext is copied verbatim, never decrypted); a Retired or striped row stays planned (EC lifts striping).
///
/// # Errors
/// `ERR_FEATURE_PLANNED`.
pub(crate) fn servable(e: &RecordDirectoryEntry) -> Result<(), ErrorCode> {
    // SEAM-24 INV-BAK-08: (C3) a stored image only: never a record to decrypt, re-key or rebuild; fail closed
    if e.state().ok() == Some(ProtectionState::Retired) || e.state().is_err() || e.stripe.is_some()
    {
        return Err(err::ERR_FEATURE_PLANNED);
    }
    Ok(())
}

/// The value of `h`'s TLV `typ` when it appears exactly once.
fn once(h: &RecordHeaderV1, typ: u16) -> Option<&[u8]> {
    let mut it = h.tlvs.iter().filter(|t| t.typ == typ);
    match (it.next(), it.next()) {
        (Some(t), None) => Some(&t.value),
        _ => None,
    }
}

/// (T2-1e-2) The key version and envelope of sealed header `h` of row `e` in `ns`, from its KEY_CONTEXT and
/// WRAPPED_DEK (nv-stx7's P2, P3, P6; the strict parsers' edge per SEAM-15 §3.1 dependency rules (L139: lb/storage
/// link nv-stx-kms-client and nv-stx-kms-proto)): no lease, no KMS call.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for a value the strict SEAM-15 parsers refuse, or a `key_ref` that disagrees.
fn keyed_of(
    ns: &NamespaceScope,
    e: &RecordDirectoryEntry,
    h: &RecordHeaderV1,
) -> Result<Keyed, ErrorCode> {
    let bad = io::IO_INTEGRITY_FAILURE;
    let rid = RecordId::from_bytes(h.record_id).ok();
    let (Some(kc), Some(wd)) = (once(h, TLV_KEY_CONTEXT), once(h, TLV_WRAPPED_DEK)) else {
        return Err(bad);
    };
    // SEAM-15 INV-KEY-25: the strict nv-stx-kms-proto parsers (linked per SEAM-15 §3.1 dependency rules (L139:
    // lb/storage link nv-stx-kms-client and nv-stx-kms-proto)): envelope_version 1, reserved 0, a known wrap_alg at
    // its fixed length, no unknown sub-TLV; a refused value fails the record (and so the checkpoint), never a dropped
    // or partial dependency
    let (Ok(kc), Ok(wd)) = (KeyContext::from_bytes(kc), WrappedDek::from_bytes(wd)) else {
        tracing::warn!(record = ?rid, "recovery: a sealed header's key context or envelope does not parse; refused");
        return Err(bad);
    };
    let key = KeyDependency {
        security_domain: h.security_domain,
        bep: *kc.bep.as_bytes(),
        purpose: kc.purpose.code(),
        key_id: *wd.key_id.as_bytes(),
        key_version: wd.key_version.get(),
        provider: *kc.key_provider.as_bytes(),
        wrap_alg: wd.wrap_alg.code(),
    };
    // SEAM-15 INV-KEY-10: (P6) a key_ref the row carries names exactly this key version in this scope; an empty one
    // (no writer sets it before nv-stx8's #2530) passes
    if !e.key_ref.is_empty() {
        let agrees = KeyRef::from_bytes(&e.key_ref).is_ok_and(|r| {
            let d = r.domain();
            let domain_ok = if d.purpose().is_namespace_wide() {
                d.security_domain().is_none()
            } else {
                d.security_domain()
                    .is_some_and(|sd| *sd.as_bytes() == h.security_domain)
            };
            *r.authority() == kc.key_provider
                && *d.scope() == *ns
                && domain_ok
                && d.purpose() == kc.purpose
                && *r.key_id() == wd.key_id
                && r.version() == wd.key_version
        });
        if !agrees {
            tracing::warn!(record = ?rid, "recovery: a row's key_ref disagrees with its sealed header; refused");
            return Err(bad);
        }
    }
    let envelope = record_envelope_v1(h).ok().flatten().ok_or(bad)?.to_vec();
    Ok(Keyed { key, envelope })
}

/// What one served record answers: its image, inventory entry and (sealed) key and envelope.
pub(crate) type Kept = (Arc<Vec<u8>>, Entry, Option<Keyed>);

/// The read record `(h, payload)` checked against row `e` of `ns`, as its `record_image_v1`, inventory entry and, for a
/// sealed record, its key version and envelope.
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for a record that is not the row's (ID, scope, domain, length, CRC-32C, encryption code), a
/// sealed header without each key TLV exactly once (or an unencrypted one with any), a key value the strict parsers
/// refuse or a `key_ref` that disagrees.
pub(crate) fn image_of(
    ns: &NamespaceScope,
    e: &RecordDirectoryEntry,
    h: &RecordHeaderV1,
    payload: &[u8],
) -> Result<(Vec<u8>, Entry, Option<Keyed>), ErrorCode> {
    let bad = io::IO_INTEGRITY_FAILURE;
    // SEAM-04 INV-PF-09: the record read is the row's, in the ticket's own namespace, byte for byte
    if h.record_id.as_slice() != e.record_id.as_slice()
        || h.tenant != *ns.tenant.as_bytes()
        || h.namespace != *ns.namespace.as_bytes()
        || h.security_domain.as_slice() != e.security_domain.as_slice()
        || h.stored_length != e.stored_length
        || u64::try_from(payload.len()).ok() != Some(e.stored_length)
        || nv_stx_format::crc32c::crc32c(payload) != e.payload_crc32c
    {
        return Err(bad);
    }
    // SEAM-24 INV-BAK-08: (T2-1e-2) the header's encryption is the row's: a row saying none over a sealed header (or
    // the reverse) is refused, never served as plaintext
    let row_code = e
        .representation
        .as_ref()
        .and_then(|r| r.encryption.as_ref())
        .map(|t| t.code);
    if row_code != Some(u32::from(h.encryption_code)) {
        tracing::warn!(record = ?RecordId::from_bytes(h.record_id).ok(), "recovery: a record's encryption is not its row's; refused");
        return Err(bad);
    }
    let key_tlvs = [TLV_KEY_CONTEXT, TLV_AEAD_PARAMS, TLV_WRAPPED_DEK];
    let sealed = h.encryption_code != ENCRYPTION_NONE;
    // SEAM-04 INV-PF-25: sealed exactly: each key TLV once when encrypted, none (and no key_ref) when not
    let keyed = if sealed {
        if !key_tlvs.iter().all(|t| once(h, *t).is_some()) {
            return Err(bad);
        }
        Some(keyed_of(ns, e, h)?)
    } else {
        if h.tlvs.iter().any(|t| key_tlvs.contains(&t.typ)) || !e.key_ref.is_empty() {
            return Err(bad);
        }
        None
    };
    let image = record_image_v1(h, payload).map_err(|_| bad)?;
    let entry = Entry {
        record_id: h.record_id,
        stored_len: e.stored_length,
        sha256: sha256(&image),
        representation: h.encryption_code,
        security_domain: h.security_domain,
        op: OP_PRESENT,
    };
    Ok((image, entry, keyed))
}

/// SEAM-04 ruling (a): `e`'s record read whole through `store`, its placements in order (the first, then each copy as
/// failover, as GET does), each under the READ scope of `scopes` whose allocation its locator names.
///
/// # Errors
/// The last placement's PF code; `ERR_NOT_AVAILABLE` when no placement is readable here.
pub(crate) async fn read_whole<S: EncodedStore>(
    store: &S,
    scopes: &[StoreScope],
    e: &RecordDirectoryEntry,
) -> Result<(RecordHeaderV1, Vec<u8>), ErrorCode> {
    let bad = io::IO_INTEGRITY_FAILURE;
    let rid = RecordId::from_bytes(e.record_id.as_slice().try_into().map_err(|_| bad)?)
        .map_err(|_| bad)?;
    let domain =
        SecurityDomainId::from_bytes(e.security_domain.as_slice().try_into().map_err(|_| bad)?)
            .map_err(|_| bad)?;
    let len = usize::try_from(e.stored_length).map_err(|_| err::ERR_LIMIT_EXCEEDED)?;
    let mut last = err::ERR_NOT_AVAILABLE;
    for p in &e.placements {
        let Ok(locator) = nv_stx_format::locator::decode_locator(&p.locator) else {
            return Err(bad);
        };
        let Some(scope) = scopes
            .iter()
            .find(|s| *s.allocation.as_bytes() == locator.allocation_id)
        else {
            continue;
        };
        let mut buf = vec![0u8; len];
        let req = ReadRequest {
            record_id: rid,
            security_domain: domain,
            locator,
            range: None,
        };
        match store.read_record(scope, req, &mut buf).await {
            Ok(rec) => {
                let header = rec.header.clone();
                let n = rec.payload.len();
                buf.truncate(n);
                return Ok((header, buf));
            }
            Err(e) => {
                // never the locator or payload in a log (C7)
                tracing::info!(record = ?rid, code = %e.code(), "recovery: a record copy did not read; trying the next");
                last = e.code();
            }
        }
    }
    Err(last)
}

/// The `rec/` gate (C10, S1-S5): `bytes` (part `part` of `rid`) is an `NXBK` kind-6 container of `ns` and `repository`,
/// sequence 0, explicit `none`, whose body hashes to served chunk `part` of `rid`.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` (S1/S2) when `rid` or `part` was not served to this attempt; `BAK_REPOSITORY_INTEGRITY`
/// (S2) for any other container or body.
pub(crate) fn check_part(
    served: &Served,
    ns: &NamespaceScope,
    repository: &[u8; 16],
    rid: &[u8; 16],
    part: u32,
    bytes: &[u8],
) -> Result<(), (ErrorCode, &'static str)> {
    let want = served
        .chunk_digest(rid, part)
        .ok_or((err::ERR_CONCEALED_NOT_FOUND, "S1"))?;
    let bad = (bak::BAK_REPOSITORY_INTEGRITY, "S2");
    let c = container::decode(bytes, &sha256).map_err(|_| bad)?;
    let h = &c.header;
    // SEAM-24 INV-BAK-27: one tenant, namespace and repository; never a trailer, an encrypted body or a capability
    if h.kind != ObjectKind::DataRecord
        || h.flags != 0
        || h.tenant != ns.tenant
        || h.namespace != ns.namespace
        || h.subject.as_bytes() != repository
        || h.checkpoint_seq != 0
        || h.encryption_code != container::ENCRYPTION_NONE
        || !h.required_caps.is_empty()
        || !h.ext.is_empty()
    {
        return Err(bad);
    }
    // SEAM-14 INV-AUZ-13: (S2) the body is exactly the chunk served to this attempt at this part index
    if sha256(&c.body) != want {
        return Err(bad);
    }
    Ok(())
}

/// (T2-1e-2) The `env/` gate (the SEAM-24 owner's ruling): `bytes` (part `key`) is an `NXBK` kind-13 container of `ns`
/// and `repository` at the attempt's sequence `seq`, explicit `none`, whose body is exactly envelopes served to this
/// attempt ([`Served::check_env`]). Returns the record IDs it holds.
///
/// # Errors
/// `BAK_REPOSITORY_INTEGRITY` with the condition: `E0` the container or body, `E1`/`E2` as [`Served::check_env`].
pub(crate) fn check_env_part(
    served: &Served,
    ns: &NamespaceScope,
    repository: &[u8; 16],
    seq: u64,
    key: &str,
    bytes: &[u8],
) -> Result<Vec<[u8; 16]>, (ErrorCode, &'static str)> {
    let bad = |c| (bak::BAK_REPOSITORY_INTEGRITY, c);
    let c = container::decode(bytes, &sha256).map_err(|_| bad("E0"))?;
    let h = &c.header;
    // SEAM-24 INV-BAK-27: one tenant, namespace and repository, this attempt's sequence; no trailer or capability
    if h.kind != ObjectKind::EnvelopePart
        || h.flags != 0
        || h.tenant != ns.tenant
        || h.namespace != ns.namespace
        || h.subject.as_bytes() != repository
        || h.checkpoint_seq != seq
        || h.encryption_code != container::ENCRYPTION_NONE
        || !h.required_caps.is_empty()
        || !h.ext.is_empty()
    {
        return Err(bad("E0"));
    }
    let entries = envelope::decode_part(&c.body).ok_or(bad("E0"))?;
    served.check_env(key, &entries).map_err(bad)
}

#[cfg(test)]
pub(crate) mod tests;
