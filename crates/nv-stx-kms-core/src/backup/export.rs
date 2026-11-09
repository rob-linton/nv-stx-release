//! The product backup export from the state store (S4.14 / WP-D3-14 task 7 slice 2; SEAM-22 §3.21, INV-KMS-12,
//! INV-KMS-13, INV-KMS-41): k officer shares in locked memory → ARR → the escrowed SEK → the store's sealed AuSK, then
//! one `KmsBackupBundle v1` of the store's records, sealed with [`seal_section`] and laid out and signed by
//! [`assemble_bundle`]. `nv-stx-kms backup export` is the caller; nothing here writes a file or the store.
//!
//! [`export_bundle`] runs in this order, and stops at the first refusal:
//!
//! 1. the unseal manifest decodes and its release floor admits this binary; the store file exists;
//! 2. the shares decode, no share index repeats, and there are at least `threshold` of them;
//! 3. ARR is rebuilt from them (`shamir::combine_verified`) and must match the manifest's `arr_commitment`
//!    ([`ExportRefusalKind::ArrMismatch`]); nothing is unwrapped, opened or sealed before this check passes;
//! 4. every SEK escrow and the canary open under ARR with their commitments (ARR's first permitted use,
//!    INV-KMS-41);
//! 5. the store's SEK-sealed AuSK record named by the manifest's signature is opened for its public key
//!    ([`Store::sealed_ausk_public`]); the manifest signature must verify under it, and that key is pinned for the
//!    store's format guard and Meta signature: the trust chain is rooted in the shares, so the export takes no
//!    `--ausk-public` input;
//! 6. one read-only open of the store ([`Store::read_for_backup`]: format guard, the AuSK into the arena, one
//!    snapshot), which must agree with the manifest (authority, epoch, officer set, recovery and SEK generations);
//!    the header's `min_software` is the highest of the manifest's, the `AuthorityRecord`'s and Meta's release floors
//!    (INV-KMS-29), refused as [`ExportRefusalKind::FloorIncomparable`] when they name different artifacts;
//! 7. the plaintexts are built ([`super::layout`]), each section sealed under a fresh `BK` (ARR's second permitted use),
//!    the bundle assembled, signed by the AuSK and checked with [`verify_bundle`] before it is returned.
//!
//! ARR, every `BK`, every share, every SEK generation and the AuSK private key live only in [`SecretArena`] slots.
//! Each SEK generation is unwrapped from its escrow straight into a slot of a locked SEK arena of its own, as
//! `seal::unseal::SekKeys` holds the serve path's SEK, and [`SekSource`] lends it only to closures; the slots are
//! zeroized when the export returns. A decoded [`Share`] and the Shamir result are `Zeroizing` and dropped at once. No
//! refusal, `Debug` output or log line carries a secret byte.

use std::fmt;
use std::io::{ErrorKind, Read};
use std::path::Path;

use aws_lc_rs::rand::SecureRandom;
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_locks::TimeQuality;
use nv_stx_types::id::KeyAuthorityId;
use zeroize::Zeroizing;

use super::layout::{InfraLayoutV1, LineageV1, NamespaceLayoutV1, RecordBytes};
use super::{
    BUNDLE_MAX, BundleEncodeError, BundleHeader, MAX_SECTIONS, SCOPE_AUTHORITY, SCOPE_NAMESPACE,
    SECTION_ESCROW, SECTION_INFRA, SECTION_NAMESPACE, SectionEntry, assemble_bundle, seal_section,
    verify_bundle,
};
use crate::hierarchy::{
    ArrCommitContext, Id16, KEY_LEN, kwp_ctx_v1_unwrap, kwp_ctx_v1_unwrap_into, verify_commitment,
};
use crate::seal::manifest::{
    EscrowRecord, PinnedKey, RecordSignature, ReleaseFloor, UnsealManifest,
};
use crate::seal::shamir::{self, MAX_SHARES, SHARE_LEN, ShamirError, Share};
use crate::secret_memory::{FdReadError, SecretArena, SecretSlot, read_inherited_fd_into};
use crate::state::ausk::{AUSK_SLOT_LEN, AuthoritySigner};
use crate::state::codec::Record as _;
use crate::state::families::{Family, authority_key};
use crate::state::store::{OpenOptions, STORE_FILE, SekSource, Store, StoreError};

/// Why an export was refused: a stable class ([`ExportRefusalKind::as_str`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportRefusalKind {
    /// No store (or no unseal manifest, the caller's check), or a store genesis left without its authority record.
    Uninitialized,
    /// The unseal manifest does not decode, or names an authority ID that is not a `KeyAuthorityId`.
    Manifest,
    /// The manifest's release floor names another artifact or a higher `security_version` (INV-KMS-29).
    ReleaseFloor,
    /// A share is not `x u8 ‖ y[32]` with `x` in `1..=16`, or not exactly that many bytes.
    MalformedShare,
    /// Two shares carry the same index.
    DuplicateShare,
    /// Fewer distinct shares than the manifest's threshold.
    TooFewShares,
    /// The ARR rebuilt from the shares does not match the manifest's `arr_commitment` (a wrong or corrupted share,
    /// another authority's share, or a manifest whose commitment is not this ARR's).
    ArrMismatch,
    /// An SEK or canary escrow does not open under ARR, or its commitment fails.
    Escrow,
    /// The store holds no sealed AuSK for the manifest's signer, or it does not open under the SEK.
    Ausk,
    /// The manifest has no ECDSA P-384 signature, or it does not verify under the store's AuSK.
    ManifestSignature,
    /// The store's format guard, Meta signature or a record refused (SEAM-22 INV-KMS-29: quarantine).
    StateRefused,
    /// The store's `AuthorityRecord` disagrees with the manifest (authority, epoch, officers, generations).
    StateMismatch,
    /// The manifest's and the store's release floors name different artifacts, so the bundle's floor (their
    /// maximum, INV-KMS-29) cannot be taken.
    FloorIncomparable,
    /// The store holds state layout 1 cannot carry (more than one security domain in a namespace, more than 1,023
    /// namespaces, a bundle above `BUNDLE_MAX`).
    Layout,
    /// The store or a share source could not be read (I/O).
    Unreadable,
    /// A local failure: no locked memory, the random source, the cipher or the signer.
    Internal,
}

impl ExportRefusalKind {
    /// The kind as printed in `verdict=REFUSED reason=<kind>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Manifest => "manifest",
            Self::ReleaseFloor => "release-floor",
            Self::MalformedShare => "malformed-share",
            Self::DuplicateShare => "duplicate-share",
            Self::TooFewShares => "too-few-shares",
            Self::ArrMismatch => "arr-mismatch",
            Self::Escrow => "escrow",
            Self::Ausk => "ausk",
            Self::ManifestSignature => "manifest-signature",
            Self::StateRefused => "state-refused",
            Self::StateMismatch => "state-mismatch",
            Self::FloorIncomparable => "floor-incomparable",
            Self::Layout => "layout",
            Self::Unreadable => "unreadable",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ExportRefusalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused export: its kind and a detail. Neither carries a share, ARR, SEK, `BK` or AuSK byte; share indexes
/// (public `x` values) may appear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportRefusal {
    kind: ExportRefusalKind,
    detail: String,
}

impl ExportRefusal {
    /// A refusal of this kind with this detail (also for a caller's own checks, such as a missing manifest).
    pub fn new(kind: ExportRefusalKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    /// The class.
    #[must_use]
    pub fn kind(&self) -> ExportRefusalKind {
        self.kind
    }

    /// The detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for ExportRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for ExportRefusal {}

fn refuse(kind: ExportRefusalKind, detail: impl Into<String>) -> ExportRefusal {
    ExportRefusal::new(kind, detail)
}

fn internal(what: &str) -> ExportRefusal {
    refuse(ExportRefusalKind::Internal, what)
}

fn store_refusal(e: &StoreError) -> ExportRefusal {
    let kind = match e {
        StoreError::Uninitialized
        | StoreError::NotFound("store")
        | StoreError::NotFound("authority") => ExportRefusalKind::Uninitialized,
        StoreError::NotFound("ausk") => ExportRefusalKind::Ausk,
        StoreError::Io(_) => ExportRefusalKind::Unreadable,
        StoreError::Signer(_) | StoreError::Crypto => ExportRefusalKind::Internal,
        _ => ExportRefusalKind::StateRefused,
    };
    // StoreError carries no key material and no record plaintext.
    refuse(kind, e.to_string())
}

/// The share slot length: one share and one byte more, so a too-long input is detected inside locked memory.
const SHARE_SLOT_LEN: usize = SHARE_LEN + 1;

/// A locked arena for officer shares: slots of [`SHARE_LEN`] + 1 bytes, at least [`MAX_SHARES`] of them.
///
/// # Errors
/// [`ExportRefusalKind::Internal`] when the memory cannot be locked or excluded from dumps (fails closed).
pub fn share_arena() -> Result<SecretArena, ExportRefusal> {
    let page = rustix::param::page_size();
    let capacity = page.max(SHARE_SLOT_LEN.saturating_mul(usize::from(MAX_SHARES)));
    SecretArena::new(capacity, SHARE_SLOT_LEN).map_err(|e| internal(&format!("share arena: {e}")))
}

/// Reads the officer shares, each `x u8 ‖ y[32]` and nothing after it, from the inherited descriptors `fds` named on
/// the `backup` CLI's or `serve`'s argv, each straight into a slot of `arena` (SEAM-22 INV-KMS-13). Each descriptor is
/// read as it is, never reopened through `/dev/fd`, so a share file or pipe of another uid reads. The bytes are never
/// echoed.
///
/// This is the one public way to read a share descriptor, and it owns the exec protocol: the numbers are argv-named
/// descriptors reserved for this read, nothing in the process owns or closes them, and the caller is the
/// single-threaded `backup` CLI or `serve` start, before it holds any descriptor of its own or starts a thread (or
/// builds its runtime). Every number is checked (0-2 and
/// repeats refused) before any descriptor is read; each is then read exactly once, and kms-core claims it for the
/// process, so a number named again in a later call is refused unread.
///
/// # Errors
/// [`ExportRefusalKind::Unreadable`] for a descriptor 0-2 or negative, one that is not open, one already read in this
/// process, or a failed read; [`ExportRefusalKind::DuplicateShare`] for a number given twice;
/// [`ExportRefusalKind::MalformedShare`] for fewer or more than [`SHARE_LEN`] bytes; [`ExportRefusalKind::Internal`]
/// when the arena has no free slot.
pub fn read_share_fds(arena: &SecretArena, fds: &[i32]) -> Result<Vec<SecretSlot>, ExportRefusal> {
    for (i, &fd) in fds.iter().enumerate() {
        if fd < 3 {
            return Err(refuse(
                ExportRefusalKind::Unreadable,
                format!(
                    "descriptor {fd}: stdin, stdout, stderr and negative values never carry a share"
                ),
            ));
        }
        if fds.get(..i).is_some_and(|before| before.contains(&fd)) {
            return Err(refuse(
                ExportRefusalKind::DuplicateShare,
                format!("descriptor {fd} named twice"),
            ));
        }
    }
    let malformed = || {
        refuse(
            ExportRefusalKind::MalformedShare,
            format!("a share is exactly {SHARE_LEN} bytes"),
        )
    };
    let mut shares = Vec::with_capacity(fds.len());
    for &fd in fds {
        let mut slot = arena
            .alloc()
            .map_err(|e| internal(&format!("share slot: {e}")))?;
        match read_inherited_fd_into(fd, &mut slot, SHARE_LEN) {
            Ok(n) if n == SHARE_LEN => shares.push(slot),
            Ok(_) | Err(FdReadError::TooLarge) => return Err(malformed()),
            Err(FdReadError::Slot) => return Err(internal("share slot unavailable")),
            Err(e) => {
                return Err(refuse(
                    ExportRefusalKind::Unreadable,
                    format!("descriptor {fd}: {e}"),
                ));
            }
        }
    }
    Ok(shares)
}

/// Reads one officer share, `x u8 ‖ y[32]` and nothing after it, from `src` straight into a slot of `arena` (SEAM-22
/// INV-KMS-13: locked memory, no heap copy). The CLI reads descriptors with [`read_share_fds`]; this form takes any
/// reader. The bytes are never echoed.
///
/// # Errors
/// [`ExportRefusalKind::MalformedShare`] for fewer or more than [`SHARE_LEN`] bytes; [`ExportRefusalKind::Unreadable`]
/// for an I/O error; [`ExportRefusalKind::Internal`] when the arena has no free slot of at least [`SHARE_LEN`] bytes.
pub fn read_share(arena: &SecretArena, src: &mut dyn Read) -> Result<SecretSlot, ExportRefusal> {
    let mut slot = arena
        .alloc()
        .map_err(|e| internal(&format!("share slot: {e}")))?;
    let malformed = || {
        refuse(
            ExportRefusalKind::MalformedShare,
            format!("a share is exactly {SHARE_LEN} bytes"),
        )
    };
    let unreadable = |e: std::io::Error| {
        refuse(
            ExportRefusalKind::Unreadable,
            format!("share source: {}", e.kind()),
        )
    };
    slot.fill(|b| -> Result<(), ExportRefusal> {
        let buf = b
            .get_mut(..SHARE_LEN)
            .ok_or_else(|| internal("share slot too small"))?;
        let mut got = 0usize;
        while got < SHARE_LEN {
            match src.read(buf.get_mut(got..).unwrap_or_default()) {
                Ok(0) => return Err(malformed()),
                Ok(n) => got = got.saturating_add(n),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(unreadable(e)),
            }
        }
        // One more byte must be the end: a longer value is refused, and the extra byte is wiped.
        let mut extra = Zeroizing::new([0u8; 1]);
        loop {
            match src.read(extra.as_mut_slice()) {
                Ok(0) => return Ok(()),
                Ok(_) => return Err(malformed()),
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(unreadable(e)),
            }
        }
    })
    .ok_or_else(|| internal("share slot unavailable"))??;
    Ok(slot)
}

/// What [`export_bundle`] reads besides the shares.
#[derive(Debug, Clone, Copy)]
pub struct ExportRequest<'a> {
    /// The member's state directory, holding the store file ([`STORE_FILE`]).
    pub state_dir: &'a Path,
    /// The authority's `UnsealManifest` v1 bytes (SEAM-22 §3.14, `<state>/unseal/manifest.v1`); the escrow block
    /// carries them verbatim.
    pub manifest: &'a [u8],
    /// This binary's SEAM-19 release: the manifest's and the store's `min_software` must admit it (INV-KMS-29).
    pub software: &'a ReleaseFloor,
    /// SEAM-06 `UnixMillis` of the export.
    pub created_at: i64,
    /// Its time quality.
    pub time_quality: TimeQuality,
}

/// An exported bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct ExportedBundle {
    /// The `KmsBackupBundle v1` bytes (no secret in the clear: every key is ARR-wrapped).
    pub bytes: Vec<u8>,
    /// Its header, offsets and digests filled.
    pub header: BundleHeader,
    /// The AuSK `key_id` that signed it.
    pub ausk_key_id: Id16,
    /// The AuSK public key (97-byte SEC1 point) it verifies under.
    pub ausk_public: Vec<u8>,
    /// Indexes of submitted shares that took part in no subset matching the commitment (more than k were given).
    pub rejected_shares: Vec<u8>,
}

impl fmt::Debug for ExportedBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedBundle")
            .field("len", &self.bytes.len())
            .field("header", &self.header)
            .field("ausk_key_id", &self.ausk_key_id)
            .field("rejected_shares", &self.rejected_shares)
            .finish_non_exhaustive()
    }
}

/// One SEK generation, in a slot of the export's locked, non-dumpable SEK arena (SEAM-22 INV-KMS-31; the slot keeps
/// the mapping alive and is zeroized when it drops).
pub(super) type SekKey = (u32, SecretSlot);

/// The SEK generations opened from the manifest's escrow under ARR: the newest and the older ones.
pub(super) struct EscrowedSek {
    pub(super) newest: SekKey,
    older: Vec<SekKey>,
}

/// Lends the key in `slot` to `f`; `false` when the slot is not exactly one key long (then `f` does not run).
fn lend(slot: &SecretSlot, f: impl FnOnce(&[u8; KEY_LEN])) -> bool {
    slot.expose(|b| <&[u8; KEY_LEN]>::try_from(b).map(f).is_ok())
        .unwrap_or(false)
}

impl SekSource for EscrowedSek {
    fn with_current(&self, f: &mut dyn FnMut(u32, &[u8; KEY_LEN])) -> bool {
        let generation = self.newest.0;
        lend(&self.newest.1, |k| f(generation, k))
    }

    fn with_generation(&self, generation: u32, f: &mut dyn FnMut(&[u8; KEY_LEN])) -> bool {
        std::iter::once(&self.newest)
            .chain(&self.older)
            .find(|(g, _)| *g == generation)
            .is_some_and(|(_, s)| lend(s, f))
    }
}

/// Runs `f` on the 32-byte key in `slot`.
pub(super) fn with_key<R>(
    slot: &SecretSlot,
    f: impl FnOnce(&[u8; KEY_LEN]) -> Result<R, ExportRefusal>,
) -> Result<R, ExportRefusal> {
    slot.expose(|b| match b.get(..KEY_LEN).map(<&[u8; KEY_LEN]>::try_from) {
        Some(Ok(k)) => f(k),
        _ => Err(internal("arena slot is not 32 bytes")),
    })
    .unwrap_or_else(|| Err(internal("arena slot unavailable")))
}

/// Decodes the shares, refuses a repeated index or too few of them, and rebuilds ARR into a slot of `arena`. The
/// commitment check is the existing `combine_verified` one against the manifest's `arr_commitment`.
pub(super) fn rebuild_arr(
    m: &UnsealManifest,
    shares: &[SecretSlot],
    arena: &SecretArena,
) -> Result<(SecretSlot, Vec<u8>), ExportRefusal> {
    use ExportRefusalKind::{ArrMismatch, DuplicateShare, MalformedShare, TooFewShares};
    let mut decoded: Vec<Share> = Vec::with_capacity(shares.len());
    let mut seen = [false; 1 + MAX_SHARES as usize];
    for s in shares {
        let share = s
            .expose(|b| b.get(..SHARE_LEN).map(Share::decode))
            .flatten()
            .ok_or_else(|| internal("share slot unavailable"))?
            .map_err(|_| refuse(MalformedShare, "a share is x u8 (1..=16) followed by y[32]"))?;
        let x = share.x();
        let slot = seen
            .get_mut(usize::from(x))
            .ok_or_else(|| refuse(MalformedShare, "share index out of range"))?;
        if *slot {
            return Err(refuse(
                DuplicateShare,
                format!("share index {x} given twice"),
            ));
        }
        *slot = true;
        decoded.push(share);
    }
    if decoded.len() < usize::from(m.threshold) {
        return Err(refuse(
            TooFewShares,
            format!(
                "{} distinct shares, the threshold is {}",
                decoded.len(),
                m.threshold
            ),
        ));
    }
    let ctx = ArrCommitContext {
        authority_id: m.authority_id,
        authority_epoch: m.epoch,
        recovery_generation: m.recovery_generation,
    };
    // SEAM-22 INV-KMS-31: ARR is rebuilt straight into its locked arena slot and checked there (never a heap copy);
    // on a refusal combine_verified zeroizes the slot.
    let mut arr = arena
        .alloc()
        .map_err(|e| internal(&format!("ARR slot: {e}")))?;
    // SEAM-22 INV-KMS-14: ARR only from k distinct officer shares, checked against the manifest's commitment before
    // any escrow is opened or section sealed.
    let rejected = shamir::combine_verified(&decoded, m.threshold, &mut arr, |c| {
        verify_commitment(c, &ctx, &m.arr_commitment)
    })
    .map_err(|e| match e {
        ShamirError::CommitmentMismatch => refuse(
            ArrMismatch,
            "the shares do not rebuild the ARR the manifest commits to",
        ),
        ShamirError::Insufficient { distinct, k } => refuse(
            TooFewShares,
            format!("{distinct} distinct shares, the threshold is {k}"),
        ),
        ShamirError::ConflictingShare(x) => {
            refuse(DuplicateShare, format!("share index {x} given twice"))
        }
        ShamirError::MalformedShare => refuse(MalformedShare, "malformed share"),
        _ => internal("share combination failed"),
    })?;
    drop(decoded);
    Ok((arr, rejected))
}

/// Opens one escrow under ARR and checks its commitment; with a `sink` slot the secret is unwrapped straight into it
/// and must be exactly one key long.
fn open_escrow(
    arr: &SecretSlot,
    m: &UnsealManifest,
    rec: &EscrowRecord,
    sink: Option<&mut SecretSlot>,
) -> Result<(), ExportRefusal> {
    let refused = || {
        refuse(
            ExportRefusalKind::Escrow,
            "an escrow does not open under the rebuilt ARR",
        )
    };
    let ctx = rec
        .escrow_context(m.authority_id, m.epoch)
        .map_err(|_| refused())?;
    // SEAM-22 INV-KMS-41: ARR unwraps only escrow material here (the SEK and the canary).
    let Some(slot) = sink else {
        let secret = with_key(arr, |a| {
            kwp_ctx_v1_unwrap(a, &ctx, &rec.wrapped).map_err(|_| refused())
        })?;
        return if verify_commitment(secret.as_slice(), &ctx, &rec.commitment) {
            Ok(())
        } else {
            Err(refused())
        };
    };
    // SEAM-22 INV-KMS-31: unwrapped straight into the locked slot, no intermediate copy; a refused unwrap's partial
    // bytes are wiped with the slot.
    let n = with_key(arr, |a| {
        slot.fill(|out| kwp_ctx_v1_unwrap_into(a, &ctx, &rec.wrapped, out))
            .ok_or_else(|| internal("SEK slot unavailable"))?
            .map_err(|_| refused())
    })?;
    let opened = slot.expose(|s| {
        n == KEY_LEN
            && s.get(..n)
                .is_some_and(|k| verify_commitment(k, &ctx, &rec.commitment))
    });
    if opened == Some(true) {
        Ok(())
    } else {
        Err(refused())
    }
}

/// Every SEK escrow and the canary, opened under ARR; the newest generation is current. Each SEK generation is
/// unwrapped straight into a slot of a locked arena of its own (SEAM-22 INV-KMS-31).
pub(super) fn open_seks(
    arr: &SecretSlot,
    m: &UnsealManifest,
) -> Result<EscrowedSek, ExportRefusal> {
    // SEAM-22 INV-KMS-31: the SEK arena is locked before any SEK byte exists; refused, the export holds no SEK.
    let sek_arena = SecretArena::new(m.sek_escrows.len().max(1).saturating_mul(KEY_LEN), KEY_LEN)
        .map_err(|e| internal(&format!("SEK arena: {e}")))?;
    let mut keys: Vec<SekKey> = Vec::with_capacity(m.sek_escrows.len());
    for rec in &m.sek_escrows {
        let generation = rec
            .secret_generation
            .ok_or_else(|| refuse(ExportRefusalKind::Escrow, "SEK escrow without a generation"))?
            .get();
        if keys.iter().any(|(g, _)| *g == generation) {
            return Err(refuse(
                ExportRefusalKind::Escrow,
                "two SEK escrows of one generation",
            ));
        }
        let mut slot = sek_arena
            .alloc()
            .map_err(|e| internal(&format!("SEK slot: {e}")))?;
        open_escrow(arr, m, rec, Some(&mut slot))?;
        keys.push((generation, slot));
    }
    open_escrow(arr, m, &m.canary_escrow, None)?;
    let newest = keys
        .iter()
        .enumerate()
        .max_by_key(|(_, (g, _))| *g)
        .map(|(i, _)| i)
        .ok_or_else(|| refuse(ExportRefusalKind::Escrow, "the manifest has no SEK escrow"))?;
    let newest = keys.swap_remove(newest);
    Ok(EscrowedSek {
        newest,
        older: keys,
    })
}

/// The bundle header's release floor: the highest of the manifest's floor and every store floor, in the SEAM-19
/// anti-rollback order ([`ReleaseFloor::floor_cmp`]), so a restore never admits software older than the live store
/// does (SEAM-22 INV-KMS-29).
///
/// # Errors
/// [`ExportRefusalKind::FloorIncomparable`] when two floors name different artifacts: refused, never guessed.
fn bundle_floor(
    manifest: &ReleaseFloor,
    store: &[&ReleaseFloor],
) -> Result<ReleaseFloor, ExportRefusal> {
    let mut floor = manifest;
    for f in store {
        match f.floor_cmp(floor) {
            Some(std::cmp::Ordering::Greater) => floor = f,
            Some(_) => {}
            None => {
                return Err(refuse(
                    ExportRefusalKind::FloorIncomparable,
                    format!(
                        "release floors of two artifacts ({} and {}) cannot be ordered",
                        floor.artifact_name, f.artifact_name
                    ),
                ));
            }
        }
    }
    Ok(floor.clone())
}

fn entry(kind: u16, scope: u16, tenant: Id16, namespace: Id16) -> SectionEntry {
    SectionEntry {
        kind,
        scope,
        tenant,
        namespace,
        offset: 0,
        len: 0,
        sha256: [0; 32],
    }
}

/// The namespace plaintexts of the snapshot, layout 2 (layout 1's summary body, then the namespace's store records,
/// which a restore re-seals), with their table entries.
fn namespace_sections(
    snap: &crate::state::store::BackupSnapshot,
) -> Result<Vec<(SectionEntry, Vec<u8>)>, ExportRefusal> {
    use ExportRefusalKind::Layout;
    let max = usize::from(MAX_SECTIONS).saturating_sub(2);
    if snap.namespaces.len() > max {
        return Err(refuse(
            Layout,
            format!("more than {max} namespaces in one bundle"),
        ));
    }
    let mut out = Vec::with_capacity(snap.namespaces.len());
    for ns in &snap.namespaces {
        let scope = ns.domain.scope;
        let tenant = Id16(*scope.tenant.as_bytes());
        let namespace = Id16(*scope.namespace.as_bytes());
        // The summary body names one security domain, or none (all zero) when the namespace has none or several; in
        // layout 2 the records carry every lineage's own domain, so a restore never derives one from this field.
        let mut sds = ns.domain.security_domains.iter();
        let sd = match (sds.next().copied(), sds.next()) {
            (Some(one), None) => Some(one),
            _ => None,
        };
        let mut lineages = Vec::with_capacity(ns.lineages.len());
        for (lineage, versions) in &ns.lineages {
            let mut vs = Vec::with_capacity(versions.len());
            for v in versions {
                vs.push((v.key.version().get(), v.state as u16));
            }
            lineages.push(LineageV1 {
                key_id: Id16(*lineage.key_id.as_bytes()),
                purpose: lineage.domain.purpose().code(),
                versions: vs,
            });
        }
        let plain = NamespaceLayoutV1 {
            tenant_id: tenant,
            namespace_id: namespace,
            security_domain_id: sd.map_or(Id16::ZERO, |s| Id16(*s.as_bytes())),
            lineages,
            records: ns.records.clone(),
        }
        .encode()
        .map_err(|e| internal(&format!("namespace plaintext: {e}")))?;
        out.push((
            entry(SECTION_NAMESPACE, SCOPE_NAMESPACE, tenant, namespace),
            plain,
        ));
    }
    Ok(out)
}

/// Exports the store in `req.state_dir` as one `KmsBackupBundle v1` (module docs for the order of checks). `shares`
/// are the officers' shares, each in an arena slot ([`read_share`]); `rng` draws the backup ID, every `BK` and every
/// nonce. Opens the store read-only: no write, no Meta update.
///
/// # Errors
/// The first refusal, with its [`ExportRefusalKind`]; an ARR mismatch is refused before anything is unwrapped or
/// sealed.
pub fn export_bundle(
    req: &ExportRequest<'_>,
    shares: &[SecretSlot],
    rng: &dyn SecureRandom,
) -> Result<ExportedBundle, ExportRefusal> {
    use ExportRefusalKind::{
        Ausk, Layout, Manifest, ManifestSignature, ReleaseFloor as Floor, StateMismatch,
        Uninitialized,
    };
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused.
    let m = UnsealManifest::from_cbe_bytes(req.manifest)
        .map_err(|e| refuse(Manifest, format!("manifest refused: {e}")))?;
    // SEAM-22 INV-KMS-29: a binary below the manifest's release floor, or of another artifact, refuses.
    if m.min_software.artifact_name != req.software.artifact_name
        || m.min_software.security_version > req.software.security_version
    {
        return Err(refuse(
            Floor,
            format!(
                "release floor {}@{} does not admit {}@{}",
                m.min_software.artifact_name,
                m.min_software.security_version,
                req.software.artifact_name,
                req.software.security_version
            ),
        ));
    }
    if !req.state_dir.join(STORE_FILE).exists() {
        return Err(refuse(
            Uninitialized,
            "no state store in the state directory",
        ));
    }
    let authority = KeyAuthorityId::from_bytes(m.authority_id.0).map_err(|_| {
        refuse(
            Manifest,
            "the manifest's authority ID is not a KeyAuthorityId",
        )
    })?;

    let page = rustix::param::page_size();
    let keys_arena =
        SecretArena::new(page, KEY_LEN).map_err(|e| internal(&format!("key arena: {e}")))?;
    let (arr, rejected_shares) = rebuild_arr(&m, shares, &keys_arena)?;
    let sek = open_seks(&arr, &m)?;

    // The AuSK the manifest names, from its SEK-sealed record; the manifest must verify under it.
    let key_id = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or_else(|| {
            refuse(
                ManifestSignature,
                "the manifest has no ecdsa-p384-sha384 signature",
            )
        })?;
    let ausk_public = Store::sealed_ausk_public(req.state_dir, &authority, &sek, key_id).map_err(
        |e| match e {
            StoreError::Corrupt { .. } => {
                refuse(Ausk, "the sealed AuSK does not open under the SEK")
            }
            other => store_refusal(&other),
        },
    )?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: key_id,
        public_key: &ausk_public,
    }];
    // SEAM-22 INV-KMS-29: the manifest is trusted only once its AuSK signature verifies.
    m.verify_signatures(&pinned).map_err(|e| {
        refuse(
            ManifestSignature,
            format!("manifest signature refused: {e}"),
        )
    })?;

    let opts = OpenOptions::new(authority, req.software.clone());
    let ausk_arena = SecretArena::new(page.max(AUSK_SLOT_LEN), AUSK_SLOT_LEN)
        .map_err(|e| internal(&format!("AuSK arena: {e}")))?;
    // One read-only open: format guard, Meta signature under the pinned AuSK, the AuSK, one snapshot.
    let (signer, snap) = Store::read_for_backup(req.state_dir, &opts, &pinned, &sek, &ausk_arena)
        .map_err(|e| store_refusal(&e))?;

    // SEAM-22 INV-KMS-29: state that is not the manifest's authority's, epoch's or officer set's is refused.
    let current_generation = sek.newest.0;
    let a = &snap.authority;
    if a.authority_id != authority
        || a.epoch != m.epoch
        || a.officers.threshold != m.threshold
        || a.officers.share_count != m.share_count
        || a.officers.recovery_generation.get() != m.recovery_generation
        || a.sek_generation != current_generation
    {
        return Err(refuse(
            StateMismatch,
            "the store's authority record disagrees with the unseal manifest",
        ));
    }
    let min_software = bundle_floor(&m.min_software, &[&a.min_software, &snap.meta_min_software])?;

    let infra = InfraLayoutV1 {
        authority_id: m.authority_id,
        epoch: m.epoch,
        recovery_generation: m.recovery_generation,
        sek_generation: a.sek_generation,
        ausk_key_id: key_id,
        ausk_public: ausk_public.clone(),
        threshold: m.threshold,
        share_count: m.share_count,
        officers: m.officers.clone(),
        // The store has no member family (0x02) yet: no member history to carry.
        members: Vec::new(),
        revocation_seq: snap.revocation_seq,
        // layout 2: the authority's own fields (trust domain, custody, admitted transport) travel with it
        records: vec![RecordBytes {
            family: Family::Authority.code(),
            key: authority_key(),
            value: Zeroizing::new(
                a.to_record_bytes()
                    .map_err(|e| internal(&format!("authority record: {e}")))?,
            ),
        }],
    }
    .encode()
    .map_err(|e| internal(&format!("infrastructure plaintext: {e}")))?;
    let namespaces = namespace_sections(&snap)?;

    let mut backup_id = Id16::ZERO;
    while backup_id == Id16::ZERO {
        rng.fill(&mut backup_id.0)
            .map_err(|_| internal("system random failed"))?;
    }
    let (snapshot_term, snapshot_index) = snap
        .applied
        .map_or((0, 0), |s| (s.term(), s.commit_index()));
    let mut sections = vec![
        entry(SECTION_ESCROW, SCOPE_AUTHORITY, Id16::ZERO, Id16::ZERO),
        entry(SECTION_INFRA, SCOPE_AUTHORITY, Id16::ZERO, Id16::ZERO),
    ];
    let mut plaintexts = vec![infra];
    for (e, plain) in namespaces {
        sections.push(e);
        plaintexts.push(plain);
    }
    let mut header = BundleHeader {
        authority_id: m.authority_id,
        epoch: m.epoch,
        backup_id,
        snapshot_term,
        snapshot_index,
        created_at: req.created_at,
        time_quality: req.time_quality.code(),
        recovery_generation: m.recovery_generation,
        sek_generation: a.sek_generation,
        min_software,
        // No K1 audit stream in the store yet.
        audit_anchor: None,
        signatures_offset: 0,
        sections,
    };
    let mut bodies = Vec::with_capacity(header.sections.len());
    bodies.push(req.manifest.to_vec());
    for (e, plain) in header.sections.iter().skip(1).zip(&plaintexts) {
        // SEAM-22 INV-KMS-31: each section key is fresh from the CSPRNG into the arena and dropped after its section.
        let mut bk = keys_arena
            .alloc()
            .map_err(|e| internal(&format!("BK slot: {e}")))?;
        bk.fill(|b| rng.fill(b))
            .ok_or_else(|| internal("BK slot unavailable"))?
            .map_err(|_| internal("system random failed"))?;
        let ctx = header.section_context(e);
        let sealed = with_key(&arr, |a| {
            with_key(&bk, |k| {
                seal_section(a, k, &ctx, plain, rng).map_err(|e| internal(&e.to_string()))
            })
        })?;
        bodies.push(sealed);
    }
    drop(arr);
    let bytes = assemble_bundle(&mut header, &bodies, |input| {
        let sig = signer
            .sign_ecdsa_p384(input)
            .map_err(|_| BundleEncodeError::new("bundle signing failed"))?;
        Ok(vec![RecordSignature {
            sig_alg: SigAlg::EcdsaP384Sha384,
            signer_key_id: key_id,
            signature: sig,
        }])
    })
    .map_err(|e| internal(&format!("bundle assembly: {e}")))?;
    if bytes.len() as u64 > BUNDLE_MAX {
        return Err(refuse(
            Layout,
            "the bundle is larger than a v1 reader accepts",
        ));
    }
    // The one encoder's output must pass the one verification before anyone stores it.
    verify_bundle(&bytes, &ausk_public)
        .map_err(|e| internal(&format!("the exported bundle does not verify: {e}")))?;
    Ok(ExportedBundle {
        bytes,
        header,
        ausk_key_id: key_id,
        ausk_public,
        rejected_shares,
    })
}

#[cfg(test)]
pub(super) mod tests;
