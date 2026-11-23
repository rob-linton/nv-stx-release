//! SEAM-24 §3.14.2-§3.14.3 (S4.18 T4-3b): the pure verification a restore's staged `0x31` rows pass at
//! `Staged → Verified`, and the per-bucket `restored_levels` it folds (RestoreRecord field 24, ruling Q3).
//!
//! A [`VerifyFold`] takes every staged row of one restore in `0x31` key order (the `(family, tuple)` order), with the
//! [`Fact`] the caller (CP-019, which owns the MD body codecs) decoded from it, and [`VerifyFold::finish`] answers the
//! levels or the first refusal, as a [`StageCode`] (the kernel maps it to the registered code):
//! - `BAK_SCOPE_MISMATCH`: a value stamped for another tenant or namespace.
//! - `BAK_SCHEMA_UNSUPPORTED`: a family §3.7.4 does not carry; (ruling Q10) a `0x40`/`0x41` ACL row the fold's
//!   [`AclParse`] refuses (every one under [`VerifyFold::new`]; CP-019 passes CP-018's parse, S4.18 T4-3f), or a staged
//!   SupersedingEnvelope `0x26` row (T4-3f-2c); more rows than [`MAX_VERIFY_ROWS`] or buckets than
//!   [`MAX_RESTORED_LEVELS`].
//! - (S4.18 T4-3f-2a) `BAK_REPOSITORY_INTEGRITY` also for the record invariants: a staged `0x22` with no placement, a
//!   coverage or a stripe, or staged twice; I5 a non-inline version whose manifest pages are not all staged or whose
//!   root page is not the one its root digest names; I6 a page naming a record that is not staged; I7 staged
//!   Σ `stored_length` other than the restore record's field 31 ([`VerifyFold::with_stored_bytes`]).
//! - `BAK_REPOSITORY_INTEGRITY`: rows out of key order, a row count that is not the record's `staged_rows`, a fact that
//!   is not its family's, a group tuple SEAM-03's registry refuses, and the bucket/key/version invariants I1-I4 (the
//!   plan, nv-stx5's rulings of 23 November 2026): I1 a version's key generation is its body's (CP-019 decodes the body,
//!   R1-R8); I2 every bucket a name, head, version, order, child or grouped row names is a staged `0x03` BucketRecord;
//!   I3 a head's current version is a staged version of its key and kind, and no version of the key is above the head's
//!   `last_version_seq`; I4 every order row, child row (`0x14`, `0x15`, `0x17`) and grouped release row (`0x81`) names
//!   a staged version (an order row of its kind). A version with no head is not refused: a Retiring `0x11` can outlive
//!   its head.
//!
//! The layout (S4.18 T4-3f, D37 K1): main writes an object's versions, order rows, writer lock and release rows under
//! its ObjectGroup `0xE7` key (`0xE7 ‖ bucket ‖ esc(key) ‖ family ‖ tail`), so each such row is judged by the family it
//! groups (SEAM-03's key validation reads it), while buckets, heads (layout 3) and child rows stay top-level. In `0x31`
//! key order that puts `0x03` buckets before every row that names one (I2 is checked per row) but top-level child rows
//! BEFORE the grouped versions they name, so I3's sequence bound and I4 are checked once every row is in, never by
//! order.
//!
//! Levels (ruling Q-B): one per staged bucket, ascending, empty buckets included; `versions` counts its `0x11` rows,
//! delete markers included, and `logical_total_bytes` sums its Object versions' `logical_length` (SEAM-21 dimension
//! `0x0004`, the one V7 reserves and trues up). Memory is bounded: version and key identities are SHA-256 digests.
//!
//! No I/O.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_metadata::key::FAMILY_OBJECT_GROUP;
use nv_stx_types::id::{NamespaceId, TenantId};

use crate::restore_stage::{
    ACL_FAMILIES, AclParse, RefuseAcl, StageCode, check_carried, check_value, record_family, sha256,
};

/// The most staged rows one verification reads (256 scans of the SEAM-03 256-row bound).
pub const MAX_VERIFY_ROWS: u64 = 65_536;
/// The most buckets a restore's `restored_levels` holds (so the record stays under the 64 KiB MD value bound).
pub const MAX_RESTORED_LEVELS: usize = 1_024;
/// Domain tag of a version identity.
const VERSION_TAG: &[u8] = b"nv-stx restore-verify version v1";
/// Domain tag of a key identity.
const KEY_TAG: &[u8] = b"nv-stx restore-verify key v1";
/// Families of staged data records verification still refuses: SupersedingEnvelope, until its codec exists (T4-3f-2c).
/// (T4-3f-2a) ManifestPage `0x20` and RecordDirectory `0x22` rows are folded ([`Fact::Page`], [`Fact::Record`]).
const DATA_RECORD_FAMILIES: [u8; 1] = [0x26];

/// (S4.18 T4-3f-2a) The SEAM-03 `ManifestRootRef` of a non-inline Object version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestRoot {
    /// `manifest_id`.
    pub manifest_id: [u8; 16],
    /// `page_count` (≥ 1).
    pub page_count: u32,
    /// `root_digest`: SHA-256 of the root page's bytes (SEAM-04 `verify_root`).
    pub root_digest: [u8; 32],
}

/// An object version's entry kind (SEAM-03 `EntryKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// An object.
    Object,
    /// A delete marker.
    DeleteMarker,
}

/// What the caller decoded from one staged row (its key tuple and body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact<'a> {
    /// A row of any other family: only its ownership and coverage are checked.
    Plain,
    /// BucketNameCatalog `0x02`: the bucket its body names.
    BucketName {
        /// The named bucket.
        bucket: [u8; 16],
    },
    /// BucketRecord `0x03`.
    Bucket {
        /// The key's bucket.
        bucket: [u8; 16],
    },
    /// ObjectHead `0x10`.
    Head {
        /// The key's bucket.
        bucket: [u8; 16],
        /// The object key (unescaped).
        key: &'a [u8],
        /// The current version's generation, when the head has one, and its kind.
        current: Option<([u8; 16], EntryKind)>,
        /// The head's `last_version_seq`.
        last_version_seq: u64,
    },
    /// ObjectVersion `0x11`.
    Version {
        /// The key's bucket.
        bucket: [u8; 16],
        /// The object key (unescaped).
        key: &'a [u8],
        /// The key's generation.
        generation: [u8; 16],
        /// The body's generation (I1).
        body_generation: [u8; 16],
        /// The body's kind.
        kind: EntryKind,
        /// The body's `version_seq`.
        version_seq: u64,
        /// The body's `logical_length`.
        logical_length: u64,
        /// Whether an Object carries its bytes inline (no manifest root).
        inline: bool,
        /// (S4.18 T4-3f-2a) The body's manifest root, present exactly for a non-inline Object (SEAM-03 B4).
        manifest_root: Option<ManifestRoot>,
    },
    /// (S4.18 T4-3f-2a) RecordDirectory `0x22`, a staged record's filled row.
    Record {
        /// The group's bucket, when the row is grouped (ObjectGroup `0xE7`).
        bucket: Option<[u8; 16]>,
        /// The key's record ID (the body's, R9).
        record_id: [u8; 16],
        /// The body's `stored_length`.
        stored_length: u64,
        /// The body's placement count.
        placements: usize,
        /// Whether the body carries a coverage (field 16).
        coverage_set: bool,
        /// Whether the body carries a stripe reference.
        stripe_set: bool,
    },
    /// (S4.18 T4-3f-2a) ManifestPage `0x20`: a SEAM-04 page the caller decoded (`decode_manifest_page`, plaintext
    /// policy) and found to be the page its key names, of the restore's tenant and namespace.
    Page {
        /// The group's bucket, when the row is grouped (ObjectGroup `0xE7`).
        bucket: Option<[u8; 16]>,
        /// The key's `manifest_id`.
        manifest_id: [u8; 16],
        /// The key's page number.
        page: u32,
        /// The page's root flag.
        root: bool,
        /// SHA-256 of the page bytes (the digest SEAM-04 `verify_root` compares with `root_digest`).
        sha256: [u8; 32],
        /// The record IDs its leaf entries name (empty for an interior page).
        records: Vec<[u8; 16]>,
    },
    /// ObjectVersionOrder `0x19`: the version its body names.
    Order {
        /// The key's bucket.
        bucket: [u8; 16],
        /// The object key (unescaped).
        key: &'a [u8],
        /// The body's generation.
        generation: [u8; 16],
        /// The body's kind.
        kind: EntryKind,
    },
    /// A version's child row (RichMetadataPage `0x14`, ObjectTags `0x15`, DerivedArtifact `0x17`).
    Child {
        /// The key's bucket.
        bucket: [u8; 16],
        /// The object key (unescaped).
        key: &'a [u8],
        /// The key's generation.
        generation: [u8; 16],
    },
    /// (S4.18 T4-3f) A grouped ProcessingState `0x81` release row (under ObjectGroup `0xE7`): the version it names.
    Release {
        /// The group's bucket.
        bucket: [u8; 16],
        /// The group's object key (unescaped).
        key: &'a [u8],
        /// The key's generation.
        generation: [u8; 16],
    },
    /// (S4.18 T4-3f) Any other grouped row (a WriterLock `0x12`): only the bucket its group names.
    Grouped {
        /// The group's bucket.
        bucket: [u8; 16],
    },
    /// (S4.18 T4-3f) FolderSecurity `0x40`, once its row passed the [`AclParse`]: the descriptor it names.
    Folder {
        /// The key's bucket.
        bucket: [u8; 16],
        /// The body's `descriptor_id`.
        descriptor_id: [u8; 16],
        /// The body's `descriptor_generation`.
        descriptor_generation: u64,
    },
    /// (S4.18 T4-3f) SecurityDescriptor `0x41`, once its descriptor passed the CP-018 parse ([`AclParse`]).
    Descriptor {
        /// The key's `descriptor_id` (the body's, checked by the parse).
        descriptor_id: [u8; 16],
        /// The body's `generation`.
        generation: u64,
    },
}

/// One bucket's restored levels (RestoreRecord field 24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoredLevel {
    /// The bucket.
    pub bucket_id: [u8; 16],
    /// Σ `logical_length` of its Object versions, current and noncurrent.
    pub logical_total_bytes: u64,
    /// Its `0x11` versions, delete markers included.
    pub versions: u64,
}

/// What a passed verification answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The rows verified (the record's `staged_rows`).
    pub rows: u64,
    /// One entry per staged bucket, ascending by bucket.
    pub levels: Vec<RestoredLevel>,
}

impl Verified {
    /// Σ `versions` over every bucket.
    #[must_use]
    pub fn versions(&self) -> u64 {
        self.levels
            .iter()
            .fold(0u64, |n, l| n.saturating_add(l.versions))
    }

    /// Σ `logical_total_bytes` over every bucket.
    #[must_use]
    pub fn logical_total_bytes(&self) -> u64 {
        self.levels
            .iter()
            .fold(0u64, |n, l| n.saturating_add(l.logical_total_bytes))
    }
}

fn version_id(bucket: &[u8; 16], key: &[u8], generation: &[u8; 16]) -> [u8; 32] {
    let len = u64::try_from(key.len()).unwrap_or(u64::MAX).to_be_bytes();
    sha256(&[VERSION_TAG, bucket, &len, key, generation])
}

fn key_id(bucket: &[u8; 16], key: &[u8]) -> [u8; 32] {
    let len = u64::try_from(key.len()).unwrap_or(u64::MAX).to_be_bytes();
    sha256(&[KEY_TAG, bucket, &len, key])
}

/// Whether `fact` is the shape rows of record family `family` decode to; `grouped` when the row's key is an ObjectGroup
/// `0xE7` one (every grouped row names its group's bucket).
fn fact_of_family(family: u8, grouped: bool, fact: &Fact<'_>) -> bool {
    // (S4.18 T4-3f-2a) a page or record names its group's bucket exactly when its row is grouped
    match (family, fact) {
        (0x20, Fact::Page { bucket, .. }) | (0x22, Fact::Record { bucket, .. }) => {
            return bucket.is_some() == grouped;
        }
        (0x20 | 0x22, _) => return false,
        _ => {}
    }
    if grouped {
        return matches!(
            (family, fact),
            (0x11, Fact::Version { .. })
                | (0x19, Fact::Order { .. })
                | (0x81, Fact::Release { .. })
        ) || (!matches!(family, 0x11 | 0x19 | 0x81)
            && matches!(fact, Fact::Grouped { .. }));
    }
    matches!(
        (family, fact),
        (0x02, Fact::BucketName { .. })
            | (0x03, Fact::Bucket { .. })
            | (0x10, Fact::Head { .. })
            | (0x11, Fact::Version { .. })
            | (0x19, Fact::Order { .. })
            | (0x14 | 0x15 | 0x17, Fact::Child { .. })
            | (0x40, Fact::Folder { .. })
            | (0x41, Fact::Descriptor { .. })
    ) || (!matches!(
        family,
        0x02 | 0x03 | 0x10 | 0x11 | 0x14 | 0x15 | 0x17 | 0x19 | 0x40 | 0x41
    ) && *fact == Fact::Plain)
}

/// (S4.18 T4-3f-2a) One staged manifest page as the fold keeps it: its root flag, digest and named records.
#[derive(Debug)]
struct StagedPage {
    root: bool,
    sha256: [u8; 32],
    records: Vec<[u8; 16]>,
}

/// The fold of one restore's staged rows (module docs).
#[derive(Debug)]
pub struct VerifyFold {
    tenant: TenantId,
    namespace: NamespaceId,
    expected_rows: u64,
    rows: u64,
    prev: Option<(u8, Vec<u8>)>,
    /// Staged buckets and their levels so far (`0x03` rows sort before every row that names a bucket but `0x02`).
    levels: BTreeMap<[u8; 16], (u64, u64)>,
    /// Buckets `0x02` rows named (they sort before `0x03`; checked at the end).
    named: BTreeSet<[u8; 16]>,
    /// Heads' current versions, checked at the end.
    currents: Vec<([u8; 32], EntryKind)>,
    /// Heads' `last_version_seq` per key.
    heads: BTreeMap<[u8; 32], u64>,
    /// Staged versions and their kinds.
    versions: BTreeMap<[u8; 32], EntryKind>,
    /// (S4.18 T4-3f) The highest staged `version_seq` per key, checked against its head at the end: grouped versions
    /// (`0xE7`) sort after their heads, but the check never relies on it.
    seqs: BTreeMap<[u8; 32], u64>,
    /// (S4.18 T4-3f) The versions order, child and release rows name (with the kind an order row names), checked at
    /// the end: top-level child rows (`0x14`, `0x15`, `0x17`) sort BEFORE the grouped versions they name.
    refs: Vec<([u8; 32], Option<EntryKind>)>,
    /// (S4.18 T4-3f) The CP-018 parse every ACL row passes again here ([`RefuseAcl`] without one, ruling Q10).
    acl: &'static dyn AclParse,
    /// (S4.18 T4-3f) Folder rows' (descriptor, generation), checked at the end (`0x40` sorts before `0x41`).
    folders: Vec<([u8; 16], u64)>,
    /// (S4.18 T4-3f) Staged descriptors and their generations.
    descriptors: BTreeMap<[u8; 16], u64>,
    /// (S4.18 T4-3f-2a) The record's field 31 (`reserve_estimate`): Σ `stored_length` the staged records must sum to.
    expected_stored: u64,
    /// (S4.18 T4-3f-2a) Staged records' stored lengths.
    records: BTreeMap<[u8; 16], u64>,
    /// (S4.18 T4-3f-2a) Staged manifest pages by (`manifest_id`, page).
    pages: BTreeMap<([u8; 16], u32), StagedPage>,
    /// (S4.18 T4-3f-2a) Non-inline versions' manifest roots, checked at the end (I5).
    roots: Vec<ManifestRoot>,
}

impl VerifyFold {
    /// A fold for the restore of `tenant`/`namespace` whose record counted `expected_rows` staged rows, with no ACL
    /// parse: an ACL row is refused ([`RefuseAcl`], ruling Q10).
    ///
    /// # Errors
    /// [`StageCode::SchemaUnsupported`] when `expected_rows` is above [`MAX_VERIFY_ROWS`]; [`StageCode::Integrity`]
    /// when it is 0 (a Staged restore staged at least one batch).
    pub fn new(
        tenant: TenantId,
        namespace: NamespaceId,
        expected_rows: u64,
    ) -> Result<Self, StageCode> {
        Self::with_acl(tenant, namespace, expected_rows, &RefuseAcl)
    }

    /// [`VerifyFold::new`] with `acl`, the CP-018 parse every staged ACL row passes again (S4.18 T4-3f; §3.14.3 "ACL
    /// descriptor parse").
    ///
    /// # Errors
    /// As [`VerifyFold::new`].
    pub fn with_acl(
        tenant: TenantId,
        namespace: NamespaceId,
        expected_rows: u64,
        acl: &'static dyn AclParse,
    ) -> Result<Self, StageCode> {
        // SEAM-24 INV-BAK-12: (ruling Q-C) verification reads a bounded snapshot; past it the restore fails
        if expected_rows > MAX_VERIFY_ROWS {
            return Err(StageCode::SchemaUnsupported);
        }
        if expected_rows == 0 {
            return Err(StageCode::Integrity);
        }
        Ok(Self {
            tenant,
            namespace,
            expected_rows,
            rows: 0,
            prev: None,
            levels: BTreeMap::new(),
            named: BTreeSet::new(),
            currents: Vec::new(),
            heads: BTreeMap::new(),
            versions: BTreeMap::new(),
            seqs: BTreeMap::new(),
            refs: Vec::new(),
            acl,
            folders: Vec::new(),
            descriptors: BTreeMap::new(),
            expected_stored: 0,
            records: BTreeMap::new(),
            pages: BTreeMap::new(),
            roots: Vec::new(),
        })
    }

    /// (S4.18 T4-3f-2a, I7) The fold, holding the staged records' Σ `stored_length` to `bytes`, the restore record's
    /// field 31 (`reserve_estimate`, the signed inventory's `stored_bytes`). Without it the fold expects 0: a restore
    /// that staged a record is refused, never verified against no estimate.
    #[must_use]
    pub fn with_stored_bytes(mut self, bytes: u64) -> Self {
        self.expected_stored = bytes;
        self
    }

    /// Folds the next staged row: `family`, the key's `tuple` after the family byte, the stored `value`, and `decode`,
    /// the caller's decoding of its [`Fact`], run only after the row passed the order, count, coverage and owner
    /// checks (so a row refused by those is never decoded).
    ///
    /// # Errors
    /// The row's [`StageCode`] (module docs), or `decode`'s; the fold is spent after one.
    pub fn push_row<'a>(
        &mut self,
        family: u8,
        tuple: &[u8],
        value: &[u8],
        decode: impl FnOnce() -> Result<Fact<'a>, StageCode>,
    ) -> Result<(), StageCode> {
        // SEAM-24 INV-BAK-12: the record's own count is the inventory: never more rows than it staged
        self.rows = self.rows.checked_add(1).ok_or(StageCode::Integrity)?;
        if self.rows > self.expected_rows {
            return Err(StageCode::Integrity);
        }
        // the 0x31 key order is the (family, tuple) order: strictly ascending, no row read twice
        if self
            .prev
            .as_ref()
            .is_some_and(|(f, t)| (*f, t.as_slice()) >= (family, tuple))
        {
            return Err(StageCode::Integrity);
        }
        self.prev = Some((family, tuple.to_vec()));
        // (S4.18 T4-3f) a grouped row (ObjectGroup 0xE7) is judged by the family it groups, read by SEAM-03's registry
        let record = record_family(family, tuple, &self.tenant, &self.namespace)?;
        check_carried(record, tuple)?;
        // SEAM-24 INV-BAK-07: every staged value is still the restore's own (owner fields, §3.14.3)
        check_value(record, value, &self.tenant, &self.namespace)?;
        // SEAM-24 INV-BAK-12: (ruling Q10, S4.18 T4-3f) every staged ACL row passes the CP-018 parse again here
        if ACL_FAMILIES.contains(&record) {
            self.acl
                .check(record, tuple, value, &self.tenant, &self.namespace)?;
        }
        // SEAM-24 INV-BAK-12: (ruling Q10; T4-3f-2a) a superseding envelope waits for T4-3f-2c, grouped or not
        if DATA_RECORD_FAMILIES.contains(&record) {
            return Err(StageCode::SchemaUnsupported);
        }
        let fact = decode()?;
        if !fact_of_family(record, family == FAMILY_OBJECT_GROUP, &fact) {
            return Err(StageCode::Integrity);
        }
        self.fold(fact)
    }

    fn bucket_known(&self, bucket: &[u8; 16]) -> Result<(), StageCode> {
        // SEAM-24 INV-BAK-26: I2, nothing is restored into a bucket the snapshot does not restore
        if self.levels.contains_key(bucket) {
            Ok(())
        } else {
            Err(StageCode::Integrity)
        }
    }

    fn version_known(&self, id: &[u8; 32], kind: Option<EntryKind>) -> Result<(), StageCode> {
        // SEAM-24 INV-BAK-26: I4, an order or child row of a version the snapshot does not restore is refused
        match self.versions.get(id) {
            Some(k) if kind.is_none_or(|want| *k == want) => Ok(()),
            _ => Err(StageCode::Integrity),
        }
    }

    fn fold(&mut self, fact: Fact<'_>) -> Result<(), StageCode> {
        match fact {
            Fact::Plain => {}
            Fact::BucketName { bucket } => {
                self.named.insert(bucket);
            }
            Fact::Bucket { bucket } => {
                // SEAM-24 INV-BAK-12: (ruling Q-C) the levels stay under the record's bound
                if self.levels.len() >= MAX_RESTORED_LEVELS {
                    return Err(StageCode::SchemaUnsupported);
                }
                self.levels.insert(bucket, (0, 0));
            }
            Fact::Head {
                bucket,
                key,
                current,
                last_version_seq,
            } => {
                self.bucket_known(&bucket)?;
                if let Some((generation, kind)) = current {
                    self.currents
                        .push((version_id(&bucket, key, &generation), kind));
                }
                self.heads.insert(key_id(&bucket, key), last_version_seq);
            }
            Fact::Version {
                bucket,
                key,
                generation,
                body_generation,
                kind,
                version_seq,
                logical_length,
                inline,
                manifest_root,
            } => {
                // SEAM-24 INV-BAK-26: I1, the version a key names is the body's own
                if generation != body_generation {
                    return Err(StageCode::Integrity);
                }
                // SEAM-24 INV-BAK-29: (T4-3f-2a) an Object whose bytes are records names its manifest, checked at the
                // end against the staged pages (I5); an inline one or a delete marker names none
                match (kind == EntryKind::Object && !inline, manifest_root) {
                    (true, Some(root)) => self.roots.push(root),
                    (false, None) => {}
                    _ => return Err(StageCode::Integrity),
                }
                // SEAM-24 INV-BAK-26: I3, no version is above its head's last sequence (checked at the end)
                let seq = self.seqs.entry(key_id(&bucket, key)).or_insert(0);
                *seq = (*seq).max(version_seq);
                let level = self.levels.get_mut(&bucket).ok_or(StageCode::Integrity)?;
                level.1 = level.1.checked_add(1).ok_or(StageCode::Integrity)?;
                if kind == EntryKind::Object {
                    level.0 = level
                        .0
                        .checked_add(logical_length)
                        .ok_or(StageCode::Integrity)?;
                }
                self.versions
                    .insert(version_id(&bucket, key, &generation), kind);
            }
            Fact::Order {
                bucket,
                key,
                generation,
                kind,
            } => {
                self.bucket_known(&bucket)?;
                self.refs
                    .push((version_id(&bucket, key, &generation), Some(kind)));
            }
            Fact::Child {
                bucket,
                key,
                generation,
            }
            | Fact::Release {
                bucket,
                key,
                generation,
            } => {
                self.bucket_known(&bucket)?;
                self.refs
                    .push((version_id(&bucket, key, &generation), None));
            }
            Fact::Grouped { bucket } => {
                self.bucket_known(&bucket)?;
            }
            Fact::Folder {
                bucket,
                descriptor_id,
                descriptor_generation,
            } => {
                // SEAM-24 INV-BAK-26: I2, a restored folder ACL sits on a bucket this restore restores, never another
                self.bucket_known(&bucket)?;
                self.folders.push((descriptor_id, descriptor_generation));
            }
            Fact::Descriptor {
                descriptor_id,
                generation,
            } => {
                self.descriptors.insert(descriptor_id, generation);
            }
            Fact::Record {
                bucket,
                record_id,
                stored_length,
                placements,
                coverage_set,
                stripe_set,
            } => {
                if let Some(b) = bucket {
                    self.bucket_known(&b)?;
                }
                // SEAM-24 INV-BAK-29: (T4-3f-2a) a staged record is a filled row: placed, coverage none (unknown until
                // the destination proves its own), never striped, never empty, and staged once
                if placements == 0 || coverage_set || stripe_set || stored_length == 0 {
                    return Err(StageCode::Integrity);
                }
                if self.records.insert(record_id, stored_length).is_some() {
                    return Err(StageCode::Integrity);
                }
            }
            Fact::Page {
                bucket,
                manifest_id,
                page,
                root,
                sha256,
                records,
            } => {
                if let Some(b) = bucket {
                    self.bucket_known(&b)?;
                }
                let staged = StagedPage {
                    root,
                    sha256,
                    records,
                };
                if self.pages.insert((manifest_id, page), staged).is_some() {
                    return Err(StageCode::Integrity);
                }
            }
        }
        Ok(())
    }

    /// (S4.18 T4-3f-2a) I5-I7 once every row is in (grouped pages and records sort apart from their versions).
    fn check_records(&self) -> Result<(), StageCode> {
        // SEAM-24 INV-BAK-26: I5, every non-inline version's pages are all staged and its root page is the one its
        // root digest names (SEAM-04 verify_root: the digest, then the root flag)
        for r in &self.roots {
            for page in 0..r.page_count {
                let p = self
                    .pages
                    .get(&(r.manifest_id, page))
                    .ok_or(StageCode::Integrity)?;
                if page == 0 && (!p.root || p.sha256 != r.root_digest) {
                    return Err(StageCode::Integrity);
                }
            }
        }
        // SEAM-24 INV-BAK-29: I6, every record a staged page names is a staged record
        if self
            .pages
            .values()
            .flat_map(|p| p.records.iter())
            .any(|rid| !self.records.contains_key(rid))
        {
            return Err(StageCode::Integrity);
        }
        // SEAM-21 INV-ADM-01: I7, the staged records sum to the start's reservation (field 31): every record of the
        // signed inventory was staged, each checked against its entry, so an equal sum is the same set
        let staged = self
            .records
            .values()
            .try_fold(0u64, |a, n| a.checked_add(*n))
            .ok_or(StageCode::Integrity)?;
        if staged != self.expected_stored {
            return Err(StageCode::Integrity);
        }
        Ok(())
    }

    /// The verdict after the last row.
    ///
    /// # Errors
    /// [`StageCode::Integrity`] when fewer rows came than the record counted, a `0x02` name or a head's current
    /// version names nothing staged.
    pub fn finish(self) -> Result<Verified, StageCode> {
        // SEAM-24 INV-BAK-12: every row the record counted was read, no fewer
        if self.rows != self.expected_rows {
            return Err(StageCode::Integrity);
        }
        // SEAM-24 INV-BAK-26: I2 for names, I3 for heads' current versions
        if self.named.iter().any(|b| !self.levels.contains_key(b)) {
            return Err(StageCode::Integrity);
        }
        for (id, kind) in &self.currents {
            self.version_known(id, Some(*kind))?;
        }
        // SEAM-24 INV-BAK-26: (S4.18 T4-3f) I4 for order, child and release rows, and I3's sequence bound, once every
        // row is in: the 0x31 key order puts top-level child rows before the grouped (0xE7) versions they name
        for (id, kind) in &self.refs {
            self.version_known(id, *kind)?;
        }
        if self
            .seqs
            .iter()
            .any(|(k, seq)| self.heads.get(k).is_some_and(|last| seq > last))
        {
            return Err(StageCode::Integrity);
        }
        // SEAM-14 INV-AUZ-25: (S4.18 T4-3f) every folder names a staged descriptor at its own generation, and
        // every staged descriptor is named by a folder: a restored ACL is the pair the source wrote, never half of it
        if self
            .folders
            .iter()
            .any(|(id, g)| self.descriptors.get(id) != Some(g))
        {
            return Err(StageCode::Integrity);
        }
        let named: BTreeSet<&[u8; 16]> = self.folders.iter().map(|(id, _)| id).collect();
        if self.descriptors.keys().any(|id| !named.contains(id)) {
            return Err(StageCode::Integrity);
        }
        self.check_records()?;
        Ok(Verified {
            rows: self.rows,
            levels: self
                .levels
                .into_iter()
                .map(
                    |(bucket_id, (logical_total_bytes, versions))| RestoredLevel {
                        bucket_id,
                        logical_total_bytes,
                        versions,
                    },
                )
                .collect(),
        })
    }
}

#[cfg(test)]
#[path = "restore_verify_tests.rs"]
mod tests;
