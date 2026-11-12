//! SEAM-03 §3.6.5 / §3.11 typed indexes: the value bodies v1 of IndexDefinition `0x51` ([`IndexDefinition`],
//! `schema_id` 0x031C) and IndexEntry `0x50` ([`IndexEntry`], 0x031D), mirroring `schemas/records/md/index.v1.proto`.
//! Decoding goes through [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then
//! [`Body::check`] (the rules in the `.proto`). Every refusal is `MD_VALUE_MALFORMED`.
//!
//! The built-in index (S4.2 slice (d), XO ruling of 8 November 2026) is [`IndexDefinition::builtin_content_type`]:
//! SystemField `content_type`, field 1, utf8, `required: false`. Its entries are written by an outbox consumer, never by
//! the publication transaction, and a search through it reports the definition's [`IndexWatermark`] (INV-MD-28).
//! S4.2 (h) adds the second built-in, [`IndexDefinition::builtin_size`]: SystemField `size` (the version's logical
//! length), field 2, u64 (its entry key's typed value is big-endian, so a size range is one key range), written by the
//! same consumer and backfill.
//!
//! Pilot status (the namespace-fence pattern): the §3.6.11 table row and the generated `key-layout.v1.toml` `schemas`
//! entry are owed with the seam text (the daily docs PR); golden fixtures come from
//! `tools/fixture-ref/md_index_bodies.py`.

use super::publication::{Body, bad, id, in_range};
use crate::error::MdCodecError;
use crate::outbox::MAX_PARTITIONS;

/// `schema_version` of [`IndexDefinition`] and [`IndexEntry`].
pub const INDEX_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of [`IndexDefinition`] (family `0x51`; 0x031B is RecordOwner's, #1402).
pub const INDEX_DEFINITION_SCHEMA_ID: u16 = 0x031C;
/// `schema_id` of [`IndexEntry`] (family `0x50`).
pub const INDEX_ENTRY_SCHEMA_ID: u16 = 0x031D;
/// The built-in content-type index's `field_id`.
pub const FIELD_CONTENT_TYPE: u32 = 1;
/// The built-in size index's `field_id` (S4.2 (h)).
pub const FIELD_SIZE: u32 = 2;
/// SystemField code of `content_type` (ObjectVersion field `content_type`).
pub const SYSTEM_FIELD_CONTENT_TYPE: u32 = 1;
/// SystemField code of `size` (ObjectVersion field `logical_length`, S4.2 (h)).
pub const SYSTEM_FIELD_SIZE: u32 = 2;
/// The §3.4.2 typed-value tag of a u64 (big-endian, so the key order is the numeric order).
pub const VALUE_TYPE_U64: u32 = 0x03;
/// The §3.4.2 typed-value tag of a utf8 string.
pub const VALUE_TYPE_UTF8: u32 = 0x06;
/// `user_metadata_name` is 1..=this many bytes.
pub const USER_METADATA_NAME_MAX: usize = 128;
/// `rich_path` is 1..=this many bytes.
pub const RICH_PATH_MAX: usize = 1024;
/// `failure_reason` is 1..=this many bytes.
pub const FAILURE_REASON_MAX: usize = 256;
/// `backfill_after` is 1..=this many bytes (an object key, `ObjectKey::MAX_BYTES`).
pub const BACKFILL_AFTER_MAX: usize = 1024;

/// `source_kind` codes (§3.11 `source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SourceKind {
    SystemField = 1,
    UserMetadata = 2,
    RichPath = 3,
}

/// §3.11 index `state`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum IndexState {
    /// Being built: a search through it is `MD_INDEX_NOT_READY`.
    Building = 1,
    /// Complete up to its watermark.
    Ready = 2,
    /// Build failed (`failure_reason` says why): `MD_INDEX_NOT_READY`.
    Failed = 3,
    /// Being removed: `MD_INDEX_NOT_READY`.
    Dropping = 4,
}

impl IndexState {
    /// The state of a listed code (`None` for 0 or an unlisted one).
    pub(crate) fn from_code(v: u32) -> Option<Self> {
        Some(match v {
            1 => Self::Building,
            2 => Self::Ready,
            3 => Self::Failed,
            4 => Self::Dropping,
            _ => return None,
        })
    }
}

/// §3.11 `IndexWatermark`: the index reflects every outbox event at or below `frontier`, as of `snapshot_ts`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IndexWatermark {
    #[prost(uint64, tag = "1")]
    pub snapshot_ts: u64,
    /// The last outbox `commit_order` applied per partition, partition 0 first (§3.12 Frontier v1).
    #[prost(uint64, repeated, tag = "2")]
    pub frontier: Vec<u64>,
}

impl IndexWatermark {
    fn check(&self) -> Result<(), MdCodecError> {
        if self.snapshot_ts == 0 {
            return Err(bad("watermark snapshot_ts is 0"));
        }
        if self.frontier.is_empty() || self.frontier.len() > usize::from(MAX_PARTITIONS) {
            return Err(bad("watermark frontier is not 1..=256 partitions"));
        }
        Ok(())
    }

    /// The watermark as a §3.12 [`crate::outbox::Frontier`].
    #[must_use]
    pub fn as_frontier(&self) -> Option<crate::outbox::Frontier> {
        crate::outbox::Frontier::from_orders(self.frontier.clone())
    }
}

/// IndexDefinition `0x51` v1 (§3.11).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IndexDefinition {
    #[prost(bytes = "vec", tag = "1")]
    pub bucket_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub field_id: u32,
    #[prost(uint32, tag = "3")]
    pub source_kind: u32,
    #[prost(uint32, tag = "4")]
    pub system_field: u32,
    #[prost(string, tag = "5")]
    pub user_metadata_name: String,
    #[prost(bytes = "vec", tag = "6")]
    pub rich_path: Vec<u8>,
    #[prost(uint32, tag = "7")]
    pub value_type: u32,
    #[prost(bool, tag = "8")]
    pub required: bool,
    #[prost(uint32, tag = "9")]
    pub state: u32,
    #[prost(uint64, tag = "10")]
    pub definition_generation: u64,
    #[prost(message, optional, tag = "11")]
    pub watermark: Option<IndexWatermark>,
    #[prost(string, tag = "12")]
    pub failure_reason: String,
    /// The backfill's resume: the last object key it indexed (1..=[`BACKFILL_AFTER_MAX`] bytes), present only while
    /// Building. A backfill page commits it with its entries; the flip to Ready clears it.
    #[prost(bytes = "vec", tag = "13")]
    pub backfill_after: Vec<u8>,
}

impl IndexDefinition {
    /// The built-in content-type index of `bucket` (16 bytes) in `state`, at definition generation 1, not required
    /// (the XO's async ruling). A `Ready` definition needs a watermark before it encodes.
    #[must_use]
    pub fn builtin_content_type(
        bucket: [u8; 16],
        state: IndexState,
        watermark: Option<IndexWatermark>,
    ) -> Self {
        Self {
            bucket_id: bucket.to_vec(),
            field_id: FIELD_CONTENT_TYPE,
            source_kind: SourceKind::SystemField as u32,
            system_field: SYSTEM_FIELD_CONTENT_TYPE,
            value_type: VALUE_TYPE_UTF8,
            required: false,
            state: state as u32,
            definition_generation: 1,
            watermark,
            ..Self::default()
        }
    }

    /// The built-in size index of `bucket` (S4.2 (h)): SystemField `size` (the version's logical length), field 2, u64,
    /// not required (async, as the content-type index), at definition generation 1 in `state`.
    #[must_use]
    pub fn builtin_size(
        bucket: [u8; 16],
        state: IndexState,
        watermark: Option<IndexWatermark>,
    ) -> Self {
        Self {
            field_id: FIELD_SIZE,
            system_field: SYSTEM_FIELD_SIZE,
            value_type: VALUE_TYPE_U64,
            ..Self::builtin_content_type(bucket, state, watermark)
        }
    }

    /// The built-in definition of `field_id` ([`FIELD_CONTENT_TYPE`] or [`FIELD_SIZE`]); `None` for any other field.
    #[must_use]
    pub fn builtin(
        field_id: u32,
        bucket: [u8; 16],
        state: IndexState,
        watermark: Option<IndexWatermark>,
    ) -> Option<Self> {
        match field_id {
            FIELD_CONTENT_TYPE => Some(Self::builtin_content_type(bucket, state, watermark)),
            FIELD_SIZE => Some(Self::builtin_size(bucket, state, watermark)),
            _ => None,
        }
    }

    /// The decoded `state` (a checked body always has a listed one).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn index_state(&self) -> Result<IndexState, MdCodecError> {
        IndexState::from_code(self.state).ok_or_else(|| bad("state is not a listed state"))
    }

    /// The body's `bucket_id` (checked 16 non-zero bytes).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when it is not.
    pub fn bucket(&self) -> Result<[u8; 16], MdCodecError> {
        id(&self.bucket_id, "bucket_id is not a 16-byte non-zero id")?;
        self.bucket_id
            .as_slice()
            .try_into()
            .map_err(|_| bad("bucket_id is not a 16-byte non-zero id"))
    }
}

impl Body for IndexDefinition {
    const SCHEMA_ID: u16 = INDEX_DEFINITION_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        self.bucket()?;
        if self.field_id == 0 {
            return Err(bad("field_id is 0"));
        }
        // SEAM-03 INV-MD-38: presence couplings, never a defaulted sub-field
        let (sys, meta, rich) = (
            self.system_field != 0,
            !self.user_metadata_name.is_empty(),
            !self.rich_path.is_empty(),
        );
        match self.source_kind {
            1 if sys && !meta && !rich => {
                in_range(
                    self.system_field,
                    SYSTEM_FIELD_CONTENT_TYPE,
                    SYSTEM_FIELD_SIZE,
                    "system_field is not a listed field",
                )?;
            }
            2 if !sys && meta && !rich => {
                if self.user_metadata_name.len() > USER_METADATA_NAME_MAX {
                    return Err(bad("user_metadata_name above 128 bytes"));
                }
            }
            3 if !sys && !meta && rich => {
                if self.rich_path.len() > RICH_PATH_MAX {
                    return Err(bad("rich_path above 1024 bytes"));
                }
            }
            1..=3 => return Err(bad("source fields do not match source_kind")),
            _ => return Err(bad("source_kind is not a listed kind")),
        }
        in_range(
            self.value_type,
            0x01,
            0x07,
            "value_type is not a typed-value tag",
        )?;
        // a listed system field has one value type: content_type a utf8 string, size a u64
        match (
            self.source_kind == SourceKind::SystemField as u32,
            self.system_field,
        ) {
            (true, SYSTEM_FIELD_CONTENT_TYPE) if self.value_type != VALUE_TYPE_UTF8 => {
                return Err(bad("system field content_type is not utf8"));
            }
            (true, SYSTEM_FIELD_SIZE) if self.value_type != VALUE_TYPE_U64 => {
                return Err(bad("system field size is not u64"));
            }
            _ => {}
        }
        let state = self.index_state()?;
        if self.definition_generation == 0 {
            return Err(bad("definition_generation is 0"));
        }
        match (&self.watermark, state) {
            (None, IndexState::Ready) => return Err(bad("ready without a watermark")),
            (Some(w), _) => w.check()?,
            (None, _) => {}
        }
        if state == IndexState::Failed {
            if !(1..=FAILURE_REASON_MAX).contains(&self.failure_reason.len()) {
                return Err(bad("failed without a failure_reason of 1..=256 bytes"));
            }
        } else if !self.failure_reason.is_empty() {
            return Err(bad("failure_reason outside failed"));
        }
        if self.backfill_after.len() > BACKFILL_AFTER_MAX {
            return Err(bad("backfill_after above 1024 bytes"));
        }
        if state != IndexState::Building && !self.backfill_after.is_empty() {
            return Err(bad("backfill_after outside building"));
        }
        Ok(())
    }
}

/// IndexEntry `0x50` v1: header only, the key is the whole entry (§3.6.5).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IndexEntry {}

impl Body for IndexEntry {
    const SCHEMA_ID: u16 = INDEX_ENTRY_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::records::publication::{decode_body, encode_body};

    fn wm(p: usize) -> IndexWatermark {
        IndexWatermark {
            snapshot_ts: 7,
            frontier: vec![3; p],
        }
    }

    #[test]
    fn the_builtin_definition_round_trips() {
        let d = IndexDefinition::builtin_content_type([9; 16], IndexState::Ready, Some(wm(256)));
        let bytes = encode_body(&d).unwrap();
        assert_eq!(decode_body::<IndexDefinition>(&bytes).unwrap(), d);
        assert_eq!(d.index_state().unwrap(), IndexState::Ready);
        assert!(!d.required, "the built-in index is async (XO ruling)");
        assert_eq!(
            d.watermark.unwrap().as_frontier().unwrap().partitions(),
            256
        );
        // an empty-body IndexEntry encodes to nothing and decodes back
        assert!(encode_body(&IndexEntry {}).unwrap().is_empty());
        assert_eq!(decode_body::<IndexEntry>(&[]).unwrap(), IndexEntry {});
        assert!(decode_body::<IndexEntry>(&[0x08, 0x01]).is_err());
    }

    #[test]
    fn the_builtin_size_definition_round_trips_and_is_u64_only() {
        let d = IndexDefinition::builtin_size([9; 16], IndexState::Ready, Some(wm(4)));
        assert_eq!(
            (d.field_id, d.system_field, d.value_type, d.required),
            (FIELD_SIZE, SYSTEM_FIELD_SIZE, VALUE_TYPE_U64, false)
        );
        let bytes = encode_body(&d).unwrap();
        assert_eq!(decode_body::<IndexDefinition>(&bytes).unwrap(), d);
        assert_eq!(
            IndexDefinition::builtin(FIELD_SIZE, [9; 16], IndexState::Ready, Some(wm(4))),
            Some(d.clone())
        );
        assert!(IndexDefinition::builtin(3, [9; 16], IndexState::Building, None).is_none());
        // DENY: size as utf8, content_type as u64, an unlisted system field
        for bad_one in [
            IndexDefinition {
                value_type: VALUE_TYPE_UTF8,
                ..d.clone()
            },
            IndexDefinition {
                system_field: SYSTEM_FIELD_CONTENT_TYPE,
                ..d.clone()
            },
            IndexDefinition {
                system_field: 3,
                ..d
            },
        ] {
            assert!(encode_body(&bad_one).is_err(), "{bad_one:?}");
        }
    }

    #[test]
    fn the_rules_refuse_defaults_and_broken_couplings() {
        let ok = IndexDefinition::builtin_content_type([9; 16], IndexState::Building, None);
        assert!(encode_body(&ok).is_ok());
        // a Building definition carries its backfill resume (up to an object key's 1024 bytes) and round-trips it
        let resumed = IndexDefinition {
            backfill_after: vec![b'k'; BACKFILL_AFTER_MAX],
            ..ok.clone()
        };
        let bytes = encode_body(&resumed).unwrap();
        assert_eq!(decode_body::<IndexDefinition>(&bytes).unwrap(), resumed);
        let failed = IndexDefinition {
            state: IndexState::Failed as u32,
            failure_reason: "backfill aborted".into(),
            ..ok.clone()
        };
        assert!(encode_body(&failed).is_ok());
        let bad_ones = [
            IndexDefinition {
                bucket_id: vec![0; 16],
                ..ok.clone()
            },
            IndexDefinition {
                field_id: 0,
                ..ok.clone()
            },
            IndexDefinition {
                source_kind: 0,
                ..ok.clone()
            },
            IndexDefinition {
                source_kind: 4,
                ..ok.clone()
            },
            IndexDefinition {
                system_field: 2,
                ..ok.clone()
            },
            IndexDefinition {
                rich_path: vec![1],
                ..ok.clone()
            },
            IndexDefinition {
                value_type: 0x05,
                ..ok.clone()
            },
            IndexDefinition {
                value_type: 0x08,
                ..ok.clone()
            },
            IndexDefinition {
                state: 0,
                ..ok.clone()
            },
            IndexDefinition {
                state: 5,
                ..ok.clone()
            },
            IndexDefinition {
                definition_generation: 0,
                ..ok.clone()
            },
            IndexDefinition {
                state: IndexState::Ready as u32,
                ..ok.clone()
            },
            IndexDefinition {
                watermark: Some(wm(0)),
                ..ok.clone()
            },
            IndexDefinition {
                watermark: Some(wm(257)),
                ..ok.clone()
            },
            IndexDefinition {
                watermark: Some(IndexWatermark {
                    snapshot_ts: 0,
                    frontier: vec![1],
                }),
                ..ok.clone()
            },
            IndexDefinition {
                failure_reason: "x".into(),
                ..ok.clone()
            },
            IndexDefinition {
                failure_reason: String::new(),
                ..failed.clone()
            },
            IndexDefinition {
                failure_reason: "x".repeat(257),
                ..failed.clone()
            },
            IndexDefinition {
                backfill_after: vec![b'k'; BACKFILL_AFTER_MAX + 1],
                ..ok.clone()
            },
            IndexDefinition {
                backfill_after: b"k".to_vec(),
                state: IndexState::Ready as u32,
                watermark: Some(wm(1)),
                ..ok.clone()
            },
            IndexDefinition {
                backfill_after: b"k".to_vec(),
                ..failed.clone()
            },
        ];
        for (i, b) in bad_ones.iter().enumerate() {
            assert!(encode_body(b).is_err(), "case {i} encoded");
        }
        let meta = IndexDefinition {
            source_kind: SourceKind::UserMetadata as u32,
            system_field: 0,
            user_metadata_name: "color".into(),
            value_type: 0x07,
            ..ok.clone()
        };
        assert!(encode_body(&meta).is_ok());
        assert!(
            encode_body(&IndexDefinition {
                user_metadata_name: "x".repeat(129),
                ..meta
            })
            .is_err()
        );
    }
}
