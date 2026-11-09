//! SEAM-03 §3.4.4 WriterLock `0x12`: the value body v1 ([`WriterLock`], `schema_id` 0x0602), mirroring
//! `schemas/records/lk/writer-lock.v1.proto` (SEAM-06 §3.6, the fields S4.6 uses), and the WriterLockStateIndex `0x18`
//! entry ([`WriterLockStateIndexEntry`], `schema_id` 0x0322, an empty body after the §3.5 header). SEAM-06 owns the
//! meaning of every field; MD owns the bytes. The record's CAS `record_revision` is the §3.5 header's (as
//! NamespaceFence's), and the tenant and namespace are the header's owner stamp (INV-MD-05). Decoding goes through
//! [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then [`Body::check`].
//!
//! [`Body::check`] refuses only what is malformed (`MD_VALUE_MALFORMED`). It never refuses an unknown `format_version`,
//! `kind` or `state`: a CRC- and owner-valid record of a newer format is a lock this release cannot read, which the
//! publication guard and the lock transitions answer `LK_UNSUPPORTED_RECORD` and treat as held (SEAM-06 §3.7 last
//! row, INV-LK-47; nv-stx5's condition 2, 9 November 2026).
//!
//! Pilot status (S4.6 writer locks; nv-stx5's SEAM-03 OK of 9 November 2026): `0x0602` is SEAM-06's `0x06xx` body
//! range, `0x0322` SEAM-03's. The §3.6.11 table rows and the `key-layout.v1.toml` `schemas` entries are owed with the
//! seam text (the daily docs PR).

use super::publication::{Body, bad};
use crate::error::MdCodecError;

/// `schema_version` of [`WriterLock`] and [`WriterLockStateIndexEntry`].
pub const WRITER_LOCK_SCHEMA_VERSION: u16 = 1;
/// `schema_id` of [`WriterLock`] (SEAM-06's `0x06xx` body range; NamespaceFence is 0x0601).
pub const WRITER_LOCK_SCHEMA_ID: u16 = 0x0602;
/// `schema_id` of [`WriterLockStateIndexEntry`].
pub const WRITER_LOCK_STATE_INDEX_SCHEMA_ID: u16 = 0x0322;
/// `client_session_label` is at most this many bytes (SEAM-06 §3.6).
pub const CLIENT_SESSION_LABEL_MAX: usize = 128;
/// The most `idempotency` entries (SEAM-06 §3.7: the last 8 lock actions).
pub const IDEMPOTENCY_MAX: usize = 8;

/// One `idempotency` entry: a lock action's idempotency-key digest and the action.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IdempotencyEntry {
    /// SHA-256 of the idempotency key, 32 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub key_digest: Vec<u8>,
    /// The action code (SEAM-06 §3.7: 1 acquire, 2 heartbeat, 3 release; 4 reconcile, S4.6 slice 3 pilot, the §3.6
    /// row owed in the docs PR).
    #[prost(uint32, tag = "2")]
    pub op: u32,
}

/// WriterLock `0x12` v1 (SEAM-06 §3.6). Tags 20-23 are reserved for `commit_id`, `recovery`, `release` and
/// `extensions` (later slices); a body carrying one is refused by R4 as an unknown field.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct WriterLock {
    #[prost(uint32, tag = "1")]
    pub format_version: u32,
    /// 1 workflow, 2 operation; another code is a newer format (never refused here).
    #[prost(uint32, tag = "2")]
    pub kind: u32,
    /// 1 active, 2 orphaned, 3 recovery-blocked, 4 released; another code is a newer format (never refused here).
    #[prost(uint32, tag = "3")]
    pub state: u32,
    /// 16-byte `PrincipalId`.
    #[prost(bytes = "vec", tag = "4")]
    pub owner_principal: Vec<u8>,
    /// 16-byte `LockSessionId`.
    #[prost(bytes = "vec", tag = "5")]
    pub owner_session: Vec<u8>,
    /// Display only, at most 128 bytes.
    #[prost(string, tag = "6")]
    pub client_session_label: String,
    /// >= 1.
    #[prost(uint64, tag = "7")]
    pub fencing_counter: u64,
    /// >= 1.
    #[prost(uint64, tag = "8")]
    pub acquired_epoch: u64,
    /// Empty (the key was absent at acquire) or a 16-byte `InternalGenerationId`.
    #[prost(bytes = "vec", tag = "9")]
    pub base_generation: Vec<u8>,
    /// Empty or a 16-byte `InternalGenerationId`.
    #[prost(bytes = "vec", tag = "10")]
    pub last_published_generation: Vec<u8>,
    /// >= 1.
    #[prost(uint64, tag = "11")]
    pub lock_policy_generation: u64,
    /// >= 1.
    #[prost(uint32, tag = "12")]
    pub token_key_generation: u32,
    #[prost(uint64, tag = "13")]
    pub heartbeat_seq: u64,
    #[prost(uint32, tag = "14")]
    pub heartbeat_interval_ms: u32,
    #[prost(uint32, tag = "15")]
    pub orphan_after_ms: u32,
    /// Informational only (SEAM-06 §3.6: never a decision input).
    #[prost(int64, tag = "16")]
    pub acquired_at_ms: i64,
    #[prost(int64, tag = "17")]
    pub last_heartbeat_at_ms: i64,
    #[prost(int64, tag = "18")]
    pub state_changed_at_ms: i64,
    #[prost(message, repeated, tag = "19")]
    pub idempotency: Vec<IdempotencyEntry>,
}

impl core::fmt::Debug for WriterLock {
    /// The label is client-chosen text: only its length shows (MVP §16 L1089).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WriterLock")
            .field("format_version", &self.format_version)
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("fencing_counter", &self.fencing_counter)
            .field("acquired_epoch", &self.acquired_epoch)
            .field("heartbeat_seq", &self.heartbeat_seq)
            .field("label_len", &self.client_session_label.len())
            .finish_non_exhaustive()
    }
}

fn id16(v: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if v.len() != 16 || v.iter().all(|&b| b == 0) {
        return Err(bad(what));
    }
    Ok(())
}

fn opt_id16(v: &[u8], what: &'static str) -> Result<(), MdCodecError> {
    if v.is_empty() {
        return Ok(());
    }
    id16(v, what)
}

impl Body for WriterLock {
    const SCHEMA_ID: u16 = WRITER_LOCK_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-06 INV-LK-47: format_version, kind and state are NOT checked here; an unknown one is a newer record,
        // answered LK_UNSUPPORTED_RECORD by its reader, never MD_VALUE_MALFORMED
        id16(&self.owner_principal, "owner_principal is not a 16-byte id")?;
        id16(&self.owner_session, "owner_session is not a 16-byte id")?;
        if self.client_session_label.len() > CLIENT_SESSION_LABEL_MAX {
            return Err(bad("client_session_label above 128 bytes"));
        }
        // SEAM-06 INV-LK-37: a fencing value or generation is never 0
        if self.fencing_counter == 0
            || self.acquired_epoch == 0
            || self.lock_policy_generation == 0
            || self.token_key_generation == 0
        {
            return Err(bad("a fencing value or generation is 0"));
        }
        opt_id16(
            &self.base_generation,
            "base_generation is not empty or a 16-byte id",
        )?;
        opt_id16(
            &self.last_published_generation,
            "last_published_generation is not empty or a 16-byte id",
        )?;
        if self.idempotency.len() > IDEMPOTENCY_MAX {
            return Err(bad("idempotency holds more than 8 entries"));
        }
        if self
            .idempotency
            .iter()
            .any(|e| e.key_digest.len() != 32 || !(1..=4).contains(&e.op))
        {
            return Err(bad("an idempotency entry is malformed"));
        }
        Ok(())
    }
}

impl WriterLock {
    /// SEAM-06 §3.9 rows 9-13 under SEAM-03 `Guard::NoWriterLock` (S4.6; nv-stx5's conditions of 9 November 2026):
    /// `None` when the record admits a mutation (`released`: the tombstone keeps only the counter), else the refusal:
    /// `active` `LK_LOCK_HELD`, `orphaned` `LK_LOCK_ORPHANED`, `recovery-blocked` `LK_LOCK_RECOVERY_BLOCKED`, and a
    /// `format_version`, `kind` or `state` this release does not know `LK_UNSUPPORTED_RECORD`, treated as held
    /// (INV-LK-47). Until slice 3 carries the lock token on a PUT, the lock's own owner is refused like anyone else.
    /// The one mapping CP-019's guard and every double use.
    #[must_use]
    pub fn publish_refusal(&self) -> Option<nv_stx_errors::ErrorCode> {
        use nv_stx_errors::lk;
        match (self.format_version, self.kind, self.state) {
            (1, 1 | 2, 4) => None,
            (1, 1 | 2, 1) => Some(lk::LK_LOCK_HELD),
            (1, 1 | 2, 2) => Some(lk::LK_LOCK_ORPHANED),
            (1, 1 | 2, 3) => Some(lk::LK_LOCK_RECOVERY_BLOCKED),
            _ => Some(lk::LK_UNSUPPORTED_RECORD),
        }
    }

    /// SEAM-06 §3.9 rows 4-13 for a mutation that presents a writer-lock token, under SEAM-03 `Guard::WriterLockHeld`
    /// (S4.6 slice 3; nv-stx5's ruling of 9 November 2026): `None` when `holder` is this record's current holder, else
    /// the refusal. In order: an unknown format, kind or state is [`Self::publish_refusal`]'s `LK_UNSUPPORTED_RECORD`;
    /// a `released` record is `LK_FENCED` (row 4: the token outlived its lock); another fencing counter or session is
    /// `LK_FENCED` (row 7: a break or a reconcile since); then another owner or epoch, or a state other than `active`,
    /// is this record's [`Self::publish_refusal`] (`active` `LK_LOCK_HELD`, row 6 indistinguishable from row 5;
    /// `orphaned` and `recovery-blocked` their own codes). An absent record is [`held_absent_refusal`]'s. The one
    /// mapping CP-019's guard and every double use.
    #[must_use]
    pub fn held_refusal(&self, holder: &LockHolder) -> Option<nv_stx_errors::ErrorCode> {
        use nv_stx_errors::lk;
        let refusal = self.publish_refusal();
        if refusal == Some(lk::LK_UNSUPPORTED_RECORD) {
            return refusal;
        }
        // SEAM-06 INV-LK-05: a released lock, or another incarnation of it, fences the token's holder
        if self.state == 4
            || self.fencing_counter != holder.fencing_counter
            || self.owner_session.as_slice() != holder.session.as_slice()
        {
            return Some(lk::LK_FENCED);
        }
        if self.state != 1
            || self.owner_principal.as_slice() != holder.owner.as_slice()
            || self.acquired_epoch != holder.namespace_epoch
        {
            // a non-active state answers by its own code; an active lock of another owner or epoch as held (row 6)
            return refusal.or(Some(lk::LK_LOCK_HELD));
        }
        None
    }
}

/// What a mutation presenting a writer-lock token claims about the lock it holds (S4.6 slice 3): the values of the
/// opened token's payload and the request's principal, compared by [`WriterLock::held_refusal`] with the record read
/// inside the publication transaction. Plain bytes and integers, as the record stores them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockHolder {
    /// The fencing counter the token was issued at.
    pub fencing_counter: u64,
    /// The token's 16-byte lock session.
    pub session: [u8; 16],
    /// The publishing principal (row 6: never another than the record's owner).
    pub owner: [u8; 16],
    /// The namespace epoch the token was issued under (the record's `acquired_epoch`).
    pub namespace_epoch: u64,
}

/// SEAM-06 §3.9 row 4 under `Guard::WriterLockHeld`: a token presented for a key with no writer-lock record is
/// `LK_FENCED` (the lock it names is gone, never "unlocked").
#[must_use]
pub fn held_absent_refusal() -> nv_stx_errors::ErrorCode {
    nv_stx_errors::lk::LK_FENCED
}

/// WriterLockStateIndex `0x18` entry v1: no fields. The key `(state, bucket_id, key)` is the whole fact; the value is
/// the §3.5 header and this empty body, never a zero-length value (nv-stx5's condition (2)).
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct WriterLockStateIndexEntry {}

impl Body for WriterLockStateIndexEntry {
    const SCHEMA_ID: u16 = WRITER_LOCK_STATE_INDEX_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::records::publication::{decode_body, encode_body};
    use prost::Message;

    fn active() -> WriterLock {
        WriterLock {
            format_version: 1,
            kind: 1,
            state: 1,
            owner_principal: vec![8; 16],
            owner_session: vec![9; 16],
            fencing_counter: 1,
            acquired_epoch: 1,
            lock_policy_generation: 1,
            token_key_generation: 1,
            ..WriterLock::default()
        }
    }

    #[test]
    fn a_lock_round_trips_and_a_newer_state_is_not_malformed() {
        let l = active();
        let bytes = encode_body(&l).unwrap();
        assert_eq!(decode_body::<WriterLock>(&bytes).unwrap(), l);
        // SEAM-06 INV-LK-47: an unknown state, kind or format decodes; its reader answers LK_UNSUPPORTED_RECORD
        for newer in [
            WriterLock {
                state: 9,
                ..active()
            },
            WriterLock {
                kind: 7,
                ..active()
            },
            WriterLock {
                format_version: 2,
                ..active()
            },
        ] {
            assert!(decode_body::<WriterLock>(&encode_body(&newer).unwrap()).is_ok());
        }
        // slice 3: a reconcile's idempotency entry (action 4) decodes
        let reconciled = WriterLock {
            idempotency: vec![IdempotencyEntry {
                key_digest: vec![1; 32],
                op: 4,
            }],
            ..active()
        };
        assert_eq!(
            decode_body::<WriterLock>(&encode_body(&reconciled).unwrap()).unwrap(),
            reconciled
        );
        // R4: a reserved tag (20, commit_id) is an unknown field, refused
        let mut extra = bytes.clone();
        extra.extend_from_slice(&[0xA2, 0x01, 0x00]); // field 20, length-delimited, empty
        assert!(decode_body::<WriterLock>(&extra).is_err());
        // the index entry has an empty body
        assert!(
            encode_body(&WriterLockStateIndexEntry {})
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_rules_refuse_malformed_locks() {
        let bad_ones = [
            WriterLock {
                owner_principal: vec![0; 16],
                ..active()
            },
            WriterLock {
                owner_session: vec![1; 15],
                ..active()
            },
            WriterLock {
                fencing_counter: 0,
                ..active()
            },
            WriterLock {
                acquired_epoch: 0,
                ..active()
            },
            WriterLock {
                token_key_generation: 0,
                ..active()
            },
            WriterLock {
                base_generation: vec![1; 3],
                ..active()
            },
            WriterLock {
                client_session_label: "x".repeat(129),
                ..active()
            },
            WriterLock {
                idempotency: vec![
                    IdempotencyEntry {
                        key_digest: vec![1; 32],
                        op: 1
                    };
                    9
                ],
                ..active()
            },
            WriterLock {
                idempotency: vec![IdempotencyEntry {
                    key_digest: vec![1; 31],
                    op: 1,
                }],
                ..active()
            },
            // slice 3: 4 (reconcile) is the last action code; 5 is unknown
            WriterLock {
                idempotency: vec![IdempotencyEntry {
                    key_digest: vec![1; 32],
                    op: 5,
                }],
                ..active()
            },
        ];
        for (i, b) in bad_ones.iter().enumerate() {
            assert!(b.check().is_err(), "case {i} passed: {b:?}");
            assert!(
                decode_body::<WriterLock>(&b.encode_to_vec()).is_err(),
                "case {i}"
            );
        }
    }

    /// S4.6 slice 3, `Guard::WriterLockHeld`'s mapping (nv-stx5's ruling; SEAM-06 §3.9 rows 4-13). ALLOW: the active
    /// record's own holder (counter, session, owner, epoch). DENY: absent, released (a released lock and a broken one,
    /// whose counter moved too) `LK_FENCED`; another counter or session `LK_FENCED`; another owner or epoch on an active
    /// lock `LK_LOCK_HELD`; orphaned, recovery-blocked and an unknown format their own codes, even for the exact holder.
    #[test]
    fn the_held_guard_admits_only_the_records_current_holder() {
        use nv_stx_errors::lk;
        let holder = LockHolder {
            fencing_counter: 1,
            session: [9; 16],
            owner: [8; 16],
            namespace_epoch: 1,
        };
        assert_eq!(active().held_refusal(&holder), None);
        assert_eq!(held_absent_refusal(), lk::LK_FENCED);
        let broken = WriterLock {
            state: 4,
            fencing_counter: 2,
            ..active()
        };
        for (what, l, h, want) in [
            (
                "released",
                WriterLock {
                    state: 4,
                    ..active()
                },
                holder,
                lk::LK_FENCED,
            ),
            ("broken", broken, holder, lk::LK_FENCED),
            (
                "other counter",
                active(),
                LockHolder {
                    fencing_counter: 2,
                    ..holder
                },
                lk::LK_FENCED,
            ),
            (
                "other session",
                active(),
                LockHolder {
                    session: [7; 16],
                    ..holder
                },
                lk::LK_FENCED,
            ),
            (
                "other owner",
                active(),
                LockHolder {
                    owner: [6; 16],
                    ..holder
                },
                lk::LK_LOCK_HELD,
            ),
            (
                "other epoch",
                active(),
                LockHolder {
                    namespace_epoch: 2,
                    ..holder
                },
                lk::LK_LOCK_HELD,
            ),
            (
                "orphaned",
                WriterLock {
                    state: 2,
                    ..active()
                },
                holder,
                lk::LK_LOCK_ORPHANED,
            ),
            (
                "recovery-blocked",
                WriterLock {
                    state: 3,
                    ..active()
                },
                holder,
                lk::LK_LOCK_RECOVERY_BLOCKED,
            ),
            (
                "unknown state",
                WriterLock {
                    state: 9,
                    ..active()
                },
                holder,
                lk::LK_UNSUPPORTED_RECORD,
            ),
        ] {
            assert_eq!(l.held_refusal(&h), Some(want), "{what}");
        }
    }
}
