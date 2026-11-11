//! `LockChangeEvent`, the payload of the SEAM-03 §3.6.6 `lock.changed` outbox event (SEAM-06 §3.18): written in the
//! same transaction as every writer-lock state or ownership change (acquire, orphaning, reconcile, release, break),
//! never for a heartbeat that only advances `heartbeat_seq`.
//!
//! Payload v1 (namespace-private, never rendered; at most [`MAX_ENCODED_LEN`] bytes): big-endian, in this order, no
//! trailing byte. `version` `0x01`; `transition` u8 ([`LockTransition`]); `identity_digest` 32 B (SEAM-06 §3.5);
//! `bucket` 16 B; `lock_kind` u8; `old_state` u8 (0: no record before); `new_state` u8; `fencing_counter_old` u64 (0:
//! no record before); `fencing_counter_new` u64 (≥ 1); `owner_principal` 16 B; `owner_session` 16 B (the session after
//! the change); `actor` 16 B (the request's principal); `namespace_epoch` u64 (≥ 1); `reason_len` u16 then the break's
//! reason (0..=1,024 printable ASCII bytes; 0 for every other transition).
//!
//! It is the §3.18 subset a workflow lock has: `commit_id` belongs to an operation lock, which this release does not
//! write. It never carries the key's bytes, a lock token, `lock_token_fp` or any hash of a token (INV-LK-40); the key
//! is reached through `identity_digest` by a reader holding the namespace's records. Anything outside the layout
//! decodes as `None`, never as a default.

use core::fmt;

use nv_stx_types::generation::{FencingCounter, NamespaceEpoch};
use nv_stx_types::id::{BucketId, LockSessionId, PrincipalId};

use crate::writer::{LockKind, WriterLockState};

/// The payload's version byte.
pub const PAYLOAD_VERSION: u8 = 1;
/// The longest break reason (SEAM-06 §3.11: ≤ 1 KiB).
pub const MAX_REASON_LEN: usize = 1024;
/// The fixed part of the payload, before the reason's bytes.
const FIXED_LEN: usize = 1 + 1 + 32 + 16 + 1 + 1 + 1 + 8 + 8 + 16 + 16 + 16 + 8 + 2;
/// The largest encoded payload.
pub const MAX_ENCODED_LEN: usize = FIXED_LEN + MAX_REASON_LEN;

/// The §3.18 `transition`, numbered in the order SEAM-06 lists them. This release writes 1-5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockTransition {
    /// 1: none or released → active.
    Acquired,
    /// 2: active → orphaned (the use-site observation, §3.11).
    Orphaned,
    /// 3: orphaned → active under a new session, counter + 1.
    Reconciled,
    /// 4: active → released by its owner.
    Released,
    /// 5: orphaned → released by the administrative break, counter + 1.
    Broken,
    /// 6: active → active under another owner (not written by this release).
    Transferred,
    /// 7: → recovery-blocked by a restore (not written by this release).
    RecoveryBlocked,
}

impl LockTransition {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::Acquired => 1,
            Self::Orphaned => 2,
            Self::Reconciled => 3,
            Self::Released => 4,
            Self::Broken => 5,
            Self::Transferred => 6,
            Self::RecoveryBlocked => 7,
        }
    }

    /// The transition of a wire code; `None` for any other.
    pub const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::Acquired,
            2 => Self::Orphaned,
            3 => Self::Reconciled,
            4 => Self::Released,
            5 => Self::Broken,
            6 => Self::Transferred,
            7 => Self::RecoveryBlocked,
            _ => return None,
        })
    }
}

/// One writer-lock change, as its `lock.changed` event names it (module documentation).
#[derive(Clone, PartialEq, Eq)]
pub struct LockChangeEvent {
    pub transition: LockTransition,
    /// SEAM-06 §3.5 `LockIdentity::digest`.
    pub identity_digest: [u8; 32],
    pub bucket: BucketId,
    pub lock_kind: LockKind,
    /// `None`: the key had no lock record before.
    pub old_state: Option<WriterLockState>,
    pub new_state: WriterLockState,
    /// `None`: the key had no lock record before.
    pub fencing_counter_old: Option<FencingCounter>,
    pub fencing_counter_new: FencingCounter,
    pub owner_principal: PrincipalId,
    /// The owner session after the change.
    pub owner_session: LockSessionId,
    /// The principal whose request made the change.
    pub actor: PrincipalId,
    pub namespace_epoch: NamespaceEpoch,
    /// The administrative break's reason (printable ASCII, ≤ 1 KiB); empty for every other transition.
    pub reason: String,
}

impl fmt::Debug for LockChangeEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the reason is tenant text: only its length is rendered
        f.debug_struct("LockChangeEvent")
            .field("transition", &self.transition)
            .field("old_state", &self.old_state)
            .field("new_state", &self.new_state)
            .field("fencing_counter_old", &self.fencing_counter_old)
            .field("fencing_counter_new", &self.fencing_counter_new)
            .field("reason_len", &self.reason.len())
            .finish_non_exhaustive()
    }
}

fn reason_ok(r: &[u8]) -> bool {
    r.len() <= MAX_REASON_LEN && r.iter().all(|b| (0x20..=0x7E).contains(b))
}

impl LockChangeEvent {
    /// Payload v1 (module documentation); `None` for a reason the layout cannot hold.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let reason = self.reason.as_bytes();
        if !reason_ok(reason) {
            return None;
        }
        let mut out = Vec::with_capacity(FIXED_LEN + reason.len());
        out.push(PAYLOAD_VERSION);
        out.push(self.transition.code());
        out.extend_from_slice(&self.identity_digest);
        out.extend_from_slice(self.bucket.as_bytes());
        out.push(self.lock_kind.code());
        out.push(self.old_state.map_or(0, WriterLockState::code));
        out.push(self.new_state.code());
        out.extend_from_slice(
            &self
                .fencing_counter_old
                .map_or(0, |c| c.get())
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.fencing_counter_new.get().to_be_bytes());
        out.extend_from_slice(self.owner_principal.as_bytes());
        out.extend_from_slice(self.owner_session.as_bytes());
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&self.namespace_epoch.get().to_be_bytes());
        out.extend_from_slice(&u16::try_from(reason.len()).ok()?.to_be_bytes());
        out.extend_from_slice(reason);
        Some(out)
    }

    /// Payload v1 back; `None` for any byte outside the layout (another version, an unknown transition, kind or state
    /// code, a zero ID, counter or epoch, a reason too long or not printable, a short or long payload).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != PAYLOAD_VERSION {
            return None;
        }
        let transition = LockTransition::from_code(r.u8()?)?;
        let identity_digest: [u8; 32] = r.take(32)?.try_into().ok()?;
        let bucket = BucketId::from_bytes(r.id()?).ok()?;
        let lock_kind = known_kind(r.u8()?)?;
        let old_state = match r.u8()? {
            0 => None,
            c => Some(known_state(c)?),
        };
        let new_state = known_state(r.u8()?)?;
        let fencing_counter_old = match r.u64()? {
            0 => None,
            c => Some(FencingCounter::new(c)?),
        };
        let fencing_counter_new = FencingCounter::new(r.u64()?)?;
        let owner_principal = PrincipalId::from_bytes(r.id()?).ok()?;
        let owner_session = LockSessionId::from_bytes(r.id()?).ok()?;
        let actor = PrincipalId::from_bytes(r.id()?).ok()?;
        let namespace_epoch = NamespaceEpoch::new(r.u64()?)?;
        let reason_len = usize::from(r.u16()?);
        let reason = r.take(reason_len)?;
        if !reason_ok(reason) || !r.0.is_empty() {
            return None;
        }
        Some(Self {
            transition,
            identity_digest,
            bucket,
            lock_kind,
            old_state,
            new_state,
            fencing_counter_old,
            fencing_counter_new,
            owner_principal,
            owner_session,
            actor,
            namespace_epoch,
            reason: String::from_utf8(reason.to_vec()).ok()?,
        })
    }
}

fn known_kind(c: u8) -> Option<LockKind> {
    match LockKind::from_code(c) {
        LockKind::Unknown(_) => None,
        k => Some(k),
    }
}

fn known_state(c: u8) -> Option<WriterLockState> {
    match WriterLockState::from_code(c) {
        WriterLockState::Unknown(_) => None,
        s => Some(s),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (h, t) = self.0.split_at(n);
        self.0 = t;
        Some(h)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn id(&mut self) -> Option<[u8; 16]> {
        self.take(16)?.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

    use super::*;

    fn event() -> LockChangeEvent {
        LockChangeEvent {
            transition: LockTransition::Broken,
            identity_digest: [0x1D; 32],
            bucket: BucketId::from_bytes([0xB1; 16]).unwrap(),
            lock_kind: LockKind::Workflow,
            old_state: Some(WriterLockState::Orphaned),
            new_state: WriterLockState::Released,
            fencing_counter_old: FencingCounter::new(7),
            fencing_counter_new: FencingCounter::new(8).unwrap(),
            owner_principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
            owner_session: LockSessionId::from_bytes([0x51; 16]).unwrap(),
            actor: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
            namespace_epoch: NamespaceEpoch::new(3).unwrap(),
            reason: "owner host lost".into(),
        }
    }

    /// ALLOW: a break and a first acquire (no old state or counter) round-trip at the exact v1 length; a 1 KiB reason
    /// is the bound. The fixed layout starts with the version, the transition and the identity digest.
    #[test]
    fn a_change_round_trips_in_its_v1_layout() {
        let e = event();
        let b = e.encode().unwrap();
        assert_eq!(b.len(), FIXED_LEN + 15);
        assert_eq!((b[0], b[1], &b[2..34]), (1, 5, &[0x1D; 32][..]));
        assert_eq!(LockChangeEvent::decode(&b), Some(e.clone()));
        let first = LockChangeEvent {
            transition: LockTransition::Acquired,
            old_state: None,
            new_state: WriterLockState::Active,
            fencing_counter_old: None,
            reason: String::new(),
            ..e.clone()
        };
        let b = first.encode().unwrap();
        assert_eq!(b.len(), FIXED_LEN);
        assert_eq!(LockChangeEvent::decode(&b), Some(first));
        let long = LockChangeEvent {
            reason: "r".repeat(MAX_REASON_LEN),
            ..e
        };
        assert_eq!(long.encode().unwrap().len(), MAX_ENCODED_LEN);
    }

    /// DENY: every byte outside the layout decodes as `None`; a reason the layout cannot hold does not encode.
    #[test]
    fn anything_outside_the_layout_is_refused() {
        let good = event().encode().unwrap();
        let reason_at = FIXED_LEN - 2;
        let mutate = |at: usize, v: u8| {
            let mut b = good.clone();
            b[at] = v;
            b
        };
        let counter_new_at = 1 + 1 + 32 + 16 + 1 + 1 + 1 + 8;
        let epoch_at = counter_new_at + 8 + 48;
        for (bad, why) in [
            (mutate(0, 2), "version 2"),
            (mutate(1, 0), "transition 0"),
            (mutate(1, 8), "transition 8"),
            (mutate(50, 9), "unknown lock kind"),
            (mutate(52, 0), "no new state"),
            (mutate(52, 9), "unknown new state"),
            (mutate(51, 9), "unknown old state"),
            (mutate(reason_at + 2, 0x0A), "a control byte in the reason"),
            (good[..good.len() - 1].to_vec(), "short"),
            ([good.clone(), vec![0]].concat(), "trailing byte"),
        ] {
            assert_eq!(LockChangeEvent::decode(&bad), None, "{why}");
        }
        let mut zero_counter = good.clone();
        zero_counter[counter_new_at..counter_new_at + 8].fill(0);
        assert_eq!(LockChangeEvent::decode(&zero_counter), None, "counter 0");
        let mut zero_epoch = good.clone();
        zero_epoch[epoch_at..epoch_at + 8].fill(0);
        assert_eq!(LockChangeEvent::decode(&zero_epoch), None, "epoch 0");
        let mut zero_bucket = good;
        zero_bucket[34..50].fill(0);
        assert_eq!(LockChangeEvent::decode(&zero_bucket), None, "bucket 0");
        for reason in ["r".repeat(MAX_REASON_LEN + 1), "tab\there".into()] {
            let e = LockChangeEvent { reason, ..event() };
            assert_eq!(e.encode(), None);
        }
    }

    /// DENY/PRESERVE: `Debug` shows the reason's length, never its text.
    #[test]
    fn debug_shows_the_reason_length_only() {
        let d = format!("{:?}", event());
        assert!(
            !d.contains("owner host lost") && d.contains("reason_len: 15"),
            "{d}"
        );
    }
}
