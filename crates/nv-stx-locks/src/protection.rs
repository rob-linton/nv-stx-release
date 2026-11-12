//! `ProtectionChangeEvent`, the SEAM-06 §3.18 payload of the protection outbox events (SEAM-03 §3.6.6): retention,
//! legal hold, the bucket Object Lock configuration and the namespace `protection_state`. S4.6 Object Lock slice 2
//! step 2c writes the first of them: the `bucket.config-changed` event of an Object Lock configuration write (kind
//! [`ProtectionChangeKind::ObjectLockConfigChanged`], nv-stx-8c's SEAM-03 condition 2), in the same transaction as the
//! BucketRecord `0x03` rewrite that changes field 64.
//!
//! The type did not exist before this release: the kind registry below is SEAM-06 §3.18's list in its order (codes
//! 1-4, append-only), and only kind 3 has a layout yet. Payload v1 (namespace-private, never rendered; at most
//! [`MAX_ENCODED_LEN`] bytes): big-endian, in this order, no trailing byte. `version` `0x01`; `kind` u8 (3); `bucket`
//! 16 B; `actor` 16 B (the request's principal); `old_len` u16 then the bucket's field 64 before the write (0 bytes:
//! absent, the bucket was not lock-enabled); `new_len` u16 then field 64 after it (1..=[`MAX_ATTACHMENT_LEN`]: never
//! absent, Object Lock is never turned off).
//!
//! Of the §3.18 fields, this kind carries no `identity_digest` (the §3.5 identity names a key; a bucket configuration has
//! none), no `internal_generation` or `version_id` (no version), no `commit_id` (§3.18: absent for this kind; the
//! outbox envelope carries the write's `CommitId`), no `bypass_used` (no bypass exists for a configuration write) and
//! no `protection_generation` (the configuration's generation lives inside the provider's attachment, nv-stx-8c
//! condition 2, which core never reads). `old` and `new` are the field 64 bytes exactly as stored, the
//! provider's own encoding inside its SEAM-02 `ProviderAttachment` header; core never interprets them (SEAM-02
//! INV-DM-46). Anything outside the layout decodes as `None`, never as a default.

use core::fmt;

use nv_stx_types::attachment::PROVIDER_ATTACHMENT_CBE_MAX;
use nv_stx_types::id::{BucketId, PrincipalId};

/// The payload's version byte.
pub const PAYLOAD_VERSION: u8 = 1;
/// The largest field 64 a payload carries: one encoded SEAM-02 `ProviderAttachment`.
pub const MAX_ATTACHMENT_LEN: usize = PROVIDER_ATTACHMENT_CBE_MAX;
/// The fixed part of the payload, before the two attachments' bytes.
const FIXED_LEN: usize = 1 + 1 + 16 + 16 + 2 + 2;
/// The largest encoded payload.
pub const MAX_ENCODED_LEN: usize = FIXED_LEN + 2 * MAX_ATTACHMENT_LEN;

/// The §3.18 `kind`, numbered in the order SEAM-06 lists them. This release writes 3 only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionChangeKind {
    /// 1: a version's retention changed (`object.retention-changed`; not written by this release).
    RetentionChanged,
    /// 2: a version's legal hold changed (`object.legal-hold-changed`; not written by this release).
    LegalHoldChanged,
    /// 3: a bucket's Object Lock configuration changed (`bucket.config-changed`).
    ObjectLockConfigChanged,
    /// 4: the namespace `protection_state` changed (`namespace.fence-changed`; not written by this release).
    ProtectiveStateChanged,
}

impl ProtectionChangeKind {
    /// The wire code.
    pub const fn code(self) -> u8 {
        match self {
            Self::RetentionChanged => 1,
            Self::LegalHoldChanged => 2,
            Self::ObjectLockConfigChanged => 3,
            Self::ProtectiveStateChanged => 4,
        }
    }

    /// The kind of a wire code; `None` for any other.
    pub const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            1 => Self::RetentionChanged,
            2 => Self::LegalHoldChanged,
            3 => Self::ObjectLockConfigChanged,
            4 => Self::ProtectiveStateChanged,
            _ => return None,
        })
    }
}

/// One bucket Object Lock configuration change, as its `bucket.config-changed` event names it (module documentation).
#[derive(Clone, PartialEq, Eq)]
pub struct ProtectionChangeEvent {
    /// Always [`ProtectionChangeKind::ObjectLockConfigChanged`] in this release (the only kind with a v1 layout).
    pub kind: ProtectionChangeKind,
    pub bucket: BucketId,
    /// The principal whose request made the change.
    pub actor: PrincipalId,
    /// The bucket's field 64 before the change; empty: absent (not lock-enabled).
    pub old: Vec<u8>,
    /// The bucket's field 64 after the change; never empty.
    pub new: Vec<u8>,
}

impl fmt::Debug for ProtectionChangeEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the attachments are the provider's bytes: only their lengths are rendered
        f.debug_struct("ProtectionChangeEvent")
            .field("kind", &self.kind)
            .field("old_len", &self.old.len())
            .field("new_len", &self.new.len())
            .finish_non_exhaustive()
    }
}

impl ProtectionChangeEvent {
    /// The `bucket.config-changed` payload of an Object Lock configuration write of `bucket` by `actor`, from field 64
    /// `old` (empty: absent) to `new`.
    #[must_use]
    pub fn object_lock_config(
        bucket: BucketId,
        actor: PrincipalId,
        old: Vec<u8>,
        new: Vec<u8>,
    ) -> Self {
        Self {
            kind: ProtectionChangeKind::ObjectLockConfigChanged,
            bucket,
            actor,
            old,
            new,
        }
    }

    /// Payload v1 (module documentation); `None` for a kind with no v1 layout, an empty `new` or an attachment over
    /// [`MAX_ATTACHMENT_LEN`].
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        // SEAM-06 INV-LK-21: the event never records Object Lock turned off (no layout has an absent `new`)
        if self.kind != ProtectionChangeKind::ObjectLockConfigChanged
            || self.new.is_empty()
            || self.new.len() > MAX_ATTACHMENT_LEN
            || self.old.len() > MAX_ATTACHMENT_LEN
        {
            return None;
        }
        let mut out = Vec::with_capacity(FIXED_LEN + self.old.len() + self.new.len());
        out.push(PAYLOAD_VERSION);
        out.push(self.kind.code());
        out.extend_from_slice(self.bucket.as_bytes());
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&u16::try_from(self.old.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&self.old);
        out.extend_from_slice(&u16::try_from(self.new.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&self.new);
        Some(out)
    }

    /// Payload v1 back; `None` for any byte outside the layout (another version, a kind with no v1 layout, a zero ID,
    /// an empty or oversized `new`, an oversized `old`, a short or long payload).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != PAYLOAD_VERSION {
            return None;
        }
        let kind = ProtectionChangeKind::from_code(r.u8()?)?;
        if kind != ProtectionChangeKind::ObjectLockConfigChanged {
            return None;
        }
        let bucket = BucketId::from_bytes(r.id()?).ok()?;
        let actor = PrincipalId::from_bytes(r.id()?).ok()?;
        let old_len = usize::from(r.u16()?);
        if old_len > MAX_ATTACHMENT_LEN {
            return None;
        }
        let old = r.take(old_len)?.to_vec();
        let new_len = usize::from(r.u16()?);
        if new_len == 0 || new_len > MAX_ATTACHMENT_LEN {
            return None;
        }
        let new = r.take(new_len)?.to_vec();
        r.0.is_empty().then_some(Self {
            kind,
            bucket,
            actor,
            old,
            new,
        })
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
    fn id(&mut self) -> Option<[u8; 16]> {
        self.take(16)?.try_into().ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        reason = "tests"
    )]

    use super::*;

    fn event(old: &[u8]) -> ProtectionChangeEvent {
        ProtectionChangeEvent::object_lock_config(
            BucketId::from_bytes([0xB1; 16]).unwrap(),
            PrincipalId::from_bytes([0xA2; 16]).unwrap(),
            old.to_vec(),
            vec![0x0C; 40],
        )
    }

    /// ALLOW: a first enabling (no old attachment) and a rule change (old present) round-trip at the exact v1 length;
    /// the largest attachments are the bound. The layout starts with the version and kind 3.
    #[test]
    fn an_object_lock_configuration_change_round_trips_in_its_v1_layout() {
        for old in [&[][..], &[0x0B; 40][..]] {
            let e = event(old);
            let b = e.encode().unwrap();
            assert_eq!(b.len(), FIXED_LEN + old.len() + 40);
            assert_eq!((b[0], b[1]), (1, 3));
            assert_eq!(ProtectionChangeEvent::decode(&b), Some(e));
        }
        let max = ProtectionChangeEvent {
            old: vec![1; MAX_ATTACHMENT_LEN],
            new: vec![2; MAX_ATTACHMENT_LEN],
            ..event(&[])
        };
        assert_eq!(max.encode().unwrap().len(), MAX_ENCODED_LEN);
        // fits one outbox event, checked at compile time
        const _: () = assert!(MAX_ENCODED_LEN <= 16 * 1024);
    }

    /// The kind registry is SEAM-06 §3.18's order, both ways; any other code is no kind.
    #[test]
    fn the_kind_codes_are_the_section_3_18_order() {
        for (k, c) in [
            (ProtectionChangeKind::RetentionChanged, 1),
            (ProtectionChangeKind::LegalHoldChanged, 2),
            (ProtectionChangeKind::ObjectLockConfigChanged, 3),
            (ProtectionChangeKind::ProtectiveStateChanged, 4),
        ] {
            assert_eq!(k.code(), c);
            assert_eq!(ProtectionChangeKind::from_code(c), Some(k));
        }
        assert_eq!(ProtectionChangeKind::from_code(0), None);
        assert_eq!(ProtectionChangeKind::from_code(5), None);
    }

    /// DENY: Object Lock turned off (no new attachment), an oversized attachment and a kind with no v1 layout never
    /// encode; every byte outside the layout decodes as `None`.
    #[test]
    fn anything_outside_the_layout_is_refused() {
        for bad in [
            ProtectionChangeEvent {
                new: Vec::new(),
                ..event(&[1])
            },
            ProtectionChangeEvent {
                new: vec![1; MAX_ATTACHMENT_LEN + 1],
                ..event(&[])
            },
            ProtectionChangeEvent {
                old: vec![1; MAX_ATTACHMENT_LEN + 1],
                ..event(&[])
            },
            ProtectionChangeEvent {
                kind: ProtectionChangeKind::LegalHoldChanged,
                ..event(&[])
            },
        ] {
            assert_eq!(bad.encode(), None, "{bad:?}");
        }
        let good = event(&[0x0B; 4]).encode().unwrap();
        let mutate = |at: usize, v: u8| {
            let mut b = good.clone();
            b[at] = v;
            b
        };
        let new_len_at = FIXED_LEN - 2 + 4;
        for (bad, why) in [
            (mutate(0, 2), "version 2"),
            (mutate(1, 0), "kind 0"),
            (mutate(1, 2), "a kind with no v1 layout"),
            (mutate(1, 5), "kind 5"),
            (
                {
                    let mut b = good.clone();
                    b[new_len_at..new_len_at + 2].fill(0);
                    b
                },
                "no new attachment",
            ),
            (
                {
                    let mut b = good.clone();
                    b[2..18].fill(0);
                    b
                },
                "bucket 0",
            ),
            (
                {
                    let mut b = good.clone();
                    b[18..34].fill(0);
                    b
                },
                "actor 0",
            ),
            (good[..good.len() - 1].to_vec(), "short"),
            ([good.clone(), vec![0]].concat(), "trailing byte"),
        ] {
            assert_eq!(ProtectionChangeEvent::decode(&bad), None, "{why}");
        }
    }

    /// `Debug` shows the attachments' lengths, never their bytes.
    #[test]
    fn debug_shows_lengths_only() {
        let d = format!("{:?}", event(&[0x0B; 3]));
        assert!(d.contains("old_len: 3") && d.contains("new_len: 40"), "{d}");
        assert!(!d.contains("12, 12"), "{d}");
    }
}
