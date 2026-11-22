//! The `nvrpc/1` feature registry and `FeatureSet` (SEAM-08 §5, §3.6).
//!
//! [DESIGN] interim: written by hand from `schemas/rpc/features.toml` until an `xtask codegen` generator is registered
//! (SEAM-08 §3.2 names the file as `FeatureSet`'s source; SEAM-01 §3.17). `registry_matches_features_toml_and_the_seam_table`
//! holds this table to both the file and the seam document's §5 table, so neither can drift alone.

/// One registered feature bit (SEAM-08 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Feature(u8);

impl Feature {
    /// Base frames, envelope, exec/meta/load methods (M0).
    pub const CORE_V1: Feature = Feature(0);
    /// Same-DPU owned-buffer relay (DEV-0).
    pub const TRANSPORT_LOCAL_OWNED: Feature = Feature(1);
    /// Sealed shared-memory loans (after qualification).
    pub const TRANSPORT_LOCAL_LOAN: Feature = Feature(2);
    /// Internal RDMA relay windows (DEV-4 / M1).
    pub const TRANSPORT_RDMA_RELAY: Feature = Feature(3);
    /// Encrypted TCP/mTLS compatibility relay (M1, explicit profile only).
    pub const TRANSPORT_TCP_COMPAT: Feature = Feature(4);
    /// Permit digest algorithm SHA-256 (M0).
    pub const PERMIT_SHA256: Feature = Feature(5);
    /// Storage-to-storage stage/receipt/fetch (DEV-4 / M1).
    pub const PEER_PROTECT_V1: Feature = Feature(6);
    /// Hint invalidation subscription (M1).
    pub const META_INVALIDATION_STREAM: Feature = Feature(7);
    /// Direct client RDMA control flows (M2).
    pub const DIRECT_CUOBJECT: Feature = Feature(8);
    /// EC fragment scoring and fetch (M2).
    pub const READ_EC_AWARE: Feature = Feature(9);
    /// Inline small payloads (OD-RPC-04; after M0 measurement).
    pub const INLINE_SMALL_PAYLOAD: Feature = Feature(10);
    /// `Reconcile` with commit fence (DEV-0).
    pub const RECONCILE_FENCE: Feature = Feature(11);
    /// `Dispatch.credit = ReserveInline` (OD-RPC-15 (b), DEV-0).
    pub const EXEC_RESERVE_INLINE: Feature = Feature(12);
    /// C2 `LookupLimits` and `limits.changed`.
    pub const META_LOOKUP_LIMITS: Feature = Feature(13);
    /// C2 `AppendMeterCheckpoint`.
    pub const META_METER_CHECKPOINT: Feature = Feature(14);
    /// C2 `ReadPolicyState`.
    pub const META_POLICY_STATE: Feature = Feature(15);
    /// C2 `ReadTimeState`.
    pub const META_TIME_STATE: Feature = Feature(16);
    /// A CompleteMultipartUpload part list continued in `CompleteParts` EVENTs (§3.3, in place at 1.0).
    pub const EXEC_COMPLETE_CONTINUATION: Feature = Feature(17);
    /// Permit digest algorithm CRC-32C (alg 2) for an unsigned PutObject with no SHA-256 checksum (§3.14 rule 14).
    pub const PERMIT_CRC32C: Feature = Feature(18);
    /// The lb-owned GET relay pool on one machine (operator q44 R-E): `BindRelayPool`, plan kind `LocalRelay`, slot
    /// windows.
    pub const TRANSPORT_LOCAL_RELAY: Feature = Feature(19);
    /// A single-shot PutObject posts its first `Dispatch.early_windows` windows before `Accepted`, up to the storage
    /// HELLO's `max_early_windows` (D36 lever (c)).
    pub const EXEC_EARLY_WINDOWS: Feature = Feature(20);
    /// (S4.6 slice 3b) C2 `ListObjects` versions mode: `ListObjectsRequest` fields 9-10 and `ListEntry` fields 5-8. A
    /// storage without it would ignore field 9 and answer a head page, so the lb sends a versions request only when it
    /// is negotiated.
    pub const META_LIST_VERSIONS: Feature = Feature(21);
    /// (S4.6 slice 3c) An EXEC DELETE whose context names a version (`versionId`) removes exactly that version. A
    /// storage without it would run the DELETE as a key DELETE (a marker, or a conflict), so the lb sends one only when
    /// it is negotiated.
    pub const EXEC_DELETE_VERSION: Feature = Feature(22);
    /// (S4.6 Object Lock slice 2; SEAM-08 co-owner ruling, lane nv-stx-8c, 10 November 2026) The storage serves a
    /// lock-enabled CreateBucket (`BucketTarget.object_lock_enabled`) and bucket ops 8/9 (`PUT_LOCK_CONFIG`,
    /// `GET_LOCK_CONFIG`). A storage without it would refuse the field as unknown or create a plain bucket, so the lb
    /// sends either only when it is negotiated, and answers 501 itself otherwise.
    pub const EXEC_OBJECT_LOCK_CONFIG: Feature = Feature(23);
    /// (S4.7 task 3, the SEAM-03 co-owner's condition 1) C2 `ResolveReadRequest` field 8 `expected_generation`: the
    /// storage's CP-019 compares it with its own snapshot's selection and refuses `MD_SELECTION_MOVED` on a mismatch. A
    /// storage without it would drop the field as unknown and serve whatever its head selects, so the lb sends the pin
    /// only when it is negotiated, and without it treats a `ReadPolicyState` `caller_is_owner` as unknown (fail closed).
    pub const META_RESOLVE_PIN: Feature = Feature(24);
    /// (S4.7 folder ACL slice B, nv-stx's SEAM-08 ruling of 16 November 2026) EXEC `PutTarget` oneof `expected_head`
    /// (fields 9 `expected_generation`, 10 `expected_none`): the storage publishes only while the key's head selects
    /// that version (or nothing), checked in the W6 transaction (SEAM-05 G3 `HeadIs`), and refuses
    /// `IO_SELECTION_MOVED` otherwise. A storage without it would drop the fields as unknown and publish unpinned, so
    /// the lb sends a pin only when it is negotiated and, in a bucket whose folder decision needs one, refuses the
    /// request without it (fail closed, never decided unpinned). The same pin rides `CompleteTarget` oneof
    /// `expected_head` (fields 7, 8) for CompleteMultipartUpload: storage honours `expected_head` on `PutTarget` AND
    /// `CompleteTarget`; a storage advertising 25 honours both (they ship together).
    pub const EXEC_PUT_PIN: Feature = Feature(25);
    /// Bit 26 `exec.put-if-none-match` (S3 `If-None-Match: *`, SEAM-07 §3.11): the storage honours `PutTarget` field 11
    /// and `CompleteTarget` field 9 `if_none_match_any`, publishing only when the key has no current object (SEAM-05 G3
    /// `IfNoneMatchAny` in the W6 transaction; a current delete marker is none) and refusing `IO_PRECONDITION_FAILED`
    /// (412) otherwise. A storage without it would drop the field as unknown and overwrite, so the lb sends it only
    /// when this is negotiated and otherwise refuses the request `S3_HEADER_UNSUPPORTED` (501), as before.
    pub const EXEC_PUT_IF_NONE_MATCH: Feature = Feature(26);
    /// (S1.16 G4 PR-2, nv-stx's SEAM-08 ruling of 23 November 2026) Bit 27 `exec.complete-permit`: a Complete `Dispatch`
    /// that requires it is permit-gated. Storage answers one `Accepted{exec, commit_id}` and runs W6 only after the lb's
    /// `PermitComplete`; with bit 27 negotiated, a unary answer to such a Complete is a protocol violation. Without it the
    /// Complete stays unary. Bit 11 `reconcile.fence` keeps its own meaning (the `Reconcile` target fields only).
    pub const EXEC_COMPLETE_PERMIT: Feature = Feature(27);
    /// Confidential extension context claims (C1, reserved).
    pub const CONF_EXT_CONTEXT: Feature = Feature(64);

    /// Every registered feature, in bit order.
    pub const ALL: [Feature; 29] = [
        Feature::CORE_V1,
        Feature::TRANSPORT_LOCAL_OWNED,
        Feature::TRANSPORT_LOCAL_LOAN,
        Feature::TRANSPORT_RDMA_RELAY,
        Feature::TRANSPORT_TCP_COMPAT,
        Feature::PERMIT_SHA256,
        Feature::PEER_PROTECT_V1,
        Feature::META_INVALIDATION_STREAM,
        Feature::DIRECT_CUOBJECT,
        Feature::READ_EC_AWARE,
        Feature::INLINE_SMALL_PAYLOAD,
        Feature::RECONCILE_FENCE,
        Feature::EXEC_RESERVE_INLINE,
        Feature::META_LOOKUP_LIMITS,
        Feature::META_METER_CHECKPOINT,
        Feature::META_POLICY_STATE,
        Feature::META_TIME_STATE,
        Feature::EXEC_COMPLETE_CONTINUATION,
        Feature::PERMIT_CRC32C,
        Feature::TRANSPORT_LOCAL_RELAY,
        Feature::EXEC_EARLY_WINDOWS,
        Feature::META_LIST_VERSIONS,
        Feature::EXEC_DELETE_VERSION,
        Feature::EXEC_OBJECT_LOCK_CONFIG,
        Feature::META_RESOLVE_PIN,
        Feature::EXEC_PUT_PIN,
        Feature::EXEC_PUT_IF_NONE_MATCH,
        Feature::EXEC_COMPLETE_PERMIT,
        Feature::CONF_EXT_CONTEXT,
    ];

    /// The registered feature at `bit`, or `None` for a reserved bit.
    pub fn from_bit(bit: u8) -> Option<Feature> {
        Feature::ALL.iter().copied().find(|f| f.0 == bit)
    }

    /// The bit index (0..=127).
    pub fn bit(self) -> u8 {
        self.0
    }

    /// The §5 name.
    pub fn name(self) -> &'static str {
        match self.0 {
            0 => "core.v1",
            1 => "transport.local-owned",
            2 => "transport.local-loan",
            3 => "transport.rdma-relay",
            4 => "transport.tcp-compat",
            5 => "permit.sha256",
            6 => "peer.protect-v1",
            7 => "meta.invalidation-stream",
            8 => "direct.cuobject",
            9 => "read.ec-aware",
            10 => "inline.small-payload",
            11 => "reconcile.fence",
            12 => "exec.reserve-inline",
            13 => "meta.lookup-limits",
            14 => "meta.meter-checkpoint",
            15 => "meta.policy-state",
            16 => "meta.time-state",
            17 => "exec.complete-continuation",
            18 => "permit.crc32c",
            19 => "transport.local-relay",
            20 => "exec.early-windows",
            21 => "meta.list-versions",
            22 => "exec.delete-version",
            23 => "exec.object-lock-config",
            24 => "meta.resolve-pin",
            25 => "exec.put-pin",
            26 => "exec.put-if-none-match",
            27 => "exec.complete-permit",
            64 => "conf.ext-context",
            _ => "reserved",
        }
    }

    fn mask(self) -> u128 {
        1u128.checked_shl(u32::from(self.0)).unwrap_or(0)
    }
}

/// A set of feature bits, 128 wide (SEAM-08 §3.2). Any bit may be represented, so a peer's raw offer can be checked:
/// [`FeatureSet::unregistered`] names the reserved bits it sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FeatureSet(u128);

impl FeatureSet {
    /// No bit.
    pub const EMPTY: FeatureSet = FeatureSet(0);
    /// Every registered bit (bits 0-27 and 64).
    pub const REGISTERED: FeatureSet = FeatureSet(0x0000_0000_0000_0001_0000_0000_0FFF_FFFF);

    /// The raw 128-bit value.
    pub fn from_bits(bits: u128) -> FeatureSet {
        FeatureSet(bits)
    }

    /// The raw value.
    pub fn to_bits(self) -> u128 {
        self.0
    }

    /// This set with `f` added.
    pub fn with(self, f: Feature) -> FeatureSet {
        FeatureSet(self.0 | f.mask())
    }

    /// Whether `f` is in the set.
    pub fn contains(self, f: Feature) -> bool {
        self.0 & f.mask() != 0
    }

    /// Set union.
    pub fn union(self, o: FeatureSet) -> FeatureSet {
        FeatureSet(self.0 | o.0)
    }

    /// Set intersection.
    pub fn intersection(self, o: FeatureSet) -> FeatureSet {
        FeatureSet(self.0 & o.0)
    }

    /// The bits of `self` not in `o`.
    pub fn difference(self, o: FeatureSet) -> FeatureSet {
        FeatureSet(self.0 & !o.0)
    }

    /// Whether every bit of `self` is in `o`.
    pub fn is_subset_of(self, o: FeatureSet) -> bool {
        self.0 & !o.0 == 0
    }

    /// Whether the set is empty.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The bits this set carries that this release's registry does not know. A sender of this release never sets
    /// them (§5 "must be zero"); from a newer peer they are its own new features (§5 staged rollout), read by
    /// [`crate::session::Offer::from_peer`].
    pub fn unregistered(self) -> FeatureSet {
        self.difference(FeatureSet::REGISTERED)
    }

    /// Every set bit index, ascending.
    pub fn bits(self) -> impl Iterator<Item = u8> {
        (0u8..128).filter(move |b| {
            1u128
                .checked_shl(u32::from(*b))
                .is_some_and(|m| self.0 & m != 0)
        })
    }
}

impl FromIterator<Feature> for FeatureSet {
    fn from_iter<I: IntoIterator<Item = Feature>>(it: I) -> FeatureSet {
        it.into_iter().fold(FeatureSet::EMPTY, FeatureSet::with)
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]
mod tests {
    use super::*;

    const TOML: &str = include_str!("../../../schemas/rpc/features.toml");
    const SEAM08: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md");

    /// `features.toml`'s `(bit, name)` pairs, read line by line (no TOML crate in this L1 crate).
    fn toml_table() -> Vec<(u8, String)> {
        let mut out = Vec::new();
        let mut bit = None;
        for l in TOML.lines() {
            if let Some(v) = l.strip_prefix("bit = ") {
                bit = Some(v.trim().parse::<u8>().expect("bit"));
            } else if let Some(v) = l.strip_prefix("name = ") {
                let b = bit.take().expect("name after bit");
                out.push((b, v.trim().trim_matches('"').to_owned()));
            }
        }
        out
    }

    /// The seam document's §5 feature table: `| <bit> | `<name>` | ...` rows.
    fn seam_table() -> Vec<(u8, String)> {
        let section = SEAM08
            .split("Feature registry (`schemas/rpc/features.toml`)")
            .nth(1)
            .and_then(|s| s.split("\n## 6 ").next())
            .expect("§5 feature table");
        let mut out = Vec::new();
        for l in section.lines() {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            let (Some(bit), Some(name)) = (cells.get(1), cells.get(2)) else {
                continue;
            };
            let Ok(bit) = bit.parse::<u8>() else {
                continue; // header, separator, "others"
            };
            out.push((bit, name.trim_matches('`').to_owned()));
        }
        out
    }

    #[test]
    fn registry_matches_features_toml_and_the_seam_table() {
        let ours: Vec<(u8, String)> = Feature::ALL
            .iter()
            .map(|f| (f.bit(), f.name().to_owned()))
            .collect();
        assert_eq!(toml_table(), ours, "features.toml");
        assert_eq!(seam_table(), ours, "SEAM-08 §5 table");
        let mut names = std::collections::BTreeSet::new();
        for (i, f) in Feature::ALL.iter().enumerate() {
            assert!(names.insert(f.name()), "duplicate name {}", f.name());
            assert_eq!(Feature::from_bit(f.bit()), Some(*f));
            if let Some(next) = Feature::ALL.get(i + 1) {
                assert!(f.bit() < next.bit(), "bit order");
            }
        }
        let all: FeatureSet = Feature::ALL.iter().copied().collect();
        assert_eq!(all, FeatureSet::REGISTERED);
        for b in 0u8..128 {
            assert_eq!(
                Feature::from_bit(b).is_some(),
                FeatureSet::REGISTERED.bits().any(|x| x == b),
                "{b}"
            );
        }
    }

    #[test]
    fn feature_set_algebra() {
        let a = FeatureSet::EMPTY
            .with(Feature::CORE_V1)
            .with(Feature::META_TIME_STATE);
        let b = FeatureSet::EMPTY
            .with(Feature::META_TIME_STATE)
            .with(Feature::CONF_EXT_CONTEXT);
        assert!(a.contains(Feature::CORE_V1) && !a.contains(Feature::CONF_EXT_CONTEXT));
        assert_eq!(a.union(b).bits().collect::<Vec<_>>(), [0, 16, 64]);
        assert_eq!(a.intersection(b).bits().collect::<Vec<_>>(), [16]);
        assert_eq!(a.difference(b).bits().collect::<Vec<_>>(), [0]);
        assert!(a.intersection(b).is_subset_of(a) && !a.is_subset_of(b));
        assert!(FeatureSet::EMPTY.is_subset_of(FeatureSet::EMPTY));
        assert!(FeatureSet::EMPTY.is_empty() && !a.is_empty());
        let all = FeatureSet::from_bits(u128::MAX);
        assert_eq!(all.bits().count(), 128);
        assert_eq!(all.unregistered().bits().count(), 128 - 29);
        assert!(!all.unregistered().bits().any(|b| b == 0
            || b == 16
            || b == 17
            || b == 18
            || b == 19
            || b == 21
            || b == 22
            || b == 23
            || b == 24
            || b == 25
            || b == 26
            || b == 27
            || b == 64));
        assert_eq!(
            FeatureSet::from_bits(1 << 30 | 1 << 127)
                .unregistered()
                .bits()
                .collect::<Vec<_>>(),
            [30, 127]
        );
        assert!(FeatureSet::REGISTERED.unregistered().is_empty());
        assert_eq!(FeatureSet::from_bits(5).to_bits(), 5);
        assert_eq!(Feature::from_bit(30), None);
        assert_eq!(
            Feature::from_bit(20).map(Feature::name),
            Some("exec.early-windows")
        );
        assert_eq!(
            Feature::from_bit(21).map(Feature::name),
            Some("meta.list-versions")
        );
        assert_eq!(
            Feature::from_bit(24).map(Feature::name),
            Some("meta.resolve-pin")
        );
        assert_eq!(
            Feature::from_bit(25).map(Feature::name),
            Some("exec.put-pin")
        );
        assert_eq!(
            Feature::from_bit(26).map(Feature::name),
            Some("exec.put-if-none-match")
        );
        assert_eq!(
            Feature::from_bit(27).map(Feature::name),
            Some("exec.complete-permit")
        );
        assert_eq!(Feature::from_bit(28), None, "bit 28 is still reserved");
        assert_eq!(
            Feature::from_bit(19).map(Feature::name),
            Some("transport.local-relay")
        );
        assert_eq!(
            Feature::from_bit(18).map(Feature::name),
            Some("permit.crc32c")
        );
        assert_eq!(
            Feature::from_bit(64).map(Feature::name),
            Some("conf.ext-context")
        );
    }
}
