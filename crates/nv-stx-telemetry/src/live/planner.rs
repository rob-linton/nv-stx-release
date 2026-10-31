//! Shard planning for rack telemetry: weighted rendezvous hashing within one rack (SEAM-18 §3.19).
//!
//! The seam defines `score(p, m) = -w_m / ln(U(h(p, m)))` with `owner(p) = argmax_m score`. Floating-point `ln` is
//! not guaranteed to give identical bits on aarch64 and x86_64, and two baseline instances must compute the same
//! plan. This module therefore computes the same ordering with integers: since `ln U = log2 U · ln 2`, the argmax of
//! `w / -ln U` equals the argmax of `w / -log2 U`, and `-log2 U = 64 - log2 h` for `U = h / 2^64`. `log2 h` is a
//! deterministic Q32 fixed-point value and scores are compared by `u128` cross-multiplication. Ties (equal
//! scores) go to the lower member `node_id` bytes.
//!
//! The hash is supplied by the caller ([`RendezvousHash`]): the seam specifies SHA-256 of `"nvstx-hrw-v1" ‖ a ‖ b`,
//! which CP-020's baseline role (DEV-3, WP-D3-21) will compute through `aws-lc-rs`; this L1 crate links no crypto.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// Domain separator of the rendezvous hash.
pub const HRW_DOMAIN: &[u8] = b"nvstx-hrw-v1";

/// Hash used for rendezvous scores: the first 8 bytes of `H(domain ‖ a ‖ b)` as a big-endian `u64`.
pub trait RendezvousHash {
    /// Returns the score input for the pair `(a, b)`.
    fn hash64(&self, domain: &[u8], a: &[u8; 16], b: &[u8; 16]) -> u64;
}

/// One active, qualified LB member of a rack that may publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    /// Member `NodeId` bytes.
    pub node_id: [u8; 16],
    /// `ShardId` bytes the management authority minted for this member's shard.
    pub shard_id: [u8; 16],
    /// Declared telemetry capacity; 0 takes no producers.
    pub weight: u32,
}

/// Planning profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanProfile {
    /// Production: each shard has a preselected same-rack successor when another member exists.
    Production,
    /// Single-DPU development profile: one publisher and no successor (MVP §16 L1143; MVP §3 L232).
    SingleNodeDevelopment,
}

/// Planner input for one rack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RackInput {
    /// Rack index in the topology dictionary.
    pub rack_ix: u32,
    /// Active qualified LB members of this rack only.
    pub members: Vec<Member>,
    /// Expected `ProducerId` bytes of this rack only.
    pub producers: Vec<[u8; 16]>,
}

/// One planned shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardPlan {
    /// `ShardId` bytes.
    pub shard_id: [u8; 16],
    /// Owner member `NodeId` bytes.
    pub owner: [u8; 16],
    /// Producers assigned to this shard, sorted; empty means explicit empty coverage.
    pub producers: Vec<[u8; 16]>,
    /// Preselected same-rack successor, if any.
    pub successor: Option<[u8; 16]>,
}

/// Plan for one rack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RackPlan {
    /// Rack index.
    pub rack_ix: u32,
    /// One shard per member with non-zero weight, sorted by owner `node_id`.
    pub shards: Vec<ShardPlan>,
    /// Producers left unassigned because the rack has no eligible member; listed as missing, never reassigned to
    /// another rack.
    pub missing_expected: Vec<[u8; 16]>,
}

/// Plans one rack.
///
/// SEAM-18 INV-TEL-19 is the property this function guarantees: every expected producer has exactly one owner
/// within its own rack, empty shards are explicit and missing producers are listed.
#[must_use]
pub fn plan_rack(h: &impl RendezvousHash, input: &RackInput, profile: PlanProfile) -> RackPlan {
    let members: Vec<Member> = {
        let mut seen = BTreeSet::new();
        let mut v: Vec<Member> = input
            .members
            .iter()
            .filter(|m| m.weight > 0 && seen.insert(m.node_id))
            .copied()
            .collect();
        v.sort_by_key(|m| m.node_id);
        v
    };
    let producers: BTreeSet<[u8; 16]> = input.producers.iter().copied().collect();
    // SEAM-18 INV-TEL-22: no eligible member means no improvised owner; the producers are listed as missing.
    if members.is_empty() {
        return RackPlan {
            rack_ix: input.rack_ix,
            shards: Vec::new(),
            missing_expected: producers.into_iter().collect(),
        };
    }
    let mut assigned: BTreeMap<[u8; 16], Vec<[u8; 16]>> =
        members.iter().map(|m| (m.node_id, Vec::new())).collect();
    for p in &producers {
        if let Some(owner) = best(h, p, &members, None) {
            assigned.entry(owner.node_id).or_default().push(*p);
        }
    }
    let shards = members
        .iter()
        .map(|m| ShardPlan {
            shard_id: m.shard_id,
            owner: m.node_id,
            producers: assigned.remove(&m.node_id).unwrap_or_default(),
            successor: match profile {
                PlanProfile::SingleNodeDevelopment => None,
                PlanProfile::Production => {
                    best(h, &m.shard_id, &members, Some(&m.node_id)).map(|s| s.node_id)
                }
            },
        })
        .collect();
    RackPlan {
        rack_ix: input.rack_ix,
        shards,
        missing_expected: Vec::new(),
    }
}

/// Highest-scoring member for `key`, optionally excluding one member.
fn best<'a>(
    h: &impl RendezvousHash,
    key: &[u8; 16],
    members: &'a [Member],
    exclude: Option<&[u8; 16]>,
) -> Option<&'a Member> {
    members
        .iter()
        .filter(|m| Some(&m.node_id) != exclude)
        .map(|m| (m, neg_log2_q32(h.hash64(HRW_DOMAIN, key, &m.node_id))))
        .max_by(|(ma, la), (mb, lb)| {
            // score = w / L; compare w_a * L_b with w_b * L_a (L > 0 always).
            let sa = u128::from(ma.weight).saturating_mul(u128::from(*lb));
            let sb = u128::from(mb.weight).saturating_mul(u128::from(*la));
            sa.cmp(&sb).then_with(|| mb.node_id.cmp(&ma.node_id))
        })
        .map(|(m, _)| m)
}

/// `-log2(U)` in Q32 fixed point for `U = h / 2^64`, with `h = 0` read as 1 so `U` stays in `(0, 1)`.
/// The result lies in `(0, 64 · 2^32]`.
#[must_use]
pub fn neg_log2_q32(h: u64) -> u64 {
    let h = h.max(1);
    let lz = h.leading_zeros();
    let int_part = u64::from(63u32.saturating_sub(lz));
    // Mantissa in [2^63, 2^64): the value 1.x with 63 fractional bits.
    let mut x = u128::from(h.checked_shl(lz).unwrap_or(h));
    let mut frac: u64 = 0;
    for bit in (0..32u32).rev() {
        // Square: (1.x)^2 in [1, 4) with 126 fractional bits; renormalise to 63 fractional bits.
        x = x.wrapping_mul(x).checked_shr(63).unwrap_or(0);
        if x >= (1u128 << 64) {
            x = x.checked_shr(1).unwrap_or(0);
            frac |= 1u64.checked_shl(bit).unwrap_or(0);
        }
    }
    let log2 = int_part.checked_shl(32).unwrap_or(0) | frac;
    (64u64 << 32).saturating_sub(log2)
}

/// Total order of two members' scores for `key` (exposed for tests and the CP-020 planner).
#[must_use]
pub fn compare_scores(h: &impl RendezvousHash, key: &[u8; 16], a: &Member, b: &Member) -> Ordering {
    let la = neg_log2_q32(h.hash64(HRW_DOMAIN, key, &a.node_id));
    let lb = neg_log2_q32(h.hash64(HRW_DOMAIN, key, &b.node_id));
    let sa = u128::from(a.weight).saturating_mul(u128::from(lb));
    let sb = u128::from(b.weight).saturating_mul(u128::from(la));
    sa.cmp(&sb).then_with(|| b.node_id.cmp(&a.node_id))
}
