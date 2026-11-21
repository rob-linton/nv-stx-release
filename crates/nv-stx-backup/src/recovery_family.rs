//! The `nv-stx.recovery.v1` family's identity and method numbers (SEAM-24 §3.6; SEAM-16 §3.19.2), shared by its host
//! (nv-stx-storage) and its provider (CP-005), so neither side spells a number of its own. Pure constants, no I/O.
//!
//! Method numbers (S4.18 T2-0, nv-stx5 as the SEAM-24 owner, 16 November 2026): the kernel's `DISPATCH` methods are
//! `0x02xx` from `0x0201`, the provider's host methods (`REQUEST`) `0x0211` and up, clear of the `0x01xx` metadata and
//! repository host methods. The message bodies are `schemas/rpc/bak/recovery.v1.proto` (S4.18 T2-1 subset), mirrored
//! by [`crate::wire`].

/// The family id offered in the provider's `HELLO`.
pub const FAMILY_ID: &str = "nv-stx.recovery.v1";
/// The family's major version.
pub const FAMILY_MAJOR: u32 = 1;
/// The family's minor version.
pub const FAMILY_MINOR: u32 = 0;

/// The family declares `session_secret = true` in the SEAM-16 §3.19.2 registry (for the SEAM-24 §3.9.3 receipt keys).
/// `nvpv/1` does not carry it yet (`HELLO_ACK` field 5 is reserved and the host sends none, SEAM-16 §3.19.5
/// "Implemented subset"): sessions run without a secret until T2-1, where `binding_mac` first needs it.
pub const SESSION_SECRET_DECLARED: bool = true;

/// Kernel → CP-005 `DISPATCH`: `BuildCheckpoint` (an on-demand `POST N/backups` or the post-promotion `Full`).
pub const BUILD_CHECKPOINT: u16 = 0x0201;

/// Host method `OpenCheckpoint` → `CheckpointTicket`.
pub const OPEN_CHECKPOINT: u16 = 0x0211;
/// Host method `Renew`.
pub const RENEW: u16 = 0x0212;
/// Host method `ReadEvents`.
pub const READ_EVENTS: u16 = 0x0213;
/// Host method `ReadSnapshot`.
pub const READ_SNAPSHOT: u16 = 0x0214;
/// Host method `ReadKeysAtBarrier`.
pub const READ_KEYS_AT_BARRIER: u16 = 0x0215;
/// Host method `FetchRecords`.
pub const FETCH_RECORDS: u16 = 0x0216;
/// Host method `ProposeCheckpoint` → `CheckpointAcceptance`.
pub const PROPOSE_CHECKPOINT: u16 = 0x0217;
/// Host method `AbandonCheckpoint`.
pub const ABANDON_CHECKPOINT: u16 = 0x0218;
/// Host method `PutRepositoryObject` → `Receipt` (S4.18 T2-1c, the loopback put; nv-stx6's SEAM-16 YES of 16 November
/// 2026). Free in SEAM-24's family registry: §3.6 numbers no method, and `0x0219` is the next after `0x0218` here.
pub const PUT_REPOSITORY_OBJECT: u16 = 0x0219;
/// Host method `SignManifest` → the manifest's signed trailer (S4.18 T2-1d-3a; the SEAM-24 owner's ruling and nv-stx6's
/// SEAM-16 YES of 17 November 2026): storage's service leaf signs `"nv-stx backup-manifest v1"` ‖ the commitment of a
/// manifest naming the held attempt's own ticket, once per attempt. The next free number after `0x0219`.
pub const SIGN_MANIFEST: u16 = 0x021A;

/// The family's `host_methods[]` (the SEAM-24 §3.6 `RecoveryHost` methods of S4.18 T2), in that order. A provider
/// `REQUEST` for any other method is refused by the host.
pub const HOST_METHODS: [u16; 10] = [
    OPEN_CHECKPOINT,
    RENEW,
    READ_EVENTS,
    READ_SNAPSHOT,
    READ_KEYS_AT_BARRIER,
    FETCH_RECORDS,
    PROPOSE_CHECKPOINT,
    ABANDON_CHECKPOINT,
    PUT_REPOSITORY_OBJECT,
    SIGN_MANIFEST,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_methods_are_distinct_and_clear_of_the_dispatch_and_0x01xx_ranges() {
        for (i, m) in HOST_METHODS.iter().enumerate() {
            assert!((0x0211..=0x021A).contains(m), "{m:#06x}");
            assert!(
                !HOST_METHODS.iter().take(i).any(|x| x == m),
                "{m:#06x} twice"
            );
        }
        assert!(!HOST_METHODS.contains(&BUILD_CHECKPOINT));
        assert_eq!(BUILD_CHECKPOINT >> 8, 0x02);
    }
}
