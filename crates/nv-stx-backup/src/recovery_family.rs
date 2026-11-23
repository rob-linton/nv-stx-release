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
/// Kernel → CP-005 `DISPATCH`: `Export` (S4.18 T5-1; SEAM-24 §3.6 wire mapping, §3.16; nv-stx6's SEAM-16 YES of 21
/// November 2026): build the export package of an export the kernel opened (`POST N/backups/{id}/export`).
pub const EXPORT: u16 = 0x0202;
/// Kernel → CP-005 `DISPATCH`: `StageRestore` (S4.18 T4-3d; SEAM-24 §3.6 `stage_restore`, §3.14.2; nv-stx6's SEAM-16
/// YES of 23 November 2026): stage the restore the kernel started, at the stage generation it names.
pub const STAGE_RESTORE: u16 = 0x0203;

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
/// Host method `BeginExport` → `ExportTicket` (S4.18 T5-1, SEAM-24 §3.6 `begin_export`; nv-stx6's SEAM-16 YES of 21
/// November 2026): CP-005 adopts an export the kernel opened, under its `Export` snapshot lease.
pub const BEGIN_EXPORT: u16 = 0x021B;
/// Host method `ExportRead` → `ExportPage` (SEAM-24 §3.6 `export_read`): one page of the export's decoded logical
/// objects at its snapshot.
pub const EXPORT_READ: u16 = 0x021C;
/// Host method `SignExportManifest` → the export manifest's signed trailer: storage's service leaf signs
/// `"nv-stx export-manifest v1"` ‖ the manifest digest (a tag distinct from `SignManifest`'s), once per export.
pub const SIGN_EXPORT_MANIFEST: u16 = 0x021D;
/// Host method `PutExportObject` → `ExportPut`: one package object under the export's own root
/// `<prefix>/nvstx-exp/v1/<export_id>/`, published by the storage kernel's export writer.
pub const PUT_EXPORT_OBJECT: u16 = 0x021E;
/// Host method `BeginStage` → `StageTicket` (S4.18 T4-3d, SEAM-24 §3.6 `RestoreHost`; nv-stx6's SEAM-16 YES of 23
/// November 2026): CP-005 adopts a restore the kernel started and gets its sealed kind-4 restore handle.
pub const BEGIN_STAGE: u16 = 0x021F;
/// Host method `StageMetadata` → `StageAck`: the kernel reads one manifest-listed snapshot part itself and stages one
/// batch of it under the presented handle.
pub const STAGE_METADATA: u16 = 0x0220;
/// Host method `CompleteStage` → `StageCompleted`: `Staging → Staged` once the report equals the record's cursor.
pub const COMPLETE_STAGE: u16 = 0x0221;

/// The family's `host_methods[]` (the SEAM-24 §3.6 `RecoveryHost` methods of S4.18 T2 and T5-1, and the T4-3d
/// `RestoreHost` methods), in that order. A provider `REQUEST` for any other method is refused by the host.
pub const HOST_METHODS: [u16; 17] = [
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
    BEGIN_EXPORT,
    EXPORT_READ,
    SIGN_EXPORT_MANIFEST,
    PUT_EXPORT_OBJECT,
    BEGIN_STAGE,
    STAGE_METADATA,
    COMPLETE_STAGE,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_methods_are_distinct_and_clear_of_the_dispatch_and_0x01xx_ranges() {
        for (i, m) in HOST_METHODS.iter().enumerate() {
            assert!((0x0211..=0x0221).contains(m), "{m:#06x}");
            assert!(
                !HOST_METHODS.iter().take(i).any(|x| x == m),
                "{m:#06x} twice"
            );
        }
        assert!(!HOST_METHODS.contains(&BUILD_CHECKPOINT));
        assert!(!HOST_METHODS.contains(&EXPORT));
        assert!(!HOST_METHODS.contains(&STAGE_RESTORE));
        assert_eq!(BUILD_CHECKPOINT >> 8, 0x02);
        assert_eq!(EXPORT >> 8, 0x02);
        assert_eq!(STAGE_RESTORE >> 8, 0x02);
        assert_ne!(EXPORT, BUILD_CHECKPOINT);
        assert_ne!(STAGE_RESTORE, EXPORT);
        assert_ne!(STAGE_RESTORE, BUILD_CHECKPOINT);
        // S4.18 T4-3d (nv-stx6): 17 host methods, the three stage methods last
        assert_eq!(HOST_METHODS.len(), 17);
        assert_eq!(
            HOST_METHODS[14..],
            [BEGIN_STAGE, STAGE_METADATA, COMPLETE_STAGE]
        );
        // nv-stx6's condition: the family minor stays 0
        assert_eq!(FAMILY_MINOR, 0);
    }
}
