//! Storage's answer to the supervisor channel's `StorageDiscoveryQuery` (SEAM-17 §3.21.1 tags 10 and 11; S1.6 task 5,
//! the SEAM-17 co-owner's ruling of 16 November 2026), behind the agent's node
//! `GET /v1/system/nodes/{node_id}/storage-discoveries`.
//!
//! - **Read-only.** The answer comes from one [`crate::pools::Discover`] pass, the same read-only SEAM-04 §3.2
//!   discovery the pool opening runs (`discover_host`: `/proc`, `/sys` and udev, no block device opened). Nothing is
//!   written, formatted or claimed to answer (SEAM-04 INV-PF-22, CT-PF-30).
//! - **Mapping.** [`entry`] maps each SEAM-04 `StorageDiscovery` to one `StorageDiscoveryEntry`, one field per member,
//!   as the proto header's text. The descriptor is its state only, never its pool or cluster ID.
//! - **Report.** [`report`] sorts the entries by `mount_ref` and sends at most `MAX_DISCOVERIES`, fewer when they would
//!   not fit one 64 KiB packet, setting `truncated` whenever it sends fewer than the pass found. A failed pass, or an
//!   entry whose text breaks a field rule, is an error report naming a SEAM-20 code: never an invented empty list
//!   (SEAM-17 INV-MGT-04), and never a silently dropped entry.

use nv_stx_encoded_store::pool::{
    Attachment, DescriptorPresence, DeviceIdKind, Exclusion, FabricTransport, MediaClass,
    Qualification, StorageDiscovery, UuidSource,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_mgmt_api::scc::{
    MAX_DISCOVERIES, MAX_PACKET_BYTES, StorageDiscoveryEntry, StorageDiscoveryReport, field_ok,
};
use prost::Message as _;

/// Bytes an `ScMessage` adds around its report: the oneof key and at most a 3-byte length (packets are ≤ 64 KiB).
const ENVELOPE_BYTES: usize = 4;

/// The canonical lowercase 8-4-4-4-12 form of a UUID.
fn uuid_text(u: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        // writing to a String cannot fail
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// One SEAM-04 `StorageDiscovery` as the report's text (the proto header names every form).
pub(crate) fn entry(d: &StorageDiscovery) -> StorageDiscoveryEntry {
    let (fs_uuid, fs_uuid_source) = match &d.fs_uuid {
        None => (String::new(), String::new()),
        Some(u) => (
            uuid_text(&u.uuid),
            match u.source {
                UuidSource::Udev => "udev".to_owned(),
            },
        ),
    };
    let (attachment, transport) = match d.attachment {
        Attachment::DpuPcie => ("dpu-pcie", ""),
        Attachment::DpuHba => ("dpu-hba", ""),
        Attachment::HostExported { transport } => (
            "host-exported",
            match transport {
                FabricTransport::Rdma => "rdma",
                FabricTransport::Tcp => "tcp",
                FabricTransport::Fc => "fc",
                FabricTransport::Loop => "loop",
            },
        ),
        Attachment::Unknown => ("unknown", ""),
    };
    StorageDiscoveryEntry {
        mount_ref: d.mount_ref.clone(),
        fs_uuid,
        fs_uuid_source,
        device_id_kind: match d.device.kind {
            DeviceIdKind::None => "none",
            DeviceIdKind::Nguid => "nguid",
            DeviceIdKind::Eui64 => "eui64",
            DeviceIdKind::Wwn => "wwn",
        }
        .to_owned(),
        device_id: d.device.id.iter().map(|b| format!("{b:02x}")).collect(),
        device_serial: d.device.serial.clone(),
        attachment: attachment.to_owned(),
        transport: transport.to_owned(),
        size_bytes: d.size_bytes,
        free_bytes: d.free_bytes,
        media_class: match d.media_class {
            MediaClass::Nvme => "nvme",
            MediaClass::Hdd => "hdd",
            MediaClass::Ssd => "ssd",
            MediaClass::Emmc => "emmc",
        }
        .to_owned(),
        // the state only: the pool ID, generation and foreign cluster ID never leave storage here
        descriptor: match d.descriptor {
            DescriptorPresence::None => "none",
            DescriptorPresence::Ours { .. } => "ours",
            DescriptorPresence::Foreign { .. } => "foreign",
        }
        .to_owned(),
        occupied: d.occupied,
        qualification: match d.qualification {
            Qualification::Production => "production",
            Qualification::DevelopmentOnly => "development-only",
            Qualification::Unqualified => "unqualified",
        }
        .to_owned(),
        excluded: match d.excluded {
            None => "",
            Some(Exclusion::RootOrOsState) => "root-or-os-state",
            Some(Exclusion::TrayCacheOrBoot) => "tray-cache-or-boot",
            Some(Exclusion::NotEnrolledForCoHosting) => "not-enrolled-for-co-hosting",
            Some(Exclusion::OtherOwner) => "other-owner",
        }
        .to_owned(),
    }
}

/// An error report for `request_id`, naming `code`.
fn failed(request_id: u64, code: nv_stx_errors::ErrorCode) -> StorageDiscoveryReport {
    StorageDiscoveryReport {
        request_id,
        error: code.name().unwrap_or("ERR_INTERNAL").to_owned(),
        ..StorageDiscoveryReport::default()
    }
}

/// The report answering query `request_id` from one discovery `pass`, observed at `observed_unix_ms` (module docs
/// "Report").
pub(crate) fn report(
    request_id: u64,
    pass: Result<Vec<StorageDiscovery>, NvStxError>,
    observed_unix_ms: u64,
) -> StorageDiscoveryReport {
    let found = match pass {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(
                err.code = e.code().name().unwrap_or("ERR_INTERNAL"),
                "storage discovery query: the discovery pass failed; answered an error report"
            );
            return failed(request_id, err::ERR_DEPENDENCY_UNAVAILABLE);
        }
    };
    let total = found.len();
    let mut entries: Vec<StorageDiscoveryEntry> = found.iter().map(entry).collect();
    entries.sort_by(|a, b| a.mount_ref.cmp(&b.mount_ref));
    entries.truncate(MAX_DISCOVERIES);
    // the agent refuses a report breaking a field rule whole, so one is never sent; the entry is not dropped either
    if let Some((i, field)) = entries.iter().enumerate().find_map(|(i, e)| {
        e.strings()
            .into_iter()
            .find(|(_, s)| !field_ok(s))
            .map(|(f, _)| (i, f))
    }) {
        tracing::warn!(
            entry = i,
            field,
            "storage discovery query: a discovered field is too long or holds a control character; answered an \
             error report"
        );
        return failed(request_id, err::ERR_INTERNAL);
    }
    let mut r = StorageDiscoveryReport {
        discoveries: entries,
        truncated: false,
        observed_unix_ms,
        request_id,
        error: String::new(),
    };
    // one report is one packet: past 64 KiB the last entries are left out and the report says so
    while r.encoded_len().saturating_add(ENVELOPE_BYTES) > MAX_PACKET_BYTES
        && r.discoveries.pop().is_some()
    {}
    r.truncated = r.discoveries.len() < total;
    r
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use nv_stx_encoded_store::pool::{DeviceIdentity, ReportedUuid};
    use nv_stx_mgmt_api::scc::{ScBody, check_report, encode_packet};

    use super::*;

    fn discovery(mount: &str) -> StorageDiscovery {
        StorageDiscovery {
            mount_ref: mount.to_owned(),
            fs_uuid: Some(ReportedUuid {
                uuid: [
                    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3,
                    0xd2, 0xe1, 0xf0,
                ],
                source: UuidSource::Udev,
            }),
            device: DeviceIdentity {
                kind: DeviceIdKind::Nguid,
                id: (0x00..=0xffu8).step_by(0x11).collect(),
                serial: "S6XNNS0T123456".to_owned(),
            },
            attachment: Attachment::HostExported {
                transport: FabricTransport::Rdma,
            },
            size_bytes: 1_000_204_886_016,
            free_bytes: 999_000_000_000,
            media_class: MediaClass::Nvme,
            descriptor: DescriptorPresence::Ours {
                pool_id: [0xab; 16],
                generation: 7,
            },
            occupied: true,
            qualification: Qualification::DevelopmentOnly,
            excluded: None,
        }
    }

    /// The mapping of one fixture discovery, field for field; the descriptor's pool ID never appears, and absent values
    /// map to empty text.
    #[test]
    fn a_discovery_maps_to_its_entry() {
        let e = entry(&discovery("/mnt/kingston1tb"));
        assert_eq!(
            e,
            StorageDiscoveryEntry {
                mount_ref: "/mnt/kingston1tb".to_owned(),
                fs_uuid: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".to_owned(),
                fs_uuid_source: "udev".to_owned(),
                device_id_kind: "nguid".to_owned(),
                device_id: "00112233445566778899aabbccddeeff".to_owned(),
                device_serial: "S6XNNS0T123456".to_owned(),
                attachment: "host-exported".to_owned(),
                transport: "rdma".to_owned(),
                size_bytes: 1_000_204_886_016,
                free_bytes: 999_000_000_000,
                media_class: "nvme".to_owned(),
                descriptor: "ours".to_owned(),
                occupied: true,
                qualification: "development-only".to_owned(),
                excluded: String::new(),
            }
        );
        assert!(!format!("{e:?}").contains("abab"));
        let bare = StorageDiscovery {
            fs_uuid: None,
            device: DeviceIdentity {
                kind: DeviceIdKind::None,
                id: Vec::new(),
                serial: String::new(),
            },
            attachment: Attachment::DpuPcie,
            media_class: MediaClass::Emmc,
            descriptor: DescriptorPresence::Foreign {
                cluster_id: [0xcd; 16],
            },
            occupied: false,
            qualification: Qualification::Unqualified,
            excluded: Some(Exclusion::RootOrOsState),
            ..discovery("/var")
        };
        let e = entry(&bare);
        assert_eq!(
            (
                e.fs_uuid.as_str(),
                e.fs_uuid_source.as_str(),
                e.device_id_kind.as_str(),
                e.device_id.as_str(),
                e.attachment.as_str(),
                e.transport.as_str(),
                e.media_class.as_str(),
                e.descriptor.as_str(),
                e.qualification.as_str(),
                e.excluded.as_str(),
            ),
            (
                "",
                "",
                "none",
                "",
                "dpu-pcie",
                "",
                "emmc",
                "foreign",
                "unqualified",
                "root-or-os-state"
            )
        );
    }

    /// The report: sorted by mount_ref, at most 64 with `truncated`, one packet even for the longest fields, the agent's
    /// check passing; a failed pass and an unrepresentable field are error reports, never an empty list.
    #[test]
    fn a_report_is_sorted_bounded_and_fails_closed() {
        let r = report(
            5,
            Ok(vec![discovery("/mnt/b"), discovery("/mnt/a")]),
            1_800_000_000_123,
        );
        assert_eq!(
            r.discoveries
                .iter()
                .map(|e| e.mount_ref.as_str())
                .collect::<Vec<_>>(),
            ["/mnt/a", "/mnt/b"]
        );
        assert_eq!(
            (
                r.request_id,
                r.truncated,
                r.observed_unix_ms,
                r.error.as_str()
            ),
            (5, false, 1_800_000_000_123, "")
        );
        assert_eq!(check_report(&r), Ok(()));

        let many: Vec<_> = (0..70)
            .rev()
            .map(|i| discovery(&format!("/m/{i:03}")))
            .collect();
        let r = report(5, Ok(many), 1);
        assert_eq!(r.discoveries.len(), MAX_DISCOVERIES);
        assert!(r.truncated);
        assert_eq!(r.discoveries[0].mount_ref, "/m/000");
        assert_eq!(check_report(&r), Ok(()));

        // 64 entries whose free-form fields (mount_ref, device_id, device_serial) are all at the 256-byte bound still fit
        // one packet: all are sent, and the packet encodes
        let long: Vec<_> = (0..64)
            .map(|i| StorageDiscovery {
                device: DeviceIdentity {
                    kind: DeviceIdKind::Wwn,
                    id: vec![0xee; 128],
                    serial: "s".repeat(256),
                },
                ..discovery(&format!("/{i:03}{}", "m".repeat(252)))
            })
            .collect();
        let r = report(5, Ok(long), 1);
        assert!(r.error.is_empty(), "{}", r.error);
        assert_eq!((r.discoveries.len(), r.truncated), (64, false));
        assert_eq!(check_report(&r), Ok(()));
        encode_packet(ScBody::StorageDiscoveryReport(r)).unwrap();

        let failed_pass = report(5, Err(NvStxError::builder(err::ERR_INTERNAL).build()), 1);
        assert_eq!(
            (failed_pass.request_id, failed_pass.error.as_str()),
            (5, "ERR_DEPENDENCY_UNAVAILABLE")
        );
        assert!(failed_pass.discoveries.is_empty() && failed_pass.observed_unix_ms == 0);
        assert_eq!(check_report(&failed_pass), Ok(()));

        let r = report(5, Ok(vec![discovery("/mnt/a\n")]), 1);
        assert_eq!(r.error, "ERR_INTERNAL");
        assert!(r.discoveries.is_empty());
    }
}
