//! The storage discovery query and its `StorageDiscoveryReport` (SEAM-17 §3.21.1, `ScMessage.body` tags 10 and 11;
//! S1.6 task 5, the SEAM-17 co-owner's ruling of 16 November 2026): the agent asks nv-stx-storage for one read-only
//! SEAM-04 §3.2 discovery pass and serves the answer as node `GET /v1/system/nodes/{node_id}/storage-discoveries`.
//!
//! - **Messages.** [`StorageDiscoveryQuery`] (agent → storage) and [`StorageDiscoveryReport`] (storage → agent), whose
//!   [`StorageDiscoveryEntry`] mirrors one SEAM-04 `StorageDiscovery` as text, one field per member.
//! - **Field rules** (the proto header): [`check_report`] is the agent's check of a received report, refusing the whole
//!   report for any broken rule: more than [`MAX_DISCOVERIES`] entries, a string over [`MAX_FIELD_BYTES`] or holding a
//!   control character, an error that is not a code form, or an error report that carries records.
//!
//! No I/O here.

use core::fmt;

/// Most entries one report carries; storage sends the first ones by `mount_ref` and sets `truncated`.
pub const MAX_DISCOVERIES: usize = 64;
/// Longest string of an entry, in bytes.
pub const MAX_FIELD_BYTES: usize = 256;
/// Longest `StorageDiscoveryReport.error`, in bytes.
pub const MAX_ERROR_BYTES: usize = 64;

/// One read-only discovery pass, agent → nv-stx-storage.
#[derive(Clone, Copy, PartialEq, Eq, ::prost::Message)]
pub struct StorageDiscoveryQuery {
    /// Not 0; the report carries it back.
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
}

/// The pass's records, or the code of the error that failed it, nv-stx-storage → agent.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StorageDiscoveryReport {
    /// At most [`MAX_DISCOVERIES`], sorted by `mount_ref`.
    #[prost(message, repeated, tag = "1")]
    pub discoveries: Vec<StorageDiscoveryEntry>,
    /// Set when the pass found more than the report carries.
    #[prost(bool, tag = "2")]
    pub truncated: bool,
    /// Storage's synchronised clock at the pass, Unix milliseconds; 0 when it has none.
    #[prost(uint64, tag = "3")]
    pub observed_unix_ms: u64,
    /// The query's `request_id`.
    #[prost(uint64, tag = "4")]
    pub request_id: u64,
    /// Empty, or the SEAM-20 code of the error that failed the pass (then nothing else is set).
    #[prost(string, tag = "5")]
    pub error: String,
}

/// One SEAM-04 §3.2 `StorageDiscovery`, as text (the proto header names every form).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct StorageDiscoveryEntry {
    /// The configuration reference of the mount; never an identity.
    #[prost(string, tag = "1")]
    pub mount_ref: String,
    /// The canonical lowercase UUID; empty when none was found.
    #[prost(string, tag = "2")]
    pub fs_uuid: String,
    /// `udev`; empty with `fs_uuid`.
    #[prost(string, tag = "3")]
    pub fs_uuid_source: String,
    /// `none`, `nguid`, `eui64` or `wwn`.
    #[prost(string, tag = "4")]
    pub device_id_kind: String,
    /// The identity bytes in lowercase hex; empty for `none`.
    #[prost(string, tag = "5")]
    pub device_id: String,
    /// The device serial.
    #[prost(string, tag = "6")]
    pub device_serial: String,
    /// `dpu-pcie`, `dpu-hba`, `host-exported` or `unknown`.
    #[prost(string, tag = "7")]
    pub attachment: String,
    /// `rdma`, `tcp`, `fc` or `loop` for `host-exported`; else empty.
    #[prost(string, tag = "8")]
    pub transport: String,
    /// The filesystem's size, in bytes.
    #[prost(uint64, tag = "9")]
    pub size_bytes: u64,
    /// Its free bytes.
    #[prost(uint64, tag = "10")]
    pub free_bytes: u64,
    /// `nvme`, `hdd`, `ssd` or `emmc` (a guess the operator confirms).
    #[prost(string, tag = "11")]
    pub media_class: String,
    /// The state at `nv-stx/POOL.desc`: `none`, `ours` or `foreign`; never its bytes.
    #[prost(string, tag = "12")]
    pub descriptor: String,
    /// Non-nv-stx entries exist at the mount root.
    #[prost(bool, tag = "13")]
    pub occupied: bool,
    /// `production`, `development-only` or `unqualified`.
    #[prost(string, tag = "14")]
    pub qualification: String,
    /// Empty, or why the device is never a candidate.
    #[prost(string, tag = "15")]
    pub excluded: String,
}

impl StorageDiscoveryEntry {
    /// Every string field with its name, in field order.
    #[must_use]
    pub fn strings(&self) -> [(&'static str, &str); 12] {
        [
            ("mount_ref", &self.mount_ref),
            ("fs_uuid", &self.fs_uuid),
            ("fs_uuid_source", &self.fs_uuid_source),
            ("device_id_kind", &self.device_id_kind),
            ("device_id", &self.device_id),
            ("device_serial", &self.device_serial),
            ("attachment", &self.attachment),
            ("transport", &self.transport),
            ("media_class", &self.media_class),
            ("descriptor", &self.descriptor),
            ("qualification", &self.qualification),
            ("excluded", &self.excluded),
        ]
    }
}

/// Why a [`StorageDiscoveryReport`] was refused. Carries no field value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportRefusal {
    /// More than [`MAX_DISCOVERIES`] entries.
    TooManyEntries {
        /// How many the report carried.
        got: usize,
    },
    /// An entry's string is longer than [`MAX_FIELD_BYTES`] or holds a control character.
    FieldMalformed {
        /// The entry's index.
        entry: usize,
        /// The field's name.
        field: &'static str,
    },
    /// `error` is not 1..=[`MAX_ERROR_BYTES`] bytes of `[A-Z0-9_]`.
    ErrorMalformed,
    /// An error report that also carries records, `truncated` or a time.
    ErrorWithRecords,
}

impl fmt::Display for ReportRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyEntries { got } => write!(
                f,
                "StorageDiscoveryReport carries {got} entries, more than {MAX_DISCOVERIES}"
            ),
            Self::FieldMalformed { entry, field } => write!(
                f,
                "StorageDiscoveryReport entry {entry} field {field} is too long or holds a control character"
            ),
            Self::ErrorMalformed => f.write_str("StorageDiscoveryReport error is not a code"),
            Self::ErrorWithRecords => {
                f.write_str("StorageDiscoveryReport error comes with records")
            }
        }
    }
}

impl std::error::Error for ReportRefusal {}

/// Whether `s` fits an entry string: at most [`MAX_FIELD_BYTES`] bytes, no control character.
#[must_use]
pub fn field_ok(s: &str) -> bool {
    s.len() <= MAX_FIELD_BYTES && !s.chars().any(char::is_control)
}

/// The agent's check of a received report (module docs "Field rules"): the whole report is refused for any broken
/// rule, never trimmed.
///
/// # Errors
/// The first [`ReportRefusal`] found: the error form, then the entry count, then each entry's strings in order.
pub fn check_report(report: &StorageDiscoveryReport) -> Result<(), ReportRefusal> {
    if !report.error.is_empty() {
        let e = report.error.as_bytes();
        if e.len() > MAX_ERROR_BYTES
            || !e
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err(ReportRefusal::ErrorMalformed);
        }
        // SEAM-17 INV-MGT-04: an error is never a list; one that carries records is refused, not half-served
        if !report.discoveries.is_empty() || report.truncated || report.observed_unix_ms != 0 {
            return Err(ReportRefusal::ErrorWithRecords);
        }
        return Ok(());
    }
    if report.discoveries.len() > MAX_DISCOVERIES {
        return Err(ReportRefusal::TooManyEntries {
            got: report.discoveries.len(),
        });
    }
    for (i, d) in report.discoveries.iter().enumerate() {
        if let Some((field, _)) = d.strings().into_iter().find(|(_, s)| !field_ok(s)) {
            return Err(ReportRefusal::FieldMalformed { entry: i, field });
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "discovery_tests.rs"]
mod tests;
