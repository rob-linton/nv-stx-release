//! One poll of the allowlisted documents and the bounded, read-only inventory parsed from them (SEAM-26 §3.16
//! `inventory()`: "bounded, configured targets only; never a scan"; operation class `inventory.read`).
//!
//! [`poll`] reads [`Document::ALL`] in order, one request each, within the client's request budget and poll deadline.
//! The first failure stops the poll ([`PollStop`]: the document and the [`FetchError`], a non-200 by its status code
//! alone), and no later document is requested (the `redfish-get-steps.sh` stop rule).
//!
//! The inventory keeps few fields, each a bounded printable text ([`TEXT_MAX`]); a collection keeps at most
//! [`ENTRIES_MAX`] members. Only these members of each document are read; every other member (serial numbers, UUIDs,
//! MAC addresses, actions, links) is ignored by the parser and never stored. A kept text that still looks like a
//! hardware identifier (a MAC or EUI-64 form, or 12 or more hexadecimal digits in a run, which covers UUID and GUID
//! tails) is dropped. Member-level documents (`/redfish/v1/Managers/<id>` and so on) are outside the allowlist, so a
//! member's version or state is read only when the collection document carries it inline.

use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::client::{Document, FetchError, RedfishClient};

/// The longest text kept.
pub const TEXT_MAX: usize = 64;
/// The most members kept per collection.
pub const ENTRIES_MAX: usize = 64;

/// The service root's identity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceRootInfo {
    /// `Product`.
    pub product: Option<String>,
    /// `Vendor`.
    pub vendor: Option<String>,
    /// `RedfishVersion`.
    pub redfish_version: Option<String>,
}

/// The system document's state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemInfo {
    /// `Model`.
    pub model: Option<String>,
    /// `PowerState`.
    pub power_state: Option<String>,
    /// `Status.Health`.
    pub health: Option<String>,
    /// `Status.State`.
    pub state: Option<String>,
}

/// One collection member: its ID (the last segment of its `@odata.id`) and the one inline value read for its kind
/// (a manager's `FirmwareVersion`, a firmware item's `Version`, a task's `TaskState`; none for a chassis).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The member's ID.
    pub id: String,
    /// The inline value, when the collection carries it.
    pub value: Option<String>,
}

/// A collection: its member count and at most [`ENTRIES_MAX`] members.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Members {
    /// `Members@odata.count`, else the number of members listed.
    pub count: u64,
    /// The members kept, in document order.
    pub entries: Vec<Member>,
    /// Members not kept: past [`ENTRIES_MAX`], or with an ID that is not a bounded identifier.
    pub dropped: u64,
}

/// The read-only inventory of one poll; a document the poll did not read is `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    /// From the service root.
    pub service: Option<ServiceRootInfo>,
    /// From the system document.
    pub system: Option<SystemInfo>,
    /// Managers; the value is the manager's firmware version.
    pub managers: Option<Members>,
    /// Chassis.
    pub chassis: Option<Members>,
    /// Firmware inventory; the value is the item's version.
    pub firmware: Option<Members>,
    /// Tasks; the value is the task's state.
    pub tasks: Option<Members>,
}

impl Inventory {
    /// The number of entries a document contributed: 1 for a single document, the members kept for a collection;
    /// `None` when the poll did not read it.
    #[must_use]
    pub fn entries(&self, doc: Document) -> Option<usize> {
        match doc {
            Document::ServiceRoot => self.service.as_ref().map(|_| 1),
            Document::System => self.system.as_ref().map(|_| 1),
            Document::Managers => self.managers.as_ref().map(|m| m.entries.len()),
            Document::Chassis => self.chassis.as_ref().map(|m| m.entries.len()),
            Document::FirmwareInventory => self.firmware.as_ref().map(|m| m.entries.len()),
            Document::Tasks => self.tasks.as_ref().map(|m| m.entries.len()),
        }
    }
}

/// Where and why a poll stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollStop {
    /// The document whose request failed (or was not sent).
    pub document: Document,
    /// Why.
    pub error: FetchError,
}

/// One poll's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollOutcome {
    /// What was read, up to the stop.
    pub inventory: Inventory,
    /// The documents read, in order.
    pub read: Vec<Document>,
    /// The stop, if the poll did not read every document.
    pub stopped: Option<PollStop>,
    /// How long the poll took.
    pub elapsed: Duration,
}

impl PollOutcome {
    /// Whether every document was read.
    #[must_use]
    pub const fn complete(&self) -> bool {
        self.stopped.is_none()
    }
}

/// One poll (module doc).
#[must_use]
pub fn poll(client: &RedfishClient) -> PollOutcome {
    let start = Instant::now();
    let bounds = client.bounds();
    let deadline = start + bounds.poll_deadline;
    let mut out = PollOutcome {
        inventory: Inventory::default(),
        read: Vec::with_capacity(Document::ALL.len()),
        stopped: None,
        elapsed: Duration::ZERO,
    };
    for (sent, doc) in Document::ALL.into_iter().enumerate() {
        let result = if sent >= bounds.max_requests {
            Err(FetchError::Budget)
        } else if Instant::now() >= deadline {
            Err(FetchError::Timeout)
        } else {
            client
                .get(doc, deadline)
                .and_then(|body| parse_into(&mut out.inventory, doc, &body))
        };
        match result {
            Ok(()) => {
                tracing::debug!(document = doc.label(), "nvi-11-redfish: document read");
                out.read.push(doc);
            }
            Err(error) => {
                // SEAM-26 INV-NVP-34: the stop is logged by document and reason (a status code), never a body
                tracing::warn!(
                    document = doc.label(),
                    error = %error,
                    "nvi-11-redfish: poll stopped at the first failure"
                );
                out.stopped = Some(PollStop {
                    document: doc,
                    error,
                });
                break;
            }
        }
    }
    out.elapsed = start.elapsed();
    out
}

// --- the documents' few members (serde ignores every other member; nothing else is kept) ---

#[derive(Deserialize)]
struct RootDoc {
    #[serde(rename = "Product")]
    product: Option<String>,
    #[serde(rename = "Vendor")]
    vendor: Option<String>,
    #[serde(rename = "RedfishVersion")]
    redfish_version: Option<String>,
}

#[derive(Deserialize)]
struct StatusDoc {
    #[serde(rename = "Health")]
    health: Option<String>,
    #[serde(rename = "State")]
    state: Option<String>,
}

#[derive(Deserialize)]
struct SystemDoc {
    #[serde(rename = "Model")]
    model: Option<String>,
    #[serde(rename = "PowerState")]
    power_state: Option<String>,
    #[serde(rename = "Status")]
    status: Option<StatusDoc>,
}

#[derive(Deserialize)]
struct MemberDoc {
    #[serde(rename = "@odata.id")]
    odata_id: Option<String>,
    #[serde(rename = "FirmwareVersion")]
    firmware_version: Option<String>,
    #[serde(rename = "Version")]
    version: Option<String>,
    #[serde(rename = "TaskState")]
    task_state: Option<String>,
}

#[derive(Deserialize)]
struct CollectionDoc {
    #[serde(rename = "Members@odata.count")]
    count: Option<u64>,
    #[serde(rename = "Members", default)]
    members: Vec<MemberDoc>,
}

/// Parses `body` as `doc` into `inv`.
fn parse_into(inv: &mut Inventory, doc: Document, body: &[u8]) -> Result<(), FetchError> {
    let json = |_| FetchError::Malformed("document");
    match doc {
        Document::ServiceRoot => {
            let d: RootDoc = serde_json::from_slice(body).map_err(json)?;
            inv.service = Some(ServiceRootInfo {
                product: text(d.product),
                vendor: text(d.vendor),
                redfish_version: text(d.redfish_version),
            });
        }
        Document::System => {
            let d: SystemDoc = serde_json::from_slice(body).map_err(json)?;
            let (health, state) = d.status.map_or((None, None), |s| (s.health, s.state));
            inv.system = Some(SystemInfo {
                model: text(d.model),
                power_state: text(d.power_state),
                health: text(health),
                state: text(state),
            });
        }
        Document::Managers | Document::Chassis | Document::FirmwareInventory | Document::Tasks => {
            let d: CollectionDoc = serde_json::from_slice(body).map_err(json)?;
            let members = collection(d, doc);
            match doc {
                Document::Managers => inv.managers = Some(members),
                Document::Chassis => inv.chassis = Some(members),
                Document::FirmwareInventory => inv.firmware = Some(members),
                _ => inv.tasks = Some(members),
            }
        }
    }
    Ok(())
}

/// A collection's members: IDs from `@odata.id` under the document's own path, and the kind's one inline value.
fn collection(d: CollectionDoc, doc: Document) -> Members {
    let listed = u64::try_from(d.members.len()).unwrap_or(u64::MAX);
    let mut m = Members {
        count: d.count.unwrap_or(listed),
        entries: Vec::new(),
        dropped: 0,
    };
    for md in d.members {
        let id = md.odata_id.as_deref().and_then(|p| member_id(doc, p));
        let Some(id) = id.filter(|_| m.entries.len() < ENTRIES_MAX) else {
            m.dropped = m.dropped.saturating_add(1);
            continue;
        };
        let value = match doc {
            Document::Managers => md.firmware_version,
            Document::FirmwareInventory => md.version,
            Document::Tasks => md.task_state,
            _ => None,
        };
        m.entries.push(Member {
            id,
            value: text(value),
        });
    }
    m
}

/// A member's ID: `@odata.id` must be `<the collection's path>/<id>`, with `<id>` a bounded identifier
/// (`[A-Za-z0-9_.-]`, not a hardware-identifier form).
fn member_id(doc: Document, odata_id: &str) -> Option<String> {
    let id = odata_id
        .strip_prefix(doc.path())?
        .strip_prefix('/')?
        .trim_end_matches('/');
    let ok = !id.is_empty()
        && id.len() <= TEXT_MAX
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !looks_like_hardware_id(id);
    ok.then(|| id.to_owned())
}

/// A kept text: printable ASCII, at most [`TEXT_MAX`] bytes, and not a hardware-identifier form; otherwise dropped.
fn text(s: Option<String>) -> Option<String> {
    s.filter(|t| {
        !t.is_empty()
            && t.len() <= TEXT_MAX
            && t.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
            && !looks_like_hardware_id(t)
    })
}

/// Whether `s` holds a MAC or EUI-64 form (six or eight two-hex-digit groups joined by one `:` or `-` separator), or a
/// run of 12 or more hexadecimal digits (a packed MAC, EUI-64, UUID or GUID group). Serial numbers are never read at
/// all (the parsers do not name them); this catches an identifier that turns up inside a kept field.
#[must_use]
pub fn looks_like_hardware_id(s: &str) -> bool {
    let mut run = 0usize;
    for c in s.as_bytes() {
        if c.is_ascii_hexdigit() {
            run = run.saturating_add(1);
            if run >= 12 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    for sep in [':', '-'] {
        for token in s.split(|c: char| !(c.is_ascii_hexdigit() || c == sep)) {
            let groups: Vec<&str> = token.split(sep).collect();
            if (groups.len() == 6 || groups.len() == 8) && groups.iter().all(|g| g.len() == 2) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn hardware_ids_are_recognised() {
        for id in [
            "a0:88:c2:01:02:03",
            "A0-88-C2-01-02-03",
            "a088c2010203",
            "00:11:22:ff:fe:33:44:55",
            "3d65e173-9468-4d7b-927e-b074a6685e9e",
            "NIC_a088c2010203",
        ] {
            assert!(looks_like_hardware_id(id), "{id}");
        }
        for ok in [
            "Bluefield_BMC",
            "BMC_Firmware",
            "BF-24.04-5",
            "Nvidia-BMCMezz",
            "1.9.0",
            "PoweringOff",
            "Card1",
            "a0:88:c2",
        ] {
            assert!(!looks_like_hardware_id(ok), "{ok}");
        }
    }

    #[test]
    fn member_ids_must_sit_under_the_collection() {
        assert_eq!(
            member_id(Document::Managers, "/redfish/v1/Managers/Bluefield_BMC"),
            Some("Bluefield_BMC".to_owned())
        );
        assert_eq!(
            member_id(Document::Managers, "/redfish/v1/Chassis/Bluefield_BMC"),
            None
        );
        assert_eq!(
            member_id(Document::Managers, "/redfish/v1/Managers/a/b"),
            None
        );
        assert_eq!(member_id(Document::Managers, "/redfish/v1/Managers/"), None);
    }

    #[test]
    fn system_document_keeps_few_fields_and_no_identifiers() {
        let body = br#"{"Id":"Bluefield","Model":"BlueField-3","PowerState":"On","SerialNumber":"SN-FAKE-0001",
            "UUID":"3d65e173-9468-4d7b-927e-b074a6685e9e","Status":{"Health":"OK","State":"Enabled"},
            "EthernetInterfaces":{"MACAddress":"a0:88:c2:01:02:03"}}"#;
        let mut inv = Inventory::default();
        parse_into(&mut inv, Document::System, body).unwrap();
        let s = inv.system.clone().unwrap();
        assert_eq!(s.model.as_deref(), Some("BlueField-3"));
        assert_eq!(s.power_state.as_deref(), Some("On"));
        assert_eq!(s.health.as_deref(), Some("OK"));
        let shown = format!("{inv:?}");
        for never in ["SN-FAKE-0001", "3d65e173", "a0:88:c2"] {
            assert!(!shown.contains(never), "{never} in {shown}");
        }
        // a hardware identifier inside a kept field is dropped
        let mut inv = Inventory::default();
        parse_into(
            &mut inv,
            Document::System,
            br#"{"Model":"BF3 a088c2010203"}"#,
        )
        .unwrap();
        assert_eq!(inv.system.unwrap().model, None);
    }

    #[test]
    fn collections_are_bounded() {
        let members: Vec<String> = (0..100)
            .map(|i| format!(r#"{{"@odata.id":"/redfish/v1/Chassis/C{i}"}}"#))
            .collect();
        let body = format!(
            r#"{{"Members@odata.count":100,"Members":[{}]}}"#,
            members.join(",")
        );
        let mut inv = Inventory::default();
        parse_into(&mut inv, Document::Chassis, body.as_bytes()).unwrap();
        let c = inv.chassis.unwrap();
        assert_eq!(c.count, 100);
        assert_eq!(c.entries.len(), ENTRIES_MAX);
        assert_eq!(c.dropped, 100 - ENTRIES_MAX as u64);
    }

    #[test]
    fn a_non_document_is_malformed() {
        let mut inv = Inventory::default();
        assert_eq!(
            parse_into(&mut inv, Document::Tasks, b"<html>"),
            Err(FetchError::Malformed("document"))
        );
    }
}
