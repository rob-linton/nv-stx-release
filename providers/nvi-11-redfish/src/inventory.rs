//! One poll of the allowlisted documents and the bounded, read-only inventory parsed from them (SEAM-26 §3.16
//! `inventory()`: "bounded, configured targets only; never a scan"; operation class `inventory.read`).
//!
//! [`poll`] reads [`Document::ALL`] in order, one request each, within the client's request budget and poll deadline.
//! Right after the `Managers` and `FirmwareInventory` collections it reads their members' own documents (S4.28 R2b,
//! review M1: a DMTF-conformant collection lists a member only by `@odata.id`, so the version is in the member's
//! document): the first [`Collection::max_members`] kept members in document order (4 managers, 32 firmware items, the
//! report's caps), each by the [`MemberPath`] rule; a member past the cap is never requested, and the summary then
//! says `truncated` with the collection's total. A member whose `@odata.id` breaks the rule is refused, never
//! requested, and counted ([`Members::refused`]). The first failure, of a document or of a member, stops the poll
//! ([`PollStop`]: the document, whether a member failed, and the [`FetchError`], a non-200 by its status code alone),
//! and nothing later is requested (the `redfish-get-steps.sh` stop rule). `$expand` is never sent.
//!
//! The inventory keeps few fields, each a bounded printable text ([`TEXT_MAX`]); a collection keeps at most
//! [`ENTRIES_MAX`] members. Only these members of each document are read; every other member (serial numbers, UUIDs,
//! MAC addresses, actions, links) is ignored by the parser and never stored. A kept text that still looks like a
//! hardware identifier (a MAC or EUI-64 form, or 12 or more hexadecimal digits in a run, which covers UUID and GUID
//! tails) is dropped. A version a collection carries inline (a non-conformant shape) is kept as the fallback when the
//! member's own document carries none; the member document's value wins.

use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::client::{Bounds, Collection, Document, FetchError, MemberPath, RedfishClient};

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

/// One collection member: its ID (the last segment of its `@odata.id`) and the one value read for its kind (a
/// manager's `FirmwareVersion`, a firmware item's `Version`, a task's `TaskState`; none for a chassis).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The member's ID.
    pub id: String,
    /// The value: from the member's own document when it was read and carries one, else the collection's inline value.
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
    /// Of `dropped`, the members whose `@odata.id` broke the member path rule ([`MemberPath::new`]): another prefix,
    /// an absolute URL, a query, a fragment, a further `/`, a `..`. Never requested.
    pub refused: u64,
    /// Member documents read (only for a [`Collection`]); the kept members past it were not requested.
    pub fetched: u64,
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
    /// The document whose request failed (or was not sent); for a member, its collection.
    pub document: Document,
    /// Whether a member document of `document` failed, rather than the document itself.
    pub member: bool,
    /// Why.
    pub error: FetchError,
}

impl PollStop {
    /// The short where of the stop reports and logs carry: the document's label, `<label> member` for a member.
    #[must_use]
    pub fn label(&self) -> String {
        if self.member {
            format!("{} member", self.document.label())
        } else {
            self.document.label().to_owned()
        }
    }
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
    let mut sent = 0usize;
    for doc in Document::ALL {
        let result = admit(&mut sent, bounds, deadline)
            .and_then(|()| client.get(doc, deadline))
            .and_then(|body| parse_into(&mut out.inventory, doc, &body));
        let mut member = false;
        let result = result.and_then(|()| {
            tracing::debug!(document = doc.label(), "nvi-11-bmc: document read");
            out.read.push(doc);
            member = true;
            match (Collection::of(doc), collection_mut(&mut out.inventory, doc)) {
                (Some(c), Some(members)) => {
                    read_members(client, c, members, &mut sent, bounds, deadline)
                }
                _ => Ok(()),
            }
        });
        if let Err(error) = result {
            let stop = PollStop {
                document: doc,
                member,
                error,
            };
            // SEAM-26 INV-NVP-34: the stop is logged by document and reason (a status code), never a body
            tracing::warn!(
                document = doc.label(),
                error = %stop.error,
                member = stop.member,
                "nvi-11-bmc: poll stopped at the first failure"
            );
            out.stopped = Some(stop);
            break;
        }
    }
    out.elapsed = start.elapsed();
    out
}

/// Admits one more request of a poll: within the request budget and before the poll deadline; counts it.
fn admit(sent: &mut usize, bounds: Bounds, deadline: Instant) -> Result<(), FetchError> {
    if *sent >= bounds.max_requests {
        return Err(FetchError::Budget);
    }
    if Instant::now() >= deadline {
        return Err(FetchError::Timeout);
    }
    *sent = sent.saturating_add(1);
    Ok(())
}

/// The parsed members of collection document `doc`, if it is one.
const fn collection_mut(inv: &mut Inventory, doc: Document) -> Option<&mut Members> {
    match doc {
        Document::Managers => inv.managers.as_mut(),
        Document::FirmwareInventory => inv.firmware.as_mut(),
        _ => None,
    }
}

/// Reads the member documents of collection `c`: the first [`Collection::max_members`] kept members, in document
/// order, each by its [`MemberPath`]; the rest are not requested. A member's value replaces the inline one when its
/// document carries one.
fn read_members(
    client: &RedfishClient,
    c: Collection,
    members: &mut Members,
    sent: &mut usize,
    bounds: Bounds,
    deadline: Instant,
) -> Result<(), FetchError> {
    for entry in members.entries.iter_mut().take(c.max_members()) {
        // the kept ID passed the same rule when the collection was parsed; the path is checked again here
        let path = MemberPath::new(c, &format!("{}/{}", c.document().path(), entry.id))?;
        admit(sent, bounds, deadline)?;
        let body = client.get_member(&path, deadline)?;
        let d: MemberDoc =
            serde_json::from_slice(&body).map_err(|_| FetchError::Malformed("member"))?;
        let value = match c {
            Collection::Managers => d.firmware_version,
            Collection::FirmwareInventory => d.version,
        };
        if let Some(v) = text(value) {
            entry.value = Some(v);
        }
        members.fetched = members.fetched.saturating_add(1);
    }
    if members.entries.len() > c.max_members() {
        tracing::debug!(
            document = c.document().label(),
            kept = members.entries.len(),
            read = members.fetched,
            "nvi-11-bmc: member reads capped"
        );
    }
    Ok(())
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
        refused: 0,
        fetched: 0,
    };
    for md in d.members {
        let id = match md.odata_id.as_deref().map(|p| member_id(doc, p)) {
            Some(MemberId::Kept(id)) => Some(id),
            Some(MemberId::HardwareShaped) => None,
            None | Some(MemberId::Refused) => {
                // SEAM-26 INV-NVP-35: a member outside the rule is never requested; it is counted
                m.refused = m.refused.saturating_add(1);
                None
            }
        };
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

/// What a member's `@odata.id` gives.
#[derive(Debug, PartialEq, Eq)]
enum MemberId {
    /// The ID, kept.
    Kept(String),
    /// Under the member rule, but its ID (raw or decoded) looks like a hardware identifier: dropped, never requested.
    HardwareShaped,
    /// Outside the member rule.
    Refused,
}

/// A member's ID: `@odata.id` must be `<the collection's path>/<id>`, `<id>` one bounded path segment
/// ([`crate::client::member_segment`], the rule [`MemberPath::new`] applies) that does not look like a hardware
/// identifier, raw or decoded.
fn member_id(doc: Document, odata_id: &str) -> MemberId {
    let Some(id) = odata_id
        .strip_prefix(doc.path())
        .and_then(|r| r.strip_prefix('/'))
    else {
        return MemberId::Refused;
    };
    let Some(decoded) = crate::client::member_segment(id) else {
        return MemberId::Refused;
    };
    if looks_like_hardware_id(id) || looks_like_hardware_id(&decoded) {
        return MemberId::HardwareShaped;
    }
    MemberId::Kept(id.to_owned())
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

/// Whether `s` holds a MAC or EUI-64 form, or a run of 12 or more hexadecimal digits (S4.28 R2: one rule, shared with
/// the host's report check, moved to `nv_stx_platform::status`). Serial numbers are never read at all (the parsers do
/// not name them); this catches an identifier that turns up inside a kept field.
pub use nv_stx_platform::status::looks_like_hardware_id;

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
            MemberId::Kept("Bluefield_BMC".to_owned())
        );
        for refused in [
            "/redfish/v1/Chassis/Bluefield_BMC",
            "/redfish/v1/Managers/a/b",
            "/redfish/v1/Managers/",
            "/redfish/v1/Managers/BMC/",
            "/redfish/v1/Managers/..",
            "/redfish/v1/Managers/x?y",
        ] {
            assert_eq!(
                member_id(Document::Managers, refused),
                MemberId::Refused,
                "{refused}"
            );
        }
        // a hardware identifier, plain or escaped, is dropped (never requested), not refused
        for hw in [
            "/redfish/v1/Managers/a088c2010203",
            "/redfish/v1/Managers/a0%3A88%3Ac2%3A01%3A02%3A03",
        ] {
            assert_eq!(
                member_id(Document::Managers, hw),
                MemberId::HardwareShaped,
                "{hw}"
            );
        }
    }

    #[test]
    fn refused_members_are_counted_and_not_kept() {
        let body = br#"{"Members":[{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/BMC"},
            {"@odata.id":"/redfish/v1/Systems/x"},{"@odata.id":"https://other/redfish/v1/UpdateService/FirmwareInventory/a"},
            {"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/a/b"},{"Version":"1"}]}"#;
        let mut inv = Inventory::default();
        parse_into(&mut inv, Document::FirmwareInventory, body).unwrap();
        let f = inv.firmware.unwrap();
        assert_eq!(f.entries.len(), 1);
        assert_eq!((f.count, f.dropped, f.refused, f.fetched), (5, 4, 4, 0));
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
