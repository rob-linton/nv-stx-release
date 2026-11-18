//! S4.28 R1 deny and allow tests of the NVI-11 Redfish inventory adapter, all off-line against the in-test TLS mock
//! (`common`): never the real BMC. SEAM-26 INV-NVP-12, INV-NVP-34, INV-NVP-35 (CT-NVP-15 facet rule, CT-NVP-34
//! secrets, CT-NVP-14 descriptor half).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::{BASIC, Capture, FAKE_PASSWORD, HEALTHY_PATHS, Mock, Reply, healthy_route};
use nv_stx_nvi_11_redfish::client::{
    Bounds, Collection, Document, FetchError, MAX_REQUESTS_PER_POLL, MAX_RESPONSE, MemberPath,
    Refusal, TlsFailure,
};
use nv_stx_nvi_11_redfish::config::CertPin;
use nv_stx_nvi_11_redfish::inventory::poll;
use nv_stx_nvi_11_redfish::status::{
    DescriptorRefusal, RedfishAdapter, check_descriptor, healthy_facet,
};
use nv_stx_platform::descriptor::{InstallationCeiling, SoftwareIntegrationDescriptor};
use nv_stx_platform::status::{
    FacetFreshness, FirmwareVersion, Healthy, INVENTORY_FIRMWARE_MAX,
    INVENTORY_MANAGER_FIRMWARE_MAX, Observation, ObservationReport, REPORT_MAX,
};

fn tight(max_response: usize, request: Duration) -> Bounds {
    Bounds {
        max_response,
        request_deadline: request,
        poll_deadline: Duration::from_secs(20),
        max_requests: Document::ALL.len(),
    }
}

// ------------------------------------------------------------------------------------------------- DENY

#[test]
fn deny_non_get_methods_send_nothing() {
    let mock = Mock::start(healthy_route);
    let client = mock.client(mock.spki_pin());
    for m in [
        "POST", "PATCH", "PUT", "DELETE", "HEAD", "OPTIONS", "get", "GET ",
    ] {
        assert_eq!(
            client.request(m, "/redfish/v1/").unwrap_err(),
            FetchError::Refused(Refusal::Method),
            "{m}"
        );
    }
    // the reset action is a POST target: refused by method before the path is even looked at
    assert_eq!(
        client
            .request(
                "POST",
                "/redfish/v1/Systems/Bluefield/Actions/ComputerSystem.Reset"
            )
            .unwrap_err(),
        FetchError::Refused(Refusal::Method)
    );
    assert!(mock.seen().is_empty(), "{:?}", mock.seen());
}

#[test]
fn deny_paths_outside_allowlist_send_nothing() {
    let mock = Mock::start(healthy_route);
    let client = mock.client(mock.spki_pin());
    for p in [
        "/redfish/v1",
        "/redfish/v1/AccountService/Accounts",
        "/redfish/v1/ComponentIntegrity",
        "/redfish/v1/Systems/Bluefield/LogServices/EventLog/Entries",
        "/redfish/v1/Managers/Bluefield_BMC",
        "/redfish/v1/Managers/../AccountService",
        "/redfish/v1/Chassis?$expand=*",
        "//redfish/v1/",
        "https://192.0.2.1/redfish/v1/",
    ] {
        assert_eq!(
            client.request("GET", p).unwrap_err(),
            FetchError::Refused(Refusal::Path),
            "{p}"
        );
    }
    assert!(mock.seen().is_empty(), "{:?}", mock.seen());
    // ALLOW half: an allowlisted path through the same entry point is sent
    assert!(client.request("GET", "/redfish/v1/Chassis").is_ok());
    assert_eq!(mock.seen().len(), 1);
}

#[test]
fn deny_redirect_is_not_followed() {
    let mock = Mock::start(|p| match p {
        "/redfish/v1/Systems/Bluefield" => Reply::Redirect("/redfish/v1/AccountService/Accounts"),
        _ => healthy_route(p),
    });
    let out = poll(&mock.client(mock.spki_pin()));
    let stop = out.stopped.unwrap();
    assert_eq!(stop.document, Document::System);
    assert_eq!(stop.error, FetchError::Status(302));
    let paths: Vec<String> = mock.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(paths, ["/redfish/v1/", "/redfish/v1/Systems/Bluefield"]);
}

#[test]
fn deny_certificate_not_matching_the_pin() {
    let mock = Mock::start(healthy_route);
    let other = Mock::start(healthy_route);
    // another certificate's pins, of both kinds: the handshake fails before any request is sent
    for pin in [other.spki_pin(), other.cert_pin()] {
        let out = poll(&mock.client(pin));
        let stop = out.stopped.unwrap();
        assert_eq!(stop.document, Document::ServiceRoot);
        assert_eq!(stop.error, FetchError::Tls(TlsFailure::Certificate));
        assert!(out.read.is_empty());
    }
    // a pin of the right kind but a wrong digest (one bit)
    let CertPin::Spki(mut h) = mock.spki_pin() else {
        unreachable!()
    };
    h[0] ^= 1;
    let out = poll(&mock.client(CertPin::Spki(h)));
    assert_eq!(
        out.stopped.unwrap().error,
        FetchError::Tls(TlsFailure::Certificate)
    );
    assert!(mock.seen().is_empty(), "{:?}", mock.seen());
}

#[test]
fn deny_oversized_body_declared_and_streamed() {
    let mock = Mock::start(|p| match p {
        "/redfish/v1/Managers" => Reply::Big {
            n: 64 * 1024,
            declared: true,
        },
        "/redfish/v1/Chassis" => Reply::Big {
            n: 64 * 1024,
            declared: false,
        },
        _ => healthy_route(p),
    });
    let client = mock
        .client(mock.spki_pin())
        .with_bounds(tight(16 * 1024, Duration::from_secs(5)));
    let out = poll(&client);
    assert_eq!(out.stopped.unwrap().error, FetchError::TooLarge);
    // the streamed one, by itself
    assert_eq!(
        client.request("GET", "/redfish/v1/Chassis").unwrap_err(),
        FetchError::TooLarge
    );
    // a looser bound than the default is never taken
    let loose = mock.client(mock.spki_pin()).with_bounds(Bounds {
        max_response: usize::MAX,
        request_deadline: Duration::MAX,
        poll_deadline: Duration::MAX,
        max_requests: usize::MAX,
    });
    assert_eq!(loose.bounds(), Bounds::DEFAULT);
    assert_eq!(Bounds::DEFAULT.max_response, MAX_RESPONSE);
}

#[test]
fn deny_slow_body() {
    let mock = Mock::start(|p| match p {
        "/redfish/v1/Systems/Bluefield" => Reply::Slow {
            len: 1000,
            gap: Duration::from_millis(100),
        },
        _ => healthy_route(p),
    });
    let client = mock
        .client(mock.spki_pin())
        .with_bounds(tight(MAX_RESPONSE, Duration::from_millis(800)));
    let start = Instant::now();
    let out = poll(&client);
    let stop = out.stopped.unwrap();
    assert_eq!(stop.document, Document::System);
    assert_eq!(stop.error, FetchError::Timeout);
    // bounded by the request deadline, not by the 100 s the body would take
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn deny_request_budget() {
    let mock = Mock::start(healthy_route);
    let client = mock.client(mock.spki_pin()).with_bounds(Bounds {
        max_requests: 2,
        ..Bounds::DEFAULT
    });
    let out = poll(&client);
    let stop = out.stopped.unwrap();
    assert_eq!(stop.document, Document::Managers);
    assert_eq!(stop.error, FetchError::Budget);
    assert_eq!(mock.seen().len(), 2);
}

#[test]
fn deny_non_2xx_stops_the_poll_and_its_body_never_surfaces() {
    // the BMC echoes a rejected password in its error body: the mock does the same
    let echo = format!(
        r#"{{"error":{{"code":"Base.1.13.0.InsufficientPrivilege","message":"rejected credential reader:{FAKE_PASSWORD}"}}}}"#
    );
    let mock = Mock::start(move |p| match p {
        "/redfish/v1/Managers" => Reply::Status(401, echo.clone()),
        _ => healthy_route(p),
    });
    let client = mock.client(mock.spki_pin());
    let mut adapter = RedfishAdapter::new(client, Duration::from_secs(60));
    let capture = Capture::global();
    let stop = adapter.inventory().unwrap_err();
    assert_eq!(stop.document, Document::Managers);
    assert_eq!(stop.error, FetchError::Status(401));
    // the first non-2xx stops the poll: nothing after Managers was requested
    let paths: Vec<String> = mock.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(
        paths,
        [
            "/redfish/v1/",
            "/redfish/v1/Systems/Bluefield",
            "/redfish/v1/Managers"
        ]
    );
    // recorded by status code only
    let report = adapter.report();
    assert_eq!(
        report.latest,
        Observation::Unavailable {
            reason: "managers: http_status: 401".to_owned()
        }
    );
    let body = String::from_utf8(report.encode().unwrap()).unwrap();
    // the capture works (an independent check that the stop was logged), and holds no secret
    let logged = capture.text();
    assert!(
        logged.lines().any(|l| l.starts_with("WARN ")
            && l.contains(r#"document="managers" error=http_status: 401"#)),
        "{logged}"
    );
    let debug = format!("{adapter:?} {stop:?} {report:?}");
    for (what, text) in [("report", &body), ("log", &logged), ("debug", &debug)] {
        assert!(!text.contains(FAKE_PASSWORD), "{what}: {text}");
        assert!(!text.contains("hunter2"), "{what}: {text}");
        assert!(!text.contains("InsufficientPrivilege"), "{what}: {text}");
        assert!(!text.contains(&BASIC[6..]), "{what}: {text}");
    }
    // the healthy facet of that report is Unhealthy with the code, never healthy
    let f = healthy_facet(Some((&report, Duration::ZERO)));
    assert!(
        matches!(&f.value, Healthy::Unhealthy { reason } if reason.0.contains("401")),
        "{f:?}"
    );
}

fn descriptor(operations: &str) -> SoftwareIntegrationDescriptor {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/records/nvp/fixtures/integration-descriptor/v1/valid-observe-only.json"
    );
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["integration"] = "nvi-11-bmc".into();
    v["nvi_area"] = 11.into();
    v["api"]["kind"] = "redfish".into();
    v["operations"] = serde_json::from_str(operations).unwrap();
    SoftwareIntegrationDescriptor::admit(
        &serde_json::to_vec(&v).unwrap(),
        InstallationCeiling::System,
    )
    .unwrap()
}

#[test]
fn deny_descriptor_with_any_operation() {
    for ops in [
        r#"[{"op":"inventory.read"}]"#,
        r#"[{"op":"firmware.stage"}]"#,
        r#"[{}]"#,
    ] {
        assert_eq!(
            check_descriptor(&descriptor(ops)),
            Err(DescriptorRefusal::Operations),
            "{ops}"
        );
    }
}

// ------------------------------------------------------------------------------------------------- ALLOW

#[test]
fn allow_six_documents_inventory_and_healthy_facet() {
    let mock = Mock::start(healthy_route);
    for pin in [mock.spki_pin(), mock.cert_pin()] {
        let mut adapter = RedfishAdapter::new(mock.client(pin), Duration::from_secs(60));
        let inv = adapter.inventory().unwrap();
        let service = inv.service.clone().unwrap();
        assert_eq!(service.product.as_deref(), Some("Nvidia-BMCMezz"));
        assert_eq!(service.redfish_version.as_deref(), Some("1.9.0"));
        let system = inv.system.clone().unwrap();
        assert_eq!(system.model.as_deref(), Some("BlueField-3 DPU"));
        assert_eq!(system.power_state.as_deref(), Some("On"));
        assert_eq!(system.health.as_deref(), Some("OK"));
        let managers = inv.managers.clone().unwrap();
        assert_eq!(managers.entries[0].id, "Bluefield_BMC");
        assert_eq!(managers.entries[0].value.as_deref(), Some("BF-24.04-5"));
        assert_eq!(inv.chassis.clone().unwrap().entries.len(), 2);
        let fw = inv.firmware.clone().unwrap();
        // the member named by a MAC-like ID is dropped, never emitted
        assert_eq!((fw.count, fw.entries.len(), fw.dropped), (3, 2, 1));
        assert_eq!(fw.entries[1].id, "Bluefield_FW_ERoT");
        let tasks = inv.tasks.clone().unwrap();
        assert_eq!(tasks.entries[0].value.as_deref(), Some("Completed"));
        // serials, UUIDs and MACs are never in the inventory or the report
        let report = adapter.report();
        let shown = format!(
            "{inv:?} {}",
            String::from_utf8(report.encode().unwrap()).unwrap()
        );
        for never in [
            "SN-FAKE-0001",
            "3d65e173",
            "0f1e2d3c",
            "a0:88:c2",
            "a088c2010203",
        ] {
            assert!(!shown.contains(never), "{never}");
        }
        // the report is the DTS adapter's body: it round-trips through the host's decoder
        let decoded = ObservationReport::decode(&report.encode().unwrap()).unwrap();
        assert_eq!(decoded, report);
        let Observation::Observed { families, missing } = &report.latest else {
            panic!("{report:?}")
        };
        assert!(missing.is_empty());
        let names: Vec<&str> = families.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "service_root",
                "system",
                "managers",
                "chassis",
                "firmware_inventory",
                "tasks"
            ]
        );
        let f = healthy_facet(Some((&report, Duration::ZERO)));
        assert_eq!(f.value, Healthy::Healthy);
        assert_eq!(f.fresh, FacetFreshness::Fresh);
        assert!(adapter.last_inventory().is_some());
        // S4.28 R2b: a small inventory is whole; its total is the BMC's member count (the MAC-named member, dropped,
        // still counts), and nothing was cut by a cap
        let summary = decoded.inventory.clone().unwrap();
        assert!(!summary.truncated);
        assert_eq!((summary.firmware_total, summary.firmware.len()), (3, 2));
    }
}

/// S4.28 R2b (XO ruling), ALLOW: an oversize BMC, 300 firmware items with long names and versions, still gives a report
/// that encodes within `REPORT_MAX`: the summary keeps the first `INVENTORY_FIRMWARE_MAX` items in document order,
/// says it is truncated, and carries the BMC's total of 300. The host's decoder takes it back unchanged.
#[test]
fn allow_an_oversize_firmware_inventory_is_capped_and_its_report_fits() {
    let name = |i: usize| format!("FW_{i}_{}", "n".repeat(50));
    let members: Vec<String> = (0..300)
        .map(|i| {
            format!(
                r#"{{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/{}","Version":"{}"}}"#,
                name(i),
                "v".repeat(64)
            )
        })
        .collect();
    let doc = format!(
        r#"{{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory","Members@odata.count":300,"Members":[{}]}}"#,
        members.join(",")
    );
    // S4.28 R2b: the first 32 members' own documents are read too; each carries the same long version
    let mock = Mock::start(move |p| match p {
        "/redfish/v1/UpdateService/FirmwareInventory" => Reply::Json(doc.clone()),
        other => match other.strip_prefix("/redfish/v1/UpdateService/FirmwareInventory/") {
            Some(id) => Reply::Json(format!(
                r#"{{"@odata.id":"{other}","Id":"{id}","Version":"{}"}}"#,
                "v".repeat(64)
            )),
            None => healthy_route(other),
        },
    });
    let mut adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    adapter.inventory().unwrap();
    let report = adapter.report();
    let body = report.encode().expect("the capped report encodes");
    assert!(body.len() <= REPORT_MAX, "{} bytes", body.len());
    let decoded = ObservationReport::decode(&body).unwrap();
    assert_eq!(decoded, report);
    let inv = decoded.inventory.unwrap();
    assert!(inv.truncated);
    assert_eq!(inv.firmware_total, 300);
    assert_eq!(inv.firmware.len(), INVENTORY_FIRMWARE_MAX);
    for (i, f) in inv.firmware.iter().enumerate() {
        assert_eq!(f.name, name(i), "document order");
    }
}

#[test]
fn allow_unauthenticated_root_and_credential_only_where_needed() {
    let mock = Mock::start(healthy_route);
    let out = poll(&mock.client(mock.spki_pin()));
    assert!(out.complete(), "{:?}", out.stopped);
    let seen = mock.seen();
    // the six documents and the conformant collections' member documents (S4.28 R2b), in order
    let paths: Vec<&str> = seen.iter().map(|s| s.path.as_str()).collect();
    assert_eq!(paths, HEALTHY_PATHS);
    assert!(seen.iter().all(|s| s.method == "GET"));
    // the service root carries no credential; every other request (members too) carries exactly the configured one
    assert_eq!(seen[0].path, "/redfish/v1/");
    assert_eq!(seen[0].authorization, None);
    for s in &seen[1..] {
        assert_eq!(s.authorization.as_deref(), Some(BASIC), "{}", s.path);
    }
    // the root alone is readable with no credential at all on the server side
    let anon = Mock::start(|p| match p {
        "/redfish/v1/" => healthy_route(p),
        _ => Reply::Status(401, "{}".to_owned()),
    });
    let client = anon.client(anon.spki_pin());
    assert!(client.request("GET", "/redfish/v1/").is_ok());
}

#[test]
fn allow_descriptor_observe_only() {
    assert_eq!(check_descriptor(&descriptor("[]")), Ok(()));
}

#[test]
fn unknown_and_stale_are_never_healthy() {
    // no report yet
    let f = healthy_facet(None);
    assert_eq!(f.value, Healthy::Unknown);
    assert_eq!(f.fresh, FacetFreshness::Unknown);
    // a healthy report received long ago is stale, not healthy
    let mock = Mock::start(healthy_route);
    let mut adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    adapter.inventory().unwrap();
    let report = adapter.report();
    let f = healthy_facet(Some((&report, Duration::from_secs(181))));
    assert!(matches!(f.value, Healthy::Stale { .. }), "{f:?}");
    assert!(matches!(f.fresh, FacetFreshness::Stale { .. }));
    // a report before any poll is unavailable, so unhealthy
    let fresh = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    let f = healthy_facet(Some((&fresh.report(), Duration::ZERO)));
    assert!(matches!(f.value, Healthy::Unhealthy { .. }), "{f:?}");
}

// --------------------------------------------- S4.28 R2b, review M1: member documents (XO ruling (b))

fn fw(name: &str, version: &str) -> FirmwareVersion {
    FirmwareVersion {
        name: name.to_owned(),
        version: Some(version.to_owned()),
    }
}

const FW_PREFIX: &str = "/redfish/v1/UpdateService/FirmwareInventory/";
const MGR_PREFIX: &str = "/redfish/v1/Managers/";

/// ALLOW: DMTF-conformant collections (each member only `@odata.id`) and member documents carrying the versions: the
/// inventory and the report show the firmware and manager versions, read from the member documents (the collections
/// carry none), each member requested once with the credential; the MAC-named member is never requested.
#[test]
fn allow_conformant_collections_read_versions_from_member_documents() {
    let mock = Mock::start(healthy_route);
    let mut adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    let inv = adapter.inventory().unwrap();
    let (m, f) = (inv.managers.unwrap(), inv.firmware.unwrap());
    assert_eq!((m.fetched, f.fetched, f.refused), (1, 2, 0));
    let summary = adapter.report().inventory.unwrap();
    assert_eq!(
        summary.firmware,
        [
            fw("BMC_Firmware", "BF-24.04-5"),
            fw("Bluefield_FW_ERoT", "00.02.0182.0000_n02")
        ]
    );
    assert_eq!(
        summary.manager_firmware,
        [fw("Bluefield_BMC", "BF-24.04-5")]
    );
    assert!(!summary.truncated);
    let seen = mock.seen();
    let members: Vec<&str> = seen
        .iter()
        .map(|s| s.path.as_str())
        .filter(|p| p.starts_with(FW_PREFIX) || p.starts_with(MGR_PREFIX))
        .collect();
    assert_eq!(
        members,
        [
            "/redfish/v1/Managers/Bluefield_BMC",
            "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware",
            "/redfish/v1/UpdateService/FirmwareInventory/Bluefield_FW_ERoT"
        ]
    );
    assert!(seen.iter().all(|s| s.method == "GET"));
    let body = String::from_utf8(adapter.report().encode().unwrap()).unwrap();
    // a member document's identifiers are never carried
    assert!(!body.contains("7c3a1e9b"), "{body}");
}

/// ALLOW (legacy shape): a collection that inlines the versions, with member documents that carry none, still shows
/// them (the inline value is the fallback; the member document's value wins when it has one).
#[test]
fn allow_legacy_inline_versions_are_the_fallback() {
    let mock = Mock::start(|p| {
        match p {
        "/redfish/v1/Managers" => Reply::Json(r#"{"Members":[{"@odata.id":"/redfish/v1/Managers/Bluefield_BMC","FirmwareVersion":"BF-inline-1"}]}"#.to_owned()),
        "/redfish/v1/UpdateService/FirmwareInventory" => Reply::Json(
            r#"{"Members@odata.count":2,"Members":[{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/A","Version":"inline-A"},{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory/B","Version":"inline-B"}]}"#.to_owned(),
        ),
        "/redfish/v1/Managers/Bluefield_BMC" => Reply::Json(r#"{"Id":"Bluefield_BMC"}"#.to_owned()),
        "/redfish/v1/UpdateService/FirmwareInventory/A" => Reply::Json(r#"{"Id":"A"}"#.to_owned()),
        "/redfish/v1/UpdateService/FirmwareInventory/B" => Reply::Json(r#"{"Id":"B","Version":"member-B"}"#.to_owned()),
        other => healthy_route(other),
    }
    });
    let mut adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    adapter.inventory().unwrap();
    let summary = adapter.report().inventory.unwrap();
    assert_eq!(summary.firmware, [fw("A", "inline-A"), fw("B", "member-B")]);
    assert_eq!(
        summary.manager_firmware,
        [fw("Bluefield_BMC", "BF-inline-1")]
    );
}

/// CAP: 40 firmware members and 5 managers: exactly 32 and 4 member documents are requested (counted at the mock),
/// member 33 (and manager 5) never; the report says `truncated = true` and `firmware_total = 40`, lists 32 items with
/// their member-document versions, and still encodes within `REPORT_MAX`. The poll's requests are 6 + 4 + 32.
#[test]
fn cap_forty_firmware_members_read_exactly_thirty_two() {
    let fw_members: Vec<String> = (0..40)
        .map(|i| format!(r#"{{"@odata.id":"{FW_PREFIX}FW_{i:02}"}}"#))
        .collect();
    let fw_doc = format!(
        r#"{{"@odata.id":"/redfish/v1/UpdateService/FirmwareInventory","Members@odata.count":40,"Members":[{}]}}"#,
        fw_members.join(",")
    );
    let mgr_members: Vec<String> = (0..5)
        .map(|i| format!(r#"{{"@odata.id":"{MGR_PREFIX}BMC_{i}"}}"#))
        .collect();
    let mgr_doc = format!(r#"{{"Members":[{}]}}"#, mgr_members.join(","));
    let mock = Mock::start(move |p| {
        if p == "/redfish/v1/UpdateService/FirmwareInventory" {
            return Reply::Json(fw_doc.clone());
        }
        if p == "/redfish/v1/Managers" {
            return Reply::Json(mgr_doc.clone());
        }
        if let Some(id) = p.strip_prefix(FW_PREFIX) {
            let n = id.trim_start_matches("FW_");
            return Reply::Json(format!(r#"{{"Id":"{id}","Version":"1.{n}"}}"#));
        }
        if let Some(id) = p.strip_prefix(MGR_PREFIX) {
            return Reply::Json(format!(r#"{{"Id":"{id}","FirmwareVersion":"m.{id}"}}"#));
        }
        healthy_route(p)
    });
    let mut adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    let inv = adapter.inventory().unwrap();
    assert_eq!(inv.firmware.as_ref().unwrap().fetched, 32);
    assert_eq!(inv.managers.as_ref().unwrap().fetched, 4);
    let seen: Vec<String> = mock.seen().into_iter().map(|s| s.path).collect();
    let fw_reads: Vec<&String> = seen.iter().filter(|p| p.starts_with(FW_PREFIX)).collect();
    let mgr_reads = seen.iter().filter(|p| p.starts_with(MGR_PREFIX)).count();
    assert_eq!(fw_reads.len(), INVENTORY_FIRMWARE_MAX);
    assert_eq!(mgr_reads, INVENTORY_MANAGER_FIRMWARE_MAX);
    for i in 32..40 {
        let p = format!("{FW_PREFIX}FW_{i:02}");
        assert!(!seen.contains(&p), "{p} requested");
    }
    assert!(!seen.contains(&format!("{MGR_PREFIX}BMC_4")));
    assert_eq!(seen.len(), MAX_REQUESTS_PER_POLL);
    let report = adapter.report();
    let body = report.encode().expect("the capped report encodes");
    assert!(body.len() <= REPORT_MAX, "{} bytes", body.len());
    let summary = ObservationReport::decode(&body).unwrap().inventory.unwrap();
    assert!(summary.truncated);
    assert_eq!(summary.firmware_total, 40);
    assert_eq!(summary.firmware.len(), INVENTORY_FIRMWARE_MAX);
    for (i, f) in summary.firmware.iter().enumerate() {
        assert_eq!(*f, fw(&format!("FW_{i:02}"), &format!("1.{i:02}")));
    }
    assert_eq!(
        summary.manager_firmware.len(),
        INVENTORY_MANAGER_FIRMWARE_MAX
    );
    assert_eq!(summary.manager_firmware[3], fw("BMC_3", "m.BMC_3"));
}

const BAD_MEMBERS: [&str; 7] = [
    "/redfish/v1/Systems/x",
    "/redfish/v1/UpdateService/FirmwareInventory/../../AccountService",
    "/redfish/v1/UpdateService/FirmwareInventory/BMC?$expand=*",
    "/redfish/v1/UpdateService/FirmwareInventory/BMC#frag",
    "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware/Settings",
    "/redfish/v1/UpdateService/FirmwareInventory/%2E%2E",
    "https://other/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware",
];

/// DENY: a member `@odata.id` outside the collection's one-segment rule (another collection, `..`, a query, a
/// fragment, an extra `/`, an escaped `..`, an absolute URL) is not requested (the mock sees no such request) and is
/// counted as refused; the client refuses each such path at construction and through its text entry point. The
/// conformant member next to them is still read (ALLOW half).
#[test]
fn deny_member_outside_the_collection_is_not_requested() {
    let mut members: Vec<String> = BAD_MEMBERS
        .iter()
        .map(|p| format!(r#"{{"@odata.id":"{p}"}}"#))
        .collect();
    members.push(format!(r#"{{"@odata.id":"{FW_PREFIX}BMC_Firmware"}}"#));
    let fw_doc = format!(r#"{{"Members":[{}]}}"#, members.join(","));
    let mgr_doc = r#"{"Members":[{"@odata.id":"/redfish/v1/Managers/../AccountService/Accounts"},{"@odata.id":"/redfish/v1/Managers/Bluefield_BMC"}]}"#;
    // the mock would answer 200 to anything, so a refused member would succeed if it were ever sent
    let mock = Mock::start(move |p| match p {
        "/redfish/v1/UpdateService/FirmwareInventory" => Reply::Json(fw_doc.clone()),
        "/redfish/v1/Managers" => Reply::Json(mgr_doc.to_owned()),
        "/redfish/v1/"
        | "/redfish/v1/Systems/Bluefield"
        | "/redfish/v1/Chassis"
        | "/redfish/v1/TaskService/Tasks" => healthy_route(p),
        _ => Reply::Json(r#"{"Version":"x","FirmwareVersion":"x"}"#.to_owned()),
    });
    let client = mock.client(mock.spki_pin());
    let out = poll(&client);
    assert!(out.complete(), "{:?}", out.stopped);
    let f = out.inventory.firmware.unwrap();
    assert_eq!((f.entries.len(), f.refused, f.fetched), (1, 7, 1));
    assert_eq!(out.inventory.managers.unwrap().refused, 1);
    let seen: Vec<String> = mock.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(
        seen,
        [
            "/redfish/v1/",
            "/redfish/v1/Systems/Bluefield",
            "/redfish/v1/Managers",
            "/redfish/v1/Managers/Bluefield_BMC",
            "/redfish/v1/Chassis",
            "/redfish/v1/UpdateService/FirmwareInventory",
            "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware",
            "/redfish/v1/TaskService/Tasks",
        ]
    );
    let before = seen.len();
    for bad in BAD_MEMBERS {
        assert_eq!(
            MemberPath::new(Collection::FirmwareInventory, bad),
            Err(FetchError::Refused(Refusal::Path)),
            "{bad}"
        );
        assert_eq!(
            client.request("GET", bad).unwrap_err(),
            FetchError::Refused(Refusal::Path),
            "{bad}"
        );
    }
    assert_eq!(mock.seen().len(), before, "nothing more was sent");
}

/// DENY: a non-2xx on a member stops the poll as a document's does: recorded by status code only, nothing later
/// requested, the echoed password never surfaces.
#[test]
fn deny_member_non_2xx_stops_the_poll() {
    let echo = format!(r#"{{"error":{{"message":"rejected credential reader:{FAKE_PASSWORD}"}}}}"#);
    let mock = Mock::start(move |p| match p {
        "/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware" => {
            Reply::Status(403, echo.clone())
        }
        _ => healthy_route(p),
    });
    let mut adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    let stop = adapter.inventory().unwrap_err();
    assert_eq!(stop.document, Document::FirmwareInventory);
    assert!(stop.member);
    assert_eq!(stop.error, FetchError::Status(403));
    let seen: Vec<String> = mock.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(
        seen.last().map(String::as_str),
        Some("/redfish/v1/UpdateService/FirmwareInventory/BMC_Firmware")
    );
    assert_eq!(seen.len(), 7);
    let report = adapter.report();
    assert_eq!(
        report.latest,
        Observation::Unavailable {
            reason: "firmware_inventory member: http_status: 403".to_owned()
        }
    );
    let body = String::from_utf8(report.encode().unwrap()).unwrap();
    assert!(!body.contains(FAKE_PASSWORD), "{body}");
    assert!(
        report.inventory.is_none(),
        "a stopped poll leaves no partial inventory"
    );
}
