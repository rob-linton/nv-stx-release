//! S4.28 R2 deny and allow tests of the hosted NVI-11 Redfish adapter (operator q147 option A), all off-line against
//! the in-test TLS mock (`common`): never the real BMC. The host end is a real `nvpv/1` `HostSession`, the agent's end
//! of the channel; the agent itself never links this crate, so its half (the report kept and shown in node
//! `/capabilities`) is tested in nv-stx-agent with the same report body. SEAM-12 INV-NET-28 (E-16), SEAM-16
//! INV-EXT-80, SEAM-26 INV-NVP-34 and INV-NVP-35.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::{BASIC, FAKE_PASSWORD, Mock, Reply, healthy_route};
use nv_stx_extension_api::provider_channel::host::{
    DispatchIds, FamilyRef, HostSession, Incoming, ProviderExpectation, ReconcileRef, Timeouts,
};
use nv_stx_net::egress::{
    self, Destination, EgressOwner, EgressPurpose, ProductionPolicy, RedirectPolicy, Resolve,
    Target,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_nvi_11_redfish::INTEGRATION;
use nv_stx_nvi_11_redfish::client::{Document, FetchError, Refusal, bmc_grant};
use nv_stx_nvi_11_redfish::config::{
    BaseUrl, CREDENTIAL_FILE_DEFAULT, ENV_BASE_URL, ENV_CREDENTIAL_FILE, ENV_TLS_PIN,
};
use nv_stx_nvi_11_redfish::provider::{
    ENV_HOST_UID, ENV_RELEASE_DIGEST, FAMILY, ProviderConfig, ReportOutcome, handle, poll_once,
    serve_listener,
};
use nv_stx_nvi_11_redfish::status::RedfishAdapter;
use nv_stx_platform::status::{
    FirmwareVersion, METHOD_INTEGRATION_STATUS, Observation, ObservationReport,
};
use nv_stx_provider_sdk::nvpv::Requester;

const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PIN: &str = "spki-sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| m.get(k).cloned()
}

fn base_env() -> Vec<(&'static str, &'static str)> {
    vec![
        (ENV_RELEASE_DIGEST, DIGEST_HEX),
        (ENV_HOST_UID, "1001"),
        (ENV_BASE_URL, "https://192.0.2.10"),
        (ENV_TLS_PIN, PIN),
    ]
}

static SEQ: AtomicU32 = AtomicU32::new(0);

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "nvi11-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn own_uid() -> u32 {
    let d = tmp("uid");
    let uid = std::fs::metadata(&d).unwrap().uid();
    let _ = std::fs::remove_dir_all(&d);
    uid
}

/// A `sysusers.d` line's fields: split on whitespace, a double-quoted field kept whole without its quotes.
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        if let Some(q) = rest.strip_prefix('"') {
            let end = q
                .find('"')
                .expect("harness: an unterminated quote (NO DATA)");
            out.push(q[..end].to_owned());
            rest = q[end + 1..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            out.push(rest[..end].to_owned());
            rest = rest[end..].trim_start();
        }
    }
    out
}

/// A resolver that must never be asked: the E-16 grant is a literal address.
struct NeverResolve;

impl Resolve for NeverResolve {
    fn resolve(&self, name: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        panic!("the E-16 grant never resolves a name ({name})")
    }
}

// ------------------------------------------------------------------------------------------------- DENY

/// DENY (SEAM-12 INV-NET-28, E-16): the adapter dials no host but its configured BMC. Its one grant names exactly the
/// configured address on 443 (owner `nvi-11-bmc`, purpose E-16, plane Platform, redirects Deny); `connect` refuses
/// another address, another port or a name under it before any socket; and the client built exactly as the process
/// builds it (the production policy) refuses even its own configured address when that is loopback, so nothing reaches
/// the in-test BMC.
#[test]
fn deny_the_adapter_dials_nothing_but_its_one_configured_bmc() {
    let base = BaseUrl::parse("https://192.0.2.10").unwrap();
    let g = bmc_grant(base);
    assert_eq!(
        g.destination,
        Destination::Addr("192.0.2.10:443".parse().unwrap())
    );
    assert_eq!(g.owner, EgressOwner::Provider("nvi-11-bmc"));
    assert_eq!(g.purpose, EgressPurpose::E16);
    assert_eq!(g.purpose.as_str(), "E-16");
    assert_eq!(g.plane, NetworkPlane::Platform);
    assert_eq!(g.redirects, RedirectPolicy::Deny);
    assert_eq!(g.budget.max_connections, 1);
    assert!(g.expires_at.is_none());
    for other in [
        Target::Addr("192.0.2.11:443".parse().unwrap()),
        Target::Addr("192.0.2.10:8443".parse().unwrap()),
        Target::Addr("[2001:db8::1]:443".parse().unwrap()),
        Target::Host {
            name: "bmc.example".to_owned(),
            port: 443,
        },
    ] {
        assert!(
            matches!(
                egress::connect(&g, &other, &ProductionPolicy, &NeverResolve, 0),
                Err(NetError::EgressDenied { .. })
            ),
            "{other:?}"
        );
    }
    // the production client to a loopback BMC: refused by the policy, nothing sent
    let mock = Mock::start(healthy_route);
    let client = mock.production_client(mock.spki_pin());
    assert_eq!(
        client.egress_grant().destination,
        Destination::Addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            mock.addr.port()
        ))
    );
    let got = client.get(
        Document::ServiceRoot,
        Instant::now() + Duration::from_secs(5),
    );
    assert_eq!(got, Err(FetchError::Refused(Refusal::Egress)));
    assert_eq!(
        FetchError::Refused(Refusal::Egress).to_string(),
        "refused: egress"
    );
    assert!(mock.seen().is_empty(), "nothing reached the BMC");
}

/// DENY (INV-NVP-35): every DISPATCH, whatever its family, method or body, is refused; nothing reaches the BMC.
#[test]
fn deny_every_dispatch_is_refused() {
    for (family, method) in [(0, 0), (0, 1), (0, 2), (0, 3), (1, 1), (0, u16::MAX)] {
        assert_eq!(
            handle(family, method, b"{\"op\":\"ComputerSystem.Reset\"}"),
            Err("ERR_UNSUPPORTED")
        );
    }
}

/// The environment: refusals name the variable and never echo a value; the hosted defaults; the `HELLO` lists exactly
/// the observe-only family.
#[test]
fn the_environment_gives_the_hosted_configuration() {
    let cfg = ProviderConfig::from_env(env(&base_env())).unwrap();
    assert_eq!(cfg.host_uid, 1001);
    assert_eq!(
        cfg.redfish.credential_file,
        Path::new(CREDENTIAL_FILE_DEFAULT)
    );
    assert_eq!(
        CREDENTIAL_FILE_DEFAULT,
        "/etc/nv-stx/providers/nvi-11-bmc/bmc-credential"
    );
    assert_eq!(cfg.redfish.base.port, 443);
    assert_eq!(
        cfg.hello().families,
        [("nv-stx.telemetry.v1".to_owned(), 1, 0)]
    );
    assert_eq!(FAMILY, ("nv-stx.telemetry.v1", 1, 0));
    let refused =
        |pairs: &[(&str, &str)]| ProviderConfig::from_env(env(pairs)).expect_err("must be refused");
    let zero = "0".repeat(64);
    let upper = DIGEST_HEX.to_uppercase();
    for (var, bad) in [
        (ENV_RELEASE_DIGEST, "zz"),
        (ENV_RELEASE_DIGEST, upper.as_str()),
        (ENV_RELEASE_DIGEST, zero.as_str()),
        (ENV_HOST_UID, "-1"),
        (ENV_HOST_UID, "4294967296"),
        (ENV_BASE_URL, "https://192.0.2.10:8443"),
        (ENV_BASE_URL, "http://192.0.2.10"),
        (ENV_BASE_URL, "https://bmc.example"),
        (ENV_CREDENTIAL_FILE, "bmc-credential"),
    ] {
        let mut p: Vec<(&str, &str)> = base_env();
        p.retain(|(k, _)| *k != var);
        p.push((var, bad));
        let e = refused(&p);
        assert_eq!(e.variable, var, "{bad}");
        assert!(!e.to_string().contains(bad), "{e}");
    }
    let mut p = base_env();
    p.retain(|(k, _)| *k != ENV_HOST_UID);
    assert_eq!(refused(&p).variable, ENV_HOST_UID);
}

/// DENY (SEAM-19 §3.2/§3.4, SEAM-26 INV-NVP-34): the release brings only the adapter's own account, joining no group,
/// and no `tmpfiles.d` fragment: no product path applies one, so the credential's directory
/// (`/etc/nv-stx/providers/<instance>/`, the parent of the default reference) is made by `nv-stx-helper` at
/// InstallRelease for that account (S4.28 R2b, XO q134; the helper's `ct_dep_40_s428_*credential_directory*` tests).
/// The oracle is independent of the fragment: the §3.2 account rule (`nvstx-` + the instance without its dashes).
#[test]
fn deny_the_release_brings_only_the_adapter_account_and_no_tmpfiles_fragment() {
    let account = format!("nvstx-{}", INTEGRATION.replace('-', ""));
    assert_eq!(account, "nvstx-nvi11bmc");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/providers/nvi-11-bmc");
    let lines = |rel: &str| -> Vec<Vec<String>> {
        std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("harness: {rel}: {e} (NO DATA)"))
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(fields)
            .collect()
    };
    assert!(
        !root.join("tmpfiles.d").exists(),
        "the release ships no tmpfiles.d fragment: the helper makes the credential's directory"
    );
    assert_eq!(
        Path::new(CREDENTIAL_FILE_DEFAULT).parent(),
        Some(Path::new(&format!("/etc/nv-stx/providers/{INTEGRATION}")))
    );
    let sysusers = lines("sysusers.d/nv-stx-provider.conf");
    assert_eq!(
        sysusers.len(),
        1,
        "one account, joining no group: {sysusers:?}"
    );
    assert_eq!(sysusers[0][0], "u");
    assert_eq!(sysusers[0][1], account);
    assert!(sysusers.iter().all(|l| l[0] != "m"), "{sysusers:?}");
}

// ------------------------------------------------------------------------------------------------- ALLOW

/// ALLOW end to end (with its DENY halves): the TLS mock BMC, the adapter's session on a temporary Unix socket, and a
/// real host (`HostSession`) that admits exactly `nv-stx.telemetry.v1` from the agent's account and receives the
/// adapter's `integration_status` reports. The first report carries the inventory summary (model, power state,
/// firmware names and versions, the BMC's firmware) and no serial, UUID or MAC. A DISPATCH on the live session is
/// refused. Then the BMC answers 401 with the rejected password echoed in its body: the next report the host receives
/// is `unavailable` by status code only, and no byte of the echo, the password or the authorization header is in it.
#[test]
fn allow_the_hosted_adapter_reports_its_inventory_and_never_a_bmc_error_body() {
    let uid = own_uid();
    let uid_text = uid.to_string();
    let mut p: Vec<(&str, &str)> = base_env();
    p.retain(|(k, _)| *k != ENV_HOST_UID);
    p.push((ENV_HOST_UID, &uid_text));
    let cfg = ProviderConfig::from_env(env(&p)).unwrap();
    let dir = tmp("e2e");
    let path = dir.join("nvpv.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let requester = Requester::new();
    let serve_stop = Arc::new(AtomicBool::new(false));
    let serve = {
        let (cfg, requester, stop) = (cfg.clone(), requester.clone(), Arc::clone(&serve_stop));
        std::thread::spawn(move || serve_listener(&listener, &cfg, &stop, &requester))
    };
    let expect = ProviderExpectation {
        admitted_digest: cfg.release_digest,
        families: vec![FamilyRef {
            id: "nv-stx.telemetry.v1".to_owned(),
            major: 1,
        }],
        peer_uid: Some(uid),
    };
    let mut host = HostSession::handshake_exclusive_dialled(
        HostSession::dial(&path).unwrap(),
        &expect,
        Timeouts::default(),
    )
    .expect("the HELLO lists exactly nv-stx.telemetry.v1");
    let family = host.family_index("nv-stx.telemetry.v1", 1).unwrap();
    let ids = DispatchIds::new(ReconcileRef::Operation { operation_id: 11 }, [0; 32]).unwrap();
    let reply = host
        .dispatch(family, 1, b"{}", Duration::from_secs(5), &ids)
        .unwrap();
    assert_eq!(reply.status, "ERR_UNSUPPORTED");

    // the BMC: healthy, then (after the first poll) a 401 that echoes the rejected password
    let failing = Arc::new(AtomicBool::new(false));
    let echo = format!(
        r#"{{"error":{{"code":"Base.1.13.0.InsufficientPrivilege","message":"rejected credential reader:{FAKE_PASSWORD}"}}}}"#
    );
    let mock = {
        let failing = Arc::clone(&failing);
        Mock::start(move |path| {
            if failing.load(Ordering::SeqCst) && path == "/redfish/v1/Systems/Bluefield" {
                Reply::Status(401, echo.clone())
            } else {
                healthy_route(path)
            }
        })
    };
    let adapter = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    let mut adapter = Some(adapter);
    let mut bodies = Vec::new();
    for round in 0..2 {
        if round == 1 {
            failing.store(true, Ordering::SeqCst);
        }
        let poller = {
            let (mut a, requester) = (adapter.take().unwrap(), requester.clone());
            std::thread::spawn(move || {
                let out = poll_once(&mut a, &requester);
                (a, out)
            })
        };
        let req = match host
            .next_request(
                Duration::from_secs(20),
                Duration::from_secs(5),
                &[(family, METHOD_INTEGRATION_STATUS)],
            )
            .unwrap()
        {
            Incoming::Request(r) => r,
            other => panic!("round {round}: {other:?}"),
        };
        assert_eq!(req.method, METHOD_INTEGRATION_STATUS);
        bodies.push(req.body.clone());
        host.respond(req, Ok(Vec::new())).unwrap();
        let (a, out) = poller.join().unwrap();
        adapter = Some(a);
        assert_eq!(out, ReportOutcome::Delivered, "round {round}");
    }
    // ALLOW: the inventory summary reached the host
    let r0 = ObservationReport::decode(&bodies[0]).unwrap();
    assert_eq!(r0.integration, "nvi-11-bmc");
    assert_eq!((r0.reads_ok, r0.reads_failed), (1, 0));
    assert!(matches!(r0.latest, Observation::Observed { .. }), "{r0:?}");
    let inv = r0.inventory.clone().expect("the inventory summary");
    assert_eq!(inv.system_model.as_deref(), Some("BlueField-3 DPU"));
    assert_eq!(inv.power_state.as_deref(), Some("On"));
    let fw = |n: &str, v: &str| FirmwareVersion {
        name: n.to_owned(),
        version: Some(v.to_owned()),
    };
    assert_eq!(
        inv.firmware,
        [
            fw("BMC_Firmware", "BF-24.04-5"),
            fw("Bluefield_FW_ERoT", "00.02.0182.0000_n02")
        ]
    );
    assert_eq!(inv.manager_firmware, [fw("Bluefield_BMC", "BF-24.04-5")]);
    // DENY: the 401's body never reached the host
    let r1 = ObservationReport::decode(&bodies[1]).unwrap();
    assert_eq!((r1.reads_ok, r1.reads_failed), (1, 1));
    assert_eq!(
        r1.latest,
        Observation::Unavailable {
            reason: "system: http_status: 401".to_owned()
        }
    );
    assert_eq!(r1.inventory, r0.inventory, "the last complete inventory");
    for (round, body) in bodies.iter().enumerate() {
        let text = String::from_utf8(body.clone()).unwrap();
        for never in [
            FAKE_PASSWORD,
            "hunter2",
            "InsufficientPrivilege",
            "rejected credential",
            &BASIC[6..],
            "SN-FAKE-0001",
            "3d65e173",
            "0f1e2d3c",
            "a0:88:c2",
            "a088c2010203",
        ] {
            assert!(!text.contains(never), "round {round}: {never}: {text}");
        }
    }
    host.shutdown(Duration::from_secs(5)).unwrap();
    serve_stop.store(true, Ordering::SeqCst);
    let _ = UnixStream::connect(&path);
    assert_eq!(serve.join().unwrap(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With no session a report is not delivered and nothing is queued; the poll itself still happens.
#[test]
fn without_a_session_a_report_is_dropped() {
    let mock = Mock::start(healthy_route);
    let mut a = RedfishAdapter::new(mock.client(mock.spki_pin()), Duration::from_secs(60));
    let out = poll_once(&mut a, &Requester::new());
    assert!(
        matches!(out, ReportOutcome::NotDelivered(ref w) if w.contains("NoSession")),
        "{out:?}"
    );
    assert_eq!(a.report().reads_ok, 1);
    // the six documents plus the conformant mock's member documents (S4.28 R2b, review M1)
    assert_eq!(
        mock.seen().len(),
        Document::ALL.len() + common::HEALTHY_MEMBER_READS
    );
}
