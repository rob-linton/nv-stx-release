//! S4.21 (XO decision (b)): CP-020's fast-listener address, from node configuration to the process's parser.
//!
//! The writer is nv-stx-config's `NodeBootstrap::cp020_fast_dropin`, given the port of SEAM-12 §3.3's row 0x0013
//! `lb.telemetry.wt` from nv-stx-net's generated registry; the reader is the process's own `fast::listen_addr`.
//! - ALLOW: the drop-in written from a `node.toml` holds the node's Management-plane address (its first
//!   `[management] bind`) and the row's port, 7446 (SEAM-12 §3.3 says `7446/udp`; CT-NET-05 holds the generated row to
//!   that document), and the process reads exactly that address back. A bare address takes the row's port.
//! - DENY: a wildcard address or port 0 is refused by the reader, whatever writes the variable, and a wildcard never
//!   reaches the writer (`node.toml` refuses it).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::net::SocketAddr;

use nv_stx_config::bootstrap::{CP020_FAST_ADDR_ENV, NodeBootstrap};
use nv_stx_cp_020_rack_telemetry::fast::{self, AddrError};

const NODE: &str = r#"
schema = "nv-stx.node-bootstrap.v1"
instance_id = "bf-1"
[management]
bind = ["10.9.1.2:7443"]
interface = "oob_net0"
"#;

/// The value of the one `Environment=<name>=<value>` line of a drop-in.
fn env_value<'a>(dropin: &'a str, name: &str) -> &'a str {
    let lines: Vec<&str> = dropin
        .lines()
        .filter_map(|l| l.strip_prefix("Environment="))
        .filter_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
        .collect();
    assert_eq!(lines.len(), 1, "one {name} line in {dropin:?}");
    lines[0]
}

#[test]
fn the_written_env_is_the_management_address_and_the_rows_port_and_the_process_reads_it() {
    // the registry row CP-020 binds, and its port as SEAM-12 §3.3 states it
    assert_eq!(fast::ENV_FAST_ADDR, CP020_FAST_ADDR_ENV);
    let row = nv_stx_net::registry::listener_by_name(fast::LISTENER_NAME).expect("row 0x0013");
    assert_eq!(row.id, nv_stx_net::registry::ListenerId(0x0013));
    assert_eq!(row.plane, nv_stx_net::plane::NetworkPlane::Management);
    let port = fast::default_port().expect("the row's port");
    assert_eq!(port, 7446);
    // ALLOW: from the node's configuration, through the drop-in, to the process
    let node = NodeBootstrap::parse(NODE).unwrap();
    let dropin = node.cp020_fast_dropin(port).expect("a drop-in");
    assert!(dropin.starts_with("[Service]\n"), "{dropin}");
    let value = env_value(&dropin, CP020_FAST_ADDR_ENV);
    assert_eq!(value, "10.9.1.2:7446");
    assert_eq!(
        fast::listen_addr(value),
        Ok("10.9.1.2:7446".parse::<SocketAddr>().unwrap())
    );
    // the agent's own port is not the fast listener's
    assert_ne!(
        fast::listen_addr(value).unwrap().port(),
        node.management.bind[0].port()
    );
    // a bare address takes the row's port; an explicit port is kept
    assert_eq!(
        fast::listen_addr("10.9.1.2"),
        Ok("10.9.1.2:7446".parse().unwrap())
    );
    assert_eq!(
        fast::listen_addr("fd00::2"),
        Ok("[fd00::2]:7446".parse().unwrap())
    );
    assert_eq!(
        fast::listen_addr("127.0.0.1:17446"),
        Ok("127.0.0.1:17446".parse().unwrap())
    );
}

#[test]
fn a_wildcard_or_port_zero_is_refused_and_never_written() {
    for wild in ["0.0.0.0", "0.0.0.0:7446", "::", "[::]:7446"] {
        assert_eq!(fast::listen_addr(wild), Err(AddrError::Wildcard), "{wild}");
    }
    assert_eq!(fast::listen_addr("10.9.1.2:0"), Err(AddrError::PortZero));
    for bad in [
        "",
        "10.9.1.2:",
        "host.example:7446",
        "10.9.1.2:7446 ",
        "[::1]",
    ] {
        assert_eq!(
            fast::listen_addr(bad),
            Err(AddrError::Unparsable),
            "{bad:?}"
        );
    }
    // the refusal names the rule, never the value
    assert!(!AddrError::Wildcard.to_string().contains("0.0.0.0"));
    // the writer: a wildcard bind never parses, and port 0 writes nothing
    assert!(NodeBootstrap::parse(&NODE.replace("10.9.1.2:7443", "0.0.0.0:7443")).is_err());
    let node = NodeBootstrap::parse(NODE).unwrap();
    assert_eq!(node.cp020_fast_dropin(0), None);
}
