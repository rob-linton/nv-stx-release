//! PD/TiKV harness-health probe (method §4 "Harness health", F16): PD `/pd/api/v1/health` healthy and the TiKV store
//! `Up` with at least one region leader. Loopback HTTP/1.0 only; any transport error is "unhealthy", never healthy.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Body of `GET path` from `127.0.0.1:port`, or `None` on any transport or HTTP failure.
pub(crate) fn http_get(port: u16, path: &str) -> Option<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(
        format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .ok()?;
    let mut buf = Vec::new();
    s.take(4 << 20).read_to_end(&mut buf).ok()?;
    http_body(&buf)
}

/// The body of a whole HTTP/1.x response when its status is 200, else `None` (also the TLS probe's parser).
pub(crate) fn http_body(response: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(response).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    status.split_whitespace().nth(1).filter(|c| *c == "200")?;
    Some(body.to_string())
}

/// Healthy only when every PD member reports `health: true` (and there is at least one) and every TiKV store is
/// `Up` with `leader_count >= 1` (and there is at least one). An empty or unparsable body is unhealthy.
pub(crate) fn evaluate(health_body: Option<&str>, stores_body: Option<&str>) -> Result<(), String> {
    let h: serde_json::Value = serde_json::from_str(health_body.ok_or("PD health unreachable")?)
        .map_err(|e| format!("PD health not JSON: {e}"))?;
    let members = h.as_array().ok_or("PD health is not an array")?;
    if members.is_empty() || !members.iter().all(|m| m["health"].as_bool() == Some(true)) {
        return Err("PD member not healthy".into());
    }
    let s: serde_json::Value = serde_json::from_str(stores_body.ok_or("PD stores unreachable")?)
        .map_err(|e| format!("PD stores not JSON: {e}"))?;
    let stores = s["stores"].as_array().ok_or("no stores array")?;
    if stores.is_empty() {
        return Err("no TiKV store registered".into());
    }
    for st in stores {
        let state = st["store"]["state_name"].as_str().unwrap_or("?");
        let leaders = st["status"]["leader_count"].as_u64().unwrap_or(0);
        if state != "Up" || leaders == 0 {
            return Err(format!("store state {state}, {leaders} leaders"));
        }
    }
    Ok(())
}

pub(crate) fn probe(pd_port: u16) -> Result<(), String> {
    probe_with(|p| http_get(pd_port, p))
}

/// [`probe`] over any transport: `get(path)` returns the body of a 200 or `None` (the TLS cluster passes an HTTPS
/// getter with a `meta` client certificate).
pub(crate) fn probe_with(get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
    let h = get("/pd/api/v1/health");
    let s = get("/pd/api/v1/stores");
    evaluate(h.as_deref(), s.as_deref())
}

pub(crate) fn pd_healthy(pd_port: u16) -> bool {
    pd_healthy_with(|p| http_get(pd_port, p))
}

pub(crate) fn pd_healthy_with(get: impl Fn(&str) -> Option<String>) -> bool {
    let h = get("/pd/api/v1/health");
    serde_json::from_str::<serde_json::Value>(h.as_deref().unwrap_or(""))
        .ok()
        .and_then(|v| {
            v.as_array()
                .map(|a| !a.is_empty() && a.iter().all(|m| m["health"].as_bool() == Some(true)))
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const H_OK: &str =
        r#"[{"name":"pd-m0","member_id":1,"client_urls":["http://127.0.0.1:2379"],"health":true}]"#;
    const S_OK: &str = r#"{"count":1,"stores":[{"store":{"id":1,"state_name":"Up"},"status":{"leader_count":5}}]}"#;

    #[test]
    fn healthy_cluster_passes() {
        assert_eq!(evaluate(Some(H_OK), Some(S_OK)), Ok(()));
    }

    #[test]
    fn every_unhealthy_shape_fails() {
        assert!(evaluate(None, Some(S_OK)).is_err());
        assert!(evaluate(Some(H_OK), None).is_err());
        assert!(evaluate(Some("[]"), Some(S_OK)).is_err());
        assert!(evaluate(Some(&H_OK.replace("true", "false")), Some(S_OK)).is_err());
        assert!(evaluate(Some(H_OK), Some(r#"{"count":0,"stores":[]}"#)).is_err());
        assert!(evaluate(Some(H_OK), Some(&S_OK.replace("Up", "Offline"))).is_err());
        assert!(
            evaluate(
                Some(H_OK),
                Some(&S_OK.replace("\"leader_count\":5", "\"leader_count\":0"))
            )
            .is_err()
        );
        assert!(evaluate(Some("<html>"), Some(S_OK)).is_err());
    }

    #[test]
    fn http_body_needs_a_whole_200_response() {
        assert_eq!(
            http_body(b"HTTP/1.1 200 OK\r\nx: y\r\n\r\nbody").as_deref(),
            Some("body")
        );
        assert!(http_body(b"HTTP/1.1 404 Not Found\r\n\r\nbody").is_none());
        assert!(http_body(b"HTTP/1.1 200 OK\r\n").is_none(), "no header end");
        assert!(http_body(&[0xff, 0xfe]).is_none());
    }

    #[test]
    fn nothing_listening_is_unhealthy() {
        // port 9 (discard) is not served on loopback in the test environment; a connect failure must read unhealthy
        assert!(probe(9).is_err());
        assert!(!pd_healthy(9));
    }
}
