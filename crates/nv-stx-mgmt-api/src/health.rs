//! `GET /v1/health` (SEAM-17 §3.11): the serving host's liveness, and the one request a client sends for it.
//!
//! The route needs a session, like every discovery and health route (OD-MGT-27 (b), closed at Gate A): any session
//! valid for the listener's authority gets `{"status":"pass"|"fail"}`, and a request without one gets the §3.8 401
//! with no verdict (CT-MGT-70). Component detail needs the read permission for it and is not served yet.

use serde::{Deserialize, Serialize};

/// The route.
pub const HEALTH_PATH: &str = "/v1/health";

/// The verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthStatus {
    /// The serving host answers.
    Pass,
    /// The serving host answers but is not healthy.
    Fail,
}

/// The `200` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthView {
    /// The verdict.
    pub status: HealthStatus,
}

/// Why a request was not built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// The token is empty or holds a byte outside visible ASCII (`0x21..=0x7E`), so it could end the header.
    Token,
    /// The host header holds a byte outside visible ASCII.
    Host,
    /// The upload ID is not the canonical `pu_…` text of a SEAM-02 `PackageUploadId`.
    UploadId,
    /// The `Idempotency-Key` is not 16-128 bytes of `[A-Za-z0-9._~-]` (SEAM-20 §3.14).
    IdempotencyKey,
}

/// The HTTP/1.1 `GET` a management client sends for `path` (one definition for `nv-stxctl` and the agent's tests):
/// `Authorization: Bearer <token>` when a session token is given, nothing otherwise.
///
/// # Errors
/// [`RequestError`] for a token or host that could inject a header.
pub fn get_request(
    path: &str,
    host_header: &str,
    bearer: Option<&str>,
    user_agent: &str,
) -> Result<String, RequestError> {
    request_head("GET", path, host_header, bearer, user_agent, &[])
}

/// One request head: the request line, `Host`, `Accept`, `Authorization` when a token is given, `User-Agent`, the
/// `extra` header lines in order, `Connection: close` and the blank line. A body is the caller's, after the head.
pub(crate) fn request_head(
    method: &str,
    path: &str,
    host_header: &str,
    bearer: Option<&str>,
    user_agent: &str,
    extra: &[(&str, &str)],
) -> Result<String, RequestError> {
    let visible = |s: &str| !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if !visible(host_header) {
        return Err(RequestError::Host);
    }
    let auth = match bearer {
        Some(t) if visible(t) => format!("Authorization: Bearer {t}\r\n"),
        Some(_) => return Err(RequestError::Token),
        None => String::new(),
    };
    let extra: String = extra
        .iter()
        .map(|(name, value)| format!("{name}: {value}\r\n"))
        .collect();
    Ok(format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\n{auth}User-Agent: {user_agent}\r\n\
         {extra}Connection: close\r\n\r\n"
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test module; SEAM-01 §3.11
    use super::*;

    #[test]
    fn the_body_and_the_request() {
        let v: HealthView = serde_json::from_str(r#"{"status":"pass"}"#).unwrap();
        assert_eq!(v.status, HealthStatus::Pass);
        assert!(serde_json::from_str::<HealthView>(r#"{"status":"ok"}"#).is_err());
        let r = get_request(HEALTH_PATH, "node:7443", Some("nvx1a_abc"), "t/1").unwrap();
        assert!(r.starts_with("GET /v1/health HTTP/1.1\r\n"));
        assert!(r.contains("\r\nAuthorization: Bearer nvx1a_abc\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
        assert!(
            !get_request(HEALTH_PATH, "node", None, "t/1")
                .unwrap()
                .contains("Authorization")
        );
        for bad in ["", "a b", "a\r\nX-Injected: 1", "tok\n"] {
            assert_eq!(
                get_request(HEALTH_PATH, "node", Some(bad), "t/1"),
                Err(RequestError::Token),
                "{bad:?}"
            );
        }
        assert_eq!(
            get_request(HEALTH_PATH, "no de", None, "t/1"),
            Err(RequestError::Host)
        );
    }
}
