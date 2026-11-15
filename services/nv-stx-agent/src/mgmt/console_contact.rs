//! The card's one outbound console call of slice 2a: the SEAM-23 §3.4.2 device-authorization create (WP-D0-09 slice
//! 2a; MASTER_PLAN §9.4.19 task 1).
//!
//! SEAM-12 E-01 is widened to this pre-authentication call on `console.api` (owner ruling G4 of 7 November 2026), on
//! these conditions, all enforced here:
//! - **Exact allowlist** by method and path ([`check_route`]): `POST /v1/system/device-authorizations` and `POST
//!   /v1/system/device-authorizations/{dz}/redeem` ([`redeem`], slice 3b). Anything else is refused
//!   before a socket is opened.
//! - **TLS** ([`nv_stx_identity::tls::console::console_client_config`]): TLS 1.3 only, no 0-RTT, no resumption, the SNI
//!   and the leaf's SAN are the pinned `console_identity`, the pinned anchor must be in the presented chain, the SPKI
//!   pin is checked when present, and no system root is ever consulted.
//! - **HTTP**: one HTTP/1.1 request with `Connection: close`; no redirect is followed (a `3xx` is a refusal), no
//!   `HTTP(S)_PROXY` variable is read (the agent never reads the environment for a dial), chunked responses are
//!   refused, the response is capped at [`MAX_RESPONSE`] in a [`Zeroizing`] buffer, connect and the whole exchange have
//!   deadlines, and nothing is retried (SEAM-20 §3.10: the operator retries the register with the same key).
//! - **Secrets**: the response body is never logged and never put on an argv; the `device_code` goes from the buffer
//!   straight into a [`DeviceCode`] (zeroized, `Debug` redacted).
//!
//! Refusals (owner ruling G3): a TLS anchor, SPKI or chain failure is `ID_CERT_CHAIN_INVALID`, an expired leaf
//! `ID_CERT_EXPIRED`, a leaf not yet valid at the card's clock `ID_TIME_UNTRUSTED` (CT-CON-42), a SAN or 201 identity mismatch `CON_WRONG_CONSOLE`, a 201 whose `binding_generation` is not the
//! card's g `CON_OWNER_CONFLICT`, a `verification_uri` off `console_url`'s https origin `CON_WRONG_CONSOLE`. A console
//! problem passes through only for the [`PASSTHROUGH`] codes; anything else is `ERR_DEPENDENCY_UNAVAILABLE`.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_console_proto::binding::{ClaimCause, ConsoleRole};
use nv_stx_errors::{ErrorCode, con, err, id};
use nv_stx_identity::cert::{CREDENTIAL_SIG_ALG, CertificateDer, check_mgmt_credential};
use nv_stx_identity::keystore::Zeroizing;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::tls::console::{ConsolePin, console_client_config};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{ConsoleId, DeviceAuthorizationId, EnrollmentClaimId, NodeId, RequestId};
use rustls::pki_types::ServerName;
use rustls::{CertificateError, Error as TlsError};
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// The device-authorization create route (SEAM-23 §3.4.2).
pub(crate) const CREATE_PATH: &str = "/v1/system/device-authorizations";
/// The request schema of the create body.
pub(crate) const CREATE_SCHEMA: &str = "nv-stx.device-authorization-request.v1";
/// The largest response read (bytes, head and body).
pub(crate) const MAX_RESPONSE: usize = 16 * 1024;
/// The connect deadline.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The whole exchange's deadline (connect, handshake, request and response).
pub(crate) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);

/// The console problems a register passes through (owner ruling G3); every other one is `ERR_DEPENDENCY_UNAVAILABLE`.
pub(crate) const PASSTHROUGH: [ErrorCode; 6] = [
    con::CON_FINGERPRINT_MISMATCH,
    con::CON_WRONG_CONSOLE,
    con::CON_OWNER_CONFLICT,
    con::CON_ENROLLMENT_BUDGET_EXHAUSTED,
    con::CON_SCHEMA_UNSUPPORTED,
    id::ID_KEY_POSSESSION_FAILED,
];

const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The console's device polling credential: 32 bytes, zeroized on drop, never displayed (SEAM-23 INV-CON-05).
pub(crate) struct DeviceCode(Zeroizing<[u8; 32]>);

impl DeviceCode {
    /// The raw bytes (sealed at once, R-S1).
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for DeviceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-18 INV-TEL-07: the device polling credential has no telemetry form
        f.write_str("DeviceCode(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for DeviceCode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = DeviceCode;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("32 bytes in unpadded base64url")
            }
            // the text is read where serde_json found it (the zeroized response buffer) and never copied to a String
            fn visit_str<E: de::Error>(self, s: &str) -> Result<DeviceCode, E> {
                unb64url_32(s)
                    .map(DeviceCode)
                    .ok_or_else(|| E::custom("device_code is not 32 bytes of base64url"))
            }
        }
        d.deserialize_str(V)
    }
}

/// The established binding a re-authorization names (SEAM-23 §3.4.2 `prior_binding`; the SEAM-23 owner's wire of
/// 15 November 2026: an object of these three members, from the binding's own record).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PriorBinding {
    pub(crate) console_id: ConsoleId,
    pub(crate) console_identity: String,
    pub(crate) binding_generation: u64,
}

/// The create request the card sends (SEAM-23 §3.4.2 fields; `device_hint`, `agent` and the optional grants are
/// absent: a `console_pairing` claim carries no prior binding, a `reauthorization` (S5.5 slice 2, `console renew`)
/// carries `prior_binding` and, after an MK recovery rotation, `recovery: true`).
pub(crate) struct CreateRequest {
    pub(crate) request_id: RequestId,
    pub(crate) node_id: NodeId,
    pub(crate) key_epoch: u64,
    pub(crate) csr_der: Vec<u8>,
    pub(crate) request_nonce: Zeroizing<[u8; 32]>,
    pub(crate) binding_floor: u64,
    /// The `nvfp1:` display form.
    pub(crate) fingerprint: String,
    pub(crate) expected_console_identity: String,
    pub(crate) requested_actions: Vec<&'static str>,
    pub(crate) claim_ref: EnrollmentClaimId,
    /// A re-authorization's established binding; `None` for a pairing.
    pub(crate) prior_binding: Option<PriorBinding>,
    /// SEAM-23 §3.6.4: a recovery re-authorization (the CSR's key is a rotated MK); sent only when true.
    pub(crate) recovery: bool,
}

impl CreateRequest {
    fn body(&self) -> Result<Zeroizing<Vec<u8>>, ErrorCode> {
        let mut v = serde_json::json!({
            "schema": CREATE_SCHEMA,
            "request_id": self.request_id.to_text(),
            "node_id": self.node_id.to_text(),
            "key_epoch": self.key_epoch,
            "csr_der_b64": b64(&self.csr_der),
            "request_nonce_b64": b64(&self.request_nonce[..]),
            "binding_floor": self.binding_floor,
            "fingerprint": self.fingerprint,
            "expected_console_identity": self.expected_console_identity,
            "requested_actions": self.requested_actions,
            "claim_ref": self.claim_ref.to_text(),
        });
        if let Some(p) = &self.prior_binding {
            v["prior_binding"] = serde_json::json!({
                "console_id": p.console_id.to_text(),
                "console_identity": p.console_identity,
                "binding_generation": p.binding_generation,
            });
        }
        // the SEAM-23 owner's wire: absent means false, so only true is sent
        if self.recovery {
            v["recovery"] = serde_json::Value::Bool(true);
        }
        serde_json::to_vec(&v)
            .map(Zeroizing::new)
            .map_err(|_| err::ERR_INTERNAL)
    }
}

/// A checked `201` (SEAM-23 §3.4.2): the display fields and the secret the card seals.
#[derive(Debug)]
pub(crate) struct Authorized {
    pub(crate) dz: DeviceAuthorizationId,
    pub(crate) user_code: String,
    pub(crate) verification_uri: String,
    pub(crate) verification_uri_complete: String,
    pub(crate) expires_in: u32,
    /// The console's polling interval, seconds (at least 1; the poller clamps it to 5-60).
    pub(crate) interval: u32,
    pub(crate) device_code: DeviceCode,
    pub(crate) console_id: ConsoleId,
    pub(crate) console_identity: String,
    pub(crate) console_role: String,
}

#[derive(Deserialize)]
struct Created {
    device_authorization_id: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: u32,
    interval: u32,
    device_code: DeviceCode,
    console_id: String,
    console_identity: String,
    console_role: String,
    binding_generation: u64,
}

/// The https origin of a URL: lowercase host, explicit port (443 by default).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    pub(crate) host: String,
    pub(crate) port: u16,
}

impl Origin {
    /// The origin of an absolute `https://` URL; `None` for any other scheme, userinfo, an empty host or a bad port.
    pub(crate) fn of(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = rest.get(..end)?;
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let close = v6.find(']')?;
            let host = v6.get(..close)?;
            let after = v6.get(close.saturating_add(1)..)?;
            let port = match after {
                "" => 443,
                p => p.strip_prefix(':')?.parse::<u16>().ok()?,
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().ok()?),
                None => (authority, 443),
            }
        };
        if host.is_empty() || port == 0 {
            return None;
        }
        Some(Self {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

/// The G4 allowlist: `Ok` only for the exact method and path pairs this card may send to a console.
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` for every other pair (nothing is dialled).
pub(crate) fn check_route(method: &str, path: &str) -> Result<(), ErrorCode> {
    if method != "POST" {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    if path == CREATE_PATH {
        return Ok(());
    }
    let redeem = path
        .strip_prefix(CREATE_PATH)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix("/redeem"))
        .is_some_and(|dz| DeviceAuthorizationId::parse_text(dz).is_ok());
    if redeem {
        Ok(())
    } else {
        Err(err::ERR_DEPENDENCY_UNAVAILABLE)
    }
}

/// The status and body of one exchange. The body stays zeroized.
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

/// Sends `body` as `method path` to `console_url`'s origin over a pinned TLS connection, and reads the whole response.
///
/// # Errors
/// The G3/G4 refusal codes: `ERR_DEPENDENCY_UNAVAILABLE` for a refused route (before any socket), an unreachable or
/// misbehaving console and an exceeded deadline; `ID_CERT_CHAIN_INVALID`, `ID_CERT_EXPIRED` or `CON_WRONG_CONSOLE` for
/// a refused handshake (no request byte is sent then).
pub(crate) async fn exchange(
    console_url: &str,
    pin: &ConsolePin,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Response, ErrorCode> {
    // SEAM-12 INV-NET-28: only the allowlisted calls are dialled; a refused pair opens no socket
    check_route(method, path)?;
    let origin = Origin::of(console_url).ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    match tokio::time::timeout(EXCHANGE_TIMEOUT, dial(&origin, pin, method, path, body)).await {
        Ok(r) => r,
        Err(_) => {
            tracing::warn!("console contact: the exchange deadline passed");
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        }
    }
}

async fn dial(
    origin: &Origin,
    pin: &ConsolePin,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Response, ErrorCode> {
    let unavailable = err::ERR_DEPENDENCY_UNAVAILABLE;
    // SEAM-12 INV-NET-06: TLS 1.3, no early data, no resumption, the pinned anchor and identity, never system roots
    let cfg = console_client_config(pin.clone()).map_err(|_| err::ERR_INTERNAL)?;
    let name = ServerName::try_from(pin.identity.clone()).map_err(|_| unavailable)?;
    let tcp = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((origin.host.as_str(), origin.port)),
    )
    .await
    {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            tracing::warn!(error.kind = ?e.kind(), "console contact: connect failed");
            return Err(unavailable);
        }
        Err(_) => {
            tracing::warn!("console contact: the connect deadline passed");
            return Err(unavailable);
        }
    };
    let mut tls = TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .map_err(|e| handshake_refusal(&e))?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json\r\n\
         Content-Length: {len}\r\nConnection: close\r\n\r\n",
        host = host_header(origin),
        len = body.len()
    );
    tls.write_all(head.as_bytes())
        .await
        .map_err(|_| unavailable)?;
    tls.write_all(body).await.map_err(|_| unavailable)?;
    tls.flush().await.map_err(|_| unavailable)?;
    let mut resp = Zeroizing::new(Vec::with_capacity(4096));
    let mut chunk = Zeroizing::new([0u8; 4096]);
    loop {
        match tls.read(&mut chunk[..]).await {
            Ok(0) => break,
            Ok(n) => {
                if resp.len().saturating_add(n) > MAX_RESPONSE {
                    tracing::warn!(
                        max = MAX_RESPONSE,
                        "console contact: the response is too large"
                    );
                    return Err(unavailable);
                }
                resp.extend_from_slice(chunk.get(..n).unwrap_or_default());
            }
            // a peer that closes without close_notify after its Connection: close response
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(_) => return Err(unavailable),
        }
    }
    parse_response(&resp)
}

pub(crate) fn host_header(o: &Origin) -> String {
    let host = if o.host.contains(':') {
        format!("[{}]", o.host)
    } else {
        o.host.clone()
    };
    if o.port == 443 {
        host
    } else {
        format!("{host}:{}", o.port)
    }
}

/// The G3 code of a refused handshake. A time-validity failure is never `ID_CERT_CHAIN_INVALID` (SEAM-13 §3.15 check 2,
/// CT-CON-42; bench evidence #2385 run 3): a leaf not yet valid at the card's clock is `ID_TIME_UNTRUSTED` (the card's
/// clock is behind its issuer's, SEAM-12 INV-NET-32), an expired one `ID_CERT_EXPIRED`.
pub(crate) fn handshake_refusal(e: &std::io::Error) -> ErrorCode {
    let code = match e.get_ref().and_then(|i| i.downcast_ref::<TlsError>()) {
        // SEAM-13 INV-ID-15: the console pin is checked before any pairing byte is sent
        Some(TlsError::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        )) => id::ID_CERT_EXPIRED,
        // SEAM-12 INV-NET-32: validity against a clock behind the issuer's is an untrusted time, not a bad chain
        Some(TlsError::InvalidCertificate(
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. },
        )) => id::ID_TIME_UNTRUSTED,
        Some(TlsError::InvalidCertificate(CertificateError::NotValidForName)) => {
            con::CON_WRONG_CONSOLE
        }
        Some(TlsError::InvalidCertificate(_)) => id::ID_CERT_CHAIN_INVALID,
        _ => err::ERR_DEPENDENCY_UNAVAILABLE,
    };
    tracing::warn!(
        code = code.name().unwrap_or("?"),
        "console contact: the handshake was refused"
    );
    code
}

fn parse_response(resp: &[u8]) -> Result<Response, ErrorCode> {
    let unavailable = err::ERR_DEPENDENCY_UNAVAILABLE;
    let at = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(unavailable)?;
    let head = std::str::from_utf8(resp.get(..at).ok_or(unavailable)?).map_err(|_| unavailable)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(unavailable)?;
    let status = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .and_then(|s| s.get(..3))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (100..=599).contains(s))
        .ok_or(unavailable)?;
    let body = resp.get(at.saturating_add(4)..).ok_or(unavailable)?;
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(unavailable)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            // one framing only: Content-Length or the close
            return Err(unavailable);
        }
        if name.eq_ignore_ascii_case("content-length") {
            let n = value.parse::<usize>().map_err(|_| unavailable)?;
            if length.replace(n).is_some_and(|m| m != n) {
                return Err(unavailable);
            }
        }
    }
    if length.is_some_and(|n| n != body.len()) {
        return Err(unavailable);
    }
    // SEAM-12 INV-NET-28: redirects are never followed
    if (300..400).contains(&status) {
        tracing::warn!(status, "console contact: a redirect was refused");
        return Err(unavailable);
    }
    Ok(Response {
        status,
        body: Zeroizing::new(body.to_vec()),
    })
}

/// The code of a console's non-`201` answer: the problem's `detail_code` if it is a [`PASSTHROUGH`] code, else
/// `ERR_DEPENDENCY_UNAVAILABLE`.
pub(crate) fn refusal_of(status: u16, body: &[u8]) -> ErrorCode {
    #[derive(Deserialize)]
    struct P {
        detail_code: Option<String>,
    }
    let passed = serde_json::from_slice::<P>(body)
        .ok()
        .and_then(|p| p.detail_code)
        .and_then(|d| {
            PASSTHROUGH
                .into_iter()
                .find(|c| c.name() == Some(d.as_str()))
        });
    let code = passed.unwrap_or(err::ERR_DEPENDENCY_UNAVAILABLE);
    tracing::warn!(
        status,
        code = code.name().unwrap_or("?"),
        "console contact: the console refused the create"
    );
    code
}

/// Sends `req` to `console_url` and checks the `201` against the pin, the card's `g` and `console_url`'s origin.
///
/// # Errors
/// The G3 codes (module doc).
pub(crate) async fn create(
    console_url: &str,
    pin: &ConsolePin,
    req: &CreateRequest,
    g: u64,
) -> Result<Authorized, ErrorCode> {
    let body = req.body()?;
    let resp = exchange(console_url, pin, "POST", CREATE_PATH, &body).await?;
    if resp.status != 201 {
        return Err(refusal_of(resp.status, &resp.body));
    }
    check_created(console_url, pin, &resp.body, g)
}

/// The `201` checks (owner ruling G3), in order: the body's shape, `binding_generation` = g, `console_identity` = the
/// pin's, both verification URIs on `console_url`'s origin, then each field's form.
///
/// # Errors
/// `CON_OWNER_CONFLICT`, `CON_WRONG_CONSOLE` or `ERR_DEPENDENCY_UNAVAILABLE`.
pub(crate) fn check_created(
    console_url: &str,
    pin: &ConsolePin,
    body: &[u8],
    g: u64,
) -> Result<Authorized, ErrorCode> {
    let unavailable = err::ERR_DEPENDENCY_UNAVAILABLE;
    let c: Created = serde_json::from_slice(body).map_err(|_| {
        tracing::warn!("console contact: the 201 is not a device authorization");
        unavailable
    })?;
    // SEAM-13 INV-ID-38: the card accepts only its own reservation g, whatever the console answers
    if c.binding_generation != g {
        tracing::warn!(
            binding_generation = g,
            answered = c.binding_generation,
            "console contact: the 201 names another generation"
        );
        return Err(con::CON_OWNER_CONFLICT);
    }
    // SEAM-23 INV-CON-03: the 201 is from the pinned console only
    if c.console_identity != pin.identity {
        tracing::warn!("console contact: the 201 names another console identity");
        return Err(con::CON_WRONG_CONSOLE);
    }
    let origin = Origin::of(console_url).ok_or(unavailable)?;
    for uri in [&c.verification_uri, &c.verification_uri_complete] {
        if Origin::of(uri).as_ref() != Some(&origin) {
            tracing::warn!("console contact: a verification URI is off the console's origin");
            return Err(con::CON_WRONG_CONSOLE);
        }
    }
    let user_code_ok = c.user_code.len() == 9
        && c.user_code.bytes().enumerate().all(|(i, b)| {
            if i == 4 {
                b == b'-'
            } else {
                USER_CODE_ALPHABET.contains(&b)
            }
        });
    let dz = DeviceAuthorizationId::parse_text(&c.device_authorization_id);
    let console_id = ConsoleId::parse_text(&c.console_id);
    let (Ok(dz), Ok(console_id)) = (dz, console_id) else {
        return Err(unavailable);
    };
    if !user_code_ok
        || c.expires_in == 0
        || c.interval == 0
        || !matches!(c.console_role.as_str(), "production" | "pdk")
    {
        tracing::warn!("console contact: the 201 has a malformed field");
        return Err(unavailable);
    }
    Ok(Authorized {
        dz,
        user_code: c.user_code,
        verification_uri: c.verification_uri,
        verification_uri_complete: c.verification_uri_complete,
        expires_in: c.expires_in,
        interval: c.interval,
        device_code: c.device_code,
        console_id,
        console_identity: c.console_identity,
        console_role: c.console_role,
    })
}

// ---- slice 3b: the redeem (SEAM-23 §3.4.4)

/// `pop.alg` of a redeem: the MK's ECDSA P-256 SHA-256 signature, ASN.1 DER (SEAM-23 §3.4.4).
pub(crate) const POP_ALG: &str = "ecdsa-p256-sha256";
/// The console's registered-devices collection: the channel URL is `<origin><this>/<node_id>/channel` (§3.4.4).
pub(crate) const REGISTERED_DEVICES_PATH: &str = "/v1/system/registered-devices";
/// The longest `alg.desired_state_sig` name the card records.
const MAX_ALG_NAME: usize = 64;
/// DER prefix of an ECDSA P-256 SubjectPublicKeyInfo (`id-ecPublicKey`, `prime256v1`, the BIT STRING header of a 65-byte
/// uncompressed point): the only desired-state key form the card accepts.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// A P-256 SPKI's length: the prefix and the 65-byte point.
const P256_SPKI_LEN: usize = 91;

/// The redeem route of `dz`.
pub(crate) fn redeem_path(dz: &DeviceAuthorizationId) -> String {
    format!("{CREATE_PATH}/{}/redeem", dz.to_text())
}

/// One redeem attempt: the secrets come from the opened seal and stay in zeroized buffers.
pub(crate) struct RedeemAttempt<'a> {
    pub(crate) dz: &'a DeviceAuthorizationId,
    pub(crate) device_code: &'a [u8; 32],
    pub(crate) poll_seq: u64,
    /// The MK's ASN.1 DER signature over `redeem_digest(dz, request_nonce, poll_seq)`.
    pub(crate) sig_der: &'a [u8],
}

/// The §3.4.4 request body, built straight into a zeroized buffer (the device code never lands in a `String`).
fn redeem_body(a: &RedeemAttempt<'_>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(512));
    out.extend_from_slice(br#"{"device_code":""#);
    b64url_into(&mut out, a.device_code);
    out.extend_from_slice(br#"","poll_seq":"#);
    out.extend_from_slice(a.poll_seq.to_string().as_bytes());
    out.extend_from_slice(br#","pop":{"alg":""#);
    out.extend_from_slice(POP_ALG.as_bytes());
    out.extend_from_slice(br#"","sig_b64":""#);
    out.extend_from_slice(b64(a.sig_der).as_bytes());
    out.extend_from_slice(br#""}}"#);
    out
}

/// What the card checks a `200` against: its own records and keys, never the console's word.
pub(crate) struct RedeemExpect<'a> {
    /// The binding's key 2 (the channel URL's origin must be this URL's).
    pub(crate) console_url: &'a str,
    /// The binding's key 3.
    pub(crate) console_identity: &'a str,
    /// The claim's key 9 (the `201`'s console).
    pub(crate) console_id: ConsoleId,
    pub(crate) node_id: &'a NodeId,
    /// The binding's key 6.
    pub(crate) g: u64,
    /// The MK's SPKI.
    pub(crate) mk_spki: &'a [u8],
    /// The binding's key 12.
    pub(crate) ceiling: &'a [ActionGroup],
    /// The card's wall clock, Unix seconds (SEAM-13 OQ-14).
    pub(crate) now_s: u64,
}

/// A checked `200` (SEAM-23 §3.4.4): what the activation journals. `Debug` names no byte.
pub(crate) struct Redeemed {
    pub(crate) console_id: ConsoleId,
    pub(crate) console_role: ConsoleRole,
    pub(crate) credential_generation: u64,
    pub(crate) delegation_revision: u64,
    /// Ascending by code, each within the card's ceiling.
    pub(crate) delegated: Vec<ActionGroup>,
    /// `[leaf, device-management CA]`, DER, as delivered.
    pub(crate) chain: Vec<Vec<u8>>,
    /// The leaf's `notAfter`, Unix seconds.
    pub(crate) not_after: u64,
    pub(crate) leaf_sha256: [u8; 32],
    /// The desired-state key's SPKI DER.
    pub(crate) desired_state_key: Vec<u8>,
    /// The body's `alg.desired_state_sig` (bounded ASCII graphic), recorded in the audit (SEAM-23 INV-CON-48). Its
    /// `alg.credential_sig` is [`CREDENTIAL_SIG_ALG`] by the checks.
    pub(crate) alg_desired_state: String,
}

impl fmt::Debug for Redeemed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redeemed")
            .field("credential_generation", &self.credential_generation)
            .field("certificates", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// The outcome of one redeem attempt.
#[derive(Debug)]
pub(crate) enum Polled {
    /// A `200` that passed every check.
    Redeemed(Redeemed),
    /// `CON_AUTHORIZATION_PENDING`: poll again.
    Pending,
    /// `CON_AUTHORIZATION_SLOW_DOWN`: poll again, 5 s slower.
    SlowDown,
    /// The console's terminal answer: the claim fails with this cause.
    Terminal(ClaimCause),
    /// No answer the card can act on (an unreachable console, a `5xx`, a `429`, a replay refusal, any other
    /// problem): poll again, slower. Never terminal.
    Transient,
    /// A `200` that failed a check (its code): the card journals nothing and stops polling.
    Refused(ErrorCode),
}

/// Sends one redeem and reads the answer.
pub(crate) async fn redeem(
    console_url: &str,
    pin: &ConsolePin,
    attempt: &RedeemAttempt<'_>,
    expect: &RedeemExpect<'_>,
) -> Polled {
    let body = redeem_body(attempt);
    let path = redeem_path(attempt.dz);
    let resp = match exchange(console_url, pin, "POST", &path, &body).await {
        Ok(r) => r,
        Err(code) => {
            tracing::warn!(
                code = code.name().unwrap_or("?"),
                "console redeem: no answer; polling again"
            );
            return Polled::Transient;
        }
    };
    if resp.status == 200 {
        return match check_redeemed(&resp.body, expect) {
            Ok(r) => Polled::Redeemed(r),
            Err(code) => {
                tracing::warn!(
                    code = code.name().unwrap_or("?"),
                    "console redeem: the 200 failed the card's checks; nothing is journalled"
                );
                Polled::Refused(code)
            }
        };
    }
    poll_outcome(resp.status, &resp.body)
}

/// The outcome of a non-`200` answer: a terminal or pending code counts only in a `4xx` problem document; the
/// concealed `404` (a problem with no `detail_code`, SEAM-20 INV-ERR-47) is `unknown`; anything else is transient.
pub(crate) fn poll_outcome(status: u16, body: &[u8]) -> Polled {
    #[derive(Deserialize)]
    struct P {
        detail_code: Option<String>,
    }
    let problem = serde_json::from_slice::<P>(body).ok();
    let detail = problem.as_ref().and_then(|p| p.detail_code.as_deref());
    let is = |c: ErrorCode| detail.is_some_and(|d| c.name() == Some(d));
    let client = (400..500).contains(&status);
    let out = if !client {
        Polled::Transient
    } else if is(con::CON_AUTHORIZATION_PENDING) {
        Polled::Pending
    } else if is(con::CON_AUTHORIZATION_SLOW_DOWN) {
        Polled::SlowDown
    } else if is(con::CON_AUTHORIZATION_DENIED) {
        Polled::Terminal(ClaimCause::Denied)
    } else if is(con::CON_AUTHORIZATION_EXPIRED) {
        Polled::Terminal(ClaimCause::Expired)
    } else if is(con::CON_AUTHORIZATION_CONSUMED) {
        Polled::Terminal(ClaimCause::Consumed)
    } else if is(con::CON_OWNER_CONFLICT) {
        Polled::Terminal(ClaimCause::OwnerConflict)
    } else if is(id::ID_KEY_POSSESSION_FAILED) {
        Polled::Terminal(ClaimCause::PopRefused)
    } else if status == 404 && problem.is_some() && detail.is_none() {
        Polled::Terminal(ClaimCause::Unknown)
    } else {
        Polled::Transient
    };
    match &out {
        Polled::Terminal(ClaimCause::PopRefused) => tracing::error!(
            status,
            "console redeem: the console refused the MK proof of possession"
        ),
        Polled::Terminal(c) => tracing::warn!(
            status,
            cause = c.name(),
            "console redeem: the console answered a terminal refusal"
        ),
        Polled::Transient => tracing::warn!(
            status,
            detail_code = detail.unwrap_or("-"),
            "console redeem: a transient answer; polling again"
        ),
        _ => {}
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemAlg {
    credential_sig: String,
    desired_state_sig: String,
}

/// `channel_params`: `{}` until the channel slice; any member is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChannelParams {}

/// The §3.4.4 success body, as the console writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemBody {
    console_id: String,
    console_identity: String,
    console_role: String,
    binding_generation: u64,
    credential_generation: u64,
    delegation_revision: u64,
    delegated_actions: Vec<String>,
    credential_chain_der_b64: Vec<String>,
    credential_not_after: String,
    desired_state_key_spki_b64: String,
    alg: RedeemAlg,
    channel_url: String,
    channel_params: ChannelParams,
}

/// The card's checks of a `200` (SEAM-23 §3.4.4 "Card checks on a success body"; the slice-3 plan §4), in order:
/// 1. the body's shape (`deny_unknown_fields`);
/// 2. `binding_generation` = the binding's g (`CON_OWNER_CONFLICT`);
/// 3. `console_identity` = the binding's key 3 and `console_id` = the claim's key 9 (`CON_WRONG_CONSOLE`);
/// 4. the role, generations and revision are well formed;
/// 5. the chain is exactly `[leaf, CA]` and passes `check_mgmt_credential` against the CA delivered in this same body,
///    for the MK, this console, node and g, at the card's clock (its refusal code);
/// 6. `credential_not_after` is the leaf's `notAfter`, rendered;
/// 7. every delegated action is a §3.5.3 name within the card's ceiling, none twice (`CON_ACTION_NOT_DELEGATED`);
/// 8. the desired-state key is a P-256 SPKI, neither the CA's key nor the MK (the leaf's), and `alg` names the
///    algorithms the card can check;
/// 9. `channel_url` is on `console_url`'s origin, at this node's channel path (`CON_WRONG_CONSOLE`).
///
/// Any other failure is `ERR_DEPENDENCY_UNAVAILABLE`. The CA is identified by its key only: no check compares the
/// CA's DER, issuer or serial (the console re-issues the certificate at every serve, same key, new serial).
///
/// # Errors
/// The first failing check's code.
pub(crate) fn check_redeemed(body: &[u8], e: &RedeemExpect<'_>) -> Result<Redeemed, ErrorCode> {
    let unavailable = err::ERR_DEPENDENCY_UNAVAILABLE;
    let b: RedeemBody = serde_json::from_slice(body).map_err(|_| unavailable)?;
    // read for its shape only: `{}` (any member was refused above)
    let ChannelParams {} = b.channel_params;
    // SEAM-13 INV-ID-38: the card accepts only its own reservation g
    if b.binding_generation != e.g {
        return Err(con::CON_OWNER_CONFLICT);
    }
    let console_id = ConsoleId::parse_text(&b.console_id).map_err(|_| unavailable)?;
    // SEAM-23 INV-CON-03: the credential is for this exact console
    if b.console_identity != e.console_identity || console_id != e.console_id {
        return Err(con::CON_WRONG_CONSOLE);
    }
    let console_role = ConsoleRole::from_name(&b.console_role).ok_or(unavailable)?;
    if b.credential_generation == 0 || b.delegation_revision == 0 {
        return Err(unavailable);
    }
    let [leaf_b64, ca_b64] = b.credential_chain_der_b64.as_slice() else {
        return Err(id::ID_CERT_CHAIN_INVALID);
    };
    let (Some(leaf), Some(ca)) = (unb64(leaf_b64), unb64(ca_b64)) else {
        return Err(id::ID_CERT_CHAIN_INVALID);
    };
    let chain = [
        CertificateDer::from(leaf.as_slice()),
        CertificateDer::from(ca.as_slice()),
    ];
    // SEAM-13 INV-ID-15: key-bound to MK, for this console, node and g, under the CA of this same body
    let facts = check_mgmt_credential(
        &chain,
        e.mk_spki,
        e.console_identity,
        e.node_id,
        e.g,
        e.now_s,
    )
    .map_err(|r| credential_refusal(r.code()))?;
    let rendered = facts
        .not_after
        .checked_mul(1000)
        .and_then(Rfc3339Millis::from_unix_millis);
    if rendered.as_ref().map(Rfc3339Millis::as_str) != Some(b.credential_not_after.as_str()) {
        return Err(unavailable);
    }
    let mut delegated = Vec::with_capacity(b.delegated_actions.len());
    for name in &b.delegated_actions {
        let g = ActionGroup::from_name(name).ok_or(con::CON_ACTION_NOT_DELEGATED)?;
        // SEAM-23 INV-CON-26: the console never widens past the card's local ceiling
        if !e.ceiling.contains(&g) || delegated.contains(&g) {
            return Err(con::CON_ACTION_NOT_DELEGATED);
        }
        delegated.push(g);
    }
    delegated.sort_unstable();
    let desired = unb64(&b.desired_state_key_spki_b64).ok_or(unavailable)?;
    let ca_spki = leaf_spki(&ca).ok_or(id::ID_CERT_CHAIN_INVALID)?;
    // SEAM-23 INV-CON-48: the desired-state key is its own root, never the CA's key or the card's MK
    if desired.len() != P256_SPKI_LEN
        || desired.get(..P256_SPKI_PREFIX.len()) != Some(&P256_SPKI_PREFIX[..])
        || desired == ca_spki
        || desired.as_slice() == e.mk_spki
        || b.alg.credential_sig != CREDENTIAL_SIG_ALG
        || b.alg.desired_state_sig.is_empty()
        || b.alg.desired_state_sig.len() > MAX_ALG_NAME
        || !b
            .alg
            .desired_state_sig
            .bytes()
            .all(|c| c.is_ascii_graphic())
    {
        return Err(unavailable);
    }
    let channel_path = format!("{REGISTERED_DEVICES_PATH}/{}/channel", e.node_id.to_text());
    let origin = Origin::of(e.console_url).ok_or(unavailable)?;
    let channel_ok = Origin::of(&b.channel_url).as_ref() == Some(&origin)
        && b.channel_url
            .strip_prefix("https://")
            .and_then(|r| r.find('/').and_then(|at| r.get(at..)))
            == Some(channel_path.as_str());
    if !channel_ok {
        return Err(con::CON_WRONG_CONSOLE);
    }
    Ok(Redeemed {
        console_id,
        console_role,
        credential_generation: b.credential_generation,
        delegation_revision: b.delegation_revision,
        delegated,
        chain: vec![leaf, ca],
        not_after: facts.not_after,
        leaf_sha256: facts.leaf_sha256,
        desired_state_key: desired,
        alg_desired_state: b.alg.desired_state_sig,
    })
}

/// The registered code of a [`check_mgmt_credential`] refusal (`CredentialRefusal::code`).
fn credential_refusal(name: &str) -> ErrorCode {
    [
        id::ID_CERT_CHAIN_INVALID,
        id::ID_CERT_EXPIRED,
        con::CON_OWNER_CONFLICT,
        con::CON_WRONG_CONSOLE,
    ]
    .into_iter()
    .find(|c| c.name() == Some(name))
    .unwrap_or(id::ID_CERT_CHAIN_INVALID)
}

/// Strict padded standard base64 (the `200`'s `_b64` fields): canonical only (the right padding, zero trailing bits).
pub(crate) fn unb64(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.is_empty() || !b.len().is_multiple_of(4) {
        return None;
    }
    let pad = b.iter().rev().take_while(|&&c| c == b'=').count();
    let data = b.get(..b.len().saturating_sub(pad))?;
    let pad_ok = match data.len() % 4 {
        0 => pad == 0,
        2 => pad == 2,
        3 => pad == 1,
        _ => false,
    };
    if !pad_ok {
        return None;
    }
    let mut out = Vec::with_capacity(data.len().saturating_mul(3) / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for ch in data {
        let v = u32::try_from(B64.iter().position(|x| x == ch)?).ok()?;
        acc = ((acc << 6) | v) & 0xffff;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    let mask = (1u32 << bits).saturating_sub(1);
    (acc & mask == 0).then_some(out)
}

/// Unpadded base64url of `b`, appended to `out` (the redeem's `device_code`, straight into the zeroized body).
fn b64url_into(out: &mut Vec<u8>, b: &[u8]) {
    for c in b.chunks(3) {
        let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
        let n = (at(0) << 16) | (at(1) << 8) | at(2);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                let idx = usize::try_from((n >> shift) & 63).unwrap_or(0);
                out.push(B64URL.get(idx).copied().unwrap_or(b'A'));
            }
        }
    }
}

/// Padded standard base64 (the create's `_b64` fields).
pub(crate) fn b64(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3).saturating_mul(4));
    for c in b.chunks(3) {
        let at = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
        let n = (at(0) << 16) | (at(1) << 8) | at(2);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                let idx = usize::try_from((n >> shift) & 63).unwrap_or(0);
                out.push(char::from(B64.get(idx).copied().unwrap_or(b'A')));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict unpadded base64url of exactly 32 bytes (43 characters, the last one's two low bits zero), decoded straight
/// into a zeroized array.
fn unb64url_32(s: &str) -> Option<Zeroizing<[u8; 32]>> {
    if s.len() != 43 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut at = 0usize;
    for ch in s.bytes() {
        let v = u32::try_from(B64URL.iter().position(|&x| x == ch)?).ok()?;
        acc = ((acc << 6) | v) & 0xffff;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            *out.get_mut(at)? = u8::try_from((acc >> bits) & 0xff).ok()?;
            at = at.saturating_add(1);
        }
    }
    (at == 32 && bits == 2 && acc & 0b11 == 0).then_some(out)
}

#[cfg(test)]
mod tests;
