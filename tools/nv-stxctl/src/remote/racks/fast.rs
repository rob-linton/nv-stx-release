//! `racks fast` (S4.21 slice B; WP-D3-21 task 4; SEAM-18 §3.22, OD-TEL-16): the native 30 Hz fast-channel client.
//!
//! - **Ticket.** `POST /v1/namespaces/{namespace_id}/observability/racks/sessions` with the body
//!   `{"client_kind":"native"}`, over the pinned TLS connection and session token every cluster-authority verb uses
//!   (served only at cluster authority, as `racks snapshot|watch`; `crate::profile` refuses it at node authority before
//!   any connection). A problem document prints and exits by its kind (501 `ERR_FEATURE_DISABLED` when the node has no
//!   fast listener). The answer's `ticket` is an S5 credential (SEAM-18 INV-TEL-07): it goes only into the `hello`
//!   below, never to stdout, stderr, a log, an error text, argv or `Debug` ([`Ticket`]).
//! - **Session.** QUIC to the answer's `url`: TLS 1.3 only on the aws-lc-rs provider, ALPN `h3`, no 0-RTT, SNI
//!   [`CERT_DNS_NAME`]; the server certificate is accepted only when its SHA-256 is the answer's `endpoint_digest`
//!   ([`EndpointPin`]), never by the OS store. Then a WebTransport session to the URL with no `Origin` (a native
//!   client), the `hello` on the first bidirectional stream, and the `hello-ack` (at most [`MAX_HELLO`] bytes, within
//!   [`SESSION_WAIT`]).
//! - **Output.** One line for the ack (table: `fast session view <view_id> period <period_us> us source
//!   <fast_source>`; json: the ack object), then one line per NVTF datagram (table: [`frame_line`]; json:
//!   [`frame_json`]). It stops after `--count` frames (1..=[`MAX_COUNT`], default [`DEFAULT_COUNT`], 3 s at 30 Hz) or
//!   `--duration` seconds after the ack (1..=[`MAX_DURATION_S`], default [`DEFAULT_DURATION_S`]): exit 0. With
//!   `fast_source` `none` it prints the ack, says on stderr that the 1 Hz `racks watch` view continues, and exits 0.
//! - **Failures.** Every failure after the ticket exits 13 (`transport_failure`, nothing changed), as `racks watch`'s
//!   early end does: no QUIC handshake within [`SESSION_WAIT`] (UDP to the endpoint blocked; stderr says the 1 Hz
//!   `racks watch` view continues), a handshake refused (a certificate that is not the pinned one included), a
//!   WebTransport close with a SEAM-18 §3.22 code (stderr names the code and its meaning, [`close_name`]), a session
//!   that ends before a bound, or a live source that sends no datagram within `--duration`. A ticket answer, ack or
//!   datagram this client cannot read is refused with exit 1 (an unrecognisable response), never printed.
//! - **Build.** The client is the Cargo feature `fast` (in `default` and `generic`; OD-TEL-16 "included,
//!   feature-gated"). Without it `racks fast` still parses, and exits 9 (not supported) before any connection.

use nv_stx_mgmt_api::package::UploadClient;

/// NVTF frames `racks fast` prints when `--count` is not given: 3 s at 30 Hz.
pub(crate) const DEFAULT_COUNT: u32 = 90;
/// The largest `--count`.
pub(crate) const MAX_COUNT: u32 = 1000;
/// `--duration` when not given.
pub(crate) const DEFAULT_DURATION_S: u64 = 30;
/// The longest `--duration`.
pub(crate) const MAX_DURATION_S: u64 = 300;
/// The exit of a `racks fast` this build cannot serve (built without the feature `fast`): SEAM-20 §3.26 row 9, not
/// supported.
#[cfg(not(feature = "fast"))]
pub(crate) const EXIT_UNSUPPORTED: u8 = 9;
/// The ticket request's body, exactly (a native client; no publisher or shard named).
#[cfg(any(feature = "fast", test))]
pub(crate) const SESSIONS_BODY: &[u8] = br#"{"client_kind":"native"}"#;

/// The ticket route's path for `namespace` (canonical `ns_…` text, checked by [`super::namespace`]).
#[cfg(any(feature = "fast", test))]
pub(crate) fn sessions_path(namespace: &str) -> String {
    format!("/v1/namespaces/{namespace}/observability/racks/sessions")
}

/// The ticket request's head (`POST`, JSON body of [`SESSIONS_BODY`]'s length, the token in `Authorization` only).
///
/// # Errors
/// The client's, for a host or bearer that cannot be put in a head.
#[cfg(any(feature = "fast", test))]
pub(crate) fn sessions_head(
    client: &UploadClient<'_>,
    namespace: &str,
) -> Result<String, nv_stx_mgmt_api::health::RequestError> {
    client.route_head(
        nv_stx_mgmt_api::route::Method::Post,
        &sessions_path(namespace),
        None,
        None,
        Some(SESSIONS_BODY.len()),
    )
}

/// `--count`: NVTF frames, `1..=`[`MAX_COUNT`], [`DEFAULT_COUNT`] when absent.
///
/// # Errors
/// A usage message.
pub(crate) fn count(v: Option<&str>) -> Result<u32, String> {
    match v {
        None => Ok(DEFAULT_COUNT),
        Some(v) => super::bounded(v, u64::from(MAX_COUNT))
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("--count {v}: whole NVTF frames, 1..={MAX_COUNT}")),
    }
}

/// `--duration`: whole seconds, `1..=`[`MAX_DURATION_S`], [`DEFAULT_DURATION_S`] when absent.
///
/// # Errors
/// A usage message.
pub(crate) fn duration(v: Option<&str>) -> Result<u64, String> {
    match v {
        None => Ok(DEFAULT_DURATION_S),
        Some(v) => super::bounded(v, MAX_DURATION_S)
            .ok_or_else(|| format!("--duration {v}: whole seconds, 1..={MAX_DURATION_S}")),
    }
}

/// `racks fast` in a build without the feature `fast`: refused before any connection.
#[cfg(not(feature = "fast"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    _: &super::super::Remote,
    _: nv_stx_identity::tls::mgmt::MgmtPin,
    _: &UploadClient<'_>,
    _: &str,
    _: u32,
    _: u64,
    _: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> u8 {
    let _ = writeln!(
        err,
        "nv-stxctl: racks fast: this nv-stxctl was built without the fast client (Cargo feature `fast`); \
         `racks watch` serves the 1 Hz view"
    );
    EXIT_UNSUPPORTED
}

#[cfg(feature = "fast")]
pub(crate) use client::*;

#[cfg(feature = "fast")]
mod client {
    use std::fmt;
    use std::io::Write;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use nv_stx_identity::tls::mgmt::MgmtPin;
    use nv_stx_mgmt_api::package::UploadClient;
    use nv_stx_telemetry::live::frames::NvtfFrame;
    use quinn::crypto::rustls::QuicClientConfig;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use serde_json::{Value, json};
    use web_transport_quinn::proto::ConnectRequest;

    use super::super::super::{
        EXIT_INTERNAL, EXIT_TRANSPORT, EXIT_USAGE, Output, Remote, exchange, print_body,
        print_identity, problem_exit, report_failure, request_error, transport_exit,
    };
    use super::{SESSIONS_BODY, sessions_head};

    /// The endpoint certificate's one DNS name, sent as SNI (CP-020 `fast::CERT_DNS_NAME`); the client pins the
    /// certificate's digest, never this name.
    pub(crate) const CERT_DNS_NAME: &str = "racks-fast.cp-020.nv-stx.invalid";
    /// The largest `hello-ack` read (CP-020's `MAX_HELLO`).
    pub(crate) const MAX_HELLO: usize = 4_096;
    /// The bound on the QUIC handshake, the WebTransport session and the `hello-ack` each (SEAM-18 §3.22's 5 s).
    pub(crate) const SESSION_WAIT: Duration = Duration::from_secs(5);
    /// The longest ticket accepted: its `hello` must fit the server's [`MAX_HELLO`].
    const MAX_TICKET: usize = 3_072;
    /// How long a closed session waits for its close to be sent.
    const CLOSE_WAIT: Duration = Duration::from_millis(500);

    /// A fast-session ticket (`rst1.…`): an S5 credential (SEAM-18 INV-TEL-07). Its text is reachable only through
    /// [`hello`]; `Debug` never shows it.
    pub(crate) struct Ticket(String);

    impl fmt::Debug for Ticket {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Ticket(<redacted>)")
        }
    }

    /// What `racks fast` reads from the ticket answer.
    #[derive(Debug)]
    pub(crate) struct TicketAnswer {
        /// The ticket.
        pub(crate) ticket: Ticket,
        /// The WebTransport URL (`https://<addr>/v1/telemetry/racks/fast`).
        pub(crate) url: url::Url,
        /// SHA-256 of the endpoint certificate's DER.
        pub(crate) endpoint_digest: [u8; 32],
        /// The publisher the ticket names: every frame must come from it.
        pub(crate) publisher_id: [u8; 16],
    }

    /// Lowercase hex.
    pub(crate) fn hex(b: &[u8]) -> String {
        use fmt::Write as _;
        let mut s = String::with_capacity(b.len().saturating_mul(2));
        for x in b {
            let _ = write!(s, "{x:02x}");
        }
        s
    }

    /// Exactly `N` bytes from `2 * N` lowercase hex digits.
    fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
        if s.len() != N.saturating_mul(2)
            || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            let at = i.saturating_mul(2);
            *o = u8::from_str_radix(s.get(at..at.saturating_add(2))?, 16).ok()?;
        }
        Some(out)
    }

    /// The ticket answer's fields `racks fast` needs; an error names the field and why, never a value (the ticket
    /// least of all).
    ///
    /// # Errors
    /// A message naming the missing or malformed field.
    pub(crate) fn parse_answer(body: &[u8]) -> Result<TicketAnswer, String> {
        let v: Value =
            serde_json::from_slice(body).map_err(|_| "the ticket answer is not JSON".to_owned())?;
        let text = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("the ticket answer has no `{k}` text"))
        };
        let malformed = |k: &str| format!("the ticket answer's `{k}` is malformed");
        let t = text("ticket")?;
        let well_formed = t.len() <= MAX_TICKET
            && t.strip_prefix("rst1.").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f' | b'.'))
            });
        if !well_formed {
            return Err(malformed("ticket"));
        }
        let url = url::Url::parse(text("url")?)
            .ok()
            .filter(|u| {
                u.scheme() == "https"
                    && u.host().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()
            })
            .ok_or_else(|| malformed("url"))?;
        let endpoint_digest =
            unhex::<32>(text("endpoint_digest")?).ok_or_else(|| malformed("endpoint_digest"))?;
        let publisher_id =
            unhex::<16>(text("publisher_id")?).ok_or_else(|| malformed("publisher_id"))?;
        Ok(TicketAnswer {
            ticket: Ticket(t.to_owned()),
            url,
            endpoint_digest,
            publisher_id,
        })
    }

    /// The `hello` sent on the first bidirectional stream (CP-020 `fast::parse_hello`).
    pub(crate) fn hello(ticket: &Ticket) -> Vec<u8> {
        json!({
            "type": "hello",
            "ticket": ticket.0,
            "schemas": ["nvtf.1"],
            "require_unreliable": true,
        })
        .to_string()
        .into_bytes()
    }

    /// The ack's `fast_source`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum FastSource {
        /// A live source: datagrams follow.
        Live,
        /// No live source: no datagram follows (WP-D3-21 task 4).
        None,
    }

    /// A `hello-ack`.
    #[derive(Debug, Clone, PartialEq)]
    pub(crate) struct Ack {
        /// The object as received, for `--output json`.
        pub(crate) raw: Value,
        /// The view every frame names.
        pub(crate) view_id: u64,
        /// The publication period.
        pub(crate) period_us: u64,
        /// Whether datagrams follow.
        pub(crate) fast_source: FastSource,
    }

    /// Reads a `hello-ack`: `type` `hello-ack`, `view_id` 16 hex digits, `max_datagram` and `period_us` whole numbers,
    /// `publisher_boot` text and `fast_source` `live` or `none`; other members are ignored.
    ///
    /// # Errors
    /// A message naming the first member that is missing or malformed.
    pub(crate) fn parse_ack(raw: &[u8]) -> Result<Ack, String> {
        let v: Value =
            serde_json::from_slice(raw).map_err(|_| "the hello-ack is not JSON".to_owned())?;
        let bad = |k: &str| format!("the hello-ack's `{k}` is missing or malformed");
        if v.get("type").and_then(Value::as_str) != Some("hello-ack") {
            return Err(bad("type"));
        }
        let view_id = v
            .get("view_id")
            .and_then(Value::as_str)
            .and_then(unhex::<8>)
            .map(u64::from_be_bytes)
            .ok_or_else(|| bad("view_id"))?;
        v.get("max_datagram")
            .and_then(Value::as_u64)
            .ok_or_else(|| bad("max_datagram"))?;
        let period_us = v
            .get("period_us")
            .and_then(Value::as_u64)
            .ok_or_else(|| bad("period_us"))?;
        v.get("publisher_boot")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("publisher_boot"))?;
        let fast_source = match v.get("fast_source").and_then(Value::as_str) {
            Some("live") => FastSource::Live,
            Some("none") => FastSource::None,
            _ => return Err(bad("fast_source")),
        };
        Ok(Ack {
            raw: v,
            view_id,
            period_us,
            fast_source,
        })
    }

    /// The ack's table line.
    pub(crate) fn ack_line(a: &Ack) -> String {
        let source = match a.fast_source {
            FastSource::Live => "live",
            FastSource::None => "none",
        };
        format!(
            "fast session view {} period {} us source {source}",
            hex(&a.view_id.to_be_bytes()),
            a.period_us
        )
    }

    /// A SEAM-18 §3.22 WebTransport close code's name and meaning (CP-020 `fast::close`).
    pub(crate) fn close_name(code: u32) -> (&'static str, &'static str) {
        match code {
            0x0101 => (
                "TICKET_INVALID",
                "the ticket was refused (signature, issuer key, format, endpoint digest, publisher start, or no \
                 hello in time)",
            ),
            0x0102 => ("EXPIRED", "the ticket expired: request a new one"),
            0x0103 => ("REVOKED", "the ticket was revoked"),
            0x0104 => (
                "SCOPE_DENIED",
                "scope denied (another publisher, or a view or shard this publisher does not serve)",
            ),
            0x0105 => ("ORIGIN_REJECTED", "origin rejected"),
            0x0106 => (
                "ASSIGNMENT_SUPERSEDED",
                "the shard assignment was superseded",
            ),
            0x0107 => ("DRAINING", "the publisher is draining"),
            0x0108 => ("CEILING", "the publisher's session ceiling is reached"),
            0x0109 => ("SCHEMA_UNSUPPORTED", "the publisher does not serve nvtf.1"),
            0x010A => (
                "NO_DATAGRAMS",
                "the session cannot carry unreliable datagrams",
            ),
            _ => ("UNKNOWN", "not a SEAM-18 §3.22 close code"),
        }
    }

    /// The stderr line for a session the publisher closed with `code`.
    pub(crate) fn close_line(code: u32) -> String {
        let (name, meaning) = close_name(code);
        format!(
            "nv-stxctl: racks fast: the publisher closed the session: {code:#06x} {name}: {meaning}"
        )
    }

    /// A frame's table line: sequence, subset, the publish rate, block and entry counts, and each block's producer.
    pub(crate) fn frame_line(f: &NvtfFrame) -> String {
        let producers: Vec<String> = f.blocks.iter().map(|b| hex(&b.producer_id)).collect();
        let entries: usize = f.blocks.iter().map(|b| b.entries.len()).sum();
        format!(
            "frame seq={} subset={}/{} rate_chz={} blocks={} entries={entries} producers={}",
            f.frame_seq,
            f.subset_index,
            f.subset_count,
            f.pub_rate_chz,
            f.blocks.len(),
            if producers.is_empty() {
                "-".to_owned()
            } else {
                producers.join(",")
            }
        )
    }

    /// A frame's JSON line (64-bit values as decimal strings).
    pub(crate) fn frame_json(f: &NvtfFrame) -> Value {
        json!({
            "frame_seq": f.frame_seq.to_string(),
            "view_id": hex(&f.view_id.to_be_bytes()),
            "publisher_id": hex(&f.publisher_id),
            "flags": f.flags,
            "subset_index": f.subset_index,
            "subset_count": f.subset_count,
            "pub_rate_chz": f.pub_rate_chz,
            "blocks": f.blocks.len(),
            "entries": f.blocks.iter().map(|b| b.entries.len()).sum::<usize>(),
            "producers": f.blocks.iter().map(|b| hex(&b.producer_id)).collect::<Vec<_>>(),
        })
    }

    /// Decodes one datagram of the session `ack` opened for `publisher`.
    ///
    /// # Errors
    /// A message for a datagram that is not NVTF, or one of another view or publisher.
    pub(crate) fn decode_frame(
        d: &[u8],
        ack: &Ack,
        publisher: &[u8; 16],
    ) -> Result<NvtfFrame, String> {
        let f =
            NvtfFrame::decode(d).map_err(|e| format!("a datagram is not an NVTF frame ({e:?})"))?;
        if f.view_id != ack.view_id {
            return Err("a datagram names another view than the hello-ack's".to_owned());
        }
        if &f.publisher_id != publisher {
            return Err("a datagram names another publisher than the ticket's".to_owned());
        }
        Ok(f)
    }

    /// The server certificate check: the end-entity certificate's SHA-256 must be the ticket answer's
    /// `endpoint_digest`, as WebTransport `serverCertificateHashes` does; no CA, no OS store, no name check.
    #[derive(Debug)]
    pub(crate) struct EndpointPin {
        digest: [u8; 32],
        provider: Arc<CryptoProvider>,
    }

    impl EndpointPin {
        /// A pin on `digest` under the aws-lc-rs provider.
        pub(crate) fn new(digest: [u8; 32], provider: Arc<CryptoProvider>) -> Self {
            Self { digest, provider }
        }
    }

    impl ServerCertVerifier for EndpointPin {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, end_entity.as_ref());
            if d.as_ref() == self.digest {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General(
                    "the endpoint certificate is not the one the ticket answer pins".into(),
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Err(rustls::Error::General("TLS 1.2 is not offered".into()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// The QUIC client configuration: TLS 1.3 only on aws-lc-rs, ALPN `h3`, no 0-RTT, the endpoint pinned by
    /// `digest`.
    ///
    /// # Errors
    /// A message when rustls or quinn refuse the configuration.
    pub(crate) fn quic_config(digest: [u8; 32]) -> Result<quinn::ClientConfig, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(EndpointPin::new(digest, provider)))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.enable_early_data = false; // SEAM-12 INV-NET-06: no 0-RTT
        let quic = QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
        Ok(quinn::ClientConfig::new(Arc::new(quic)))
    }

    /// The application close code of a session error, if it is one.
    fn close_code(e: &web_transport_quinn::SessionError) -> Option<u32> {
        match e {
            web_transport_quinn::SessionError::WebTransportError(
                web_transport_quinn::WebTransportError::Closed(code, _),
            ) => Some(*code),
            _ => None,
        }
    }

    /// The stderr line and exit of a session that ended with `e` (module docs: every one is exit 13).
    fn ended(e: &web_transport_quinn::SessionError, frames: u32, err: &mut impl Write) -> u8 {
        let _ = match close_code(e) {
            Some(code) => writeln!(err, "{} (after {frames} frame(s))", close_line(code)),
            None => writeln!(
                err,
                "nv-stxctl: racks fast: the session ended after {frames} frame(s), before --count or --duration: {e}"
            ),
        };
        EXIT_TRANSPORT
    }

    /// `racks fast`: the ticket over the pinned management connection, then the fast session (module docs).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run(
        r: &Remote,
        pin: MgmtPin,
        client: &UploadClient<'_>,
        namespace: &str,
        count: u32,
        duration_s: u64,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> u8 {
        let head = match sessions_head(client, namespace) {
            Ok(h) => h,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: {}", request_error(e, client.host_header));
                return EXIT_USAGE;
            }
        };
        let (status, body) = match exchange(r, pin, &[head.as_bytes(), SESSIONS_BODY]) {
            Ok(x) => x,
            Err(f) => {
                report_failure(r, &f, err);
                // a ticket is a short-lived credential, no state change (no audit code): never "outcome unknown"
                return transport_exit(&f, false);
            }
        };
        print_identity(r, pin, err);
        if !(200..300).contains(&status) {
            print_body(r, &body, out);
            let _ = writeln!(err, "HTTP {status}");
            return problem_exit(&body);
        }
        // the answer holds the ticket: it is never printed, whatever happens to it
        let answer = match parse_answer(&body) {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: racks fast: {e}; refused");
                return EXIT_INTERNAL;
            }
        };
        drop(body);
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: racks fast: no async runtime: {e}");
                return EXIT_INTERNAL;
            }
        };
        let bounds = (count, Duration::from_secs(duration_s));
        rt.block_on(session(&answer, bounds, r.output, out, err))
    }

    /// Writes `msg` as the command's failure line and returns `code`.
    fn fail(err: &mut impl Write, msg: String, code: u8) -> u8 {
        let _ = writeln!(err, "nv-stxctl: racks fast: {msg}");
        code
    }

    /// The fast session for `a`, until `bounds` (frames, the duration after the ack) or a failure.
    async fn session(
        a: &TicketAnswer,
        (count, duration): (u32, Duration),
        output: Output,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> u8 {
        let addr: SocketAddr = match a
            .url
            .socket_addrs(|| Some(443))
            .ok()
            .and_then(|v| v.into_iter().next())
        {
            Some(x) => x,
            None => {
                return fail(
                    err,
                    "the ticket answer's url names no reachable address".to_owned(),
                    EXIT_TRANSPORT,
                );
            }
        };
        let cfg = match quic_config(a.endpoint_digest) {
            Ok(c) => c,
            Err(e) => {
                return fail(
                    err,
                    format!("QUIC client configuration: {e}"),
                    EXIT_INTERNAL,
                );
            }
        };
        let local: SocketAddr = if addr.is_ipv6() {
            SocketAddr::from(([0u16; 8], 0))
        } else {
            SocketAddr::from(([0u8; 4], 0))
        };
        let mut ep = match quinn::Endpoint::client(local) {
            Ok(ep) => ep,
            Err(e) => return fail(err, format!("no UDP socket: {e}"), EXIT_TRANSPORT),
        };
        ep.set_default_client_config(cfg);
        let connecting = match ep.connect(addr, CERT_DNS_NAME) {
            Ok(c) => c,
            Err(e) => return fail(err, format!("QUIC to {addr}: {e}"), EXIT_TRANSPORT),
        };
        let conn = match tokio::time::timeout(SESSION_WAIT, connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                return fail(
                    err,
                    format!("QUIC handshake with {addr} refused: {e}"),
                    EXIT_TRANSPORT,
                );
            }
            Err(_) => {
                return fail(
                    err,
                    format!(
                        "the fast path is blocked: no QUIC handshake with {addr} within {} s (UDP to the endpoint \
                         unreachable); the 1 Hz `racks watch` view continues",
                        SESSION_WAIT.as_secs()
                    ),
                    EXIT_TRANSPORT,
                );
            }
        };
        // a native client: no Origin header (CP-020 refuses every browser session, close 0x0105)
        let s = match tokio::time::timeout(
            SESSION_WAIT,
            web_transport_quinn::Session::connect(conn, ConnectRequest::new(a.url.clone())),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return fail(
                    err,
                    format!("WebTransport session refused: {e}"),
                    EXIT_TRANSPORT,
                );
            }
            Err(_) => {
                return fail(
                    err,
                    "no WebTransport session within 5 s".to_owned(),
                    EXIT_TRANSPORT,
                );
            }
        };
        let code = frames(&s, a, (count, duration), output, out, err).await;
        s.close(0, b"done");
        let _ = tokio::time::timeout(CLOSE_WAIT, ep.wait_idle()).await;
        code
    }

    /// The hello, the ack and the datagrams of the established session `s`.
    async fn frames(
        s: &web_transport_quinn::Session,
        a: &TicketAnswer,
        (count, duration): (u32, Duration),
        output: Output,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> u8 {
        // SEAM-18 INV-TEL-29: the ticket is the first message on the first bidirectional stream, never in the URL
        let (mut send, mut recv) = match s.open_bi().await {
            Ok(p) => p,
            Err(e) => return ended(&e, 0, err),
        };
        if send.write_all(&hello(&a.ticket)).await.is_err() || send.finish().is_err() {
            let e = s.closed().await;
            return ended(&e, 0, err);
        }
        let raw = match tokio::time::timeout(SESSION_WAIT, recv.read_to_end(MAX_HELLO)).await {
            Ok(Ok(b)) => b,
            _ => {
                // a refusal closes the session with its code before any ack
                return match tokio::time::timeout(Duration::from_secs(2), s.closed()).await {
                    Ok(e) => ended(&e, 0, err),
                    Err(_) => {
                        let _ = writeln!(err, "nv-stxctl: racks fast: no hello-ack within 5 s");
                        EXIT_TRANSPORT
                    }
                };
            }
        };
        let ack = match parse_ack(&raw) {
            Ok(x) => x,
            Err(e) => {
                let _ = writeln!(err, "nv-stxctl: racks fast: {e}; refused");
                return EXIT_INTERNAL;
            }
        };
        let _ = match output {
            Output::Table => writeln!(out, "{}", ack_line(&ack)),
            Output::Json | Output::Agent | Output::Raw => writeln!(out, "{}", ack.raw),
        };
        let _ = out.flush();
        if ack.fast_source == FastSource::None {
            let _ = writeln!(
                err,
                "racks fast: the fast view has no live source (fast_source none); the 1 Hz `racks watch` view \
                 continues"
            );
            return 0;
        }
        let deadline = tokio::time::Instant::now() + duration;
        let mut seen: u32 = 0;
        loop {
            tokio::select! {
                d = s.read_datagram() => match d {
                    Ok(d) => {
                        let f = match decode_frame(&d, &ack, &a.publisher_id) {
                            Ok(f) => f,
                            Err(e) => {
                                let _ = writeln!(err, "nv-stxctl: racks fast: {e}; refused after {seen} frame(s)");
                                return EXIT_INTERNAL;
                            }
                        };
                        let _ = match output {
                            Output::Table => writeln!(out, "{}", frame_line(&f)),
                            Output::Json | Output::Agent | Output::Raw => writeln!(out, "{}", frame_json(&f)),
                        };
                        let _ = out.flush();
                        seen = seen.saturating_add(1);
                        if seen >= count {
                            let _ = writeln!(err, "racks fast: {seen} frame(s): --count reached");
                            return 0;
                        }
                    }
                    Err(e) => return ended(&e, seen, err),
                },
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
        if seen == 0 {
            let _ = writeln!(
                err,
                "nv-stxctl: racks fast: a live source sent no datagram within --duration (UDP datagrams blocked?); \
                 the 1 Hz `racks watch` view continues"
            );
            return EXIT_TRANSPORT;
        }
        let _ = writeln!(err, "racks fast: {seen} frame(s): --duration reached");
        0
    }
}

#[cfg(test)]
mod tests;
