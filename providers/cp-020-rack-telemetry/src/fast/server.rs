//! The WebTransport listener of the fast channel (feature `quic`; SEAM-12 `lb.telemetry.wt` 0x0013, ALPN `h3`, TLS
//! policy `tls.quic`; SEAM-18 §3.22 session protocol) on the pinned stack `web-transport-quinn` 0.13 + `quinn` 0.11 +
//! rustls on aws-lc-rs (OD-TEL-06 interim), the WP-M0-14 prototypes' patterns.
//!
//! - **Socket.** INTERIM, as nv-stx-lb's `lb.s3` (SEAM-12 INV-NET-05, owed to the P4b IP `Binder`): [`bind`] binds
//!   the one explicit address the unit's environment names, refusing an unspecified address and port 0
//!   (INV-NET-01); no address, no listener, and the sessions route answers `ERR_FEATURE_DISABLED`.
//! - **TLS.** TLS 1.3 only, ALPN `h3`, no 0-RTT (INV-NET-06), the hub's current certificate per handshake, so a
//!   rotation needs no restart ([`super::FastHub::rotate_if_due`], checked every [`ROTATION_CHECK`]).
//! - **Pre-authentication** (#2566 review MED; SEAM-12 INV-NET-18). An accepted `Incoming` first takes a
//!   pre-authentication slot ([`super::MAX_PREAUTH`]; at the cap it is refused before its handshake). Everything up
//!   to a verified ticket, the QUIC handshake, the WebTransport `CONNECT`, the session's establishment, the first
//!   bidirectional stream and the hello, must finish within [`super::PREAUTH_DEADLINE`] of the accept: a connection
//!   not established by then is dropped, an established session is closed `0x0101`. Nothing in this phase holds a
//!   session slot.
//! - **Session.** After establishment an `Origin` header is `0x0105` (browsers are refused until an origin allowlist
//!   exists, XO ruling 3), then the hello on the first bidirectional stream, at most [`super::MAX_HELLO`] bytes
//!   ([`super::parse_hello`], [`super::FastHub::verify`]). Only a verified ticket takes a session slot (the ceiling
//!   [`super::MAX_SESSIONS`], else `0x0108`) and gives its pre-authentication slot back; then datagram support
//!   (`0x010A`). Every refusal closes with its code before any datagram. Then `hello-ack` and, with a live source,
//!   one NVTF datagram per 33.333 ms tick on absolute deadlines
//!   (a late tick is skipped, never back-filled: INV-TEL-24), the blocks of the ticket's scope only. The session is
//!   closed `0x0102` when its ticket expires (refresh is a later slice).
//! - **Logs.** The close code and the scope's namespace only; never the ticket, key or signature (INV-TEL-07).

use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use nv_stx_telemetry::live::frames::{
    NvtfFrame, ProducerBlock, UNCERT_UNQUALIFIED, WALL_UNKNOWN, nvtf_flags,
};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde_json::json;

use super::{Admitted, FastHub, MAX_DATAGRAM, MAX_HELLO, PERIOD_US, close, hex};

/// How often the certificate's age is checked against [`super::CERT_ROTATE_AFTER_S`].
pub const ROTATION_CHECK: Duration = Duration::from_secs(60);

/// The publication period in nanoseconds: 33.333 ms [ARCH] (MVP §16 L1187).
pub const PERIOD_NS: u64 = PERIOD_US * 1_000;

/// The NVTF header and a producer block header, in bytes (SEAM-18 §3.20, §3.22).
const NVTF_HEADER: usize = 120;
const BLOCK_HEADER: usize = 64;
const ENTRY: usize = 32;

/// The one address of the fast listener, or why it is refused.
///
/// # Errors
/// `InvalidInput` for an unspecified address or port 0 (SEAM-12 INV-NET-01: no wildcard, no chosen port), or the
/// bind's own error.
pub fn bind(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    if addr.ip().is_unspecified() || addr.port() == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the fast listener needs an explicit address and port, never a wildcard",
        ));
    }
    UdpSocket::bind(addr)
}

/// The hub's certificate per handshake: a rotated certificate is served by the next handshake.
#[derive(Debug)]
struct Resolver {
    hub: Arc<FastHub>,
    cache: Mutex<Option<([u8; 32], Arc<CertifiedKey>)>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let cert = self.hub.cert();
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((d, ck)) = cache.as_ref()
            && *d == cert.digest
        {
            return Some(Arc::clone(ck));
        }
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.pkcs8().to_vec()));
        let signer = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key).ok()?;
        let ck = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(cert.der.clone())],
            signer,
        ));
        *cache = Some((cert.digest, Arc::clone(&ck)));
        Some(ck)
    }
}

/// The QUIC endpoint over `socket` with the hub's certificate resolver. Needs a tokio runtime.
///
/// # Errors
/// A TLS configuration or endpoint error.
pub fn endpoint(socket: UdpSocket, hub: &Arc<FastHub>) -> std::io::Result<quinn::Endpoint> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver {
            hub: Arc::clone(hub),
            cache: Mutex::new(None),
        }));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // SEAM-12 INV-NET-06: no 0-RTT on any listener, QUIC included
    tls.max_early_data_size = 0;
    let quic = QuicServerConfig::try_from(tls).map_err(std::io::Error::other)?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quinn::ServerConfig::with_crypto(Arc::new(quic))),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
}

/// Accepts sessions on `endpoint` until it closes, and rotates the certificate when due.
pub async fn serve(endpoint: quinn::Endpoint, hub: Arc<FastHub>) {
    let rotation = {
        let hub = Arc::clone(&hub);
        tokio::spawn(async move {
            let mut every = tokio::time::interval(ROTATION_CHECK);
            loop {
                every.tick().await;
                if hub.rotate_if_due().is_err() {
                    tracing::warn!(
                        provider = "cp-020",
                        "fast endpoint: certificate rotation failed; retried at the next check"
                    );
                }
            }
        })
    };
    while let Some(incoming) = endpoint.accept().await {
        // SEAM-12 INV-NET-18 (XO ruling, 15 November 2026: pre-auth exhaustion is MAJOR once reachable): an Initial
        // whose source address is not validated costs no pre-authentication slot. It is answered with a stateless
        // QUIC Retry, so a spoofed or half-open Initial holds nothing; only a peer that echoes the Retry token (and so
        // receives at its address) reaches the cap below
        if !incoming.remote_address_validated() {
            if let Err(e) = incoming.retry() {
                // unreachable by quinn's contract (an unvalidated address may always be retried); refuse, hold nothing
                e.into_incoming().refuse();
            }
            continue;
        }
        // SEAM-12 INV-NET-18: at most MAX_PREAUTH connections without a verified ticket; one more is refused before
        // its handshake, and holds nothing
        let Some(preauth) = hub.try_preauth() else {
            tracing::debug!(
                provider = "cp-020",
                "fast endpoint: pre-authentication cap reached; a connection was refused"
            );
            incoming.refuse();
            continue;
        };
        tokio::spawn(session(incoming, Arc::clone(&hub), preauth));
    }
    rotation.abort();
}

/// Runs [`serve`] on its own thread with a current-thread tokio runtime (the provider's other loops are blocking).
///
/// # Errors
/// The runtime, endpoint or thread could not be made.
pub fn spawn(socket: UdpSocket, hub: Arc<FastHub>) -> std::io::Result<std::thread::JoinHandle<()>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let ep = {
        let _g = rt.enter();
        endpoint(socket, &hub)?
    };
    std::thread::Builder::new()
        .name("cp020-fast".to_owned())
        .spawn(move || rt.block_on(serve(ep, hub)))
}

async fn refuse(session: &web_transport_quinn::Session, code: u32, why: &'static str) {
    tracing::info!(
        provider = "cp-020",
        close = code,
        why,
        "fast session refused"
    );
    session.close(code, why.as_bytes());
    let _ = tokio::time::timeout(Duration::from_secs(1), session.closed()).await;
}

async fn session(incoming: quinn::Incoming, hub: Arc<FastHub>, preauth: super::PreAuthSlot) {
    let deadline = tokio::time::Instant::now() + super::PREAUTH_DEADLINE;
    // SEAM-12 INV-NET-18: the handshake, the CONNECT and the establishment are bounded by the pre-authentication
    // deadline; past it the handshake is abandoned or the connection closed, and no session slot was ever taken
    let Ok(Ok(conn)) = tokio::time::timeout_at(deadline, async { incoming.await }).await else {
        tracing::debug!(
            provider = "cp-020",
            "fast endpoint: a handshake did not finish within the pre-authentication deadline"
        );
        return;
    };
    let established = tokio::time::timeout_at(deadline, async {
        let request = web_transport_quinn::Request::accept(conn.clone())
            .await
            .ok()?;
        let browser = request.connect().headers.contains_key(http::header::ORIGIN);
        // accept, then close with a code, so the client can observe why (SEAM-18 §3.22 close codes)
        let session = request.ok().await.ok()?;
        Some((session, browser))
    })
    .await;
    let Ok(Some((session, browser))) = established else {
        tracing::debug!(
            provider = "cp-020",
            "fast endpoint: a connection was closed before its session was established"
        );
        conn.close(
            quinn::VarInt::from_u32(0),
            b"no session within the pre-authentication deadline",
        );
        return;
    };
    // XO ruling 3: until an origin allowlist exists, a browser session is refused
    if browser {
        return refuse(&session, close::ORIGIN_REJECTED, "origin rejected").await;
    }
    // SEAM-18 INV-TEL-29: the ticket is the first message on the first bidirectional stream, within the
    // pre-authentication deadline (inside §3.22's 5 s bound)
    let hello = tokio::time::timeout_at(deadline, async {
        let (send, mut recv) = session.accept_bi().await.ok()?;
        let raw = recv.read_to_end(MAX_HELLO).await.ok()?;
        Some((send, raw))
    })
    .await;
    let Ok(Some((mut send, raw))) = hello else {
        return refuse(&session, close::TICKET_INVALID, "no hello").await;
    };
    let admitted = match super::parse_hello(&raw).and_then(|t| hub.verify(&t)) {
        Ok(a) => a,
        Err(code) => return refuse(&session, code, "ticket refused").await,
    };
    // the session slot is taken only after a verified ticket (#2566 review MED); the pre-authentication slot goes back
    let Some(_slot) = hub.try_session() else {
        return refuse(&session, close::CEILING, "session ceiling reached").await;
    };
    drop(preauth);
    // SEAM-12 INV-NET-22: a session that cannot carry unreliable datagrams is never the fast channel (SEAM-18 §3.22)
    let max = session.max_datagram_size().min(MAX_DATAGRAM);
    if max <= NVTF_HEADER {
        return refuse(&session, close::NO_DATAGRAMS, "no datagrams").await;
    }
    let mut view = [0u8; 8];
    if aws_lc_rs::rand::fill(&mut view).is_err() {
        return refuse(&session, close::DRAINING, "no view id").await;
    }
    let view_id = u64::from_be_bytes(view);
    let live = hub.source().is_live();
    let ack = json!({
        "type": "hello-ack",
        "view_id": hex(&view),
        "max_datagram": max,
        "period_us": PERIOD_US,
        "publisher_boot": hex(&hub.boot()),
        "fast_source": if live { "live" } else { "none" },
    });
    if send.write_all(ack.to_string().as_bytes()).await.is_err() || send.finish().is_err() {
        return;
    }
    tracing::info!(
        provider = "cp-020",
        fast_source = if live { "live" } else { "none" },
        "fast session admitted"
    );
    let remaining = Duration::from_nanos(admitted.expires.saturating_sub(hub.now_ns()));
    let expiry = tokio::time::sleep(remaining);
    tokio::pin!(expiry);
    if !live {
        // task 4: no live producer, so no datagram; the 1 Hz SSE view goes on
        tokio::select! {
            () = &mut expiry => refuse(&session, close::EXPIRED, "ticket expired").await,
            _ = session.closed() => {}
        }
        return;
    }
    tokio::select! {
        () = &mut expiry => refuse(&session, close::EXPIRED, "ticket expired").await,
        _ = session.closed() => {}
        () = publish(&session, &hub, &admitted, view_id, max) => {}
    }
}

/// One NVTF datagram set per tick on absolute deadlines from the session's start; returns only if a send fails for
/// a closed session.
async fn publish(
    session: &web_transport_quinn::Session,
    hub: &FastHub,
    admitted: &Admitted,
    view_id: u64,
    max: usize,
) {
    let start = tokio::time::Instant::now();
    let mut tick: u64 = 0;
    let mut frame_seq: u64 = 0;
    let mut sent: VecDeque<tokio::time::Instant> = VecDeque::new();
    let boot = hub.boot();
    let nonce = u32::from_be_bytes([boot[0], boot[1], boot[2], boot[3]]);
    loop {
        tick = tick.saturating_add(1);
        let deadline = start + Duration::from_nanos(tick.saturating_mul(PERIOD_NS));
        tokio::time::sleep_until(deadline).await;
        // SEAM-18 INV-TEL-24: a tick whose deadline already passed by a whole period is skipped, never repeated
        let late = tokio::time::Instant::now().saturating_duration_since(deadline);
        let skip = u64::try_from(late.as_nanos() / u128::from(PERIOD_NS)).unwrap_or(u64::MAX);
        tick = tick.saturating_add(skip);
        let blocks = hub.source().blocks(&admitted.scope, tick);
        if blocks.is_empty() {
            continue;
        }
        let now = tokio::time::Instant::now();
        while sent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(1))
        {
            sent.pop_front();
        }
        sent.push_back(now);
        let rate_chz = u16::try_from(sent.len().saturating_mul(100)).unwrap_or(u16::MAX);
        let subsets = pack(blocks, max);
        let count = u16::try_from(subsets.len()).unwrap_or(u16::MAX);
        for (i, blocks) in subsets.into_iter().enumerate() {
            let index = u16::try_from(i).unwrap_or(u16::MAX);
            frame_seq = frame_seq.saturating_add(1);
            let frame = NvtfFrame {
                flags: if index.saturating_add(1) == count {
                    nvtf_flags::LAST_SUBSET
                } else {
                    0
                },
                view_id,
                publisher_id: hub.publisher_id(),
                // interim: no persisted start counter yet; the nonce tells starts apart
                publisher_boot_seq: 0,
                publisher_boot_nonce: nonce,
                frame_seq,
                // no assignment authority yet (OD-TEL-20): no shard, generation or revisions to name
                shard_id: [0; 16],
                assignment_generation: 0,
                topology_revision: 0,
                dictionary_revision: 0,
                reporting_rack_ix: 0,
                subset_index: index,
                subset_count: count,
                publish_wall_ns: WALL_UNKNOWN,
                publish_clock_uncert_us: UNCERT_UNQUALIFIED,
                pub_rate_chz: rate_chz,
                blocks,
            };
            let Ok(bytes) = frame.encode_with_limit(max) else {
                tracing::debug!(
                    provider = "cp-020",
                    "fast session: a subset over the limit was not sent"
                );
                continue;
            };
            // a full send buffer drops the datagram (best effort); a closed session ends the loop
            if let Err(web_transport_quinn::SessionError::ConnectionError(_)) =
                session.send_datagram(Bytes::from(bytes))
            {
                return;
            }
        }
    }
}

/// Packs `blocks` into self-contained subsets of at most `max` bytes each (SEAM-18 §3.22: no frame-wide
/// reassembly, no IP fragmentation). A block that cannot fit any datagram alone is left out.
fn pack(blocks: Vec<ProducerBlock>, max: usize) -> Vec<Vec<ProducerBlock>> {
    let room = max.saturating_sub(NVTF_HEADER);
    let mut out: Vec<Vec<ProducerBlock>> = Vec::new();
    let mut cur: Vec<ProducerBlock> = Vec::new();
    let mut used = 0usize;
    for b in blocks {
        let size = BLOCK_HEADER.saturating_add(b.entries.len().saturating_mul(ENTRY));
        if size > room {
            continue;
        }
        if used.saturating_add(size) > room {
            out.push(std::mem::take(&mut cur));
            used = 0;
        }
        used = used.saturating_add(size);
        cur.push(b);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_telemetry::live::frames::{ClockState, Coverage};
    use nv_stx_telemetry::live::traffic::{
        ByteBasis, CounterKey, KeyLevel, TrafficClass, TransferPurpose,
    };

    fn block(entries: usize) -> ProducerBlock {
        ProducerBlock {
            producer_id: [1; 16],
            boot_seq: 1,
            boot_nonce: 1,
            sample_seq: 1,
            interval_start_wall_ns: WALL_UNKNOWN,
            interval_end_wall_ns: WALL_UNKNOWN,
            interval_len_us: 33_333,
            clock_uncert_us: UNCERT_UNQUALIFIED,
            coverage: Coverage::SparseComplete,
            clock_state: ClockState::Unqualified,
            flags: 0,
            missed_ticks: 0,
            entries: vec![
                nv_stx_telemetry::live::frames::Entry {
                    key: CounterKey {
                        src_ix: 0,
                        dst_ix: 1,
                        class: TrafficClass::EncodedChunkFetch,
                        purpose: TransferPurpose::Foreground,
                        transport: 0,
                        basis: ByteBasis::Payload,
                        level: KeyLevel::NodeEdge,
                    },
                    kind: nv_stx_telemetry::live::frames::EntryKind::Gauge,
                    unit: nv_stx_telemetry::live::frames::Unit::Bytes,
                    aux: 0,
                    v1: 1,
                    v2: 0,
                };
                entries
            ],
        }
    }

    #[test]
    fn subsets_stay_within_the_datagram_and_an_oversize_block_is_left_out() {
        // 980 bytes of room after the header: 64 + 32 * 20 = 704 and 64 + 32 * 5 = 224 fit together (928); a second
        // 704 does not, so it starts the next subset; 64 + 32 * 40 = 1,344 fits no datagram and is left out
        let subsets = pack(vec![block(20), block(5), block(20), block(40)], 1_100);
        assert_eq!(subsets.len(), 2);
        assert_eq!(subsets[0].len(), 2);
        assert_eq!(subsets[1].len(), 1);
        for s in &subsets {
            let f = NvtfFrame {
                flags: 0,
                view_id: 1,
                publisher_id: [0; 16],
                publisher_boot_seq: 0,
                publisher_boot_nonce: 0,
                frame_seq: 1,
                shard_id: [0; 16],
                assignment_generation: 0,
                topology_revision: 0,
                dictionary_revision: 0,
                reporting_rack_ix: 0,
                subset_index: 0,
                subset_count: 1,
                publish_wall_ns: WALL_UNKNOWN,
                publish_clock_uncert_us: UNCERT_UNQUALIFIED,
                pub_rate_chz: 0,
                blocks: s.clone(),
            };
            assert!(f.encode_with_limit(1_100).is_ok());
        }
    }

    #[test]
    fn a_wildcard_address_is_refused() {
        let e = bind("0.0.0.0:7480".parse().unwrap()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        let e = bind("[::]:7480".parse().unwrap()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
        let e = bind("127.0.0.1:0".parse().unwrap()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }
}
