//! The lb's `lb.s3` listener (WP-D0-16 P5-3d-0; plan `PLANS/implementation/notes/WP-D0-16-P5-3c-lb-ready.md` §0 and
//! P5-3d-0). Every build (S1.23): a bed serves its `identity.files` certificate through nv-stx-net's bed-file resolver
//! ([`Inputs::load`]), a product build its `identity.store` endpoint certificate through SEAM-13's `EndpointResolver`
//! ([`Inputs::endpoint`]), both into nv-stx-net's `tls.s3` configuration unchanged.
//!
//! Until P5-3d (the S3 pipeline to storage) the listener serves no object: every request gets one HTTP/1.1 `503
//! ServiceUnavailable` and the connection closes ([`respond`]). No provider code is linked for it and nothing
//! S3-specific is parsed (the operator's standing order of 3 November 2026), so it works in the zero-plugin bed build.
//!
//! In order:
//! 1. [`Inputs::load`], at load (a refusal is exit 78, before any HELLO or bind): the SNI names from the `lb.s3` leaf's
//!    SAN, nv-stx-net's bed-file resolver, nv-stx-net's `tls.s3` configuration and the SEAM-12 §3.4 bind plan;
//! 2. [`bind`], after the storage session is Ready (XO D-R2's interim bind, until the P4b `Binder`); an absent address
//!    is first waited for with the sessions closed ([`bind_when_present`] over [`address_present`], WP-D0-04 task 5);
//! 3. [`run`]: the accept loop, behind the interim pre-authentication gate ([`gate`]).

use core::convert::Infallible;
use std::net::SocketAddr;
#[cfg(feature = "bed-file-identity")]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::{ErrorCode, net as net_codes};
use nv_stx_net::bind::{BindPlan, plan_bind};
use nv_stx_net::plane::{IfName, InterfaceClass, NetProfile, NodeNetworkConfig};
use nv_stx_net::registry::ListenerSpec;
#[cfg(feature = "bed-file-identity")]
use nv_stx_net::tls::CertResolver;
#[cfg(feature = "bed-file-identity")]
use nv_stx_net::tls::bed_file::{BedFile, BedFileError, BedFileResolver};
use nv_stx_net::tls::{ServerIdentity, TlsPolicyId, server_config};
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::NodeId;
#[cfg(feature = "bed-file-identity")]
use rustls::pki_types::CertificateDer;
#[cfg(feature = "bed-file-identity")]
use rustls::pki_types::pem::PemObject as _;
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

#[cfg(feature = "bed-file-identity")]
use crate::admission;
use crate::config::{LB_S3, LbConfig, LbConfigError, field};

pub(crate) mod gate;
pub(crate) mod held;
pub(crate) mod hello;
pub(crate) mod respond;

pub(crate) use gate::Limits;

/// The listener's registry name (SEAM-12 §3.3 0x0010).
pub(crate) const LB_S3_NAME: &str = "lb.s3";
/// SEAM-12 §3.7: the `s3` class's accept backlog.
pub(crate) const ACCEPT_BACKLOG: u32 = 1_024;
/// How long the accept loop waits after an accept error (EMFILE, ENFILE, ENOBUFS, ...) before it accepts again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
/// The largest `lb.s3` chain file read for its SAN (a leaf and an issuer or two are a few KiB).
#[cfg(feature = "bed-file-identity")]
const CHAIN_CAP: usize = 64 * 1024;
/// SEAM-12 §3.2: the effective-config schema of a `NodeNetworkConfig`.
const NODE_NETWORK_SCHEMA: u16 = 1;

#[cfg(feature = "bed-file-identity")]
const K_CHAIN: &str = "identity.files.s3_cert_chain";
#[cfg(feature = "bed-file-identity")]
const K_KEY: &str = "identity.files.s3_key";

/// The SEAM-12 §3.2 profile `lb.s3` is planned under: the bed's single-node development profile, `Production` in a
/// product build (S1.23).
#[cfg(feature = "bed-file-identity")]
pub(crate) const PROFILE: NetProfile = NetProfile::SingleNodeDevelopment;
/// The SEAM-12 §3.2 profile `lb.s3` is planned under: the bed's single-node development profile, `Production` in a
/// product build (S1.23).
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) const PROFILE: NetProfile = NetProfile::Production;

/// SEAM-12 §3.3 row 0x0010 `lb.s3`, read from nv-stx-net's generated `LISTENERS` table (WP-D0-16 P4a-2); `None`
/// only if the registry lost the row. The tests hold it to the seam document's row.
pub(crate) fn lb_s3_spec() -> Option<&'static ListenerSpec> {
    nv_stx_net::registry::listener(LB_S3)
}

/// The class of the `lb.s3` interface for §3.4 step 4. Interim, by name, until the SEAM-26 inventory supplies it (plan
/// §3 SEAM-12 question): the RShim interfaces are `Platform`, the out-of-band port `Management`, anything else
/// `Ordinary` (on `generic-host` the Platform plane is empty, SEAM-12 §3.20).
pub(crate) fn interface_class(i: &IfName) -> InterfaceClass {
    // SEAM-12 INV-NET-23: interim, judged on the configured name until the inventory's class exists: RShim/tmfifo is
    // never bound
    if i.as_str().starts_with("tmfifo_net") {
        InterfaceClass::Platform
    } else if i.as_str().starts_with("oob_net") {
        InterfaceClass::Management
    } else {
        InterfaceClass::Ordinary
    }
}

/// Why the listener's inputs were refused at load.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoadError {
    /// A configuration or file refusal: exit 78.
    Config(LbConfigError),
    /// rustls refused nv-stx-net's `tls.s3` configuration: an internal fault, exit 70.
    Internal(&'static str),
}

impl From<LbConfigError> for LoadError {
    fn from(e: LbConfigError) -> LoadError {
        LoadError::Config(e)
    }
}

/// The listener's load-time inputs.
pub(crate) struct Inputs {
    /// The planned address and port (§3.4 steps 3 and 6).
    pub(crate) addr: SocketAddr,
    /// The plane binding's interface.
    pub(crate) interface: IfName,
    /// `tls.s3` over the bed resolver.
    pub(crate) acceptor: TlsAcceptor,
    /// How many SNI names the resolver serves (never the names: they are endpoint aliases).
    pub(crate) names: usize,
}

/// The DNS names in the SAN of the first certificate of the PEM chain at `path`, and that certificate. The file is read
/// as the trust bundle is (regular file, no symlink, bounded).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn chain_names(path: &Path) -> Result<(Vec<String>, Vec<u8>), LbConfigError> {
    let (f, _) = admission::open_regular(path, K_CHAIN)?;
    let pem = admission::read_bounded(f, CHAIN_CAP, K_CHAIN, "larger than 65536 bytes")?;
    let leaf = CertificateDer::pem_slice_iter(&pem)
        .next()
        .ok_or(field(K_CHAIN, "holds no certificate"))?
        .map_err(|_| field(K_CHAIN, "is not well-formed PEM"))?;
    let names = san_dns_names(leaf.as_ref())?;
    Ok((names, leaf.as_ref().to_vec()))
}

/// The DNS names of a DER certificate's SAN, in SAN order. None is a refusal: the endpoint would serve nobody.
#[cfg(feature = "bed-file-identity")]
pub(crate) fn san_dns_names(der: &[u8]) -> Result<Vec<String>, LbConfigError> {
    let cert = CertificateDer::from(der);
    let ee = webpki::EndEntityCert::try_from(&cert)
        .map_err(|_| field(K_CHAIN, "the leaf is not a well-formed X.509 certificate"))?;
    // SEAM-12 INV-NET-25: the served names are exactly the leaf's DNS names (no IP, no default), so an SNI the leaf
    // does not cover gets no certificate
    let names: Vec<String> = ee.valid_dns_names().map(str::to_owned).collect();
    if names.is_empty() {
        return Err(field(
            K_CHAIN,
            "the leaf has no DNS name in its SAN (SNI needs one; an IP SAN cannot be an SNI)",
        ));
    }
    Ok(names)
}

/// The configuration refusal for a bed-resolver error.
#[cfg(feature = "bed-file-identity")]
fn bed_refusal(e: &BedFileError) -> LbConfigError {
    let (key, rule) = match e {
        BedFileError::NoNames => (K_CHAIN, "the leaf has no DNS name in its SAN"),
        BedFileError::WildcardName(_) => (
            K_CHAIN,
            "a SAN DNS name is a wildcard (SNI names are served whole)",
        ),
        BedFileError::InvalidName(_) => (K_CHAIN, "a SAN DNS name is not a valid DNS name"),
        BedFileError::Unreadable(BedFile::CertChain) => (K_CHAIN, "cannot be read"),
        BedFileError::TooLarge(BedFile::CertChain) => (K_CHAIN, "larger than 1 MiB"),
        BedFileError::Unreadable(_) => (K_KEY, "cannot be read"),
        BedFileError::TooLarge(_) => (K_KEY, "larger than 1 MiB"),
        BedFileError::KeyNotRegularFile => (K_KEY, "must be a regular file (no symlink)"),
        BedFileError::KeyPermissions => (K_KEY, "must be mode 0600 or tighter"),
        BedFileError::KeyOwner => (K_KEY, "must be owned by the lb's uid"),
        BedFileError::KeyOwnerUnknown => (
            K_KEY,
            "cannot establish file ownership (this process's uid is unmapped)",
        ),
        BedFileError::KeyChanged => (K_KEY, "changed between its check and its open"),
        BedFileError::NoCertificate => (K_CHAIN, "holds no certificate"),
        BedFileError::ChainMalformed => (K_CHAIN, "is not well-formed PEM"),
        BedFileError::KeyMalformed => (K_KEY, "holds no PEM private key"),
        BedFileError::KeyUnsupported => (K_KEY, "the key type is not supported"),
        BedFileError::KeyMismatch => (K_KEY, "is not the key of the leaf certificate"),
        _ => (K_KEY, "refused by the bed resolver"),
    };
    field(key, rule)
}

/// SEAM-12 §3.4 steps 2-4 and 6 for `lb.s3` (`plan_bind`), on the node configuration the lb's config describes.
pub(crate) fn plan(cfg: &LbConfig, node: NodeId) -> Result<(SocketAddr, IfName), LbConfigError> {
    let config_generation =
        ConfigGeneration::new(cfg.generation).ok_or(field("generation", "must be non-zero"))?;
    let node_cfg = NodeNetworkConfig {
        schema: NODE_NETWORK_SCHEMA,
        node_id: node,
        config_generation,
        profile: PROFILE,
        planes: vec![cfg.frontend.clone()],
        collapses: Vec::new(),
        listener_overrides: vec![cfg.lb_s3.clone()],
    };
    let class = interface_class(&cfg.frontend.interface);
    // SEAM-12 INV-NET-01: the plan is nv-stx-net's; a wildcard or absent address, or a forbidden plane, is refused here
    let spec = lb_s3_spec().ok_or(field(
        "net.listeners.lb_s3",
        "lb.s3 is not in the SEAM-12 listener registry",
    ))?;
    match plan_bind(spec, &node_cfg, class, 0) {
        Ok(BindPlan::Inet { addr, interface }) => Ok((addr, interface)),
        Ok(BindPlan::Unix { .. } | BindPlan::Skip) => {
            Err(field("net.listeners.lb_s3", "lb.s3 has no TCP bind plan"))
        }
        Err(e) => Err(field(
            "net.frontend",
            e.code().name().unwrap_or("NET_BIND_REFUSED"),
        )),
    }
}

impl Inputs {
    /// The listener's inputs from the configuration, for the node of the lb's admission decision.
    ///
    /// # Errors
    /// [`LoadError::Config`] for a refused file, name or bind plan; [`LoadError::Internal`] if rustls refuses the
    /// `tls.s3` configuration.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn load(cfg: &LbConfig, node: NodeId) -> Result<Inputs, LoadError> {
        let (names, leaf) = chain_names(&cfg.identity.s3_cert_chain)?;
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let resolver =
            BedFileResolver::load(&cfg.identity.s3_cert_chain, &cfg.identity.s3_key, &refs)
                .map_err(|e| LoadError::Config(bed_refusal(&e)))?;
        // The chain file is read twice (here for the SAN, by the resolver for the TLS chain): the leaf it serves must
        // be the one whose SAN gave the names, or the file changed between the reads
        let served = names
            .first()
            .and_then(|n| resolver.resolve(n))
            .and_then(|ck| ck.cert.first().map(|c| c.as_ref() == leaf.as_slice()));
        if served != Some(true) {
            return Err(LoadError::Config(field(
                K_CHAIN,
                "changed while it was read",
            )));
        }
        let names = resolver.names().len();
        // SEAM-12 INV-NET-06: nv-stx-net's tls.s3 configuration as it is: TLS 1.3, no early data, SNI required
        let tls = server_config(
            TlsPolicyId::S3,
            ServerIdentity::Endpoints(Arc::new(resolver)),
        )
        .map_err(|_| LoadError::Internal("nv-stx-net's tls.s3 configuration"))?;
        let (addr, interface) = plan(cfg, node)?;
        Ok(Inputs {
            addr,
            interface,
            acceptor: TlsAcceptor::from(Arc::new(tls)),
            names,
        })
    }

    /// A product build's listener inputs (S1.23): the `identity.store` endpoint certificate `admission::load_endpoint`
    /// verified at load, which answers its one alias only (SEAM-12 INV-NET-25), into nv-stx-net's `tls.s3`
    /// configuration unchanged; the bind plan under the `Production` profile.
    ///
    /// # Errors
    /// [`LoadError::Config`] for a refused bind plan; [`LoadError::Internal`] if rustls refuses the `tls.s3`
    /// configuration.
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) fn endpoint(
        cfg: &LbConfig,
        node: NodeId,
        resolver: nv_stx_identity::endpoint::EndpointResolver,
    ) -> Result<Inputs, LoadError> {
        // SEAM-12 INV-NET-06: nv-stx-net's tls.s3 configuration as it is: TLS 1.3, no early data, SNI required
        let tls = server_config(
            TlsPolicyId::S3,
            ServerIdentity::Endpoints(Arc::new(resolver)),
        )
        .map_err(|_| LoadError::Internal("nv-stx-net's tls.s3 configuration"))?;
        let (addr, interface) = plan(cfg, node)?;
        Ok(Inputs {
            addr,
            interface,
            acceptor: TlsAcceptor::from(Arc::new(tls)),
            // the resolver serves its one configured alias
            names: 1,
        })
    }
}

/// Why the `lb.s3` socket could not be bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindError {
    /// `EADDRINUSE`: `NET_BIND_PORT_IN_USE`.
    InUse,
    /// `EADDRNOTAVAIL`: `NET_BIND_ADDRESS_ABSENT`.
    AddressAbsent,
    /// `EACCES`: a privileged port without `CAP_NET_BIND_SERVICE`.
    Denied,
    /// Any other socket error.
    Other(std::io::ErrorKind),
}

impl BindError {
    fn from_io(e: &std::io::Error) -> BindError {
        match e.kind() {
            std::io::ErrorKind::AddrInUse => BindError::InUse,
            std::io::ErrorKind::AddrNotAvailable => BindError::AddressAbsent,
            std::io::ErrorKind::PermissionDenied => BindError::Denied,
            k => BindError::Other(k),
        }
    }

    /// The registered code, when one fits.
    pub(crate) fn code(self) -> Option<ErrorCode> {
        match self {
            BindError::InUse => Some(net_codes::NET_BIND_PORT_IN_USE),
            BindError::AddressAbsent => Some(net_codes::NET_BIND_ADDRESS_ABSENT),
            BindError::Denied | BindError::Other(_) => None,
        }
    }

    /// The exit status (plan P5-3d-0 "Bind errors", §6 M14): 78 for the port in use (`after_change`: never a restart
    /// loop), an absent address (§3.4 step 5) and a privileged port; 70 for anything else. At start an absent address
    /// is waited out instead ([`bind_when_present`]), so its 78 is never the start path's exit.
    pub(crate) fn exit_code(self) -> u8 {
        match self {
            BindError::InUse | BindError::AddressAbsent | BindError::Denied => 78,
            BindError::Other(_) => crate::session::EXIT_SOFTWARE,
        }
    }

    /// Logs the refusal (SEAM-18 fields; the address is the lb's own configuration, not a client's).
    pub(crate) fn log(self, addr: SocketAddr) {
        tracing::error!(
            listener = LB_S3_NAME,
            %addr,
            err.code = self.code().and_then(ErrorCode::name),
            error = ?self,
            "lb.s3 cannot be bound; never another address or port"
        );
    }
}

/// Binds `lb.s3` on the planned address and listens ([`bind_socket`], then [`listen`]).
///
/// # Errors
/// The [`BindError`] of the socket call that failed.
pub(crate) fn bind(addr: SocketAddr) -> Result<TcpListener, BindError> {
    listen(bind_socket(addr)?)
}

/// Listens on a socket [`bind_socket`] bound.
///
/// # Errors
/// The [`BindError`] of `listen`.
pub(crate) fn listen(sock: TcpSocket) -> Result<TcpListener, BindError> {
    sock.listen(ACCEPT_BACKLOG)
        .map_err(|e| BindError::from_io(&e))
}

/// Whether the planned address is on this host now: a probe socket is bound and dropped, never listened on (WP-D0-04
/// task 5). Only `AddressAbsent` is an error; any other refusal is left to the bind proper, which reports it as
/// before.
///
/// # Errors
/// [`BindError::AddressAbsent`].
pub(crate) fn address_present(addr: SocketAddr) -> Result<(), BindError> {
    match bind_socket(addr) {
        Err(BindError::AddressAbsent) => Err(BindError::AddressAbsent),
        Ok(_) | Err(_) => Ok(()),
    }
}

/// Creates the `lb.s3` socket and binds it to the planned address, without listening.
///
/// # Errors
/// The [`BindError`] of the socket call that failed.
pub(crate) fn bind_socket(addr: SocketAddr) -> Result<TcpSocket, BindError> {
    let e = |e: std::io::Error| BindError::from_io(&e);
    // SEAM-12 INV-NET-05: interim (XO D-R2): the plan is nv-stx-net's plan_bind; this socket is created here until the
    // P4b Binder, which adds §3.4 step 5 (the address on the named interface) and step 9 (the inventory and audit)
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(e)?;
    // §3.4 step 7: SO_REUSEADDR for TCP only; no SO_REUSEPORT, no IP_FREEBIND
    sock.set_reuseaddr(true).map_err(e)?;
    // SEAM-12 OD-NET-06: the port is the override or the §3.3 default (443), the recommended default; never another
    sock.bind(addr).map_err(e)?;
    Ok(sock)
}

/// The pause between two tries of an absent address ([`bind_when_present`]): SEAM-20 §3.10's `after_change` floor,
/// "Poll ≥ 30 s", never a tight loop.
pub(crate) const BIND_POLL: Duration = Duration::from_secs(30);

/// Runs `try_bind` (the start path's [`address_present`]), waiting while the address is absent (WP-D0-04 task 5).
/// `on_absent` runs once, when the wait starts (the caller's `STATUS=`).
///
/// SEAM-12 §6 classes `NET_BIND_ADDRESS_ABSENT` `after_change`: an explicit, actionable failure that is retried after a
/// network change. So the lb neither exits (a 78 is never restarted, and the address may come up later) nor binds
/// anything else: it logs the code once, withholds READY and tries the same address again every `pause` (the caller
/// passes [`BIND_POLL`]), until the address is there or `stop` completes. The caller closes its storage sessions before
/// it waits and forms them afresh after, so no idle session is carried into READY.
///
/// # Errors
/// Any other [`BindError`] at once (a port in use is never waited out: `after_change` on the operator's side).
/// `Ok(None)`: `stop` completed first.
pub(crate) async fn bind_when_present<T, S>(
    addr: SocketAddr,
    mut try_bind: impl FnMut(SocketAddr) -> Result<T, BindError>,
    mut on_absent: impl FnMut(),
    pause: Duration,
    stop: S,
) -> Result<Option<T>, BindError>
where
    S: core::future::Future<Output = ()>,
{
    tokio::pin!(stop);
    let mut waiting = false;
    loop {
        match try_bind(addr) {
            Ok(l) => {
                if waiting {
                    tracing::info!(listener = LB_S3_NAME, %addr, "lb.s3's address is present now");
                }
                return Ok(Some(l));
            }
            Err(BindError::AddressAbsent) => {
                if !waiting {
                    // SEAM-12 INV-NET-05: the same address only, never a wildcard or another one; no IP_FREEBIND
                    tracing::warn!(
                        listener = LB_S3_NAME,
                        %addr,
                        err.code = BindError::AddressAbsent.code().and_then(ErrorCode::name),
                        "lb.s3's address is not on this host; waiting for it, READY withheld"
                    );
                    on_absent();
                    waiting = true;
                }
            }
            Err(e) => return Err(e),
        }
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            () = &mut stop => return Ok(None),
        }
    }
}

/// Turns Nagle off on an admitted client connection. Without it the last segment of each response waited for the
/// client's delayed ACK: 40 ms between a GET's end and the next request on a kept-alive connection (b1, 7 November
/// 2026, one binary A/B: the gap's p50 40.6 ms -> 0.3 ms; c1 hot 64 MiB GET 369 -> 406 MiB/s). A socket that refuses
/// the option still works, only slower.
pub(crate) fn nodelay(tcp: &tokio::net::TcpStream) {
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(error = %e, "lb.s3: TCP_NODELAY not set on an accepted connection");
    }
}

/// Closes a refused connection with a TCP reset (SEAM-07 §3.3 "Refuse accept (TCP RST)"): nothing is rendered.
pub(crate) fn refuse(tcp: tokio::net::TcpStream) {
    // SEAM-12 INV-NET-18: interim lb-local gate: a pre-authentication refusal renders nothing; SO_LINGER 0 resets
    let _ = tcp.set_zero_linger();
    drop(tcp);
}

/// The S3 front end a listener hands its connections to (P5-3d-2): CP-021's pipeline in a build with it, nothing in a
/// zero-plugin build (whose connections keep #608's not-ready 503, SEAM-07 §3.26).
#[cfg(feature = "provider-cp-021")]
pub(crate) type FrontEnd = Arc<crate::pipeline::Pipeline>;
/// The S3 front end a listener hands its connections to: none without CP-021.
#[cfg(not(feature = "provider-cp-021"))]
pub(crate) type FrontEnd = Infallible;

/// S5.8 slice 8: the `lb.s3` connections open now, which a stop's drain window waits on (SEAM-12 §3.11.3): [`run`]
/// counts each admitted connection from its spawn until its task ends or is aborted.
#[derive(Debug, Default)]
pub(crate) struct OpenConnections {
    open: std::sync::atomic::AtomicUsize,
    closed: tokio::sync::Notify,
}

/// One open connection's place in [`OpenConnections`]; dropped with the connection's task.
#[derive(Debug)]
pub(crate) struct OpenGuard(Arc<OpenConnections>);

impl OpenConnections {
    /// Counts one more open connection until the guard drops.
    pub(crate) fn open(self: &Arc<Self>) -> OpenGuard {
        self.open.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        OpenGuard(Arc::clone(self))
    }

    /// The connections open now.
    pub(crate) fn count(&self) -> usize {
        self.open.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Resolves once no connection is open (at once if none is).
    pub(crate) async fn idle(&self) {
        loop {
            let closed = self.closed.notified();
            tokio::pin!(closed);
            // registered before the count is read, so a close between the two is not missed
            closed.as_mut().enable();
            if self.count() == 0 {
                return;
            }
            closed.await;
        }
    }
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        if self
            .0
            .open
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
            == 1
        {
            self.0.closed.notify_waiters();
        }
    }
}

/// The accept loop of `lb.s3`. It never returns: the caller drops it (closing the listener, so nothing more is
/// accepted) when the session ends or a stop signal arrives, then ends the connections, whose tasks are in `tasks`
/// (the caller's set, so they outlive the loop): with CP-021 through [`close`], otherwise by dropping the set. With
/// `front`, each connection is the S3 front end's ([`crate::pipeline::connection`]); without it, #608's not-ready 503
/// ([`respond::connection`]). Each connection is counted in `open` while its task lives (S5.8 slice 8).
pub(crate) async fn run(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    limits: Limits,
    front: Option<FrontEnd>,
    tasks: &mut JoinSet<()>,
    open: &Arc<OpenConnections>,
) -> Infallible {
    let gate = gate::Gate::new(limits);
    loop {
        tokio::select! {
            // finished connections are reaped as they end, so the set holds live connections only
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => match accepted {
                Ok((tcp, peer)) => match gate.admit(peer.ip()) {
                    Ok(permit) => {
                        let acceptor = acceptor.clone();
                        let gate = Arc::clone(&gate);
                        #[cfg_attr(
                            not(feature = "provider-cp-021"),
                            allow(
                                clippy::clone_on_copy,
                                reason = "without CP-021 FrontEnd is Infallible (always None); with it, an Arc"
                            )
                        )]
                        let front = front.clone();
                        let counted = open.open();
                        tasks.spawn(async move {
                            let _counted = counted;
                            nodelay(&tcp);
                            let entropy = respond::Entropy::new();
                            match front {
                                #[cfg(feature = "provider-cp-021")]
                                // the connection logs its own outcome (its budget depends on what it served)
                                Some(p) => {
                                    let _logged = crate::pipeline::connection::connection(
                                        tcp, peer, acceptor, gate, limits, permit, entropy, p,
                                    )
                                    .await;
                                }
                                #[cfg(not(feature = "provider-cp-021"))]
                                Some(never) => match never {},
                                None => respond::connection(
                                    tcp, acceptor, gate, limits, permit, entropy,
                                )
                                .await
                                .log(),
                            }
                        });
                    }
                    Err(r) => {
                        refuse(tcp);
                        respond::Outcome::Refused(r).log();
                    }
                },
                Err(e) => {
                    // EMFILE, ENFILE, ENOBUFS, ECONNABORTED: never a busy loop, never the end of the lb
                    tracing::warn!(listener = LB_S3_NAME, error = %e, "accept failed; backing off");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }
}

/// The orderly end of `lb.s3`, after [`run`] was dropped (the listener closed): every connection task in `tasks` is
/// aborted and joined, as dropping the set would, but awaited, so none still runs; only then does the producer seal
/// its `final` checkpoints (SEAM-25 §3.9 rule 3), which are returned. A request whose answer was being computed when
/// the stop came is counted before the seal; an aborted one was never answered and is not counted. (S4.20) With
/// `metering.append` on, the `final` checkpoints are then flushed, within
/// [`FINAL_FLUSH_TIMEOUT`](crate::pipeline::metering::append::FINAL_FLUSH_TIMEOUT); what is not appended by then is
/// kept unsent, and intake records the restart's gap.
#[cfg(feature = "provider-cp-021")]
pub(crate) async fn close(
    tasks: &mut JoinSet<()>,
    metering: Option<&crate::pipeline::metering::LbMetering>,
) -> Vec<nv_stx_billing::producer::SealedCheckpoint> {
    use crate::pipeline::metering::append::FINAL_FLUSH_TIMEOUT;
    // SEAM-25 INV-BIL-04: final is sealed only after every connection task has finished
    tasks.shutdown().await;
    let Some(m) = metering else {
        return Vec::new();
    };
    let sealed = m.drain();
    if m.appends() {
        // §3.9 rule 3 (SEAM-25): the `final` checkpoints go out before the process ends, within a bound
        match tokio::time::timeout(FINAL_FLUSH_TIMEOUT, m.flush()).await {
            Ok(f) => tracing::info!(
                scope = "node",
                committed = f.committed,
                duplicate = f.duplicate,
                rejected = f.rejected,
                kept = f.kept,
                "lb metering: the final flush ran"
            ),
            Err(_) => tracing::warn!(
                scope = "node",
                timeout_ms = u64::try_from(FINAL_FLUSH_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
                "lb metering: the final flush did not finish in time; unsent checkpoints are not appended"
            ),
        }
    }
    sealed
}

// The S3 front end's TLS tests (`pipeline/tests.rs`) reuse this module's fixture acceptor and client (the bed's
// files and clock).
#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
pub(crate) mod tests;

#[cfg(feature = "bed-file-identity")]
#[cfg(test)]
mod held_tests;
