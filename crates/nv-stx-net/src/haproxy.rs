//! HAProxy frontend configuration (SEAM-12 §3.10.2-§3.10.3, INV-NET-07, INV-NET-22, INV-NET-27; CT-NET-07): the pure,
//! byte-deterministic [`render`] of a [`FrontendModel`], and the [`lint`] that blocks delivery on any violation.
//!
//! HAProxy only forwards the client's TLS stream: `mode tcp`, explicit `balance roundrobin`, every member an active
//! server, SNI routes to opaque per-endpoint backends and unknown or missing SNI to an empty backend. The readiness
//! check targets the member's `lb.readiness` port, never its S3 port. Backend names are `be_` and 16 hex digits
//! (an HMAC the caller derives), so no tenant or namespace ID reaches the file.
//!
//! The directive spellings follow §3.10.2's illustrative rendering; each is qualified in M0 against the pinned HAProxy
//! release (OD-NET-02, OD-NET-03) before the golden fixtures freeze. Delivery and reload are §3.10.4's, not here.
//!
//! The readiness check is HTTPS with mTLS (OD-NET-02 interim (a)): ALPN `http/1.1`, the group's `frontend` client
//! certificate at the fixed path [`readiness_client_pem`] builds, and server verification against the service-plane CA
//! bundle [`READINESS_CA_FILE`]. There is no `verifyhost`: the lb's `tls.service` leaf carries a URI SAN, not a DNS
//! name, so the check authenticates the plane, not the member (S5.8 slice 5, SEAM-13 ruling of 19 November 2026).

use core::net::SocketAddr;

use nv_stx_errors::{ErrorCode, net};
use nv_stx_types::generation::IngressRevision;
use nv_stx_types::id::IngressGroupId;

use crate::endpoint::AliasName;

/// The render schema written in the header.
pub const RENDER_SCHEMA: u16 = 1;
/// The directory `nvstx-frontend` owns for its readiness client keys (SEAM-19 users and permissions table).
pub const FRONTEND_KEYS_DIR: &str = "/var/lib/nv-stx/keys/frontend";
/// The public service-plane CA bundle the readiness check verifies the lb's `tls.service` leaf against (0644).
pub const READINESS_CA_FILE: &str = "/var/lib/nv-stx/keys/frontend/trust/service-ca.pem";
/// The ALPN the readiness check offers: `lb.readiness` answers HTTP/1.1 only.
pub const READINESS_ALPN: &str = "http/1.1";

/// The readiness client certificate file of `group`'s frontends: certificate, chain and key in one PEM, 0600
/// `nvstx-frontend` (SEAM-13 INV-ID-48: the `frontend` leaf is presented on `lb.readiness` only). The only builder of
/// this path. The group comes typed, so its text form (`ig_` and 26 base32 digits) can carry no `/` or `..`; the
/// path is fixed by SEAM-19 and never read from the record (records carry only `frontends[].identity_ref`).
#[must_use]
pub fn readiness_client_pem(group: &IngressGroupId) -> String {
    format!("{FRONTEND_KEYS_DIR}/{group}/readiness-client.pem")
}
/// The empty backend unknown or missing SNI routes to.
pub const REJECT_BACKEND: &str = "be_reject";
/// The capacity weight range (equal weights by default).
pub const WEIGHTS: core::ops::RangeInclusive<u16> = 25..=256;

/// An opaque backend name: `be_` and 16 lowercase hex digits (INV-NET-27: no tenant or namespace ID).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackendName(String);

impl BackendName {
    /// Validates `s`; `None` unless it is `be_` and 16 lowercase hex digits.
    #[must_use]
    pub fn new(s: &str) -> Option<BackendName> {
        let hex = s.strip_prefix("be_")?;
        (hex.len() == 16
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| BackendName(s.to_owned()))
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A short token rendered into the file (a server name, the frontend label, the pool): 1-32 bytes of `[a-z0-9_-]`
/// starting with a letter.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token(String);

impl Token {
    /// Validates `s`.
    #[must_use]
    pub fn new(s: &str) -> Option<Token> {
        let ok = (1..=32).contains(&s.len())
            && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        ok.then(|| Token(s.to_owned()))
    }

    /// The token.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a rendering is for (§3.10.2 `FrontendModel`).
#[derive(Clone, Debug)]
pub struct FrontendModel {
    /// The SEAM-11 ingress revision rendered (the readiness probe header carries it, §3.10.4).
    pub revision: IngressRevision,
    /// The frontend this rendering is for (`fe-01`).
    pub frontend: Token,
    /// One per VIP:port.
    pub listeners: Vec<FrontendListener>,
    /// One per endpoint served.
    pub backends: Vec<BackendModel>,
    /// The readiness check (OD-NET-02).
    pub check: CheckModel,
}

/// A VIP and its SNI routes.
#[derive(Clone, Debug)]
pub struct FrontendListener {
    /// The VIP and port.
    pub bind: SocketAddr,
    /// The SNI routes; anything else goes to [`REJECT_BACKEND`].
    pub routes: Vec<SniRoute>,
}

/// One alias's route: the exact name, and its subdomains when the alias is virtual-hosted.
#[derive(Clone, Debug)]
pub struct SniRoute {
    /// The alias.
    pub alias: AliasName,
    /// Whether `*.{alias}` (virtual-hosted buckets) routes too.
    pub virtual_hosted: bool,
    /// The endpoint's backend.
    pub backend: BackendName,
}

/// One endpoint's backend: every member that is not being removed, none a backup.
#[derive(Clone, Debug)]
pub struct BackendModel {
    /// The opaque name.
    pub name: BackendName,
    /// The members.
    pub servers: Vec<ServerModel>,
}

/// One member.
#[derive(Clone, Debug)]
pub struct ServerModel {
    /// The opaque server name (`m_a1`).
    pub name: Token,
    /// The member's S3 address (`lb.s3`, or `lb.s3.proxied` with PROXY v2).
    pub addr: SocketAddr,
    /// The capacity weight, in [`WEIGHTS`].
    pub weight: u16,
    /// Send a PROXY v2 header (the group enables it; the member listens on `lb.s3.proxied`).
    pub proxy_v2: bool,
}

/// The readiness check (§3.10.2; OD-NET-02).
#[derive(Clone, Debug)]
pub struct CheckModel {
    /// The ingress group whose readiness client certificate the check presents ([`readiness_client_pem`]).
    pub group: IngressGroupId,
    /// The readiness pool in the probe path (`/readiness/v1/pools/<pool>`).
    pub pool: Token,
    /// The members' `lb.readiness` port (SEAM-12 §3.3 0x0012, default 7444), never the S3 port.
    pub port: u16,
    /// Seconds between checks.
    pub inter_s: u16,
    /// Failed checks before a member falls.
    pub fall: u8,
    /// Passed checks before a member rises.
    pub rise: u8,
    /// Slow-start seconds after a member rises (INV-NET-14).
    pub slowstart_s: u16,
}

/// The rendered file and the revision it was made from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedConfig {
    /// The configuration text.
    pub text: String,
    /// The ingress revision rendered.
    pub revision: IngressRevision,
}

/// Why a model does not render (`NET_FRONTEND_RENDER_INVALID`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// No listener.
    NoListeners,
    /// Two listeners on one VIP:port, two backends of one name, or two servers of one name in a backend.
    Duplicate,
    /// A route names a backend the model does not have.
    UnknownBackend,
    /// One alias routed twice on a listener.
    DuplicateRoute,
    /// A weight outside [`WEIGHTS`].
    Weight,
    /// A server's port is the readiness port: the check would probe the S3 listener.
    CheckPort,
    /// The rendering fails [`lint`] (never expected: a renderer defect).
    Lint(Vec<LintViolation>),
}

impl RenderError {
    /// The registered code.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        net::NET_FRONTEND_RENDER_INVALID
    }
}

/// `203.0.113.10:443` → `fe_vip_203_0_113_10_443` (IPv6 colons become `_` too).
fn frontend_section(bind: SocketAddr) -> String {
    let ip: String = bind
        .ip()
        .to_string()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("fe_vip_{ip}_{}", bind.port())
}

/// Renders `m` (§3.10.2): pure and deterministic, so identical input gives identical bytes. Listeners, routes,
/// backends and servers are sorted, so the input order never changes the output. The output passes [`lint`].
///
/// # Errors
/// A [`RenderError`]; nothing is rendered.
pub fn render(m: &FrontendModel) -> Result<RenderedConfig, RenderError> {
    if m.listeners.is_empty() {
        return Err(RenderError::NoListeners);
    }
    let mut backends: Vec<&BackendModel> = m.backends.iter().collect();
    backends.sort_by(|a, b| a.name.cmp(&b.name));
    if backends
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.name == b.name))
    {
        return Err(RenderError::Duplicate);
    }
    let mut listeners: Vec<&FrontendListener> = m.listeners.iter().collect();
    listeners.sort_by_key(|l| l.bind);
    if listeners
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.bind == b.bind))
    {
        return Err(RenderError::Duplicate);
    }
    let mut out = String::new();
    let w = |out: &mut String, s: &str| {
        out.push_str(s);
        out.push('\n');
    };
    w(&mut out, "# nv-stx rendered frontend configuration");
    w(
        &mut out,
        &format!(
            "# frontend {}, ingress revision {}, render schema {RENDER_SCHEMA}. Do not edit: reconciled from desired state.",
            m.frontend.as_str(),
            m.revision
        ),
    );
    for l in listeners {
        let mut routes: Vec<&SniRoute> = l.routes.iter().collect();
        routes.sort_by(|a, b| a.alias.cmp(&b.alias));
        if routes
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.alias == b.alias))
        {
            return Err(RenderError::DuplicateRoute);
        }
        w(&mut out, &format!("frontend {}", frontend_section(l.bind)));
        // SEAM-12 INV-NET-07: TCP pass-through only; HAProxy never terminates the client's TLS
        w(&mut out, "    mode tcp");
        w(&mut out, &format!("    bind {}", l.bind));
        w(&mut out, "    tcp-request inspect-delay 5s");
        w(
            &mut out,
            "    tcp-request content accept if { req.ssl_hello_type 1 }",
        );
        if routes
            .iter()
            .any(|r| !backends.iter().any(|b| b.name == r.backend))
        {
            return Err(RenderError::UnknownBackend);
        }
        // Tenancy at the edge: HAProxy takes the first matching rule, so the order is the lb's lookup order (SEAM-12
        // §3.8.5): every exact alias first, then the virtual-hosted suffixes longest first. A nested alias
        // (`a.b.example`) is then never captured by its parent's suffix rule (`.b.example`), whatever the input order.
        for r in &routes {
            let (be, a) = (r.backend.as_str(), r.alias.as_str());
            w(
                &mut out,
                &format!("    use_backend {be} if {{ req.ssl_sni -i {a} }}"),
            );
        }
        let mut suffixes: Vec<&&SniRoute> = routes.iter().filter(|r| r.virtual_hosted).collect();
        suffixes.sort_by(|x, y| {
            let (a, b) = (x.alias.as_str(), y.alias.as_str());
            b.len().cmp(&a.len()).then_with(|| a.cmp(b))
        });
        for r in suffixes {
            let (be, a) = (r.backend.as_str(), r.alias.as_str());
            w(
                &mut out,
                &format!("    use_backend {be} if {{ req.ssl_sni -m end -i .{a} }}"),
            );
        }
        // SEAM-12 INV-NET-25: unknown or missing SNI reaches no namespace
        w(&mut out, &format!("    default_backend {REJECT_BACKEND}"));
        w(&mut out, "");
    }
    let c = &m.check;
    for b in backends {
        let mut servers: Vec<&ServerModel> = b.servers.iter().collect();
        servers.sort_by(|x, y| x.name.cmp(&y.name));
        if servers
            .windows(2)
            .any(|w| matches!(w, [x, y] if x.name == y.name))
        {
            return Err(RenderError::Duplicate);
        }
        w(&mut out, &format!("backend {}", b.name.as_str()));
        w(&mut out, "    mode tcp");
        w(&mut out, "    balance roundrobin");
        w(&mut out, "    option httpchk");
        w(
            &mut out,
            &format!(
                "    http-check send meth GET uri /readiness/v1/pools/{} ver HTTP/1.1 hdr Host readiness hdr X-NvStx-Frontend {};gen={}",
                c.pool.as_str(),
                m.frontend.as_str(),
                m.revision
            ),
        );
        w(&mut out, "    http-check expect status 200");
        w(&mut out, "    http-check disable-on-404");
        // SEAM-12 INV-NET-10 OD-NET-02: the check is HTTPS with mTLS to lb.readiness. `check-ssl` makes the check use
        // the server's `crt`, `ca-file` and `verify` without making the S3 traffic TLS (no `ssl`: INV-NET-07). Never
        // `verify none`; no `verifyhost` (the lb leaf has a URI SAN only). A missing file fails HAProxy's load, which
        // is fail-closed. Keyword spellings are qualified in M0 on the pinned HAProxy (OD-NET-02, OD-NET-03).
        // SEAM-13 INV-ID-48: the frontend leaf is presented only here, on lb.readiness.
        w(
            &mut out,
            &format!(
                "    default-server check check-ssl check-alpn {READINESS_ALPN} crt {} ca-file {READINESS_CA_FILE} verify required port {} inter {}s fall {} rise {} slowstart {}s",
                readiness_client_pem(&c.group),
                c.port,
                c.inter_s,
                c.fall,
                c.rise,
                c.slowstart_s
            ),
        );
        for s in servers {
            if !WEIGHTS.contains(&s.weight) {
                return Err(RenderError::Weight);
            }
            // SEAM-12 INV-NET-10: readiness is lb.readiness, never a TCP accept on the S3 port
            if s.addr.port() == c.port {
                return Err(RenderError::CheckPort);
            }
            let proxy = if s.proxy_v2 { " send-proxy-v2" } else { "" };
            w(
                &mut out,
                &format!(
                    "    server {} {} weight {}{proxy}",
                    s.name.as_str(),
                    s.addr,
                    s.weight
                ),
            );
        }
        w(&mut out, "");
    }
    w(&mut out, &format!("backend {REJECT_BACKEND}"));
    w(&mut out, "    mode tcp");
    w(&mut out, "    balance roundrobin");
    lint(&out).map_err(RenderError::Lint)?;
    Ok(RenderedConfig {
        text: out,
        revision: m.revision,
    })
}

/// A §3.10.3 rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LintRule {
    /// A frontend or backend without `mode tcp`.
    ModeTcp,
    /// A backend without an explicit `balance roundrobin`.
    BalanceRoundrobin,
    /// SNI routing without a `default_backend` that has no servers.
    RejectBackend,
    /// A server whose check is missing or targets its own (S3) port.
    ReadinessCheck,
    /// A server whose readiness check lacks a client certificate (`crt`), a CA bundle (`ca-file`) or
    /// `verify required`.
    CheckTls,
    /// `verify none` (or `ssl-server-verify none`) on any line.
    VerifyNone,
    /// A persistence, affinity or hashing directive.
    Affinity,
    /// `backup` on a server or `option allbackups`.
    Backup,
    /// HTTP mode, TLS on a bind or server line, request or response rewriting.
    Termination,
    /// A UDP or QUIC bind.
    Udp,
}

/// One violation and its 1-based line (0 for a section-level rule, reported at the section's line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LintViolation {
    /// The 1-based line.
    pub line: usize,
    /// The rule.
    pub rule: LintRule,
}

#[derive(Default)]
struct Section<'a> {
    kind: &'a str,
    name: &'a str,
    line: usize,
    mode_tcp: bool,
    balance_rr: bool,
    sni_routing: bool,
    default_backend: Option<(&'a str, usize)>,
    default_check: bool,
    default_port: Option<u16>,
    default_toks: Vec<&'a str>,
    servers: Vec<(usize, Vec<&'a str>)>,
}

/// The value after `key` among `toks`.
fn after<'a>(toks: &[&'a str], key: &str) -> Option<&'a str> {
    toks.iter()
        .position(|t| *t == key)
        .and_then(|i| toks.get(i.checked_add(1)?))
        .copied()
}

/// Whether a server's readiness check, its own keywords `own` over its section's `default-server` keywords `def`,
/// presents a client certificate, carries a CA bundle and requires server verification (the server's own value of a
/// keyword wins over the default's, as in HAProxy).
fn check_tls(def: &[&str], own: &[&str]) -> bool {
    let value = |key| after(own, key).or_else(|| after(def, key));
    value("crt").is_some() && value("ca-file").is_some() && value("verify") == Some("required")
}

/// §3.10.3 over a configuration text: every violation, or `Ok`. A line's `#` comment is ignored.
///
/// # Errors
/// The violations, in line order.
pub fn lint(text: &str) -> Result<(), Vec<LintViolation>> {
    let mut v = Vec::new();
    let mut sections: Vec<Section<'_>> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i.saturating_add(1);
        let code = raw.split('#').next().unwrap_or("");
        let toks: Vec<&str> = code.split_whitespace().collect();
        let Some(&first) = toks.first() else { continue };
        if !raw.starts_with(char::is_whitespace) {
            sections.push(Section {
                kind: first,
                name: toks.get(1).copied().unwrap_or(""),
                line,
                ..Section::default()
            });
            continue;
        }
        let mut flag = |rule| v.push(LintViolation { line, rule });
        let second = toks.get(1).copied().unwrap_or("");
        let pair = (first, second);
        // SEAM-12 INV-NET-22: no affinity, persistence or hashing in any form
        let affinity = matches!(first, "cookie" | "stick-table" | "persist" | "hash-type")
            || matches!(
                pair,
                ("stick", "on" | "match" | "store-request" | "store-response")
            )
            || (first == "balance" && second != "roundrobin");
        if affinity {
            flag(LintRule::Affinity);
        }
        if pair == ("option", "allbackups") {
            flag(LintRule::Backup);
        }
        // SEAM-12 INV-NET-10 OD-NET-02: no TLS check or connection ever skips server verification
        if toks
            .windows(2)
            .any(|p| matches!(p, ["verify" | "ssl-server-verify", "none"]))
        {
            flag(LintRule::VerifyNone);
        }
        // SEAM-12 INV-NET-07: no TLS termination or origination, no HTTP mode, no request or response change
        if pair == ("mode", "http")
            || matches!(first, "http-request" | "http-response")
            || pair == ("option", "forwardfor")
        {
            flag(LintRule::Termination);
        }
        let Some(s) = sections.last_mut() else {
            continue;
        };
        match first {
            "mode" if second == "tcp" => s.mode_tcp = true,
            "balance" if second == "roundrobin" => s.balance_rr = true,
            "use_backend" if code.contains("req.ssl_sni") => s.sni_routing = true,
            "default_backend" => s.default_backend = Some((second, line)),
            "bind" => {
                if toks.iter().any(|t| matches!(*t, "ssl" | "crt")) {
                    flag(LintRule::Termination);
                }
                if ["quic4@", "quic6@", "quic@", "udp@", "udp4@", "udp6@"]
                    .iter()
                    .any(|p| second.starts_with(p))
                {
                    flag(LintRule::Udp);
                }
            }
            "server" | "default-server" => {
                if toks.contains(&"backup") {
                    flag(LintRule::Backup);
                }
                if toks.contains(&"ssl") {
                    flag(LintRule::Termination);
                }
                if toks.contains(&"cookie") {
                    flag(LintRule::Affinity);
                }
                if first == "default-server" {
                    s.default_check |= toks.contains(&"check");
                    s.default_port = after(&toks, "port").and_then(|p| p.parse().ok());
                    s.default_toks.clone_from(&toks);
                } else {
                    s.servers.push((line, toks.clone()));
                }
            }
            _ => {}
        }
    }
    for s in &sections {
        let flag = |v: &mut Vec<LintViolation>, line, rule| v.push(LintViolation { line, rule });
        let proxy = matches!(s.kind, "frontend" | "backend" | "listen");
        if proxy && !s.mode_tcp {
            flag(&mut v, s.line, LintRule::ModeTcp);
        }
        if matches!(s.kind, "backend" | "listen") && !s.balance_rr {
            flag(&mut v, s.line, LintRule::BalanceRoundrobin);
        }
        if s.sni_routing {
            let empty = s.default_backend.is_some_and(|(name, _)| {
                sections
                    .iter()
                    .any(|b| b.kind == "backend" && b.name == name && b.servers.is_empty())
            });
            if !empty {
                flag(
                    &mut v,
                    s.default_backend.map_or(s.line, |(_, l)| l),
                    LintRule::RejectBackend,
                );
            }
        }
        for (line, toks) in &s.servers {
            let check = s.default_check || toks.contains(&"check");
            let port = after(toks, "port")
                .and_then(|p| p.parse::<u16>().ok())
                .or(s.default_port);
            let own = toks
                .get(2)
                .and_then(|a| a.parse::<SocketAddr>().ok())
                .map(|a| a.port());
            if !check || port.is_none() || port == own {
                flag(&mut v, *line, LintRule::ReadinessCheck);
            }
            // SEAM-12 INV-NET-10 OD-NET-02: the check presents the frontend leaf (SEAM-13 INV-ID-48) and verifies the
            // lb's service-plane leaf; lb.readiness refuses a check without the one, and a check without the other
            // trusts any server
            if !check_tls(&s.default_toks, toks) {
                flag(&mut v, *line, LintRule::CheckTls);
            }
        }
    }
    v.sort_by_key(|x| x.line);
    if v.is_empty() { Ok(()) } else { Err(v) }
}
