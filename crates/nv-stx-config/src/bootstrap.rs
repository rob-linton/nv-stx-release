//! The node bootstrap file `/etc/nv-stx/node.toml`, schema `nv-stx.node-bootstrap.v1` (SEAM-19 §3.10, layer L3).
//!
//! [`NodeBootstrap::parse`] turns the file's text into typed values or a [`BootstrapError`]. It reads no file, no
//! environment variable and no clock: the agent reads the file, records its digest (§3.10 L3 row) and exits 78
//! without a restart loop on any error (§3.12 startup step 2). Every table has a closed key set, so an unknown key is
//! refused with its exact dotted path, and mode, development epoch, `[enrollment]` and console settings can never be
//! set here (they are simply not keys of this schema).
//!
//! The one exception is `[identity]` ([`identity`], S4.17): nothing under it fails the parse. Its refusals are held in
//! [`NodeBootstrap::identity`] and close only the KMS relay it feeds (the SEAM-19 owner's rule 1, 13 November 2026).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64};

use toml::{Table, Value};

use crate::layering::{ConfigValue, KeyPath};

pub mod identity;

pub use identity::{
    FeedRefusal, FeedValues, FeedVoter, IDENTITY_KEYS, Identity, IdentityFeed, IdentityInput,
    IdentityStore, SERVICE_TTL_MAX_S, VoterValues,
};

/// The schema tag every bootstrap file names first.
pub const SCHEMA: &str = "nv-stx.node-bootstrap.v1";

/// Where the bootstrap file lives (SEAM-19 §3.9, §3.10). The agent and `nv-stxctl core enable` read it here; this
/// crate only names the path and reads no file.
pub const NODE_TOML: &str = "/etc/nv-stx/node.toml";

/// The largest bootstrap file a reader accepts: the §3.10 example is under 2 KiB, so 64 KiB is generous and keeps a
/// mistaken or hostile file from being read into memory.
pub const MAX_BOOTSTRAP_BYTES: u64 = 64 << 10;

/// Upper bound on `instance_id` and the topology tags (bytes).
pub const MAX_TAG_BYTES: usize = 128;

/// Upper bound on a Linux interface name (`IFNAMSIZ` 16 including the NUL).
pub const MAX_INTERFACE_BYTES: usize = 15;

/// The L0 default of `resources.state_budget_bytes`: 16 MiB of core-owned mutable state (MVP §3 L197).
pub const DEFAULT_STATE_BUDGET_BYTES: u64 = 16 << 20;

/// The L0 default of `resources.staging_budget_bytes`: 2 GiB of separately bounded package staging (DIST §4 L119).
pub const DEFAULT_STAGING_BUDGET_BYTES: u64 = 2 << 30;

/// The closed key set of each table of v1 (table path, keys); the empty path is the top level.
// SEAM-19 INV-DEP-41: unknown configuration keys are rejected; mode and epoch are not keys (INV-DEP-14).
pub const DECLARED_KEYS: &[(&str, &[&str])] = &[
    (
        "",
        &[
            "schema",
            "instance_id",
            "topology",
            "management",
            "resources",
            "development",
            "time",
            "providers",
            // S4.17: its own key sets are IDENTITY_KEYS, checked without failing the parse
            "identity",
            // S4.28 R2b: the card's BMC as the read-only BMC inventory adapter dials it
            "bmc",
            // S5.8 slice 9: the frontend host's ingress-group binding (interim (D3))
            "frontend",
        ],
    ),
    // `power-domain` is the MVP §11 example key kept verbatim, the one exception to snake_case (SEAM-19 §3.10)
    ("topology", &["site", "rack", "server", "power-domain"]),
    (
        "management",
        &["bind", "cluster_bind", "interface", "local_socket"],
    ),
    (
        "resources",
        &["preset", "state_budget_bytes", "staging_budget_bytes"],
    ),
    ("development", &["dedicated_card"]),
    ("time", &["servo_owner"]),
    // interim (S1.18, nv-stx-59's ruling Q2): replaced by the system installation record
    ("providers", &["hosted"]),
    // S4.28 R2b (interim, like `[providers]`): the nvi-11-bmc adapter's BMC address and certificate pin
    ("bmc", &["base_url", "tls_pin"]),
    // S5.8 slice 9, interim (D3), replaced by the assignment record (SEAM-11/12): this node's frontend binding
    (
        "frontend",
        &["ingress_group", "frontend", "haproxy", "poll_s"],
    ),
];

/// `[frontend] haproxy`'s default: the pinned HAProxy binary the agent runs `-c` with (S5.8 slice 9).
pub const DEFAULT_FRONTEND_HAPROXY: &str = "/usr/sbin/haproxy";
/// `[frontend] poll_s`'s default (S5.8 slice 9).
pub const DEFAULT_FRONTEND_POLL_S: u32 = 5;
/// `[frontend] poll_s`'s largest value.
pub const MAX_FRONTEND_POLL_S: u32 = 3600;
/// The longest `[frontend] haproxy` path, in bytes.
pub const MAX_FRONTEND_HAPROXY_BYTES: usize = 256;

/// CP-023's service drop-in variable carrying `[frontend] ingress_group` (S5.8 slice 9, SEAM-14 owner ruling, nv-stx7,
/// 20 Nov 2026 (S5.8 slice 9, option b)): the binding the closed internal frontend-config op renders, written by the
/// helper from the root-owned node.toml, never from a request ([`frontend_environment`]).
pub const CP023_ENV_FRONTEND_INGRESS_GROUP: &str = "NVSTX_CP023_FRONTEND_INGRESS_GROUP";
/// CP-023's service drop-in variable carrying `[frontend] frontend` (as [`CP023_ENV_FRONTEND_INGRESS_GROUP`]).
pub const CP023_ENV_FRONTEND_ID: &str = "NVSTX_CP023_FRONTEND_ID";

/// `[frontend]` (S5.8 slice 9, interim (D3), replaced by the assignment record (SEAM-11/12)): the ingress group and
/// frontend this node serves as an agent-managed HAProxy frontend (SEAM-12 §3.10.4 `Managed`), the check binary and
/// the poll period. An absent table binds nothing: the agent runs no frontend reconciler and CP-023's closed internal
/// frontend-config op answers nothing (fail closed, no default and no first-frontend fallback). Every set value is
/// checked at load; a bad one refuses the file (exit 78).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frontend {
    /// `ingress_group`: the canonical `ig_` text of a SEAM-02 `IngressGroupId` ([`check_frontend_ingress_group`]).
    pub ingress_group: String,
    /// `frontend`: the SEAM-12 frontend token ([`check_frontend_token`]).
    pub frontend: String,
    /// `haproxy`: the absolute path of the check binary ([`DEFAULT_FRONTEND_HAPROXY`] when absent).
    pub haproxy: String,
    /// `poll_s`: seconds between passes, 1..=[`MAX_FRONTEND_POLL_S`] ([`DEFAULT_FRONTEND_POLL_S`] when absent).
    pub poll_s: u32,
}

/// `[frontend] frontend`: SEAM-12's `Token` rule (`nv_stx_net::haproxy::Token`): 1-32 bytes of `[a-z0-9_-]` starting
/// with a letter. The agent and CP-023 parse it again as a `Token`.
///
/// # Errors
/// The rule; the value is never echoed.
pub fn check_frontend_token(s: &str) -> Result<(), &'static str> {
    let ok = (1..=32).contains(&s.len())
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err("must be 1-32 bytes of [a-z0-9_-] starting with a letter")
    }
}

/// `[frontend] ingress_group`: the canonical text of an `IngressGroupId` (`ig_` and its digits), round-tripping to
/// exactly the text given.
///
/// # Errors
/// The rule; the value is never echoed.
pub fn check_frontend_ingress_group(s: &str) -> Result<(), &'static str> {
    nv_stx_types::id::IngressGroupId::parse_text(s)
        .ok()
        .filter(|g| g.to_text() == s)
        .map(|_| ())
        .ok_or("must be the canonical text of an ingress group ID (ig_...)")
}

/// `[frontend] haproxy`: an absolute path of at most [`MAX_FRONTEND_HAPROXY_BYTES`] bytes of printable ASCII with no
/// space, `.` or `..` component, or empty component.
///
/// # Errors
/// The rule; the value is never echoed.
pub fn check_frontend_haproxy(s: &str) -> Result<(), &'static str> {
    let rest = s.strip_prefix('/').ok_or("must be an absolute path")?;
    if s.len() > MAX_FRONTEND_HAPROXY_BYTES
        || !s.bytes().all(|b| b.is_ascii_graphic())
        || rest
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err("must be a plain absolute path of printable ASCII, at most 256 bytes");
    }
    Ok(())
}

/// The `Environment=` lines of CP-023's service drop-in that carry this node's `[frontend]` binding (S5.8 slice 9):
/// [`CP023_ENV_FRONTEND_INGRESS_GROUP`] and [`CP023_ENV_FRONTEND_ID`], each value checked again here, whatever parsed
/// it. Empty for any other instance, for an absent table, and when a value fails its rule (nothing half-written: CP-023
/// then holds no binding and its internal op refuses, fail closed). Every byte a valid value can hold is in
/// `[a-z0-9_-]` (the `ig_` text is lowercase base32), so neither can break a systemd `Environment=` line.
#[must_use]
pub fn frontend_environment(instance: &str, frontend: Option<&Frontend>) -> String {
    let Some(f) = frontend.filter(|_| instance == "cp-023") else {
        return String::new();
    };
    // SEAM-14 INV-AUZ-15: the binding is the root-owned node.toml's, re-checked before it reaches the unit
    if check_frontend_ingress_group(&f.ingress_group).is_err()
        || check_frontend_token(&f.frontend).is_err()
    {
        return String::new();
    }
    format!(
        "Environment={CP023_ENV_FRONTEND_INGRESS_GROUP}={}\nEnvironment={CP023_ENV_FRONTEND_ID}={}\n",
        f.ingress_group, f.frontend
    )
}

/// The provider instances `[providers] hosted` may name: a closed list (interim, S1.18 slice 1; replaced by the
/// system installation record). `cp-023` is hosted by the agent itself; for `cp-020` (WP-D3-21 slice 3) "hosted"
/// means the agent supervises its management session on `provider-mgmt/cp-020/mgmt.sock`, while nv-stx-lb remains
/// its data host (§3.2). `authn-reference` (WP-D3-07 slice 4b) is the reference `AuthenticationProvider` the agent's
/// login broker dials on `providers/authn-reference/nvpv.sock`. `cp-006` (S4.22 S2a) is hosted by the agent itself on
/// `providers/cp-006/nvpv.sock`, as `cp-023` is (SEAM-18 owner ruling Q11). For `cp-005` (S4.18 B4, CP-020's shape)
/// the agent supervises only its management session on `provider-mgmt/cp-005/mgmt.sock`; nv-stx-storage is its data
/// host. `nvi-06-dts` (S4.28 slice 1) is the read-only NVIDIA DTS adapter (SEAM-26 §3.14), hosted by the agent itself
/// on `providers/nvi-06-dts/nvpv.sock`, as `cp-006` is; it is an optional adapter, never started without its
/// installation record. `nvi-11-bmc` (S4.28 R2, operator q147 option A) is the read-only BMC inventory adapter
/// (SEAM-26 §3.16 `inventory.read`), hosted the same way on `providers/nvi-11-bmc/nvpv.sock`; it dials
/// only its one configured BMC (SEAM-12 E-16) and reads its credential by reference from a 0600 file.
/// `schemas/config/node-bootstrap.v1.schema.json` lists the same names in the same order.
pub const HOSTABLE_PROVIDERS: &[&str] = &[
    "cp-023",
    "cp-020",
    "cp-006",
    "cp-005",
    "nvi-06-dts",
    "nvi-11-bmc",
    "authn-reference",
];

/// Each [`HOSTABLE_PROVIDERS`] instance's entrypoint below `releases/<d>/bin/`, as `(instance, entrypoint)`, in the
/// same order (interim, S1.7; replaced by the system installation record). The one table the admitted-release reader
/// (`nv-stx-helper`'s `release.rs`, the agent's `mgmt::providers`) and the helper's `ActivateGeneration` both read,
/// so the writer links exactly the entrypoint the reader admits.
pub const INTERIM_PROVIDER_ENTRYPOINTS: [(&str, &str); 7] = [
    ("cp-023", "nv-stx-cp-023-admin"),
    ("cp-020", "nv-stx-cp-020-rack-telemetry"),
    ("cp-006", "nv-stx-cp-006-telemetry-export"),
    ("cp-005", "nv-stx-cp-005-backup"),
    ("nvi-06-dts", "nv-stx-nvi-06-dts"),
    // S4.28 R2: the BMC adapter crate's neutral `[[bin]]` (XO ruling: no core crate names the vendor protocol, SEAM-01
    // INV-WS-62)
    ("nvi-11-bmc", "nv-stx-nvi-11-bmc"),
    ("authn-reference", "nv-stx-authn-reference"),
];

/// The SEAM-19 §3.2 account of the `nvi-11-bmc` BMC inventory adapter (S4.28 R2): `nvstx-` and the instance without
/// its dashes.
pub const INTERIM_NVI11_ACCOUNT: &str = "nvstx-nvi11bmc";

/// That adapter's `nvpv/1` socket below `/run/nv-stx/` (SEAM-12 0x0062, SEAM-19 §3.9), which nv-stx-agent dials.
pub const INTERIM_NVI11_SOCKET: &str = "providers/nvi-11-bmc/nvpv.sock";

/// The directory of that adapter's credential file (S4.28 R2b, XO q134): `nv-stx-helper` creates it 0700, owned by
/// [`INTERIM_NVI11_ACCOUNT`], at InstallRelease right after the release's account is applied
/// ([`InterimProviderUnit::credential_dir`]). The file inside it is installed by the operator's credential step and
/// never touched by the helper.
pub const INTERIM_NVI11_CREDENTIAL_DIR: &str = "/etc/nv-stx/providers/nvi-11-bmc";

/// The parent of every [`InterimProviderUnit::credential_dir`]: a row's directory is exactly this and its instance.
pub const PROVIDER_CREDENTIAL_PARENT: &str = "/etc/nv-stx/providers";

/// The SEAM-19 §3.2 account of the `nvi-06-dts` DTS adapter (S4.28 R2b), by the same rule.
pub const INTERIM_NVI06_ACCOUNT: &str = "nvstx-nvi06dts";

/// The environment variable of the BMC adapter's base URL, written into its service drop-in from node.toml's
/// `[bmc] base_url` (S4.28 R2b).
pub const NVI11_ENV_BASE_URL: &str = "NVSTX_NVI11BMC_BASE_URL";

/// The environment variable of the BMC adapter's certificate pin, from node.toml's `[bmc] tls_pin` (S4.28 R2b).
pub const NVI11_ENV_TLS_PIN: &str = "NVSTX_NVI11BMC_TLS_PIN";

/// A node.toml value a provider row's service drop-in carries (S4.28 R2b): the operator sets it, [`NodeBootstrap::parse`]
/// validates it, and [`InterimProviderUnit::node_environment`] validates it again before it is written. A credential is
/// never one: it stays a 0600 file the provider reads by reference (SEAM-26 INV-NVP-34).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeSetting {
    /// `[bmc] base_url` ([`check_bmc_base_url`]).
    BmcBaseUrl,
    /// `[bmc] tls_pin` ([`check_bmc_tls_pin`]).
    BmcTlsPin,
}

impl NodeSetting {
    /// Its node.toml key path.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::BmcBaseUrl => "bmc.base_url",
            Self::BmcTlsPin => "bmc.tls_pin",
        }
    }

    /// Its value in `b`, if set.
    fn value(self, b: &Bmc) -> Option<&str> {
        match self {
            Self::BmcBaseUrl => b.base_url.as_deref(),
            Self::BmcTlsPin => b.tls_pin.as_deref(),
        }
    }

    /// Checks `v` by its rule.
    fn check(self, v: &str) -> Result<(), &'static str> {
        match self {
            Self::BmcBaseUrl => check_bmc_base_url(v),
            Self::BmcTlsPin => check_bmc_tls_pin(v),
        }
    }
}

/// Why [`InterimProviderUnit::node_environment`] wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeEnvError {
    /// node.toml does not set this key, which the row needs.
    Missing(&'static str),
    /// The value breaks the key's rule (the value itself is never carried).
    Invalid {
        /// The key path.
        path: &'static str,
        /// The rule.
        reason: &'static str,
    },
}

impl fmt::Display for NodeEnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(p) => write!(f, "node.toml does not set `{p}`"),
            Self::Invalid { path, reason } => write!(f, "node.toml `{path}` {reason}"),
        }
    }
}

/// `[bmc] base_url` (S4.28 R2b): exactly `https://<IPv4>` or `https://[<IPv6>]`, an optional `:443` and an optional
/// trailing `/`, a unicast address; no name, userinfo, path, query, fragment or other port (the SEAM-12 E-16 row of
/// the BMC adapter is https on 443 to one literal address). The adapter parses the same form. Every byte a valid value
/// can hold is in `[0-9A-Fa-f.:/\[\]hpst]`, so it cannot break a systemd `Environment=` line.
///
/// # Errors
/// The rule that failed; the value is never echoed.
pub fn check_bmc_base_url(s: &str) -> Result<(), &'static str> {
    let rest = s
        .strip_prefix("https://")
        .ok_or("must start with https://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    // (host, the port text after its `:`, if any)
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6
            .split_once(']')
            .ok_or("must be https://<IP literal>[:443]")?;
        if after.is_empty() {
            (h, None)
        } else {
            (
                h,
                Some(
                    after
                        .strip_prefix(':')
                        .ok_or("must name port 443 or none")?,
                ),
            )
        }
    } else {
        authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)))
    };
    if !matches!(port, None | Some("443")) {
        return Err("must name port 443 or none");
    }
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| "must be https://<IP literal>[:443] with no name, userinfo, path or query")?;
    if authority.starts_with('[') != ip.is_ipv6() {
        return Err("an IPv6 literal must be bracketed, an IPv4 one not");
    }
    if ip.is_unspecified() || ip.is_multicast() {
        return Err("must name a unicast address");
    }
    Ok(())
}

/// `[bmc] tls_pin` (S4.28 R2b): `spki-sha256:` or `cert-sha256:` and 64 lowercase hex digits (a SHA-256), the form
/// the adapter parses.
///
/// # Errors
/// The rule that failed; the value is never echoed.
pub fn check_bmc_tls_pin(s: &str) -> Result<(), &'static str> {
    let hex = s
        .strip_prefix("spki-sha256:")
        .or_else(|| s.strip_prefix("cert-sha256:"))
        .ok_or("must be spki-sha256:<hex> or cert-sha256:<hex>")?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err("must carry a SHA-256 as 64 lowercase hex digits");
    }
    Ok(())
}

/// The entrypoint [`INTERIM_PROVIDER_ENTRYPOINTS`] lists for exactly `instance`, or `None`.
#[must_use]
pub fn interim_provider_entrypoint(instance: &str) -> Option<&'static str> {
    INTERIM_PROVIDER_ENTRYPOINTS
        .iter()
        .find(|(i, _)| *i == instance)
        .map(|&(_, e)| e)
}

/// The admitted-release rule of CP-023 (interim, S1.18 slice 2a, R-D of the SEAM-19 and SEAM-16 owners): the admitted
/// release digest `<d>` is the final component of the resolved target of [`INTERIM_CP023_ACTIVE`], which must be
/// exactly `../../releases/<d>` or `/var/lib/nv-stx/releases/<d>`, every directory from `/` down to `releases/<d>/`
/// and `installations/cp-023/` root-owned and not group- or other-writable, with [`INTERIM_CP023_ENTRYPOINT`] a
/// regular file below it. The executable's bytes are never hashed for admission. Trusted because only §3.6
/// `InstallRelease` writes `releases/<digest>/`, after the SEAM-19 steps 1-15 verification; production stays
/// unavailable until `InstallRelease` or the installation record exists. Follow-up: compare the installation
/// record's `artifact_digest` to `<d>`.
pub const INTERIM_CP023_ACTIVE: &str = "/var/lib/nv-stx/installations/cp-023/active";

/// The releases directory the admitted-release rule resolves into (interim, with [`INTERIM_CP023_ACTIVE`]).
pub const INTERIM_RELEASES_DIR: &str = "/var/lib/nv-stx/releases";

/// CP-023's entrypoint below `releases/<d>/` (interim, with [`INTERIM_CP023_ACTIVE`]).
pub const INTERIM_CP023_ENTRYPOINT: &str = "bin/nv-stx-cp-023-admin";

/// The socket drop-in's `SocketUser=` for CP-023: its §3.2 account (interim; fixed, never from a request).
pub const INTERIM_CP023_SOCKET_USER: &str = "nvstx-cp023";

/// The socket drop-in's `SocketGroup=` for CP-023: its host's group, `nvstx-agent` (§3.9; interim, fixed).
pub const INTERIM_CP023_SOCKET_GROUP: &str = "nvstx-agent";

/// The service drop-in's `User=` and `Group=` per provider instance, as `(instance, user, group)` (interim, S1.18
/// slice 2a, nv-stx-59's ruling (a)). Keyed on the exact instance name: the account is never formatted from `%i` and
/// never taken from a request, and an instance not listed here is refused. The template unit carries no `User=`.
/// The helper's `UnitControl` acts on `nv-stx-provider@<instance>.socket` only for an instance with a row in
/// [`INTERIM_PROVIDER_UNITS`], bound to the instance's `0x8032` record when the journal holds one (S2.2 task 5d-b-1,
/// `crate::provider_run`), so a `Start` also needs the instance listed here.
pub const INTERIM_PROVIDER_SERVICE_ACCOUNTS: [(&str, &str, &str); 6] = [
    ("cp-023", "nvstx-cp023", "nvstx-cp023"),
    // WP-D3-07 slice 4c: the reference AuthenticationProvider's §3.2 account, no supplementary group (nv-stx4's OK)
    (
        INTERIM_AUTHN_REF_INSTANCE,
        "nvstx-authnreference",
        "nvstx-authnreference",
    ),
    // CP-020's §3.2 account (§3.4 accounts table: no supplementary group)
    ("cp-020", "nvstx-cp020", "nvstx-cp020"),
    // S4.22: CP-006's §3.2 account (§3.4 accounts table: no supplementary group), the one the agent's supervisor
    // expects (`mgmt::providers::CP006`); its release brings it (packaging/providers/cp-006/sysusers.d)
    ("cp-006", "nvstx-cp006", "nvstx-cp006"),
    // S4.28 R2b: the two NVIDIA integration adapters' §3.2 accounts (`nvstx-` and the instance without its dashes), each
    // brought by its release's sysusers.d fragment (§3.4), no supplementary group
    ("nvi-06-dts", INTERIM_NVI06_ACCOUNT, INTERIM_NVI06_ACCOUNT),
    ("nvi-11-bmc", INTERIM_NVI11_ACCOUNT, INTERIM_NVI11_ACCOUNT),
];

/// The supplementary groups each [`INTERIM_PROVIDER_SERVICE_ACCOUNTS`] account may join, as `(instance, groups)`, in
/// the same order (SEAM-19 §3.4 accounts table: `nvstx-cp023` joins `nvstx-mdadmin` only to reach the CP-019 broker
/// socket; `nvstx-authnreference`, `nvstx-cp020`, `nvstx-cp006`, `nvstx-nvi06dts` and `nvstx-nvi11bmc` join none). The
/// ceiling `nv-stx-helper` holds a release's `sysusers.d` fragment to (`core_layout::parse_release_sysusers`).
pub const INTERIM_PROVIDER_ACCOUNT_GROUPS: [(&str, &[&str]); 6] = [
    ("cp-023", &["nvstx-mdadmin"]),
    (INTERIM_AUTHN_REF_INSTANCE, &[]),
    ("cp-020", &[]),
    ("cp-006", &[]),
    ("nvi-06-dts", &[]),
    ("nvi-11-bmc", &[]),
];

/// The groups [`INTERIM_PROVIDER_ACCOUNT_GROUPS`] lists for exactly `instance`, or `None`.
#[must_use]
pub fn interim_provider_account_groups(instance: &str) -> Option<&'static [&'static str]> {
    INTERIM_PROVIDER_ACCOUNT_GROUPS
        .iter()
        .find(|(i, _)| *i == instance)
        .map(|&(_, g)| g)
}

/// The reference `AuthenticationProvider`'s instance (WP-D3-07 slice 4c).
pub const INTERIM_AUTHN_REF_INSTANCE: &str = "authn-reference";

/// The issuer its service drop-in sets (`NVSTX_AUTHN_REF_ISSUER`; interim, fixed, never from a request). The account
/// mapping file names it in its issuer column.
pub const INTERIM_AUTHN_REF_ISSUER: &str = "nv-stx-authn-reference";

/// The subjects' key file its service drop-in names (`NVSTX_AUTHN_REF_KEYS`; nv-stx4's SEAM-19 conditions: root:root
/// 0644 under root 0755 directories, set only by this helper-rendered drop-in).
pub const INTERIM_AUTHN_REF_KEYS: &str = "/etc/nv-stx/providers/authn-reference/keys";

/// CP-006's OTLP collector trust anchors, a PEM file its service drop-in names (`NVSTX_CP006_TRUST_ANCHORS`, which
/// `nv-stx-cp-006-telemetry-export` reads at start). SEAM-19 co-owner ruling (nv-stx3, 18 November 2026, S4.22): the
/// fixed path is an interim choice, set only by this helper-rendered drop-in, never from a request; the file must
/// exist before the provider starts, and the provider's exit 78 on an unreadable file stands (fail closed, as the
/// authn-reference keys file).
pub const INTERIM_CP006_TRUST_ANCHORS: &str = "/etc/nv-stx/providers/cp-006/trust-anchors.pem";

/// One provider instance the helper's `UnitControl` may act on (interim, S1.18 slice 2a; WP-D3-07 slice 4c adds the
/// reference `AuthenticationProvider`). Every value is compiled in: the request names only the socket unit, and an
/// instance not in [`INTERIM_PROVIDER_UNITS`] is refused.
#[derive(Debug, PartialEq, Eq)]
pub struct InterimProviderUnit {
    /// The instance, as `[providers] hosted` names it.
    pub instance: &'static str,
    /// `nv-stx-provider@<instance>.socket`, the one unit a request may name.
    pub socket: &'static str,
    /// `nv-stx-provider@<instance>.service`, stopped after the socket.
    pub service: &'static str,
    /// The entrypoint below `releases/<d>/bin/` (the admitted-release rule's key).
    pub entrypoint: &'static str,
    /// The socket drop-in's `SocketUser=`: the instance's §3.2 account.
    pub socket_user: &'static str,
    /// The socket drop-in's `SocketGroup=`: its host's group (§3.9).
    pub socket_group: &'static str,
    /// The service drop-in's further `Environment=` lines, after the release digest and the host uid.
    pub environment: &'static [(&'static str, &'static str)],
    /// The service drop-in's `Environment=` lines whose values the operator sets in node.toml, as
    /// `(variable, setting)` (S4.28 R2b; [`Self::node_environment`]), after [`Self::environment`]; every one is required.
    pub node_environment: &'static [(&'static str, NodeSetting)],
    /// The instance's management socket, for a handler of `nv-stx.mgmt-handler.v1` whose `nvpv/1` host is nv-stx-lb
    /// or nv-stx-storage (today only cp-020); `None` for an instance the agent hosts itself.
    pub mgmt: Option<InterimMgmtSocket>,
    /// The `sysusers.d` line of the instance's §3.2 account when the helper creates it itself at the instance's Start
    /// (`systemd-sysusers --inline`, idempotent), because its release carries no fragment: an installed older helper
    /// refuses a fragment for an instance it has no account for, and the release must install under any helper (XO
    /// q134). `None`: the account comes with the release (§3.4). Held to [`INTERIM_PROVIDER_ACCOUNT_GROUPS`] by
    /// `core_layout::parse_release_sysusers` in a test.
    pub helper_account: Option<&'static str>,
    /// The directory the instance's credential file lives in, which `nv-stx-helper` creates (0700, owned by the
    /// instance's §3.2 account and its group) at InstallRelease right after the release's account fragment is applied
    /// (S4.28 R2b, XO q134: no operator step makes it). Always `PROVIDER_CREDENTIAL_PARENT/<instance>`, compiled, never
    /// from release content; `None`: the instance reads no credential file.
    pub credential_dir: Option<&'static str>,
    /// The SEAM-12 §3.3 listener-registry row name of the instance's fast listener (today only cp-020's 0x0013
    /// `lb.telemetry.wt`; S4.21, XO decision (b)): at the instance's Start the helper writes [`CP020_FAST_ADDR_ENV`]
    /// into its service drop-in from node.toml ([`NodeBootstrap::cp020_fast_addr`] with that row's default port).
    /// `None`: no such line.
    pub fast_listener: Option<&'static str>,
}

/// CP-020's account line, which `nv-stx-helper` applies at cp-020's Start: `nvstx-cp020`, no pinned id, no home, the
/// default shell, and no supplementary group (SEAM-19 §3.4 accounts table).
pub const INTERIM_CP020_ACCOUNT_LINE: &str = "u nvstx-cp020 - \"nv-stx provider cp-020\" - -";

/// The data services that may host a provider with a management socket (SEAM-19 §3.5: the
/// `nv-stx-provider-mgmt@.socket` exists only when the provider's host is nv-stx-lb or nv-stx-storage). An
/// [`InterimMgmtSocket::data_host`] outside this list is refused by the helper.
pub const MGMT_DATA_HOSTS: [&str; 2] = ["nvstx-lb", "nvstx-storage"];

/// The management socket of a provider instance whose `nvpv/1` host is a data service and which handles
/// `nv-stx.mgmt-handler.v1` for nv-stx-agent on its own socket (SEAM-19 §3.5 and §3.9 `provider-mgmt/<instance>/
/// mgmt.sock`; SEAM-12 0x0063; SEAM-16 §3.19.5). The helper renders its unit file itself
/// (`/usr/local/lib/systemd/system/<socket>`), because the core `.deb` ships only `nv-stx-provider@.socket` and an
/// older helper must accept every core `.deb`. Every value is compiled in; the socket is never a unit a request may
/// name.
#[derive(Debug, PartialEq, Eq)]
pub struct InterimMgmtSocket {
    /// `nv-stx-provider-mgmt@<instance>.socket`: the unit file the helper writes, and starts before the `nvpv/1`
    /// socket.
    pub socket: &'static str,
    /// Its `SocketUser=`: the instance's §3.2 account (its `SocketGroup=` is always `nvstx-agent`, the only peer).
    pub socket_user: &'static str,
    /// The account of the data service hosting the instance's `nvpv/1` socket, one of [`MGMT_DATA_HOSTS`]: its uid,
    /// resolved by the helper when it renders, is the service drop-in's `NVSTX_PROVIDER_HOST_UID`.
    pub data_host: &'static str,
}

impl InterimMgmtSocket {
    /// The unit file's exact text (SEAM-19 §3.5 sketch of `nv-stx-provider-mgmt@.socket`, with `SocketUser=` set):
    /// no `[Install]`, so only the helper starts it.
    #[must_use]
    pub fn unit_file(&self) -> String {
        format!(
            "# Rendered by nv-stx-helper's UnitControl Start (SEAM-19 §3.5); no package ships this file.\n\
             [Unit]\n\
             Description=nv-stx provider %i management socket (nv-stx.mgmt-handler.v1)\n\
             \n\
             [Socket]\n\
             ListenStream=/run/nv-stx/provider-mgmt/%i/mgmt.sock\n\
             FileDescriptorName=mgmt\n\
             Service=nv-stx-provider@%i.service\n\
             SocketMode=0660\n\
             SocketUser={}\n\
             SocketGroup=nvstx-agent\n\
             RemoveOnStop=yes\n\
             IPAccounting=yes\n",
            self.socket_user
        )
    }
}

/// Every provider instance the helper's `UnitControl` may act on.
pub const INTERIM_PROVIDER_UNITS: [InterimProviderUnit; 6] = [
    InterimProviderUnit {
        instance: "cp-023",
        socket: "nv-stx-provider@cp-023.socket",
        service: "nv-stx-provider@cp-023.service",
        entrypoint: "nv-stx-cp-023-admin",
        socket_user: INTERIM_CP023_SOCKET_USER,
        socket_group: INTERIM_CP023_SOCKET_GROUP,
        environment: &[],
        node_environment: &[],
        mgmt: None,
        helper_account: None,
        credential_dir: None,
        fast_listener: None,
    },
    InterimProviderUnit {
        instance: INTERIM_AUTHN_REF_INSTANCE,
        socket: "nv-stx-provider@authn-reference.socket",
        service: "nv-stx-provider@authn-reference.service",
        entrypoint: "nv-stx-authn-reference",
        socket_user: "nvstx-authnreference",
        socket_group: "nvstx-agent",
        environment: &[
            ("NVSTX_AUTHN_REF_ISSUER", INTERIM_AUTHN_REF_ISSUER),
            ("NVSTX_AUTHN_REF_KEYS", INTERIM_AUTHN_REF_KEYS),
        ],
        node_environment: &[],
        mgmt: None,
        helper_account: None,
        credential_dir: None,
        fast_listener: None,
    },
    // CP-020: nv-stx-lb hosts its nvpv/1 socket (group nvstx-lb, §3.9), nv-stx-agent its management socket
    InterimProviderUnit {
        instance: "cp-020",
        socket: "nv-stx-provider@cp-020.socket",
        service: "nv-stx-provider@cp-020.service",
        entrypoint: "nv-stx-cp-020-rack-telemetry",
        socket_user: "nvstx-cp020",
        socket_group: "nvstx-lb",
        environment: &[],
        node_environment: &[],
        mgmt: Some(InterimMgmtSocket {
            socket: "nv-stx-provider-mgmt@cp-020.socket",
            socket_user: "nvstx-cp020",
            data_host: "nvstx-lb",
        }),
        helper_account: Some(INTERIM_CP020_ACCOUNT_LINE),
        credential_dir: None,
        fast_listener: Some("lb.telemetry.wt"),
    },
    // S4.22: CP-006, hosted by nv-stx-agent itself on its nvpv/1 socket, as CP-023 is (SEAM-18 owner ruling Q11; no
    // management socket); its drop-in names the collectors' trust anchors (SEAM-19 co-owner ruling, nv-stx3, 18 Nov)
    InterimProviderUnit {
        instance: "cp-006",
        socket: "nv-stx-provider@cp-006.socket",
        service: "nv-stx-provider@cp-006.service",
        entrypoint: "nv-stx-cp-006-telemetry-export",
        socket_user: "nvstx-cp006",
        socket_group: "nvstx-agent",
        node_environment: &[],
        environment: &[("NVSTX_CP006_TRUST_ANCHORS", INTERIM_CP006_TRUST_ANCHORS)],
        mgmt: None,
        helper_account: None,
        credential_dir: None,
        fast_listener: None,
    },
    // S4.28 R2b: the read-only DTS adapter, hosted by nv-stx-agent on providers/nvi-06-dts/nvpv.sock (SEAM-26 §3.14).
    // Its account comes with its release (§3.4); its settings all default, so node.toml sets nothing for it. Started
    // only by the agent's provider set from its 0x8032 record (SEAM-26 INV-NVP-40)
    InterimProviderUnit {
        instance: "nvi-06-dts",
        socket: "nv-stx-provider@nvi-06-dts.socket",
        service: "nv-stx-provider@nvi-06-dts.service",
        entrypoint: "nv-stx-nvi-06-dts",
        socket_user: INTERIM_NVI06_ACCOUNT,
        socket_group: "nvstx-agent",
        environment: &[],
        node_environment: &[],
        mgmt: None,
        helper_account: None,
        credential_dir: None,
        fast_listener: None,
    },
    // S4.28 R2b: the read-only BMC inventory adapter, hosted the same way on providers/nvi-11-bmc/nvpv.sock. Its BMC
    // address and certificate pin come from node.toml `[bmc]`, checked before they are written; its credential is never
    // written here (the adapter reads its default 0600 file by reference, SEAM-26 INV-NVP-34)
    InterimProviderUnit {
        instance: "nvi-11-bmc",
        socket: "nv-stx-provider@nvi-11-bmc.socket",
        service: "nv-stx-provider@nvi-11-bmc.service",
        entrypoint: "nv-stx-nvi-11-bmc",
        socket_user: INTERIM_NVI11_ACCOUNT,
        socket_group: "nvstx-agent",
        environment: &[],
        node_environment: &[
            (NVI11_ENV_BASE_URL, NodeSetting::BmcBaseUrl),
            (NVI11_ENV_TLS_PIN, NodeSetting::BmcTlsPin),
        ],
        mgmt: None,
        helper_account: None,
        // its credential's directory, made by the helper after the release's account (XO q134: no operator step)
        credential_dir: Some(INTERIM_NVI11_CREDENTIAL_DIR),
        fast_listener: None,
    },
];

impl InterimProviderUnit {
    /// The service drop-in the helper writes: [`Self::service_dropin`], and for a row with a management socket
    /// ([`Self::mgmt`]) also `NVSTX_PROVIDER_AGENT_UID=<agent_uid>`, `Sockets=` naming both socket units (the
    /// service receives both descriptors, told apart by `LISTEN_FDNAMES`), and in `[Unit]` `Requires=` and `After=`
    /// of the management socket (SEAM-19 §3.5). For such a row `host_uid` is its data host's uid
    /// ([`InterimMgmtSocket::data_host`]), which the provider checks differs from `agent_uid`; for any other row it is
    /// the agent's and `agent_uid` is not written. `node_env` is [`Self::node_environment`]'s checked text (S4.28 R2b;
    /// empty for a row with none), placed after the fixed environment, inside `[Service]`.
    /// For a row with a fast listener ([`Self::fast_listener`]) and an
    /// address, `fast_addr` (the helper's [`NodeBootstrap::cp020_fast_addr`] of node.toml), it also writes
    /// [`CP020_FAST_ADDR_ENV`]`=<ip>:<port>` in `[Service]`; with `None` (no usable management bind) no such line, and
    /// CP-020 serves no fast listener.
    #[must_use]
    #[allow(clippy::too_many_arguments)] // the release, two uids, the account, then node.toml's two inputs
    pub fn rendered_service_dropin(
        &self,
        release_hex: &str,
        host_uid: u32,
        agent_uid: u32,
        user: &str,
        group: &str,
        node_env: &str,
        fast_addr: Option<SocketAddr>,
    ) -> String {
        let mut text = self.service_dropin(release_hex, host_uid, user, group);
        text.push_str(node_env);
        if let Some(addr) = fast_addr.filter(|_| self.fast_listener.is_some()) {
            text.push_str(&format!("Environment={CP020_FAST_ADDR_ENV}={addr}\n"));
        }
        if let Some(m) = &self.mgmt {
            text.push_str(&format!(
                "Environment=NVSTX_PROVIDER_AGENT_UID={agent_uid}\nSockets={} {}\n[Unit]\nRequires={}\nAfter={}\n",
                self.socket, m.socket, m.socket, m.socket
            ));
        }
        text
    }

    /// The service drop-in's exact text (§3.9 `<service>.d/50-nv-stx.conf`): the one `ExecStart=`, the row's
    /// entrypoint in the resolved release directory whose digest the helper has just admitted (never
    /// `installations/<i>/active`, so a swapped link cannot change what starts); `User=` and `Group=` from the
    /// compiled account table; the admitted release as 64 lowercase hex; the host account's uid; then the row's fixed
    /// environment. Nothing comes from a request. The `nv-stx-provider@.service` template carries no `ExecStart=`,
    /// `User=` or `Group=`, so an instance whose drop-in was never rendered cannot start. This is the `[Service]` part
    /// every row shares; the helper writes [`Self::rendered_service_dropin`], which adds a management row's lines.
    #[must_use]
    pub fn service_dropin(
        &self,
        release_hex: &str,
        host_uid: u32,
        user: &str,
        group: &str,
    ) -> String {
        let mut text = format!(
            "[Service]\nExecStart={INTERIM_RELEASES_DIR}/{release_hex}/bin/{}\nUser={user}\nGroup={group}\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={release_hex}\nEnvironment=NVSTX_PROVIDER_HOST_UID={host_uid}\n",
            self.entrypoint
        );
        for (k, v) in self.environment {
            text.push_str("Environment=");
            text.push_str(k);
            text.push('=');
            text.push_str(v);
            text.push('\n');
        }
        text
    }

    /// The service drop-in's lines of [`Self::node_environment`] (S4.28 R2b), one `Environment=<variable>=<value>` each,
    /// in row order, from node.toml's `bmc` table; empty for a row with none. Each value is checked by its setting's rule
    /// here, before anything is written, whatever parsed it: a value that fails, or an absent one, writes nothing.
    ///
    /// # Errors
    /// [`NodeEnvError`]: the first setting absent from `bmc`, or the first that breaks its rule.
    pub fn node_environment(&self, bmc: &Bmc) -> Result<String, NodeEnvError> {
        let mut text = String::new();
        for (var, setting) in self.node_environment {
            let path = setting.path();
            let v = setting.value(bmc).ok_or(NodeEnvError::Missing(path))?;
            // SEAM-12 INV-NET-28: only an https URL on 443 to an IP literal, and only a SHA-256 pin (SEAM-26 INV-NVP-34),
            // reach the unit; userinfo (a credential in a URL) and any byte that could end the line are refused
            setting
                .check(v)
                .map_err(|reason| NodeEnvError::Invalid { path, reason })?;
            text.push_str("Environment=");
            text.push_str(var);
            text.push('=');
            text.push_str(v);
            text.push('\n');
        }
        Ok(text)
    }

    /// The socket drop-in's exact text (§3.9 `<socket>.d/50-nv-stx.conf`): the row's fixed constants.
    #[must_use]
    pub fn socket_dropin(&self) -> String {
        format!(
            "[Socket]\nSocketUser={}\nSocketGroup={}\n",
            self.socket_user, self.socket_group
        )
    }
}

/// The [`INTERIM_PROVIDER_UNITS`] row whose socket unit is exactly `socket`, or `None`.
#[must_use]
pub fn interim_provider_unit(socket: &str) -> Option<&'static InterimProviderUnit> {
    INTERIM_PROVIDER_UNITS.iter().find(|u| u.socket == socket)
}

/// The `(user, group)` [`INTERIM_PROVIDER_SERVICE_ACCOUNTS`] lists for exactly `instance`, or `None`.
#[must_use]
pub fn interim_provider_service_account(instance: &str) -> Option<(&'static str, &'static str)> {
    INTERIM_PROVIDER_SERVICE_ACCOUNTS
        .iter()
        .find(|(i, _, _)| *i == instance)
        .map(|&(_, u, g)| (u, g))
}

/// A parsed, validated `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeBootstrap {
    /// The card's instance identifier.
    pub instance_id: String,
    /// Placement tags; SEAM-11 owns their meaning. Absent tags stay `None`.
    pub topology: Topology,
    /// The management listener (SEAM-12 owns planes and ports).
    pub management: Management,
    /// The resource preset choice and the core's budgets.
    pub resources: Resources,
    /// The operator's development declarations.
    pub development: Development,
    /// Who owns the clock servo (§3.25).
    pub time: TimeOwnership,
    /// The provider processes the agent hosts (interim; replaced by the system installation record).
    pub providers: Providers,
    /// `[identity]` (S4.17): the KMS relay's trust inputs, each absent, set or refused; never a parse failure.
    pub identity: Identity,
    /// `[bmc]` (S4.28 R2b): the BMC the read-only BMC inventory adapter dials.
    pub bmc: Bmc,
    /// `[frontend]` (S5.8 slice 9, interim (D3)): this node's frontend binding; `None` binds nothing.
    pub frontend: Option<Frontend>,
}

/// `[bmc]` (S4.28 R2b, interim like `[providers]`): the card's BMC as the `nvi-11-bmc` adapter dials it. The helper
/// writes each set value into that adapter's service drop-in ([`InterimProviderUnit::node_environment`]). An absent
/// table sets nothing; a set value that breaks its rule refuses the file. There is no credential key: the credential
/// stays a 0600 file the adapter reads by reference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bmc {
    /// `base_url` ([`check_bmc_base_url`]).
    pub base_url: Option<String>,
    /// `tls_pin` ([`check_bmc_tls_pin`]).
    pub tls_pin: Option<String>,
}

/// `[providers]` (interim, S1.18 slice 1, nv-stx-59's ruling Q2; replaced by the system installation record). An
/// absent table or key, or an empty list, hosts nothing, so the empty core is unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Providers {
    /// `hosted`: distinct members of [`HOSTABLE_PROVIDERS`], in file order.
    pub hosted: Vec<String>,
}

impl Providers {
    /// Whether `instance` (for example `cp-023` or `cp-020`) is hosted.
    #[must_use]
    pub fn hosts(&self, instance: &str) -> bool {
        self.hosted.iter().any(|h| h == instance)
    }
}

/// `[topology]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Topology {
    /// `site`.
    pub site: Option<String>,
    /// `rack`.
    pub rack: Option<String>,
    /// `server`.
    pub server: Option<String>,
    /// `power-domain`.
    pub power_domain: Option<String>,
}

/// `[management]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Management {
    /// Explicit `address:port` binds: never a wildcard, never port 0, at least one.
    pub bind: Vec<SocketAddr>,
    /// `agent.mgmt.cluster` (SEAM-12 0x0007) binds, the same rules as `bind` and none of its addresses; empty (the
    /// default, key absent) binds no cluster listener.
    pub cluster_bind: Vec<SocketAddr>,
    /// The interface to wait for; the agent never falls back to another.
    pub interface: String,
    /// Whether the local management socket is offered (default `true`).
    pub local_socket: bool,
}

/// `[resources]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resources {
    /// The admitted resource preset (default `empty-core@2`, SEAM-19 §3.10; `empty-core@1` still resolves).
    pub preset: PresetRef,
    /// Core-owned mutable state budget in bytes.
    pub state_budget_bytes: NonZeroU64,
    /// Package staging budget in bytes.
    pub staging_budget_bytes: NonZeroU64,
}

/// A preset reference `<name>@<revision>`; revisions are immutable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetRef {
    /// Lowercase `[a-z0-9-]` name.
    pub name: String,
    /// Revision, from 1.
    pub revision: NonZeroU32,
}

impl fmt::Display for PresetRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.revision)
    }
}

/// `[development]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Development {
    /// The operator declares the card dedicated to development (required before `development enable`, §3.21).
    pub dedicated_card: bool,
}

/// `[time]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeOwnership {
    /// The one admitted clock-servo owner; never an nv-stx component (default `platform`).
    pub servo_owner: String,
}

/// Why a bootstrap file was refused. Every variant is a configuration error: the agent exits 78 (§3.12 step 2).
/// No variant carries the file's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapError {
    /// Not valid TOML, at this 1-based position.
    Syntax {
        /// Line.
        line: usize,
        /// Column (characters).
        column: usize,
    },
    /// `schema` is absent or names another schema; the file is not read as v1.
    UnsupportedSchema {
        /// The value found, if it was a string.
        found: Option<String>,
    },
    /// A key this schema does not declare (SEAM-19 §3.10 `DEP_CONFIG_UNKNOWN_KEY`).
    UnknownKey {
        /// Its dotted path.
        path: String,
    },
    /// A required key is absent.
    Missing {
        /// Its dotted path.
        path: String,
    },
    /// A key has the wrong type or a refused value.
    Invalid {
        /// Its dotted path.
        path: String,
        /// What is wrong.
        reason: &'static str,
    },
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, column } => write!(
                f,
                "node.toml is not valid TOML at line {line}, column {column}"
            ),
            Self::UnsupportedSchema { found: Some(s) } => {
                write!(f, "node.toml schema {s:?} is not {SCHEMA:?}")
            }
            Self::UnsupportedSchema { found: None } => {
                write!(f, "node.toml must name schema = {SCHEMA:?}")
            }
            Self::UnknownKey { path } => write!(f, "node.toml: unknown key `{path}`"),
            Self::Missing { path } => write!(f, "node.toml: required key `{path}` is missing"),
            Self::Invalid { path, reason } => write!(f, "node.toml: `{path}` {reason}"),
        }
    }
}

impl BootstrapError {
    /// The registered SEAM-20 code of this refusal: `DEP_CONFIG_UNKNOWN_KEY` (DEP 20) for an unknown key. The other
    /// refusals are SEAM-19 §6 `DEP_CONFIG_INVALID`, which is not registered yet, so they report no code (`None`),
    /// never an invented one.
    pub const fn code(&self) -> Option<nv_stx_errors::ErrorCode> {
        match self {
            // SEAM-20 INV-ERR-02: the registered code, from the generated registry (SEAM-19 INV-DEP-41's refusal)
            Self::UnknownKey { .. } => Some(nv_stx_errors::dep::DEP_CONFIG_UNKNOWN_KEY),
            Self::Syntax { .. }
            | Self::UnsupportedSchema { .. }
            | Self::Missing { .. }
            | Self::Invalid { .. } => None,
        }
    }
}

impl std::error::Error for BootstrapError {}

/// CP-020's fast-listener variable (SEAM-12 §3.3 0x0013 `lb.telemetry.wt`), which `nv-stx-cp-020-rack-telemetry`
/// reads at start (S4.21, XO decision (b)). `nv-stx-helper` writes it into cp-020's `50-nv-stx.conf` service drop-in
/// (§3.9; [`InterimProviderUnit::rendered_service_dropin`]).
pub const CP020_FAST_ADDR_ENV: &str = "NVSTX_CP020_FAST_ADDR";

impl NodeBootstrap {
    /// CP-020's fast-listener address from this node's configuration (S4.21, XO decision (b)): the IP address of the
    /// first `[management] bind`, the node's Management-plane address, which SEAM-12 §3.3 gives `lb.telemetry.wt`
    /// (0x0013), with `port`, that row's default port. The caller reads the port from `nv_stx_net::registry`
    /// (nv-stx-config sits below nv-stx-net). The bind addresses were checked at parse, so it is never a wildcard;
    /// `None` for port 0 (SEAM-12 INV-NET-01).
    #[must_use]
    pub fn cp020_fast_addr(&self, port: u16) -> Option<SocketAddr> {
        let ip = self.management.bind.first()?.ip();
        (port != 0 && !ip.is_unspecified()).then_some(SocketAddr::new(ip, port))
    }

    /// CP-020's fast-address environment as a `[Service]` fragment: one
    /// `Environment=NVSTX_CP020_FAST_ADDR=<ip>:<port>` line from [`NodeBootstrap::cp020_fast_addr`], the line the
    /// helper writes into cp-020's service drop-in. Nothing in it comes from a request. `None` when there is no
    /// address.
    #[must_use]
    pub fn cp020_fast_dropin(&self, port: u16) -> Option<String> {
        let addr = self.cp020_fast_addr(port)?;
        Some(format!(
            "[Service]\nEnvironment={CP020_FAST_ADDR_ENV}={addr}\n"
        ))
    }

    /// Parses and validates the text of a `node.toml`.
    ///
    /// # Errors
    /// [`BootstrapError`]: invalid TOML, a missing or other `schema`, an unknown key, a missing required key, or a
    /// wrong type or refused value.
    pub fn parse(text: &str) -> Result<Self, BootstrapError> {
        let root: Table = text.parse().map_err(|e: toml::de::Error| {
            let (line, column) = position(text, e.span().map_or(0, |s| s.start));
            BootstrapError::Syntax { line, column }
        })?;
        // The schema tag first: another version is never read with v1's rules (SEAM-19 §5).
        match root.get("schema") {
            Some(Value::String(s)) if s == SCHEMA => {}
            Some(Value::String(s)) => {
                return Err(BootstrapError::UnsupportedSchema {
                    found: Some(s.clone()),
                });
            }
            _ => return Err(BootstrapError::UnsupportedSchema { found: None }),
        }
        check_keys(&root)?;

        let instance_id = tag(req(&root, "", "instance_id")?)?;

        let topology = match table(&root, "", "topology")? {
            None => Topology::default(),
            Some(t) => Topology {
                site: opt(t, "topology", "site")?.map(tag).transpose()?,
                rack: opt(t, "topology", "rack")?.map(tag).transpose()?,
                server: opt(t, "topology", "server")?.map(tag).transpose()?,
                power_domain: opt(t, "topology", "power-domain")?.map(tag).transpose()?,
            },
        };

        let m = table(&root, "", "management")?.ok_or_else(|| missing("management"))?;
        let bind = binds(req(m, "management", "bind")?)?;
        let cluster_bind = match opt(m, "management", "cluster_bind")? {
            None => Vec::new(),
            Some(v) => {
                let path = v.1.clone();
                let c = binds(v)?;
                // SEAM-17 OD-MGT-01: the node and cluster authorities are distinct listeners, never one socket
                if c.iter().any(|a| bind.contains(a)) {
                    return Err(invalid(&path, "must not repeat a management.bind address"));
                }
                c
            }
        };
        let management = Management {
            bind,
            cluster_bind,
            interface: interface(req(m, "management", "interface")?)?,
            local_socket: match opt(m, "management", "local_socket")? {
                None => true,
                Some(v) => boolean(v)?,
            },
        };

        let r = table(&root, "", "resources")?;
        let resources = Resources {
            preset: match r
                .map(|t| opt(t, "resources", "preset"))
                .transpose()?
                .flatten()
            {
                None => PresetRef {
                    name: "empty-core".into(),
                    // the §3.10 default is empty-core@2 (bound to the fsp01 BOM r3); a revision is immutable (§5),
                    // so @1 keeps resolving for a node.toml that names it
                    revision: NonZeroU32::MIN.saturating_add(1),
                },
                Some(v) => preset(v)?,
            },
            state_budget_bytes: budget(r, "state_budget_bytes", DEFAULT_STATE_BUDGET_BYTES)?,
            staging_budget_bytes: budget(r, "staging_budget_bytes", DEFAULT_STAGING_BUDGET_BYTES)?,
        };

        let development = match table(&root, "", "development")? {
            None => Development::default(),
            Some(t) => Development {
                dedicated_card: match opt(t, "development", "dedicated_card")? {
                    None => false,
                    Some(v) => boolean(v)?,
                },
            },
        };

        let time = TimeOwnership {
            servo_owner: match table(&root, "", "time")?
                .map(|t| opt(t, "time", "servo_owner"))
                .transpose()?
                .flatten()
            {
                None => "platform".into(),
                Some(v) => servo_owner(v)?,
            },
        };

        let providers = Providers {
            hosted: match table(&root, "", "providers")?
                .map(|t| opt(t, "providers", "hosted"))
                .transpose()?
                .flatten()
            {
                None => Vec::new(),
                Some(v) => hosted(v)?,
            },
        };

        // S4.17, the SEAM-19 owner's rule 1: [identity] never fails the parse (identity module docs)
        let identity = identity::parse(&root);

        // S4.28 R2b: each set value checked by its rule (SEAM-19 INV-DEP-41: refused, never ignored)
        let bmc = match table(&root, "", "bmc")? {
            None => Bmc::default(),
            Some(t) => {
                let setting =
                    |key: &str, s: NodeSetting| -> Result<Option<String>, BootstrapError> {
                        opt(t, "bmc", key)?
                            .map(|v| {
                                let (v, path) = string(v)?;
                                s.check(v).map_err(|reason| invalid(&path, reason))?;
                                Ok(v.to_owned())
                            })
                            .transpose()
                    };
                Bmc {
                    base_url: setting("base_url", NodeSetting::BmcBaseUrl)?,
                    tls_pin: setting("tls_pin", NodeSetting::BmcTlsPin)?,
                }
            }
        };

        // S5.8 slice 9 (interim (D3)): both binding keys required, each checked by its rule (SEAM-19 INV-DEP-41)
        let frontend = match table(&root, "", "frontend")? {
            None => None,
            Some(t) => {
                let checked = |key: &str,
                               rule: fn(&str) -> Result<(), &'static str>|
                 -> Result<String, BootstrapError> {
                    let (v, path) = string(req(t, "frontend", key)?)?;
                    rule(v).map_err(|reason| invalid(&path, reason))?;
                    Ok(v.to_owned())
                };
                let haproxy = match opt(t, "frontend", "haproxy")? {
                    None => DEFAULT_FRONTEND_HAPROXY.to_owned(),
                    Some(v) => {
                        let (v, path) = string(v)?;
                        check_frontend_haproxy(v).map_err(|reason| invalid(&path, reason))?;
                        v.to_owned()
                    }
                };
                let poll_s = match opt(t, "frontend", "poll_s")? {
                    None => DEFAULT_FRONTEND_POLL_S,
                    Some((Value::Integer(n), path)) => u32::try_from(*n)
                        .ok()
                        .filter(|n| (1..=MAX_FRONTEND_POLL_S).contains(n))
                        .ok_or_else(|| invalid(&path, "must be an integer from 1 to 3600"))?,
                    Some((_, path)) => {
                        return Err(invalid(&path, "must be an integer from 1 to 3600"));
                    }
                };
                Some(Frontend {
                    ingress_group: checked("ingress_group", check_frontend_ingress_group)?,
                    frontend: checked("frontend", check_frontend_token)?,
                    haproxy,
                    poll_s,
                })
            }
        };

        Ok(Self {
            instance_id,
            topology,
            management,
            resources,
            development,
            time,
            providers,
            identity,
            bmc,
            frontend,
        })
    }

    /// The L3 layer input (SEAM-19 §3.10): every configuration key this file set or defaulted, at its
    /// [`DECLARED_KEYS`] path (`schema` is the format tag, not a key). Absent topology tags are absent here too.
    /// `[identity]` is not in it yet: its keys have no layer registry row (owed with their SEAM-19 rows).
    pub fn layer_values(&self) -> BTreeMap<KeyPath, ConfigValue> {
        let mut out = BTreeMap::new();
        let mut put = |path: &str, v: ConfigValue| {
            // every path here is a DECLARED_KEYS path, which KeyPath accepts (a test pins it)
            if let Ok(k) = KeyPath::new(path) {
                out.insert(k, v);
            }
        };
        let s = |v: &str| ConfigValue::String(v.to_owned());
        // TOML integers are i64, so a parsed budget always fits; the default constants are small
        let int = |n: NonZeroU64| ConfigValue::Integer(i64::try_from(n.get()).unwrap_or(i64::MAX));
        put("instance_id", s(&self.instance_id));
        for (k, v) in [
            ("topology.site", &self.topology.site),
            ("topology.rack", &self.topology.rack),
            ("topology.server", &self.topology.server),
            ("topology.power-domain", &self.topology.power_domain),
        ] {
            if let Some(v) = v {
                put(k, s(v));
            }
        }
        put(
            "management.bind",
            ConfigValue::StringList(
                self.management
                    .bind
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        );
        if !self.management.cluster_bind.is_empty() {
            put(
                "management.cluster_bind",
                ConfigValue::StringList(
                    self.management
                        .cluster_bind
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                ),
            );
        }
        put("management.interface", s(&self.management.interface));
        put(
            "management.local_socket",
            ConfigValue::Bool(self.management.local_socket),
        );
        put("resources.preset", s(&self.resources.preset.to_string()));
        put(
            "resources.state_budget_bytes",
            int(self.resources.state_budget_bytes),
        );
        put(
            "resources.staging_budget_bytes",
            int(self.resources.staging_budget_bytes),
        );
        put(
            "development.dedicated_card",
            ConfigValue::Bool(self.development.dedicated_card),
        );
        put("time.servo_owner", s(&self.time.servo_owner));
        if !self.providers.hosted.is_empty() {
            put(
                "providers.hosted",
                ConfigValue::StringList(self.providers.hosted.clone()),
            );
        }
        if let Some(v) = &self.bmc.base_url {
            put("bmc.base_url", s(v));
        }
        if let Some(v) = &self.bmc.tls_pin {
            put("bmc.tls_pin", s(v));
        }
        if let Some(f) = &self.frontend {
            put("frontend.ingress_group", s(&f.ingress_group));
            put("frontend.frontend", s(&f.frontend));
            put("frontend.haproxy", s(&f.haproxy));
            put("frontend.poll_s", ConfigValue::Integer(i64::from(f.poll_s)));
        }
        out
    }
}

/// `providers.hosted`: an array of distinct [`HOSTABLE_PROVIDERS`] members (empty hosts nothing).
fn hosted((v, path): (&Value, String)) -> Result<Vec<String>, BootstrapError> {
    let Value::Array(items) = v else {
        return Err(invalid(
            &path,
            "must be an array of provider instance names",
        ));
    };
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(s) = item else {
            return Err(invalid(
                &path,
                "must be an array of provider instance names",
            ));
        };
        // SEAM-19 INV-DEP-41: a closed list; an instance this build cannot host is refused, never ignored
        if !HOSTABLE_PROVIDERS.contains(&s.as_str()) {
            return Err(invalid(&path, "names a provider this node cannot host"));
        }
        if out.contains(s) {
            return Err(invalid(&path, "must not repeat a provider"));
        }
        out.push(s.clone());
    }
    Ok(out)
}

/// 1-based (line, column) of a byte offset; an offset past the text or inside a character clamps to the end.
fn position(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count().saturating_add(1);
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |l| l.chars().count())
        .saturating_add(1);
    (line, column)
}

fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

fn missing(path: &str) -> BootstrapError {
    BootstrapError::Missing {
        path: path.to_owned(),
    }
}

fn invalid(path: &str, reason: &'static str) -> BootstrapError {
    BootstrapError::Invalid {
        path: path.to_owned(),
        reason,
    }
}

/// Every key of every known table is declared; the first unknown one (in key order) is named.
fn check_keys(root: &Table) -> Result<(), BootstrapError> {
    for (path, keys) in DECLARED_KEYS {
        let t = if path.is_empty() {
            root
        } else {
            match root.get(*path) {
                Some(Value::Table(t)) => t,
                // absent here; a non-table value is reported by the typed pass
                _ => continue,
            }
        };
        let declared: BTreeSet<&str> = keys.iter().copied().collect();
        if let Some(k) = t.keys().find(|k| !declared.contains(k.as_str())) {
            return Err(BootstrapError::UnknownKey {
                path: join(path, k),
            });
        }
    }
    Ok(())
}

fn table<'a>(t: &'a Table, parent: &str, key: &str) -> Result<Option<&'a Table>, BootstrapError> {
    match t.get(key) {
        None => Ok(None),
        Some(Value::Table(inner)) => Ok(Some(inner)),
        Some(_) => Err(invalid(&join(parent, key), "must be a table")),
    }
}

fn opt<'a>(
    t: &'a Table,
    parent: &str,
    key: &str,
) -> Result<Option<(&'a Value, String)>, BootstrapError> {
    Ok(t.get(key).map(|v| (v, join(parent, key))))
}

fn req<'a>(t: &'a Table, parent: &str, key: &str) -> Result<(&'a Value, String), BootstrapError> {
    opt(t, parent, key)?.ok_or_else(|| missing(&join(parent, key)))
}

fn string((v, path): (&Value, String)) -> Result<(&str, String), BootstrapError> {
    match v {
        Value::String(s) => Ok((s.as_str(), path)),
        _ => Err(invalid(&path, "must be a string")),
    }
}

fn boolean((v, path): (&Value, String)) -> Result<bool, BootstrapError> {
    match v {
        Value::Boolean(b) => Ok(*b),
        _ => Err(invalid(&path, "must be true or false")),
    }
}

/// A non-empty identifier or tag of at most [`MAX_TAG_BYTES`] bytes with no control characters.
fn tag(v: (&Value, String)) -> Result<String, BootstrapError> {
    let (s, path) = string(v)?;
    if s.is_empty() {
        return Err(invalid(&path, "must not be empty"));
    }
    if s.len() > MAX_TAG_BYTES {
        return Err(invalid(&path, "is longer than 128 bytes"));
    }
    if s.chars().any(char::is_control) {
        return Err(invalid(&path, "must not contain control characters"));
    }
    Ok(s.to_owned())
}

/// `management.bind`: explicit socket-address literals, never unspecified, never port 0, no duplicates, at least one.
fn binds((v, path): (&Value, String)) -> Result<Vec<SocketAddr>, BootstrapError> {
    let Value::Array(items) = v else {
        return Err(invalid(
            &path,
            "must be an array of \"address:port\" strings",
        ));
    };
    if items.is_empty() {
        return Err(invalid(&path, "must name at least one address:port"));
    }
    let mut out: Vec<SocketAddr> = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(s) = item else {
            return Err(invalid(
                &path,
                "must be an array of \"address:port\" strings",
            ));
        };
        // a literal only: a host name is never resolved, so the bind is exactly what the operator wrote
        let a: SocketAddr = s
            .parse()
            .map_err(|_| invalid(&path, "entries must be address:port literals"))?;
        // SEAM-12 INV-NET-01: no wildcard or unspecified bind; every bind names an explicit configured address
        if a.ip().is_unspecified() {
            return Err(invalid(&path, "must not bind a wildcard address"));
        }
        if a.port() == 0 {
            return Err(invalid(&path, "must name a port other than 0"));
        }
        if out.contains(&a) {
            return Err(invalid(&path, "must not repeat an address:port"));
        }
        out.push(a);
    }
    Ok(out)
}

/// `management.interface`: a Linux interface name.
fn interface(v: (&Value, String)) -> Result<String, BootstrapError> {
    let (s, path) = string(v)?;
    if s.is_empty() || s.len() > MAX_INTERFACE_BYTES {
        return Err(invalid(&path, "must be 1 to 15 bytes"));
    }
    if s == "."
        || s == ".."
        || s.chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
    {
        return Err(invalid(&path, "is not a valid interface name"));
    }
    Ok(s.to_owned())
}

/// `resources.preset`: `<name>@<revision>`, name `[a-z0-9-]+`, revision from 1.
fn preset(v: (&Value, String)) -> Result<PresetRef, BootstrapError> {
    let (s, path) = string(v)?;
    let bad = || {
        invalid(
            &path,
            "must be <name>@<revision> (lowercase name, revision from 1)",
        )
    };
    let (name, rev) = s.split_once('@').ok_or_else(bad)?;
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(bad());
    }
    if rev.is_empty() || !rev.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let revision = rev
        .parse::<u32>()
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(bad)?;
    Ok(PresetRef {
        name: name.to_owned(),
        revision,
    })
}

/// A `resources` budget: a positive TOML integer (never a float or a string), else the L0 default.
fn budget(r: Option<&Table>, key: &str, default: u64) -> Result<NonZeroU64, BootstrapError> {
    let Some((v, path)) = r.map(|t| opt(t, "resources", key)).transpose()?.flatten() else {
        return NonZeroU64::new(default).ok_or_else(|| invalid(key, "has no default"));
    };
    match v {
        Value::Integer(i) => u64::try_from(*i)
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or_else(|| invalid(&path, "must be a positive integer")),
        _ => Err(invalid(
            &path,
            "must be an integer (bytes), never a float or a string",
        )),
    }
}

/// `time.servo_owner`: the admitted clock-servo owner, never an nv-stx component.
fn servo_owner(v: (&Value, String)) -> Result<String, BootstrapError> {
    let s = tag(v.clone())?;
    // SEAM-19 INV-DEP-34: nv-stx runs no clock servo and never sets the system clock
    if s.to_ascii_lowercase().starts_with("nv-stx") {
        return Err(invalid(
            &v.1,
            "must name the platform's clock owner, never an nv-stx component",
        ));
    }
    Ok(s)
}
