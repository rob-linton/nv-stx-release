//! The `bed-seed-system` tool, apart from `main` so `tests/bed_seed_system_tool.rs` drives [`run_with`] over an
//! in-memory [`SystemWriter`].
//!
//! ```text
//! bed-seed-system ingress-group --group-file <json> --pd <host:port> --ca <pem> --cert <pem> --key <pem> \
//!     [--trust-domain <dev-...>] [--meta-link <mtls|loopback-plaintext>]
//! bed-seed-system binding --principal <pr_...> --binding <rb_...> --granted-by <pr_...> --pd <host:port> \
//!     --ca <pem> --cert <pem> --key <pem> [--trust-domain <dev-...>] [--meta-link <mtls|loopback-plaintext>] \
//!     [--login <name> --realm <rm_...> --password-file <0600 file>]
//! bed-seed-system tenant --tenant <tn_...> --name <tenant name> --root <pr_...> --login <name> --realm <rm_...> \
//!     --password-file <0600 file> --pd <host:port> --ca <pem> --cert <pem> --key <pem> [--trust-domain <dev-...>] \
//!     [--meta-link <mtls|loopback-plaintext>]
//! ```
//!
//! `tenant` (S2.9) writes a second tenant whose root logs in on the agent's cluster listener (`nv-stxctl login`): the
//! tenant's TenantRecord `0x01`, TenantNameIndex `0x02` and root Principal `0x04`, and the root's PrincipalByLoginName
//! `0x05` and LocalCredential `0x25` at the tenant home, as storage's first-tenant start writes them for the first
//! (`bed_system_seed::seed_tenant_root`). The realm is the existing bootstrap realm; its `0x03` is never written.
//!
//! In order, stopping at the first refusal (the bed seed tools' order, as `bed-seed-time-policy`):
//! 1. **Arguments.** A subcommand, then flags that each take one value, each at most once. IDs are the canonical
//!    lowercase text forms (a non-canonical one is refused, never normalized). `binding`'s `--login`, `--realm` and
//!    `--password-file` come all three or not at all; `tenant` needs all three. The password is never an argument or
//!    an environment value.
//! 2. **Input.** `ingress-group`: the JSON file (at most 1 MiB) is the group in the shape CP-023's
//!    `GET S/ingress-groups/{ig}` answers, without `etag`: `group_id`, `revision` (the IngressRevision, a decimal
//!    string), `endpoints[] {endpoint_id, aliases[] {name, virtual_hosted}}`, `members[] {name, node_id, s3,
//!    s3_proxied (optional, null for none), readiness_port, weight, desired (serve|drain|remove)}`, `weights`
//!    (equal|capacity), `slow_start_s`, `proxy_protocol` (off|v2), `frontends[] {frontend_id, mode
//!    (managed|customer_managed), vips[]}`, `drain_bound_s`, and optionally `schema_version` (1). Unknown members are
//!    refused. The body rules are MD's encoder's, run before any connection (`bed_system_seed::ingress_group_row`).
//!    `binding`: the binding is built and encoded (`bed_system_seed::system_binding_rows`). With `--login`: the
//!    password file, opened `O_NOFOLLOW | O_NONBLOCK` and judged on the `fstat` of that descriptor (a regular file, no
//!    group or other bit, owned by this process's uid by SEAM-13's one owner rule), one line with its trailing newline
//!    dropped, held zeroized; the login name in SEAM-14's grammar and the password by the product's new-password rule
//!    (`bed_system_seed::SystemLoginSeed`); a fresh credential ID from the OS random source. `tenant`: the tenant name by
//!    SEAM-02's `TenantName` rule (never folded), the three tenant rows encoded (`bed_system_seed::tenant_rows`), and the
//!    password file and login as `binding --login`.
//! 3. **Trust-domain gate**, before any connection: the meta-plane client chain must verify to `--ca`, and its domain
//!    must be `dev-*` (and `--trust-domain`'s, when given).
//! 4. **Private key file**, before any connection.
//! 5. **TiKV.** One transaction (`bed_system_seed::seed_ingress_group` / `seed_system_binding` /
//!    `seed_tenant_root`): written at `record_revision` 1 when absent, nothing when the same rows are stored, refused
//!    (nothing written) when another body is stored under the key or a rule of the tenant or login rows refuses (the
//!    name held by another tenant, the login held by another principal or home; `bed_system_seed` module docs).
//! 6. **Report.** One JSON line (IDs, the login name and the outcome only: never the password, its verifier or the
//!    credential ID).
//!
//! Exit codes: 0 written (or unchanged), 1 refused, 2 usage.

use std::ffi::OsString;
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use nv_stx_cp_019_tikv_metadata::bed_source::{DevTrustDomain, read_private_file};
use nv_stx_cp_019_tikv_metadata::bed_system_seed::{
    SystemBindingSeed, SystemLoginSeed, SystemSeedOutcome, TenantRootSeed, ingress_group_row,
    seed_ingress_group, seed_system_binding, seed_tenant_root, system_binding_rows, tenant_rows,
};
use nv_stx_cp_019_tikv_metadata::client::{
    MetaCaBundle, MetaLink, MetaTls, install_crypto_provider, link_config,
};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_metadata::records::ingress_group::{
    EndpointRoutes, FrontendMode, FrontendSpec, IngressGroup, MemberDesired, MemberNet,
    ProxyProtocol, RouteAlias, WeightMode,
};
use nv_stx_types::id::{
    CredentialId, EndpointId, IngressGroupId, NodeId, PrincipalId, RealmId, RoleBindingId, TenantId,
};
use nv_stx_types::name::TenantName;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

pub(crate) const EXIT_WRITTEN: i32 = 0;
pub(crate) const EXIT_REFUSED: i32 = 1;
pub(crate) const EXIT_USAGE: i32 = 2;

const USAGE: &str = "usage: bed-seed-system ingress-group --group-file <json> --pd <host:port> --ca <pem> \
--cert <pem> --key <pem> [--trust-domain <dev-...>] [--meta-link <mtls|loopback-plaintext>]\n       \
bed-seed-system binding --principal <pr_...> --binding <rb_...> --granted-by <pr_...> --pd <host:port> --ca <pem> \
--cert <pem> --key <pem> [--trust-domain <dev-...>] [--meta-link <mtls|loopback-plaintext>] \
[--login <name> --realm <rm_...> --password-file <0600 file>]\n       \
bed-seed-system tenant --tenant <tn_...> --name <tenant name> --root <pr_...> --login <name> --realm <rm_...> \
--password-file <0600 file> --pd <host:port> --ca <pem> --cert <pem> --key <pem> [--trust-domain <dev-...>] \
[--meta-link <mtls|loopback-plaintext>]";
const MAX_KEY_FILE: usize = 16 * 1024;
const MAX_GROUP_FILE: u64 = 1 << 20;
/// The longest password file: the product's longest password (256 bytes) and one trailing newline.
const MAX_PASSWORD_FILE: usize = 257;
/// What one read of the password file takes at most: one byte past [`MAX_PASSWORD_FILE`], to see a longer file.
const PASSWORD_READ_CAP: u64 = 258;
const STORE_LIMIT: Duration = Duration::from_secs(30);

/// The login to seed: the system principal's with its binding, or the tenant root's.
#[derive(Debug)]
pub(crate) struct LoginArgs {
    pub(crate) login: String,
    pub(crate) realm: RealmId,
    pub(crate) password_file: PathBuf,
}

/// What to seed.
#[derive(Debug)]
pub(crate) enum What {
    IngressGroup {
        file: PathBuf,
    },
    Binding {
        principal: PrincipalId,
        binding: RoleBindingId,
        granted_by: PrincipalId,
        login: Option<LoginArgs>,
    },
    Tenant {
        tenant: TenantId,
        /// The name as given; SEAM-02's rule is applied at the input step.
        name: String,
        root: PrincipalId,
        login: LoginArgs,
    },
}

/// The parsed arguments.
#[derive(Debug)]
pub(crate) struct Args {
    pub(crate) what: What,
    pub(crate) pd: String,
    pub(crate) ca: PathBuf,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) trust_domain: Option<String>,
    pub(crate) meta_link: Option<String>,
}

/// A canonical typed ID: the text must parse and round-trip to itself.
macro_rules! canonical {
    ($ty:ty, $text:expr, $what:expr) => {{
        let t: &str = $text;
        <$ty>::parse_text(t)
            .ok()
            .filter(|id| id.to_text() == t)
            .ok_or_else(|| format!("{} is not a canonical ID", $what))
    }};
}

pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Args, String> {
    let mut it = args.into_iter();
    let sub = it
        .next()
        .ok_or("a subcommand is required: ingress-group, binding or tenant")?
        .into_string()
        .map_err(|_| "the subcommand is not UTF-8")?;
    let (mut pd, mut ca, mut cert, mut key, mut td, mut link) =
        (None, None, None, None, None, None);
    let (mut file, mut principal, mut binding, mut granted) = (None, None, None, None);
    let (mut login, mut realm, mut password_file) = (None, None, None);
    let (mut tenant, mut name, mut root) = (None, None, None);
    while let Some(flag) = it.next() {
        let flag = flag.into_string().map_err(|_| "a flag is not UTF-8")?;
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))?
            .into_string()
            .map_err(|_| format!("{flag}'s value is not UTF-8"))?;
        let once = |slot: &mut Option<String>| {
            if slot.replace(value.clone()).is_some() {
                Err(format!("{flag} given twice"))
            } else {
                Ok(())
            }
        };
        match (sub.as_str(), flag.as_str()) {
            (_, "--pd") => once(&mut pd)?,
            (_, "--ca") => once(&mut ca)?,
            (_, "--cert") => once(&mut cert)?,
            (_, "--key") => once(&mut key)?,
            (_, "--trust-domain") => once(&mut td)?,
            (_, "--meta-link") => once(&mut link)?,
            ("ingress-group", "--group-file") => once(&mut file)?,
            ("binding", "--principal") => once(&mut principal)?,
            ("binding", "--binding") => once(&mut binding)?,
            ("binding", "--granted-by") => once(&mut granted)?,
            ("binding" | "tenant", "--login") => once(&mut login)?,
            ("binding" | "tenant", "--realm") => once(&mut realm)?,
            ("binding" | "tenant", "--password-file") => once(&mut password_file)?,
            ("tenant", "--tenant") => once(&mut tenant)?,
            ("tenant", "--name") => once(&mut name)?,
            ("tenant", "--root") => once(&mut root)?,
            _ => return Err(format!("unknown flag {flag} for {sub}")),
        }
    }
    let login_args = |login, realm: String, file: String| -> Result<LoginArgs, String> {
        Ok(LoginArgs {
            login,
            realm: canonical!(RealmId, &realm, "--realm")?,
            password_file: file.into(),
        })
    };
    let need = |v: Option<String>, f: &str| v.ok_or_else(|| format!("{f} is required"));
    let what = match sub.as_str() {
        "ingress-group" => What::IngressGroup {
            file: need(file, "--group-file")?.into(),
        },
        "binding" => What::Binding {
            principal: canonical!(PrincipalId, &need(principal, "--principal")?, "--principal")?,
            binding: canonical!(RoleBindingId, &need(binding, "--binding")?, "--binding")?,
            granted_by: canonical!(PrincipalId, &need(granted, "--granted-by")?, "--granted-by")?,
            login: match (login, realm, password_file) {
                (None, None, None) => None,
                (Some(login), Some(realm), Some(file)) => Some(login_args(login, realm, file)?),
                _ => {
                    return Err(
                        "--login, --realm and --password-file come all three or not at all".into(),
                    );
                }
            },
        },
        "tenant" => What::Tenant {
            tenant: canonical!(TenantId, &need(tenant, "--tenant")?, "--tenant")?,
            name: need(name, "--name")?,
            root: canonical!(PrincipalId, &need(root, "--root")?, "--root")?,
            login: login_args(
                need(login, "--login")?,
                need(realm, "--realm")?,
                need(password_file, "--password-file")?,
            )?,
        },
        other => return Err(format!("unknown subcommand {other}")),
    };
    Ok(Args {
        what,
        pd: need(pd, "--pd")?,
        ca: need(ca, "--ca")?.into(),
        cert: need(cert, "--cert")?.into(),
        key: need(key, "--key")?.into(),
        trust_domain: td,
        meta_link: link,
    })
}

/// `v` as an object holding only `allowed` members and every one of `required`.
fn object<'a>(
    v: &'a Value,
    what: &str,
    allowed: &[&str],
    required: &[&str],
) -> Result<&'a Map<String, Value>, String> {
    let o = v
        .as_object()
        .ok_or_else(|| format!("{what} is not an object"))?;
    if let Some(k) = o.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("{what} has an unknown member {k:?}"));
    }
    if let Some(k) = required.iter().find(|k| !o.contains_key(**k)) {
        return Err(format!("{what} has no {k}"));
    }
    Ok(o)
}

fn text<'a>(o: &'a Map<String, Value>, k: &str, what: &str) -> Result<&'a str, String> {
    o.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{what}.{k} is not a string"))
}

fn uint(o: &Map<String, Value>, k: &str, what: &str) -> Result<u32, String> {
    o.get(k)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| format!("{what}.{k} is not a 32-bit unsigned integer"))
}

fn array<'a>(o: &'a Map<String, Value>, k: &str, what: &str) -> Result<&'a [Value], String> {
    o.get(k)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("{what}.{k} is not an array"))
}

/// The group the JSON `doc` describes (module docs, step 2); MD's body rules are checked later, by its encoder.
pub(crate) fn group_from_json(doc: &str) -> Result<IngressGroup, String> {
    let v: Value =
        serde_json::from_str(doc).map_err(|_| "the group file is not JSON".to_owned())?;
    let g = object(
        &v,
        "the group",
        &[
            "schema_version",
            "group_id",
            "revision",
            "endpoints",
            "members",
            "weights",
            "slow_start_s",
            "proxy_protocol",
            "frontends",
            "drain_bound_s",
        ],
        &[
            "group_id",
            "revision",
            "endpoints",
            "members",
            "weights",
            "slow_start_s",
            "proxy_protocol",
            "frontends",
            "drain_bound_s",
        ],
    )?;
    if g.contains_key("schema_version") && uint(g, "schema_version", "the group")? != 1 {
        return Err("the group's schema_version is not 1".into());
    }
    let group = canonical!(
        IngressGroupId,
        text(g, "group_id", "the group")?,
        "group_id"
    )?;
    // a generation in JSON is a decimal string (SEAM-02)
    let revision: u64 = text(g, "revision", "the group")?
        .parse()
        .map_err(|_| "revision is not a decimal string")?;
    let endpoints = array(g, "endpoints", "the group")?
        .iter()
        .map(|e| {
            let e = object(
                e,
                "an endpoint",
                &["endpoint_id", "aliases"],
                &["endpoint_id", "aliases"],
            )?;
            let id = canonical!(
                EndpointId,
                text(e, "endpoint_id", "an endpoint")?,
                "endpoint_id"
            )?;
            let aliases = array(e, "aliases", "an endpoint")?
                .iter()
                .map(|a| {
                    let a = object(
                        a,
                        "an alias",
                        &["name", "virtual_hosted"],
                        &["name", "virtual_hosted"],
                    )?;
                    Ok(RouteAlias {
                        name: text(a, "name", "an alias")?.to_owned(),
                        virtual_hosted: a
                            .get("virtual_hosted")
                            .and_then(Value::as_bool)
                            .ok_or("an alias's virtual_hosted is not a boolean")?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(EndpointRoutes {
                endpoint_id: id.as_bytes().to_vec(),
                aliases,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let member_keys = [
        "name",
        "node_id",
        "s3",
        "s3_proxied",
        "readiness_port",
        "weight",
        "desired",
    ];
    let members = array(g, "members", "the group")?
        .iter()
        .map(|m| {
            let m = object(
                m,
                "a member",
                &member_keys,
                &[
                    "name",
                    "node_id",
                    "s3",
                    "readiness_port",
                    "weight",
                    "desired",
                ],
            )?;
            let node = canonical!(NodeId, text(m, "node_id", "a member")?, "node_id")?;
            let s3_proxied = match m.get("s3_proxied") {
                None | Some(Value::Null) => String::new(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => return Err("a member's s3_proxied is not a string".into()),
            };
            let desired = match text(m, "desired", "a member")? {
                "serve" => MemberDesired::Serve,
                "drain" => MemberDesired::Drain,
                "remove" => MemberDesired::Remove,
                _ => return Err("a member's desired is not serve, drain or remove".into()),
            };
            Ok(MemberNet {
                name: text(m, "name", "a member")?.to_owned(),
                node_id: node.as_bytes().to_vec(),
                s3: text(m, "s3", "a member")?.to_owned(),
                s3_proxied,
                readiness_port: uint(m, "readiness_port", "a member")?,
                weight: uint(m, "weight", "a member")?,
                desired: desired as u32,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let weights = match text(g, "weights", "the group")? {
        "equal" => WeightMode::Equal,
        "capacity" => WeightMode::Capacity,
        _ => return Err("weights is not equal or capacity".into()),
    };
    let proxy_protocol = match text(g, "proxy_protocol", "the group")? {
        "off" => ProxyProtocol::Off,
        "v2" => ProxyProtocol::V2,
        _ => return Err("proxy_protocol is not off or v2".into()),
    };
    let frontends = array(g, "frontends", "the group")?
        .iter()
        .map(|f| {
            let f = object(
                f,
                "a frontend",
                &["frontend_id", "mode", "vips"],
                &["frontend_id", "mode", "vips"],
            )?;
            let mode = match text(f, "mode", "a frontend")? {
                "managed" => FrontendMode::Managed,
                "customer_managed" => FrontendMode::CustomerManaged,
                _ => return Err("a frontend's mode is not managed or customer_managed".into()),
            };
            let vips = array(f, "vips", "a frontend")?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or("a vip is not a string".to_owned())
                })
                .collect::<Result<Vec<_>, String>>()?;
            Ok(FrontendSpec {
                frontend_id: text(f, "frontend_id", "a frontend")?.to_owned(),
                mode: mode as u32,
                vips,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(IngressGroup {
        schema_version: 1,
        group_id: group.as_bytes().to_vec(),
        revision,
        endpoints,
        members,
        weights: weights as u32,
        slow_start_s: uint(g, "slow_start_s", "the group")?,
        proxy_protocol: proxy_protocol as u32,
        frontends,
        drain_bound_s: uint(g, "drain_bound_s", "the group")?,
    })
}

/// The group file's text, at most [`MAX_GROUP_FILE`] bytes.
fn read_group_file(path: &Path) -> Result<String, String> {
    let f = std::fs::File::open(path).map_err(|_| format!("{} is not readable", path.display()))?;
    let mut s = String::new();
    f.take(MAX_GROUP_FILE + 1)
        .read_to_string(&mut s)
        .map_err(|_| format!("{} is not readable UTF-8", path.display()))?;
    if s.len() as u64 > MAX_GROUP_FILE {
        return Err(format!("{} is larger than 1 MiB", path.display()));
    }
    Ok(s)
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let v = CertificateDer::pem_file_iter(path)
        .map_err(|_| format!("{} is not readable PEM", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{} is not readable PEM", path.display()))?;
    if v.is_empty() {
        return Err(format!("{} holds no certificate", path.display()));
    }
    Ok(v)
}

/// The store writes: the only steps that connect to anything.
pub(crate) trait SystemWriter {
    /// Runs `bed_system_seed::seed_ingress_group`'s transaction for `group`.
    ///
    /// # Errors
    /// A message naming the class of the failure, never a value.
    fn ingress_group(&self, a: &Args, group: &IngressGroup) -> Result<SystemSeedOutcome, String>;
    /// Runs `bed_system_seed::seed_system_binding`'s transaction for `seed`, with `login`'s rows when given.
    ///
    /// # Errors
    /// As [`SystemWriter::ingress_group`].
    fn binding(
        &self,
        a: &Args,
        seed: &SystemBindingSeed,
        login: Option<&SystemLoginSeed>,
    ) -> Result<SystemSeedOutcome, String>;
    /// Runs `bed_system_seed::seed_tenant_root`'s transaction for `seed` and its root's `login`.
    ///
    /// # Errors
    /// As [`SystemWriter::ingress_group`].
    fn tenant(
        &self,
        a: &Args,
        seed: &TenantRootSeed,
        login: &SystemLoginSeed,
    ) -> Result<SystemSeedOutcome, String>;
}

/// The real store: TiKV through PD, over the meta-plane link the arguments name.
pub(crate) struct TikvWriter;

impl TikvWriter {
    fn on_store<F>(a: &Args, write: F) -> Result<SystemSeedOutcome, String>
    where
        F: AsyncFnOnce(
            &tikv_client::TransactionClient,
        ) -> Result<SystemSeedOutcome, nv_stx_metadata::authority::MdError>,
    {
        install_crypto_provider()
            .map_err(|_| "the aws-lc-rs crypto provider cannot be installed")?;
        let tls = MetaTls {
            ca: MetaCaBundle::from_meta_plane_pem(a.ca.clone()),
            cert: a.cert.clone(),
            key: a.key.clone(),
        };
        let link = MetaLink::named(a.meta_link.as_deref(), tls)?;
        let pd = vec![a.pd.clone()];
        let cfg = link_config(&link, &pd, Duration::from_secs(10))
            .ok_or("--meta-link loopback-plaintext needs a loopback --pd")?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| "no async runtime")?;
        rt.block_on(async {
            let run = async {
                let client = tikv_client::TransactionClient::new_with_config(pd, cfg)
                    .await
                    .map_err(|_| "the metadata store cannot be reached".to_owned())?;
                write(&client).await.map_err(|e| {
                    format!(
                        "the metadata store refused the seed: {}",
                        e.code().name().unwrap_or("an unregistered code")
                    )
                })
            };
            tokio::time::timeout(STORE_LIMIT, run)
                .await
                .unwrap_or_else(|_| {
                    Err(
                        "the metadata store did not answer in time (a re-run reports what is stored)"
                            .into(),
                    )
                })
        })
    }
}

impl SystemWriter for TikvWriter {
    fn ingress_group(&self, a: &Args, group: &IngressGroup) -> Result<SystemSeedOutcome, String> {
        Self::on_store(a, async |c| seed_ingress_group(c, group).await)
    }
    fn binding(
        &self,
        a: &Args,
        seed: &SystemBindingSeed,
        login: Option<&SystemLoginSeed>,
    ) -> Result<SystemSeedOutcome, String> {
        Self::on_store(a, async |c| seed_system_binding(c, seed, login).await)
    }
    fn tenant(
        &self,
        a: &Args,
        seed: &TenantRootSeed,
        login: &SystemLoginSeed,
    ) -> Result<SystemSeedOutcome, String> {
        Self::on_store(a, async |c| seed_tenant_root(c, seed, login).await)
    }
}

/// The password in `path`, read without following a symlink and judged on the `fstat` of the descriptor opened: a
/// regular file, no group or other permission bit, owned by this process's uid (SEAM-13's one owner rule,
/// `nv_stx_net::proc_ids`). One line: a trailing newline is dropped. The bytes stay zeroized; an error names the path
/// and the rule only.
///
/// # Errors
/// The rule the file breaks.
pub(crate) fn read_password_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    use rustix::fs::{FileType, Mode, OFlags};
    let refuse = |rule: &str| format!("{}: the password file {rule}", path.display());
    if !path.is_absolute() {
        return Err(refuse("must be an absolute path"));
    }
    // SEAM-14 INV-AUZ-42: never through a symlink, and never a wait on a FIFO; every check is on this descriptor's fstat
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            refuse("must not be a symlink")
        } else {
            refuse("cannot be opened")
        }
    })?;
    let st = rustix::fs::fstat(&fd).map_err(|_| refuse("cannot be read"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(refuse("must be a regular file"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(refuse("must be mode 0600 or stricter"));
    }
    // SEAM-13 INV-ID-58: the process's ids only from SEAM-13's one reader, and its one owner rule
    let ids = nv_stx_net::proc_ids::current().map_err(|_| refuse("cannot be judged: no uid"))?;
    nv_stx_net::proc_ids::owner_rule(st.st_uid, ids)
        .map_err(|_| refuse("must be owned by this process's uid"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_FILE));
    std::fs::File::from(fd)
        .take(PASSWORD_READ_CAP)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse("cannot be read"))?;
    if bytes.len() > MAX_PASSWORD_FILE {
        return Err(refuse("is longer than 256 bytes and a newline"));
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    Ok(bytes)
}

/// A fresh CredentialId from the OS random source, for the account's first `0x25`.
fn fresh_credential() -> Result<CredentialId, String> {
    use aws_lc_rs::rand::SecureRandom as _;
    let mut b = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| "no OS randomness for the credential ID".to_owned())?;
    CredentialId::from_bytes(b).map_err(|_| "the credential ID drawn is not valid".to_owned())
}

/// The input of `a`, built and checked before any connection.
enum Input {
    Group(IngressGroup),
    Binding(SystemBindingSeed, Option<SystemLoginSeed>),
    Tenant(TenantRootSeed, SystemLoginSeed),
}

/// `l`'s account: the password file read by its rules, the login and password by the product's, a fresh credential ID.
fn login_seed(l: &LoginArgs) -> Result<SystemLoginSeed, String> {
    let password = read_password_file(&l.password_file)?;
    SystemLoginSeed::new(l.realm, &l.login, fresh_credential()?, &password)
        .map_err(|e| e.to_string())
}

fn input(a: &Args) -> Result<Input, String> {
    match &a.what {
        What::IngressGroup { file } => {
            let g = group_from_json(&read_group_file(file)?)?;
            // MD's encoder's body rules, and CP-019's decoder, before any connection
            ingress_group_row(&g).map_err(|e| {
                format!(
                    "the group breaks a record rule: {}",
                    e.code().name().unwrap_or("an unregistered code")
                )
            })?;
            Ok(Input::Group(g))
        }
        What::Binding {
            principal,
            binding,
            granted_by,
            login,
        } => {
            let s = SystemBindingSeed {
                binding: *binding,
                principal: *principal,
                granted_by: *granted_by,
            };
            system_binding_rows(&s).map_err(|e| {
                format!(
                    "the binding breaks a record rule: {}",
                    e.code().name().unwrap_or("an unregistered code")
                )
            })?;
            let login = login.as_ref().map(login_seed).transpose()?;
            Ok(Input::Binding(s, login))
        }
        What::Tenant {
            tenant,
            name,
            root,
            login,
        } => {
            // the TenantName rule: one spelling, never folded or trimmed
            let name = TenantName::parse(name)
                .ok()
                .filter(|n| n.as_str() == name)
                .ok_or("--name is not a canonical tenant name (SEAM-02: lowercase, 1-63 bytes)")?;
            let s = TenantRootSeed {
                tenant: *tenant,
                name,
                root: *root,
            };
            tenant_rows(&s).map_err(|e| {
                format!(
                    "the tenant breaks a record rule: {}",
                    e.code().name().unwrap_or("an unregistered code")
                )
            })?;
            Ok(Input::Tenant(s, login_seed(login)?))
        }
    }
}

fn seed(a: &Args, writer: &dyn SystemWriter) -> Result<String, String> {
    let input = input(a)?;
    // the gate, before any connection: a production identity never seeds a bed record (SEAM-13 INV-ID-17)
    let leaf = VerifiedLeaf::verify(
        &certs(&a.cert)?,
        &certs(&a.ca)?,
        UnixTime::now(),
        LeafUsage::ClientAuth,
    )
    .map_err(|c| format!("the meta-plane leaf does not verify: {}", c.as_str()))?;
    let domain = DevTrustDomain::from_verified(&leaf, None).map_err(|e| e.to_string())?;
    if a.trust_domain
        .as_deref()
        .is_some_and(|td| td != domain.as_str())
    {
        return Err("--trust-domain differs from the verified leaf's trust domain".into());
    }
    // SEAM-13 INV-ID-14: a key file another user could read or control is never used
    read_private_file(&a.key, MAX_KEY_FILE).map_err(|e| e.to_string())?;
    let (outcome, mut report) = match &input {
        Input::Group(g) => (
            writer.ingress_group(a, g)?,
            serde_json::json!({
                "kind": "ingress_group",
                "group_id": IngressGroupId::from_bytes(
                    g.group_id.as_slice().try_into().map_err(|_| "group_id is not 16 bytes")?
                ).map_err(|_| "group_id is not an ig_ ID")?.to_text(),
                "revision": g.revision.to_string(),
            }),
        ),
        Input::Binding(s, login) => {
            let outcome = writer.binding(a, s, login.as_ref())?;
            let mut report = serde_json::json!({
                "kind": "system_binding",
                "binding_id": s.binding.to_text(),
                "principal": s.principal.to_text(),
                "role": "system.infrastructure-admin",
            });
            // SEAM-14 INV-AUZ-42: the login name only; never the password, its verifier or the credential ID
            if let (Some(l), Some(o)) = (login, report.as_object_mut()) {
                o.insert("login".into(), l.login().as_str().into());
            }
            (outcome, report)
        }
        Input::Tenant(s, login) => (
            writer.tenant(a, s, login)?,
            // SEAM-14 INV-AUZ-42: the login name only; never the password, its verifier or the credential ID
            serde_json::json!({
                "kind": "tenant_root",
                "tenant_id": s.tenant.to_text(),
                "root": s.root.to_text(),
                "login": login.login().as_str(),
            }),
        ),
    };
    let written = match outcome {
        SystemSeedOutcome::Written => true,
        SystemSeedOutcome::Unchanged => false,
        SystemSeedOutcome::Differs => {
            return Err("another body is stored under the key; nothing was written".into());
        }
        SystemSeedOutcome::Refused(r) => {
            return Err(format!("{}; nothing was written", r.reason()));
        }
    };
    if let Some(o) = report.as_object_mut() {
        o.insert("record_revision".into(), 1.into());
        o.insert("written".into(), written.into());
        o.insert("trust_domain".into(), domain.as_str().into());
    }
    Ok(report.to_string())
}

/// Runs the tool; returns its exit code. Messages go to `err`, the one result line to `out`.
pub(crate) fn run(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    run_with(args, out, err, &TikvWriter)
}

/// [`run`] with the store writes supplied. The key file is always judged by this process's own uid view.
pub(crate) fn run_with(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    writer: &dyn SystemWriter,
) -> i32 {
    let a = match parse(args) {
        Ok(a) => a,
        Err(m) => {
            let _ = writeln!(err, "bed-seed-system: {m}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match seed(&a, writer) {
        Ok(line) => {
            let _ = writeln!(out, "{line}");
            EXIT_WRITTEN
        }
        Err(m) => {
            let _ = writeln!(err, "bed-seed-system: refused: {m}");
            EXIT_REFUSED
        }
    }
}
