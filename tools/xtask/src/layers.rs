//! `cargo xtask check-layers` (SEAM-01 §3.3, §3.5, §3.6, §3.21; INV-WS-07, -08, -09, -17, -18, -19, -33, -40, -41).

use crate::util::{Findings, map_rust_whitespace, read, strip_rust_noncode, walk};
use crate::workspace::{Dep, DepKind, Pkg, Workspace};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// One `[[forbidden]]` rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forbidden {
    /// Rule ID reported on violation.
    pub rule: String,
    /// Source packages; `@Ln` names every package of a layer.
    pub from: Vec<String>,
    /// Forbidden targets; a trailing `*` matches a prefix.
    pub to: Vec<String>,
    /// Check the first-party closure (and the direct third-party deps of every crate in it).
    #[serde(default)]
    pub transitive: bool,
    /// Packages exempt from this rule.
    #[serde(default)]
    pub except: Vec<String>,
    /// (0.77) The one optional edge the row admits: `package` may name a `to` crate only through an optional normal
    /// dependency that `feature` alone enables, and only `grantees` may enable that feature (INV-WS-61's
    /// feature-resolved form; `cargo xtask check-deps` checks the resolved graphs).
    #[serde(default)]
    pub optional_via: Option<OptionalVia>,
}

/// A `[[forbidden]]` row's admitted optional edge (SEAM-01 0.77).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionalVia {
    /// The package whose optional edge is admitted.
    pub package: String,
    /// The one feature of `package` that enables the edge.
    pub feature: String,
    /// The only packages that may enable `package/feature`.
    pub grantees: Vec<String>,
}

/// The features of `p` whose own list enables dependency `dep` (`dep:x`, `x/f`, `x?/f` or a bare `x`).
fn features_enabling(p: &Pkg, dep: &str) -> BTreeSet<String> {
    p.features
        .iter()
        .filter(|(_, vals)| {
            vals.iter().any(|v| {
                v.strip_prefix("dep:") == Some(dep)
                    || v == dep
                    || v.split_once('/')
                        .is_some_and(|(d, _)| d.trim_end_matches('?') == dep)
            })
        })
        .map(|(k, _)| k.clone())
        .collect()
}

/// Whether `q -> d` is the row's admitted optional edge: `q` is the named package, the edge is optional, and the named
/// feature is the only feature that enables it.
fn admitted_optional_edge(q: &Pkg, d: &Dep, v: &OptionalVia) -> bool {
    q.name == v.package
        && d.optional
        && features_enabling(q, &d.name) == BTreeSet::from([v.feature.clone()])
}

/// The grant half of an `optional_via` row: no other feature of the package chains to the admitted feature, and no
/// package but a grantee enables it on a normal or build edge or from its own `[features]`.
fn check_optional_via_grant(ws: &Workspace, rule: &str, v: &OptionalVia, f: &mut Findings) {
    if let Some(owner) = ws.pkgs.get(&v.package) {
        for name in owner.features.keys().filter(|k| **k != v.feature) {
            if feature_closure(owner, name).contains(&v.feature) {
                f.err(format!(
                    "{rule}: {}'s feature {name} enables {}, which only {:?} may enable",
                    v.package, v.feature, v.grantees
                ));
            }
        }
    }
    for p in ws
        .pkgs
        .values()
        .filter(|p| p.name != v.package && !v.grantees.contains(&p.name))
    {
        let on_edge = p.deps.iter().any(|d| {
            d.kind != DepKind::Dev && d.name == v.package && d.features.contains(&v.feature)
        });
        let in_features = p.features.values().flatten().any(|x| {
            x.split_once('/')
                .is_some_and(|(d, feat)| d.trim_end_matches('?') == v.package && feat == v.feature)
        });
        if on_edge || in_features {
            f.err(format!(
                "{rule}: {} enables {}/{}, which only {:?} may enable",
                p.name, v.package, v.feature, v.grantees
            ));
        }
    }
}

/// One `[kms-providers]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsProvider {
    /// `nv_stx_kms_core` modules the provider may name.
    pub modules: Vec<String>,
    /// Why the edge exists.
    pub reason: String,
}

/// One `[attestation-boundary] allowed-literals` entry (SEAM-01 INV-WS-62, 0.51).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedLiteral {
    /// The literal's text after escape decoding, matched by byte equality (never a substring or a prefix).
    pub literal: String,
    /// The only packages whose product code may hold it.
    pub packages: Vec<String>,
    /// Why the wire string exists.
    pub reason: String,
}

/// `[attestation-boundary]` (SEAM-01 INV-WS-62, 0.51; SEAM-16 INV-EXT-82, CT-EXT-92).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationBoundary {
    /// The one package that may depend on an `[attestation-providers]` member.
    #[serde(default)]
    pub linker: String,
    /// The layers whose packages form the core here; the `[core-only]` packages are added to them.
    #[serde(rename = "scope-layers", default)]
    pub scope_layers: Vec<String>,
    /// A token equal to one of these is banned.
    #[serde(rename = "banned-words", default)]
    pub banned_words: Vec<String>,
    /// A token that starts with one of these is banned.
    #[serde(rename = "banned-prefixes", default)]
    pub banned_prefixes: Vec<String>,
    /// Product literals that carry a banned token and are allowed, each in its listed packages only.
    #[serde(rename = "allowed-literals", default)]
    pub allowed_literals: Vec<AllowedLiteral>,
}

impl AttestationBoundary {
    /// The first banned token of `text` ([`attestation_tokens`]), if any: one equal to a `banned-words` entry or
    /// starting with a `banned-prefixes` entry.
    pub fn banned_token(&self, text: &str) -> Option<String> {
        attestation_tokens(text).into_iter().find(|t| {
            self.banned_words.iter().any(|w| w == t)
                || self
                    .banned_prefixes
                    .iter()
                    .any(|p| t.starts_with(p.as_str()))
        })
    }
}

/// `[core-only]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreOnly {
    /// Core-only packages.
    pub packages: Vec<String>,
    /// Core-only binaries.
    pub bins: Vec<String>,
}

/// `schemas/workspace/layers.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layers {
    /// Layer → packages.
    pub layers: BTreeMap<String, Vec<String>>,
    /// Conditional catalogue crates.
    #[serde(default)]
    pub conditional: BTreeMap<String, toml::Value>,
    /// Same-layer allowlist.
    #[serde(rename = "same-layer", default)]
    pub same_layer: BTreeMap<String, Vec<[String; 2]>>,
    /// Providers that may depend on `nv-stx-nvidia`.
    #[serde(rename = "native-providers", default)]
    pub native_providers: BTreeMap<String, String>,
    /// Providers that may depend on `nv-stx-fabric` (SEAM-01 §3.3, CT-WS-54; SEAM-10 §3.24).
    #[serde(rename = "fabric-providers", default)]
    pub fabric_providers: BTreeMap<String, String>,
    /// Providers that may depend on `nv-stx-kms-core`.
    #[serde(rename = "kms-providers", default)]
    pub kms_providers: BTreeMap<String, KmsProvider>,
    /// Attestation providers, member → reason; only the `[attestation-boundary]` linker depends on them (SEAM-01
    /// INV-WS-62, 0.51; SEAM-16 §3.19.6).
    #[serde(rename = "attestation-providers", default)]
    pub attestation_providers: BTreeMap<String, String>,
    /// The attestation boundary: linker, scope, banned vocabulary and allowed literals (SEAM-01 INV-WS-62, 0.51).
    #[serde(rename = "attestation-boundary", default)]
    pub attestation_boundary: AttestationBoundary,
    /// `[mint]` incl. `kinds` and `kind-codes` subtables.
    #[serde(default)]
    pub mint: toml::Table,
    /// Per-artifact first-party edge allowlist.
    #[serde(default)]
    pub artifacts: BTreeMap<String, Vec<String>>,
    /// Kernel features each artifact package may enable.
    #[serde(rename = "kernel-features", default)]
    pub kernel_features: BTreeMap<String, Vec<String>>,
    /// Core-only artifacts.
    #[serde(rename = "core-only", default)]
    pub core_only: CoreOnly,
    /// Forbidden edges.
    #[serde(default)]
    pub forbidden: Vec<Forbidden>,
    /// The SEAM-02 ID-kind registry the mint call-site scans resolve names through (SEAM-01 0.53); not in
    /// layers.toml. Empty until [`Layers::load`] (or a test) fills it, and an empty registry resolves no name.
    #[serde(skip)]
    pub kinds: KindNames,
}

/// The SEAM-02 §3.2 ID-kind registry as the mint call-site scans read it (SEAM-01 0.53, which retires the
/// `[mint.kind-codes]` excerpt): every Rust alias (`CommitId`) and kind marker (`CommitKind`) → (code, active). A
/// retired kind keeps its row and emits no type (SEAM-02 INV-DM-40), so its names never resolve to a drawable kind.
#[derive(Debug, Clone, Default)]
pub struct KindNames {
    aliases: BTreeMap<String, (u16, bool)>,
    markers: BTreeMap<String, (u16, bool)>,
}

impl KindNames {
    /// Reads `schemas/records/dm/id-kinds.v1.json` text. A parse failure, a `dm-registry` validation finding or an
    /// empty registry is an error, so a broken registry fails closed instead of resolving nothing quietly.
    pub fn from_registry_json(text: &str) -> Result<KindNames> {
        let r: crate::dm_registry::Registry =
            serde_json::from_str(text).context("parsing the DM ID-kind registry")?;
        let e = crate::dm_registry::validate(&r);
        if !e.is_empty() {
            bail!("the DM ID-kind registry is invalid: {}", e.join("; "));
        }
        let mut k = KindNames::default();
        for kind in &r.kinds {
            let Some(code) = parse_code(&kind.code).and_then(|c| u16::try_from(c).ok()) else {
                bail!("the DM ID-kind registry has a bad code {}", kind.code);
            };
            let active = kind.state == "active";
            k.aliases.insert(kind.name.clone(), (code, active));
            k.markers
                .insert(crate::dm_registry::kind_marker(&kind.name), (code, active));
        }
        if k.aliases.is_empty() {
            bail!("the DM ID-kind registry has no kinds");
        }
        Ok(k)
    }
    /// `(code, active)` of a registry alias (`CommitId`).
    pub fn alias(&self, name: &str) -> Option<(u16, bool)> {
        self.aliases.get(name).copied()
    }
    /// `(code, active)` of a registry kind marker (`CommitKind`).
    pub fn marker(&self, name: &str) -> Option<(u16, bool)> {
        self.markers.get(name).copied()
    }
    /// Whether `name` is `TypedId`, a registry alias or a registry kind marker: a name through which
    /// `TypedId::generate` can be reached.
    fn reaches_generate(&self, name: &str) -> bool {
        name == "TypedId" || self.aliases.contains_key(name) || self.markers.contains_key(name)
    }
    /// Whether nothing is loaded.
    pub fn is_empty(&self) -> bool {
        self.aliases.is_empty()
    }
}

impl Layers {
    /// Parses layers.toml text (the DM registry is not read; see [`Layers::load`]).
    pub fn parse(text: &str) -> Result<Layers> {
        toml::from_str(text).context("parsing layers.toml")
    }
    /// Loads `schemas/workspace/layers.toml` and the SEAM-02 ID-kind registry the mint scans resolve names through
    /// (SEAM-01 0.53). A missing or invalid registry is an error (fail closed).
    pub fn load(root: &Path) -> Result<Layers> {
        let mut l = Layers::parse(&read(&root.join("schemas/workspace/layers.toml"))?)?;
        l.kinds = KindNames::from_registry_json(&read(&root.join(crate::dm_registry::SOURCE))?)
            .context("check-layers resolves ID kinds through the DM registry (fail closed)")?;
        Ok(l)
    }
    /// Layer of a package.
    pub fn layer_of(&self, name: &str) -> Option<&str> {
        self.layers
            .iter()
            .find(|(_, v)| v.iter().any(|x| x == name))
            .map(|(k, _)| k.as_str())
    }
    pub(crate) fn members(&self, sel: &str) -> Vec<String> {
        match sel.strip_prefix('@') {
            Some(l) => self.layers.get(l).cloned().unwrap_or_default(),
            None => vec![sel.to_owned()],
        }
    }
    fn mint_grants(&self) -> BTreeMap<String, Vec<String>> {
        self.mint
            .iter()
            .filter_map(|(k, v)| {
                let a = v.as_array()?;
                Some((
                    k.clone(),
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect(),
                ))
            })
            .collect()
    }
    fn mint_kinds(&self) -> BTreeMap<String, Vec<String>> {
        sub_list_table(self.mint.get("kinds"))
    }
    /// `[mint.dev-only]` (SEAM-01 0.30): sealed feature `package/feature` → the packages whose `[dev-dependencies]`
    /// may enable it. No normal or build edge, `[features]` entry or other owner feature may. Crate-visible since 0.49:
    /// `xtask dist`'s release audit refuses every key of this table in an artifact graph (INV-WS-15).
    pub(crate) fn dev_only_grants(&self) -> BTreeMap<String, Vec<String>> {
        sub_list_table(self.mint.get("dev-only"))
    }
    /// `[mint.kernel-kinds]` (SEAM-01 0.53): kernel-linked package → the kernel-issued kinds it may draw through
    /// `nv-stx-kernel::ids::mint` (`"*"`: every kind, marker `Storage`).
    pub fn kernel_kinds(&self) -> BTreeMap<String, Vec<String>> {
        sub_list_table(self.mint.get("kernel-kinds"))
    }
}

/// The issuer marker of a `[mint.kernel-kinds]` row (SEAM-01 0.53): `Storage` for a `"*"` row, else the package name
/// after `nv-stx-`, each `-`-separated part capitalised (`nv-stx-lb` → `Lb`).
pub fn kernel_marker(pkg: &str, row: &[String]) -> String {
    if row.iter().any(|c| c == "*") {
        return "Storage".to_owned();
    }
    pkg.strip_prefix("nv-stx-")
        .unwrap_or(pkg)
        .split('-')
        .map(|part| {
            let mut c = part.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

/// The kernel, the only package that mints through `TypedId::generate` itself, and `nv-stx-types`, which declares it.
const KERNEL: &str = "nv-stx-kernel";
const TYPES: &str = "nv-stx-types";
/// The kernel's one minting module: the only kernel product file that may reach `TypedId::generate` (SEAM-01 0.53).
const KERNEL_IDS: &str = "src/ids.rs";
/// P9 9b-2 (nv-stx's SEAM-02 ruling on Q3 (a), conditions 1 and 2): the storage-only kernel feature under which the
/// storage marker admits the first tenant's pair, TenantId 0x0001 and NamespaceId 0x0002.
const BOOTSTRAP_MINT: &str = "bootstrap-mint";
/// The one package that may enable [`BOOTSTRAP_MINT`].
const BOOTSTRAP_MINT_GRANTEE: &str = "nv-stx-storage";
/// The kernel's first-tenant funnel, the one file that draws the pair.
const BOOTSTRAP_FUNNEL: &str = "src/bootstrap.rs";
/// The funnel's functions: the pair's draw, (9b-2) the system-scope bootstrap grant and (9b-3) its tenant-rows form.
const BOOTSTRAP_FUNNEL_FNS: [&str; 3] = [
    "draw_first_tenant_ids",
    "mint_cluster_bootstrap_grant",
    "mint_first_tenant_rows_grant",
];
/// The kinds only [`BOOTSTRAP_FUNNEL`] draws.
const BOOTSTRAP_KINDS: [&str; 2] = ["TenantKind", "NamespaceKind"];
/// `(package, file)` of the funnel's product callers: storage's first-tenant driver (P9 9b-2), and nothing else.
const BOOTSTRAP_CALLERS: &[(&str, &str)] = &[("nv-stx-storage", "src/first_tenant.rs")];
/// S3.6 slice 1a (nv-stx's SEAM-02 rulings Q1 and Q2, 19 November 2026): the storage-only kernel feature under which
/// the storage marker also admits TenantId 0x0001, for the tenant-create funnel alone (never NamespaceId 0x0002).
const TENANT_CREATE_MINT: &str = "tenant-create-mint";
/// The one package that may enable [`TENANT_CREATE_MINT`].
const TENANT_CREATE_MINT_GRANTEE: &str = "nv-stx-storage";
/// The kernel's tenant-create funnel: the one file besides [`BOOTSTRAP_FUNNEL`] that draws a TenantId, and never a
/// NamespaceId. The two funnels never share a draw function.
const TENANT_CREATE_FUNNEL: &str = "src/tenant_create.rs";
/// The tenant-create funnel's one public function: the grant mint that draws the tenant and its root.
const TENANT_CREATE_FUNNEL_FNS: [&str; 1] = ["mint_tenant_create_grant"];
/// `(package, file)` of its one product caller: storage's `metadata.tenant.create` handler.
const TENANT_CREATE_CALLERS: &[(&str, &str)] =
    &[("nv-stx-storage", "src/scc_metadata/tenant_create.rs")];
/// (S3.6 slice 1b, nv-stx's SEAM-02 Q1 YES) The tenant-create funnel's one NamespaceId draw function: the only place in
/// [`TENANT_CREATE_FUNNEL`] that may draw a NamespaceKind, and it never draws a TenantKind (one draw fn per kind, never
/// shared with the tenant draw or the bootstrap funnel).
const NAMESPACE_CREATE_DRAW_FN: &str = "draw_namespace";
/// The funnel's namespace-create public function: the grant mint that draws the namespace.
const NAMESPACE_CREATE_FUNNEL_FNS: [&str; 1] = ["mint_namespace_create_grant"];
/// `(package, file)` of its one product caller: storage's `metadata.tenant.namespace.create` handler.
const NAMESPACE_CREATE_CALLERS: &[(&str, &str)] =
    &[("nv-stx-storage", "src/scc_metadata/namespace_create.rs")];
/// S4.18 B3a (nv-stx's condition 2, 15 November 2026): the kernel feature of the backup read mint, granted to
/// nv-stx-storage alone and enabled there only by its development feature [`BACKUP_READ_MINT_FEATURE`] (S4.18 F1,
/// nv-stx's ruling of 21 November 2026: `backup-loopback`, which `dev-gate` implies; a check-layers row under the grant
/// storage already holds, no new SEAM-01 grant).
const BACKUP_READ_MINT: &str = "backup-read-mint";
/// The one package that may enable [`BACKUP_READ_MINT`].
const BACKUP_READ_MINT_GRANTEE: &str = "nv-stx-storage";
/// The grantee's one feature that may name it (never in `default` or `generic`; `xtask dist` refuses it in every
/// release-signed role artifact; its mint answers only while storage's current decision is development).
const BACKUP_READ_MINT_FEATURE: &str = "backup-loopback";
/// `(package, file)` of storage's `repository.get` (0x0102) handler.
const REPOSITORY_GET_HANDLER: (&str, &str) =
    ("nv-stx-storage", "src/scc_metadata/repository_get.rs");
/// `(package, file)` of storage's import admission handler (S4.18 T5-2; nv-stx5's ruling (f), nv-stx's condition 3).
const IMPORT_ADMIT_HANDLER: (&str, &str) = ("nv-stx-storage", "src/scc_metadata/imports.rs");
/// `(package, file)` of storage's job request handler (S3.9 slice 5; nv-stx's kernel ruling (A) and nv-stx7's A1): it
/// may name the decision acceptance only, never `mint_backup_read_context`.
const JOB_REQUEST_HANDLER: (&str, &str) = ("nv-stx-storage", "src/scc_metadata/job_request.rs");
/// `(package, file)` of storage's restore stage product (S4.18 T4-3f-2b commit C; SEAM-14 owner nv-stx7's Q-S14-2):
/// the restart re-drive's one minter of the restore resume context.
const STAGE_PRODUCT: (&str, &str) = ("nv-stx-storage", "src/recovery_methods/stage/product.rs");
/// The kernel functions of the backup read feature, each with its product callers: the repository mint only in the
/// `repository.get` handler, the import package mint only in the import handler, and the decision acceptance both run
/// (and, as main has it, the job request handler). The import never names main's export-read mint
/// (`mint_export_read_context`, [`EXPORT_READ_FNS`]): the SEAM-14 owner nv-stx7's ruling of 22 November 2026.
const BACKUP_READ_FNS: [(&str, &[(&str, &str)]); 4] = [
    ("mint_backup_read_context", &[REPOSITORY_GET_HANDLER]),
    ("mint_import_read_context", &[IMPORT_ADMIT_HANDLER]),
    // (S4.18 T4-3f-2b commit C) the restart resume mint, only in the stage product
    ("mint_restore_resume_context", &[STAGE_PRODUCT]),
    (
        "accept_owner_read_decision",
        &[
            REPOSITORY_GET_HANDLER,
            IMPORT_ADMIT_HANDLER,
            JOB_REQUEST_HANDLER,
        ],
    ),
];
/// S3.9 slice 5b B2 (nv-stx7's SEAM-14 B5, nv-stx5's SEAM-03 purpose 45): the kernel feature of the requested job's
/// source-context mint, granted to nv-stx-storage alone and enabled there only by its `dev-gate` feature
/// ([`JOB_SOURCE_MINT_FEATURE`]).
const JOB_SOURCE_MINT: &str = "job-source-mint";
/// The grantee's one feature that may name [`JOB_SOURCE_MINT`]: `dev-gate` (S4.18 F1 moved the backup read mint to
/// `backup-loopback`; the job source mint stays bed-only under `dev-gate`).
const JOB_SOURCE_MINT_FEATURE: &str = "dev-gate";
/// The kernel mint and the SEAM-03 scope constructor of purpose 45, named in product code only by
/// [`JOB_SOURCE_CALLERS`]; their definers (the kernel and nv-stx-metadata) are not callers.
const JOB_SOURCE_FNS: [&str; 2] = [
    "mint_requested_job_source_context",
    "for_job_requested_mint",
];
/// `(package, file)` of their one product caller: the requested feed's mint module, in its wake path.
const JOB_SOURCE_CALLERS: &[(&str, &str)] = &[(
    "nv-stx-storage",
    "src/exec/committed_feed/requested_mint.rs",
)];
/// S4.32 slice S2 (the SEAM-14 owner's condition, 21 November 2026): the kernel feature of the coordinator's
/// `ReplicaWrite` (kind 6) issuer, granted to nv-stx-storage alone.
const REPLICA_WRITE_MINT: &str = "replica-write-mint";
/// The one package that may enable [`REPLICA_WRITE_MINT`].
const REPLICA_WRITE_MINT_GRANTEE: &str = "nv-stx-storage";
/// S4.32 slice S2f (the SEAM-08 owner nv-stx8's decision of 23 November 2026): the kernel feature of the coordinator's
/// `PeerFetch` (kind 7) issuer, granted to nv-stx-storage alone.
const PEER_FETCH_MINT: &str = "peer-fetch-mint";
/// The one package that may enable [`PEER_FETCH_MINT`].
const PEER_FETCH_MINT_GRANTEE: &str = "nv-stx-storage";
/// S4.18 T5-1b (SEAM-14 owner nv-stx7's OK of 21 November 2026, C2; the XO's mint-seal condition): the kernel feature
/// of the export-read mint, granted to nv-stx-storage alone and enabled there only by [`EXPORT_READ_MINT_FEATURE`].
const EXPORT_READ_MINT: &str = "export-read-mint";
/// The one package that may enable [`EXPORT_READ_MINT`].
const EXPORT_READ_MINT_GRANTEE: &str = "nv-stx-storage";
/// The grantee's one feature that may name it.
const EXPORT_READ_MINT_FEATURE: &str = "data-path";
/// The kernel function only the export product calls.
const EXPORT_READ_FNS: [&str; 1] = ["mint_export_read_context"];
/// `(package, file)` of its one product caller: storage's export product (the held export's object reads).
const EXPORT_READ_CALLERS: &[(&str, &str)] =
    &[("nv-stx-storage", "src/recovery_methods/export/product.rs")];
/// The SEAM-14 crate whose `mint` feature is the generic capability minter (any kind).
const AUTH: &str = "nv-stx-auth";
/// S4.32 S2 (#3643 review): the one package that may enable a kernel feature reaching [`AUTH`]'s generic `mint`
/// (`capabilities`, SEAM-14 §3.15 "Issuer").
const GENERIC_MINT_GRANTEE: &str = "nv-stx-lb";
/// S4.20 slice 1 (XO, 16 November 2026, #2725's review M1): the package that defines the LbAdapter meter scope's
/// constructor. Feature unification compiles it, behind `mint-lb-meter`, into every graph that holds CP-019 (storage
/// included), so the `[mint]` grant alone does not keep it in CP-019: this call-site scan does.
const LB_METER_DEFINER: &str = "nv-stx-metadata";
/// The constructor of the `LbAdapter` scope of one accepted `AppendMeterCheckpoint` (SEAM-03 §3.16, INV-MD-61).
const LB_METER_FNS: [&str; 1] = ["for_lb_meter_append"];
/// `(package, file)` of its one product caller: CP-019's adapter meter path (`MeterAppend::run`), after the
/// acceptance rule.
const LB_METER_CALLERS: &[(&str, &str)] =
    &[("nv-stx-cp-019-tikv-metadata", "src/lb_adapter_meter.rs")];
/// S85 (nv-stx5's SEAM-03 owner ruling of 19 November 2026): the package that defines the BindingState scope's
/// constructor. It needs no grant (the broker session's binding is its authority), so this call-site scan is what
/// keeps it with the one store that serves a worker's state calls.
const BINDING_STATE_DEFINER: &str = "nv-stx-metadata";
/// The constructor of the `BindingState` scope of one plugin binding's state call (SEAM-16 §3.12.4).
const BINDING_STATE_FNS: [&str; 1] = ["for_binding_state"];
/// `(package, file)` of its one product caller: storage's binding state store, built per binding by the product
/// resolver's grant.
const BINDING_STATE_CALLERS: &[(&str, &str)] =
    &[("nv-stx-storage", "src/exec/binding_state_store.rs")];

/// Bin targets scanned as their own package (SEAM-01 0.53): `nv-stx-helper` is a bin of the agent package, holds no
/// mint grant and draws no ID, so its files (`src/bin/` of the agent; the agent's own bin is `src/main.rs`) are read
/// as a package with no `[mint.kinds]` or `[mint.kernel-kinds]` row. (package, path prefix, scanned as)
const BIN_PACKAGES: &[(&str, &str, &str)] = &[("nv-stx-agent", "src/bin/", "nv-stx-helper")];

/// The package a file of `pkg` (`rel`: its path relative to the package directory) is scanned as.
fn scanned_as<'a>(pkg: &'a str, rel: &str) -> &'a str {
    BIN_PACKAGES
        .iter()
        .find(|(p, prefix, _)| *p == pkg && rel.starts_with(*prefix))
        .map_or(pkg, |(_, _, as_pkg)| *as_pkg)
}

fn sub_list_table(v: Option<&toml::Value>) -> BTreeMap<String, Vec<String>> {
    v.and_then(|t| t.as_table())
        .map(|t| {
            t.iter()
                .filter_map(|(k, v)| {
                    Some((
                        k.clone(),
                        v.as_array()?
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Numeric rank of a layer for "lower layer" comparisons; L2n sits beside L2.
fn rank(layer: &str) -> u8 {
    match layer {
        "L0" => 0,
        "L1" => 1,
        "L2" | "L2n" => 2,
        "L3" => 3,
        "L4" => 4,
        "L5" | "L5p" => 5,
        "L6" => 6,
        "L7" => 7,
        "L8" => 8,
        _ => 9,
    }
}

pub(crate) fn glob_match(pat: &str, name: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pat == name,
    }
}

impl Layers {
    fn same_layer_ok(&self, layer: &str, from: &str, to: &str) -> bool {
        self.same_layer
            .get(layer)
            .is_some_and(|v| v.iter().any(|[f, t]| f == from && (t == to || t == "*")))
    }

    /// Whether the first-party edge `from` → `to` is allowed by the layer table (SEAM-01 §3.3).
    pub fn edge_allowed(&self, from: &Pkg, to: &str) -> Result<(), String> {
        let fl = self
            .layer_of(&from.name)
            .ok_or_else(|| format!("{} has no layer", from.name))?;
        let tl = self
            .layer_of(to)
            .ok_or_else(|| format!("{to} has no layer"))?;
        let r = |l: &str| rank(l);
        let ok = match fl {
            // SEAM-01 INV-WS-56: xtask links only the evidence crate, the one build pipeline (0.15) and the `.nvx`
            // container codec that `package-core --nvx` writes with (WP-D0-02 task 2, as `nv-stx-plugin pack` does)
            "T" => {
                from.name != "xtask"
                    || to == "nv-stx-testkit"
                    || to == "nv-stx-build"
                    || to == "nv-stx-package"
            }
            _ if fl == tl => self.same_layer_ok(fl, &from.name, to),
            "L0" => false,
            "L1" => tl == "L0",
            "L2" => r(tl) < 2,
            "L2n" => tl == "L0",
            "L3" => r(tl) < 3 && tl != "L2n",
            "L4" => r(tl) < 4 && tl != "L2n",
            "L5" => {
                let process = from.meta_str("link-mode") == Some("process");
                (r(tl) < 3 && tl != "L2n")
                    || (to == "nv-stx-runtime" && process)
                    || (to == "nv-stx-nvidia" && self.native_providers.contains_key(&from.name))
                    // SEAM-01 INV-WS-02: only [fabric-providers] reach the fabric shim's safe crate (CT-WS-54)
                    || (to == "nv-stx-fabric" && self.fabric_providers.contains_key(&from.name))
                    || (to == "nv-stx-kms-core" && self.kms_providers.contains_key(&from.name))
            }
            "L5p" => false,
            "L6" => to == "nv-stx-plugin-sdk" || to == "nv-stx-plugin-sdk-macros",
            "L7" => r(tl) <= 5 && tl != "L2n" && tl != "L5p",
            "L8" => {
                r(tl) <= 1
                    || to == "nv-stx-package"
                    || to == "nv-stx-identity"
                    // `dev --invoke`'s local-development launch, nv-stx-plugin only (SEAM-01 §3.3 L8 row, 1.0)
                    || (from.name == "nv-stx-plugin" && to == "nv-stx-extension")
                    // `backup verify-object` decodes one NXBK object offline with the pure SEAM-24 codec (L2, no I/O),
                    // nv-stxctl only (S4.18)
                    || (from.name == "nv-stxctl" && to == "nv-stx-backup")
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(format!(
                "{fl} {} -> {tl} {to} is not allowed by the layer table",
                from.name
            ))
        }
    }
}

/// Runs every layering check over the workspace.
pub fn check(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    // 1. layer membership
    for name in ws.pkgs.keys() {
        if layers.layer_of(name).is_none() {
            f.err(format!(
                "INV-WS-07: package {name} is not listed in layers.toml [layers]"
            ));
        }
    }
    for (l, names) in &layers.layers {
        for n in names {
            if !ws.pkgs.contains_key(n) {
                f.err(format!(
                    "INV-WS-07: {l} lists {n}, which is not a workspace package"
                ));
            }
        }
    }
    // 2. edges
    for p in ws.pkgs.values() {
        for d in p
            .deps
            .iter()
            .filter(|d| d.first_party && d.kind != DepKind::Dev)
        {
            if let Err(e) = layers.edge_allowed(p, &d.name) {
                f.err(format!("INV-WS-07: {e}"));
            }
            if d.name == "nv-stx-nvidia-sys" && p.name != "nv-stx-nvidia" {
                f.err(format!(
                    "INV-WS-07: {} -> nv-stx-nvidia-sys (only nv-stx-nvidia may)",
                    p.name
                ));
            }
            if d.name == "nv-stx-fabric-sys" && p.name != "nv-stx-fabric" {
                f.err(format!(
                    "INV-WS-07: {} -> nv-stx-fabric-sys (only nv-stx-fabric may)",
                    p.name
                ));
            }
        }
        // SEAM-01 INV-WS-56: an L8 library (`nv-stx-build`: role `library` and no bin target) is linked into
        // artifacts, never one itself; a package with a bin target always needs its linkage row
        let library_only = p.meta_str("role") == Some("library")
            && !p.targets.iter().any(|t| t.kind.iter().any(|k| k == "bin"));
        if let Some(l) = layers.layer_of(&p.name)
            && (l == "L7" || l == "L8")
            && !library_only
        {
            match layers.artifacts.get(&p.name) {
                None => f.err(format!(
                    "INV-WS-07: artifact package {} has no layers.toml [artifacts] entry",
                    p.name
                )),
                Some(allowed) => {
                    for d in p.fp_normal_deps() {
                        if !allowed.contains(&d.name) {
                            f.err(format!(
                                "INV-WS-07: {} -> {} is not in its [artifacts] linkage list (SEAM-01 §3.6)",
                                p.name, d.name
                            ));
                        }
                    }
                }
            }
        }
        if l6(layers, &p.name) {
            f.extend(check_plugin_purity(ws, p));
        }
    }
    // 3. cycles
    let graph: BTreeMap<String, Vec<String>> = ws
        .pkgs
        .values()
        .map(|p| {
            let v = p
                .deps
                .iter()
                .filter(|d| d.first_party && d.kind != DepKind::Dev)
                .map(|d| d.name.clone());
            (p.name.clone(), v.collect())
        })
        .collect();
    if let Some(c) = find_cycle(&graph) {
        f.err(format!("INV-WS-07: dependency cycle {}", c.join(" -> ")));
    }
    f.extend(check_allowlist_cycles(layers));
    // 4. forbidden
    f.extend(check_forbidden(ws, layers));
    // 4b. the fabric provider stays out of every default and generic feature set (CT-WS-54)
    f.extend(check_fabric_feature_sets(ws, layers));
    // 4c. the core/plugin boundary: provider edges from artifacts stay optional, and nothing links a plugin (CT-WS-60)
    f.extend(check_core_plugin_boundary(ws, layers));
    // 4d. the provisional C ABI loader stays out of every artifact while OD-WS-04 is open, except the allow-listed
    // (storage data-path, nv-stx.ec.v1) pair, which reaches it only through the family-pinned module (SEAM-16 CT-EXT-95)
    f.extend(check_cabi_prototype_absent(ws, layers));
    f.extend(check_cabi_family_pinned(ws));
    // 4d''. the mgmt-tls-v1 reporting variant stays test tooling: no product package enables it (S0.19, XO 10 Nov 2026)
    f.extend(check_mgmt_report_confined(ws));
    // 4d'. the local-development launch is compiled only for nv-stx-plugin (SEAM-16 §3.21; SEAM-01 §3.6, 1.0)
    f.extend(check_local_launch_confined(ws));
    // 4d'''. S4.23 task 5 L2/L3: the unit launcher and the webhook egress broker have named holders, and a shipped
    // extension host launches only through units (nv-stx's SEAM-01 ruling of 19 November 2026)
    f.extend(check_ext_feature_holders(ws, layers));
    f.extend(check_shipped_ext_hosts_launch_through_units(ws, layers));
    f.extend(check_dev_gate_confined(ws));
    // 4e. the attestation boundary: edges, features, identifiers and literals (INV-WS-62, CT-WS-63; SEAM-16 CT-EXT-92)
    f.extend(check_attestation_boundary(ws, layers));
    // 5. mint features, dev-only sealed features and kernel features
    f.extend(check_feature_grants(ws, layers));
    f.extend(check_dev_only_features(ws, layers));
    // 5b. the kernel-issuer table and the DM registry it resolves through (SEAM-01 0.53)
    f.extend(check_kernel_kinds_table(layers));
    // 6. source-level rules
    for p in ws.pkgs.values() {
        let srcs = rust_sources(&p.dir.join("src"));
        // SEAM-02 INV-DM-32: kernel-only constructors, every target of every other package (examples and tests too,
        // since a feature-unified build compiles them all)
        let mut files = Vec::new();
        for sub in ["src", "examples", "tests", "benches"] {
            // SEAM-01 INV-WS-40: the walk does not follow a symlink, so a symlinked file or directory would compile
            // unread by every scan here (a second copy of a scanned file): refuse it.
            let (links, unreadable) = package_symlinks(&p.dir.join(sub));
            for s in links {
                f.err(format!(
                    "INV-WS-40: {}: a symlink under a package's src/, examples/, tests/ or benches/ is not read by \
                     the source scans; replace it with the file it points to (CT-WS-66)",
                    s.display()
                ));
            }
            // fail closed: a directory the walk cannot list could hold a file no scan reads (#664 owner review L3)
            for d in unreadable {
                f.err(format!(
                    "INV-WS-40: {}: could not be read under a package's src/, examples/, tests/ or benches/, so the \
                     source scans cannot check it; make it readable (CT-WS-66)",
                    d.display()
                ));
            }
            for (path, text) in rust_sources(&p.dir.join(sub)) {
                for e in kernel_only_constructor_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {path}: {e}"));
                }
                // SEAM-12 INV-NET-39: the sealed peer credential is built only by nv-stx-net (CT-WS-72, 0.68)
                for e in net_only_constructor_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {path}: {e}"));
                }
                for e in catalog_door_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {path}: {e}"));
                }
                let rel = Path::new(&path)
                    .strip_prefix(&p.dir)
                    .map(|r| r.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| path.clone());
                files.push((rel, text));
            }
        }
        // SEAM-01 INV-WS-40: "every target" of §3.5 (0.53, /check-security LOW-1 on #614): a target whose root `cargo
        // metadata` places outside those four directories (`[[example]] path = "probe/t1.rs"`, a build script, an example
        // borrowed from another tree) is read too, with the files its `mod x;` declarations reach; `extra_dev` holds
        // whether each such file belongs to a test, bench or example target
        let mut extra_dev: BTreeMap<String, bool> = BTreeMap::new();
        let walked: BTreeSet<std::path::PathBuf> = files
            .iter()
            .filter_map(|(rel, _)| std::fs::canonicalize(p.dir.join(rel)).ok())
            .collect();
        for t in &p.targets {
            let dev = t
                .kind
                .iter()
                .any(|k| matches!(k.as_str(), "test" | "bench" | "example"));
            for (path, text) in target_module_files(&t.src_path) {
                if walked.contains(&path) {
                    continue;
                }
                let shown = path.to_string_lossy().into_owned();
                let rel = path
                    .strip_prefix(std::fs::canonicalize(&p.dir).unwrap_or_else(|_| p.dir.clone()))
                    .map(|r| r.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| shown.clone());
                if let Some(d) = extra_dev.get_mut(&rel) {
                    // reached from two targets: product wins (fail closed)
                    *d = false;
                    continue;
                }
                // SEAM-01 INV-WS-40: outside the walked directories a pasted `mod $n;` loads a file no walk reads
                // (/check-your-work on #614)
                if pasted_mod_decl(&text) {
                    f.err(format!(
                        "INV-WS-40: {shown}: a `mod` whose name a macro pastes (`mod $n;`) in a target tree outside src/, tests/, benches/ and examples/; check-layers cannot resolve the file it loads (fail closed)"
                    ));
                }
                for e in kernel_only_constructor_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {shown}: {e}"));
                }
                for e in net_only_constructor_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {shown}: {e}"));
                }
                for e in catalog_door_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {shown}: {e}"));
                }
                extra_dev.insert(rel.clone(), dev);
                files.push((rel, text));
            }
        }
        // SEAM-02 INV-DM-32: the source half of the MintToken seal (SEAM-01 0.46, CT-WS-62)
        for (rel, text) in &files {
            for e in mint_seal_violations(&p.name, rel, text) {
                f.err(format!("INV-WS-40: {}: {rel}: {e}", p.name));
            }
        }
        // SEAM-01 INV-WS-40: [mint.dev-only] constructors only in the owner and in its grantees' dev-only code (0.39)
        let test_only = test_only_src_files(&files);
        for (rel, text) in &files {
            let test_file = test_only.contains(rel) || extra_dev.get(rel) == Some(&true);
            for e in dev_only_constructor_violations(&p.name, rel, text, test_file, layers) {
                f.err(format!("INV-WS-40: {}: {rel}: {e}", p.name));
            }
        }
        // SEAM-13 INV-ID-58: the process's uids are read only by nv_stx_net::proc_ids (SEAM-01 CT-WS-64, 0.55)
        let shown = p
            .dir
            .strip_prefix(&ws.root)
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.dir.to_string_lossy().into_owned());
        // (the walked files and every file they reach through `include!` or `#[path]`, one function the tests call)
        for e in
            proc_self_reader_findings(&p.name, layers.layer_of(&p.name), &shown, &p.dir, &files)
        {
            f.err(e);
        }
        // SEAM-01 INV-WS-40: `include!` and `#[path]` targets of any extension are compiled, so the same scans read
        // them; a computed include, an out-of-package include in product code and a missing target are refused
        // (0.43, follow-up G)
        // each walked file's canonical path, with whether it is a dev target outside `src/` (tests, benches,
        // examples). A `src/` file's kind already comes from `test_only_src_files`, which follows `#[cfg(test)]` and
        // `#[path]` declarations and drops a file any product declaration reaches
        let scanned: BTreeMap<std::path::PathBuf, bool> = files
            .iter()
            .filter_map(|(rel, _)| {
                let dev = extra_dev
                    .get(rel)
                    .copied()
                    .unwrap_or_else(|| !rel.starts_with("src/"));
                std::fs::canonicalize(p.dir.join(rel))
                    .ok()
                    .map(|c| (c, dev))
            })
            .collect();
        let pkg_root = std::fs::canonicalize(&p.dir).unwrap_or_else(|_| p.dir.clone());
        for (rel, text) in &files {
            let test = extra_dev
                .get(rel)
                .copied()
                .unwrap_or_else(|| !rel.starts_with("src/"))
                || test_only.contains(rel);
            // SEAM-01 INV-WS-40: mint-ids is unified into every crate of a graph holding the kernel, so the
            // TypedId::generate routes and the nv-stx-kernel::ids::mint sites are read in every package and target
            // (0.53, G7)
            for e in mint_scan(&p.name, rel, text, test, layers) {
                f.err(format!(
                    "INV-WS-40: {}: {rel}: {e}",
                    scanned_as(&p.name, rel)
                ));
            }
            let (reached, errs) = follow_includes(&p.dir, &p.dir.join(rel), text, !test);
            for e in errs {
                f.err(format!("INV-WS-40: {}: {rel}: {e}", p.name));
            }
            for (target, ttext, _) in &reached {
                let shown = target.display();
                let own = scanned.get(target);
                // the kernel-only scan does not depend on the file's kind, so a walked file is already covered
                if own.is_none() {
                    for e in kernel_only_constructor_violations(&p.name, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                    for e in net_only_constructor_violations(&p.name, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                    for e in catalog_door_violations(&p.name, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                    // an included file is compiled as the includer's: read it under the includer's kind
                    for e in mint_seal_violations(&p.name, rel, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                    // SEAM-01 INV-WS-40: an included file is read under its includer's package and kind (0.53, G5)
                    for e in mint_scan(&p.name, rel, ttext, test, layers) {
                        f.err(format!(
                            "INV-WS-40: {}: {shown} (included from {rel}): {e}",
                            scanned_as(&p.name, rel)
                        ));
                    }
                } else {
                    // a walked file read on its own under another identity or kind (nv-stx7 L3 on #614): `#[path]` from
                    // the helper's `src/bin/` into an agent `src/` file compiles it as nv-stx-helper, and from product
                    // code into a `tests/` file compiles it as product; read it again under the includer's
                    let target_rel = target
                        .strip_prefix(&pkg_root)
                        .map(|r| r.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let other_identity =
                        scanned_as(&p.name, rel) != scanned_as(&p.name, &target_rel);
                    if other_identity || (own == Some(&true) && !test) {
                        for e in mint_scan(&p.name, rel, ttext, test, layers) {
                            f.err(format!(
                                "INV-WS-40: {}: {shown} (included from {rel}): {e}",
                                scanned_as(&p.name, rel)
                            ));
                        }
                    }
                }
                // a dev-only file pulled into product code is compiled as product, so it is read again under the
                // product rules (`#[path = "../tests/x.rs"]` from src/ must not carry a sealed constructor in)
                if own.is_some_and(|dev| !*dev || test) {
                    continue;
                }
                for e in dev_only_constructor_violations(&p.name, rel, ttext, test, layers) {
                    f.err(format!(
                        "INV-WS-40: {}: {shown} (included from {rel}): {e}",
                        p.name
                    ));
                }
            }
        }
        if let Some(k) = layers.kms_providers.get(&p.name) {
            for (path, text) in &srcs {
                for e in kms_module_violations(text, &k.modules) {
                    f.err(format!("INV-WS-19: {path}: {e}"));
                }
            }
        }
        if layers.layer_of(&p.name) == Some("L5")
            && p.fp_normal_deps().any(|d| d.name == "nv-stx-runtime")
        {
            for (path, text) in &srcs {
                if !path.ends_with("src/main.rs")
                    && !path.contains("/src/bin/")
                    && uses_crate(text, "nv_stx_runtime")
                {
                    f.err(format!(
                        "INV-WS-07: {path}: nv-stx-runtime may be used only by the bin target of a process-mode provider"
                    ));
                }
            }
        }
    }
    // 7. one object engine and one S3 semantics crate (INV-WS-41)
    for n in ws.pkgs.keys() {
        if (n.contains("object-io") && n != "nv-stx-object-io")
            || (n.ends_with("-s3") && n != "nv-stx-s3" && n != "nv-stx-cp-021-s3")
        {
            f.err(format!(
                "INV-WS-41: {n} would be a second object engine or S3 semantics crate"
            ));
        }
    }
    f
}

fn l6(layers: &Layers, name: &str) -> bool {
    layers.layer_of(name) == Some("L6")
}

/// The only crates a plugin may name (INV-WS-17).
const PLUGIN_DIRECT: [&str; 2] = ["nv-stx-plugin-sdk", "nv-stx-plugin-sdk-macros"];
/// The only first-party crates a plugin's graph may reach: the SDK and its runtime (the SDK depends on no internal
/// crate, OD-WS-06's working assumption).
const PLUGIN_REACHABLE: [&str; 3] = [
    "nv-stx-plugin-sdk",
    "nv-stx-plugin-sdk-macros",
    "nv-stx-plugin-sdk-rt",
];

/// Plugin purity (CT-WS-12).
/// - Every dependency of a plugin, of every kind (normal, build and dev; a proc macro is a normal edge), that is
///   first-party or has an `nv-stx*` name from any source (a registry or git crate of that name included) is one of
///   [`PLUGIN_DIRECT`], taken by path.
/// - The first-party graph those reach over normal and build edges (what `cargo tree -e normal,build` prints; a
///   dependency's dev edges are never linked) holds only [`PLUGIN_REACHABLE`]. A reached crate that is not a
///   workspace package fails closed.
fn check_plugin_purity(ws: &Workspace, p: &Pkg) -> Findings {
    let mut f = Findings::default();
    let internal = |d: &crate::workspace::Dep| d.first_party || d.name.starts_with("nv-stx");
    let mut todo = Vec::new();
    for d in p.deps.iter().filter(|d| internal(d)) {
        if PLUGIN_DIRECT.contains(&d.name.as_str()) && d.first_party {
            todo.push(d.name.clone());
        } else {
            f.err(format!(
                "INV-WS-17: plugin {} depends on {} ({:?} edge); a plugin names only nv-stx-plugin-sdk and \
                 nv-stx-plugin-sdk-macros, by path",
                p.name, d.name, d.kind
            ));
        }
    }
    let mut seen = BTreeSet::new();
    while let Some(n) = todo.pop() {
        if !seen.insert(n.clone()) {
            continue;
        }
        let Some(q) = ws.pkgs.get(&n) else {
            f.err(format!(
                "INV-WS-17: plugin {} reaches {n}, which is not a workspace package, so its graph cannot be checked",
                p.name
            ));
            continue;
        };
        for d in q
            .deps
            .iter()
            .filter(|d| d.kind != DepKind::Dev && internal(d))
        {
            if PLUGIN_REACHABLE.contains(&d.name.as_str()) && d.first_party {
                todo.push(d.name.clone());
            } else {
                f.err(format!(
                    "INV-WS-17: plugin {} reaches {} through {n} ({:?} edge); the SDK depends on no internal crate",
                    p.name, d.name, d.kind
                ));
            }
        }
    }
    f
}

/// One `include!` or `#[path]` site of a source file (SEAM-01 0.43, follow-up G).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncludeSite {
    /// A plain string literal (no escapes), resolved relative to the including file's directory.
    Literal(&'static str, String),
    /// Anything else (`concat!`, `env!`, a raw, byte or escaped string, a macro): check-layers cannot follow it.
    Computed(&'static str),
    /// A `use` that renames the `include` macro (`use std::include as x;`, also grouped): the sites are found by the
    /// name `include!`, so a renamed call escapes them (#509 review F1).
    Aliased,
    /// A `#[path]` inside an inline module block (`mod m { #[path = "f"] mod f; }`): rustc resolves it below the
    /// inline module's directory (the Reference's mod-rs rule), which check-layers does not model (#509 review F2).
    InlinePath,
}

/// The `include!` and `#[path]` (also `cfg_attr(…, path = …)`) sites of `raw`, found on the [`scan_code`] text so a
/// comment or string never counts; the argument is read from `raw` at the same byte offset (`scan_code` keeps
/// offsets). `include_str!` and `include_bytes!` are data, not code, and are not sites. A `use` renaming `include`
/// is [`IncludeSite::Aliased`], and a `#[path]` inside an inline module is [`IncludeSite::InlinePath`].
pub fn include_sites(raw: &str) -> Vec<IncludeSite> {
    let code = scan_code(raw);
    let inline = inline_mod_spans(&code);
    let mut out = Vec::new();
    for (pat, what) in [
        // no trailing `\s*`: the scanned text blanks the opening quote too, so the argument's start is found in `raw`
        (r"\binclude\s*!\s*[\(\[\{]", "include!"),
        (r"#\s*!?\s*\[\s*path\s*=", "#[path]"),
        (r"\bcfg_attr\s*\([^\]]*?\bpath\s*=", "#[path]"),
    ] {
        let Ok(re) = Regex::new(pat) else { continue };
        for m in re.find_iter(&code) {
            let inside = inline.iter().any(|&(s, e)| s < m.start() && m.start() < e);
            out.push(if what == "#[path]" && inside {
                IncludeSite::InlinePath
            } else {
                literal_at(raw, m.end(), what)
            });
        }
    }
    // `r#include` is already `  include` in the scanned text; `[^;]` spans a grouped, multi-line `use`
    if let Ok(re) = Regex::new(r"\buse\b[^;]*?\binclude\s+as\b") {
        out.extend(re.find_iter(&code).map(|_| IncludeSite::Aliased));
    }
    out
}

/// The byte spans of `code` (already stripped) inside an inline module block, as (opening brace, closing brace). An
/// unbalanced block runs to the end of the text (fail closed).
fn inline_mod_spans(code: &str) -> Vec<(usize, usize)> {
    inline_mod_spans_named(code)
        .into_iter()
        .map(|(s, e, _)| (s, e))
        .collect()
}

/// [`inline_mod_spans`] with each inline module's name, which a `mod x;` inside it joins into its directory
/// (SEAM-01 0.53, /check-security MED-2 x7 on #614), as (opening brace, closing brace, name). [`follow_sources`]'s
/// module resolution (SEAM-01 INV-WS-62, 0.51) reads it too.
fn inline_mod_spans_named(code: &str) -> Vec<(usize, usize, String)> {
    let Ok(re) = Regex::new(r"\bmod\s+(\w+)\s*\{") else {
        return Vec::new();
    };
    let b = code.as_bytes();
    re.captures_iter(code)
        .filter_map(|c| Some((c.get(0)?, c.get(1)?.as_str().to_owned())))
        .map(|(m, name)| {
            let open = m.end() - 1;
            let mut depth = 0usize;
            let mut end = b.len();
            for (k, &c) in b.iter().enumerate().skip(open) {
                match c {
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            (open, end, name)
        })
        .collect()
}

/// The out-of-line `mod x;` children of `file` (text `text`) as (path, whether the child owns its directory), the
/// way rustc resolves them (SEAM-01 0.53, /check-security MED-2 x6p and x7 on #614). `owns_dir` is true for a
/// target root, a `mod.rs`, a `#[path]` target and an `include!`d file (rustc treats the last two as mod-rs files:
/// `rustc_expand` `mod_file_path`, `rustc_builtin_macros` `expand_include`): their children sit beside them;
/// otherwise under `<stem>/`. Each enclosing inline module adds its name to the directory. The child is `x.rs`
/// when that file exists, else `x/mod.rs` (which owns its directory); the caller skips a child with no file. A
/// declaration carrying a plain `#[path = …]` attribute is [`include_sites`]'s; one under `cfg_attr(…, path = …)`
/// is read both ways, since its predicate picks the file (/check-your-work on #614: a lint name holding `path`,
/// `#[allow(clippy::path_buf_push_overwrite)] mod b;`, and a false `cfg_attr` pointing at a decoy hid `b.rs`).
fn module_children(file: &Path, text: &str, owns_dir: bool) -> Vec<(std::path::PathBuf, bool)> {
    let (Ok(re), Ok(path_attr)) = (
        Regex::new(
            r"((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;",
        ),
        Regex::new(r"#\s*\[\s*path\s*="),
    ) else {
        return Vec::new();
    };
    let parent = file.parent().unwrap_or(Path::new("")).to_path_buf();
    let base = if owns_dir {
        parent
    } else {
        parent.join(file.file_stem().unwrap_or_default())
    };
    let code = scan_code(text);
    let inline = inline_mod_spans_named(&code);
    let mut out = Vec::new();
    for c in re.captures_iter(&code) {
        if c.get(1).is_some_and(|a| path_attr.is_match(a.as_str())) {
            continue;
        }
        let Some(m) = c.get(2) else {
            continue;
        };
        let mut enclosing: Vec<&(usize, usize, String)> = inline
            .iter()
            .filter(|(s, e, _)| *s < m.start() && m.start() < *e)
            .collect();
        enclosing.sort_by_key(|(s, _, _)| *s);
        let mut dir = base.clone();
        for (_, _, n) in enclosing {
            dir.push(n);
        }
        let flat = dir.join(format!("{}.rs", m.as_str()));
        if flat.is_file() {
            out.push((flat, false));
        } else {
            out.push((dir.join(m.as_str()).join("mod.rs"), true));
        }
    }
    out
}

/// Whether `text` declares an out-of-line module whose name a macro pastes (`mod $n;`): rustc loads the file the
/// expansion names, which [`module_children`] cannot resolve, so outside the walked directories it is refused (fail
/// closed; /check-your-work on #614).
fn pasted_mod_decl(text: &str) -> bool {
    Regex::new(r"\bmod\s+\$").is_ok_and(|re| re.is_match(&scan_code(text)))
}

fn literal_at(raw: &str, at: usize, what: &'static str) -> IncludeSite {
    let lit = raw
        .get(at..)
        .and_then(|r| r.trim_start().strip_prefix('"'))
        .and_then(|r| r.find('"').map(|end| (r, end)))
        .and_then(|(r, end)| {
            let (lit, after) = (r.get(..end)?, r.get(end + 1..)?.trim_start());
            let closed = after.starts_with([')', ']', '}', ',']);
            (closed && !lit.contains('\\') && !lit.is_empty()).then(|| lit.to_owned())
        });
    match lit {
        Some(l) => IncludeSite::Literal(what, l),
        None => IncludeSite::Computed(what),
    }
}

/// One file reached by [`follow_includes`]: (canonical path, text, every site that reaches it as (the file holding
/// the site, `"include!"`, `"#[path]"` or `"mod"`)). A file is read and followed once, but every reaching site is
/// kept, so a rule that depends on how a file is pulled in (CT-WS-64: `include!` compiles a test-only file into its
/// includer, a `#[cfg(test)] #[path]` module or `mod x;` child does not) sees each route (SEAM-01 0.55).
pub type ReachedFile = (
    std::path::PathBuf,
    String,
    Vec<(std::path::PathBuf, &'static str)>,
);

/// Follows the `include!`/`#[path]` targets of `file` (text `raw`) recursively and returns every reached file as a
/// [`ReachedFile`], with the refusals: a computed site, a renamed `include` macro, a `#[path]` in an inline module, a
/// missing or unreadable target, and, when `product`, a target outside `pkg_dir`. A reached file inherits `product`
/// from the file that includes it (SEAM-01 0.43, INV-WS-40). Every reached file's out-of-line `mod x;` children
/// ([`module_children`]) are reached too, recursively, under the same checks (0.53), with the route `"mod"`.
pub fn follow_includes(
    pkg_dir: &Path,
    file: &Path,
    raw: &str,
    product: bool,
) -> (Vec<ReachedFile>, Vec<String>) {
    let mut reached: Vec<ReachedFile> = Vec::new();
    let mut errs = Vec::new();
    let root = std::fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.to_path_buf());
    // canonical path -> index into `reached` (usize::MAX for a target refused as unreadable)
    let mut seen: BTreeMap<std::path::PathBuf, usize> = BTreeMap::new();
    // (file, text, how its `mod x;` children resolve: None for the walked file itself, whose children the main
    // walk and `target_module_files` read; Some((resolution path, owns its directory)) for a reached file)
    type Entry = (
        std::path::PathBuf,
        String,
        Option<(std::path::PathBuf, bool)>,
    );
    let mut stack: Vec<Entry> = vec![(file.to_path_buf(), raw.to_owned(), None)];
    while let Some((from, text, children)) = stack.pop() {
        // SEAM-01 INV-WS-40: a file reached through `#[path]`, `include!` or one of their `mod x;` children has its
        // own `mod x;` children compiled too, recursively (0.53, /check-security MED-2 x6p on #614)
        if let Some((at, owns_dir)) = &children {
            if pasted_mod_decl(&text) {
                errs.push(format!(
                    "a `mod` whose name a macro pastes (`mod $n;`) in {}, reached through include!/#[path]; check-layers cannot resolve the file it loads (fail closed)",
                    from.display()
                ));
            }
            for (child, child_owns) in module_children(at, &text, *owns_dir) {
                // a declared child with no file: cfg-stripped, or a rustc error; not a route
                let Ok(canon) = std::fs::canonicalize(&child) else {
                    continue;
                };
                if product && !canon.starts_with(&root) {
                    errs.push(format!(
                        "`mod` child {} of {} in product code reaches outside the package",
                        child.display(),
                        from.display()
                    ));
                    continue;
                }
                // a file already reached gains this child declaration as another route
                if let Some(&k) = seen.get(&canon) {
                    if let Some(r) = reached.get_mut(k) {
                        r.2.push((from.clone(), "mod"));
                    }
                    continue;
                }
                match read(&canon) {
                    Ok(t) => {
                        seen.insert(canon.clone(), reached.len());
                        reached.push((canon.clone(), t.clone(), vec![(from.clone(), "mod")]));
                        stack.push((canon, t, Some((child, child_owns))));
                    }
                    Err(_) => {
                        seen.insert(canon, usize::MAX);
                        errs.push(format!(
                            "`mod` child {} of {} is not readable (fail closed)",
                            child.display(),
                            from.display()
                        ));
                    }
                }
            }
        }
        let dir = from.parent().unwrap_or(Path::new(""));
        for site in include_sites(&text) {
            let (what, lit) = match site {
                IncludeSite::Computed(w) => {
                    errs.push(format!(
                        "a computed {w} in {}; check-layers cannot follow it, so the sealed-constructor scans cannot read its code",
                        from.display()
                    ));
                    continue;
                }
                // SEAM-01 INV-WS-40: both forms escape the follow (0.43, #509 F1, F2). Refused in every kind of code
                // since 0.53: `mint_scan` and the kernel-only scan read dev code too (/check-security MED-2 x5a/x5b
                // on #614)
                IncludeSite::Aliased => {
                    errs.push(format!(
                        "a renamed include macro (`use … include as …`) in {}; check-layers finds include sites by name, so it cannot follow the alias",
                        from.display()
                    ));
                    continue;
                }
                IncludeSite::InlinePath => {
                    errs.push(format!(
                        "a #[path] inside an inline module in {}; rustc resolves it below the inline module's directory, which check-layers does not model (fail closed)",
                        from.display()
                    ));
                    continue;
                }
                IncludeSite::Literal(w, l) => (w, l),
            };
            let Ok(target) = std::fs::canonicalize(dir.join(&lit)) else {
                errs.push(format!(
                    "{what} \"{lit}\" in {} names no readable file (fail closed)",
                    from.display()
                ));
                continue;
            };
            if product && !target.starts_with(&root) {
                errs.push(format!(
                    "{what} \"{lit}\" in product code {} reaches outside the package",
                    from.display()
                ));
                continue;
            }
            // a file already reached gains this site as another route, and is not read or followed again (an
            // unreadable one is refused once)
            if let Some(&k) = seen.get(&target) {
                if let Some(r) = reached.get_mut(k) {
                    r.2.push((from.clone(), what));
                }
                continue;
            }
            match read(&target) {
                Ok(t) => {
                    seen.insert(target.clone(), reached.len());
                    reached.push((target.clone(), t.clone(), vec![(from.clone(), what)]));
                    // a `#[path]` target and an `include!`d file both resolve their children beside themselves
                    let at = dir.join(&lit);
                    stack.push((target, t, Some((at, true))));
                }
                Err(_) => {
                    seen.insert(target, usize::MAX);
                    errs.push(format!(
                        "{what} \"{lit}\" in {} names no readable file (fail closed)",
                        from.display()
                    ));
                }
            }
        }
    }
    (reached, errs)
}

/// Where the out-of-line `mod x;` declarations of a file resolve (the Rust Reference, "Module source filenames").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModDir {
    /// A crate or target root, a `mod.rs`, or a file loaded by `#[path]`: `mod x;` is `<dir>/x.rs` or
    /// `<dir>/x/mod.rs`.
    Owns,
    /// Any other module file `<dir>/f.rs`: `mod x;` is `<dir>/f/x.rs` or `<dir>/f/x/mod.rs`.
    Nested,
}

/// One file [`follow_sources`] reached.
#[derive(Debug)]
pub struct Reached {
    /// Its canonical path.
    pub path: std::path::PathBuf,
    /// Its text.
    pub text: String,
    /// Whether a product build compiles it: an include inherits it, and a module declared under `#[cfg(test)]` (on
    /// the declaration or an enclosing inline item) is test code.
    pub product: bool,
    /// How it was reached: `"included from"` (`include!`, `#[path]`) or `"module reached from"` (`mod x;`).
    pub via: &'static str,
}

/// The options of [`follow_sources`].
#[derive(Clone, Copy)]
pub struct Follow<'a> {
    /// Also follow every out-of-line `mod x;` (SEAM-01 INV-WS-62, 0.51), resolving the start file as given. `None`
    /// follows only `include!` and `#[path]` (INV-WS-40's sealed-constructor scans).
    pub modules: Option<ModDir>,
    /// Refuse a renamed `include` macro and a `#[path]` inside an inline module in every file, test code included
    /// (INV-WS-62); otherwise only in product code (INV-WS-40).
    pub strict: bool,
    /// Files the caller reads on its own (canonical path → product): they are reported when reached but not descended
    /// into, unless reached as product while read as test code.
    pub walked: Option<&'a BTreeMap<std::path::PathBuf, bool>>,
}

/// One file waiting in [`follow_sources`]: its path, text and product flag, the directories its `mod x;` may resolve
/// under (in order), and whether every one is read (`union`, an `include!`d file, whose items belong to the
/// includer's module) or only the first with a hit.
struct FollowNode {
    path: std::path::PathBuf,
    text: String,
    product: bool,
    bases: Vec<std::path::PathBuf>,
    union: bool,
}

/// The module directories of `file` read as `md`: the Reference's directory first, then the other reading as a
/// fallback (a guessed reading that misses reads more files, never fewer).
fn mod_bases(file: &Path, md: ModDir) -> Vec<std::path::PathBuf> {
    let dir = file.parent().unwrap_or(Path::new("")).to_path_buf();
    let stem = file
        .file_stem()
        .map(|s| dir.join(s))
        .unwrap_or_else(|| dir.clone());
    match md {
        ModDir::Owns => vec![dir, stem],
        ModDir::Nested => vec![stem, dir],
    }
}

/// The out-of-line module declarations of `code` (stripped by [`scan_code`]), as (inline module path, name, test
/// only, path attribute). A declaration is test only when its own attributes hold `#[cfg(test)]` or a `#[cfg(test)]`
/// item encloses it. The path attribute is `Some(true)` for a plain `#[path]` (followed as an include, so not
/// resolved here) and `Some(false)` for a `cfg_attr(…, path = …)` (both readings may apply).
fn mod_decls(code: &str) -> Vec<(Vec<String>, String, bool, Option<bool>)> {
    let (Ok(decl), Ok(plain), Ok(cfg_attr), Ok(cfg_test)) = (
        Regex::new(r"\bmod\s+(\w+)\s*;"),
        Regex::new(r"#\s*\[\s*path\s*="),
        Regex::new(r"\bcfg_attr\s*\([^\]]*?\bpath\s*="),
        Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]"),
    ) else {
        return Vec::new();
    };
    let inline = inline_mod_spans_named(code);
    let test_spans = cfg_test_item_spans(code);
    let mut out = Vec::new();
    for c in decl.captures_iter(code) {
        let (Some(m), Some(name)) = (c.get(0), c.get(1)) else {
            continue;
        };
        // the attributes and visibility: back to the end of the previous item or the opening of the enclosing block
        let lead_start = code[..m.start()]
            .rfind([';', '{', '}'])
            .map_or(0, |k| k + 1);
        let lead = &code[lead_start..m.start()];
        let path_attr = if plain.is_match(lead) {
            Some(true)
        } else if cfg_attr.is_match(lead) {
            Some(false)
        } else {
            None
        };
        let test = cfg_test.is_match(lead)
            || test_spans
                .iter()
                .any(|&(s, e)| s <= m.start() && m.start() <= e);
        let mut enclosing: Vec<&(usize, usize, String)> = inline
            .iter()
            .filter(|(s, e, _)| *s < m.start() && m.start() < *e)
            .collect();
        enclosing.sort_by_key(|(s, _, _)| *s);
        let path = enclosing.into_iter().map(|(_, _, n)| n.clone()).collect();
        out.push((path, name.as_str().to_owned(), test, path_attr));
    }
    out
}

/// Follows the `include!`/`#[path]` targets of `file` (text `raw`) recursively, and with [`Follow::modules`] every
/// out-of-line `mod x;` too, and returns every reached file with the refusals.
///
/// Includes (SEAM-01 0.43, INV-WS-40): a computed site, a missing or unreadable target, and, when `product`, a target
/// outside `pkg_dir` are refused; so are a renamed `include` macro and an inline-module `#[path]` in product code (in
/// every file with [`Follow::strict`]). A reached file inherits `product` from the file that includes it.
///
/// Modules (SEAM-01 INV-WS-62, 0.51): `mod x;` inside inline modules `a::b` resolves to `<base>/a/b/x.rs` or
/// `<base>/a/b/x/mod.rs`, where the base is the declaring file's directory for a root, a `mod.rs` or a `#[path]` file
/// ([`ModDir::Owns`]) and `<dir>/<stem>` for any other module file ([`ModDir::Nested`]); an `include!`d file tries
/// both and its includer's. A declaration that resolves to no file, or to one outside `pkg_dir`, is refused (fail
/// closed), except under a `cfg_attr(…, path = …)`, whose path is followed as an include.
pub fn follow_sources(
    pkg_dir: &Path,
    file: &Path,
    raw: &str,
    product: bool,
    opts: Follow<'_>,
) -> (Vec<Reached>, Vec<String>) {
    let mut reached: Vec<Reached> = Vec::new();
    let mut errs = Vec::new();
    let root = std::fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.to_path_buf());
    // canonical path → its index in `reached`
    let mut seen: BTreeMap<std::path::PathBuf, usize> = BTreeMap::new();
    let mut stack = vec![FollowNode {
        path: file.to_path_buf(),
        text: raw.to_owned(),
        product,
        bases: opts.modules.map_or_else(Vec::new, |md| mod_bases(file, md)),
        union: false,
    }];
    // records `target` as reached; returns whether it must be (re)descended into
    let mut reach = |target: &std::path::PathBuf,
                     text: &str,
                     product: bool,
                     via: &'static str,
                     reached: &mut Vec<Reached>| {
        match seen.get(target) {
            Some(&k) if reached[k].product || !product => false,
            Some(&k) => {
                reached[k].product = true;
                true
            }
            None => {
                seen.insert(target.clone(), reached.len());
                reached.push(Reached {
                    path: target.clone(),
                    text: text.to_owned(),
                    product,
                    via,
                });
                // a file the caller reads itself is descended into only when it is reached as product but read as test
                opts.walked
                    .and_then(|w| w.get(target))
                    .is_none_or(|&own| product && !own)
            }
        }
    };
    while let Some(node) = stack.pop() {
        let from = &node.path;
        let dir = from.parent().unwrap_or(Path::new(""));
        for site in include_sites(&node.text) {
            let (what, lit) = match site {
                IncludeSite::Computed(w) => {
                    errs.push(format!(
                        "a computed {w} in {}; check-layers cannot follow it, so the sealed-constructor scans cannot read its code",
                        from.display()
                    ));
                    continue;
                }
                // SEAM-01 INV-WS-40: both forms escape the follow, so product code may not use them (0.43, #509 F1,
                // F2); test code may, since no sealed-constructor rule reads it. SEAM-01 INV-WS-62: rule (c) reads
                // test code too, so the attestation scan refuses them everywhere (strict)
                IncludeSite::Aliased => {
                    if node.product || opts.strict {
                        errs.push(format!(
                            "a renamed include macro (`use … include as …`) in {} {}; check-layers finds include sites by name, so it cannot follow the alias",
                            if node.product { "product code" } else { "test code" },
                            from.display()
                        ));
                    }
                    continue;
                }
                IncludeSite::InlinePath => {
                    if node.product || opts.strict {
                        errs.push(format!(
                            "a #[path] inside an inline module in {} {}; rustc resolves it below the inline module's directory, which check-layers does not model (fail closed)",
                            if node.product { "product code" } else { "test code" },
                            from.display()
                        ));
                    }
                    continue;
                }
                IncludeSite::Literal(w, l) => (w, l),
            };
            let Ok(target) = std::fs::canonicalize(dir.join(&lit)) else {
                errs.push(format!(
                    "{what} \"{lit}\" in {} names no readable file (fail closed)",
                    from.display()
                ));
                continue;
            };
            if node.product && !target.starts_with(&root) {
                errs.push(format!(
                    "{what} \"{lit}\" in product code {} reaches outside the package",
                    from.display()
                ));
                continue;
            }
            match read(&target) {
                Ok(t) => {
                    if reach(&target, &t, node.product, "included from", &mut reached) {
                        // a `#[path]` file owns its directory; an `include!`d file's items are the includer's
                        let (bases, union) = match (opts.modules, what) {
                            (None, _) => (Vec::new(), false),
                            (Some(_), "#[path]") => (mod_bases(&target, ModDir::Owns), false),
                            (Some(_), _) => {
                                let mut b = mod_bases(&target, ModDir::Owns);
                                b.extend(node.bases.iter().cloned());
                                (b, true)
                            }
                        };
                        stack.push(FollowNode {
                            path: target,
                            text: t,
                            product: node.product,
                            bases,
                            union,
                        });
                    }
                }
                Err(_) => errs.push(format!(
                    "{what} \"{lit}\" in {} names no readable file (fail closed)",
                    from.display()
                )),
            }
        }
        if opts.modules.is_none() {
            continue;
        }
        for (inline, name, test, path_attr) in mod_decls(&scan_code(&node.text)) {
            // SEAM-01 INV-WS-62: a plain #[path] module is the include follow's; resolving it here would read a
            // file rustc never compiles
            if path_attr == Some(true) {
                continue;
            }
            let mut found = Vec::new();
            let mut tried = Vec::new();
            for base in &node.bases {
                let sub = inline.iter().fold(base.clone(), |b, n| b.join(n));
                let cands = [
                    sub.join(format!("{name}.rs")),
                    sub.join(&name).join("mod.rs"),
                ];
                let hits: Vec<std::path::PathBuf> =
                    cands.iter().filter(|c| c.is_file()).cloned().collect();
                tried.extend(cands);
                if !hits.is_empty() {
                    found.extend(hits);
                    if !node.union {
                        break;
                    }
                }
            }
            if found.is_empty() {
                // SEAM-01 INV-WS-62: a module the scan cannot find is code it cannot read (fail closed)
                if path_attr.is_none() {
                    errs.push(format!(
                        "module `{name}` declared in {} resolves to no file (tried {}) (fail closed)",
                        from.display(),
                        tried
                            .iter()
                            .map(|t| t.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                continue;
            }
            let product = node.product && !test;
            for cand in found {
                let target = std::fs::canonicalize(&cand).unwrap_or(cand);
                // SEAM-01 INV-WS-62: a module file outside the package is code the package scan does not own
                if !target.starts_with(&root) {
                    errs.push(format!(
                        "module `{name}` declared in {} resolves to {}, outside the package (fail closed)",
                        from.display(),
                        target.display()
                    ));
                    continue;
                }
                let Ok(t) = read(&target) else {
                    errs.push(format!(
                        "module `{name}` declared in {} names no readable file {} (fail closed)",
                        from.display(),
                        target.display()
                    ));
                    continue;
                };
                if reach(&target, &t, product, "module reached from", &mut reached) {
                    let md = if target.file_name().is_some_and(|f| f == "mod.rs") {
                        ModDir::Owns
                    } else {
                        ModDir::Nested
                    };
                    stack.push(FollowNode {
                        bases: mod_bases(&target, md),
                        path: target,
                        text: t,
                        product,
                        union: false,
                    });
                }
            }
        }
    }
    (reached, errs)
}

/// The files of the target rooted at `root`, as (canonical path, text): the root and every file its out-of-line
/// `mod x;` declarations reach (`x.rs` or `x/mod.rs` beside a root or `mod.rs`, under `stem/` beside any other file,
/// below each enclosing inline module's name: [`module_children`]), recursively (SEAM-01 0.53, /check-security LOW-1
/// and MED-2 x7 on #614). A `#[path]` declaration is [`follow_includes`]'s; a
/// declared module with no file fails rustc, so it is not a route.
pub fn target_module_files(root: &Path) -> Vec<(std::path::PathBuf, String)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    // (file, whether its children sit beside it: a target root or a `mod.rs`)
    let mut stack = vec![(root.to_path_buf(), true)];
    while let Some((file, owns_dir)) = stack.pop() {
        let Ok(canon) = std::fs::canonicalize(&file) else {
            continue;
        };
        if !seen.insert(canon.clone()) {
            continue;
        }
        let Ok(text) = read(&canon) else {
            continue;
        };
        // resolved from the declared path, as rustc does; inline-module nesting joins the directory (MED-2 x7)
        stack.extend(module_children(&file, &text, owns_dir));
        out.push((canon, text));
    }
    out
}

/// Reads every `.rs` file under `dir` as (path, text).
pub fn rust_sources(dir: &Path) -> Vec<(String, String)> {
    walk(dir)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .filter_map(|p| Some((p.to_string_lossy().into_owned(), read(&p).ok()?)))
        .collect()
}

fn uses_crate(src: &str, krate: &str) -> bool {
    let code = strip_rust_noncode(src);
    Regex::new(&format!(r"\b{krate}\b")).is_ok_and(|r| r.is_match(&code))
}

/// Finds the shortest cycle in a directed graph (ties: the lexicographically first start node) and returns it as a
/// path that starts and ends at the same node.
pub fn find_cycle(graph: &BTreeMap<String, Vec<String>>) -> Option<Vec<String>> {
    let mut best: Option<Vec<String>> = None;
    for start in graph.keys() {
        // breadth-first search from `start` back to `start`
        let mut prev: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(start.as_str());
        let mut found = None;
        while let Some(n) = queue.pop_front() {
            for m in graph.get(n).into_iter().flatten() {
                if m == start {
                    found = Some(n);
                    break;
                }
                if !prev.contains_key(m.as_str()) {
                    prev.insert(m.as_str(), n);
                    queue.push_back(m.as_str());
                }
            }
            if found.is_some() {
                break;
            }
        }
        if let Some(last) = found {
            let mut path = vec![start.clone()];
            let mut cur = last;
            let mut rev = Vec::new();
            while cur != start.as_str() {
                rev.push(cur.to_owned());
                cur = prev.get(cur).copied().unwrap_or(start.as_str());
            }
            rev.reverse();
            path.extend(rev);
            path.push(start.clone());
            if best.as_ref().is_none_or(|b| path.len() < b.len()) {
                best = Some(path);
            }
        }
    }
    best
}

/// The same-layer allowlist itself must be acyclic (CT-WS-35); the facade wildcard is excluded (nothing depends on
/// a facade).
pub fn check_allowlist_cycles(layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pairs in layers.same_layer.values() {
        for [a, b] in pairs {
            if b != "*" {
                g.entry(a.clone()).or_default().push(b.clone());
            }
        }
    }
    if let Some(c) = find_cycle(&g) {
        f.err(format!(
            "INV-WS-07: same-layer allowlist cycle {}",
            c.join(" -> ")
        ));
    }
    f
}

fn check_forbidden(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for rule in &layers.forbidden {
        if let Some(v) = &rule.optional_via {
            check_optional_via_grant(ws, &rule.rule, v, &mut f);
        }
        let froms: BTreeSet<String> = rule.from.iter().flat_map(|s| layers.members(s)).collect();
        for from in froms.iter().filter(|x| !rule.except.contains(x)) {
            let Some(p) = ws.pkgs.get(from) else { continue };
            let scope: Vec<&Pkg> = if rule.transitive {
                ws.fp_closure(from)
                    .iter()
                    .filter_map(|n| ws.pkgs.get(n))
                    .collect()
            } else {
                vec![p]
            };
            for q in scope {
                for d in q.deps.iter().filter(|d| d.kind == DepKind::Normal) {
                    // SEAM-01 INV-WS-61: the admitted optional edge is checked by its grant and the resolved graphs
                    if rule
                        .optional_via
                        .as_ref()
                        .is_some_and(|v| admitted_optional_edge(q, d, v))
                    {
                        continue;
                    }
                    if rule.to.iter().any(|t| glob_match(t, &d.name)) && d.name != *from {
                        let via = if q.name == *from {
                            String::new()
                        } else {
                            format!(" (via {})", q.name)
                        };
                        f.err(format!(
                            "{}: {from} must never depend on {}{via}",
                            rule.rule, d.name
                        ));
                    }
                }
            }
        }
    }
    f
}

fn feature_edges(p: &Pkg) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for d in &p.deps {
        for feat in &d.features {
            out.push((d.name.clone(), feat.clone()));
        }
    }
    for vals in p.features.values() {
        for v in vals {
            if let Some((dep, feat)) = v.split_once('/') {
                out.push((dep.trim_end_matches('?').to_owned(), feat.to_owned()));
            }
        }
    }
    out
}

/// The non-NVIDIA RDMA provider package (SEAM-10 §3.24), linked only under the services' `provider-fabric` feature.
const FABRIC_PROVIDER: &str = "nv-stx-fabric-transport";

/// Every `[features]` entry reachable from feature `root` of `p` (feature names, `dep:x`, `x/f` and `x?/f`).
pub fn feature_closure(p: &Pkg, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_owned()];
    while let Some(x) = stack.pop() {
        if !seen.insert(x.clone()) {
            continue;
        }
        if let Some(v) = p.features.get(&x) {
            stack.extend(v.iter().cloned());
        }
    }
    seen
}

/// Whether a feature closure activates the fabric provider dependency.
fn enables_fabric(closure: &BTreeSet<String>) -> bool {
    closure.iter().any(|e| {
        e == FABRIC_PROVIDER
            || e.strip_prefix("dep:") == Some(FABRIC_PROVIDER)
            || e.split_once('/')
                .is_some_and(|(d, _)| d.trim_end_matches('?') == FABRIC_PROVIDER)
    })
}

/// The providers' layer (SEAM-01 §3.2): trusted providers a data service may host in process (MVP §20 L1416).
const PROVIDER_LAYER: &str = "L5";
/// The bucket plugins' layer (SEAM-01 §3.2): tenant-facing plugins, which run only as sandboxed workers.
const PLUGIN_LAYER: &str = "L6";

/// CT-WS-60, the core/plugin boundary (the operator's standing order of 3 November 2026: no plugin code drifts into
/// the core).
/// - R2: every normal dependency of an `[artifacts]` package on a provider (layer L5) is `optional = true`. The
///   selected profile decides what is linked, an unselected provider is physically absent (MVP L1342), and a
///   zero-provider build exists (the `ci` step "zero-provider build"). A dev or build edge links nothing into the
///   artifact, so R2 does not apply to it.
/// - R3: no first-party package depends on a plugin (layer L6), in any edge kind. Plugins run only as sandboxed
///   workers (SEAM-16 INV-EXT-01) and are never linked into another package.
///
/// R1 (no hardware or vendor library in the core) is two `[[forbidden]]` rows in `layers.toml`: the core
/// (transitive), and the data services lb, storage and kms (direct edges only, since their optional provider edges
/// reach vendor code through the provider).
fn check_core_plugin_boundary(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for p in ws.pkgs.values() {
        for d in p.deps.iter().filter(|d| d.first_party) {
            let to_layer = layers.layer_of(&d.name);
            // SEAM-01 INV-WS-60: a plugin is never linked into another package
            if to_layer == Some(PLUGIN_LAYER) {
                f.err(format!(
                    "INV-WS-60: {} depends on plugin {}; plugins run only as sandboxed workers and are never linked \
                     (SEAM-16 INV-EXT-01, CT-WS-60)",
                    p.name, d.name
                ));
            }
            // SEAM-01 INV-WS-60: an artifact's provider edges are optional, so a zero-provider build exists
            if layers.artifacts.contains_key(&p.name)
                && to_layer == Some(PROVIDER_LAYER)
                && d.kind == DepKind::Normal
                && !d.optional
            {
                f.err(format!(
                    "INV-WS-60: {} depends on provider {} unconditionally; a provider is linked only through an \
                     optional dependency behind a feature, so an unselected provider is physically absent (MVP L1342, \
                     CT-WS-60)",
                    p.name, d.name
                ));
            }
        }
    }
    f
}

/// The feature of `nv-stx-extension` that compiles the provisional `CAbiModule` loader (SEAM-16 0.19, SEAM-01 0.47).
const CABI_PROTOTYPE: &str = "cabi-prototype";

/// One (artifact, feature, family) the C ABI loader is allowed for (SEAM-16 CT-EXT-95's allow-list).
#[derive(Clone, Copy, Debug)]
struct CabiAllow {
    /// The `[artifacts]` package.
    artifact: &'static str,
    /// Its one feature that may forward `nv-stx-extension/cabi-prototype`.
    feature: &'static str,
    /// The one contract family it may load, through `nv-stx-extension`'s family-pinned module [`CABI_PINNED_MODULE`].
    family: &'static str,
    /// The provider crate of that family, which no core crate names in any Cargo edge (reached through the loader only).
    provider: &'static str,
}

/// SEAM-16 CT-EXT-95's allow-list (S4.12; the XO's ruling of 12 November 2026 under OD-EXT-03 interim (b), conditions
/// 1 and 3): exactly storage's data-path feature, for exactly the family `nv-stx.ec.v1`, provided by CP-012. Baked here
/// so no manifest edit alone can widen it; every other artifact, feature and family stays refused.
const CABI_ALLOWED: &[CabiAllow] = &[CabiAllow {
    artifact: "nv-stx-storage",
    feature: "data-path",
    family: "nv-stx.ec.v1",
    provider: "nv-stx-cp-012-ec",
}];

/// The `nv-stx-extension` module that pins the allowed family (`pub const EC_FAMILY`), the only way an allowed artifact
/// reaches the loader.
const CABI_PINNED_MODULE: &str = "src/providers/ec.rs";

/// SEAM-16 CT-EXT-95: while SEAM-01 OD-WS-04 / SEAM-16 OD-EXT-03 are open, the provisional C ABI loader is test
/// tooling, except for the one allow-listed pair ([`CABI_ALLOWED`]). No package in an artifact's release graph (the
/// `[artifacts]` package and every first-party crate it links over normal edges) enables
/// `nv-stx-extension/cabi-prototype` on its dependency edge (an allowed artifact too: the loader comes only with its
/// allowed feature), and none forwards it through any of its own features (`<dep>/cabi-prototype` or
/// `<dep>?/cabi-prototype`, whatever the dependency key, so a renamed edge is caught too) unless that (artifact,
/// feature) is allow-listed (a library the artifact links never is). No other feature of `nv-stx-extension` itself
/// chains to `cabi-prototype`: the services enable `gate` and `full`, so `full = ["gate", "cabi-prototype"]` would put
/// the loader into storage with no artifact naming it. Every chain has a last link that names `cabi-prototype`
/// directly, so the direct check suffices. And the allowed family's provider stays out of every core crate's Cargo
/// graph: no package of layers L0..L4 or L7 has an edge of any kind (normal, optional, build or dev) to it (zero-plugin
/// core).
fn check_cabi_prototype_absent(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let forwards = |v: &str| {
        v.strip_suffix(CABI_PROTOTYPE)
            .is_some_and(|head| head.ends_with('/'))
    };
    if let Some(ext) = ws.pkgs.get("nv-stx-extension") {
        for (feat, vals) in ext.features.iter().filter(|(k, _)| *k != CABI_PROTOTYPE) {
            if vals.iter().any(|v| v == CABI_PROTOTYPE) {
                f.err(format!(
                    "SEAM-16 CT-EXT-95: nv-stx-extension feature `{feat}` enables {CABI_PROTOTYPE}; the provisional \
                     C ABI loader stays a feature of its own, which no other feature enables, while OD-WS-04 / \
                     OD-EXT-03 are open"
                ));
            }
        }
    }
    // Every package in an artifact's release graph (its first-party closure over normal edges, the artifact
    // included), with the artifact that reaches it: Cargo unifies features, so a library crate an artifact links that
    // enables the loader puts it into the artifact as surely as the artifact's own manifest would (S4.12 coder review M2)
    let mut reached: BTreeMap<String, String> = BTreeMap::new();
    for a in layers.artifacts.keys().filter(|a| ws.pkgs.contains_key(*a)) {
        for n in ws.fp_closure(a) {
            reached.entry(n).or_insert_with(|| a.clone());
        }
    }
    for p in ws.pkgs.values().filter(|p| p.name != "nv-stx-extension") {
        let Some(artifact) = reached.get(&p.name) else {
            continue;
        };
        let via = if *artifact == p.name {
            String::new()
        } else {
            format!(" (linked by the artifact {artifact})")
        };
        // SEAM-01 INV-WS-60 OD-WS-04: the provider artifact form is undecided, so no release graph presumes cdylib
        if p.deps.iter().any(|d| {
            d.name == "nv-stx-extension"
                && d.kind == DepKind::Normal
                && d.features.iter().any(|x| x == CABI_PROTOTYPE)
        }) {
            f.err(format!(
                "SEAM-16 CT-EXT-95: {} enables nv-stx-extension/{CABI_PROTOTYPE} on its dependency edge{via}; the \
                 provisional C ABI loader is test tooling while OD-WS-04 / OD-EXT-03 are open, and only an \
                 allow-listed feature enables it (storage's data-path, for nv-stx.ec.v1)",
                p.name
            ));
        }
        for (feat, vals) in &p.features {
            let allowed = CABI_ALLOWED
                .iter()
                .any(|a| a.artifact == p.name && a.feature == feat);
            if !allowed && vals.iter().any(|v| forwards(v)) {
                f.err(format!(
                    "SEAM-16 CT-EXT-95: {} feature `{feat}` enables nv-stx-extension/{CABI_PROTOTYPE}{via}; the \
                     provisional C ABI loader is test tooling while OD-WS-04 / OD-EXT-03 are open, except for \
                     the allow-list (storage's data-path, for nv-stx.ec.v1)",
                    p.name
                ));
            }
        }
    }
    // SEAM-01 INV-WS-60: the allowed family's provider is reached only through the C ABI loader (XO condition 3)
    let core = ["L0", "L1", "L2", "L2n", "L3", "L4", "L7"];
    for a in CABI_ALLOWED {
        for p in ws
            .pkgs
            .values()
            .filter(|p| layers.layer_of(&p.name).is_some_and(|l| core.contains(&l)))
        {
            for d in p.deps.iter().filter(|d| d.name == a.provider) {
                f.err(format!(
                    "SEAM-16 CT-EXT-95: {} has a {:?} edge to {}; the provider of {} is reached only through the \
                     C ABI loader, never by a Cargo edge from a core crate (zero-plugin core)",
                    p.name, d.kind, a.provider, a.family
                ));
            }
        }
    }
    f
}

/// SEAM-16 CT-EXT-95, the family half: an allow-listed artifact reaches the loader only through `nv-stx-extension`'s
/// family-pinned module, so it can load no family but the allowed one. The violations in one artifact's product sources
/// (`(path, text)`, comments and strings stripped): any naming of the loader module `providers::cabi` or of
/// `CAbiModule`.
fn cabi_artifact_violations(sources: &[(String, String)]) -> Vec<String> {
    let mut v = Vec::new();
    for (path, text) in sources {
        let code = strip_rust_noncode(text);
        for word in ["providers::cabi", "CAbiModule"] {
            if code.contains(word) {
                v.push(format!(
                    "SEAM-16 CT-EXT-95: {path} names `{word}`; an allow-listed artifact reaches the C ABI loader only \
                     through nv-stx-extension's family-pinned providers::ec"
                ));
            }
        }
    }
    v
}

/// SEAM-16 CT-EXT-95, the family half: the pinned module's text declares `pub const EC_FAMILY: &str = "<family>";` and
/// names no other contract family literal (`"nv-stx.<...>"`). `None` when it holds.
fn cabi_pinned_family_violation(text: &str, family: &str) -> Option<String> {
    let decl = format!("pub const EC_FAMILY: &str = \"{family}\";");
    if !text.lines().any(|l| l.trim() == decl) {
        return Some(format!(
            "SEAM-16 CT-EXT-95: nv-stx-extension {CABI_PINNED_MODULE} does not pin `{decl}`"
        ));
    }
    let lit = Regex::new(r#""(nv-stx\.[a-z0-9.\-]+)""#).ok()?;
    let other: Vec<String> = lit
        .captures_iter(text)
        .map(|c| c[1].to_owned())
        .filter(|f| f != family)
        .collect();
    (!other.is_empty()).then(|| {
        format!(
            "SEAM-16 CT-EXT-95: nv-stx-extension {CABI_PINNED_MODULE} names another family {other:?} beside {family}"
        )
    })
}

/// SEAM-16 CT-EXT-95's family half over the workspace: every allow-listed artifact's `src/`, and the pinned module.
fn check_cabi_family_pinned(ws: &Workspace) -> Findings {
    let mut f = Findings::default();
    for a in CABI_ALLOWED {
        if let Some(p) = ws.pkgs.get(a.artifact) {
            for e in cabi_artifact_violations(&rust_sources(&p.dir.join("src"))) {
                f.err(e);
            }
        }
        if let Some(ext) = ws.pkgs.get("nv-stx-extension") {
            let path = ext.dir.join(CABI_PINNED_MODULE);
            match read(&path) {
                Ok(text) => {
                    if let Some(e) = cabi_pinned_family_violation(&text, a.family) {
                        f.err(e);
                    }
                }
                Err(e) => f.err(format!(
                    "SEAM-16 CT-EXT-95: {} cannot be read ({e}); the allowed family is pinned there",
                    path.display()
                )),
            }
        }
    }
    f
}

/// The feature of `nv-stx-identity` that compiles `tls::TlsProfile::MgmtTlsV1`, the `mgmt-tls-v1` reporting variant of
/// `verify_negotiated` (S0.19 CT-ID-27 harness, XO condition of 10 November 2026).
const MGMT_REPORT: &str = "mgmt-report";

/// S0.19 (XO condition, 10 November 2026): the `mgmt-tls-v1` reporting variant accepts and reports a classical key
/// exchange, so it is test tooling no product binary may select. No package other than `nv-stx-identity` enables
/// `nv-stx-identity/mgmt-report` on a normal or build edge, or through any of its own features (`<dep>/mgmt-report` or
/// `<dep>?/mgmt-report`, whatever the dependency key, so a renamed edge is caught too; no other package has a feature
/// of that name). A dev-dependency edge is allowed: it never enters a release graph. And no other feature of
/// `nv-stx-identity` itself chains to `mgmt-report` (a product edge enabling, say, `endpoint` would otherwise pull it
/// in with no manifest naming it). Its own `[[example]]`/test `required-features` are not features and stay allowed.
fn check_mgmt_report_confined(ws: &Workspace) -> Findings {
    let mut f = Findings::default();
    let forwards = |v: &str| {
        v.strip_suffix(MGMT_REPORT)
            .is_some_and(|head| head.ends_with('/'))
    };
    if let Some(id) = ws.pkgs.get("nv-stx-identity") {
        for (feat, vals) in id.features.iter().filter(|(k, _)| *k != MGMT_REPORT) {
            if vals.iter().any(|v| v == MGMT_REPORT || forwards(v)) {
                f.err(format!(
                    "S0.19 mgmt-report: nv-stx-identity feature `{feat}` enables {MGMT_REPORT}; the mgmt-tls-v1 \
                     reporting variant stays a feature of its own, which no other feature enables"
                ));
            }
        }
    }
    for p in ws.pkgs.values().filter(|p| p.name != "nv-stx-identity") {
        if p.deps.iter().any(|d| {
            d.name == "nv-stx-identity"
                && d.kind != DepKind::Dev
                && d.features.iter().any(|x| x == MGMT_REPORT)
        }) {
            f.err(format!(
                "S0.19 mgmt-report: {} enables nv-stx-identity/{MGMT_REPORT} on its dependency edge; the mgmt-tls-v1 \
                 reporting variant is test tooling (dev-dependencies and nv-stx-identity's own examples only)",
                p.name
            ));
        }
        for (feat, vals) in &p.features {
            if vals.iter().any(|v| forwards(v)) {
                f.err(format!(
                    "S0.19 mgmt-report: {} feature `{feat}` enables nv-stx-identity/{MGMT_REPORT}; the mgmt-tls-v1 \
                     reporting variant is test tooling (dev-dependencies and nv-stx-identity's own examples only)",
                    p.name
                ));
            }
        }
    }
    f
}

/// The feature of `nv-stx-extension` that compiles the local-development launch (SEAM-16 §3.21, SEAM-01 1.0).
const LOCAL_LAUNCH: &str = "local-launch";
/// The one package that may enable it (`dev --invoke`).
const LOCAL_LAUNCH_HOLDER: &str = "nv-stx-plugin";
/// The services that may forward it, each only from a feature whose closure reaches its bed feature (`dev-worker`):
/// nv-stx-storage (WP-D1-07 task 2 t2b) and nv-stx-lb (S2.7, its put.admit gate; SEAM-16 OD-EXT-04 (a)).
const LOCAL_LAUNCH_BED_HOLDERS: &[(&str, &str)] = &[
    ("nv-stx-storage", "bed-config-source"),
    ("nv-stx-lb", "bed-file-identity"),
];

/// The bed feature `name` may forward the local-development launch from, if it is a bed holder.
fn local_launch_bed_feature(name: &str) -> Option<&'static str> {
    LOCAL_LAUNCH_BED_HOLDERS
        .iter()
        .find(|(p, _)| *p == name)
        .map(|(_, f)| *f)
}

/// SEAM-16 §3.21 "Local development launch" (SEAM-01 §3.6, 1.0): `SpawnPlan::local_dev` runs a worker with no
/// namespace, mount, uid map or cgroup, so it is compiled only into nv-stx-plugin. No package but nv-stx-plugin
/// enables `nv-stx-extension/local-launch`, on a normal or build edge or through a feature forward (`<dep>/…` or
/// `<dep>?/…`, any dependency key), and no other feature of `nv-stx-extension` chains to it (the services enable
/// `gate` and `full`). A dev-dependency edge is allowed: it never enters a release graph. The exceptions
/// ([`LOCAL_LAUNCH_BED_HOLDERS`]): nv-stx-storage may forward it from a feature whose closure includes
/// `bed-config-source`, and nv-stx-lb from one whose closure includes `bed-file-identity` (each its `dev-worker`, the
/// supervised worker on the bed), never on a dependency edge and never from `default` or `generic`.
fn check_local_launch_confined(ws: &Workspace) -> Findings {
    let mut f = Findings::default();
    let forwards = |v: &str| {
        v.strip_suffix(LOCAL_LAUNCH)
            .is_some_and(|head| head.ends_with('/'))
    };
    if let Some(ext) = ws.pkgs.get("nv-stx-extension") {
        for (feat, vals) in ext.features.iter().filter(|(k, _)| *k != LOCAL_LAUNCH) {
            if vals.iter().any(|v| v == LOCAL_LAUNCH) {
                f.err(format!(
                    "SEAM-16 §3.21: nv-stx-extension feature `{feat}` enables {LOCAL_LAUNCH}; the local-development \
                     launch stays a feature of its own that only {LOCAL_LAUNCH_HOLDER} enables"
                ));
            }
        }
    }
    for p in ws.pkgs.values().filter(|p| p.name != LOCAL_LAUNCH_HOLDER) {
        if p.deps.iter().any(|d| {
            d.name == "nv-stx-extension"
                && d.kind != DepKind::Dev
                && d.features.iter().any(|x| x == LOCAL_LAUNCH)
        }) {
            f.err(format!(
                "SEAM-16 §3.21: {} enables nv-stx-extension/{LOCAL_LAUNCH}; only {LOCAL_LAUNCH_HOLDER} may (local \
                 development, never isolation evidence)",
                p.name
            ));
        }
        for (feat, vals) in &p.features {
            if vals.iter().any(|v| forwards(v)) {
                let bed_only = local_launch_bed_feature(&p.name).is_some_and(|bed| {
                    feat != "default" && feat != "generic" && feature_closure(p, feat).contains(bed)
                });
                if !bed_only {
                    f.err(format!(
                        "SEAM-16 §3.21: {} feature `{feat}` enables nv-stx-extension/{LOCAL_LAUNCH}; only \
                         {LOCAL_LAUNCH_HOLDER} may, and a bed holder ({}) from its bed feature",
                        p.name,
                        LOCAL_LAUNCH_BED_HOLDERS
                            .iter()
                            .map(|(p, b)| format!("{p}: {b}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
            }
        }
    }
    // a bed holder's release sets never reach the forward through another feature
    for (holder, _) in LOCAL_LAUNCH_BED_HOLDERS {
        let Some(p) = ws.pkgs.get(*holder) else {
            continue;
        };
        for root in ["default", "generic"] {
            if p.features.contains_key(root) && feature_closure(p, root).iter().any(|v| forwards(v))
            {
                f.err(format!(
                    "SEAM-16 §3.21: {holder}'s `{root}` feature set enables nv-stx-extension/{LOCAL_LAUNCH}; the \
                     local-development launch stays out of every release graph"
                ));
            }
        }
    }
    f
}

/// The feature of `nv-stx-extension` that compiles the unit launcher (`sandbox::unit_launch::systemd`).
const SYSTEMD_UNITS: &str = "systemd-units";
/// The feature of `nv-stx-extension` that compiles the E-12 webhook egress broker (`broker::webhook_egress`).
const WEBHOOK_EGRESS: &str = "webhook-egress";

/// How a package may enable one of [`EXT_FEATURE_HOLDERS`]' features.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtHold {
    /// On its normal edge or from any of its features.
    Any,
    /// Only from a feature other than `default` and `generic` whose closure reaches this bed feature, and never from a
    /// release set.
    Bed(&'static str),
}

/// S4.23 task 5 L2 (nv-stx's SEAM-01 ruling of 19 November 2026, answer 3): the packages that may enable
/// nv-stx-extension's `systemd-units` and `webhook-egress`. The lb holds the unit launcher only from its bed
/// `dev-worker` until an lb product slice; nv-stx-plugin holds the egress broker for `dev --invoke`.
const EXT_FEATURE_HOLDERS: &[(&str, &str, ExtHold)] = &[
    (SYSTEMD_UNITS, "nv-stx-storage", ExtHold::Any),
    (
        SYSTEMD_UNITS,
        "nv-stx-lb",
        ExtHold::Bed("bed-file-identity"),
    ),
    (WEBHOOK_EGRESS, "nv-stx-storage", ExtHold::Any),
    (WEBHOOK_EGRESS, "nv-stx-plugin", ExtHold::Any),
];

/// How `pkg` may enable nv-stx-extension's `feature`; `None`: never.
fn ext_hold(feature: &str, pkg: &str) -> Option<ExtHold> {
    EXT_FEATURE_HOLDERS
        .iter()
        .find(|(f, p, _)| *f == feature && *p == pkg)
        .map(|(_, _, h)| *h)
}

/// Whether the feature value `v` forwards `feature` to a dependency (`<key>/<feature>` or `<key>?/<feature>`, under any
/// dependency key).
fn forwards_feature(v: &str, feature: &str) -> bool {
    v.strip_suffix(feature)
        .is_some_and(|head| head.ends_with('/'))
}

/// S4.23 task 5 L2: only the holders in [`EXT_FEATURE_HOLDERS`] enable nv-stx-extension's `systemd-units` or
/// `webhook-egress`, on a normal or build edge or through a feature forward (any dependency key), and no other feature
/// of nv-stx-extension chains to either. A bed holder forwards it only from a feature whose closure reaches its bed
/// feature, never from `default` or `generic`, and neither release set reaches that forward. Dev-dependency edges and
/// the test layer (layer T, such as nv-stx-scenarios) are exempt: they never enter a release graph.
fn check_ext_feature_holders(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let gated = [SYSTEMD_UNITS, WEBHOOK_EGRESS];
    if let Some(ext) = ws.pkgs.get("nv-stx-extension") {
        for feature in gated {
            for (feat, vals) in ext.features.iter().filter(|(k, _)| *k != feature) {
                if vals.iter().any(|v| v == feature) {
                    f.err(format!(
                        "S4.23 L2: nv-stx-extension feature `{feat}` enables {feature}; it stays a feature of its own \
                         that only its holders enable"
                    ));
                }
            }
        }
    }
    let checked = ws
        .pkgs
        .values()
        .filter(|p| p.name != "nv-stx-extension" && layers.layer_of(&p.name) != Some("T"));
    for p in checked {
        for feature in gated {
            let hold = ext_hold(feature, &p.name);
            if hold != Some(ExtHold::Any)
                && p.deps.iter().any(|d| {
                    d.name == "nv-stx-extension"
                        && d.kind != DepKind::Dev
                        && d.features.iter().any(|x| x == feature)
                })
            {
                f.err(format!(
                    "S4.23 L2: {} enables nv-stx-extension/{feature} on its dependency edge; only its holders may \
                     ({})",
                    p.name,
                    ext_holders_of(feature)
                ));
            }
            for (feat, vals) in &p.features {
                if !vals.iter().any(|v| forwards_feature(v, feature)) {
                    continue;
                }
                let allowed = match hold {
                    Some(ExtHold::Any) => true,
                    Some(ExtHold::Bed(bed)) => {
                        feat != "default"
                            && feat != "generic"
                            && feature_closure(p, feat).contains(bed)
                    }
                    None => false,
                };
                if !allowed {
                    f.err(format!(
                        "S4.23 L2: {} feature `{feat}` enables nv-stx-extension/{feature}; only its holders may ({})",
                        p.name,
                        ext_holders_of(feature)
                    ));
                }
            }
            if let Some(ExtHold::Bed(_)) = hold {
                for root in ["default", "generic"] {
                    if p.features.contains_key(root)
                        && feature_closure(p, root)
                            .iter()
                            .any(|v| forwards_feature(v, feature))
                    {
                        f.err(format!(
                            "S4.23 L2: {}'s `{root}` feature set enables nv-stx-extension/{feature}; its holder may \
                             enable it from its bed feature only",
                            p.name
                        ));
                    }
                }
            }
        }
    }
    f
}

/// The holders of `feature`, for a finding.
fn ext_holders_of(feature: &str) -> String {
    EXT_FEATURE_HOLDERS
        .iter()
        .filter(|(f, _, _)| *f == feature)
        .map(|(_, p, h)| match h {
            ExtHold::Any => (*p).to_owned(),
            ExtHold::Bed(bed) => format!("{p} from a feature reaching {bed}"),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// S4.23 task 5 L3 (nv-stx's SEAM-01 ruling of 19 November 2026, answer 4): a shipped extension host launches its
/// workers only through units. For each package outside the test layer whose `default` or `generic` set links
/// nv-stx-extension with `full` (on its normal edge, or through a forward in the set's closure), that set also holds
/// `systemd-units` and never reaches `local-launch`.
fn check_shipped_ext_hosts_launch_through_units(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let checked = ws
        .pkgs
        .values()
        .filter(|p| p.name != "nv-stx-extension" && layers.layer_of(&p.name) != Some("T"));
    for p in checked {
        for root in ["default", "generic"] {
            if !p.features.contains_key(root) {
                continue;
            }
            let closure = feature_closure(p, root);
            // the edge's own features count when the edge is in the set: not optional, or activated by it
            let activated = closure.iter().any(|v| {
                v == "nv-stx-extension"
                    || v == "dep:nv-stx-extension"
                    || v.starts_with("nv-stx-extension/")
            });
            let edge: Vec<&String> = p
                .deps
                .iter()
                .filter(|d| {
                    d.name == "nv-stx-extension"
                        && d.kind == DepKind::Normal
                        && (!d.optional || activated)
                })
                .flat_map(|d| d.features.iter())
                .collect();
            let holds = |feature: &str| {
                edge.iter().any(|x| *x == feature)
                    || closure.iter().any(|v| {
                        (v.starts_with("nv-stx-extension/") || v.starts_with("nv-stx-extension?/"))
                            && forwards_feature(v, feature)
                    })
            };
            if !holds("full") {
                continue;
            }
            if !holds(SYSTEMD_UNITS) {
                f.err(format!(
                    "S4.23 L3: {}'s `{root}` feature set links nv-stx-extension/full without {SYSTEMD_UNITS}; a shipped \
                     extension host launches its workers only through units",
                    p.name
                ));
            }
            if edge.iter().any(|x| *x == LOCAL_LAUNCH)
                || closure.iter().any(|v| forwards_feature(v, LOCAL_LAUNCH))
            {
                f.err(format!(
                    "S4.23 L3: {}'s `{root}` feature set reaches nv-stx-extension/{LOCAL_LAUNCH}; a shipped extension \
                     host never launches a worker unsandboxed",
                    p.name
                ));
            }
        }
    }
    f
}

/// The bed-only development gate provider (WP-D1-07 slice 2; SEAM-16 §3.19.5 `nv-stx.dev-gate.v1`).
const DEV_GATE_PROVIDER: &str = "nv-stx-dev-gate";
/// The one package that may link it, and the bed feature every feature that links it must also enable.
const DEV_GATE_HOLDER: &str = "nv-stx-storage";
const DEV_GATE_BED_FEATURE: &str = "bed-config-source";

/// Whether a feature closure activates the development gate dependency.
fn enables_dev_gate(closure: &BTreeSet<String>) -> bool {
    closure.iter().any(|e| {
        e == DEV_GATE_PROVIDER
            || e.strip_prefix("dep:") == Some(DEV_GATE_PROVIDER)
            || e.split_once('/')
                .is_some_and(|(d, _)| d.trim_end_matches('?') == DEV_GATE_PROVIDER)
    })
}

/// WP-D1-07 slice 2: the development gate answers put.admit from `nv-stx-plugin dev --serve`, a worker under the
/// local-development launch (local development, never isolation evidence), so it never reaches a release graph.
/// Only nv-stx-storage may name `nv-stx-dev-gate` on a normal or build edge, and only `optional`; neither its `default`
/// nor its `generic` set (the sets `xtask dist` builds) enables it; and every storage feature that enables it also
/// enables `bed-config-source`, the bed build. A dev-dependency edge (a test) is allowed: it never enters a release
/// graph.
fn check_dev_gate_confined(ws: &Workspace) -> Findings {
    let mut f = Findings::default();
    for p in ws.pkgs.values() {
        for d in p
            .deps
            .iter()
            .filter(|d| d.name == DEV_GATE_PROVIDER && d.kind != DepKind::Dev)
        {
            if p.name != DEV_GATE_HOLDER {
                f.err(format!(
                    "WP-D1-07: {} links {DEV_GATE_PROVIDER}; only {DEV_GATE_HOLDER}'s bed feature dev-gate may (local \
                     development, never isolation evidence)",
                    p.name
                ));
            } else if !d.optional {
                f.err(format!(
                    "WP-D1-07: {DEV_GATE_HOLDER} links {DEV_GATE_PROVIDER} unconditionally; it is an optional \
                     dependency behind the bed feature dev-gate only"
                ));
            }
        }
    }
    if let Some(p) = ws.pkgs.get(DEV_GATE_HOLDER) {
        for root in ["default", "generic"] {
            if p.features.contains_key(root) && enables_dev_gate(&feature_closure(p, root)) {
                f.err(format!(
                    "WP-D1-07: {DEV_GATE_HOLDER}'s `{root}` feature set enables {DEV_GATE_PROVIDER}; the development \
                     gate stays out of every release graph"
                ));
            }
        }
        for feat in p.features.keys() {
            let closure = feature_closure(p, feat);
            if enables_dev_gate(&closure) && !closure.contains(DEV_GATE_BED_FEATURE) {
                f.err(format!(
                    "WP-D1-07: {DEV_GATE_HOLDER} feature `{feat}` enables {DEV_GATE_PROVIDER} without \
                     {DEV_GATE_BED_FEATURE}; the development gate is bed only"
                ));
            }
        }
    }
    f
}

/// SEAM-01 §3.22 and CT-WS-54: an `[artifacts]` package links the fabric provider only through an optional dependency
/// that neither its `default` nor its `generic` feature set enables.
fn check_fabric_feature_sets(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for p in ws
        .pkgs
        .values()
        .filter(|p| layers.artifacts.contains_key(&p.name))
    {
        // SEAM-01 INV-WS-02: the fabric shim stays out of every default and generic artifact (CT-WS-54).
        if p.deps
            .iter()
            .any(|d| d.name == FABRIC_PROVIDER && d.kind == DepKind::Normal && !d.optional)
        {
            f.err(format!(
                "INV-WS-02: {} depends on {FABRIC_PROVIDER} unconditionally; it may only be an optional dependency \
                 behind provider-fabric (SEAM-01 §3.22, CT-WS-54)",
                p.name
            ));
        }
        for root in ["default", "generic"] {
            if p.features.contains_key(root) && enables_fabric(&feature_closure(p, root)) {
                f.err(format!(
                    "INV-WS-02: {}'s `{root}` feature set enables {FABRIC_PROVIDER}; provider-fabric stays out of \
                     every default and generic set (SEAM-01 §3.22, CT-WS-54)",
                    p.name
                ));
            }
        }
    }
    f
}

/// The kernel features whose closure turns on [`AUTH`]'s generic `mint` (`nv-stx-auth/mint` or `nv-stx-auth?/mint`).
fn kernel_features_reaching_generic_mint(ws: &Workspace) -> BTreeSet<String> {
    let generic = [format!("{AUTH}/mint"), format!("{AUTH}?/mint")];
    ws.pkgs
        .get(KERNEL)
        .map(|k| {
            k.features
                .keys()
                .filter(|n| feature_closure(k, n).iter().any(|x| generic.contains(x)))
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn check_feature_grants(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let grants = layers.mint_grants();
    let sealed = layers.dev_only_grants();
    let kernel_generic_mint = kernel_features_reaching_generic_mint(ws);
    for p in ws.pkgs.values() {
        for (dep, feat) in feature_edges(p) {
            if feat.starts_with("mint") {
                let exact = grants.get(&format!("{dep}/{feat}"));
                let wildcard = if feat == "mint" {
                    grants.get("*/mint")
                } else {
                    None
                };
                let allowed = exact.or(wildcard).is_some_and(|v| v.contains(&p.name));
                if !allowed {
                    f.err(format!(
                        "INV-WS-40: {} enables {dep}/{feat}, which layers.toml [mint] does not grant it",
                        p.name
                    ));
                }
            }
            // SEAM-01 INV-WS-09: a kernel feature sealed by [mint.dev-only] (0.39: `test-doubles`) is left to
            // `check_dev_only_features`, whose rule is stricter (listed dev edges only); every other one is checked here
            if dep == "nv-stx-kernel"
                && !sealed.contains_key(&format!("{dep}/{feat}"))
                && let Some(allowed) = layers.kernel_features.get(&p.name)
                && !allowed.contains(&feat)
            {
                f.err(format!(
                    "INV-WS-09: {} enables kernel feature {feat} (allowed: {allowed:?})",
                    p.name
                ));
            }
            // SEAM-01 INV-WS-09: S6.25 (F), a kernel minting feature (`*-mint`: `recovery-mint`, `outbox-scan-mint`)
            // compiles a sealed constructor's only product caller, so it is enabled only by a package whose
            // [kernel-features] row lists it. A package with no row (a library) is refused too: Cargo would unify the
            // feature into every artifact that links it (the rule above checks listed packages only)
            if dep == "nv-stx-kernel"
                && feat.ends_with("-mint")
                && !layers.kernel_features.contains_key(&p.name)
            {
                f.err(format!(
                    "INV-WS-09: {} enables kernel minting feature {feat}, which only a [kernel-features] row may grant",
                    p.name
                ));
            }
            // P9 9b-2 (nv-stx's Q3 ruling, condition 1): `bootstrap-mint` is storage's alone, whether or not the
            // enabler has a [kernel-features] row (a library crate has none, so the rule above never reads it)
            if dep == KERNEL && feat == BOOTSTRAP_MINT && p.name != BOOTSTRAP_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{BOOTSTRAP_MINT}, granted to {BOOTSTRAP_MINT_GRANTEE} alone \
                     (P9 9b-2)",
                    p.name
                ));
            }
            // S3.6 slice 1a (nv-stx's Q1 ruling): `tenant-create-mint` is storage's alone, whatever the enabler's row
            if dep == KERNEL && feat == TENANT_CREATE_MINT && p.name != TENANT_CREATE_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{TENANT_CREATE_MINT}, granted to {TENANT_CREATE_MINT_GRANTEE} \
                     alone (S3.6 slice 1a)",
                    p.name
                ));
            }
            // S4.18 B3a (nv-stx's condition 2): `backup-read-mint` is storage's alone, whatever the enabler's row
            if dep == KERNEL && feat == BACKUP_READ_MINT && p.name != BACKUP_READ_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{BACKUP_READ_MINT}, granted to {BACKUP_READ_MINT_GRANTEE} \
                     alone (S4.18 B3a)",
                    p.name
                ));
            }
            // S3.9 slice 5b B2: `job-source-mint` is storage's alone, the same way
            if dep == KERNEL && feat == JOB_SOURCE_MINT && p.name != BACKUP_READ_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{JOB_SOURCE_MINT}, granted to {BACKUP_READ_MINT_GRANTEE} \
                     alone (S3.9 slice 5b B2)",
                    p.name
                ));
            }
            // S4.32 S2 (the SEAM-14 owner's condition): `replica-write-mint` is storage's alone, whatever the
            // enabler's row
            if dep == KERNEL && feat == REPLICA_WRITE_MINT && p.name != REPLICA_WRITE_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{REPLICA_WRITE_MINT}, granted to \
                     {REPLICA_WRITE_MINT_GRANTEE} alone (S4.32 S2)",
                    p.name
                ));
            }
            // S4.32 S2f: `peer-fetch-mint` is storage's alone, whatever the enabler's row
            if dep == KERNEL && feat == PEER_FETCH_MINT && p.name != PEER_FETCH_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{PEER_FETCH_MINT}, granted to \
                     {PEER_FETCH_MINT_GRANTEE} alone (S4.32 S2f)",
                    p.name
                ));
            }
            // S4.18 T5-1b (nv-stx7's C2, the XO's mint seal): `export-read-mint` is storage's alone, whatever the
            // enabler's row
            if dep == KERNEL && feat == EXPORT_READ_MINT && p.name != EXPORT_READ_MINT_GRANTEE {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{EXPORT_READ_MINT}, granted to \
                     {EXPORT_READ_MINT_GRANTEE} alone (S4.18 T5-1b)",
                    p.name
                ));
            }
            // S4.32 S2 (#3643 review, MAJOR keys): the generic minter `nv-stx-auth/mint` (any kind) reaches a product
            // build only through a kernel feature, and only nv-stx-lb's. The `[mint]` grant above stops at the kernel
            // edge; Cargo unifies whatever a kernel feature turns on into every package of the enabler's graph, so
            // this refuses any other package (storage included, whatever its row) naming such a feature
            if dep == KERNEL
                && p.name != KERNEL
                && p.name != GENERIC_MINT_GRANTEE
                && kernel_generic_mint.contains(&feat)
            {
                f.err(format!(
                    "INV-WS-40: {} enables {KERNEL}/{feat}, which reaches {AUTH}/mint (any kind), granted to \
                     {GENERIC_MINT_GRANTEE} alone (S4.32 S2)",
                    p.name
                ));
            }
        }
        // ... and in storage only through its `data-path` feature: never a dependency edge, never another feature
        if p.name == EXPORT_READ_MINT_GRANTEE {
            let named = |v: &str| {
                v.split_once('/').is_some_and(|(d, x)| {
                    d.trim_end_matches('?') == KERNEL && x == EXPORT_READ_MINT
                })
            };
            for d in p.deps.iter().filter(|d| d.name == KERNEL) {
                if d.features.iter().any(|x| x == EXPORT_READ_MINT) {
                    f.err(format!(
                        "INV-WS-40: {} enables {KERNEL}/{EXPORT_READ_MINT} on a dependency edge; only its \
                         {EXPORT_READ_MINT_FEATURE} feature may (S4.18 T5-1b)",
                        p.name
                    ));
                }
            }
            for (name, list) in &p.features {
                if name != EXPORT_READ_MINT_FEATURE && list.iter().any(|v| named(v)) {
                    f.err(format!(
                        "INV-WS-40: {} feature {name} enables {KERNEL}/{EXPORT_READ_MINT}; only \
                         {EXPORT_READ_MINT_FEATURE} may (S4.18 T5-1b)",
                        p.name
                    ));
                }
            }
        }
        // S3.9 slice 5b B2: in storage only through its development feature, never an edge or another feature
        if p.name == BACKUP_READ_MINT_GRANTEE {
            let named = |v: &str| {
                v.split_once('/')
                    .is_some_and(|(d, x)| d.trim_end_matches('?') == KERNEL && x == JOB_SOURCE_MINT)
            };
            for d in p.deps.iter().filter(|d| d.name == KERNEL) {
                if d.features.iter().any(|x| x == JOB_SOURCE_MINT) {
                    f.err(format!(
                        "INV-WS-40: {} enables {KERNEL}/{JOB_SOURCE_MINT} on a dependency edge; only its \
                         {JOB_SOURCE_MINT_FEATURE} feature may (S3.9 slice 5b B2)",
                        p.name
                    ));
                }
            }
            for (name, list) in &p.features {
                if name != JOB_SOURCE_MINT_FEATURE && list.iter().any(|v| named(v)) {
                    f.err(format!(
                        "INV-WS-40: {} feature {name} enables {KERNEL}/{JOB_SOURCE_MINT}; only \
                         {JOB_SOURCE_MINT_FEATURE} may (S3.9 slice 5b B2)",
                        p.name
                    ));
                }
            }
        }
        if p.name == KERNEL {
            for (name, list) in &p.features {
                if name != JOB_SOURCE_MINT && list.iter().any(|x| x == JOB_SOURCE_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {JOB_SOURCE_MINT}, granted to \
                         {BACKUP_READ_MINT_GRANTEE} alone (S3.9 slice 5b B2)"
                    ));
                }
            }
        }
        // ... and in storage only through its development feature: never a normal edge, never another feature
        if p.name == BACKUP_READ_MINT_GRANTEE {
            let named = |v: &str| {
                v.split_once('/').is_some_and(|(d, x)| {
                    d.trim_end_matches('?') == KERNEL && x == BACKUP_READ_MINT
                })
            };
            for d in p.deps.iter().filter(|d| d.name == KERNEL) {
                if d.features.iter().any(|x| x == BACKUP_READ_MINT) {
                    f.err(format!(
                        "INV-WS-40: {} enables {KERNEL}/{BACKUP_READ_MINT} on a dependency edge; only its \
                         {BACKUP_READ_MINT_FEATURE} feature may (S4.18 B3a)",
                        p.name
                    ));
                }
            }
            for (name, list) in &p.features {
                if name != BACKUP_READ_MINT_FEATURE && list.iter().any(|v| named(v)) {
                    f.err(format!(
                        "INV-WS-40: {} feature {name} enables {KERNEL}/{BACKUP_READ_MINT}; only \
                         {BACKUP_READ_MINT_FEATURE} may (S4.18 B3a)",
                        p.name
                    ));
                }
            }
        }
        // nor may another kernel feature imply it
        if p.name == KERNEL {
            for (name, list) in &p.features {
                if name != BOOTSTRAP_MINT && list.iter().any(|x| x == BOOTSTRAP_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {BOOTSTRAP_MINT}, granted to \
                         {BOOTSTRAP_MINT_GRANTEE} alone (P9 9b-2)"
                    ));
                }
                if name != BACKUP_READ_MINT && list.iter().any(|x| x == BACKUP_READ_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {BACKUP_READ_MINT}, granted to \
                         {BACKUP_READ_MINT_GRANTEE} alone (S4.18 B3a)"
                    ));
                }
                if name != REPLICA_WRITE_MINT && list.iter().any(|x| x == REPLICA_WRITE_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {REPLICA_WRITE_MINT}, granted to \
                         {REPLICA_WRITE_MINT_GRANTEE} alone (S4.32 S2)"
                    ));
                }
                if name != PEER_FETCH_MINT && list.iter().any(|x| x == PEER_FETCH_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {PEER_FETCH_MINT}, granted to \
                         {PEER_FETCH_MINT_GRANTEE} alone (S4.32 S2f)"
                    ));
                }
                // S3.6 slice 1a: nor `tenant-create-mint`; the two tenant funnels' features never imply each other
                if name != TENANT_CREATE_MINT && list.iter().any(|x| x == TENANT_CREATE_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {TENANT_CREATE_MINT}, granted to \
                         {TENANT_CREATE_MINT_GRANTEE} alone (S3.6 slice 1a)"
                    ));
                }
                if name != EXPORT_READ_MINT && list.iter().any(|x| x == EXPORT_READ_MINT) {
                    f.err(format!(
                        "INV-WS-40: {KERNEL} feature {name} implies {EXPORT_READ_MINT}, granted to \
                         {EXPORT_READ_MINT_GRANTEE} alone (S4.18 T5-1b)"
                    ));
                }
            }
        }
    }
    f
}

/// `[mint.dev-only]` (§3.5, §3.9, INV-WS-40; SEAM-01 0.30): a sealed test feature such as
/// `nv-stx-metadata/test-doubles` is enabled only by a `[dev-dependencies]` edge of a listed package. Cargo unifies
/// features, so any other route would compile its constructor into a product build:
/// (a) a normal or build edge, for every package; (b) a dev edge of an unlisted package; (c) a `[features]` entry naming
/// it (a feature reaches normal builds); (d) an owner feature, other than the sealed one, whose closure contains it.
fn check_dev_only_features(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for (sealed, allowed) in layers.dev_only_grants() {
        let Some((owner, feat)) = sealed.split_once('/') else {
            f.err(format!(
                "INV-WS-40: layers.toml [mint.dev-only] key {sealed} is not <package>/<feature>"
            ));
            continue;
        };
        if let Some(o) = ws.pkgs.get(owner)
            && !o.features.contains_key(feat)
        {
            f.err(format!(
                "INV-WS-40: [mint.dev-only] seals {sealed}, which {owner} does not declare"
            ));
        }
        for p in ws.pkgs.values() {
            for d in p
                .deps
                .iter()
                .filter(|d| d.name == owner && d.features.iter().any(|x| x == feat))
            {
                // SEAM-01 INV-WS-40: (a) and (b), only a listed package's [dev-dependencies]
                if d.kind != DepKind::Dev || !allowed.contains(&p.name) {
                    f.err(format!(
                        "INV-WS-40: {} enables {sealed} on a {:?} edge; [mint.dev-only] allows only the \
                         [dev-dependencies] of {allowed:?}",
                        p.name, d.kind
                    ));
                }
            }
            for (name, vals) in &p.features {
                for v in vals {
                    // SEAM-01 INV-WS-40: (c) a feature entry reaches normal builds
                    if let Some((dep, fe)) = v.split_once('/')
                        && dep.trim_end_matches('?') == owner
                        && fe == feat
                    {
                        f.err(format!(
                            "INV-WS-40: {} feature {name} enables {sealed}; a dev-only feature is never \
                             enabled through [features]",
                            p.name
                        ));
                    }
                }
            }
            if p.name == owner {
                for name in p.features.keys().filter(|n| n.as_str() != feat) {
                    // SEAM-01 INV-WS-40: (d) no owner feature (default, generic, any other) chains to it
                    if feature_closure(p, name).contains(feat) {
                        f.err(format!(
                            "INV-WS-40: {owner} feature {name} enables its sealed feature {feat}"
                        ));
                    }
                }
            }
        }
    }
    f
}

fn parse_code(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
}

fn in_ranges(code: u32, ranges: &[String]) -> bool {
    ranges.iter().any(|r| match r.split_once('-') {
        Some((a, b)) => parse_code(a)
            .zip(parse_code(b))
            .is_some_and(|(a, b)| (a..=b).contains(&code)),
        None => parse_code(r) == Some(code),
    })
}

/// Whether `code` renames `name` in a `use` (`Name as X`, also grouped) or a type alias (`type X = …Name…`), the two
/// ways a name scan loses a type. Unlike [`renames`], `as` outside a `use` (a qualified path `<Name as Tr>`, a cast)
/// is not a rename (SEAM-01 0.53).
fn renames_by_use_or_type(code: &str, name: &str) -> bool {
    // SEAM-01 INV-WS-40: (0.62, plan §8.2) also `use …::Name::{self as X}`
    let in_use = Regex::new(&format!(
        r"\buse\b[^;]*\b{name}(?:\s+as\b|\s*::\s*\{{[^;]*\bself\s+as\b)"
    ))
    .is_ok_and(|re| re.is_match(code));
    // SEAM-01 INV-WS-40: (0.62, /check-security MED-2 on #614) the alias half reads every alias with its brackets
    in_use || aliases_name(code, name)
}

/// One route to `TypedId::generate` found in scanned code (SEAM-01 0.53, G1-G8).
#[derive(Debug, Clone, PartialEq, Eq)]
enum GenRoute {
    /// `Alias::generate(` with a registry alias (`RequestId::generate(`): one of the two spellings a listed package
    /// may use, for a kind in its row.
    Alias(String),
    /// `TypedId::<Marker>::generate(` with a registry kind marker: the other allowed spelling.
    Turbofish(String),
    /// Any other route, with what it is: refused in every package.
    Refused(String),
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn skip_ws_back(b: &[u8], mut i: usize) -> usize {
    while i > 0 && b[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    i
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `s` after its leading outer attributes (`#[…]`, brackets balanced) and blanks; `None` when an attribute does not
/// close (SEAM-01 0.53, /check-security MED-1b on #614: `#[cfg(all())] Agent` names `Agent`).
fn strip_leading_attrs(s: &str) -> Option<&str> {
    let mut rest = s.trim_start();
    while let Some(after_hash) = rest.strip_prefix('#') {
        let after_hash = after_hash.trim_start();
        if !after_hash.starts_with('[') {
            return None;
        }
        let mut depth = 0usize;
        let mut end = None;
        for (k, c) in after_hash.char_indices() {
            match c {
                '[' => depth += 1,
                ']' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        end = Some(k + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = after_hash.get(end?..)?.trim_start();
    }
    Some(rest)
}

/// `code[open]` is `<`: the top-level comma-separated arguments up to the matching `>` (an `->` is not a closer), and
/// the offset just after it. A trailing comma (`::<\n    Lb,\n    Kind,\n>`, which rustfmt writes when it breaks a long
/// list) adds no empty argument.
///
/// Brackets are tracked (SEAM-01 0.53, /check-security MED-1a on #614): inside `(…)`, `[…]` or a `{…}` const block,
/// `<`, `>`, `,` and `;` belong to the bracket, so `X: Into<[u8; 1]>`, `C<{ 1 }>` and `F: Fn(A, B)` are one argument
/// each and the arguments after them are still read. A `{` opens a const block only where an argument starts (after
/// `<`, `,` or `=`) or inside another bracket; anywhere else it is a body, and so is a `;` or an unmatched closer at
/// bracket depth 0: `None` (not a generic argument list).
fn angle_args(code: &str, open: usize) -> Option<(Vec<String>, usize)> {
    let b = code.as_bytes();
    let mut depth = 0usize;
    let mut start = open + 1;
    let mut args = Vec::new();
    let mut brackets: Vec<u8> = Vec::new();
    for (k, &c) in b.iter().enumerate().skip(open) {
        if !brackets.is_empty() {
            match c {
                b'(' | b'[' | b'{' => brackets.push(c),
                b')' | b']' | b'}' => {
                    let want = match c {
                        b')' => b'(',
                        b']' => b'[',
                        _ => b'{',
                    };
                    if brackets.pop() != Some(want) {
                        return None;
                    }
                }
                _ => {}
            }
            continue;
        }
        match c {
            b'(' | b'[' if depth > 0 => brackets.push(c),
            b'{' if depth > 0
                && matches!(
                    b.get(skip_ws_back(b, k).wrapping_sub(1)),
                    Some(b'<' | b',' | b'=')
                ) =>
            {
                brackets.push(c)
            }
            b'<' => depth += 1,
            b'>' if k > 0 && b[k - 1] == b'-' => {}
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let last = code.get(start..k)?.trim().to_owned();
                    if !(last.is_empty() && !args.is_empty()) {
                        args.push(last);
                    }
                    return Some((args, k + 1));
                }
            }
            b',' if depth == 1 => {
                args.push(code.get(start..k)?.trim().to_owned());
                start = k + 1;
            }
            b';' | b'{' | b'}' => return None,
            // an unmatched closer: not a generic argument list
            b')' | b']' if depth > 0 => return None,
            _ => {}
        }
    }
    None
}

/// The turbofish `::<…>` starting at `code[at..]` (after optional whitespace), as its arguments.
fn turbofish_at(code: &str, at: usize) -> Option<Vec<String>> {
    let b = code.as_bytes();
    let i = skip_ws(b, at);
    if !code.get(i..)?.starts_with("::") {
        return None;
    }
    let j = skip_ws(b, i + 2);
    if b.get(j) != Some(&b'<') {
        return None;
    }
    angle_args(code, j).map(|(a, _)| a)
}

/// The last segment of a plain type path (`nv_stx_kernel::ids::Lb` → `Lb`, also with a leading `::`); `None` for
/// anything else (generic arguments, a reference, a macro metavariable). `_` comes back as `_`.
fn last_segment(t: &str) -> Option<&str> {
    let re = Regex::new(r"^(?:::\s*)?(?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*([A-Za-z_][A-Za-z0-9_]*)$")
        .ok()?;
    re.captures(t.trim())
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
}

/// The identifier that ends just before `end` (after skipping whitespace back), with its start offset.
fn ident_before(code: &str, end: usize) -> Option<(&str, usize)> {
    let b = code.as_bytes();
    let e = skip_ws_back(b, end);
    let mut s = e;
    while s > 0 && is_ident_byte(b[s - 1]) {
        s -= 1;
    }
    if s < e {
        code.get(s..e).map(|id| (id, s))
    } else {
        None
    }
}

/// The span (opening brace, closing brace) of the `{ … }` block opening at `open`. An unbalanced block runs to the end
/// of the text (fail closed).
fn brace_span(b: &[u8], open: usize) -> (usize, usize) {
    let mut depth = 0usize;
    for (k, &ch) in b.iter().enumerate().skip(open) {
        match ch {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return (open, k);
                }
            }
            _ => {}
        }
    }
    (open, b.len())
}

/// The identifier starting at `code[i]`, if one starts there (not inside a longer identifier), with its end offset.
fn word_at(code: &str, i: usize) -> Option<(&str, usize)> {
    let b = code.as_bytes();
    if !b
        .get(i)
        .is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_')
        || (i > 0 && is_ident_byte(b[i - 1]))
    {
        return None;
    }
    let mut e = i;
    while e < b.len() && is_ident_byte(b[e]) {
        e += 1;
    }
    code.get(i..e).map(|w| (w, e))
}

/// The path segments a type expression starts with, read the way the scans read an implementing type or an alias's
/// right-hand side (SEAM-01 0.62, /check-security MED-1 and MED-2 on #614). Removed first, repeatedly: blanks, a
/// leading `::`, `&`, a lifetime, `mut`, `dyn` and redundant parentheses (`((CommitId))` reads as `CommitId`; a
/// parenthesis holding a top-level comma is a tuple, which names no path). A segment is an identifier or a macro
/// metavariable (`$t`, also a bare `$` before a repetition). A qualified path `<T as Tr>::X` or `<T>::X` reads as the
/// segments of `T`, `Tr` and `X` ([`qualified_type_path`]); its value is still unknown to the scans
/// ([`qualified_type`]). `None` when the text starts with no path: a tuple, an array, a pointer, or a
/// `fn`/`unsafe`/`extern`/`impl` type.
fn type_path(t: &str) -> Option<Vec<String>> {
    let s = type_head(t)?;
    if s.starts_with('<') {
        return qualified_type_path(s);
    }
    let b = s.as_bytes();
    let mut i = 0;
    let mut segs = Vec::new();
    loop {
        i = skip_ws(b, i);
        let seg_start = i;
        if b.get(i) == Some(&b'$') {
            i += 1;
        }
        // SEAM-01 INV-WS-40: (0.62, nv-stx7's N1 on 4ccbe9a8) a non-ASCII identifier byte is part of the segment, so
        // `ä::CommitId` reads as the path `ä`, `CommitId` (UTF-8 continuation bytes are all non-ASCII: the cut stays on
        // a character boundary)
        while i < b.len() && (is_ident_byte(b[i]) || !b[i].is_ascii()) {
            i += 1;
        }
        if i == seg_start {
            break;
        }
        segs.push(s.get(seg_start..i).unwrap_or_default().to_owned());
        let j = skip_ws(b, i);
        if s.get(j..).is_some_and(|r| r.starts_with("::")) {
            i = j + 2;
        } else {
            break;
        }
    }
    match segs.first().map(String::as_str) {
        None | Some("fn" | "unsafe" | "extern" | "impl") => None,
        _ => Some(segs),
    }
}

/// Whether the type expression `t` is a qualified path (`<T as Tr>::X`, `<T>::X`, also behind `&`, a lifetime, `mut`
/// or parentheses): its value comes from an associated type, which the scans cannot read, so an impl for it or an
/// alias of it names a type the scans cannot see, like a pasted one (SEAM-01 0.62, /check-security MED-D and MED-E on
/// ac050f6f: `type Q = <CommitId as Me>::It;` in a method body, `impl Tr for <Wrap<CommitId> as Id>::It`).
fn qualified_type(t: &str) -> bool {
    type_head(t).is_some_and(|s| s.starts_with('<'))
}

/// `t` with blanks, a leading `::`, `&`, lifetimes, `mut`, `dyn` and redundant parentheses removed, repeatedly; `None`
/// for a tuple (a parenthesis holding a top-level comma).
fn type_head(t: &str) -> Option<&str> {
    let mut s = t.trim_start();
    loop {
        let before = s.len();
        if let Some(r) = s.strip_prefix("::") {
            s = r;
        } else if let Some(r) = s.strip_prefix('&') {
            s = r;
        } else if let Some(r) = s.strip_prefix('\'') {
            // a lifetime: `'a`, `'static`, `'_`
            s = r.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        } else if let Some((w, e)) = word_at(s, 0)
            && matches!(w, "mut" | "dyn")
        {
            s = s.get(e..).unwrap_or_default();
        } else if s.starts_with('(') {
            // `delimited_end` is the closer's own offset (the end of the text when unbalanced)
            let close = delimited_end(s.as_bytes(), 0);
            let inner = s.get(1..close).unwrap_or_default();
            if top_level_comma(inner) {
                return None;
            }
            s = inner;
        }
        s = s.trim_start();
        if s.len() == before {
            break;
        }
    }
    Some(s)
}

/// Whether the `for` ending at `e` opens a higher-ranked binder: `for<'a, …>` or `for<>`, the `<` followed by a
/// lifetime or the closing `>`. Any other `<` starts a qualified-path type (`for <X as Tr>::It`).
fn hrtb_after(b: &[u8], e: usize) -> bool {
    let k = skip_ws(b, e);
    b.get(k) == Some(&b'<') && matches!(b.get(skip_ws(b, k + 1)), Some(b'\'' | b'>'))
}

/// The segments of a qualified path `<T as Tr>::Rest` or `<T>::Rest`: those of `T`, then of `Tr`, then of `Rest`, so
/// that any-segment matching ([`ImplItem::names`], [`aliases_name`]) sees the type the path names through its
/// qualifier (SEAM-01 0.62, /check-security MED-C on 50c46ee5: `impl Tr for <super::CommitId as Id>::It`). `None` when
/// the qualifier does not close, `T` is not a path, or no `::` segment follows (fail closed: no path).
fn qualified_type_path(s: &str) -> Option<Vec<String>> {
    let b = s.as_bytes();
    let (mut depth, mut close) = (0usize, None);
    for (k, &c) in b.iter().enumerate() {
        match c {
            b'<' => depth += 1,
            b'>' if k > 0 && b[k - 1] == b'-' => {}
            b'>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(k);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let inner = s.get(1..close)?;
    // the top-level ` as ` splits the self type from the trait
    let ib = inner.as_bytes();
    let (mut d, mut split) = (0usize, None);
    let mut k = 0;
    while k < ib.len() {
        match ib[k] {
            b'<' | b'(' | b'[' => d += 1,
            b'>' if k > 0 && ib[k - 1] == b'-' => {}
            b'>' | b')' | b']' => d = d.saturating_sub(1),
            _ if d == 0 => {
                if let Some((w, e)) = word_at(inner, k) {
                    if w == "as" {
                        split = Some((k, e));
                        break;
                    }
                    k = e;
                    continue;
                }
            }
            _ => {}
        }
        k += 1;
    }
    let mut segs = match split {
        Some((a, e)) => {
            let mut v = type_path(inner.get(..a)?)?;
            v.extend(type_path(inner.get(e..)?).unwrap_or_default());
            v
        }
        None => type_path(inner)?,
    };
    let rest = s.get(close + 1..)?.trim_start().strip_prefix("::")?;
    segs.extend(type_path(rest)?);
    Some(segs)
}

/// Whether `s` has a `,` outside every bracket it opens.
fn top_level_comma(s: &str) -> bool {
    let mut depth = 0usize;
    for (k, c) in s.bytes().enumerate() {
        match c {
            b'(' | b'[' | b'{' | b'<' => depth += 1,
            b'>' if k > 0 && s.as_bytes()[k - 1] == b'-' => {}
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// One `impl … for T { … }` item, its header read with its brackets (SEAM-01 0.62, /check-security MED-1a on #614).
#[derive(Debug)]
struct ImplItem {
    /// The offset of `impl`.
    start: usize,
    /// The implementing type's path ([`type_path`]); `None` when it starts with no path (`for *const T`).
    for_type: Option<Vec<String>>,
    /// The implementing type is a qualified path ([`qualified_type`]), whose value the scans cannot read; also set when
    /// the header is ambiguous (more than one header-level `for`, or a `for` after `$` or a non-ASCII byte).
    qualified: bool,
    /// When the header is ambiguous, the path after every header-level `for` but the last (each read up to the next
    /// one), so a type named by any candidate counts ([`ImplItem::names`]; nv-stx7's R1 on 7fde162f).
    other_types: Vec<Vec<String>>,
    /// The body's (opening brace, closing brace); an unbalanced body runs to the end of the text (fail closed).
    body: (usize, usize),
}

impl ImplItem {
    /// The implementing type names `name` as any segment of its path (`for CommitId`, `for id::CommitId<K>`).
    fn names(&self, name: &str) -> bool {
        self.for_type
            .as_ref()
            .into_iter()
            .chain(self.other_types.iter())
            .any(|p| p.iter().any(|s| s == name))
    }
    /// A macro invocation chooses the implementing type: a segment of its path is a metavariable (`for $t`,
    /// `for path::$t`, `for $t::Assoc`, `for $crate::X`), so `Self::` inside names a type the scans cannot see. A
    /// qualified-path implementing type (`for <Wrap<CommitId> as Id>::It`, 0.62 MED-E) is read the same way: its value
    /// is an associated type the scans cannot read.
    fn pasted(&self) -> bool {
        self.qualified
            || self
                .for_type
                .as_ref()
                .is_some_and(|p| p.iter().any(|s| s.starts_with('$')))
    }
}

/// Every `impl … for T { … }` of `code`, read with the bracket discipline of [`angle_args`] (SEAM-01 0.62, MED-1a): a
/// `;` or `{` inside `(…)`, `[…]`, `<…>` or a const block belongs to the bracket, so `impl Tr<[u8; 2]> for CommitId`,
/// `impl Tr<{ 1 }> for CommitId` and `where [(); 1]: Sized` are read. At bracket and angle depth 0, a `for` that opens
/// no binder (an HRTB `for<'a>` or `for<>` is skipped, [`hrtb_after`]; `for <X as Tr>::It` is a qualified-path type)
/// starts the implementing type, which runs to the body (a `where` clause included; there is no `where` stop since
/// the XO's ruling (A) on d355c151, and more than one such `for` makes the header ambiguous). A `;` or an unmatched closer at depth 0 means the `impl` was not an item (`x: impl Fn(u8) -> u8` in a
/// parameter list, `-> impl Iterator<Item = u8>;`), and an `impl` with no header-level `for` (an inherent impl, a
/// return-position `impl Trait { … }`) is not one either.
fn impl_items(code: &str) -> Vec<ImplItem> {
    let b = code.as_bytes();
    let Ok(kw) = Regex::new(r"\bimpl\b") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in kw.find_iter(code) {
        let mut angle = 0usize;
        let mut brackets: Vec<u8> = Vec::new();
        let mut for_end: Option<usize> = None;
        // every header-level `for` as (start, end) (nv-stx7's R1 on 7fde162f)
        let mut fors: Vec<(usize, usize)> = Vec::new();
        let mut k = m.end();
        // (where the header stops, whether a body `{` stopped it)
        let (stop, has_body) = loop {
            let Some(&c) = b.get(k) else {
                break (k, false);
            };
            if !brackets.is_empty() {
                match c {
                    b'(' | b'[' | b'{' => brackets.push(c),
                    b')' | b']' | b'}' => {
                        let want = match c {
                            b')' => b'(',
                            b']' => b'[',
                            _ => b'{',
                        };
                        if brackets.pop() != Some(want) {
                            break (k, false);
                        }
                    }
                    _ => {}
                }
                k += 1;
                continue;
            }
            match c {
                b'(' | b'[' => brackets.push(c),
                b'{' if angle > 0 => brackets.push(c),
                b'{' => break (k, true),
                b'<' => angle += 1,
                b'>' if k > 0 && b[k - 1] == b'-' => {}
                b'>' => angle = angle.saturating_sub(1),
                b';' | b')' | b']' | b'}' => break (k, false),
                _ if angle == 0 => {
                    if let Some((w, e)) = word_at(code, k) {
                        // SEAM-01 INV-WS-40: (0.62, XO ruling (A) on d355c151) the header has no `where` stop. Every
                        // depth-0 `for` up to the body is recorded, so a `where` clause that holds one, or a raw
                        // `r#for`/`r#where` that [`scan_code`] reads as a keyword (`impl r#for::r#where for CommitId`),
                        // makes the header ambiguous (below): fail closed. An HRTB `for<'a>` (or `for<>`) is no
                        // header-level `for`; `for <X as Tr>::It` is (/check-security MED-C on 50c46ee5: a
                        // qualified-path implementing type)
                        if w == "for" && !hrtb_after(b, e) {
                            fors.push((k, e));
                            for_end = Some(e)
                        }
                        k = e;
                        continue;
                    }
                }
                _ => {}
            }
            k += 1;
        };
        // no header-level `for`: an inherent impl, or `impl` in a parameter, return or bound position
        let Some(fe) = for_end else {
            continue;
        };
        // the implementing type and any `where` clause, up to the body; [`type_path`] reads only the leading path, and a
        // non-ASCII byte in the clause only makes `qualified` true (fail closed)
        let ty = code.get(fe..stop).unwrap_or_default();
        // SEAM-01 INV-WS-40: (0.62, nv-stx7's R1 on 7fde162f) a header with more than one header-level `for`, or one after
        // `$` or a non-ASCII byte, is ambiguous: `impl Tr for CommitId where ::std::primitive::u8: r#for` (the `r#` blanked
        // by [`scan_code`]), `äfor`, `$for`. The word readers cannot tell an identifier `for` from the keyword (N2), so
        // every candidate's path is kept for [`ImplItem::names`] and the type is also read as unseen, fail closed
        let ambiguous = fors.len() > 1
            || fors
                .iter()
                .any(|&(s, _)| s > 0 && (b[s - 1] == b'$' || !b[s - 1].is_ascii()));
        let other_types: Vec<Vec<String>> = if ambiguous {
            fors.windows(2)
                .filter_map(|w| code.get(w[0].1..w[1].0).and_then(type_path))
                .collect()
        } else {
            Vec::new()
        };
        out.push(ImplItem {
            start: m.start(),
            for_type: type_path(ty),
            // SEAM-01 INV-WS-40: (0.62, nv-stx7's N1 on 4ccbe9a8) [`type_path`] reads a non-ASCII segment, but the
            // other word readers are ASCII-only (N2), so a non-ASCII implementing type (`impl Tr for ä::CommitId`) is
            // also read like a qualified one, unseen: `Self::generate` inside is refused, fail closed
            qualified: qualified_type(ty) || !ty.is_ascii() || ambiguous,
            other_types,
            // a header with no literal body (`impl Tr for Ty $body` in a macro) still names its type, with an empty span
            body: if has_body {
                brace_span(b, stop)
            } else {
                (stop, stop)
            },
        });
    }
    out
}

/// The spans of every `impl … for $t { … }` ([`ImplItem::pasted`]): a trait implemented for a type a macro invocation
/// chooses, so `Self::` inside names a type the scans cannot see (`impl Tr for $t { … Self::generate(e) … }` with `$t`
/// = `CommitId`; SEAM-01 0.53, /check-security MED-1). An inherent `impl $t { … }` is not one: rustc accepts an
/// inherent impl only for a type of the defining crate, never for a DM registry type.
fn pasted_impl_spans(code: &str) -> Vec<(usize, usize)> {
    impl_items(code)
        .into_iter()
        .filter(ImplItem::pasted)
        .map(|i| i.body)
        .collect()
}

/// The byte spans (opening brace, closing brace) of every `impl … for T { … }` whose `T` reaches `TypedId::generate`
/// (`TypedId` or a registry name as any segment of its path, also behind `&` or parentheses; SEAM-01 0.62), or is
/// chosen by a macro ([`pasted_impl_spans`]): inside, `Self::generate` names that function without naming the type.
fn generate_impl_spans(code: &str, kinds: &KindNames) -> Vec<(usize, usize)> {
    impl_items(code)
        .into_iter()
        .filter(|i| {
            i.pasted()
                || i.for_type
                    .as_ref()
                    .is_some_and(|p| p.iter().any(|s| kinds.reaches_generate(s)))
        })
        .map(|i| i.body)
        .collect()
}

/// One `type X … = …;` item (a free alias, or an associated type with a value), read with its brackets (SEAM-01 0.62,
/// /check-security MED-2 on #614): its generics (`type Q<T: Into<u8>>`) and a leading `where` clause are skipped, the
/// right-hand side starts at the first `=` outside every bracket (the `=` of `Iterator<Item = u8>` is inside one) and
/// runs to the `;` outside every bracket. A `;` before any such `=` is a declaration (`type Key;`, `type Key: Tr;`),
/// not an alias.
#[derive(Debug)]
struct TypeAlias {
    /// The offset of `type`.
    start: usize,
    /// The offset just after the alias's name (SEAM-01 0.62, plan §8): [`aliases_name`] reads from here.
    after_name: usize,
    /// The alias's name.
    name: String,
    /// The right-hand side's path ([`type_path`]): `None` when the scan cannot read one (a tuple, a `fn(…)` type, an
    /// array), or when the item does not close. A qualified path reads through its qualifier, and `X::generate` on it is
    /// refused all the same ([`qualified_type`]).
    path: Option<Vec<String>>,
    /// The right-hand side's byte span (just after the `=`, the closing `;`); an item that does not close runs to the
    /// end of the text (fail closed).
    rhs: (usize, usize),
    /// The right-hand side as read: from just after the `=` to where the walk stopped (the closing `;`, the closer of
    /// the enclosing macro body or bracket, or the end of the text). [`aliases_name`] reads an unreadable right-hand side
    /// here, so an unclosed alias does not reach the code after it (SEAM-01 0.62, plan §8).
    rhs_read: (usize, usize),
}

/// An identifier as rustc lexes it, for the readers that must not lose a binding (SEAM-01 0.62, /check-security MED-1
/// on 543cdfe1): ASCII letters, digits and `_`, and any non-ASCII character (wider than XID, fail closed).
const IDENT: &str = r"[A-Za-z_\x{80}-\x{10FFFF}][A-Za-z0-9_\x{80}-\x{10FFFF}]*";

/// Every [`TypeAlias`] of `code`. SEAM-01 0.62 (plan §8, U2): the name may be a macro metavariable (`type $n`) or a
/// token-pasted name (`type [<X>]`); such an alias is read like any other, so its right-hand side is checked. A name may
/// start with or hold a non-ASCII character (`type Ä = …;`, /check-security MED-1 on 543cdfe1): rustc accepts such
/// identifiers and the workspace does not lint them.
fn type_aliases(code: &str) -> Vec<TypeAlias> {
    let b = code.as_bytes();
    let Ok(kw) = Regex::new(&format!(r"\btype\s+(\$\s*{IDENT}|\[<[^\]]*>\]|{IDENT})")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    'items: for c in kw.captures_iter(code) {
        let (Some(all), Some(name)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let mut angle = 0usize;
        let mut brackets: Vec<u8> = Vec::new();
        let mut rhs_start: Option<usize> = None;
        let mut k = all.end();
        let rhs_end = loop {
            let Some(&ch) = b.get(k) else {
                break None;
            };
            if !brackets.is_empty() {
                match ch {
                    b'(' | b'[' | b'{' => brackets.push(ch),
                    b')' | b']' | b'}' => {
                        let want = match ch {
                            b')' => b'(',
                            b']' => b'[',
                            _ => b'{',
                        };
                        if brackets.pop() != Some(want) {
                            break None;
                        }
                    }
                    _ => {}
                }
                k += 1;
                continue;
            }
            match ch {
                b'(' | b'[' => brackets.push(ch),
                b'{' if angle > 0 => brackets.push(ch),
                b'<' => angle += 1,
                b'>' if k > 0 && b[k - 1] == b'-' => {}
                b'>' => angle = angle.saturating_sub(1),
                b'=' if angle == 0 && rhs_start.is_none() => rhs_start = Some(k + 1),
                b';' if angle == 0 => {
                    if rhs_start.is_none() {
                        // a declaration without a value
                        continue 'items;
                    }
                    break Some(k);
                }
                b'{' | b')' | b']' | b'}' => {
                    if rhs_start.is_none() {
                        // not an item (`type` in some other position)
                        continue 'items;
                    }
                    break None;
                }
                _ => {}
            }
            k += 1;
        };
        let Some(rs) = rhs_start else {
            continue;
        };
        out.push(TypeAlias {
            start: all.start(),
            after_name: all.end(),
            name: name.as_str().to_owned(),
            path: rhs_end.and_then(|re| code.get(rs..re)).and_then(type_path),
            rhs: (rs, rhs_end.unwrap_or(b.len())),
            // the walk stopped at `k`: the `;`, the unmatched closer, or the end of the text
            rhs_read: (rs, k.min(b.len())),
        });
    }
    out
}

/// Whether some alias of `code` may give `name` another name ([`type_aliases`]; SEAM-01 0.62, plan §8, nv-stx5's
/// CHANGES REQUESTED on #644). Fail closed: an alias counts when `name` occurs as a word anywhere in its item after the
/// alias's own name (its generics, bounds and right-hand side, to where the walk stopped), never only when the scan
/// reads its target as a path ending in `name`. The alias's own name is not read here: a `type Storage = …;` of
/// another type opens nothing, and a name that shadows a marker is [`shadow_declaration_sites`]'s to refuse:
/// - a path with `name` as a segment: `type X = Name;`, `type X = (Name);`, `type X<'a> = &'a Name;`;
/// - a right-hand side that is no path or never closes (U1): `item! { type X = path::Name }`, `item!(type X =
///   path::Name);`, `type X = [Name; 1];`;
/// - `name` in the header or behind a qualifier (U1): a generic default (`type X<T = Name> = T;`), an associated type's
///   qualified value (`type O = <Option<Name> as IntoIterator>::Item;`);
/// - a token-pasted piece (`[<…>]`, U3) anywhere in the item: the name need never appear whole, so every name counts.
///
/// A name a macro supplies is judged where it is written: a sealed name among a macro's arguments
/// ([`token_paste_sites`]) or inside a `macro_rules!` body ([`macro_body_sealed_names`]) is refused on its own.
fn aliases_name(code: &str, name: &str) -> bool {
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(name))).ok();
    type_aliases(code).iter().any(|a| {
        // fail closed (/check-security LOW-1 on 543cdfe1): a span the reader cannot cut is a rename
        let Some(item) = code.get(a.after_name..a.rhs_read.1) else {
            return true;
        };
        item.contains("[<")
            || a.path.as_ref().is_some_and(|p| p.iter().any(|s| s == name))
            // fail closed: a name the regex cannot take counts as mentioned
            || word.as_ref().is_none_or(|re| re.is_match(item))
    })
}

/// One macro repetition `$( … ) sep? op` in scanned code (SEAM-01 0.53, MED-1).
struct Repetition {
    /// The offset of its `$`.
    start: usize,
    /// The offset just after its operator (`*`, `+` or `?`).
    end: usize,
    /// Its separator is `::`, so its expansion is a path of segments the invocation supplies (`$($p)::*`).
    path_sep: bool,
    /// It holds a fragment specifier (`$p:ident`), so it is a matcher: its expansion is never emitted.
    matcher: bool,
}

/// Every macro repetition of `code`. An unbalanced `$(` runs to the end of the text and counts as joined by `::`
/// (fail closed).
fn repetitions(code: &str) -> Vec<Repetition> {
    let b = code.as_bytes();
    let frag = Regex::new(
        r"\$\s*[A-Za-z_][A-Za-z0-9_]*\s*:\s*(?:block|expr_2021|expr|ident|item|lifetime|literal|meta|pat_param|pat|path|stmt|tt|ty|vis)\b",
    )
    .ok();
    let is_op = |c: u8| matches!(c, b'*' | b'+' | b'?');
    let mut out = Vec::new();
    for (i, _) in code.match_indices('$') {
        let open = skip_ws(b, i + 1);
        if b.get(open) != Some(&b'(') {
            continue;
        }
        let mut depth = 0usize;
        let mut close = None;
        for (k, &c) in b.iter().enumerate().skip(open) {
            match c {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else {
            out.push(Repetition {
                start: i,
                end: b.len(),
                path_sep: true,
                matcher: false,
            });
            continue;
        };
        let matcher = frag
            .as_ref()
            .is_some_and(|re| re.is_match(code.get(open..close).unwrap_or_default()));
        // the separator: `::`, a run of punctuation (`,`, `;`, `=>`) or an identifier; then the operator
        let mut j = skip_ws(b, close + 1);
        let mut path_sep = false;
        if code.get(j..).is_some_and(|t| t.starts_with("::")) {
            path_sep = true;
            j = skip_ws(b, j + 2);
        } else if b.get(j).is_some_and(|&c| !is_op(c)) {
            let s = j;
            while j < b.len()
                && !is_op(b[j])
                && (b[j].is_ascii_punctuation() || is_ident_byte(b[j]))
                && !matches!(b[j], b'(' | b'[' | b'{' | b')' | b']' | b'}' | b'$')
            {
                j += 1;
            }
            if j == s {
                continue;
            }
            j = skip_ws(b, j);
        }
        if b.get(j).is_some_and(|&c| is_op(c)) {
            out.push(Repetition {
                start: i,
                end: j + 1,
                path_sep,
                matcher,
            });
        }
    }
    out
}

/// Whether the identifier starting at `s` is a macro metavariable (`$x`, also `$ x`).
fn is_metavar_start(b: &[u8], s: usize) -> bool {
    let sb = skip_ws_back(b, s);
    sb > 0 && b[sb - 1] == b'$'
}

/// Whether the path segment starting at `s` follows a type rather than a module: `<X as Tr>::S`, `Foo::<K>::S`,
/// `T::S`, `Self::S` (the segment before `::` ends with `>` or is a capitalised identifier), so `S` names an associated
/// type, whose value the scans cannot read where the path is used (/check-your-work, 1ed504ac). A module segment
/// (`pki::RunPki`, `crate::x`) is snake_case.
fn associated_type_segment(code: &str, s: usize) -> bool {
    let b = code.as_bytes();
    let e = skip_ws_back(b, s);
    if e < 2 || &b[e - 2..e] != b"::" {
        return false;
    }
    let p = skip_ws_back(b, e - 2);
    if p > 0 && b[p - 1] == b'>' {
        return true;
    }
    ident_before(code, e - 2)
        .is_some_and(|(id, _)| id.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// What a macro pasted just before offset `at` (after skipping whitespace back): a metavariable other than `$crate`,
/// or a repetition ending there; `None` for a literal token.
fn pasted_before(code: &str, at: usize, reps: &[Repetition]) -> Option<&'static str> {
    let b = code.as_bytes();
    let e = skip_ws_back(b, at);
    if e > 0 && matches!(b[e - 1], b'*' | b'+' | b'?') && reps.iter().any(|r| r.end == e) {
        return Some("a macro repetition");
    }
    match ident_before(code, at) {
        Some((id, s)) if id != "crate" && is_metavar_start(b, s) => Some("a macro metavariable"),
        _ => None,
    }
}

/// The offset of the `<` matching the `>` at `gt`, scanning back; `None` when a `;`, `{` or `}` comes first.
fn matching_lt(b: &[u8], gt: usize) -> Option<usize> {
    let mut depth = 0usize;
    for k in (0..=gt).rev() {
        match b[k] {
            b'>' if k > 0 && b[k - 1] == b'-' => {}
            b'>' => depth += 1,
            b'<' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(k);
                }
            }
            b';' | b'{' | b'}' => return None,
            _ => {}
        }
    }
    None
}

/// The standard-library macros whose arguments rustc parses as expressions, patterns or format arguments, so their
/// tokens reach the compiler in the order the scans read them (SEAM-01 0.53, MED-1). Any other macro may rearrange
/// its arguments (a `tt` matcher), so `generate` or `mint` among them is refused ([`token_paste_sites`]).
const STD_EXPR_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "matches",
    "vec",
    "format",
    "format_args",
    "print",
    "println",
    "eprint",
    "eprintln",
    "write",
    "writeln",
    "panic",
    "dbg",
    "todo",
    "unimplemented",
    "unreachable",
];

/// The function names the seal scans guard (SEAM-01 0.53, MED-1): `TypedId::generate` and `ids::mint` (CT-WS-65) and
/// the constructors of [`KERNEL_ONLY_CONSTRUCTORS`] (CT-DM-12) and [`DEV_ONLY_CONSTRUCTORS`] (each row's third
/// column since 0.49: `for_test`, `BedCa`'s `new`; since 0.58 `PlatformProber::bed_probe_root`);
/// `ct_ws_65_token_pasted_paths_cover_the_constructor_seals` fails when a row names a constructor missing here.
const SEALED_FNS: &[&str] = &[
    "generate",
    "mint",
    "with_resolved",
    "new",
    "for_test",
    "bed_probe_root",
    // B3: CapabilityBinding's unresolved-read constructor
    "new_unresolved_read",
];

/// The modules whose path segment, followed by a pasted one, can reach a sealed entry point: the kernel's `ids`
/// (`ids::mint`). The buffer broker's `mint`, `verify` and `TypedBuf` left this list in SEAM-01 0.69: their entry
/// points take a `&BufferSeal` that only the two holder crates can obtain, which rustc enforces (CT-WS-66).
const SEALED_QUALIFIERS: &[&str] = &["ids"];

/// The sealed types of [`KERNEL_ONLY_CONSTRUCTORS`] and [`DEV_ONLY_CONSTRUCTORS`].
fn sealed_type_names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = KERNEL_ONLY_CONSTRUCTORS
        .iter()
        .map(|(t, _)| *t)
        .chain(DEV_ONLY_CONSTRUCTORS.iter().map(|(_, t, _)| *t))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Rust keywords that can stand before `!(` without naming a macro (`if !(x)`, `return !(y)`).
const KEYWORDS_BEFORE_BANG: &[&str] = &[
    "as", "box", "break", "else", "if", "in", "let", "match", "move", "mut", "ref", "return",
    "while", "yield",
];

/// SEAM-01 0.53 (/check-security MED-1): the token-pasted paths and macro arguments of `code` (already [`scan_code`]
/// text) that could spell a sealed function out of the seal scans' sight, each with its offset and what it is. The
/// seals are `TypedId::generate` and `nv-stx-kernel::ids::mint` (CT-WS-65), the kernel-only constructors (CT-DM-12)
/// and the `[mint.dev-only]` constructors (INV-WS-40); one rule serves all of them, since they share [`scan_code`].
/// A path segment a macro supplies is invisible to a name scan, so these are refused, whatever names they hold:
/// - a repetition joined by `::` (`$($p)::*`, MED-1 P3), unless it is a matcher (it holds `$p:frag`);
/// - a pasted last segment (`::$f`, `::$(…)*`) after a pasted qualifier (`$a::$b`, MED-1 P2);
///
/// and these, because of the names around them:
/// - a pasted last segment after `Self` in a trait impl for `TypedId`, a registry type or a metavariable, after a
///   [`SEALED_QUALIFIERS`] name (`ids::$f`; #599 review B2), after a turbofish on a metavariable
///   (`$t::<K>::$f`), or after a qualified path holding a metavariable, `TypedId` or a registry name
///   (`<CommitId>::$f`); an unbalanced `>::$f` too;
/// - a metavariable or repetition right before a [`SEALED_FNS`] name (`$s generate`, `$s new`: `$s` can be `::`), or
///   right after a sealed type, `TypedId`, a registry name or a [`SEALED_QUALIFIERS`] name (`ResolvedVersion $s $f`);
/// - a [`SEALED_FNS`] name other than `new`, or a sealed type name, among the arguments of a macro invocation other
///   than a bare or `std::`/`core::`/`alloc::` [`STD_EXPR_MACROS`] one (`p2!(CommitId, generate, e)`,
///   `p3!(nv_stx_kernel ids mint; e)`): a `tt` matcher can rearrange them into a path the scan never reads;
/// - a `macro_rules!` or a `use … as` that takes a [`STD_EXPR_MACROS`] name, which would shadow the std macro.
///
/// Not refused, because the expansion names another item: `$x::` before a literal last segment (`$t::default()`; a
/// literal sealed name there is judged by its own scan, `$t::generate`, `$m::mint`, `$t::new`), a literal qualifier
/// other than `Self` before a pasted last segment (`EventClass::$v`), and `$crate::`. `new` is allowed among macro
/// arguments (`json!`, `thread_local!` take `Foo::new()` in the real tree): a reordered `Ty :: new` needs the sealed
/// type among the arguments or right before a pasted token, and both are refused. The qualifier of a literal
/// `::generate` or `::mint` is judged by [`generate_routes`] and [`ids_mint_sites`]; `CommitId::$f`, `ids::$f` and
/// `Ty::$c` there and in [`sealed_ctor_sites`].
fn token_paste_sites(code: &str, kinds: &KindNames) -> Vec<(usize, String)> {
    let b = code.as_bytes();
    let reps = repetitions(code);
    let impls = generate_impl_spans(code, kinds);
    let mut out = Vec::new();
    for r in reps.iter().filter(|r| r.path_sep && !r.matcher) {
        out.push((
            r.start,
            "pastes a path from a macro repetition joined by `::` (`$(…)::*`): the invocation supplies every segment"
                .to_owned(),
        ));
    }
    // a pasted last segment and its qualifier
    if let (Ok(re), Ok(word)) = (
        Regex::new(r"::\s*\$"),
        Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*\b"),
    ) {
        for m in re.find_iter(code) {
            let dollar = m.end() - 1;
            let seg_end = match reps.iter().find(|r| r.start == dollar) {
                Some(r) => r.end,
                None => {
                    let mut k = skip_ws(b, dollar + 1);
                    while k < b.len() && is_ident_byte(b[k]) {
                        k += 1;
                    }
                    k
                }
            };
            // a later `::segment` makes this a middle segment (its path's last segment is judged where it stands); a
            // turbofish `::<…>` still belongs to this one
            let mut k = skip_ws(b, seg_end);
            if code.get(k..).is_some_and(|t| t.starts_with("::")) {
                let j = skip_ws(b, k + 2);
                if b.get(j) != Some(&b'<') {
                    continue;
                }
                k = angle_args(code, j).map_or(j, |(_, after)| skip_ws(b, after));
                if code.get(k..).is_some_and(|t| t.starts_with("::")) {
                    continue;
                }
            }
            let q = m.start();
            let qe = skip_ws_back(b, q);
            let what = if let Some(p) = pasted_before(code, q, &reps) {
                Some(format!(
                    "pastes a path's last segment after {p} (`$a::$b`): both halves come from the invocation"
                ))
            } else if ident_before(code, q).is_some_and(|(id, _)| id == "Self")
                && impls.iter().any(|&(o, e)| o < q && q < e)
            {
                Some(
                    "pastes the function name after `Self` (`Self::$f`) in an impl for TypedId, a DM registry type \
                     or a macro metavariable"
                        .to_owned(),
                )
            } else if let Some((id, _)) =
                ident_before(code, q).filter(|(id, _)| SEALED_QUALIFIERS.contains(id))
            {
                // `ids::$f` is also refused by `ids_mint_sites`
                Some(format!(
                    "pastes the function name after `{id}` (`{id}::$f`), which can name a sealed entry point"
                ))
            } else if qe > 0 && b[qe - 1] == b'>' {
                match matching_lt(b, qe - 1) {
                    None => Some("pastes the function name after an unbalanced `>::`".to_owned()),
                    Some(lt) => {
                        let before = skip_ws_back(b, lt);
                        if before >= 2 && &b[before - 2..before] == b"::" {
                            ident_before(code, before - 2)
                                .filter(|&(id, s)| id != "crate" && is_metavar_start(b, s))
                                .map(|_| {
                                    "pastes the function name after a turbofish on a macro metavariable \
                                     (`$t::<K>::$f`)"
                                        .to_owned()
                                })
                        } else {
                            let inner = code.get(lt + 1..qe - 1).unwrap_or_default();
                            let reaches = inner.contains('$')
                                || word
                                    .find_iter(inner)
                                    .any(|x| kinds.reaches_generate(x.as_str()));
                            reaches.then(|| {
                                "pastes the function name after a qualified path `<…>::$f` holding TypedId, a DM \
                                 registry name or a macro metavariable"
                                    .to_owned()
                            })
                        }
                    }
                }
            } else {
                None
            };
            if let Some(w) = what {
                out.push((q, w));
            }
        }
    }
    // a metavariable or repetition right before a sealed function name (`$s generate`, `$s new`, with `$s` = `::`)
    if let Ok(re) = Regex::new(&format!(r"\b(?:{})\b", SEALED_FNS.join("|"))) {
        for m in re.find_iter(code) {
            if let Some(p) = pasted_before(code, m.start(), &reps) {
                out.push((
                    m.start(),
                    format!(
                        "pastes {p} right before `{}`: it can supply the `::` and the qualifier",
                        m.as_str()
                    ),
                ));
            }
        }
    }
    // a metavariable or repetition right after a sealed type, `TypedId`, a registry name or `ids`
    // (`ResolvedVersion $s $f`, with `$s` = `::`): the rest of the path comes from the invocation
    let sealed = sealed_type_names();
    if let Ok(re) = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\$") {
        for c in re.captures_iter(code) {
            let Some(n) = c.get(1) else {
                continue;
            };
            let id = n.as_str();
            if is_metavar_start(b, n.start()) {
                continue;
            }
            if SEALED_QUALIFIERS.contains(&id) || sealed.contains(&id) || kinds.reaches_generate(id)
            {
                out.push((
                    n.start(),
                    format!("pastes a macro token right after `{id}`: it can supply the `::` and the function name"),
                ));
            }
        }
    }
    // a sealed function or type name among a macro's arguments, and a shadowed std macro
    let in_args = SEALED_FNS
        .iter()
        .filter(|f| **f != "new")
        .copied()
        .chain(sealed.iter().copied())
        .collect::<Vec<_>>()
        .join("|");
    // SEAM-01 INV-WS-40: (0.62, /check-security MED-1 on 543cdfe1) a macro named with a non-ASCII identifier is read too
    if let (Ok(inv), Ok(word)) = (
        Regex::new(&format!(r"\b({IDENT})\s*!\s*[(\[{{]")),
        Regex::new(&format!(r"\b(?:{in_args})\b")),
    ) {
        for c in inv.captures_iter(code) {
            let (Some(all), Some(n)) = (c.get(0), c.get(1)) else {
                continue;
            };
            let name = n.as_str();
            if KEYWORDS_BEFORE_BANG.contains(&name) || name == "macro_rules" {
                continue;
            }
            // `std::assert!` keeps the std macro; any other path (or a metavariable, `$m!`) may name another one
            let q = skip_ws_back(b, n.start());
            let qualifier = if q >= 2 && &b[q - 2..q] == b"::" {
                Some(ident_before(code, q - 2).map_or("", |(id, _)| id))
            } else if q > 0 && b[q - 1] == b'$' {
                Some("$")
            } else {
                None
            };
            let std = STD_EXPR_MACROS.contains(&name)
                && qualifier.is_none_or(|q| matches!(q, "std" | "core" | "alloc"));
            if std {
                continue;
            }
            let open = all.end() - 1;
            let close = delimited_end(b, open);
            let args = code.get(open..close).unwrap_or_default();
            for w in word.find_iter(args) {
                out.push((
                    open + w.start(),
                    format!(
                        "passes `{}` into the macro `{name}!`, whose matcher can rearrange it into a path the scan \
                         never reads; write the call outside the macro",
                        w.as_str()
                    ),
                ));
            }
        }
    }
    let names = STD_EXPR_MACROS.join("|");
    if let (Ok(def), Ok(ren)) = (
        Regex::new(&format!(r"\bmacro_rules\s*!\s*({names})\b")),
        Regex::new(&format!(r"\bas\s+({names})\b")),
    ) {
        for m in def.find_iter(code).chain(ren.find_iter(code)) {
            out.push((
                m.start(),
                format!(
                    "takes a std macro's name (`{}`), so its arguments would no longer reach the compiler as written",
                    m.as_str()
                ),
            ));
        }
    }
    // a pasted token in a `use` declaration (`use nv_stx_kernel::$k as zz;`, `use nv_stx_kernel::$k::*;` with
    // `g!(ids)`): the imported item or its alias comes from the invocation, so a later `zz::mint`, bare `mint` or
    // `Q::generate` names an item the scans cannot see (/check-your-work, 1ed504ac); `$crate` is a literal path
    let not_crate = |at: usize| {
        let n = skip_ws(b, at + 1);
        !(code.get(n..).is_some_and(|t| t.starts_with("crate"))
            && !b.get(n + 5).is_some_and(|&c| is_ident_byte(c)))
    };
    if let Ok(re) = Regex::new(r"\buse\b[^;]*;") {
        for u in re.find_iter(code) {
            if let Some(k) = u
                .as_str()
                .match_indices('$')
                .map(|(k, _)| u.start() + k)
                .find(|&k| not_crate(k))
            {
                out.push((
                    k,
                    "pastes a macro token into a `use` declaration: the imported item or its alias comes from the \
                     invocation, so a call through it names an item the scans cannot see"
                        .to_owned(),
                ));
            }
        }
    }
    // a free type alias (outside an `impl` or `trait` block) of a pasted type (`type Q<K> = $t<K>;`) or of a qualified
    // path (`type Z = <X as Tr>::Key;`): `Q::generate`, `Z::generate` would name TypedId unseen (/check-your-work,
    // 1ed504ac). An associated type (`type Key = $key;` in an impl, nv-stx-metadata) is judged where it is used
    // ([`associated_type_segment`]). SEAM-01 INV-WS-40: (0.62, /check-your-work on 0923192a) the aliases are read with
    // their brackets ([`type_aliases`]), so `type Q<T: Into<u8>> = $t<T>;` and a leading `where` clause are read too
    {
        // SEAM-01 INV-WS-40: (0.62, /check-security on e69e8766, MED-1 and MED-2; on 4ccbe9a8, MED-5) only an
        // associated type is exempt: an item at the top level of an `impl … for` body, its header read with its
        // brackets ([`impl_items`]: `impl Tr<[u8; 2]> for W`). On stable Rust only a trait impl gives an associated
        // type a value (inherent associated types and trait defaults are unstable), so a flat `impl`/`trait` regex is
        // not used: it took an `impl Sized { … }` in return or argument position, or the `{` of a const generic
        // argument in a header, for an impl body. An alias in a function body, or anywhere else, is a free alias
        // (`fn f() { type Q = <W as Tr>::It; <Q>::generate(e) }`), and the right-hand side is read through redundant
        // parentheses, `&` and lifetimes ([`qualified_type`]: `type Z = (<X as Tr>::Key);`)
        let blocks: Vec<(usize, usize)> = impl_items(code).into_iter().map(|i| i.body).collect();
        let depth = |o: usize, at: usize| {
            b.get(o..at)
                .unwrap_or_default()
                .iter()
                .fold(0isize, |d, &c| match c {
                    b'{' => d + 1,
                    b'}' => d - 1,
                    _ => d,
                })
        };
        for a in type_aliases(code) {
            if blocks
                .iter()
                .any(|&(o, e)| o < a.start && a.start < e && depth(o, a.start) == 1)
            {
                continue;
            }
            // the right-hand side as read: an unclosed alias stops at its closer (plan §8, /check-your-plan LOW-1)
            let (rs, re) = a.rhs_read;
            let rhs = code.get(rs..re).unwrap_or_default();
            let pasted = rhs.match_indices('$').any(|(k, _)| not_crate(rs + k));
            if pasted || rhs.trim_start().starts_with('<') || qualified_type(rhs) {
                out.push((
                    a.start,
                    "a free type alias of a pasted type or a qualified path (`type Q<K> = $t<K>;`, `type Z = <X as \
                     Tr>::Key;`; one in a function body counts as free): a call through it names a type the scans cannot \
                     see"
                        .to_owned(),
                ));
            }
        }
    }
    out.extend(dollar_escape_sites(code));
    out
}

/// The spans (start of `macro_rules`, closing delimiter) of every `macro_rules!` definition of `code` (already
/// [`scan_code`] text). An unbalanced body runs to the end of the text (fail closed).
fn macro_rules_spans(code: &str) -> Vec<(usize, usize)> {
    let Ok(re) = Regex::new(r"\bmacro_rules\s*!\s*(?:\$\s*)?[A-Za-z_][A-Za-z0-9_]*\s*[\(\[\{]")
    else {
        return Vec::new();
    };
    re.find_iter(code)
        .map(|m| (m.start(), delimited_end(code.as_bytes(), m.end() - 1)))
        .collect()
}

/// SEAM-01 0.53 (/check-security MED-1 on #614, the nested-macro dollar escape): a `$` the scans cannot read as a
/// metavariable. `macro_rules! outer { ($d:tt) => { macro_rules! inner { ($d a:ident; $d e:expr) => { $d a ::
/// generate($d e) } } } } outer!($);` defines `inner` with `$a::generate($e)`, but the text holds `$d a`, so
/// [`is_metavar_start`] never sees `a` as one and `a::generate` reads as a literal path. Refused:
/// - a `macro_rules!` defined inside another's body (a transcriber that emits a macro);
/// - a `$` outside every `macro_rules!` body: there it starts no metavariable and can only be a token passed to a
///   macro (`outer!($)`);
/// - inside a body, a `$` followed by neither an identifier nor `(` (`$$`, `$ ;`): no metavariable or repetition.
fn dollar_escape_sites(code: &str) -> Vec<(usize, String)> {
    let b = code.as_bytes();
    let spans = macro_rules_spans(code);
    let mut out = Vec::new();
    for &(s, _) in &spans {
        if spans.iter().any(|&(o, e)| o < s && s < e) {
            out.push((
                s,
                "defines a macro_rules! inside a macro transcriber: the outer macro can pass `$` as a token (`$d`), so \
                 the inner macro's metavariables read as literal names (nested-macro dollar escape)"
                    .to_owned(),
            ));
        }
    }
    for (at, _) in code.match_indices('$') {
        if !spans.iter().any(|&(o, e)| o < at && at < e) {
            out.push((
                at,
                "has a `$` token outside every macro_rules! definition, which can only be passed into a macro \
                 (`outer!($)`) to spell a metavariable the scans cannot read"
                    .to_owned(),
            ));
            continue;
        }
        let n = skip_ws(b, at + 1);
        if !b
            .get(n)
            .is_some_and(|&c| c == b'(' || c == b'_' || c.is_ascii_alphabetic())
        {
            out.push((
                at,
                "has a `$` that starts no metavariable or repetition".to_owned(),
            ));
        }
    }
    out
}

/// The offset of the delimiter closing the group opened at `open` (any of `(`, `[`, `{`); the end of the text when it
/// is unbalanced (fail closed).
fn delimited_end(b: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, &c) in b.iter().enumerate().skip(open) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    b.len()
}

/// SEAM-01 INV-WS-40 (0.53, /check-security MED-1): [`token_paste_sites`] of one file of `pkg`, every package but the
/// kernel (read by [`kernel_funnel_violations`], every file but `src/ids.rs`) and `nv-stx-types`, every target and
/// every `include!`/`#[path]` target: the files the kernel-only and dev-only constructor scans read too. Every
/// package, not only those whose graph reaches `mint-ids`, the kernel or a sealed type: Cargo unifies `mint-ids`
/// into every crate of a kernel graph (G7), and a macro defined in any package can be invoked from one that does.
pub fn token_paste_violations(pkg: &str, src: &str, layers: &Layers) -> Vec<String> {
    if pkg == KERNEL || pkg == TYPES {
        return Vec::new();
    }
    let code = scan_code(src);
    let mut v: Vec<String> = token_paste_sites(&code, &layers.kinds)
        .into_iter()
        .map(|(_, w)| {
            format!(
                "{pkg} {w} (SEAM-01 0.53: a token-pasted path can spell TypedId::generate, ids::mint or a sealed \
                 constructor out of the scans' sight)"
            )
        })
        .collect();
    // SEAM-01 INV-WS-40: (0.62, plan §8) a sealed type a non-owner's macro body names reaches its constructor unseen
    v.extend(
        macro_body_sealed_names(&code, pkg)
            .into_iter()
            .map(|(_, w)| format!("{pkg} {w} (SEAM-01 0.62)")),
    );
    v
}

/// SEAM-01 0.62 (plan §8; /check-your-plan HIGH-1 on 6403e16c): a sealed type name ([`sealed_type_names`]) inside the
/// body of a `macro_rules!` definition of `code` (already [`scan_code`] text), with its offset. The body's tokens are
/// emitted wherever the macro is invoked, in any position: a type macro (`macro_rules! m { () => { path::Ty } }` with
/// `type X = m!();` or `<m!()>::ctor`), a pasted keyword (`$kw X = path::Ty;` with `k!(type)`). The scans read neither
/// as a rename, so the name is refused where it is written, as among a macro's arguments ([`token_paste_sites`]). The
/// owner of a `[mint.dev-only]` type ([`DEV_ONLY_CONSTRUCTORS`]) may name its own type (nv-stx-metadata's
/// `authority.rs` does); the kernel-only types' owners, the kernel and `nv-stx-types`, are not scanned here.
fn macro_body_sealed_names(code: &str, pkg: &str) -> Vec<(usize, String)> {
    let own: Vec<&str> = DEV_ONLY_CONSTRUCTORS
        .iter()
        .filter(|(sealed, _, _)| sealed.split_once('/').map_or(*sealed, |(o, _)| o) == pkg)
        .map(|(_, t, _)| *t)
        .collect();
    let names: Vec<&str> = sealed_type_names()
        .into_iter()
        .filter(|t| !own.contains(t))
        .collect();
    let mut out = Vec::new();
    if names.is_empty() {
        return out;
    }
    let (Ok(def), Ok(word)) = (
        Regex::new(&format!(r"\bmacro_rules\s*!\s*{IDENT}\s*[(\[{{]")),
        Regex::new(&format!(r"\b(?:{})\b", names.join("|"))),
    ) else {
        // fail closed: no reader, no pass
        return vec![(0, "has a macro_rules! body the scan cannot read".to_owned())];
    };
    let b = code.as_bytes();
    for m in def.find_iter(code) {
        let open = m.end() - 1;
        let close = delimited_end(b, open);
        let body = code.get(open..close).unwrap_or_default();
        for w in word.find_iter(body) {
            out.push((
                open + w.start(),
                format!(
                    "names `{}` inside a macro_rules! body, which can emit it as a type the scans never read (a type \
                     macro, a pasted `type`); write the type outside the macro",
                    w.as_str()
                ),
            ));
        }
    }
    out
}

/// Every route to `TypedId::generate` that `code` (already [`scan_code`] text) spells with a literal `::generate`
/// after its qualifier, with its offset (SEAM-01 0.53, G1-G8). Among those it is an allowlist: only `Alias::generate(`
/// and `TypedId::<Marker>::generate(` with a concrete registry name come back as allowed spellings, and these come
/// back as a [`GenRoute::Refused`]:
/// - an inferred `TypedId::generate` (G8), `TypedId::<_>` or a type parameter as the kind (G8), and a function value
///   (no call) of any spelling;
/// - a qualified path `<CommitId>::generate`, `<TypedId<CommitKind>>::generate` (G2), and an unbalanced `>::generate`;
/// - `Self::generate` inside an `impl … for` `TypedId`, a registry type or a macro metavariable (G8);
/// - a macro metavariable `$t::generate`, `$t::<K>::generate`, `<$t>::generate` (G4), a `::generate` after no
///   identifier (a macro repetition, a token passed in), and the function name as a macro token (`CommitId::$f`);
/// - a rename of `TypedId` or of a registry name (`use … as`, `type T = …`; G3, G8);
/// - `generate::<CommitId>` (G1's old free-function form);
/// - an unknown `…Id::generate`: not in the DM registry.
///
/// A path a macro assembles from pasted segments or from its arguments (`$a::$b` with `p2!(CommitId, generate)`) has no
/// literal `::generate` here: [`token_paste_sites`] refuses those shapes (MED-1). What neither reads is the output of
/// a procedural macro, which can build any token (SEAM-01 §3.5 states the limits).
fn generate_routes(code: &str, kinds: &KindNames) -> Vec<(usize, GenRoute)> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let impls = generate_impl_spans(code, kinds);
    let aliases = type_aliases(code);
    let (Ok(word_re), Ok(id_re)) = (
        Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*\b"),
        Regex::new(r"^[A-Z][A-Za-z0-9]*Id$"),
    ) else {
        return out;
    };
    // (A) `<qualifier>::generate`
    if let Ok(re) = Regex::new(r"::\s*generate\b") {
        for m in re.find_iter(code) {
            let after = skip_ws(b, m.end());
            let called = b.get(after) == Some(&b'(');
            let q_end = skip_ws_back(b, m.start());
            let refuse = |what: &str| GenRoute::Refused(what.to_owned());
            let route = if q_end > 0 && b[q_end - 1] == b'>' {
                // a turbofish `Base::<…>::generate` or a qualified path `<…>::generate`
                let gt = q_end - 1;
                let Some(lt) = matching_lt(b, gt) else {
                    // no `<` in the statement: the `>` came from a macro token (`$lt $t>::generate`; MED-1)
                    out.push((
                        m.start(),
                        refuse("an unbalanced `>::generate` (no matching `<`)"),
                    ));
                    continue;
                };
                let inner = code.get(lt + 1..gt).unwrap_or_default();
                let before = skip_ws_back(b, lt);
                if before >= 2 && &b[before - 2..before] == b"::" {
                    // a turbofish: the base is the identifier before `::<`
                    match ident_before(code, before - 2) {
                        Some(("TypedId", _)) => {
                            let args = angle_args(code, lt).map(|(a, _)| a).unwrap_or_default();
                            match args.as_slice() {
                                [a] if a.contains('$') => refuse(
                                    "TypedId::<$k>::generate (a macro metavariable as the kind)",
                                ),
                                // `TypedId::<T::NodeKind>`: an associated type's value is not its name (MED-1)
                                [a] if projection_path(a) => refuse(
                                    "TypedId::<T::Kind>::generate (an associated type as the kind)",
                                ),
                                [a] => match last_segment(a) {
                                    Some("_") => {
                                        refuse("TypedId::<_>::generate (an inferred kind)")
                                    }
                                    Some(mk) if kinds.marker(mk).is_some() => {
                                        if called {
                                            GenRoute::Turbofish(mk.to_owned())
                                        } else {
                                            refuse(
                                                "a function value TypedId::<…>::generate (no call)",
                                            )
                                        }
                                    }
                                    _ => refuse(
                                        "TypedId::<K>::generate with K not a DM registry kind marker (a type \
                                         parameter, or a name outside the registry)",
                                    ),
                                },
                                _ => refuse("TypedId::<…>::generate without exactly one kind"),
                            }
                        }
                        // a metavariable as the base hides `TypedId` or a registry name (MED-1)
                        Some((id, s)) if id != "crate" && is_metavar_start(b, s) => {
                            refuse("a macro metavariable $t::<…>::generate")
                        }
                        // another name's turbofish with TypedId, a registry alias or a kind marker among its
                        // arguments: the base can be an alias of TypedId bound where the scan cannot read it
                        // (`type Q<K> = $t<K>;` with `ta!(TypedId)`), so it is refused (/check-your-work, 1ed504ac)
                        _ if angle_args(code, lt)
                            .map(|(a, _)| a)
                            .unwrap_or_default()
                            .iter()
                            .any(|a| {
                                word_re
                                    .find_iter(a)
                                    .any(|x| kinds.reaches_generate(x.as_str()))
                            }) =>
                        {
                            refuse(
                                "a turbofish naming TypedId or a DM kind on another name (`Q::<CommitKind>::generate`, \
                                 an alias of TypedId the scan cannot see)",
                            )
                        }
                        // another type's turbofish naming no DM name is not a route to TypedId's function
                        _ => continue,
                    }
                } else if ident_before(code, before).is_some_and(|(id, _)| id == "TypedId") {
                    refuse("a generic path TypedId<…>::generate")
                } else if word_re.find(inner).is_some_and(|w| w.as_str() == "Self")
                    && impls.iter().any(|&(o, e)| o < m.start() && m.start() < e)
                {
                    // SEAM-01 INV-WS-40: `<Self>::generate`, `< Self >::generate` and `<Self as Tr>::generate` inside an
                    // impl for TypedId, a registry type or a pasted type (0.62, /check-security MED-1b on #614); the
                    // last conservatively, as `<CommitId as Tr>::generate` is
                    refuse(
                        "a qualified path <Self…>::generate inside an impl for TypedId or a DM registry type",
                    )
                } else if inner.contains('$') {
                    refuse("a qualified path <$t>::generate (a macro metavariable)")
                } else if word_re
                    .find_iter(inner)
                    .any(|x| kinds.reaches_generate(x.as_str()))
                {
                    refuse("a qualified path <…>::generate")
                } else {
                    continue;
                }
            } else {
                let Some((last, s)) = ident_before(code, m.start()) else {
                    // no crate is named `generate`, so a `::generate` after no identifier is a macro repetition
                    // (`$($p)::*::generate`) or a token passed into a macro (`p!(CommitId, ::generate)`; MED-1)
                    out.push((
                        m.start(),
                        refuse("a `::generate` after no literal qualifier (a macro repetition or token)"),
                    ));
                    continue;
                };
                let s_back = skip_ws_back(b, s);
                if s_back > 0 && b[s_back - 1] == b'$' {
                    refuse("a macro metavariable $t::generate")
                } else if last == "TypedId" {
                    refuse("an inferred TypedId::generate (no kind named)")
                } else if last == "Self" {
                    if impls.iter().any(|&(o, e)| o < m.start() && m.start() < e) {
                        refuse("Self::generate inside an impl for TypedId or a DM registry type")
                    } else {
                        continue;
                    }
                } else if kinds.alias(last).is_some() {
                    if called {
                        GenRoute::Alias(last.to_owned())
                    } else {
                        refuse("a function value Alias::generate (no call)")
                    }
                } else if kinds.marker(last).is_some() {
                    // `CommitKind::generate` names no function (IdKind has none); not a route
                    continue;
                } else if id_re.is_match(last) {
                    GenRoute::Refused(format!(
                        "{last}::generate, and {last} is not in the DM registry (schemas/records/dm/id-kinds.v1.json)"
                    ))
                } else if aliases.iter().any(|a| {
                    a.name == last
                        && (a.path.is_none()
                            || code.get(a.rhs.0..a.rhs.1).is_some_and(qualified_type))
                }) {
                    // SEAM-01 INV-WS-40: (0.62, /check-security MED-2 on #614) a local alias whose right-hand side the
                    // scan cannot read as a path names a type it cannot see, so its `::generate` is refused, fail closed;
                    // so does a qualified-path right-hand side, an associated type's value (MED-D on ac050f6f:
                    // `type Q = <CommitId as Me>::It;` in a method body)
                    GenRoute::Refused(format!(
                        "{last}::generate on a local type alias the scan cannot resolve to a path"
                    ))
                } else if associated_type_segment(code, s) {
                    // `<X as Tr>::Key::generate`, `T::Key::generate`, `Self::Key::generate`: an associated type, whose
                    // value (`type Key = $key;` with `k!(CommitId)`, or a bound `T: Tr<Key = TypedId<…>>`) the scan
                    // cannot read at the call (/check-your-work, 1ed504ac)
                    GenRoute::Refused(format!(
                        "an associated type {last}::generate (`<X as Tr>::{last}`, `T::{last}`): its value can be \
                         TypedId or a registry type the scan cannot see"
                    ))
                } else {
                    continue;
                }
            };
            out.push((m.start(), route));
        }
    }
    // (B) the function name supplied as a macro token: `CommitId::$f`, `TypedId::<K>::$f`
    if let Ok(re) = Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*::\s*(?:<[^;{}]*?>\s*::\s*)?\$") {
        for c in re.captures_iter(code) {
            if let (Some(all), Some(n)) = (c.get(0), c.get(1))
                && kinds.reaches_generate(n.as_str())
            {
                out.push((
                    all.start(),
                    GenRoute::Refused(format!(
                        "{}::$f (the function name as a macro token)",
                        n.as_str()
                    )),
                ));
            }
        }
    }
    // (C) `generate::<CommitId>`: no such free function exists, so it is a re-exported or renamed route
    if let Ok(re) = Regex::new(r"\bgenerate\s*::\s*<") {
        for m in re.find_iter(code) {
            let q = skip_ws_back(b, m.start());
            if q >= 2 && &b[q - 2..q] == b"::" {
                continue;
            }
            let open = m.end() - 1;
            let args = angle_args(code, open).map(|(a, _)| a).unwrap_or_default();
            if args
                .iter()
                .any(|a| last_segment(a).is_some_and(|n| kinds.reaches_generate(n)))
            {
                out.push((
                    m.start(),
                    GenRoute::Refused("generate::<…> (a free-function route)".to_owned()),
                ));
            }
        }
    }
    // (D) renames: `X as Y` in a `use` (a qualified path `<X as Tr>` is not one) with X `TypedId` or a registry alias
    // (`Y::generate` would then go unread) or with Y `TypedId` or a registry name (an allowed spelling would then mean
    // another kind, G3: `CommitId as AdmissionId`, `CommitKind as RequestKind`). A kind marker renamed to another
    // name opens no route, since `TypedId::<Y>` with an unknown `Y` is refused, so the SEAM-03/SEAM-14 enums that
    // share a marker's name (`CredentialKind as StoredKind`) pass; and `type Y = X…` with X `TypedId` or a
    // registry name
    if let (Ok(uses), Ok(re)) = (
        Regex::new(r"\buse\b[^;]*;"),
        Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)"),
    ) {
        for u in uses.find_iter(code) {
            for c in re.captures_iter(u.as_str()) {
                if let (Some(all), Some(n), Some(to)) = (c.get(0), c.get(1), c.get(2))
                    && (n.as_str() == "TypedId"
                        || kinds.alias(n.as_str()).is_some()
                        || kinds.reaches_generate(to.as_str()))
                {
                    out.push((
                        u.start() + all.start(),
                        GenRoute::Refused(format!(
                            "a rename of {} (`{} as …`); the scan reads names, so no alias is allowed",
                            n.as_str(),
                            n.as_str()
                        )),
                    ));
                }
            }
        }
    }
    // SEAM-01 INV-WS-40: (0.62, /check-security MED-2 on #614) every alias read with its brackets ([`type_aliases`]):
    // generics with a nested `>`, a leading `where` clause and redundant parentheses no longer hide its target
    for a in &aliases {
        if let Some(h) = a.path.as_ref().and_then(|p| p.last())
            && kinds.reaches_generate(h)
        {
            out.push((
                a.start,
                GenRoute::Refused(format!(
                    "a type alias of {h} (`type … = {h}…`); the scan reads names, so no alias is allowed"
                )),
            ));
        }
    }
    out
}

/// SEAM-01 INV-WS-40 (0.53, G1-G8; CT-WS-23, CT-WS-65): the `TypedId::generate` routes of `pkg`, which is any package
/// but `nv-stx-kernel` and `nv-stx-types` (the kernel's own rule is [`kernel_funnel_violations`]). Cargo unifies
/// `mint-ids` into every crate of a graph that holds the kernel, so every package is read, listed or not (G7). A
/// package without a `[mint.kinds]` row may reach the function by no route; a listed one only as `Alias::generate(`
/// or `TypedId::<KindMarker>::generate(` with a concrete DM registry name of a kind in its row. Names resolve through
/// the DM registry (a retired name emits no type). It also refuses the kernel-only constructors
/// `ResolvedVersion`/`ObjectVersionIdentity`/`CapabilityBinding` (INV-DM-32).
pub fn mint_call_violations(pkg: &str, src: &str, layers: &Layers) -> Vec<String> {
    if pkg == KERNEL || pkg == TYPES {
        return Vec::new();
    }
    let mut v = Vec::new();
    let code = scan_code(src);
    let row = layers.mint_kinds().get(pkg).cloned();
    for (_, route) in generate_routes(&code, &layers.kinds) {
        let name = match route {
            GenRoute::Refused(what) => {
                v.push(format!(
                    "{pkg} reaches TypedId::generate through {what}; only `Alias::generate(` or \
                     `TypedId::<KindMarker>::generate(` for a kind in a [mint.kinds] row may (SEAM-01 0.53, G8)"
                ));
                continue;
            }
            GenRoute::Alias(n) => (n.clone(), layers.kinds.alias(&n)),
            GenRoute::Turbofish(n) => (n.clone(), layers.kinds.marker(&n)),
        };
        let (n, resolved) = name;
        let Some(ranges) = &row else {
            v.push(format!(
                "{pkg} generates {n}, but it has no [mint.kinds] row, so it may reach TypedId::generate by no route \
                 (SEAM-01 0.53, G7)"
            ));
            continue;
        };
        match resolved {
            None => v.push(format!("{pkg} generates {n}, which is not in the DM registry")),
            Some((_, false)) => v.push(format!(
                "{pkg} generates {n}, a retired DM registry kind (it emits no type, SEAM-02 INV-DM-40)"
            )),
            Some((k, true)) if !in_ranges(u32::from(k), ranges) => v.push(format!(
                "{pkg} generates {n} (0x{k:04X}), outside its [mint.kinds] {ranges:?}"
            )),
            Some(_) => {}
        }
    }
    if let Ok(re) = Regex::new(
        r"\b(ResolvedVersion|ObjectVersionIdentity|CapabilityBinding)\s*::\s*[a-z_]+\s*\(",
    ) {
        for c in re.captures_iter(&code) {
            v.push(format!(
                "{pkg} constructs {} (kernel-only, INV-DM-32)",
                &c[1]
            ));
        }
    }
    v
}

/// The `nv-stx-kernel::ids::mint` sites of `code` (already [`scan_code`] text) judged for a caller `who`, with their
/// offsets (SEAM-01 0.53, §3.5, INV-WS-40). `issuer` is the marker `who` must name, `None` when it has no
/// `[mint.kernel-kinds]` row (every site is refused); `kinds` is its row's kind codes, `None` for every kind (a `"*"`
/// row, or the kernel's own funnel). Refused, besides a wrong issuer or kind:
/// - importing `mint` (`ids::mint`, `ids::{…mint…}`, `ids::*`), so every call spells `ids::mint`;
/// - renaming `ids` (`ids as`, `self as` in a `use` of it) or an issuer marker (`Lb as`, `type X = Lb`);
/// - `ids::mint` with no `::<Issuer, Kind>` (inferred, or a function value without a turbofish);
/// - `_`, a type parameter or a macro metavariable as the issuer, or as the kind under a restricted row;
/// - the minter's name as a macro token (`ids::$f`), and `::mint` after a macro metavariable or repetition
///   (`$m::mint`, MED-1 P1).
///
/// A path a macro assembles without a literal `ids::mint` (`$($p)::*` with `p3!(nv_stx_kernel ids mint)`) is
/// [`token_paste_sites`]'s.
fn ids_mint_sites(
    who: &str,
    code: &str,
    issuer: Option<&str>,
    kinds: Option<&[String]>,
    layers: &Layers,
) -> Vec<(usize, String)> {
    let mut v = Vec::new();
    let markers = issuer_markers(layers);
    // `use` statements: no import of `mint`, no glob of `ids`, no rename of `ids`
    let mut use_spans = Vec::new();
    // `ids::{*}`, `ids::{self, *}`, `ids::{Lb::{self}, *}`: a glob inside the group opened after `ids::`
    // (/check-your-work, 1ed504ac: `use nv_stx_kernel::ids::{*};` then a bare `mint::<Lb, …>` passed)
    let group_re = Regex::new(r"\bids\s*::\s*\{").ok();
    let group_glob = |t: &str| {
        group_re.as_ref().is_some_and(|re| {
            re.find_iter(t).any(|g| {
                let open = g.end() - 1;
                t.get(open..delimited_end(t.as_bytes(), open))
                    .is_some_and(|grp| grp.contains('*'))
            })
        })
    };
    if let (Ok(re), Ok(ids), Ok(mint), Ok(glob), Ok(self_as)) = (
        Regex::new(r"\buse\b[^;]*;"),
        Regex::new(r"\bids\b"),
        Regex::new(r"\bmint\b"),
        Regex::new(r"\bids\s*::\s*\*"),
        // SEAM-01 INV-WS-40: (0.62, /check-gaps on 13291be7) read to the statement's end, past an inner group
        Regex::new(r"\bids\s*::\s*\{[^;]*\bself\s+as\b"),
    ) {
        for m in re.find_iter(code) {
            use_spans.push((m.start(), m.end()));
            let t = m.as_str();
            if !ids.is_match(t) {
                continue;
            }
            if mint.is_match(t) {
                v.push((
                    m.start(),
                    format!("{who} imports nv-stx-kernel::ids::mint; spell every call `ids::mint::<Issuer, Kind>`"),
                ));
            } else if glob.is_match(t) || group_glob(t) {
                v.push((
                    m.start(),
                    format!(
                        "{who} glob-imports nv-stx-kernel::ids (`ids::*` or `ids::{{*}}` brings `mint` into scope)"
                    ),
                ));
            }
            if self_as.is_match(t) {
                v.push((
                    m.start(),
                    format!("{who} renames nv-stx-kernel::ids (`self as`)"),
                ));
            }
        }
    }
    if let Ok(re) = Regex::new(r"\bids\s+as\b") {
        for m in re.find_iter(code) {
            v.push((
                m.start(),
                format!("{who} renames nv-stx-kernel::ids (`ids as`)"),
            ));
        }
    }
    for mk in &markers {
        if renames_by_use_or_type(code, mk) {
            v.push((
                0,
                format!(
                    "{who} renames the issuer marker {mk}; the ids::mint sites are checked by name"
                ),
            ));
        }
    }
    if let Ok(re) = Regex::new(r"\bids\s*::\s*\$") {
        for m in re.find_iter(code) {
            v.push((
                m.start(),
                format!("{who} names an ids:: item through a macro token (`ids::$f`)"),
            ));
        }
    }
    // the minter's name after a pasted qualifier: `$m::mint` with `$m` = `ids`, or `$($p)*::mint` (MED-1 P1); the
    // `ids::mint` check below reads only a literal `ids`
    if let Ok(re) = Regex::new(r"::\s*mint\b") {
        let reps = repetitions(code);
        for m in re.find_iter(code) {
            if let Some(p) = pasted_before(code, m.start(), &reps) {
                v.push((
                    m.start(),
                    format!(
                        "{who} names `::mint` after {p}, which can expand to nv-stx-kernel::ids (SEAM-01 0.53, \
                         MED-1)"
                    ),
                ));
            }
        }
    }
    let Ok(re) = Regex::new(r"\bids\s*::\s*mint\b") else {
        return v;
    };
    for m in re.find_iter(code) {
        if use_spans
            .iter()
            .any(|&(s, e)| s <= m.start() && m.start() < e)
        {
            continue;
        }
        let at = m.start();
        let Some(own) = issuer else {
            v.push((
                at,
                format!(
                    "{who} calls nv-stx-kernel::ids::mint but has no [mint.kernel-kinds] row (SEAM-01 0.53)"
                ),
            ));
            continue;
        };
        let Some(args) = turbofish_at(code, m.end()) else {
            v.push((
                at,
                format!(
                    "{who} calls ids::mint without `::<{own}, Kind>` (an inferred issuer or kind, or a function \
                     value without a turbofish)"
                ),
            ));
            continue;
        };
        let [i, k] = args.as_slice() else {
            v.push((
                at,
                format!("{who} calls ids::mint::<…> without exactly an issuer and a kind"),
            ));
            continue;
        };
        if i.contains('$') {
            v.push((
                at,
                format!("{who} calls ids::mint with a macro metavariable as the issuer"),
            ));
            continue;
        }
        // `ids::mint::<T::Lb, …>`: an associated type's value is not its name (nv-stx7 MED-1 on #614)
        if projection_path(i) || (kinds.is_some() && projection_path(k)) {
            v.push((
                at,
                format!("{who} calls ids::mint::<{i}, {k}> with an associated type as the issuer or kind"),
            ));
            continue;
        }
        match last_segment(i) {
            Some(m) if m == own => {}
            Some("_") => {
                v.push((
                    at,
                    format!("{who} calls ids::mint::<_, …> (an inferred issuer)"),
                ));
                continue;
            }
            Some(m) => {
                v.push((
                    at,
                    format!(
                        "{who} calls ids::mint::<{m}, …>, but its marker is {own} (a type parameter or another \
                         service's marker)"
                    ),
                ));
                continue;
            }
            None => {
                v.push((
                    at,
                    format!("{who} calls ids::mint::<{i}, …>; the issuer is not a marker path"),
                ));
                continue;
            }
        }
        let Some(row) = kinds else {
            continue;
        };
        if k.contains('$') {
            v.push((
                at,
                format!("{who} calls ids::mint with a macro metavariable as the kind"),
            ));
            continue;
        }
        match last_segment(k) {
            Some("_") | None => v.push((
                at,
                format!("{who} calls ids::mint::<{own}, {k}>; the kind is not a concrete DM registry kind marker"),
            )),
            Some(n) => match layers.kinds.marker(n) {
                None => v.push((
                    at,
                    format!(
                        "{who} calls ids::mint::<{own}, {n}>, and {n} is not a DM registry kind marker (a type \
                         parameter, or a name outside the registry)"
                    ),
                )),
                Some((_, false)) => v.push((
                    at,
                    format!("{who} calls ids::mint::<{own}, {n}>, a retired DM registry kind"),
                )),
                Some((c, true)) if !in_ranges(u32::from(c), row) => v.push((
                    at,
                    format!(
                        "{who} calls ids::mint::<{own}, {n}> (0x{c:04X}), outside its [mint.kernel-kinds] {row:?}"
                    ),
                )),
                Some(_) => {}
            },
        }
    }
    v
}

/// The issuer markers of `nv-stx-kernel::ids` the scans read by name: one per `[mint.kernel-kinds]` row
/// ([`kernel_marker`]) and the `object`-only `Storage`.
fn issuer_markers(layers: &Layers) -> BTreeSet<String> {
    let mut m: BTreeSet<String> = layers
        .kernel_kinds()
        .iter()
        .map(|(p, row)| kernel_marker(p, row))
        .collect();
    m.insert("Storage".to_owned());
    m
}

/// Whether the plain path `t` reaches its last segment through a type (`T::NodeKind`, `Self::RequestKind`,
/// `W::Lb`): a projection, whose value the scans cannot read at the use (nv-stx7 MED-1 on #614). A module segment is
/// snake_case, so `nv_stx_types::id::CommitKind` is not one.
fn projection_path(t: &str) -> bool {
    let segs: Vec<&str> = t.split("::").map(str::trim).collect();
    segs.len() > 1
        && segs[..segs.len() - 1]
            .iter()
            .any(|s| s.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// Whether the innermost `{ … }` block around `at` is the body of an `impl` or a `trait`, so a `type` declared at `at`
/// is an associated type rather than a free alias (a `fn` body inside an impl is not).
fn in_impl_or_trait_body(code: &str, at: usize) -> bool {
    let b = code.as_bytes();
    let mut stack: Vec<usize> = Vec::new();
    for (k, &c) in b.iter().enumerate().take(at) {
        match c {
            b'{' => stack.push(k),
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
    }
    let Some(&open) = stack.last() else {
        return false;
    };
    // the item header: back from the brace to the previous `;`, `{` or `}`
    let head_start = b[..open]
        .iter()
        .rposition(|&c| matches!(c, b';' | b'{' | b'}'))
        .map_or(0, |p| p + 1);
    Regex::new(r"\b(?:impl|trait)\b")
        .is_ok_and(|re| code.get(head_start..open).is_some_and(|h| re.is_match(h)))
}

/// SEAM-01 0.53 (nv-stx7 MED-1 on #614): the declarations of `code` (already [`scan_code`] text) that bind a name the
/// mint scans read as a fixed type, so a use of that name would pass while meaning anything. The scans compare path
/// segments' text with `TypedId`, the DM registry names and the issuer markers, so `fn draw<Agent: Issuer,
/// RequestKind: IssuedBy<Agent>>(e) { ids::mint::<Agent, RequestKind>(e) }` read as the agent's own draw, and
/// `fn g<NodeKind: IdKind>(e) { TypedId::<NodeKind>::generate(e) }` as its `NodeId`, whatever the caller passed.
/// Refused, with what they are (`own` is the scanned package's issuer marker, `None` without a
/// `[mint.kernel-kinds]` row):
/// - a generic parameter of a `fn`, `struct`, `enum`, `union`, `trait`, `type` (also a generic associated type),
///   `impl<…>` or `for<…>` named `TypedId`, a DM registry alias or kind marker, or an issuer marker, and one whose name
///   a macro pastes (`fn f<$g: IdKind>`). A where-clause declares no name: its bounds read the parameters these
///   declare;
/// - a `type` (free alias, or associated type in a trait or impl) named `TypedId`, a kind marker or `own`, or whose
///   name a macro pastes (`type $n = …;`); and a free alias named a registry alias. An associated type may take a
///   registry alias's name (SEAM-13's `IdentityTypes::NodeId`): `T::NodeId::generate` is refused as an associated
///   type ([`associated_type_segment`]), and a bare alias never names an associated type. Another service's marker
///   as a type name opens nothing, since the `ids::mint` check accepts only `own`.
///
/// A local `struct`/`enum` named after a kind marker is not refused (SEAM-03 and SEAM-14 have such enums): with an
/// `IdKind` impl it makes `TypedId<Local>`, a distinct type, never a registry ID (SEAM-01 §3.5 limit (e)).
fn shadow_declaration_sites(
    code: &str,
    kinds: &KindNames,
    markers: &BTreeSet<String>,
    own: Option<&str>,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let shadowed = |n: &str| {
        if n == "TypedId" {
            Some("TypedId".to_owned())
        } else if kinds.alias(n).is_some() {
            Some(format!("the DM registry alias {n}"))
        } else if kinds.marker(n).is_some() {
            Some(format!("the DM registry kind marker {n}"))
        } else if markers.contains(n) {
            Some(format!("the issuer marker {n}"))
        } else {
            None
        }
    };
    // generic parameter lists
    if let (Ok(re), Ok(name_re)) = (
        Regex::new(
            r"\b(?:fn|struct|enum|union|trait|type)\s+(?:\$\s*)?[A-Za-z_][A-Za-z0-9_]*\s*<|\b(?:impl|for)\s*<",
        ),
        Regex::new(r"^(?:const\s+)?(\$\s*)?([A-Za-z_][A-Za-z0-9_]*)"),
    ) {
        for m in re.find_iter(code) {
            // SEAM-01 INV-WS-40: a list the scan cannot read hides its names, so it is refused (fail closed; 0.53,
            // /check-security MED-1a on #614)
            let unreadable = |why: &str| {
                (
                    m.start(),
                    format!(
                        "declares a generic parameter list check-layers cannot read ({why}); a parameter in it can \
                         shadow TypedId, a DM registry name or an issuer marker"
                    ),
                )
            };
            let Some((params, _)) = angle_args(code, m.end() - 1) else {
                out.push(unreadable("no matching `>`"));
                continue;
            };
            if params.len() == 1 && params[0].is_empty() {
                continue; // `fn f<>()`
            }
            for p in params {
                // an attribute on a parameter (`#[cfg(all())] Agent`) hides nothing (MED-1b)
                let Some(p) = strip_leading_attrs(&p) else {
                    out.push(unreadable("an unbalanced attribute"));
                    continue;
                };
                if p.starts_with('\'') {
                    continue; // a lifetime
                }
                let Some(c) = name_re.captures(p) else {
                    out.push(unreadable(&format!(
                        "`{}`",
                        p.chars().take(40).collect::<String>()
                    )));
                    continue;
                };
                let name = c.get(2).map_or("", |x| x.as_str());
                if c.get(1).is_some() {
                    out.push((
                        m.start(),
                        format!(
                            "declares a generic parameter ${name} whose name a macro pastes: it can be TypedId, a DM \
                             registry name or an issuer marker"
                        ),
                    ));
                } else if let Some(what) = shadowed(name) {
                    out.push((
                        m.start(),
                        format!("declares a generic parameter named {name}, which shadows {what}"),
                    ));
                }
            }
        }
    }
    // `type` declarations
    if let Ok(re) = Regex::new(r"\btype\s+(\$\s*)?([A-Za-z_][A-Za-z0-9_]*)") {
        for c in re.captures_iter(code) {
            let (Some(all), Some(n)) = (c.get(0), c.get(2)) else {
                continue;
            };
            let name = n.as_str();
            let associated = in_impl_or_trait_body(code, all.start());
            let what = if c.get(1).is_some() {
                Some(format!("a name a macro pastes (`type ${name}`)"))
            } else if name == "TypedId"
                || kinds.marker(name).is_some()
                || Some(name) == own
                || (!associated && kinds.alias(name).is_some())
            {
                shadowed(name)
            } else {
                None
            };
            if let Some(w) = what {
                let form = if associated {
                    "an associated type"
                } else {
                    "a type alias"
                };
                out.push((
                    all.start(),
                    format!("declares {form} {name}, which shadows {w}"),
                ));
            }
        }
    }
    out
}

/// SEAM-01 INV-WS-40 (0.53, nv-stx7 MED-1 on #614; CT-WS-65): [`shadow_declaration_sites`] of one file of `pkg` as
/// findings, `pkg` read with its own issuer marker. Not `nv-stx-types`, which declares these names.
pub fn shadow_declaration_violations(pkg: &str, src: &str, layers: &Layers) -> Vec<String> {
    if pkg == TYPES {
        return Vec::new();
    }
    let own = if pkg == KERNEL {
        Some("Storage".to_owned())
    } else {
        layers
            .kernel_kinds()
            .get(pkg)
            .map(|r| kernel_marker(pkg, r))
    };
    shadow_declaration_sites(
        &scan_code(src),
        &layers.kinds,
        &issuer_markers(layers),
        own.as_deref(),
    )
    .into_iter()
    .map(|(_, w)| {
        format!(
            "{pkg} {w}; the TypedId::generate and ids::mint scans read these names as the fixed types (SEAM-01 0.53, \
             nv-stx7 MED-1)"
        )
    })
    .collect()
}

/// SEAM-01 INV-WS-40 (0.53, §3.5; CT-WS-65): the `nv-stx-kernel::ids::mint` call sites of `pkg`, any package but the
/// kernel and `nv-stx-types`. Each must be `ids::mint::<OwnMarker, Kind>`, with the package's own marker
/// ([`kernel_marker`] of its `[mint.kernel-kinds]` row) and, under a restricted row, a DM registry kind marker in the
/// row. A package with no row has every site refused.
pub fn kernel_mint_violations(pkg: &str, src: &str, layers: &Layers) -> Vec<String> {
    if pkg == KERNEL || pkg == TYPES {
        return Vec::new();
    }
    let rows = layers.kernel_kinds();
    let row = rows.get(pkg);
    let marker = row.map(|r| kernel_marker(pkg, r));
    let kinds = row.filter(|r| !r.iter().any(|c| c == "*"));
    ids_mint_sites(
        pkg,
        &scan_code(src),
        marker.as_deref(),
        kinds.map(Vec::as_slice),
        layers,
    )
    .into_iter()
    .map(|(_, e)| e)
    .collect()
}

/// SEAM-01 INV-WS-40 (0.53): the kernel's own funnel, in its product code (`src/` minus test-only files and inline
/// `#[cfg(test)]` items). `TypedId::generate` is reached only in `src/ids.rs`, and every other `ids::mint` site names
/// the issuer `Storage`, so no public kernel function draws a fixed kind for an unnamed caller: a wrapper drawing a
/// lb, agent or kms kind (or any kind for a generic issuer) would let every kernel-linked package draw it past the
/// per-package scan. `rel` is the file's path relative to the kernel package (for an included file, its includer's).
/// [`token_paste_sites`] (MED-1) is read in every kernel file but `src/ids.rs`, tests included: the kernel's tests are
/// bound by the nv-stx-metadata `[mint.dev-only]` seal.
pub fn kernel_funnel_violations(
    rel: &str,
    src: &str,
    test_only_file: bool,
    layers: &Layers,
) -> Vec<String> {
    // a generic parameter or type named after a marker or a kind passes the funnel's name checks (nv-stx7 MED-1 on
    // #614), in every kernel file, `src/ids.rs` included
    let shadows = shadow_declaration_violations(KERNEL, src, layers);
    if rel == KERNEL_IDS {
        let mut v = shadows;
        v.extend(kernel_ids_shape_violations(src, layers));
        return v;
    }
    let code = scan_code(src);
    // a token-pasted path could reach a sealed constructor unseen in any kernel target (the kernel's tests are bound
    // by the nv-stx-metadata `[mint.dev-only]` seal), or draw outside the funnel in its product code (MED-1)
    let mut v: Vec<String> = token_paste_sites(&code, &layers.kinds)
        .into_iter()
        .map(|(_, w)| format!("nv-stx-kernel {w} (SEAM-01 0.53, MED-1)"))
        .collect();
    v.extend(shadows);
    // a product target outside `src/` (a `[[bin]]` or `[lib]` path elsewhere) is product code too (LOW-1 on #614)
    if test_only_file || is_dev_target(rel) {
        return v;
    }
    let spans = cfg_test_spans(&code);
    let product = |at: usize| !spans.iter().any(|&(s, e)| s <= at && at <= e);
    for (at, route) in generate_routes(&code, &layers.kinds) {
        if product(at) {
            let what = match route {
                GenRoute::Alias(n) => format!("{n}::generate"),
                GenRoute::Turbofish(n) => format!("TypedId::<{n}>::generate"),
                GenRoute::Refused(w) => w,
            };
            v.push(format!(
                "the kernel reaches TypedId::generate ({what}) outside {KERNEL_IDS}; it draws only through \
                 ids::mint (the funnel, SEAM-01 0.53)"
            ));
        }
    }
    for (at, e) in ids_mint_sites(KERNEL, &code, Some("Storage"), None, layers) {
        if product(at) {
            v.push(format!("the kernel funnel (SEAM-01 0.53): {e}"));
        }
    }
    v
}

/// The SEAM-01 0.53 mint scans of one file of `pkg` (`rel` relative to the package; `test` when only a test build
/// compiles it): the kernel's funnel for the kernel, nothing for `nv-stx-types`, and the `TypedId::generate` routes,
/// the `ids::mint` sites and the token-pasted paths (MED-1) for every other package, a `BIN_PACKAGES` file read as
/// its own package.
fn mint_scan(pkg: &str, rel: &str, text: &str, test: bool, layers: &Layers) -> Vec<String> {
    let mut v = bootstrap_pair_violations(pkg, rel, text, test, layers);
    v.extend(backup_read_call_violations(pkg, rel, text, test));
    v.extend(export_read_call_violations(pkg, rel, text, test));
    v.extend(lb_meter_call_violations(pkg, rel, text, test));
    v.extend(job_source_call_violations(pkg, rel, text, test));
    v.extend(binding_state_call_violations(pkg, rel, text, test));
    v.extend(match pkg {
        KERNEL => kernel_funnel_violations(rel, text, test, layers),
        TYPES => Vec::new(),
        _ => {
            let who = scanned_as(pkg, rel);
            let mut v = mint_call_violations(who, text, layers);
            v.extend(kernel_mint_violations(who, text, layers));
            v.extend(token_paste_violations(who, text, layers));
            v.extend(shadow_declaration_violations(who, text, layers));
            v
        }
    });
    v
}

/// S4.18 B3a (nv-stx's condition 2): the backup read mint and its decision acceptance are named in product code only
/// by storage's `repository.get` handler; (S4.18 T5-2) the import package mint only by storage's import handler, which
/// also accepts its decision ([`BACKUP_READ_FNS`]). The kernel, which defines them, a test target and a `#[cfg(test)]`
/// item are not product callers.
fn backup_read_call_violations(pkg: &str, rel: &str, text: &str, test: bool) -> Vec<String> {
    let mut v = Vec::new();
    if pkg == KERNEL || test || is_dev_target(rel) {
        return v;
    }
    let code = scan_code(text);
    let spans = cfg_test_spans(&code);
    for (f, callers) in BACKUP_READ_FNS {
        if callers.contains(&(pkg, rel)) {
            continue;
        }
        if let Ok(re) = Regex::new(&format!(r"\b{f}\b")) {
            for m in re.find_iter(&code) {
                if !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e) {
                    v.push(format!(
                        "{pkg} {rel} names {f} outside its pinned storage handler (S4.18 B3a, T5-2; INV-WS-40)"
                    ));
                }
            }
        }
    }
    v
}

/// S4.18 T5-1b (SEAM-14 owner nv-stx7's C2: the mint is reachable only from an open held export): the export-read mint
/// ([`EXPORT_READ_FNS`]) is named in product code only by storage's export product ([`EXPORT_READ_CALLERS`]); the
/// kernel, which defines it, a test target and a `#[cfg(test)]` item are not product callers. A call-site pin only: no
/// caller is required.
fn export_read_call_violations(pkg: &str, rel: &str, text: &str, test: bool) -> Vec<String> {
    let mut v = Vec::new();
    if pkg == KERNEL || test || is_dev_target(rel) || EXPORT_READ_CALLERS.contains(&(pkg, rel)) {
        return v;
    }
    let code = scan_code(text);
    let spans = cfg_test_spans(&code);
    for f in EXPORT_READ_FNS {
        if let Ok(re) = Regex::new(&format!(r"\b{f}\b")) {
            for m in re.find_iter(&code) {
                if !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e) {
                    v.push(format!(
                        "{pkg} {rel} names {f} outside storage's export product (S4.18 T5-1b, INV-WS-40)"
                    ));
                }
            }
        }
    }
    v
}

/// S3.9 slice 5b B2 (nv-stx7's B5, nv-stx5's purpose 45): the requested job's source-context mint and the purpose-45
/// scope constructor ([`JOB_SOURCE_FNS`]) are named in product code only by the requested feed's mint module
/// ([`JOB_SOURCE_CALLERS`]); their definers, a test target and a `#[cfg(test)]` item are not product callers.
fn job_source_call_violations(pkg: &str, rel: &str, text: &str, test: bool) -> Vec<String> {
    let mut v = Vec::new();
    if pkg == KERNEL
        || pkg == LB_METER_DEFINER
        || test
        || is_dev_target(rel)
        || JOB_SOURCE_CALLERS.contains(&(pkg, rel))
    {
        return v;
    }
    let code = scan_code(text);
    let spans = cfg_test_spans(&code);
    for f in JOB_SOURCE_FNS {
        if let Ok(re) = Regex::new(&format!(r"\b{f}\b")) {
            for m in re.find_iter(&code) {
                if !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e) {
                    v.push(format!(
                        "{pkg} {rel} names {f} outside the requested feed's mint module (S3.9 slice 5b B2, \
                         INV-WS-40)"
                    ));
                }
            }
        }
    }
    v
}

/// S4.20 slice 1 (XO, 16 November 2026): the LbAdapter meter scope's constructor ([`LB_METER_FNS`]) is named in
/// product code only by CP-019's adapter meter path ([`LB_METER_CALLERS`]); the package that defines it, a test target
/// and a `#[cfg(test)]` item are not product callers. Storage, which links CP-019 and so compiles the constructor, is
/// refused like every other package.
fn lb_meter_call_violations(pkg: &str, rel: &str, text: &str, test: bool) -> Vec<String> {
    let mut v = Vec::new();
    if pkg == LB_METER_DEFINER
        || test
        || is_dev_target(rel)
        || LB_METER_CALLERS.contains(&(pkg, rel))
    {
        return v;
    }
    let code = scan_code(text);
    let spans = cfg_test_spans(&code);
    for f in LB_METER_FNS {
        if let Ok(re) = Regex::new(&format!(r"\b{f}\b")) {
            for m in re.find_iter(&code) {
                if !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e) {
                    v.push(format!(
                        "{pkg} {rel} names {f} outside CP-019's adapter meter path (S4.20, SEAM-03 INV-MD-61)"
                    ));
                }
            }
        }
    }
    v
}

/// S85 (nv-stx5's SEAM-03 owner ruling of 19 November 2026): the BindingState scope's constructor
/// ([`BINDING_STATE_FNS`]) is named in product code only by storage's binding state store ([`BINDING_STATE_CALLERS`]);
/// the package that defines it, a test target and a `#[cfg(test)]` item are not product callers. Every other file,
/// CP-019's included, is refused: a scope of a binding no broker session serves is never built.
fn binding_state_call_violations(pkg: &str, rel: &str, text: &str, test: bool) -> Vec<String> {
    let mut v = Vec::new();
    if pkg == BINDING_STATE_DEFINER
        || test
        || is_dev_target(rel)
        || BINDING_STATE_CALLERS.contains(&(pkg, rel))
    {
        return v;
    }
    let code = scan_code(text);
    let spans = cfg_test_spans(&code);
    for f in BINDING_STATE_FNS {
        if let Ok(re) = Regex::new(&format!(r"\b{f}\b")) {
            for m in re.find_iter(&code) {
                if !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e) {
                    v.push(format!(
                        "{pkg} {rel} names {f} outside storage's binding state store (S85, SEAM-03 INV-MD-02)"
                    ));
                }
            }
        }
    }
    v
}

/// P9 9b-2 (nv-stx's SEAM-02 ruling on Q3 (a), condition 2): the first tenant's pair is drawn in one place. Refused
/// outside the kernel's [`BOOTSTRAP_FUNNEL`]: an `ids::mint` turbofish naming a [`BOOTSTRAP_KINDS`] kind (any target,
/// tests included); and, in product code, a call of a [`BOOTSTRAP_FUNNEL_FNS`] function from a file not in
/// [`BOOTSTRAP_CALLERS`]. (9b-2, #1769 review M1) In the kernel, where the funnel scan reads no kind row, also any
/// turbofish naming a [`BOOTSTRAP_KINDS`] kind (any callee), and an `ids::mint` whose kind is not a concrete registry
/// kind marker (`_`, a type parameter, a macro metavariable), which could infer or carry the pair.
///
/// (S3.6 slice 1a, nv-stx's Q1 ruling) The kernel's [`TENANT_CREATE_FUNNEL`] may draw the TenantKind, never the
/// NamespaceKind (every other rule above holds there too), and its [`TENANT_CREATE_FUNNEL_FNS`] are named in product code
/// only by [`TENANT_CREATE_CALLERS`].
///
/// (S3.6 slice 1b, nv-stx's Q1 YES) The funnel may also draw the NamespaceKind, but only inside its one
/// [`NAMESPACE_CREATE_DRAW_FN`], which never draws a TenantKind; its [`NAMESPACE_CREATE_FUNNEL_FNS`] are named in product
/// code only by [`NAMESPACE_CREATE_CALLERS`].
fn bootstrap_pair_violations(
    pkg: &str,
    rel: &str,
    text: &str,
    test: bool,
    layers: &Layers,
) -> Vec<String> {
    let mut v = Vec::new();
    if pkg == KERNEL && rel == BOOTSTRAP_FUNNEL {
        return v;
    }
    // SEAM-02 INV-DM-32: (S3.6 slice 1a) the tenant-create funnel draws a tenant, and (S3.6 slice 1b) a namespace in
    // its one namespace draw fn only (checked below)
    let tenant_funnel = pkg == KERNEL && rel == TENANT_CREATE_FUNNEL;
    let refused: &[&str] = if tenant_funnel { &[] } else { &BOOTSTRAP_KINDS };
    let code = scan_code(text);
    if tenant_funnel {
        v.extend(funnel_draw_fn_violations(rel, &code));
    }
    if let Ok(re) = Regex::new(r"\bids\s*::\s*mint\b") {
        for m in re.find_iter(&code) {
            let named = turbofish_at(&code, m.end()).is_some_and(|args| {
                args.iter()
                    .any(|a| last_segment(a).is_some_and(|k| refused.contains(&k)))
            });
            if named {
                v.push(format!(
                    "{pkg} {rel} draws a {} kind outside {KERNEL} {BOOTSTRAP_FUNNEL} (P9 9b-2, INV-DM-32)",
                    refused.join(" or ")
                ));
            }
        }
    }
    if pkg == KERNEL || pkg == BOOTSTRAP_MINT_GRANTEE {
        v.extend(pair_kind_violations(pkg, rel, &code, layers, refused));
    }
    if test || is_dev_target(rel) {
        return v;
    }
    let spans = cfg_test_spans(&code);
    let mut names = |fns: &[&str], why: &str| {
        for f in fns {
            if let Ok(re) = Regex::new(&format!(r"\b{f}\b")) {
                for m in re.find_iter(&code) {
                    if !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e) {
                        v.push(format!(
                            "{pkg} {rel} names {f} outside its listed callers ({why})"
                        ));
                    }
                }
            }
        }
    };
    if !BOOTSTRAP_CALLERS.contains(&(pkg, rel)) {
        names(&BOOTSTRAP_FUNNEL_FNS, "P9 9b-2");
    }
    if !tenant_funnel && !TENANT_CREATE_CALLERS.contains(&(pkg, rel)) {
        names(&TENANT_CREATE_FUNNEL_FNS, "S3.6 slice 1a");
    }
    if !tenant_funnel && !NAMESPACE_CREATE_CALLERS.contains(&(pkg, rel)) {
        names(&NAMESPACE_CREATE_FUNNEL_FNS, "S3.6 slice 1b");
    }
    v
}

/// (S3.6 slice 1b) In the tenant-create funnel's scanned `code`: an `ids::mint` naming the NamespaceKind outside the
/// body of [`NAMESPACE_CREATE_DRAW_FN`], and one naming the TenantKind inside it (one draw fn per kind; a missing or
/// second namespace draw fn leaves every namespace draw outside a span, so it fails closed).
fn funnel_draw_fn_violations(rel: &str, code: &str) -> Vec<String> {
    let mut v = Vec::new();
    let span = fn_body_spans(code, NAMESPACE_CREATE_DRAW_FN);
    let one = match span.as_slice() {
        [s] => Some(*s),
        _ => None,
    };
    let inside = |at: usize| one.is_some_and(|(s, e)| s <= at && at <= e);
    let Ok(re) = Regex::new(r"\bids\s*::\s*mint\b") else {
        return v;
    };
    for m in re.find_iter(code) {
        let Some(args) = turbofish_at(code, m.end()) else {
            continue;
        };
        let names = |k: &str| args.iter().any(|a| last_segment(a) == Some(k));
        if names("NamespaceKind") && !inside(m.start()) {
            v.push(format!(
                "{KERNEL} {rel} draws a NamespaceKind outside its one {NAMESPACE_CREATE_DRAW_FN} (S3.6 slice 1b, \
                 INV-DM-32)"
            ));
        }
        if names("TenantKind") && inside(m.start()) {
            v.push(format!(
                "{KERNEL} {rel} draws a TenantKind inside {NAMESPACE_CREATE_DRAW_FN} (S3.6 slice 1b, INV-DM-32)"
            ));
        }
    }
    v
}

/// The `(open, close)` brace offsets of every `fn name` body in scanned `code` (a declaration without a body has none).
fn fn_body_spans(code: &str, name: &str) -> Vec<(usize, usize)> {
    let Ok(re) = Regex::new(&format!(r"\bfn\s+{name}\b")) else {
        return Vec::new();
    };
    let b = code.as_bytes();
    let mut out = Vec::new();
    for m in re.find_iter(code) {
        let Some(open) = b[m.end()..]
            .iter()
            .position(|&c| c == b'{' || c == b';')
            .map(|p| m.end() + p)
        else {
            continue;
        };
        if b[open] != b'{' {
            continue;
        }
        let mut depth = 0usize;
        for (k, &c) in b.iter().enumerate().skip(open) {
            match c {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        out.push((open, k));
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// (9b-2, #1769 review M1) In the kernel outside the funnel and in nv-stx-storage, whose marker admits the pair under
/// `bootstrap-mint`, over scanned `code`: a turbofish naming the pair on any callee (a generic helper such as
/// `mint_bytes::<TenantKind>()` included). Then, in the kernel, an `ids::mint` without a concrete registry kind
/// marker; in storage, an `ids::mint::<Storage, _>` (an inferred kind) and a function generic over an `IssuedBy`
/// kind that returns a `TypedId` (its kind could be inferred as the pair at a call without a turbofish).
/// `refused` is [`BOOTSTRAP_KINDS`], or (S3.6 slice 1a) the NamespaceKind alone in the tenant-create funnel.
fn pair_kind_violations(
    pkg: &str,
    rel: &str,
    code: &str,
    layers: &Layers,
    refused: &[&str],
) -> Vec<String> {
    let mut v = Vec::new();
    let names_pair = |args: &[String]| {
        args.iter().any(|a| {
            Regex::new(r"[A-Za-z_][A-Za-z0-9_]*")
                .is_ok_and(|w| w.find_iter(a).any(|m| refused.contains(&m.as_str())))
        })
    };
    if let Ok(re) = Regex::new(r"::\s*<") {
        for m in re.find_iter(code) {
            if turbofish_at(code, m.start()).is_some_and(|a| names_pair(&a)) {
                v.push(format!(
                    "{pkg} {rel} names a {} turbofish outside {KERNEL} {BOOTSTRAP_FUNNEL} (P9 9b-2, #1769 M1)",
                    refused.join(" or ")
                ));
            }
        }
    }
    if pkg != KERNEL {
        if let Ok(re) = Regex::new(r"\bids\s*::\s*mint\b") {
            for m in re.find_iter(code) {
                let inferred = turbofish_at(code, m.end()).is_some_and(|a| match a.as_slice() {
                    [_, k] => last_segment(k) == Some("_"),
                    _ => false,
                });
                if inferred {
                    v.push(format!(
                        "{pkg} {rel} calls ids::mint with an inferred kind (`_` can be inferred as the first \
                         tenant's pair; P9 9b-2, #1769 M1)"
                    ));
                }
            }
        }
        if let Ok(re) = Regex::new(r"\bfn\s+\w+\s*<[^{]*\bIssuedBy\b[^{]*->[^{]*\bTypedId\b") {
            for _ in re.find_iter(code) {
                v.push(format!(
                    "{pkg} {rel} has a function generic over an IssuedBy kind that returns a TypedId (its kind can \
                     be inferred as the first tenant's pair; return the bytes, P9 9b-2, #1769 M1)"
                ));
            }
        }
        return v;
    }
    if let Ok(re) = Regex::new(r"\bids\s*::\s*mint\b") {
        for m in re.find_iter(code) {
            let concrete = turbofish_at(code, m.end()).is_some_and(|a| match a.as_slice() {
                [_, k] => {
                    !k.contains('$')
                        && last_segment(k)
                            .is_some_and(|n| n != "_" && layers.kinds.marker(n).is_some())
                }
                _ => false,
            });
            if !concrete {
                v.push(format!(
                    "{pkg} {rel} calls ids::mint without a concrete kind marker outside {BOOTSTRAP_FUNNEL} (an \
                     inferred or generic kind can draw the first tenant's pair; P9 9b-2, #1769 M1)"
                ));
            }
        }
    }
    v
}

/// SEAM-01 INV-WS-40 (0.53, nv-stx7 L1 on #614): the funnel file `src/ids.rs` is not read by the funnel's own scans,
/// so its product code (outside `#[cfg(test)]` items) is held to its shape: one function, `pub fn mint`, and one route
/// to `TypedId::generate`, inside `mint`'s body. A second public function there, or a second draw, would pass every
/// other scan.
pub fn kernel_ids_shape_violations(src: &str, layers: &Layers) -> Vec<String> {
    let code = scan_code(src);
    let b = code.as_bytes();
    let spans = cfg_test_spans(&code);
    let product = |at: usize| !spans.iter().any(|&(s, e)| s <= at && at <= e);
    let mut v = Vec::new();
    let mut mint_body = None;
    if let Ok(re) = Regex::new(r"\bfn\b") {
        let fns: Vec<usize> = re
            .find_iter(&code)
            .map(|m| m.start())
            .filter(|&at| product(at))
            .collect();
        let named_mint = |at: usize| {
            Regex::new(r"^fn\s+mint\b").is_ok_and(|r| code.get(at..).is_some_and(|t| r.is_match(t)))
        };
        let public = |at: usize| {
            Regex::new(r"\bpub\s*$").is_ok_and(|r| {
                code.get(at.saturating_sub(16)..at)
                    .is_some_and(|t| r.is_match(t))
            })
        };
        match fns.as_slice() {
            [at] if named_mint(*at) && public(*at) => {
                mint_body = code
                    .get(*at..)
                    .and_then(|t| t.find('{'))
                    .map(|o| brace_span(b, at + o));
            }
            _ => v.push(format!(
                "nv-stx-kernel {KERNEL_IDS} declares {} function(s) in product code; the funnel file holds exactly \
                 one, `pub fn mint` (SEAM-01 0.53, nv-stx7 L1)",
                fns.len()
            )),
        }
    }
    let routes: Vec<usize> = generate_routes(&code, &layers.kinds)
        .into_iter()
        .map(|(at, _)| at)
        .filter(|&at| product(at))
        .collect();
    let in_mint = |at: usize| mint_body.is_some_and(|(s, e)| s < at && at < e);
    if routes.len() != 1 || !routes.iter().all(|&at| in_mint(at)) {
        v.push(format!(
            "nv-stx-kernel {KERNEL_IDS} reaches TypedId::generate {} time(s) in product code, not once inside `mint` \
             (SEAM-01 0.53, nv-stx7 L1)",
            routes.len()
        ));
    }
    // the name `mint` stands once, in its declaration: a re-export (`pub use self::mint as draw;`) or an exported
    // macro calling it (`#[macro_export] macro_rules! d { … $crate::ids::mint::<$crate::ids::Lb, K>(…) … }`) declares
    // no function and no second draw, yet hands every caller a fixed issuer under a name the per-package scans do not
    // read (/check-your-work on #614: both compiled in nv-stx-agent; the macro passed check-layers)
    if let Ok(re) = Regex::new(r"\bmint\b") {
        let uses = re.find_iter(&code).filter(|m| product(m.start())).count();
        if uses != 1 {
            v.push(format!(
                "nv-stx-kernel {KERNEL_IDS} names `mint` {uses} time(s) in product code, not once in its declaration: \
                 a re-export or a macro would hand out the minter under a name the scans do not read (SEAM-01 0.53, \
                 nv-stx7 L1, /check-your-work)"
            ));
        }
    }
    v
}

/// SEAM-01 0.53: `[mint.kernel-kinds]` names only kernel-linked artifact packages (their `[artifacts]` row lists
/// `nv-stx-kernel`), each row is `["*"]` or active DM registry codes of kernel-issued kinds, the DM registry is loaded,
/// and the retired `[mint.kind-codes]` excerpt does not come back.
fn check_kernel_kinds_table(layers: &Layers) -> Findings {
    let mut f = Findings::default();
    if layers.kinds.is_empty() {
        f.err(
            "INV-WS-40: the DM ID-kind registry is not loaded, so no TypedId::generate or ids::mint kind can be \
             resolved (fail closed)",
        );
    }
    if layers.mint.contains_key("kind-codes") {
        f.err(
            "INV-WS-40: [mint.kind-codes] was retired in SEAM-01 0.53; the call-site scans resolve names through the \
             DM registry (schemas/records/dm/id-kinds.v1.json)",
        );
    }
    let codes: BTreeSet<u16> = layers
        .kinds
        .aliases
        .values()
        .filter(|(_, a)| *a)
        .map(|(c, _)| *c)
        .collect();
    for (pkg, row) in layers.kernel_kinds() {
        if !layers
            .artifacts
            .get(&pkg)
            .is_some_and(|a| a.iter().any(|d| d == KERNEL))
        {
            f.err(format!(
                "INV-WS-40: [mint.kernel-kinds] names {pkg}, which is not a kernel-linked [artifacts] package"
            ));
        }
        if row.iter().any(|c| c == "*") {
            if row.len() != 1 {
                f.err(format!(
                    "INV-WS-40: [mint.kernel-kinds] {pkg}: \"*\" stands alone"
                ));
            }
            continue;
        }
        if row.is_empty() {
            f.err(format!(
                "INV-WS-40: [mint.kernel-kinds] {pkg} has an empty row; remove it"
            ));
        }
        for c in &row {
            let ok = parse_code(c)
                .and_then(|x| u16::try_from(x).ok())
                .is_some_and(|x| codes.contains(&x) && !c.contains('-'));
            if !ok {
                f.err(format!(
                    "INV-WS-40: [mint.kernel-kinds] {pkg}: {c} is not one active DM registry kind code"
                ));
            }
        }
    }
    f
}

/// The test-only constructors of each `[mint.dev-only]` sealed feature (SEAM-01 0.39, §3.5, INV-WS-40), as (feature,
/// type, associated function): the constructor the feature exposes. The edge seal alone is not enough: once a
/// grantee's `[dev-dependencies]` enable the feature, Cargo unifies it into every crate of a build that also compiles
/// that grantee's tests (`cargo test --workspace`, `cargo check -p nv-stx-lb -p nv-stx-storage --tests`), so product
/// code naming the constructor would compile there and only fail in a lone or `dist` build (#463 review, nv-stx7,
/// 3 November 2026). Every sealed feature needs a row here (`ct_ws_23_every_dev_only_seal_has_a_call_site_rule`), and
/// since 0.49 a row names its constructor, so a seal whose constructor is not `for_test` (`BedCa::new`) is scanned
/// under its own name rather than vacuously for a `for_test` that does not exist.
pub const DEV_ONLY_CONSTRUCTORS: &[(&str, &str, &str)] = &[
    ("nv-stx-metadata/test-doubles", "MetadataScope", "for_test"),
    (
        "nv-stx-kernel/test-doubles",
        "AuthenticatedNamespaceAuthority",
        "for_test",
    ),
    // since SEAM-01 0.49: D9-0's session peer, behind the same kernel feature (D36 D9-1 plan §2.3)
    (
        "nv-stx-kernel/test-doubles",
        "AuthenticatedPeer",
        "for_test",
    ),
    // D36 P5-3d-3a: the kernel's acceptance for the issuer's tests (CT-AUZ-68), behind the same kernel feature
    ("nv-stx-kernel/test-doubles", "AcceptedDecision", "for_test"),
    (
        "nv-stx-cp-019-tikv-metadata/test-doubles",
        "LbAdapterFixture",
        "for_test",
    ),
    // since SEAM-01 0.49: the bed tests' scratch CA (SEAM-13 §3.15a), whose only constructor is `new`
    ("nv-stx-identity/bed-test-pki", "BedCa", "new"),
    // since SEAM-01 0.58: the agent's prober under an injected root (SEAM-19 §3.27). No grantee, so only the owner
    // (nv-stx-agent) may name it; the row bites on an `include!`/`#[path]` of probe.rs from another package
    (
        "nv-stx-agent/bed-probe-root",
        "PlatformProber",
        "bed_probe_root",
    ),
];

/// Whether `rel` (a path relative to its package directory) is a dev-only target: integration tests, benches and
/// examples are compiled only with `[dev-dependencies]`.
fn is_dev_target(rel: &str) -> bool {
    ["tests/", "benches/", "examples/"]
        .iter()
        .any(|d| rel.starts_with(d))
}

/// The byte spans of `code` (already stripped of comments and literals) covered by an inline `#[cfg(test)]` item:
/// the attribute, any further attributes, and the item up to its matching closing brace. An attribute that reaches a
/// `;` first (an out-of-line `mod x;`) covers no span here; `test_only_src_files` follows those.
fn cfg_test_spans(code: &str) -> Vec<(usize, usize)> {
    cfg_test_spans_where(code, |_, _| true)
}

/// SEAM-01 INV-WS-62 (d): [`cfg_test_spans`] for the attestation literal rule, where a `#[cfg(test)]` covers a span only
/// when it is attached to an item: after its further attributes, any visibility (`pub`, `pub(…)`) and `async`, `unsafe`,
/// `extern`, `default` or `safe`, the next word is `mod`, `fn`, `impl`, `const`, `static`, `struct`, `enum` or `trait`.
/// On a struct field, an enum variant, a match arm or a statement it covers nothing, because the first brace after it
/// can open the NEXT item, whose product literals would then escape (fail closed). The other callers keep
/// [`cfg_test_spans`] unchanged.
fn cfg_test_item_spans(code: &str) -> Vec<(usize, usize)> {
    cfg_test_spans_where(code, starts_item)
}

/// Whether the stripped code `b` at `i` starts an item that [`cfg_test_item_spans`] honours a `#[cfg(test)]` on.
fn starts_item(b: &[u8], mut i: usize) -> bool {
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let s = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
            i += 1;
        }
        match b.get(s..i).unwrap_or_default() {
            b"pub" => {
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b.get(j) == Some(&b'(') {
                    match b.get(j..).and_then(|r| r.iter().position(|&c| c == b')')) {
                        Some(p) => i = j + p + 1,
                        None => return false,
                    }
                }
            }
            b"async" | b"unsafe" | b"extern" | b"default" | b"safe" => {}
            b"mod" | b"fn" | b"impl" | b"const" | b"static" | b"struct" | b"enum" | b"trait" => {
                return true;
            }
            _ => return false,
        }
    }
}

/// [`cfg_test_spans`] with `accept(code, i)` deciding, at the first byte after the attributes, whether a `#[cfg(test)]`
/// may cover a span at all.
fn cfg_test_spans_where(code: &str, accept: impl Fn(&[u8], usize) -> bool) -> Vec<(usize, usize)> {
    let Ok(re) = Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]") else {
        return Vec::new();
    };
    let b = code.as_bytes();
    let mut spans = Vec::new();
    for m in re.find_iter(code) {
        let mut i = m.end();
        // skip further attributes `#[...]`
        loop {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && b[i] == b'#' {
                while i < b.len() && b[i] != b']' {
                    i += 1;
                }
                i += 1;
            } else {
                break;
            }
        }
        if !accept(b, i) {
            continue;
        }
        let Some(open) = b[i.min(b.len())..]
            .iter()
            .position(|&c| c == b'{' || c == b';')
            .map(|p| i + p)
        else {
            continue;
        };
        if b[open] != b'{' {
            continue;
        }
        let mut depth = 0usize;
        let mut end = None;
        for (k, &c) in b.iter().enumerate().skip(open) {
            match c {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        // an unbalanced item covers nothing (fail closed)
        if let Some(end) = end {
            spans.push((m.start(), end));
        }
    }
    spans
}

/// The `src/` files of one package that only `#[cfg(test)]` builds compile: the targets of `#[cfg(test)] mod x;`
/// declarations (with or without `#[path = "..."]`), and every file below such a module, minus any file that a
/// declaration without `#[cfg(test)]` also reaches (a product build compiles it). `files` are (path relative to the
/// package directory, raw source). Declarations are found in stripped code, so a commented-out `#[cfg(test)] mod x;`
/// marks nothing. An unresolvable declaration (an inline parent module, an unusual `#[path]`) marks nothing either,
/// so its file stays product code (fail closed).
pub fn test_only_src_files(files: &[(String, String)]) -> BTreeSet<String> {
    let Ok(re) = Regex::new(
        r"((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;",
    ) else {
        return BTreeSet::new();
    };
    let Ok(cfg_test) = Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]") else {
        return BTreeSet::new();
    };
    let Ok(path_re) = Regex::new(r#"path\s*=\s*"([^"]+)""#) else {
        return BTreeSet::new();
    };
    // (declaring file, under #[cfg(test)], target candidates)
    let mut decls: Vec<(String, bool, Vec<String>)> = Vec::new();
    for (rel, raw) in files.iter().filter(|(r, _)| r.starts_with("src/")) {
        // a `mod\u{200E}x;` product declaration must still count, or `x.rs` would read as test-only (MED-1 P4)
        let code = strip_rust_noncode(&map_rust_whitespace(raw));
        let p = Path::new(rel);
        let dir = p.parent().unwrap_or(Path::new(""));
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        let mod_dir = if ["lib.rs", "main.rs", "mod.rs"].contains(&fname) {
            dir.to_path_buf()
        } else {
            dir.join(stem)
        };
        for c in re.captures_iter(&code) {
            let (Some(attrs), Some(name)) = (c.get(1), c.get(2)) else {
                continue;
            };
            let is_test = cfg_test.is_match(attrs.as_str());
            // the attribute text is read from the raw source at the same offsets (stripping keeps byte positions)
            let raw_attrs = raw.get(attrs.start()..attrs.end()).unwrap_or_default();
            let targets: Vec<String> = match path_re.captures(raw_attrs).and_then(|pc| pc.get(1)) {
                Some(pv) => vec![dir.join(pv.as_str()).to_string_lossy().into_owned()],
                None => {
                    let n = name.as_str();
                    vec![
                        mod_dir
                            .join(format!("{n}.rs"))
                            .to_string_lossy()
                            .into_owned(),
                        mod_dir
                            .join(n)
                            .join("mod.rs")
                            .to_string_lossy()
                            .into_owned(),
                    ]
                }
            };
            decls.push((rel.clone(), is_test, targets));
        }
    }
    let direct: BTreeSet<String> = decls
        .iter()
        .filter(|d| d.1)
        .flat_map(|d| d.2.iter().cloned())
        .collect();
    // the file itself, or a module file of one of its ancestor directories (`a.rs` or `a/mod.rs` for `a/...`)
    let below_test = |r: &str| {
        direct.contains(r)
            || Path::new(r).ancestors().skip(1).any(|a| {
                let a_str = a.to_string_lossy();
                direct.contains(&format!("{a_str}.rs"))
                    || direct.contains(&format!("{a_str}/mod.rs"))
            })
    };
    // a plain `mod x;` reaches product builds only when its declaring file is itself product code
    let product: BTreeSet<String> = decls
        .iter()
        .filter(|d| !d.1 && !below_test(&d.0))
        .flat_map(|d| d.2.iter().cloned())
        .collect();
    files
        .iter()
        .map(|(r, _)| r)
        .filter(|r| r.starts_with("src/") && !product.contains(*r) && below_test(r))
        .cloned()
        .collect()
}

/// SEAM-01 INV-WS-40 (0.39): where `pkg` may name a `[mint.dev-only]` constructor (the row's `<Type>::<ctor>`, 0.49;
/// `for_test` for every seal but `BedCa::new`). The owner may
/// anywhere (its own definition and tests). A grantee may only in dev-only code: `tests/`, `benches/`, `examples/`, a
/// test-only `src/` file, or an inline `#[cfg(test)]` item. Every other package may never. Renaming the type (`Type
/// as X`, `type X = Type`) is refused outside the owner, because a renamed path escapes the scan. `rel` is the file's
/// path relative to the package directory.
pub fn dev_only_constructor_violations(
    pkg: &str,
    rel: &str,
    src: &str,
    test_only_file: bool,
    layers: &Layers,
) -> Vec<String> {
    let grants = layers.dev_only_grants();
    let code = scan_code(src);
    let spans = cfg_test_spans(&code);
    let mut v = Vec::new();
    for (sealed, ty, ctor) in DEV_ONLY_CONSTRUCTORS {
        let owner = sealed.split_once('/').map_or(*sealed, |(o, _)| o);
        if pkg == owner {
            continue;
        }
        let granted = grants
            .get(*sealed)
            .is_some_and(|g| g.iter().any(|x| x == pkg));
        // SEAM-01 INV-WS-40: (0.62, after the rebase onto e448fe34) in a grantee's whole-test file, which may reach the
        // constructor by any route, the type named only as a generic argument of a readable alias's right-hand side is
        // no rename (`type FxHost = MetaHost<&'static LbAdapterFixture>;` in nv-stx-storage's
        // `src/meta_host/tests.rs`, #656); a `use … as`, an alias whose path or own generics name it, and an unreadable
        // alias are still renames there, and everywhere else the whole-item rule decides
        let grantee_test_file = granted && (is_dev_target(rel) || test_only_file);
        let renamed = if grantee_test_file {
            renames_beyond_generic_args(&code, ty)
        } else {
            renames(&code, ty)
        };
        if renamed {
            v.push(format!(
                "{pkg} renames {ty}; the {sealed} constructor is checked by name, so no alias is allowed"
            ));
        }
        // every route to the constructor: the type's path, a qualified path, an `impl … for` the type (`Self::`), and a
        // macro metavariable (`$t::ctor`, `<$t>::ctor`), whose type the scan cannot see (#463 review F2). SEAM-01 0.49:
        // the row's own constructor, never a hardwired `for_test`
        let mut sites = sealed_ctor_sites(&code, ty, ctor);
        sites.extend(
            metavar_ctor_sites(&code, ctor)
                .into_iter()
                .map(|s| (s, "a macro metavariable")),
        );
        for (at, form) in sites {
            let in_test = is_dev_target(rel)
                || test_only_file
                || spans.iter().any(|&(s, e)| s <= at && at <= e);
            if !granted || !in_test {
                v.push(format!(
                    "{pkg} reaches {ty}::{ctor} ({form}) outside dev-only code ({sealed}: only the tests, \
                     benches and examples of {:?}, and #[cfg(test)] code)",
                    grants.get(*sealed).cloned().unwrap_or_default()
                ));
            }
        }
    }
    // SEAM-01 INV-WS-40: (0.62, plan §8.2, /check-your-plan HIGH-1 and MED-1 on 543cdfe1) a distinctive dev-only
    // constructor name (every one but `new`) is refused on any receiver in product code: the type of `<(Ty)>::ctor`,
    // `<<I as IntoIterator>::Item>::ctor` or `T::Item::ctor` is not text the scan reads, the name is
    v.extend(dev_only_name_sites(pkg, rel, &code, &spans, test_only_file));
    v
}

/// SEAM-01 0.62 (plan §8.2): every `::ctor` or `.ctor` of `code` (already [`scan_code`] text) in product code, for each
/// distinctive constructor name of [`DEV_ONLY_CONSTRUCTORS`] (every one but `new`), whatever the receiver. Product code
/// is any file that is not a dev target, not a test-only file and not inside a `#[cfg(test)]` span. The one receiver
/// read is a row owner's own (0.62 §8.8): one of its row types written bare (`Own::ctor`) or by a root-anchored module
/// path (`crate::`, `self::`, `super::`, a leading `::`); every other receiver, `Self` and an unrooted path included,
/// is refused. In test code the type-named routes of [`dev_only_constructor_violations`] still apply.
fn dev_only_name_sites(
    pkg: &str,
    rel: &str,
    code: &str,
    spans: &[(usize, usize)],
    test_only_file: bool,
) -> Vec<String> {
    if is_dev_target(rel) || test_only_file {
        return Vec::new();
    }
    let owner_of = |s: &str| s.split_once('/').map_or(s, |(o, _)| o).to_owned();
    let names: BTreeSet<&str> = DEV_ONLY_CONSTRUCTORS
        .iter()
        .map(|(_, _, c)| *c)
        .filter(|c| *c != "new")
        .collect();
    let mut out = Vec::new();
    let b = code.as_bytes();
    // SEAM-01 INV-WS-40: (0.62 §8.8, the two-strike reframe after the gates on 64fd380a) the owner's receiver is read
    // by where its path starts, never by which impl or generic parameter list surrounds it. Walking back from the own
    // type over `ident ::` (white space between), the path's leftmost segment is the root: none (the bare form), or
    // `crate`, `self`, `super` or a leading `::`, every segment after it a lower-case-led ASCII identifier (`super`
    // may follow `self` or `super`). Rust never resolves a generic parameter, `Self` or an associated type through such
    // a root (E0433, E0223), so `Self::ctor`, `m::Own::ctor` and `P::Own::ctor` are refused, whatever surrounds them.
    // The root itself starts like a bare name: not after a `$` (a `$super`/`$self` metavariable, also with white space
    // or a comment after the `$`), a non-ASCII byte, or a `>` other than in `=>`/`->`.
    // SEAM-01 INV-WS-40: (0.62 §8.9, the gates on ccee27b4) nor after a token a macro can supply in front of it: a
    // repetition's operator (`*`, `+`, `?`), a group's close (`)`, `]`: never before a written path, and paste's
    // `[<$s>]`), or a metavariable (an identifier after `$`, `$c LbAdapterFixture::…`); a leading `::` needs a segment
    let rooted_receiver_start = |own_at: usize| {
        let mut segs: Vec<&str> = Vec::new();
        let mut s = own_at;
        let mut global = false;
        loop {
            let e = skip_ws_back(b, s);
            if e >= 2 && &b[e - 2..e] == b"::" {
                match ident_before(code, e - 2) {
                    Some((seg, s2)) => {
                        segs.push(seg);
                        s = s2;
                    }
                    None => {
                        global = true;
                        s = e - 2;
                        break;
                    }
                }
            } else {
                break;
            }
        }
        segs.reverse();
        let lower = |x: &&str| x.is_ascii() && x.starts_with(|c: char| c.is_ascii_lowercase());
        let path_ok = match segs.split_first() {
            None => !global,
            Some((root, rest)) if global => {
                lower(root)
                    && !matches!(*root, "crate" | "self" | "super")
                    && rest
                        .iter()
                        .all(|x| lower(x) && !matches!(*x, "crate" | "self" | "super"))
            }
            Some((root, rest)) => {
                matches!(*root, "crate" | "self" | "super")
                    && rest.iter().enumerate().all(|(i, x)| {
                        if *x == "super" {
                            segs[..=i].iter().all(|y| matches!(*y, "self" | "super"))
                        } else {
                            lower(x) && !matches!(*x, "crate" | "self" | "Self")
                        }
                    })
            }
        };
        let p = skip_ws_back(b, s);
        let metavariable = || {
            ident_before(code, p).is_some_and(|(_, st)| {
                let q = skip_ws_back(b, st);
                q > 0 && b[q - 1] == b'$'
            })
        };
        let start_ok = p == 0
            || (b[p - 1].is_ascii()
                && !matches!(b[p - 1], b'$' | b'*' | b'+' | b'?' | b')' | b']')
                && (b[p - 1] != b'>' || (p >= 2 && matches!(b[p - 2], b'=' | b'-')))
                && !metavariable());
        path_ok && start_ok
    };
    for ctor in names {
        // SEAM-01 INV-WS-40: (0.62, re-verify of 251c0683; §8.8) an owner is exempt for its own types only: a site whose
        // receiver is one of them (`Own::ctor`, read as a whole identifier), bare or root-anchored, passes; any other
        // receiver, `Self`, an unrooted path, a qualified path or a method call is refused like a non-owner's (CP-019
        // owns `LbAdapterFixture`, never `MetadataScope`)
        let own: Vec<&str> = DEV_ONLY_CONSTRUCTORS
            .iter()
            .filter(|(s, _, c)| *c == ctor && owner_of(s) == pkg)
            .map(|(_, t, _)| *t)
            .collect();
        let Ok(re) = Regex::new(&format!(r"(?:::|\.)\s*{ctor}\b")) else {
            out.push(format!("{pkg} has a `{ctor}` route the scan cannot read"));
            continue;
        };
        // the receiver right before `::ctor` is a whole identifier naming an own type, and its path is bare or
        // root-anchored ([`rooted_receiver_start`] above): `<W<MetadataScope> as Pick>::LbAdapterFixture::for_test`,
        // `Self::for_test`, `test_doubles::LbAdapterFixture::for_test` and `$super::LbAdapterFixture::for_test` are
        // refused
        let own_receiver = |at: usize| {
            !own.is_empty()
                && code.get(at..).is_some_and(|r| r.starts_with("::"))
                && ident_before(code, at)
                    .is_some_and(|(id, s)| own.contains(&id) && rooted_receiver_start(s))
        };
        if re.find_iter(code).any(|m| {
            !spans.iter().any(|&(s, e)| s <= m.start() && m.start() <= e)
                && !own_receiver(m.start())
        }) {
            out.push(format!(
                "{pkg} calls `{ctor}` in product code: a [mint.dev-only] constructor name, refused on any receiver, since \
                 the scan cannot always read the type (`<(Ty)>::{ctor}`, `<<I as IntoIterator>::Item>::{ctor}`)"
            ));
        }
    }
    out
}

/// The byte offsets in `code` (stripped of comments and literals) of every route to the associated function `ctor` of
/// the sealed type `ty`, with the form found (SEAM-01 0.39, INV-WS-40; SEAM-02 INV-DM-32; #463 review F2/F3):
/// `Ty::ctor` with or without a call (a function pointer reaches it too), a qualified path `<path::Ty as Tr>::ctor`,
/// `impl … for Ty`, whose `Self::ctor` names no type, and (0.53, MED-1) `Self::ctor` inside `impl … for $t`, whose type
/// the invocation chooses. A metavariable route is [`metavar_ctor_sites`].
fn sealed_ctor_sites(code: &str, ty: &str, ctor: &str) -> Vec<(usize, &'static str)> {
    // the constructor's name, or a macro metavariable or repetition standing in for it (`Ty::$c`, #463 review F4)
    let name = format!(r"(?:{ctor}\b|\$\s*[A-Za-z_(])");
    // SEAM-01 INV-WS-40: (0.62, plan §8.2, /check-your-plan HIGH-1 on 543cdfe1) a turbofish on the type
    // (`Ty::<>::ctor`), and a qualified path with parentheses or a leading `::` (`<(path::Ty)>::ctor`,
    // `<::path::Ty>::ctor`); generic arguments on the type, two levels deep (`<Ty<>>::ctor`, `<Ty<A<B>>>::ctor`; the
    // re-verify of 251c0683), also after a `::` (`<Ty::<>>::ctor`, `<Ty::<> as Tr>::ctor`; the re-verify of 6002f7fc)
    let generics = r"(?:(?:::\s*)?<[^<>]*(?:<[^<>]*>[^<>]*)*>\s*)?";
    let forms = [
        (
            "a path",
            format!(r"\b{ty}\s*{generics}(?:::\s*<[^<>]*(?:<[^<>]*>[^<>]*)*>\s*)?::\s*{name}"),
        ),
        (
            "a qualified path",
            format!(
                r"<[\s(]*(?:::\s*)?(?:{IDENT}\s*::\s*)*{ty}\b\s*{generics}[^<>]*>\s*::\s*{name}"
            ),
        ),
    ];
    let mut out = Vec::new();
    for (form, pat) in forms {
        if let Ok(re) = Regex::new(&pat) {
            out.extend(re.find_iter(code).map(|m| (m.start(), form)));
        }
    }
    // `impl … for Ty`, its header read with its brackets (SEAM-01 0.62, /check-security MED-1a on #614:
    // `impl Tr<[u8; 2]> for RequestContext` hid from a `[^{;]*` header), `Ty` any segment of the implementing type's path
    out.extend(
        impl_items(code)
            .iter()
            .filter(|i| i.names(ty))
            .map(|i| (i.start, "an impl for the type")),
    );
    // `Self::ctor` (or `Self::$c`), and `<Self>::ctor` / `<Self as Tr>::ctor` (0.62, MED-1b), inside `impl … for $t`,
    // whose type the invocation chooses (SEAM-01 0.53, MED-1)
    if let Ok(re) = Regex::new(&format!(
        r"\bSelf\s*::\s*{name}|<\s*Self\b[^<>]*>\s*::\s*{name}"
    )) {
        for (o, e) in pasted_impl_spans(code) {
            let body = code.get(o..e).unwrap_or_default();
            out.extend(
                re.find_iter(body)
                    .map(|m| (o + m.start(), "Self:: in an impl for a macro metavariable")),
            );
        }
    }
    out
}

/// The offsets of `$t::ctor` and `<$t>::ctor` (a macro metavariable followed by `ctor`): the type is chosen at the call
/// site, out of the scan's sight, so a sealed constructor is never reached through one (#463 review F2).
fn metavar_ctor_sites(code: &str, ctor: &str) -> Vec<usize> {
    Regex::new(&format!(
        r"\$\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:[^<>()\[\]{{}};]*>)?\s*::\s*{ctor}\b"
    ))
    .map(|re| re.find_iter(code).map(|m| m.start()).collect())
    .unwrap_or_default()
}

/// The text the constructor scans read: [`strip_rust_noncode`] (comments and literals blanked), then every raw
/// identifier prefix `r#` blanked, so `RequestContext::r#mint` reads as `RequestContext::mint` (#463 review F5). Raw
/// strings are already blanked, so a remaining `r#` before an identifier is a raw identifier. Byte offsets are kept
/// (two spaces for two bytes), so `#[cfg(test)]` spans computed on this text line up. Before the strip,
/// [`map_rust_whitespace`] turns the whitespace rustc accepts but `\s` and `is_ascii_whitespace` miss (U+000B,
/// U+0085, U+200E, U+200F, U+2028, U+2029) into ASCII spaces, so `CommitId::\u{200E}generate` reads as the call it
/// compiles to (SEAM-01 0.53, /check-security MED-1 P4). Every seal scan reads this text: the INV-WS-40 and CT-DM-12
/// constructor scans, the `[mint.dev-only]` scan, the CT-WS-65 scans and the include and test-only walks.
fn scan_code(src: &str) -> String {
    let code = strip_rust_noncode(&map_rust_whitespace(src));
    Regex::new(r"\br#([A-Za-z_])")
        .map(|re| re.replace_all(&code, "  $1").into_owned())
        .unwrap_or(code)
}

/// Whether `code` renames `ty` (`Ty as X`, `type X = Ty`): a renamed path escapes a name scan.
fn renames(code: &str, ty: &str) -> bool {
    // SEAM-01 INV-WS-40: (0.62, /check-security MED-2 on #614) aliases are read with their brackets ([`type_aliases`])
    // SEAM-01 INV-WS-40: (0.62, plan §8.2) also `use …::Ty::{self as X}`
    Regex::new(&format!(r"\b{ty}(?:\s+as\b|\s*::\s*\{{[^;]*\bself\s+as\b)"))
        .is_ok_and(|re| re.is_match(code))
        || aliases_name(code, ty)
}

/// [`renames`], except that an alias naming `ty` only inside the generic arguments of its readable right-hand side
/// (`type FxHost = MetaHost<&'static Ty>;`) is no rename: a `use … as`, an alias whose path has `ty` as a segment, one
/// that names `ty` in its own generics or a leading `where` clause (`type X<T = Ty> = T;`), a qualified-path right-hand side
/// naming it (`<Wrap<Ty> as Pick>::Out`), a `[<…>]` piece and an alias the reader cannot cut or read as a path still
/// are (SEAM-01 0.62). Only a grantee's whole-test file uses it, where the
/// constructor is allowed on every route.
fn renames_beyond_generic_args(code: &str, ty: &str) -> bool {
    let in_use = Regex::new(&format!(r"\b{ty}(?:\s+as\b|\s*::\s*\{{[^;]*\bself\s+as\b)"))
        .is_ok_and(|re| re.is_match(code));
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(ty))).ok();
    let mentions = |s: &str| word.as_ref().is_none_or(|re| re.is_match(s));
    in_use
        || type_aliases(code).iter().any(|a| {
            let (Some(head), Some(item)) = (
                code.get(a.after_name..a.rhs.0),
                code.get(a.after_name..a.rhs_read.1),
            ) else {
                return true;
            };
            // a qualified-path right-hand side's value is an associated type the scan cannot read (fail closed)
            let rhs = code.get(a.rhs.0..a.rhs_read.1).unwrap_or(item);
            if item.contains("[<") || mentions(head) || (qualified_type(rhs) && mentions(rhs)) {
                return true;
            }
            match &a.path {
                Some(p) => p.iter().any(|s| s == ty),
                None => mentions(item),
            }
        })
}

/// CT-WS-64's rename pattern for `ty`, a regex so that each site's offset can be reported: a `use` (or qualified-path)
/// `Ty as`, a grouped self-rename `Ty::{self as X}` (the form SEAM-01 0.62 added to [`renames`]), and a type alias
/// `type X = path::Ty` (with generics on the alias). [`renames`] itself reads aliases with their brackets since SEAM-01
/// 0.62 (#644); CT-WS-64 keeps this regex, so an alias form only [`renames`] reads is a named CT-WS-64 evasion.
fn rename_pattern(ty: &str) -> String {
    format!(
        r"\b{ty}\s+as\b|\b{ty}\s*::\s*\{{[^;]*\bself\s+as\b|\btype\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*=\s*[A-Za-z0-9_:]*\b{ty}\b"
    )
}

/// The kernel-only constructors of SEAM-02 (INV-DM-32, OD-DM-17; CT-DM-12), as (type, associated function).
pub const KERNEL_ONLY_CONSTRUCTORS: &[(&str, &str)] = &[
    ("RequestContext", "mint"),
    ("RequestContext", "with_resolved"),
    ("ResolvedVersion", "new"),
    ("ObjectVersionIdentity", "new"),
    // since SEAM-02 0.22 (D36 D4a), the capability binding; bytes decode only to `CapabilityBindingClaim`
    ("CapabilityBinding", "new"),
    // B3: the unresolved-Current read binding, the kernel issuer's alone
    ("CapabilityBinding", "new_unresolved_read"),
    // S6.25 (F) D1 (SEAM-14 ruling of 9 November 2026): the read-only outbox grant and its per-page pass, built only by
    // the kernel's `mint_outbox_scan_grant` and `revalidate_outbox_scan` (kernel feature `outbox-scan-mint`)
    ("OutboxScanGrant", "mint"),
    ("OutboxScanPass", "new"),
    // KMS 2e (ii-a1) (SEAM-03 owner's ruling of 13 November 2026): the namespace-profile grant, built only by the
    // kernel's `mint_namespace_profile_grant` (kernel feature `namespace-profile-mint`)
    ("NamespaceProfileGrant", "mint"),
    // S1.18 cluster session verifier step 3 (SEAM-03 owner's ruling of 13 November 2026): the read-only cluster session
    // grant, built only by the kernel's `mint_cluster_session_read_grant` (kernel feature `cluster-session-mint`)
    ("ClusterSessionReadGrant", "mint"),
    // S2.7 task 3 (SEAM-02 owner's ruling of 14 November 2026): the bucket-binding grant, built only by the kernel's
    // `mint_bucket_binding_grant` (kernel feature `bucket-binding-mint`)
    ("BucketBindingGrant", "mint"),
    // S2.7 task 3 slice 1 (SEAM-03 owner's ruling of 14 November 2026): the tenant-installation grant, built only by the
    // kernel's `mint_tenant_installation_grant` (kernel feature `installation-admin-mint`)
    ("TenantInstallationGrant", "mint"),
    // S4.18 B4 (SEAM-03 owner nv-stx5): the backup-policy grant, built only by the kernel's `mint_backup_policy_grant`
    // (kernel feature `backup-policy-mint`)
    ("BackupPolicyGrant", "mint"),
    // S1.18 cluster session issuer (SEAM-03 owner's rulings Q2 and Q3 of 13 November 2026): the account lookup's
    // read-only grant and the session issue's write grant, built only by the kernel's
    // `mint_cluster_account_lookup_grant` and `mint_cluster_session_issue_grant` (kernel feature `cluster-session-mint`)
    ("ClusterAccountLookupGrant", "mint"),
    ("ClusterSessionIssueGrant", "mint"),
    // S4.21 cluster logout (the SEAM-03 co-owner's conditions of 16 November 2026): the session revoke's write grant,
    // built only by the kernel's `mint_cluster_session_revoke_grant` (kernel feature `cluster-session-mint`)
    ("ClusterSessionRevokeGrant", "mint"),
    // S4.21 evaluate (SEAM-03 owner's ruling of 14 November 2026, item 1): the read-only namespace authorization grant,
    // built only by the kernel's `mint_namespace_authz_read_grant` (kernel feature `cluster-session-mint`)
    ("NamespaceAuthzReadGrant", "mint"),
    // S5.8 slice 1 (SEAM-03 owner's ruling of 15 November 2026, items 3 and 4): the read-only ingress-group and
    // system role-binding grants, built only by the kernel (its mint functions are part C of the slice)
    ("IngressGroupReadGrant", "mint"),
    ("RoleBindingReadGrant", "mint"),
    // S4.19 T3 (SEAM-21 §3.8.2): the BudgetGrant issue/accept grant, built only by the kernel's
    // `mint_budget_grant_admin_grant` (kernel feature `namespace-profile-mint`)
    ("BudgetGrantAdminGrant", "mint"),
    // S4.19 T1 slice 3 (SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42, C5): the read-only tenant
    // inventory grant, built only by the kernel's `mint_tenant_inventory_read_grant` (kernel feature
    // `namespace-profile-mint`)
    ("TenantInventoryReadGrant", "mint"),
    // S4.19 T1 slice 5 (SEAM-03 owner nv-stx5, purpose 44): the read-only system inventory grant, built only by the
    // kernel's `mint_system_inventory_read_grant` (kernel feature `namespace-profile-mint`)
    ("SystemInventoryReadGrant", "mint"),
];

/// The kernel-only constructors of SEAM-02 (INV-DM-32, OD-DM-17; CT-DM-12): `RequestContext::mint`,
/// `RequestContext::with_resolved`, `ResolvedVersion::new`, `ObjectVersionIdentity::new` and (0.22)
/// `CapabilityBinding::new`. Their `mint-context` /
/// `mint-ids` cfg gate is not a seal: the kernel enables both features on `nv-stx-types`, and Cargo feature unification
/// then compiles them into every crate whose graph contains the kernel (lb, storage, agent, kms). This static scan, run
/// over every package except `nv-stx-kernel` and `nv-stx-types` (#360 review, 2 November 2026), is a second fence; since
/// SEAM-01 0.46 the structural seal is the `&MintToken` parameter (`mint_seal_violations`, CT-WS-62). Since
/// SEAM-01 0.39 (#463 review F3) it refuses every route, not only a direct call: a path with or without a call, a
/// qualified path, an `impl … for` the type (its `Self::`), a rename of the type, and `::mint`, `::with_resolved` or
/// `::new` on a macro metavariable.
pub fn kernel_only_constructor_violations(pkg: &str, src: &str) -> Vec<String> {
    if pkg == "nv-stx-kernel" || pkg == "nv-stx-types" {
        return Vec::new();
    }
    let code = scan_code(src);
    // one finding per route and constructor (an `impl … for RequestContext` is one finding, not one per constructor)
    let mut v = BTreeSet::new();
    for (ty, ctor) in KERNEL_ONLY_CONSTRUCTORS {
        for (_, form) in sealed_ctor_sites(&code, ty, ctor) {
            let what = if form == "an impl for the type" {
                format!(
                    "{pkg} implements a trait for {ty}, whose Self:: reaches its kernel-only constructors"
                )
            } else {
                format!("{pkg} calls {ty}::{ctor} ({form}; kernel-only, INV-DM-32)")
            };
            v.insert(what);
        }
        if renames(&code, ty) {
            v.insert(format!(
                "{pkg} renames {ty}; its kernel-only constructors are checked by name (INV-DM-32)"
            ));
        }
    }
    // the method form of `with_resolved`
    if Regex::new(r"\.\s*with_resolved\s*\(").is_ok_and(|re| re.is_match(&code)) {
        v.insert(format!(
            "{pkg} calls RequestContext::with_resolved (kernel-only, INV-DM-32)"
        ));
    }
    // a macro metavariable hides the type, so `$t::new` is refused too (#463 review F3; no first-party macro uses it)
    for ctor in ["mint", "with_resolved", "new"] {
        if !metavar_ctor_sites(&code, ctor).is_empty() {
            v.insert(format!(
                "{pkg} calls ::{ctor} on a macro metavariable; a kernel-only constructor could hide behind it (INV-DM-32)"
            ));
        }
    }
    v.into_iter().collect()
}

/// The constructors only nv-stx-net may call (SEAM-12 0.8 INV-NET-39, SEAM-01 0.68 CT-WS-72), as (type, associated
/// function): the sealed peer credential of `nv-stx-peer-seal`, built only by `nv_stx_net::bind`'s accept from the
/// kernel's `SO_PEERCRED` answer, so SEAM-14's `ClaimProof::LocalRoot` can trust it.
pub const NET_ONLY_CONSTRUCTORS: &[(&str, &str)] = &[("PeerCred", "from_socket_peer")];

/// The packages [`NET_ONLY_CONSTRUCTORS`] exempts: the type's crate and its one caller.
pub const NET_ONLY_HOLDERS: &[&str] = &["nv-stx-peer-seal", "nv-stx-net"];

/// SEAM-12 INV-NET-39 (SEAM-01 0.68, CT-WS-72): no package outside [`NET_ONLY_HOLDERS`] reaches
/// [`NET_ONLY_CONSTRUCTORS`], by the routes [`kernel_only_constructor_violations`] refuses: a path with or without a
/// call, a qualified path, an `impl … for` the type (its `Self::`), a rename of the type (`use … as`, `type X =`), and
/// `::from_socket_peer` on a macro metavariable. The scan keys on the names, so it also reads nv-stx-transport's
/// unrelated `PeerCred`: that type has no `from_socket_peer`, its literals are not refused, and an `impl … for` or a
/// rename of it would be (fail closed; neither exists).
pub fn net_only_constructor_violations(pkg: &str, src: &str) -> Vec<String> {
    if NET_ONLY_HOLDERS.contains(&pkg) {
        return Vec::new();
    }
    let code = scan_code(src);
    let mut v = BTreeSet::new();
    for (ty, ctor) in NET_ONLY_CONSTRUCTORS {
        for (_, form) in sealed_ctor_sites(&code, ty, ctor) {
            let what = if form == "an impl for the type" {
                format!(
                    "{pkg} implements a trait for {ty}, whose Self:: reaches its net-only constructor (SEAM-12 INV-NET-39)"
                )
            } else {
                format!("{pkg} calls {ty}::{ctor} ({form}; nv-stx-net only, SEAM-12 INV-NET-39)")
            };
            v.insert(what);
        }
        if renames(&code, ty) {
            v.insert(format!(
                "{pkg} renames {ty}; its net-only constructor is checked by name (SEAM-12 INV-NET-39)"
            ));
        }
        if !metavar_ctor_sites(&code, ctor).is_empty() {
            v.insert(format!(
                "{pkg} calls ::{ctor} on a macro metavariable; the net-only constructor could hide behind it (SEAM-12 INV-NET-39)"
            ));
        }
    }
    // the type-name half: the constructor takes the seal, so a package that cannot name it cannot call it by any
    // route, a macro pasting `$a::$b` included (no identifier-pasting crate is in the graph: a call needs the name)
    if Regex::new(NET_SEAL_NAME).is_ok_and(|re| re.is_match(&code)) {
        v.insert(format!(
            "{pkg} names NetSeal, the seal of PeerCred::from_socket_peer; only {NET_ONLY_HOLDERS:?} may (SEAM-12 INV-NET-39)"
        ));
    }
    v.into_iter().collect()
}

/// The metadata catalog's two doors that build a `Catalog` from bytes no signature was checked on (SEAM-03 OD-MD-36
/// C1, S1.23 P11): `from_verified` (the product door, after `trust::verify_catalog`) and `parse_unsigned` (the bed's).
pub const CATALOG_DOOR_CONSTRUCTORS: &[(&str, &str)] =
    &[("Catalog", "from_verified"), ("Catalog", "parse_unsigned")];

/// The packages [`CATALOG_DOOR_CONSTRUCTORS`] exempts: the parser's crate, CP-019 (storage's signed door and the bed
/// source) and nv-stx-lb (its signed door).
pub const CATALOG_DOOR_HOLDERS: &[&str] = &[
    "nv-stx-metadata",
    "nv-stx-cp-019-tikv-metadata",
    "nv-stx-lb",
];

/// SEAM-03 OD-MD-36 C1 (S1.23 P11, nv-stx6's condition): no package outside [`CATALOG_DOOR_HOLDERS`] reaches
/// [`CATALOG_DOOR_CONSTRUCTORS`], by the routes [`net_only_constructor_violations`] refuses (a path with or without a
/// call, a qualified path, an `impl … for` the type, a rename of the type, the function on a macro metavariable), so a
/// product catalog is built only behind the one signature verifier. Every other package loads one through CP-019's
/// `SignedCatalog`.
pub fn catalog_door_violations(pkg: &str, src: &str) -> Vec<String> {
    if CATALOG_DOOR_HOLDERS.contains(&pkg) {
        return Vec::new();
    }
    let code = scan_code(src);
    let mut v = BTreeSet::new();
    for (ty, ctor) in CATALOG_DOOR_CONSTRUCTORS {
        for (_, form) in sealed_ctor_sites(&code, ty, ctor) {
            let what = if form == "an impl for the type" {
                format!(
                    "{pkg} implements a trait for {ty}, whose Self:: reaches its catalog doors (SEAM-03 OD-MD-36)"
                )
            } else {
                format!(
                    "{pkg} calls {ty}::{ctor} ({form}; only {CATALOG_DOOR_HOLDERS:?} may, SEAM-03 OD-MD-36)"
                )
            };
            v.insert(what);
        }
        if renames(&code, ty) {
            v.insert(format!(
                "{pkg} renames {ty}; its catalog doors are checked by name (SEAM-03 OD-MD-36)"
            ));
        }
        if !metavar_ctor_sites(&code, ctor).is_empty() {
            v.insert(format!(
                "{pkg} calls ::{ctor} on a macro metavariable; a catalog door could hide behind it (SEAM-03 OD-MD-36)"
            ));
        }
    }
    v.into_iter().collect()
}

/// The seal `PeerCred::from_socket_peer` takes (SEAM-12 0.8 §3.19): no package outside [`NET_ONLY_HOLDERS`] may name
/// it, so a package with a manifest edge to `nv-stx-peer-seal` for the `PeerCred` type (S4c-2b's nv-stx-auth) still
/// cannot build one.
const NET_SEAL_NAME: &str = r"\bNetSeal\b";

/// The packages that may name the SEAM-02 mint seal (0.27): the type's re-exporter and its only caller. The manifest
/// edge is confined by `dependency-policy.toml` `[first-party.confined]` (check-deps, INV-WS-57); these source rules
/// close what an edge rule cannot see.
pub const MINT_SEAL_HOLDERS: &[&str] = &["nv-stx-types", "nv-stx-kernel"];

/// SEAM-02 0.27 (INV-DM-32), SEAM-01 0.46: the source half of the `MintToken` seal, for one file of `pkg` at `rel`
/// (package-relative). Four rules:
/// - no package other than [`MINT_SEAL_HOLDERS`] names `MintToken` or `nv_stx_mint_seal` at all. A zero-sized token
///   could be forged with `transmute(())` or `mem::zeroed` in an unsafe-allowlisted module; naming the type is refused
///   everywhere outside the holders, and calling a kernel-only constructor stays refused by
///   [`kernel_only_constructor_violations`];
/// - `nv-stx-types` product code (`src/`) re-exports only `nv_stx_mint_seal::MintToken`, never the crate, a glob or
///   `token`, and never calls `token`;
/// - `nv-stx-kernel` product code re-exports neither the seal crate nor `MintToken`;
/// - no public `nv-stx-kernel` item (fn, const, static, type alias or field) returns or holds a `MintToken`: the
///   kernel's token is `pub(crate)`.
///
/// The seal crate itself (`nv-stx-mint-seal`) defines the type and is exempt; nothing else is.
pub fn mint_seal_violations(pkg: &str, rel: &str, src: &str) -> Vec<String> {
    let code = scan_code(src);
    let has = |pat: &str| Regex::new(pat).is_ok_and(|re| re.is_match(&code));
    let mut v = Vec::new();
    if pkg == "nv-stx-mint-seal" {
        return v;
    }
    if !MINT_SEAL_HOLDERS.contains(&pkg) {
        if has(r"\bMintToken\b") {
            v.push(format!(
                "{pkg} names MintToken; only {MINT_SEAL_HOLDERS:?} may (SEAM-02 INV-DM-32, the mint seal)"
            ));
        }
        if has(r"\bnv_stx_mint_seal\b") {
            v.push(format!(
                "{pkg} names nv_stx_mint_seal; only {MINT_SEAL_HOLDERS:?} may (SEAM-02 INV-DM-32)"
            ));
        }
        return v;
    }
    if !rel.starts_with("src/") {
        return v; // the holders' own tests may take a token
    }
    if pkg == "nv-stx-types" {
        let Ok(re) = Regex::new(r"\bpub\s+use\s+(?:::)?nv_stx_mint_seal\b[^;]*;") else {
            return v;
        };
        for m in re.find_iter(&code) {
            let s: String = m.as_str().split_whitespace().collect();
            if s != "pubusenv_stx_mint_seal::MintToken;" {
                v.push(format!(
                    "nv-stx-types re-exports `{}`; only `pub use nv_stx_mint_seal::MintToken;` is allowed (INV-DM-32)",
                    m.as_str()
                ));
            }
        }
        if has(r"\bnv_stx_mint_seal\s*::\s*(?:\{[^}]*)?\btoken\b") {
            v.push(
                "nv-stx-types calls nv_stx_mint_seal::token; only the kernel may (INV-DM-32)"
                    .to_owned(),
            );
        }
    }
    if pkg == "nv-stx-kernel" {
        if has(r"\bpub\s+use\s+[^;]*\b(?:nv_stx_mint_seal|MintToken)\b") {
            v.push("nv-stx-kernel re-exports the mint seal or MintToken (INV-DM-32)".to_owned());
        }
        if has(r"\bpub\s+(?:const|static|fn|type)\b[^;{=]*\bMintToken\b")
            || has(r"\bpub\s+(?:const|static)\s+[A-Za-z_][A-Za-z0-9_]*\s*:[^=;]*\bMintToken\b")
            || has(r"\bpub\s+[a-z_][a-z0-9_]*\s*:\s*[^,;)]*\bMintToken\b")
        {
            v.push(
                "a public nv-stx-kernel item returns or holds a MintToken; the kernel's token is pub(crate) (INV-DM-32)"
                    .to_owned(),
            );
        }
    }
    v
}

/// Every symlink (file or directory) under `dir`, without following any, and every directory or entry under it that
/// could not be read (CT-WS-66, SEAM-01 0.69), as (symlinks, unreadable). The source walk skips both, so check-layers
/// refuses them instead of reading past them: a directory the walk cannot list could hold a file no scan reads (fail
/// closed, #664 owner review L3). An absent `dir` (a package without `benches/`) is neither.
fn package_symlinks(dir: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut links, mut unreadable) = (Vec::new(), Vec::new());
    if std::fs::symlink_metadata(dir).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return (links, unreadable);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            unreadable.push(d);
            continue;
        };
        for e in rd {
            let Ok(e) = e else {
                unreadable.push(d.clone());
                continue;
            };
            match e.file_type() {
                Ok(t) if t.is_symlink() => links.push(e.path()),
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(_) => {}
                Err(_) => unreadable.push(e.path()),
            }
        }
    }
    links.sort();
    unreadable.sort();
    unreadable.dedup();
    (links, unreadable)
}

/// A `[kms-providers]` package may name only its listed `nv_stx_kms_core` modules (CT-WS-37).
pub fn kms_module_violations(src: &str, modules: &[String]) -> Vec<String> {
    let code = strip_rust_noncode(src);
    let mut v = Vec::new();
    let Ok(re) = Regex::new(r"\bnv_stx_kms_core\b(\s*::\s*(\{|\*|[A-Za-z_][A-Za-z0-9_]*))?") else {
        return v;
    };
    for c in re.captures_iter(&code) {
        match c.get(2).map(|m| m.as_str()) {
            Some(m) if modules.iter().any(|x| x == m) => {}
            Some(m) => v.push(format!(
                "uses nv_stx_kms_core::{m}; only {modules:?} are permitted"
            )),
            None => v.push(
                "names the nv_stx_kms_core crate root; name a permitted module path".to_owned(),
            ),
        }
    }
    v
}

/// The package and file of SEAM-13's one process-uid reader, `nv_stx_net::proc_ids` (SEAM-13 §3.5 item 1, INV-ID-58;
/// SEAM-01 §3.21 `check-layers`, CT-WS-64, 0.55). It is the only product file allowed the forms below.
pub const PROC_IDS_PACKAGE: &str = "nv-stx-net";
/// [`PROC_IDS_PACKAGE`]'s reader file, relative to the package directory.
pub const PROC_IDS_FILE: &str = "src/proc_ids.rs";
/// The one allowlisted file, relative to the repository root (`ct_ws_64_the_allowlist_is_one_real_file`).
pub const PROC_IDS_READER: &str = "crates/nv-stx-net/src/proc_ids.rs";

/// The string literals (plain, raw, byte or C, compared after unescaping) that mean "this code reads the process's
/// uids itself": the status file and its `Uid:` key, the overflow uid, and `/proc/self` (whose owner was the old
/// fail-open idiom). A longer literal that merely contains one (a harness message, `/proc/self/fd`) is not refused.
pub const PROC_SELF_LITERALS: &[&str] = &[
    "/proc/self/status",
    "/proc/sys/kernel/overflowuid",
    "Uid:",
    "/proc/self",
    "/proc/self/",
];

/// Every string literal of `src` outside comments, as (byte offset of its first byte, including any `b`/`r`/`c` prefix;
/// its content, unescaped). Comments are skipped and literals kept at their source offsets, so an offset can be tested
/// against [`cfg_test_spans`], which runs on [`scan_code`] (same offsets). Handles `"…"`, `b"…"`, `c"…"`, raw `r"…"`,
/// `r#"…"#`, `br…`, `cr…`, char literals (so `'"'` opens no string) and lifetimes (SEAM-01 0.55, CT-WS-64).
pub fn proc_self_string_literals(src: &str) -> Vec<(usize, String)> {
    literals(src)
        .into_iter()
        .filter(|(_, _, ch)| !ch)
        .map(|(at, text, _)| (at, text))
        .collect()
}

/// [`proc_self_string_literals`] plus the char literals (unescaped), in source order, as (offset, content, is a char
/// literal). `concat!` takes both, so its join reads both (CT-WS-64 (e)).
fn literals(src: &str) -> Vec<(usize, String, bool)> {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = Vec::new();
    let mut i = 0;
    let ident = |k: usize| k > 0 && (b[k - 1].is_ascii_alphanumeric() || b[k - 1] == b'_');
    while i < n {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            while i < n {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth = depth.saturating_sub(1);
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // an optional `b` or `c` prefix, then an optional `r`, then the hashes of a raw string; a letter inside an
        // identifier (`crate`, `for"`) starts no literal
        let start = i;
        let fresh = !ident(i);
        let prefixed =
            fresh && (c == b'b' || c == b'c') && matches!(b.get(i + 1), Some(b'"' | b'r'));
        let j = if prefixed { i + 1 } else { i };
        if fresh && b.get(j) == Some(&b'r') {
            let mut k = j + 1;
            while k < n && b[k] == b'#' {
                k += 1;
            }
            if b.get(k) == Some(&b'"') {
                let hashes = k - (j + 1);
                let body = k + 1;
                let closes = |e: usize| {
                    b[e] == b'"'
                        && b.get(e + 1..e + 1 + hashes)
                            .is_some_and(|h| h.iter().all(|&x| x == b'#'))
                };
                let mut e = body;
                while e < n && !closes(e) {
                    e += 1;
                }
                out.push((
                    start,
                    String::from_utf8_lossy(&b[body..e]).into_owned(),
                    false,
                ));
                i = (e + 1 + hashes).min(n);
                continue;
            }
            // `r#ident` (a raw identifier), `br`/`cr` as an identifier, or a plain `r`: code
            i = j + 1;
            continue;
        }
        if b.get(j) == Some(&b'"') {
            let (text, end) = unescape_string(b, j + 1);
            out.push((start, text, false));
            i = end;
            continue;
        }
        if c == b'\'' {
            // a char literal ('x', '\n', '\'', '\u{..}', a multi-byte char) or a lifetime ('a)
            let close = if b.get(i + 1) == Some(&b'\\') {
                b.get(i + 3..)
                    .unwrap_or_default()
                    .iter()
                    .take(10)
                    .position(|&x| x == b'\'')
                    .map(|p| i + 3 + p)
            } else {
                let len = b.get(i + 1).map_or(1, |&f| utf8_char_len(f));
                (b.get(i + 1 + len) == Some(&b'\'')).then_some(i + 1 + len)
            };
            if let Some(e) = close {
                // the content: an escape is unescaped as in a string (`'\''`, `'\x66'`, `'\u{66}'`), else read as is
                let inner = &b[i + 1..e];
                let text = if inner.first() == Some(&b'\\') {
                    let mut quoted = inner.to_vec();
                    quoted.push(b'"');
                    unescape_string(&quoted, 0).0
                } else {
                    String::from_utf8_lossy(inner).into_owned()
                };
                out.push((start, text, true));
            }
            i = close.map_or(i + 1, |e| e + 1);
            continue;
        }
        i += 1;
    }
    out
}

fn utf8_char_len(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

/// The content of a non-raw string literal whose body starts at `from`, unescaped (`\n`, `\t`, `\r`, `\0`, `\\`, `\'`,
/// `\"`, `\xHH`, `\u{…}`, and a line continuation), with the offset just past its closing quote.
fn unescape_string(b: &[u8], from: usize) -> (String, usize) {
    let n = b.len();
    let mut bytes = Vec::new();
    let mut i = from;
    while i < n && b[i] != b'"' {
        if b[i] != b'\\' || i + 1 >= n {
            bytes.push(b[i]);
            i += 1;
            continue;
        }
        let e = b[i + 1];
        i += 2;
        match e {
            b'n' => bytes.push(b'\n'),
            b't' => bytes.push(b'\t'),
            b'r' => bytes.push(b'\r'),
            b'0' => bytes.push(0),
            b'\\' | b'\'' | b'"' => bytes.push(e),
            b'x' => {
                let hex = b.get(i..i + 2).and_then(|h| std::str::from_utf8(h).ok());
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        bytes.extend(char::from(v).to_string().as_bytes());
                        i += 2;
                    }
                    None => bytes.extend_from_slice(b"\\x"),
                }
            }
            b'u' if b.get(i) == Some(&b'{') => {
                let close = b[i..].iter().position(|&x| x == b'}').map(|p| i + p);
                let ch = close
                    .and_then(|c| std::str::from_utf8(&b[i + 1..c]).ok())
                    .and_then(|h| u32::from_str_radix(&h.replace('_', ""), 16).ok())
                    .and_then(char::from_u32);
                match (ch, close) {
                    (Some(ch), Some(c)) => {
                        bytes.extend(ch.to_string().as_bytes());
                        i = c + 1;
                    }
                    _ => bytes.extend_from_slice(b"\\u"),
                }
            }
            b'\n' | b'\r' => {
                while i < n && b[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
            other => {
                bytes.push(b'\\');
                bytes.push(other);
            }
        }
    }
    (String::from_utf8_lossy(&bytes).into_owned(), (i + 1).min(n))
}

/// Every `concat!` invocation of `code` (the stripped text, offsets equal to `src`'s), as (offset of `concat`, the
/// string and char literals between its delimiters joined in source order, unescaped). The closing delimiter is found
/// by depth on the stripped text, where literal contents are blank; an unbalanced invocation runs to the end (fail
/// closed). A computed piece (`env!`, `stringify!`, an integer or bool) adds nothing, and a nested macro's literal
/// arguments join too (CT-WS-64 (e)).
fn concat_joins(code: &str, src: &str) -> Vec<(usize, String)> {
    let Ok(re) = Regex::new(r"\bconcat\s*!\s*[\(\[\{]") else {
        return Vec::new();
    };
    let lits = literals(src);
    let b = code.as_bytes();
    re.find_iter(code)
        .map(|m| {
            let open = m.end() - 1;
            let mut depth = 0usize;
            let mut end = b.len();
            for (k, &c) in b.iter().enumerate().skip(open) {
                match c {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let joined = lits
                .iter()
                .filter(|(at, _, _)| open < *at && *at < end)
                .map(|(_, text, _)| text.as_str())
                .collect();
            (m.start(), joined)
        })
        .collect()
}

/// The CT-WS-64 sites of one file of package `pkg` (`rel` relative to the package directory), as (1-based line,
/// what was found). Exempt: the allowlisted reader, dev targets (`tests/`, `benches/`, `examples/`), a test-only
/// `src/` file and any site inside an inline `#[cfg(test)]` item, so tests may read `/proc` as an independent oracle
/// and build simulated `ProcessIds`. Refused elsewhere (SEAM-01 §3.21 `check-layers`):
/// - a [`PROC_SELF_LITERALS`] literal (plain, raw, byte or C, after unescaping);
/// - a `ProcessIds` struct literal or `impl` block (every product `ProcessIds` comes from `proc_ids::current()`), and
///   `proc_ids::parse`;
/// - (0.55 rev 7, nv-stx's N2 (c)) a rename, `ProcessIds as …` (also a qualified path `<ProcessIds as Tr>`) or a type
///   alias `type X = …ProcessIds`, and (rev 16) a grouped `ProcessIds::{self as …}` ([`rename_pattern`], the regex
///   form of the pre-0.62 [`renames`] plus its `{self as}` case), since a renamed path escapes the name scan;
/// - (d) the forms above with any Pattern_White_Space between their tokens ([`scan_code`]'s
///   [`crate::util::map_rust_whitespace`], one space per byte, since SEAM-01 0.53);
/// - (e) a `concat!` whose string and char literals join to a [`PROC_SELF_LITERALS`] entry or to any text starting
///   with `/proc/self`. That prefix rule is wider than the plain-literal rule on purpose: the literal
///   `"/proc/self/fd"` passes, `concat!("/proc/sel", "f/fd")` is refused, since a split path exists only to hide;
/// - (f) a field write `.euid =` or `.overflow =`, compound assignments (`^=`, `&=`, `<<=`, …) included, on any
///   type with a field of that name (a comparison `==`, `!=`, `<=`, `>=`, a match arm's `=>` and a read pass);
/// - (0.55 rev 10, U1) any trait impl for `ProcessIds` (`impl Tr for ProcessIds where Self: Sized { .. }`), whose
///   `Self { .. }` builds one with no `ProcessIds {` in sight; (rev 11) also with a parenthesised self type
///   (`for (ProcessIds)`) or a root path (`for ::nv_stx_net::proc_ids::ProcessIds`);
/// - (rev 11) any inherent impl of `ProcessIds` (`impl ProcessIds where Self: Sized { .. }`, `impl (ProcessIds) {`),
///   which only nv-stx-net itself can write;
/// - (0.55 rev 10, U2) a renamed `concat` macro (`use std::concat as cc;`), which the (e) join cannot follow.
///
/// [`proc_self_reader_findings`] adds the files reached through `include!` and `#[path]` ((a), (b)).
///
/// A heuristic, not a security boundary. Named evasions (SEAM-01 §3.21): `format!("/proc/{}/status", pid)` and any
/// runtime-built path (`push_str`, `[..].concat()`, `Path::join`); `/proc/thread-self`; a computed `strip_prefix`
/// key; `rustix`/libc `getuid`/`geteuid`; a write through `&mut ids.euid` or `std::mem::swap`, or a function taking
/// `&mut ProcessIds`; a `ProcessIds` built by a function in another crate behind a trait; a `macro_rules!` struct
/// literal through a metavariable (`m!(ProcessIds)` with a `$t { euid: 0, overflow: 0 }` transcriber), and (U3) a
/// `concat!` fed by `macro_rules!` metavariables (`macro_rules! j { ($($s:literal),*) => { concat!($($s),*) } }`
/// with `j!("/proc/se", "lf/status")`), whose pieces sit at the call site, not inside the `concat!`; a generic or
/// parenthesised alias (`type Id<T> = T;` then `Id::<ProcessIds> { … }`, `type I = (ProcessIds);`); a path from
/// `include_str!`, `env!` or `option_env!`, and a `stringify!` piece in `concat!`; `unsafe` `transmute` or
/// `mem::zeroed` into `ProcessIds` (only in unsafe-allowlisted crates). The sealed constructor (private fields) is the
/// follow-up.
pub fn proc_self_reader_violations(
    pkg: &str,
    rel: &str,
    src: &str,
    test_only_file: bool,
) -> Vec<(usize, String)> {
    if (pkg == PROC_IDS_PACKAGE && rel == PROC_IDS_FILE) || is_dev_target(rel) || test_only_file {
        return Vec::new();
    }
    // SEAM-13 INV-ID-58: Pattern_White_Space before the spans and every regex, one space per byte (CT-WS-64 (d)):
    // the shared `scan_code` maps it through `util::map_rust_whitespace` since SEAM-01 0.53 (#614), so offsets and
    // `cfg_test_spans` stay aligned with the source
    let code = scan_code(src);
    let spans = cfg_test_spans(&code);
    let in_test = |at: usize| spans.iter().any(|&(s, e)| s <= at && at <= e);
    let line = |at: usize| {
        src.as_bytes()
            .iter()
            .take(at)
            .filter(|&&c| c == b'\n')
            .count()
            + 1
    };
    let mut v = Vec::new();
    for (at, text) in proc_self_string_literals(src) {
        if PROC_SELF_LITERALS.contains(&text.as_str()) && !in_test(at) {
            v.push((line(at), format!("the string literal {text:?}")));
        }
    }
    // (e) a path split across `concat!` pieces, reported on the `concat!` line
    for (at, joined) in concat_joins(&code, src) {
        let hides =
            PROC_SELF_LITERALS.contains(&joined.as_str()) || joined.starts_with("/proc/self");
        if hides && !in_test(at) {
            v.push((line(at), format!("a concat! joining to {joined:?}")));
        }
    }
    // `ProcessIds {` builds or names a value of the type (a struct literal, a pattern, an `impl` block whose `Self { .. }`
    // would build one); a return type `-> ProcessIds {` (group 1) builds nothing and passes
    let rename = format!("()(?:{})", rename_pattern("ProcessIds"));
    let forms = [
        (
            r"(->\s*)?(?:[A-Za-z0-9_]+\s*::\s*)*\bProcessIds\s*\{",
            "a ProcessIds struct literal or impl block",
        ),
        (r"()\bproc_ids\s*::\s*parse\b", "proc_ids::parse"),
        (r"()\bproc_ids\s*::\s*\{[^}]*\bparse\b", "proc_ids::parse"),
        // (c) a renamed path escapes the name scan (`rename_pattern`)
        (
            rename.as_str(),
            "a ProcessIds rename (`as` or a type alias)",
        ),
        // (f) an assignment or compound assignment to the field, never a comparison (`==`, `!=`, `<=`, `>=`) or a
        // match arm's `=>` (a guard `if ids.overflow => …`)
        (
            r"()\.\s*(?:euid|overflow)\b\s*(?:<<|>>|[-+*/%^&|])?=(?:[^=>]|$)",
            "a write to a ProcessIds field (.euid or .overflow)",
        ),
        // (0.55 rev 10, U1) any trait impl for the type, `where` clause or not: `Self { .. }` inside it builds one
        // with no `ProcessIds {` in sight (the `sealed_ctor_sites` "an impl for the type" shape). (rev 11, CYW r16
        // P1) The self type may be parenthesised, `for (ProcessIds)`, or start at the root, `for ::krate::ProcessIds`
        (
            r"()\bimpl\b[^{;]*\bfor\b[\s(:]*(?:[A-Za-z0-9_]+\s*::\s*)*ProcessIds\b",
            "a trait impl for ProcessIds",
        ),
        // (rev 11, CYW r16 P2) an inherent impl, `impl ProcessIds where Self: Sized { .. }` or `impl (ProcessIds) {`,
        // whose `Self { .. }` the struct-literal form cannot see (only nv-stx-net may write one: E0116 elsewhere)
        (
            r"()\bimpl\b\s*(?:<[^<>{;]*>)?[\s(:]*(?:[A-Za-z0-9_]+\s*::\s*)*ProcessIds\b",
            "an inherent impl of ProcessIds",
        ),
        // (0.55 rev 10, U2) a renamed `concat` macro: the (e) join finds `concat!` by name, so it cannot follow the
        // alias (the rename refusal INV-WS-40 applies to `include`)
        (
            r"()\bconcat\s+as\b",
            "a concat rename (`use … concat as …`)",
        ),
    ];
    for (pat, what) in forms {
        if let Ok(re) = Regex::new(pat) {
            for c in re.captures_iter(&code) {
                let (Some(m), returns) = (c.get(0), c.get(1).is_some_and(|g| !g.is_empty())) else {
                    continue;
                };
                if !returns && !in_test(m.start()) {
                    v.push((line(m.start()), what.to_owned()));
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// What a walked file of a package is, for CT-WS-64's reached-file rule.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkedKind {
    /// A `src/` file a product build compiles.
    Product,
    /// A `src/` file only `#[cfg(test)]` builds compile ([`test_only_src_files`]).
    TestOnly,
    /// A dev target: `tests/`, `benches/`, `examples/`.
    Dev,
}

/// CT-WS-64 over one package at `dir`: every product file outside [`PROC_IDS_READER`] in a package outside layer `T`
/// (test tooling, never an `[artifacts]` edge), and every file a product file reaches through `include!` or `#[path]`
/// (nv-stx's N2 (a), (b); 0.55 rev 7). `files` are (path relative to the package directory, source), as `check`
/// collects them; `shown` is the package directory relative to the repository root. `check` calls this one function,
/// and so do the tests, on a package on disk.
///
/// The per-reached-file rule, for each file a product (walked, not test-only) `src/` file `rel` reaches, through a
/// site in product code (`rel` itself, or a file this rule reads as product):
/// - not a walked file (`.inc`, `.txt`, outside `src/`): read as product under `rel`, so `proc_ids.rs` may include a
///   helper and `include!("proc_ids.rs")` from `bind.rs` is refused;
/// - a walked dev target (`#[path = "../tests/x.rs"]`): read as product;
/// - a walked test-only `src/` file: read as product when an `include!` reaches it. A `#[path]` site in a walked
///   product file is a module declaration whose `#[cfg(test)]` [`test_only_src_files`] already resolved (the real
///   tree's `#[cfg(test)] #[path = "bed_source_tests.rs"] mod tests;`), so it is not; a `#[path]` site in any other
///   file (one [`test_only_src_files`] does not read as product) is read as product, failing closed;
/// - a walked product file: skipped, since it is scanned, and follows its own sites, as an includer itself; except
///   the reader [`PROC_IDS_FILE`], which is exempt only as itself, so another file pulling it in is refused.
///
/// Since SEAM-01 0.53 [`follow_includes`] also reaches the out-of-line `mod x;` children of every reached file, with
/// the route `"mod"` (never of the walked file itself, whose children the walk reads). A `"mod"` site is in a reached
/// file, so the rules above apply to it as to a `#[path]` site in a file that is not a walked product file: a child
/// reached from a file read as product is read as product, even a walked test-only child (fail closed).
///
/// The sites of a file are read with one kind per file: an `include!` inside an inline `#[cfg(test)]` item of a
/// product file is read as product (a fail-closed limit, not an evasion).
pub fn proc_self_reader_findings(
    pkg: &str,
    layer: Option<&str>,
    shown: &str,
    dir: &Path,
    files: &[(String, String)],
) -> Vec<String> {
    if layer == Some("T") {
        return Vec::new();
    }
    let test_only = test_only_src_files(files);
    let finding = |at: &str, line: usize, what: &str| {
        format!(
            "INV-ID-58 (SEAM-13, CT-WS-64): {at}:{line}: {what} outside {PROC_IDS_READER}; \
             product code takes the process's uids only from nv_stx_net::proc_ids::current()"
        )
    };
    let mut out = Vec::new();
    for (rel, text) in files {
        for (line, what) in proc_self_reader_violations(pkg, rel, text, test_only.contains(rel)) {
            out.push(finding(&format!("{shown}/{rel}"), line, &what));
        }
    }
    let root = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let walked: BTreeMap<std::path::PathBuf, WalkedKind> = files
        .iter()
        .filter_map(|(rel, _)| {
            let kind = if !rel.starts_with("src/") {
                WalkedKind::Dev
            } else if test_only.contains(rel) {
                WalkedKind::TestOnly
            } else {
                WalkedKind::Product
            };
            std::fs::canonicalize(dir.join(rel)).ok().map(|c| (c, kind))
        })
        .collect();
    for (rel, text) in files {
        if !rel.starts_with("src/") || test_only.contains(rel) {
            continue;
        }
        let includer = dir.join(rel);
        let (reached, _) = follow_includes(dir, &includer, text, true);
        // the files whose sites are product code: the includer and each reached file read as product (a fixpoint, so
        // a file reached first through a test-only route and again through a product one is still read)
        let mut live: BTreeSet<std::path::PathBuf> = BTreeSet::from([includer.clone()]);
        let resolved = |from: &std::path::PathBuf| {
            *from == includer || walked.get(from) == Some(&WalkedKind::Product)
        };
        // the reader is exempt only as itself: pulled into another file, it is that file's code
        let is_reader = |target: &std::path::PathBuf| {
            pkg == PROC_IDS_PACKAGE
                && target
                    .strip_prefix(&root)
                    .is_ok_and(|t| t == Path::new(PROC_IDS_FILE))
        };
        loop {
            let before = live.len();
            for (target, _, sites) in &reached {
                if live.contains(target) {
                    continue;
                }
                let product = sites.iter().any(|(from, what)| {
                    live.contains(from)
                        && match walked.get(target) {
                            None | Some(WalkedKind::Dev) => true,
                            Some(WalkedKind::TestOnly) => *what == "include!" || !resolved(from),
                            Some(WalkedKind::Product) => is_reader(target),
                        }
                });
                if product {
                    live.insert(target.clone());
                }
            }
            if live.len() == before {
                break;
            }
        }
        for (target, ttext, _) in &reached {
            if !live.contains(target) {
                continue;
            }
            let at = target.strip_prefix(&root).map_or_else(
                |_| target.display().to_string(),
                |t| format!("{shown}/{}", t.display()),
            );
            // read under the includer's path, as product: the text is compiled into the includer's crate
            for (line, what) in proc_self_reader_violations(pkg, rel, ttext, false) {
                out.push(finding(&at, line, &format!("{what} (reached from {rel})")));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// The attestation boundary (SEAM-01 0.51, INV-WS-62, CT-WS-63). SEAM-16 INV-EXT-82: "No core crate, core-only artifact
// or service implements or names a hardware device-attestation format"; this is CT-EXT-92's identifier half. INV-WS-60
// R1 keeps the TPM and TSS crate families out of the core; this keeps the vocabulary out, for any purpose, and confines
// the edges to the attestation providers.
// ---------------------------------------------------------------------------------------------------------------------

/// SEAM-01 INV-WS-62: the banned words `layers.toml` must keep. The list there may grow; shrinking it below this floor
/// needs an xtask edit too, so one `layers.toml` edit cannot turn the check green (the INV-WS-58
/// `INITIAL_IDENTIFIER_EXEMPTIONS` precedent; plan-check M6).
pub const BANNED_WORDS_FLOOR: &[&str] = &[
    "tpm", "tss", "pcr", "pcrs", "spdm", "redfish", "nitro", "nitrotpm", "esys", "tcti", "fapi",
];
/// SEAM-01 INV-WS-62: the banned prefixes `layers.toml` must keep (M6). `tpm` covers the TSS type prefixes TPMA, TPMI,
/// TPML, TPMS, TPMT and TPMU, and the letter run of `TPM2B`.
pub const BANNED_PREFIXES_FLOOR: &[&str] = &["tpm"];
/// SEAM-01 INV-WS-62: the layers `scope-layers` must keep (M6 applied to the scope): L0-L4, the native adapters, the
/// plugin SDK and the services. The `[core-only]` packages are always added.
pub const SCOPE_LAYERS_FLOOR: &[&str] = &["L0", "L1", "L2", "L2n", "L3", "L4", "L5p", "L7"];
/// SEAM-01 INV-WS-62: the one linker of the attestation providers (SEAM-16 §3.19.6 item 5).
pub const ATTESTATION_LINKER: &str = "nv-stx-verifier";
/// SEAM-01 INV-WS-62: the ceiling of `allowed-literals`, as (literal, the packages it may be allowed in). `layers.toml`
/// may only shrink below it (M6): a new registered wire string with a banned token is an xtask edit, reviewed with it.
pub const ALLOWED_LITERALS_CEILING: &[(&str, &[&str])] = &[
    ("tpm-vendor", &["nv-stx-identity"]),
    ("nv-stx-attest-tpm", &["nv-stx-identity"]),
    (
        "kms-custody-tpm-bootstrap",
        &["nv-stx-kms-core", "nv-stx-kms-proto"],
    ),
    ("provider-attest-tpm", &["nv-stx-verifier"]),
    ("bmc-redfish", &["nv-stx-types"]),
    // The `api.kind` wire value of `ApiKind::BmcRest` (SEAM-26 section 3.11): a BMC management API, not an attestation
    // name (XO ruling (A) on #1570, 10 November 2026)
    ("redfish", &["nv-stx-platform"]),
];
/// The package-name prefix of every attestation provider (plan-check M2): a package carrying it must be a member.
const ATTEST_PREFIX: &str = "nv-stx-attest-";
/// A member's verifier half, its library feature, default off (SEAM-16 §3.19.6 item 2).
const VERIFY_FEATURE: &str = "verify";
/// The cargo target kinds whose root is product code (a `custom-build` script runs in every product build).
const PRODUCT_TARGET_KINDS: &[&str] = &[
    "lib",
    "rlib",
    "dylib",
    "cdylib",
    "staticlib",
    "bin",
    "proc-macro",
    "custom-build",
];

/// SEAM-01 INV-WS-62: the tokens of `text`, one function shared by the feature (b), identifier (c) and literal (d)
/// rules. The text is split on every non-alphanumeric character (`_`, `-`, `.`, space and so on). Each part is split
/// into maximal runs at a lower→Upper boundary, at the end of an upper-case acronym (an Upper followed by Upper and
/// lower: `TPMQuote` → `TPM`, `Quote`; `PCRSelection` → `PCR`, `Selection`) and at every letter↔digit boundary. Digit
/// runs are dropped and every letter run is case-folded: `Tpm20QuoteV1` → `tpm`, `quote`, `v`; `TPM2B_DIGEST` → `tpm`,
/// `b`, `digest`. At an acronym end the run that keeps the next upper-case letter is a token too, since that letter
/// may close the acronym rather than open a word: `TPMv2Quote` → `tp`, `tpm`, `mv`, `quote`; `SPDMs` → `spd`, `spdm`,
/// `ms`; `PCRs` → `pc`, `pcr`, `rs`; `SPDMResponse` → `spdm`, `spdmr`, `response` (#592 MED-1). The extra run only
/// adds tokens, so it can only add findings.
pub fn attestation_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in text.split(|c: char| !c.is_alphanumeric()) {
        let cs: Vec<char> = part.chars().collect();
        let mut start = 0;
        for i in 0..=cs.len() {
            let cut = i == cs.len()
                || (i > start && {
                    let (a, b) = (cs[i - 1], cs[i]);
                    a.is_alphabetic() != b.is_alphabetic()
                        || (a.is_lowercase() && b.is_uppercase())
                        || (a.is_uppercase()
                            && b.is_uppercase()
                            && cs.get(i + 1).is_some_and(|c| c.is_lowercase()))
                });
            if cut {
                if cs.get(start).is_some_and(|c| c.is_alphabetic()) {
                    out.push(cs[start..i].iter().collect::<String>().to_lowercase());
                    // SEAM-01 INV-WS-62: an acronym end also yields the acronym with its last capital (`TPMv2` → `tpm`)
                    if i < cs.len() && cs[i].is_uppercase() && cs[i - 1].is_uppercase() {
                        out.push(cs[start..=i].iter().collect::<String>().to_lowercase());
                    }
                }
                start = i;
            }
        }
    }
    out
}

/// The string literals of Rust source `src`, as (byte offset, text): plain, byte and C strings with their escapes
/// decoded, raw strings as written. Comments and char literals are skipped (so `'"'` opens nothing). The offsets are
/// those of the raw text, which [`scan_code`] keeps, so they compare with [`cfg_test_spans`] (SEAM-01 INV-WS-62 (d)).
pub fn string_literals(src: &str) -> Vec<(usize, String)> {
    let b = src.as_bytes();
    let n = b.len();
    let ident = |x: u8| x.is_ascii_alphanumeric() || x == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < n && b[i] != b'\n' {
                i += 1;
            }
        } else if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            while i < n {
                if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                    depth = depth.saturating_sub(1);
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == b'r'
            && matches!(b.get(i + 1), Some(b'"' | b'#'))
            && (i == 0
                || !ident(b[i - 1])
                || (matches!(b[i - 1], b'b' | b'c') && (i < 2 || !ident(b[i - 2]))))
        {
            // a raw string r"…", r#"…"#, br"…" or cr"…"; `r#ident` (a raw identifier) is not one
            let mut j = i + 1;
            while j < n && b[j] == b'#' {
                j += 1;
            }
            let hashes = j - i - 1;
            if j < n && b[j] == b'"' {
                let body = j + 1;
                let closes = |k: usize| {
                    b[k] == b'"'
                        && b.get(k + 1..k + 1 + hashes)
                            .is_some_and(|h| h.iter().all(|&x| x == b'#'))
                };
                let mut k = body;
                while k < n && !closes(k) {
                    k += 1;
                }
                out.push((i, src.get(body..k).unwrap_or_default().to_owned()));
                i = (k + 1 + hashes).min(n);
            } else {
                i += 1;
            }
        } else if c == b'"' {
            let body = i + 1;
            let mut k = body;
            while k < n && b[k] != b'"' {
                k += if b[k] == b'\\' { 2 } else { 1 };
            }
            let k = k.min(n);
            out.push((i, unescape(src.get(body..k).unwrap_or_default())));
            i = k + 1;
        } else if c == b'\'' {
            // a char literal ('x', '\n', '\u{..}', 'é') is skipped; a lifetime ('a) is not a literal
            let close = match b.get(i + 1) {
                Some(b'\\') => b
                    .get(i + 2..)
                    .and_then(|r| r.iter().take(10).position(|&x| x == b'\''))
                    .map(|p| i + 2 + p),
                Some(&lead) => {
                    let len = match lead {
                        0x00..=0x7f => 1,
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    (b.get(i + 1 + len) == Some(&b'\'')).then_some(i + 1 + len)
                }
                None => None,
            };
            i = close.map_or(i + 1, |e| e + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// Decodes the escapes of a plain string literal's body (`\n`, `\r`, `\t`, `\0`, `\\`, `\'`, `\"`, `\xHH`, `\u{…}` and
/// a line continuation). An escape it cannot decode is kept as written.
fn unescape(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some(e @ ('\\' | '\'' | '"')) => out.push(e),
            Some('x') => {
                let hex: String = [it.next(), it.next()].into_iter().flatten().collect();
                match u8::from_str_radix(&hex, 16) {
                    Ok(v) if hex.len() == 2 => out.push(char::from(v)),
                    _ => {
                        out.push_str("\\x");
                        out.push_str(&hex);
                    }
                }
            }
            Some('u') if it.peek() == Some(&'{') => {
                it.next();
                let hex: String = it.by_ref().take_while(|&x| x != '}').collect();
                match u32::from_str_radix(&hex.replace('_', ""), 16)
                    .ok()
                    .and_then(char::from_u32)
                {
                    Some(ch) => out.push(ch),
                    None => {
                        out.push_str("\\u{");
                        out.push_str(&hex);
                        out.push('}');
                    }
                }
            }
            Some('\n') => {
                while it.peek().is_some_and(|x| x.is_whitespace()) {
                    it.next();
                }
            }
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// What the INV-WS-62 scan saw besides its findings, so a green real tree can be shown non-vacuous (CT-WS-63).
#[derive(Debug, Default)]
pub struct AttestationScan {
    /// The findings of rules (a)-(d) and of the table checks (the stale-entry check is
    /// [`check_attestation_boundary`]'s).
    pub findings: Findings,
    /// The packages in scope.
    pub scope: BTreeSet<String>,
    /// The `allowed-literals` entries matched by a product site of one of their own packages.
    pub literals_matched: BTreeSet<String>,
    /// The linker's `nv_stx_attest_<x>` crate-path identifiers that rule (c) exempted, with their counts.
    pub linker_paths: BTreeMap<String, usize>,
    /// The distinct (package, module file) pairs an out-of-line `mod x;` resolved to, so a green tree shows the
    /// module follow ran (#592 B1).
    pub module_files: BTreeSet<(String, std::path::PathBuf)>,
}

/// SEAM-01 INV-WS-62: the scope, "the core": every package whose layer is in `scope-layers`, plus the `[core-only]`
/// packages. The providers (L5, the members included), the plugins (L6), the tools other than nv-stxctl (L8) and the
/// T layer are out of scope.
pub fn attestation_scope(ws: &Workspace, layers: &Layers) -> BTreeSet<String> {
    let b = &layers.attestation_boundary;
    ws.pkgs
        .keys()
        .filter(|n| {
            layers
                .layer_of(n)
                .is_some_and(|l| b.scope_layers.iter().any(|s| s == l))
                || layers.core_only.packages.contains(n)
        })
        .cloned()
        .collect()
}

/// SEAM-01 INV-WS-62: runs rules (a)-(d) and the table checks; [`check_attestation_boundary`] adds the stale-entry
/// check.
pub fn attestation_scan(ws: &Workspace, layers: &Layers) -> AttestationScan {
    let mut scan = AttestationScan {
        scope: attestation_scope(ws, layers),
        ..AttestationScan::default()
    };
    check_attestation_table(ws, layers, &mut scan.findings);
    check_attestation_edges(ws, layers, &mut scan.findings);
    check_attestation_features(ws, layers, &scan.scope, &mut scan.findings);
    for name in scan.scope.clone() {
        if let Some(p) = ws.pkgs.get(&name) {
            scan_attestation_sources(p, layers, &mut scan);
        }
    }
    scan
}

/// SEAM-01 INV-WS-62 (CT-WS-63): the attestation boundary as `check-layers` runs it. Every `allowed-literals` entry must
/// match at least one product site of its packages, or it is a stale entry and an error.
pub fn check_attestation_boundary(ws: &Workspace, layers: &Layers) -> Findings {
    let scan = attestation_scan(ws, layers);
    let mut f = scan.findings;
    for a in &layers.attestation_boundary.allowed_literals {
        // SEAM-01 INV-WS-62: an allowance no product site uses is stale, so the list cannot carry dead entries
        if !scan.literals_matched.contains(&a.literal) {
            f.err(format!(
                "INV-WS-62: [attestation-boundary] allowed literal {:?} matches no product site of {:?}; a stale \
                 entry is an error (remove it)",
                a.literal, a.packages
            ));
        }
    }
    f
}

/// SEAM-01 INV-WS-62: the tables themselves. The xtask floors and ceiling (M6); the linker is
/// [`ATTESTATION_LINKER`] in L7 and its `[artifacts]` row lists every member; every member is in L5; every package
/// named `nv-stx-attest-*` is a member (M2); the words and prefixes are lower-case letters (a digit would never
/// match, since digit runs are dropped); each allowed literal carries a banned token and is listed once.
fn check_attestation_table(ws: &Workspace, layers: &Layers, f: &mut Findings) {
    let b = &layers.attestation_boundary;
    let t = "INV-WS-62: [attestation-boundary]";
    // SEAM-01 INV-WS-62: the floors and the ceiling live in xtask, a second source beside layers.toml (M6)
    for (list, floor, key) in [
        (&b.banned_words, BANNED_WORDS_FLOOR, "banned-words"),
        (&b.banned_prefixes, BANNED_PREFIXES_FLOOR, "banned-prefixes"),
        (&b.scope_layers, SCOPE_LAYERS_FLOOR, "scope-layers"),
    ] {
        for w in floor
            .iter()
            .filter(|w| !list.iter().any(|x| x.as_str() == **w))
        {
            f.err(format!(
                "{t} {key} lacks {w:?}, which xtask's floor keeps (layers.rs); the list may only grow"
            ));
        }
    }
    for w in b.banned_words.iter().chain(&b.banned_prefixes) {
        if w.is_empty() || !w.chars().all(|c| c.is_ascii_lowercase()) {
            f.err(format!(
                "{t} {w:?} is not a non-empty run of lower-case letters, so no token can match it"
            ));
        }
    }
    for l in &b.scope_layers {
        if !layers.layers.contains_key(l) {
            f.err(format!(
                "{t} scope-layers names {l:?}, which is not a [layers] layer"
            ));
        }
    }
    if b.linker != ATTESTATION_LINKER {
        f.err(format!(
            "{t} linker is {:?}; xtask's ATTESTATION_LINKER is {ATTESTATION_LINKER:?} (SEAM-16 §3.19.6 item 5)",
            b.linker
        ));
    }
    if layers.layer_of(&b.linker) != Some("L7") {
        f.err(format!(
            "{t} the linker {:?} is not an L7 service",
            b.linker
        ));
    }
    let row = layers.artifacts.get(&b.linker);
    for m in layers.attestation_providers.keys() {
        // SEAM-01 INV-WS-62: a member is a provider (L5), linked only through the linker's §3.6 row
        if layers.layer_of(m) != Some(PROVIDER_LAYER) {
            f.err(format!(
                "INV-WS-62: [attestation-providers] member {m} is not an L5 provider"
            ));
        }
        if !row.is_some_and(|r| r.contains(m)) {
            f.err(format!(
                "INV-WS-62: [attestation-providers] member {m} is not in the linker {}'s [artifacts] row",
                b.linker
            ));
        }
    }
    // SEAM-01 INV-WS-62: a new attestation provider cannot escape rule (a) by not being registered (M2)
    for n in ws.pkgs.keys().filter(|n| n.starts_with(ATTEST_PREFIX)) {
        if !layers.attestation_providers.contains_key(n) {
            f.err(format!(
                "INV-WS-62: package {n} is named like an attestation provider but is not an [attestation-providers] \
                 member, so rule (a) would not confine its edges"
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for a in &b.allowed_literals {
        if !seen.insert(a.literal.as_str()) {
            f.err(format!(
                "{t} allowed literal {:?} is listed twice",
                a.literal
            ));
        }
        if b.banned_token(&a.literal).is_none() {
            f.err(format!(
                "{t} allowed literal {:?} carries no banned token, so it needs no entry",
                a.literal
            ));
        }
        match ALLOWED_LITERALS_CEILING
            .iter()
            .find(|(l, _)| *l == a.literal)
        {
            None => f.err(format!(
                "{t} allowed literal {:?} is not in xtask's ALLOWED_LITERALS_CEILING; the allowlist may only shrink",
                a.literal
            )),
            Some((_, pkgs)) => {
                for p in a.packages.iter().filter(|p| !pkgs.contains(&p.as_str())) {
                    f.err(format!(
                        "{t} allowed literal {:?} is allowed in {p}, which xtask's ALLOWED_LITERALS_CEILING does \
                         not allow; the allowlist may only shrink",
                        a.literal
                    ));
                }
            }
        }
        if a.packages.is_empty() {
            f.err(format!(
                "{t} allowed literal {:?} lists no package",
                a.literal
            ));
        }
    }
}

/// SEAM-01 INV-WS-62 rule (a): an edge to an `[attestation-providers]` member, of any kind and from any package, is
/// refused unless it is the linker's normal edge with `optional = true`. So a dev or build edge, every other package
/// (a T-layer crate, which the layer table lets depend on anything, included) and a non-optional linker edge are
/// refused, and members never depend on one another.
fn check_attestation_edges(ws: &Workspace, layers: &Layers, f: &mut Findings) {
    let linker = &layers.attestation_boundary.linker;
    for p in ws.pkgs.values() {
        for d in p
            .deps
            .iter()
            .filter(|d| layers.attestation_providers.contains_key(&d.name))
        {
            // SEAM-01 INV-WS-62: only the linker links an attestation provider, optionally (SEAM-16 INV-EXT-82)
            if p.name != *linker {
                f.err(format!(
                    "INV-WS-62: (a) {} -> {} ({:?} edge): only the linker {linker} may depend on an attestation \
                     provider (SEAM-16 INV-EXT-82, §3.19.6)",
                    p.name, d.name, d.kind
                ));
            } else if d.kind != DepKind::Normal {
                f.err(format!(
                    "INV-WS-62: (a) {} -> {} is a {:?} edge; the linker's provider edge is a normal edge with \
                     optional = true",
                    p.name, d.name, d.kind
                ));
            } else if !d.optional {
                f.err(format!(
                    "INV-WS-62: (a) {} -> {} is not optional; the linker's provider edge is a normal edge with \
                     optional = true, so an unselected format is physically absent (SEAM-16 §3.19.6 item 5)",
                    p.name, d.name
                ));
            }
        }
    }
}

/// SEAM-01 INV-WS-62 rule (b): no in-scope package declares a feature whose name carries a banned token, except the
/// linker's `provider-attest-<x>` for a member `nv-stx-attest-<x>` whose closure enables `dep:nv-stx-attest-<x>`. And no
/// member's `default` feature set enables `verify`, its verifier half (SEAM-16 §3.19.6 item 2; plan-check M7).
fn check_attestation_features(
    ws: &Workspace,
    layers: &Layers,
    scope: &BTreeSet<String>,
    f: &mut Findings,
) {
    let b = &layers.attestation_boundary;
    for p in ws.pkgs.values() {
        if scope.contains(&p.name) {
            for name in p.features.keys() {
                let Some(tok) = b.banned_token(name) else {
                    continue;
                };
                let provider_feature = p.name == b.linker
                    && layers.attestation_providers.keys().any(|m| {
                        m.strip_prefix("nv-stx-")
                            .is_some_and(|x| *name == format!("provider-{x}"))
                            && feature_closure(p, name).contains(&format!("dep:{m}"))
                    });
                // SEAM-01 INV-WS-62: a core feature never names an attestation format
                if !provider_feature {
                    f.err(format!(
                        "INV-WS-62: (b) {}: feature `{name}` carries the banned token `{tok}`; attestation formats \
                         are features of their providers only (the linker's provider-attest-<x> enabling \
                         dep:nv-stx-attest-<x> excepted; SEAM-16 INV-EXT-82)",
                        p.name
                    ));
                }
            }
        }
        // SEAM-01 INV-WS-62: the verifier half stays default-off, so a default-feature dependent never links it
        if layers.attestation_providers.contains_key(&p.name)
            && p.features.contains_key("default")
            && feature_closure(p, "default").contains(VERIFY_FEATURE)
        {
            f.err(format!(
                "INV-WS-62: (b) {}: its `default` feature set enables `{VERIFY_FEATURE}`, the verifier half, which \
                 stays default-off (SEAM-16 §3.19.6 item 2)",
                p.name
            ));
        }
    }
}

/// SEAM-01 INV-WS-62 rules (c) and (d) over one in-scope package: `src/`, `tests/`, `examples/`, `benches/`, `build.rs`
/// (product code, plan-check L7), every declared target root (`Pkg::targets`, a custom `build = "…"` script and a root
/// outside the package included) with its directory, and every file an `include!`, a `#[path]` or an out-of-line
/// `mod x;` reaches ([`follow_sources`], #592 B1); an unreadable root, and an include or module the follow refuses, are
/// findings (fail closed). (c) on every file: no identifier with a banned token
/// (comments and literals blanked), except the linker's `nv_stx_attest_<x>` crate paths. (d) on product code only (not
/// a dev target, not a test-only `src/` file, outside `#[cfg(test)]` items, [`cfg_test_item_spans`]; a product target's
/// root and directory are product wherever they live): no string literal with a banned token unless it equals an
/// `allowed-literals` entry of this package exactly. Doc-test code lives in doc comments and runs only in test
/// binaries, so it stays out, like `tests/`.
fn scan_attestation_sources(p: &Pkg, layers: &Layers, scan: &mut AttestationScan) {
    let b = &layers.attestation_boundary;
    let crate_paths: BTreeSet<String> = if p.name == b.linker {
        layers
            .attestation_providers
            .keys()
            .map(|m| m.replace('-', "_"))
            .collect()
    } else {
        BTreeSet::new()
    };
    // a word (Unicode `\w`, the `unicode-perl` feature); one starting with a digit is a number literal, skipped below
    let Ok(ident_re) = Regex::new(r"\b\w+") else {
        scan.findings.err(format!(
            "INV-WS-62: {}: the identifier pattern did not compile (fail closed)",
            p.name
        ));
        return;
    };
    let mut out = BTreeSet::new();
    // a path relative to the package directory, or the whole path for one outside it
    let rel_of = |path: &Path| {
        path.strip_prefix(&p.dir)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.display().to_string())
    };
    let mut files: Vec<(String, String)> = Vec::new();
    for sub in ["src", "examples", "tests", "benches"] {
        for (path, text) in rust_sources(&p.dir.join(sub)) {
            files.push((rel_of(Path::new(&path)), text));
        }
    }
    if let Ok(t) = read(&p.dir.join("build.rs")) {
        files.push(("build.rs".to_owned(), t));
    }
    // SEAM-01 INV-WS-62: every declared target root is read too (a `[lib]`/`[[bin]]` `path`, a `build = "…"` script, a
    // root outside the package), with the files of its directory when that is not one already walked; a product
    // target's root and directory are product code wherever they live, a dev root's own directory is dev code
    let (mut product_roots, mut product_dirs) = (BTreeSet::new(), Vec::new());
    let (mut dev_roots, mut dev_dirs) = (BTreeSet::new(), Vec::new());
    for t in &p.targets {
        let product = t
            .kind
            .iter()
            .any(|k| PRODUCT_TARGET_KINDS.contains(&k.as_str()));
        let rel = rel_of(&t.src_path);
        let standard = ["src/", "examples/", "tests/", "benches/"]
            .iter()
            .any(|d| rel.starts_with(d));
        let dir = t
            .src_path
            .parent()
            .filter(|d| *d != p.dir.as_path())
            .map(|d| (d, format!("{}/", rel_of(d))));
        if let (false, Some((d, _))) = (standard, &dir) {
            for (path, text) in rust_sources(d) {
                let r = rel_of(Path::new(&path));
                if !files.iter().any(|(x, _)| *x == r) {
                    files.push((r, text));
                }
            }
        }
        if !files.iter().any(|(x, _)| *x == rel) {
            match read(&t.src_path) {
                Ok(text) => files.push((rel.clone(), text)),
                // SEAM-01 INV-WS-62: a target root the scan cannot read is code it cannot check (fail closed)
                Err(_) => {
                    out.insert(format!(
                        "INV-WS-62: {}: target `{}` root {rel} cannot be read, so the attestation scan cannot check \
                         it (fail closed)",
                        p.name, t.name
                    ));
                }
            }
        }
        if product {
            product_roots.insert(rel.clone());
            if let Some((_, d)) = dir.filter(|_| !rel.starts_with("src/")) {
                product_dirs.push(d);
            }
        } else if !standard {
            dev_roots.insert(rel.clone());
            if let Some((_, d)) = dir {
                dev_dirs.push(d);
            }
        }
    }
    let test_only = test_only_src_files(&files);
    let product_of = |rel: &str| {
        let under = |dirs: &[String]| dirs.iter().any(|d| rel.starts_with(d.as_str()));
        product_roots.contains(rel)
            || under(product_dirs.as_slice())
            || (!dev_roots.contains(rel)
                && !under(dev_dirs.as_slice())
                && !is_dev_target(rel)
                && !test_only.contains(rel))
    };
    // each walked file's canonical path, with whether it is product code
    let walked: BTreeMap<std::path::PathBuf, bool> = files
        .iter()
        .filter_map(|(rel, _)| {
            std::fs::canonicalize(p.dir.join(rel))
                .ok()
                .map(|c| (c, product_of(rel)))
        })
        .collect();
    let mut src = SourceScan {
        pkg: &p.name,
        b,
        crate_paths: &crate_paths,
        ident_re: &ident_re,
        tokens: BTreeMap::new(),
        out: &mut out,
        scan: &mut *scan,
    };
    // SEAM-01 INV-WS-62: a target root (a build script included) and a `lib.rs`, `main.rs` or `mod.rs` own their
    // directory for `mod x;`; any other file nests its modules below its stem
    let roots: BTreeSet<String> = p
        .targets
        .iter()
        .map(|t| rel_of(&t.src_path))
        .chain(std::iter::once("build.rs".to_owned()))
        .collect();
    let canon_dir = std::fs::canonicalize(&p.dir).unwrap_or_else(|_| p.dir.clone());
    for (rel, text) in &files {
        let product = product_of(rel);
        src.identifiers(rel, text);
        if product {
            src.literals(rel, text);
        }
        let fname = Path::new(rel)
            .file_name()
            .and_then(|f| f.to_str())
            .unwrap_or_default();
        let md = if roots.contains(rel) || ["lib.rs", "main.rs", "mod.rs"].contains(&fname) {
            ModDir::Owns
        } else {
            ModDir::Nested
        };
        // SEAM-01 INV-WS-62: every `include!`, `#[path]` and out-of-line `mod x;` is followed, so a module file
        // outside the walked directories (beside a package-root `lib.rs` or `build.rs`) is read too (#592 B1)
        let opts = Follow {
            modules: Some(md),
            strict: true,
            walked: Some(&walked),
        };
        let (reached, errs) = follow_sources(&p.dir, &p.dir.join(rel), text, product, opts);
        for e in errs {
            // SEAM-01 INV-WS-62: an include or module the scan cannot follow hides code from rules (c) and (d) (fail
            // closed)
            src.out.insert(format!(
                "INV-WS-62: {}: {rel}: {e}; the attestation scan cannot read it (fail closed)",
                p.name
            ));
        }
        for r in &reached {
            if r.via == "module reached from" {
                src.scan
                    .module_files
                    .insert((p.name.clone(), r.path.clone()));
            }
            let shown = r
                .path
                .strip_prefix(&canon_dir)
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|_| r.path.display().to_string());
            let shown = format!("{shown} ({} {rel})", r.via);
            let own = walked.get(&r.path);
            if own.is_none() {
                src.identifiers(&shown, &r.text);
            }
            // a dev or unwalked file pulled into product code is compiled as product, so it is read as product
            if r.product && own != Some(&true) {
                src.literals(&shown, &r.text);
            }
        }
    }
    let findings: Vec<String> = out.into_iter().collect();
    for e in findings {
        scan.findings.err(e);
    }
}

/// The per-package state of rules (c) and (d).
struct SourceScan<'a> {
    pkg: &'a str,
    b: &'a AttestationBoundary,
    crate_paths: &'a BTreeSet<String>,
    ident_re: &'a Regex,
    /// identifier → its banned token, if any (identifiers repeat, so each is tokenized once)
    tokens: BTreeMap<String, Option<String>>,
    out: &'a mut BTreeSet<String>,
    scan: &'a mut AttestationScan,
}

impl SourceScan<'_> {
    /// Rule (c): the identifiers of one file, one finding per (file, identifier) at its first line.
    fn identifiers(&mut self, rel: &str, text: &str) {
        let code = scan_code(text);
        let mut seen = BTreeSet::new();
        for m in self.ident_re.find_iter(&code) {
            let id = m.as_str();
            if id.chars().next().is_some_and(|c| c.is_numeric()) {
                continue;
            }
            // SEAM-01 INV-WS-62: the linker names its providers' crates, and only their crate paths are exempt
            if self.crate_paths.contains(id) {
                *self.scan.linker_paths.entry(id.to_owned()).or_default() += 1;
                continue;
            }
            let b = self.b;
            let tok = self
                .tokens
                .entry(id.to_owned())
                .or_insert_with(|| b.banned_token(id))
                .clone();
            // SEAM-01 INV-WS-62: no core identifier names an attestation format (SEAM-16 INV-EXT-82, CT-EXT-92)
            if let Some(tok) = tok
                && seen.insert(id.to_owned())
            {
                self.out.insert(format!(
                    "INV-WS-62: (c) {}: {rel}:{}: identifier `{id}` carries the banned token `{tok}`; hardware \
                     attestation names stay in the attestation providers (SEAM-16 INV-EXT-82)",
                    self.pkg,
                    line_of(&code, m.start())
                ));
            }
        }
    }

    /// Rule (d): the product string literals of one file (its `#[cfg(test)]` items excluded).
    fn literals(&mut self, rel: &str, text: &str) {
        // SEAM-01 INV-WS-62: only a #[cfg(test)] attached to an item excludes code (a field or arm attribute does not)
        let spans = cfg_test_item_spans(&scan_code(text));
        for (at, lit) in string_literals(text) {
            if spans.iter().any(|&(s, e)| s <= at && at <= e) {
                continue;
            }
            let Some(tok) = self.b.banned_token(&lit) else {
                continue;
            };
            let line = line_of(text, at);
            // SEAM-01 INV-WS-62: an allowed literal is byte-equal to its entry and used only in its packages (M1)
            match self.b.allowed_literals.iter().find(|a| a.literal == lit) {
                Some(a) if a.packages.iter().any(|x| x == self.pkg) => {
                    self.scan.literals_matched.insert(lit);
                }
                Some(a) => {
                    self.out.insert(format!(
                        "INV-WS-62: (d) {}: {rel}:{line}: product literal {lit:?} carries the banned token `{tok}`; \
                         it is an allowed literal only in {:?}",
                        self.pkg, a.packages
                    ));
                }
                None => {
                    self.out.insert(format!(
                        "INV-WS-62: (d) {}: {rel}:{line}: product literal {lit:?} carries the banned token `{tok}` \
                         and equals no [attestation-boundary] allowed-literals entry (exact match)",
                        self.pkg
                    ));
                }
            }
        }
    }
}

/// The 1-based line of byte offset `at` in `text`.
fn line_of(text: &str, at: usize) -> usize {
    text.as_bytes()
        .iter()
        .take(at)
        .filter(|&&c| c == b'\n')
        .count()
        + 1
}

/// Entry point: loads the workspace and layers.toml, runs the checks, prints the report.
pub fn run(root: &Path) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    if layers.layers.is_empty() {
        bail!("layers.toml has no [layers]");
    }
    Ok(check(&ws, &layers).report("check-layers"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::test_pkg;
    use serde_json::json;

    /// The committed layers.toml with the committed DM registry, as [`Layers::load`] reads them.
    fn layers() -> Layers {
        let mut l = Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap();
        l.kinds = KindNames::from_registry_json(include_str!(
            "../../../schemas/records/dm/id-kinds.v1.json"
        ))
        .unwrap();
        l
    }
    fn meta(link: Option<&str>) -> serde_json::Value {
        match link {
            Some(l) => json!({"link-mode": l}),
            None => json!({}),
        }
    }
    fn ws(pkgs: Vec<Pkg>) -> Workspace {
        Workspace {
            pkgs: pkgs.into_iter().map(|p| (p.name.clone(), p)).collect(),
            ..Workspace::default()
        }
    }
    fn only_edges(w: &Workspace, l: &Layers) -> Findings {
        let mut f = Findings::default();
        for p in w.pkgs.values() {
            for d in p.deps.iter().filter(|d| d.first_party) {
                if let Err(e) = l.edge_allowed(p, &d.name) {
                    f.err(e);
                }
            }
        }
        f.extend(check_forbidden(w, l));
        f.extend(check_feature_grants(w, l));
        f
    }

    #[test]
    fn ct_ws_01_forbidden_provider_to_kernel_edge_rejected() {
        let l = layers();
        let bad = ws(vec![test_pkg(
            "nv-stx-cp-014-xfs-store",
            meta(Some("static")),
            &["nv-stx-kernel"],
        )]);
        assert!(!only_edges(&bad, &l).ok());
        let good = ws(vec![test_pkg(
            "nv-stx-cp-014-xfs-store",
            meta(Some("static")),
            &["nv-stx-encoded-store"],
        )]);
        assert!(only_edges(&good, &l).ok(), "{:?}", only_edges(&good, &l));
    }

    /// CT-WS-53 (INV-WS-56, 0.15): xtask and nv-stx-plugin may link the one build pipeline; nothing else widens.
    #[test]
    fn ct_ws_53_build_pipeline_edges() {
        let l = layers();
        // PRESERVE: the edges the contract lists (nv-stx-package since WP-D0-02 task 2: `package-core --nvx`)
        let xtask = ws(vec![test_pkg(
            "xtask",
            json!({}),
            &["nv-stx-testkit", "nv-stx-build", "nv-stx-package"],
        )]);
        assert!(only_edges(&xtask, &l).ok(), "{:?}", only_edges(&xtask, &l));
        let pack = ws(vec![test_pkg(
            "nv-stx-plugin",
            json!({}),
            &["nv-stx-build", "nv-stx-package"],
        )]);
        assert!(only_edges(&pack, &l).ok(), "{:?}", only_edges(&pack, &l));
        // DENY: xtask still links no other first-party crate, and no other tool reaches the pipeline
        let wider = ws(vec![test_pkg("xtask", json!({}), &["nv-stx-kernel"])]);
        assert!(!only_edges(&wider, &l).ok());
        let other = ws(vec![test_pkg("nv-stxctl", json!({}), &["nv-stx-build"])]);
        assert!(!only_edges(&other, &l).ok());
        // DENY (falsification): without the `[same-layer] L8` row, check-layers refuses `nv-stx-plugin -> nv-stx-build`
        let text = include_str!("../../../schemas/workspace/layers.toml");
        let row = "L8  = [[\"nv-stx-plugin\", \"nv-stx-build\"]]";
        assert!(
            text.contains(row),
            "the [same-layer] L8 row moved; update this test"
        );
        let without = Layers::parse(&text.replace(row, "")).unwrap();
        assert!(!only_edges(&pack, &without).ok());
        // PRESERVE: the L8 library needs no [artifacts] linkage row (it is linked into artifacts, never one itself)
        let lib = test_pkg("nv-stx-build", json!({"role": "library"}), &[]);
        let f = check(&ws(vec![lib.clone()]), &l);
        assert!(
            !f.has("nv-stx-build has no layers.toml [artifacts] entry"),
            "{f:?}"
        );
        // DENY: a `library` label does not exempt a package that ships a bin target
        let mut bin = lib;
        bin.targets = vec![crate::workspace::Target {
            name: "nv-stx-build".into(),
            kind: vec!["bin".into()],
            src_path: "/nonexistent/main.rs".into(),
        }];
        assert!(check(&ws(vec![bin]), &l).has("nv-stx-build has no layers.toml [artifacts] entry"));
    }

    /// SEAM-01 1.0 §3.3 L8 row: nv-stx-plugin may link nv-stx-extension (`dev --invoke`, WP-D1-07 slice 1); no other
    /// tool may, and nv-stx-plugin reaches no other L2-L4 crate through it.
    #[test]
    fn l8_only_the_plugin_tool_links_the_extension_host() {
        let l = layers();
        // PRESERVE: the one listed edge
        let dev = ws(vec![test_pkg(
            "nv-stx-plugin",
            json!({}),
            &["nv-stx-extension", "nv-stx-package"],
        )]);
        assert!(only_edges(&dev, &l).ok(), "{:?}", only_edges(&dev, &l));
        // DENY: another tool, and another L2-L4 crate from nv-stx-plugin
        for (from, to) in [
            ("nv-stxctl", "nv-stx-extension"),
            ("nv-stx-pdk-mcp", "nv-stx-extension"),
            ("nv-stx-plugin", "nv-stx-extension-api"),
            ("nv-stx-plugin", "nv-stx-kernel"),
        ] {
            let bad = ws(vec![test_pkg(from, json!({}), &[to])]);
            assert!(!only_edges(&bad, &l).ok(), "{from} -> {to}");
        }
    }

    /// S4.18 L8 row: nv-stxctl may link nv-stx-backup (`backup verify-object`, the pure NXBK codec); no other tool may.
    #[test]
    fn l8_only_nv_stxctl_links_the_backup_codec() {
        let l = layers();
        // PRESERVE: the one listed edge
        let ok = ws(vec![test_pkg("nv-stxctl", json!({}), &["nv-stx-backup"])]);
        assert!(only_edges(&ok, &l).ok(), "{:?}", only_edges(&ok, &l));
        // DENY: another tool
        for from in ["nv-stx-plugin", "nv-stx-pdk-mcp"] {
            let bad = ws(vec![test_pkg(from, json!({}), &["nv-stx-backup"])]);
            assert!(!only_edges(&bad, &l).ok(), "{from} -> nv-stx-backup");
        }
    }

    /// SEAM-16 §3.21 "Local development launch": only nv-stx-plugin compiles it (feature `local-launch`); a service,
    /// a forward, a renamed key or nv-stx-extension's own `full` chaining to it is refused; the real manifests pass.
    #[test]
    fn local_launch_is_compiled_only_for_the_plugin_tool() {
        // PRESERVE: nv-stx-plugin's edge, and a dev-dependency edge elsewhere
        let ok = ws(vec![test_pkg(
            "nv-stx-plugin",
            json!({}),
            &["nv-stx-extension/local-launch"],
        )]);
        assert!(check_local_launch_confined(&ok).ok());
        let mut dev = test_pkg(
            "nv-stx-storage",
            meta(None),
            &["nv-stx-extension/full,local-launch"],
        );
        dev.deps[0].kind = DepKind::Dev;
        assert!(check_local_launch_confined(&ws(vec![dev])).ok());
        // DENY: a service's normal edge, a tool's, and a build edge
        for (from, kind) in [
            ("nv-stx-storage", DepKind::Normal),
            ("nv-stx-lb", DepKind::Normal),
            ("nv-stxctl", DepKind::Normal),
            ("nv-stx-storage", DepKind::Build),
        ] {
            let mut p = test_pkg(from, meta(None), &["nv-stx-extension/local-launch"]);
            p.deps[0].kind = kind;
            let f = check_local_launch_confined(&ws(vec![p]));
            assert!(
                f.has(&format!(
                    "SEAM-16 §3.21: {from} enables nv-stx-extension/local-launch"
                )),
                "{from}: {f:?}"
            );
        }
        // DENY: a feature forward, plain, weak and through a renamed key
        for fwd in [
            "nv-stx-extension/local-launch",
            "nv-stx-extension?/local-launch",
            "ext?/local-launch",
        ] {
            let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
            p.features.insert("default".into(), vec![fwd.into()]);
            let f = check_local_launch_confined(&ws(vec![p]));
            assert!(
                f.has("SEAM-16 §3.21: nv-stx-lb feature `default` enables"),
                "{fwd}: {f:?}"
            );
        }
        // WP-D1-07 t2b. PRESERVE: storage forwards it from a bed feature (its closure reaches bed-config-source)
        let bed_storage = |feat: &str, vals: &[&str]| {
            let mut p = test_pkg("nv-stx-storage", meta(None), &["nv-stx-extension/full"]);
            p.features
                .insert("bed-config-source".into(), vec!["bed-file-identity".into()]);
            p.features
                .insert("dev-gate".into(), vec!["bed-config-source".into()]);
            p.features
                .insert(feat.into(), vals.iter().map(|v| (*v).into()).collect());
            p
        };
        let ok = bed_storage("dev-worker", &["dev-gate", "nv-stx-extension/local-launch"]);
        assert!(check_local_launch_confined(&ws(vec![ok])).ok());
        // DENY: the same forward from a storage feature that is not bed only, from `default` or `generic` even when
        // they name the bed feature, a release set that reaches the bed feature, and the same shape in lb
        for (feat, vals) in [
            ("dev-worker", vec!["nv-stx-extension/local-launch"]),
            ("default", vec!["dev-gate", "nv-stx-extension/local-launch"]),
            (
                "generic",
                vec!["bed-config-source", "nv-stx-extension?/local-launch"],
            ),
        ] {
            let f = check_local_launch_confined(&ws(vec![bed_storage(feat, &vals)]));
            assert!(
                f.has(&format!(
                    "SEAM-16 §3.21: nv-stx-storage feature `{feat}` enables"
                )),
                "{feat}: {f:?}"
            );
        }
        let mut reach = bed_storage("dev-worker", &["dev-gate", "nv-stx-extension/local-launch"]);
        reach
            .features
            .insert("default".into(), vec!["dev-worker".into()]);
        let f = check_local_launch_confined(&ws(vec![reach]));
        assert!(
            f.has("SEAM-16 §3.21: nv-stx-storage's `default` feature set enables"),
            "{f:?}"
        );
        // S2.7 (SEAM-16 OD-EXT-04 (a)): lb is a bed holder too, from a feature whose closure reaches bed-file-identity
        let bed_lb = |feat: &str, vals: &[&str]| {
            let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
            p.features.insert("bed-file-identity".into(), vec![]);
            p.features
                .insert(feat.into(), vals.iter().map(|v| (*v).into()).collect());
            p
        };
        // PRESERVE: lb's dev-worker, through bed-file-identity
        let ok = bed_lb(
            "dev-worker",
            &["bed-file-identity", "nv-stx-extension/local-launch"],
        );
        assert!(check_local_launch_confined(&ws(vec![ok])).ok());
        // DENY: an lb feature that does not reach its bed feature, and lb's `default` naming it
        for (feat, vals) in [
            ("dev-worker", vec!["nv-stx-extension/local-launch"]),
            (
                "default",
                vec!["bed-file-identity", "nv-stx-extension/local-launch"],
            ),
        ] {
            let f = check_local_launch_confined(&ws(vec![bed_lb(feat, &vals)]));
            assert!(
                f.has(&format!(
                    "SEAM-16 §3.21: nv-stx-lb feature `{feat}` enables"
                )),
                "{feat}: {f:?}"
            );
        }
        let mut reach = bed_lb(
            "dev-worker",
            &["bed-file-identity", "nv-stx-extension/local-launch"],
        );
        reach
            .features
            .insert("generic".into(), vec!["dev-worker".into()]);
        let f = check_local_launch_confined(&ws(vec![reach]));
        assert!(
            f.has("SEAM-16 §3.21: nv-stx-lb's `generic` feature set enables"),
            "{f:?}"
        );
        // DENY: a service that is no bed holder, with storage's shape
        let mut kms = bed_storage("dev-worker", &["dev-gate", "nv-stx-extension/local-launch"]);
        kms.name = "nv-stx-kms".into();
        let f = check_local_launch_confined(&ws(vec![kms]));
        assert!(
            f.has("SEAM-16 §3.21: nv-stx-kms feature `dev-worker` enables"),
            "{f:?}"
        );
        // DENY: nv-stx-extension's own `full` chaining to it
        let mut ext = service_from_manifest(
            "nv-stx-extension",
            include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
        );
        assert!(
            ext.features.contains_key("local-launch"),
            "the feature moved"
        );
        ext.features
            .insert("full".into(), vec!["gate".into(), "local-launch".into()]);
        let f = check_local_launch_confined(&ws(vec![ext]));
        assert!(
            f.has("nv-stx-extension feature `full` enables local-launch"),
            "{f:?}"
        );
        // PRESERVE: the real manifests of the extension, lb, storage and the plugin tool pass
        let real = ws(vec![
            service_from_manifest(
                "nv-stx-extension",
                include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
            ),
            service_from_manifest(
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            service_from_manifest(
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            service_from_manifest(
                "nv-stx-plugin",
                include_str!("../../../tools/nv-stx-plugin/Cargo.toml"),
            ),
        ]);
        let f = check_local_launch_confined(&real);
        assert!(f.ok(), "{f:?}");
    }

    /// A real manifest as [`service_from_manifest`] reads it, with the nv-stx-extension edge's own features.
    fn ext_host_from_manifest(name: &str, manifest: &str) -> Pkg {
        let mut p = service_from_manifest(name, manifest);
        let t: toml::Table = manifest.parse().unwrap();
        let edge = t
            .get("dependencies")
            .and_then(|d| d.get("nv-stx-extension"))
            .and_then(|e| e.get("features"))
            .and_then(|f| f.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            });
        if let (Some(features), Some(d)) = (
            edge,
            p.deps.iter_mut().find(|d| d.name == "nv-stx-extension"),
        ) {
            d.features = features;
        }
        p
    }

    /// The real manifests of the extension, its hosts and the plugin tool.
    fn real_ext_hosts() -> Vec<Pkg> {
        vec![
            ext_host_from_manifest(
                "nv-stx-extension",
                include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
            ),
            ext_host_from_manifest(
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            ext_host_from_manifest(
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            ext_host_from_manifest(
                "nv-stx-plugin",
                include_str!("../../../tools/nv-stx-plugin/Cargo.toml"),
            ),
            ext_host_from_manifest(
                "nv-stx-scenarios",
                include_str!("../../../tests/scenarios/Cargo.toml"),
            ),
        ]
    }

    /// S4.23 task 5 L2 (nv-stx's SEAM-01 ruling of 19 November 2026, answer 3): `systemd-units` is storage's (any
    /// edge or feature) and the lb's from its bed feature only; `webhook-egress` is storage's and nv-stx-plugin's. Any
    /// other enabler, on an edge or through a forward, is refused; dev-dependency edges and the test layer are not.
    #[test]
    fn s423_l2_the_unit_launcher_and_the_egress_broker_have_named_holders() {
        let l = layers();
        // PRESERVE: the real manifests (storage's edge holds systemd-units; the lb's dev-worker forwards it from a
        // feature reaching bed-file-identity; storage's data-path and nv-stx-plugin's edge hold webhook-egress;
        // nv-stx-scenarios is layer T)
        let real = ws(real_ext_hosts());
        let real_storage = &real.pkgs["nv-stx-storage"];
        assert!(
            feature_closure(real_storage, "default").contains("nv-stx-extension/webhook-egress"),
            "L1: storage's default set reaches the egress broker through data-path"
        );
        let f = check_ext_feature_holders(&real, &l);
        assert!(f.ok(), "{f:?}");
        // PRESERVE: a dev-dependency edge of any package
        let mut dev = test_pkg(
            "nv-stx-agent",
            meta(None),
            &["nv-stx-extension/systemd-units,webhook-egress"],
        );
        dev.deps[0].kind = DepKind::Dev;
        assert!(check_ext_feature_holders(&ws(vec![dev]), &l).ok());
        // DENY: the agent or kms enabling either on a normal or build edge, the lb on its edge
        for (from, edge, kind) in [
            ("nv-stx-agent", SYSTEMD_UNITS, DepKind::Normal),
            ("nv-stx-kms", SYSTEMD_UNITS, DepKind::Build),
            ("nv-stx-console", WEBHOOK_EGRESS, DepKind::Normal),
            ("nv-stx-lb", SYSTEMD_UNITS, DepKind::Normal),
            ("nv-stx-lb", WEBHOOK_EGRESS, DepKind::Normal),
        ] {
            let mut p = test_pkg(from, meta(None), &[&format!("nv-stx-extension/{edge}")]);
            p.deps[0].kind = kind;
            let f = check_ext_feature_holders(&ws(vec![p]), &l);
            assert!(
                f.has(&format!(
                    "S4.23 L2: {from} enables nv-stx-extension/{edge} on its dependency edge"
                )),
                "{from} {edge}: {f:?}"
            );
        }
        // DENY: the lb's `default` enabling webhook-egress, plainly, weakly and through a renamed key
        for fwd in [
            "nv-stx-extension/webhook-egress",
            "nv-stx-extension?/webhook-egress",
            "ext?/webhook-egress",
        ] {
            let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
            p.features.insert("default".into(), vec![fwd.into()]);
            let f = check_ext_feature_holders(&ws(vec![p]), &l);
            assert!(
                f.has(
                    "S4.23 L2: nv-stx-lb feature `default` enables nv-stx-extension/webhook-egress"
                ),
                "{fwd}: {f:?}"
            );
        }
        // DENY: the lb forwarding systemd-units from a feature that is not bed only, and a release set reaching its
        // bed forward
        let mut lb = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
        lb.features.insert("bed-file-identity".into(), vec![]);
        lb.features.insert(
            "units".into(),
            vec!["nv-stx-extension/systemd-units".into()],
        );
        let f = check_ext_feature_holders(&ws(vec![lb.clone()]), &l);
        assert!(
            f.has("S4.23 L2: nv-stx-lb feature `units` enables nv-stx-extension/systemd-units"),
            "{f:?}"
        );
        lb.features.insert(
            "units".into(),
            vec![
                "bed-file-identity".into(),
                "nv-stx-extension/systemd-units".into(),
            ],
        );
        assert!(check_ext_feature_holders(&ws(vec![lb.clone()]), &l).ok());
        lb.features.insert("default".into(), vec!["units".into()]);
        let f = check_ext_feature_holders(&ws(vec![lb]), &l);
        assert!(
            f.has(
                "S4.23 L2: nv-stx-lb's `default` feature set enables nv-stx-extension/systemd-units"
            ),
            "{f:?}"
        );
        // DENY: nv-stx-extension's own `full` chaining to either
        for feature in [SYSTEMD_UNITS, WEBHOOK_EGRESS] {
            let mut ext = real.pkgs["nv-stx-extension"].clone();
            assert!(ext.features.contains_key(feature), "{feature} moved");
            ext.features
                .insert("full".into(), vec!["gate".into(), feature.into()]);
            let f = check_ext_feature_holders(&ws(vec![ext]), &l);
            assert!(
                f.has(&format!(
                    "S4.23 L2: nv-stx-extension feature `full` enables {feature}"
                )),
                "{f:?}"
            );
        }
    }

    /// S4.23 task 5 L3 (answer 4): a `default` or `generic` set that links nv-stx-extension `full` holds
    /// `systemd-units` and never reaches `local-launch`; the real tree passes.
    #[test]
    fn s423_l3_a_shipped_extension_host_launches_only_through_units() {
        let l = layers();
        // PRESERVE: the real manifests (storage's default and generic link full with systemd-units on the edge)
        let f = check_shipped_ext_hosts_launch_through_units(&ws(real_ext_hosts()), &l);
        assert!(f.ok(), "{f:?}");
        let storage = |edge: &str, default: &[&str]| {
            let mut p = test_pkg("nv-stx-storage", meta(None), &[edge]);
            p.features.insert(
                "data-path".into(),
                vec!["nv-stx-extension/webhook-egress".into()],
            );
            p.features.insert(
                "default".into(),
                default.iter().map(|v| (*v).to_owned()).collect(),
            );
            p
        };
        // PRESERVE: systemd-units through a forward in the closure instead of the edge
        let fwd = storage(
            "nv-stx-extension/full",
            &["data-path", "nv-stx-extension/systemd-units"],
        );
        assert!(check_shipped_ext_hosts_launch_through_units(&ws(vec![fwd]), &l).ok());
        // DENY: `default` links full without systemd-units, on the edge and through a forward
        for (edge, default) in [
            ("nv-stx-extension/full", vec!["data-path"]),
            ("nv-stx-extension", vec!["nv-stx-extension/full"]),
        ] {
            let f = check_shipped_ext_hosts_launch_through_units(
                &ws(vec![storage(edge, &default)]),
                &l,
            );
            assert!(
                f.has("S4.23 L3: nv-stx-storage's `default` feature set links nv-stx-extension/full without systemd-units"),
                "{edge} {default:?}: {f:?}"
            );
        }
        // DENY: `default` reaching local-launch: on the edge, directly, through data-path, through a renamed key
        let mut on_edge = storage("nv-stx-extension/full,systemd-units,local-launch", &[]);
        on_edge.features.insert("default".into(), vec![]);
        let mut via_data_path = storage("nv-stx-extension/full,systemd-units", &["data-path"]);
        via_data_path.features.insert(
            "data-path".into(),
            vec!["nv-stx-extension/local-launch".into()],
        );
        for p in [
            on_edge,
            storage(
                "nv-stx-extension/full,systemd-units",
                &["nv-stx-extension/local-launch"],
            ),
            via_data_path,
            storage(
                "nv-stx-extension/full,systemd-units",
                &["ext?/local-launch"],
            ),
        ] {
            let f = check_shipped_ext_hosts_launch_through_units(&ws(vec![p.clone()]), &l);
            assert!(
                f.has("S4.23 L3: nv-stx-storage's `default` feature set reaches nv-stx-extension/local-launch"),
                "{:?}: {f:?}",
                p.features
            );
        }
        // PRESERVE: a package whose sets do not link full (the lb links `gate`) needs no units
        let lb = ext_host_from_manifest(
            "nv-stx-lb",
            include_str!("../../../services/nv-stx-lb/Cargo.toml"),
        );
        assert!(check_shipped_ext_hosts_launch_through_units(&ws(vec![lb]), &l).ok());
    }

    /// WP-D1-07 slice 2: the development gate is linked only by storage's bed feature `dev-gate`, never by `default`,
    /// `generic` or another package, and never without `bed-config-source`.
    #[test]
    fn the_dev_gate_stays_out_of_every_release_graph() {
        let storage = || {
            service_from_manifest(
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            )
        };
        // PRESERVE: the real storage manifest (and the plugin tool's dev edge) pass, and storage does declare the gate
        let real = storage();
        assert!(
            real.features
                .get("dev-gate")
                .is_some_and(|v| v.iter().any(|x| x == "dep:nv-stx-dev-gate")),
            "the feature moved"
        );
        let mut tool = test_pkg("nv-stx-plugin", meta(None), &["nv-stx-dev-gate"]);
        tool.deps[0].kind = DepKind::Dev;
        let f = check_dev_gate_confined(&ws(vec![real, tool]));
        assert!(f.ok(), "{f:?}");
        // DENY: default or generic reaching it, directly or through dev-gate
        for root in ["default", "generic"] {
            for via in ["dev-gate", "dep:nv-stx-dev-gate", "nv-stx-dev-gate?/x"] {
                let mut p = storage();
                p.features.get_mut(root).unwrap().push(via.into());
                let f = check_dev_gate_confined(&ws(vec![p]));
                assert!(
                    f.has(&format!("nv-stx-storage's `{root}` feature set enables")),
                    "{root} via {via}: {f:?}"
                );
            }
        }
        // DENY: a storage feature that links it without the bed feature
        let mut p = storage();
        p.features
            .insert("sneaky".into(), vec!["dep:nv-stx-dev-gate".into()]);
        let f = check_dev_gate_confined(&ws(vec![p]));
        assert!(
            f.has("feature `sneaky` enables nv-stx-dev-gate without bed-config-source"),
            "{f:?}"
        );
        // DENY: storage linking it unconditionally
        let mut p = storage();
        for d in p.deps.iter_mut().filter(|d| d.name == DEV_GATE_PROVIDER) {
            d.optional = false;
        }
        let f = check_dev_gate_confined(&ws(vec![p]));
        assert!(f.has("links nv-stx-dev-gate unconditionally"), "{f:?}");
        // DENY: any other package's normal or build edge
        for (from, kind) in [
            ("nv-stx-lb", DepKind::Normal),
            ("nv-stx-agent", DepKind::Normal),
            ("nv-stx-plugin", DepKind::Normal),
            ("nv-stx-kms", DepKind::Build),
        ] {
            let mut p = test_pkg(from, meta(None), &["nv-stx-dev-gate"]);
            p.deps[0].kind = kind;
            p.deps[0].optional = true;
            let f = check_dev_gate_confined(&ws(vec![p]));
            assert!(
                f.has(&format!("WP-D1-07: {from} links nv-stx-dev-gate")),
                "{from}: {f:?}"
            );
        }
    }

    /// CT-WS-12 plugin purity (WP-D2-01 §3). DENY: a plugin's normal path edge to nv-stx-kernel, its build edge to
    /// nv-stx-types, its dev edge to nv-stx-testkit, a registry crate named nv-stx-kernel (not a path), and an SDK
    /// crate that itself reaches nv-stx-types (the `cargo tree | grep` check). PRESERVE: the SDK's real shape, the
    /// plugin -> sdk + macros, sdk -> sdk-rt + macros, sdk-rt -> prost, with a dev edge of the SDK left unfollowed.
    #[test]
    fn ct_ws_12_plugin_purity() {
        let plugin = |deps: &[&str], kind: DepKind| {
            let mut p = test_pkg("nv-stx-cp-007-validator", meta(Some("process")), deps);
            for d in &mut p.deps {
                if !PLUGIN_DIRECT.contains(&d.name.as_str()) {
                    d.kind = kind;
                }
            }
            p
        };
        let sdk = |extra: &[&str]| {
            let mut deps = vec!["nv-stx-plugin-sdk-rt", "nv-stx-plugin-sdk-macros"];
            deps.extend_from_slice(extra);
            test_pkg("nv-stx-plugin-sdk", json!({}), &deps)
        };
        let mut rt = test_pkg("nv-stx-plugin-sdk-rt", json!({}), &["prost"]);
        rt.deps[0].first_party = false;
        let macros = test_pkg("nv-stx-plugin-sdk-macros", json!({}), &[]);
        let purity = |pkgs: Vec<Pkg>| {
            let w = ws(pkgs);
            check_plugin_purity(&w, &w.pkgs["nv-stx-cp-007-validator"])
        };
        let direct = ["nv-stx-plugin-sdk", "nv-stx-plugin-sdk-macros"];
        let base = || vec![sdk(&[]), rt.clone(), macros.clone()];
        // PRESERVE: the real shape passes, and the SDK's own dev edge to an internal crate is not followed
        let mut sdk_dev = sdk(&["nv-stx-testkit"]);
        sdk_dev.deps[2].kind = DepKind::Dev;
        let mut pkgs = vec![sdk_dev, rt.clone(), macros.clone()];
        pkgs.push(plugin(&direct, DepKind::Normal));
        let f = purity(pkgs);
        assert!(f.ok(), "{f:?}");
        // DENY: each direct kind
        for (dep, kind) in [
            ("nv-stx-kernel", DepKind::Normal),
            ("nv-stx-types", DepKind::Build),
            ("nv-stx-testkit", DepKind::Dev),
        ] {
            let mut pkgs = base();
            pkgs.push(plugin(&[direct[0], direct[1], dep], kind));
            let f = purity(pkgs);
            assert!(
                f.has(&format!("depends on {dep} ({kind:?} edge)")),
                "{dep}: {f:?}"
            );
        }
        // DENY: an nv-stx-* name from a registry, not a path, is still refused
        let mut squat = plugin(&[direct[0], direct[1], "nv-stx-kernel"], DepKind::Normal);
        squat.deps[2].first_party = false;
        let mut pkgs = base();
        pkgs.push(squat);
        assert!(purity(pkgs).has("depends on nv-stx-kernel"));
        // DENY: the SDK reaching an internal crate (normal or build edge) taints every plugin
        for kind in [DepKind::Normal, DepKind::Build] {
            let mut bad_sdk = sdk(&["nv-stx-types"]);
            bad_sdk.deps[2].kind = kind;
            let f = purity(vec![
                bad_sdk,
                rt.clone(),
                macros.clone(),
                plugin(&direct, DepKind::Normal),
            ]);
            assert!(
                f.has("reaches nv-stx-types through nv-stx-plugin-sdk"),
                "{f:?}"
            );
        }
        // DENY: a reached crate that is not a workspace package fails closed
        let f = purity(vec![
            sdk(&[]),
            macros.clone(),
            plugin(&direct, DepKind::Normal),
        ]);
        assert!(f.has("reaches nv-stx-plugin-sdk-rt, which is not a workspace package"));
        // and the rule is wired into check() for every L6 package
        let l = layers();
        let mut pkgs = base();
        pkgs.push(plugin(
            &[direct[0], direct[1], "nv-stx-kernel"],
            DepKind::Normal,
        ));
        assert!(
            check(&ws(pkgs), &l)
                .has("INV-WS-17: plugin nv-stx-cp-007-validator depends on nv-stx-kernel")
        );
    }

    /// CT-WS-12 on the scaffolded CP-008 (WP-D2-01 task 2: `plugins/cp-008-derived-output` is the `async-worker`
    /// template's render, held byte for byte by nv-stx-plugin's tests). ALLOW: the real package, loaded with the
    /// nested `plugins/` workspace, passes the purity gate and the whole check() finds nothing about it. DENY: the
    /// same package with an internal import (the normal path edge to nv-stx-kernel that `use nv_stx_kernel::…`
    /// needs, and a build edge to nv-stx-types) is refused, each by its kind.
    #[test]
    fn ct_ws_12_the_scaffolded_cp008_is_pure_and_an_internal_import_is_refused() {
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let name = "nv-stx-cp-008-derived-output";
        let p = real
            .pkgs
            .get(name)
            .expect("harness: the nested plugins/ workspace is loaded");
        let sdk = p
            .deps
            .iter()
            .find(|d| d.name == "nv-stx-plugin-sdk")
            .expect("harness: CP-008 depends on the SDK")
            .clone();
        let f = check_plugin_purity(&real, p);
        assert!(f.ok(), "ALLOW: {f:?}");
        let all = check(&real, &layers());
        assert!(
            !all.has(name),
            "the real tree's check() names CP-008: {all:?}"
        );
        for (dep, kind) in [
            ("nv-stx-kernel", DepKind::Normal),
            ("nv-stx-types", DepKind::Build),
        ] {
            let mut bad = p.clone();
            let mut d = sdk.clone();
            d.name = dep.to_owned();
            d.kind = kind;
            bad.deps.push(d);
            let f = check_plugin_purity(&real, &bad);
            assert!(
                f.has(&format!("plugin {name} depends on {dep} ({kind:?} edge)")),
                "DENY {dep}: {f:?}"
            );
        }
    }

    /// The SDK dependency line of every `Cargo.toml.tmpl` and the path form `nv-stx-plugin new --sdk-path` writes in
    /// its place (`scaffold::render`); `{{name}}` and `{{sdk_version}}` are filled as it fills them.
    fn render_template_cargo(tmpl: &str, name: &str, root: &Path) -> String {
        let registry = "nv-stx-plugin-sdk = \"={{sdk_version}}\"";
        assert_eq!(
            tmpl.matches(registry).count(),
            1,
            "harness: the template's SDK line"
        );
        let path = format!(
            "nv-stx-plugin-sdk = {{ path = \"{}/crates/nv-stx-plugin-sdk\", version = \"=0.1.0\" }}",
            root.display()
        );
        let out = tmpl
            .replace(registry, &path)
            .replace("{{name}}", name)
            .replace("{{sdk_version}}", "0.1.0");
        assert!(!out.contains("{{"), "harness: a placeholder is left");
        out
    }

    /// The purity gate's findings for one rendered template: `cargo_toml` and the template's `src/main.rs` are written
    /// as the only member of a fresh cargo workspace under the repo's `target/` (inside the root, so its package is
    /// first-party as `plugins/` members are), its lock is the root lock adjusted offline, and the workspace is loaded
    /// with the gate's own `cargo metadata` next to the real tree, then judged by `check_plugin_purity`.
    fn purity_of_rendered(
        real: &Workspace,
        tag: &str,
        name: &str,
        cargo_toml: &str,
        main_rs: &str,
    ) -> Findings {
        let root = crate::root();
        let dir = root
            .join("target/ct-ws-12-templates")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("p/src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"p\"]\nresolver = \"3\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("p/Cargo.toml"), cargo_toml).unwrap();
        std::fs::write(dir.join("p/src/main.rs"), main_rs).unwrap();
        std::fs::copy(root.join("Cargo.lock"), dir.join("Cargo.lock")).unwrap();
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let adjusted = std::process::Command::new(&cargo)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--offline",
                "--manifest-path",
            ])
            .arg(dir.join("Cargo.toml"))
            .output()
            .expect("harness: cargo runs");
        assert!(
            adjusted.status.success(),
            "harness: the rendered workspace resolves offline: {}",
            String::from_utf8_lossy(&adjusted.stderr)
        );
        let mut w = real.clone();
        w.add_metadata(&dir.join("Cargo.toml"))
            .expect("harness: the gate loads the rendered workspace");
        let p = w
            .pkgs
            .get(name)
            .expect("harness: the rendered package is first-party")
            .clone();
        let f = check_plugin_purity(&w, &p);
        let _ = std::fs::remove_dir_all(&dir);
        f
    }

    /// CT-WS-12 on every template's render (XO, 12 Nov 2026: the scaffold-then-gate chain made direct, the
    /// `Cargo.toml` included). Each `tools/nv-stx-plugin/templates/*/` is rendered as `new --sdk-path` renders it and
    /// gated as a real workspace (`purity_of_rendered`). ALLOW: every template passes. DENY (falsification): the same
    /// template with an nv-stx-kernel normal edge, or with an nv-stx-types build edge, is refused by kind.
    #[test]
    fn ct_ws_12_every_template_render_passes_the_purity_gate() {
        let root = crate::root();
        let real = Workspace::load(&root).expect("workspace loads (harness)");
        let tdir = root.join("tools/nv-stx-plugin/templates");
        let mut templates: Vec<String> = std::fs::read_dir(&tdir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().join("Cargo.toml.tmpl").is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        templates.sort();
        assert_eq!(
            templates,
            ["async-worker", "rust-multi-hook"],
            "harness: the templates"
        );
        for t in &templates {
            let tmpl = std::fs::read_to_string(tdir.join(t).join("Cargo.toml.tmpl")).unwrap();
            let main_rs = std::fs::read_to_string(tdir.join(t).join("src/main.rs")).unwrap();
            let name = format!("ct-ws-12-{t}");
            let cargo = render_template_cargo(&tmpl, &name, &root);
            let f = purity_of_rendered(&real, t, &name, &cargo, &main_rs);
            assert!(f.ok(), "ALLOW {t}: {f:?}");
            let kernel = cargo.replacen(
                "[dependencies]\n",
                &format!(
                    "[dependencies]\nnv-stx-kernel = {{ path = \"{}/crates/nv-stx-kernel\" }}\n",
                    root.display()
                ),
                1,
            );
            assert_ne!(
                kernel, cargo,
                "harness: the template has a [dependencies] table"
            );
            let types = format!(
                "{cargo}\n[build-dependencies]\nnv-stx-types = {{ path = \"{}/crates/nv-stx-types\" }}\n",
                root.display()
            );
            for (bad, dep, kind) in [
                (kernel, "nv-stx-kernel", DepKind::Normal),
                (types, "nv-stx-types", DepKind::Build),
            ] {
                let f = purity_of_rendered(&real, &format!("{t}-{dep}"), &name, &bad, &main_rs);
                assert!(
                    f.has(&format!("plugin {name} depends on {dep} ({kind:?} edge)")),
                    "DENY {t} {dep}: {f:?}"
                );
            }
        }
    }

    #[test]
    fn ct_ws_23_mint_feature_grants() {
        let l = layers();
        let provider = ws(vec![test_pkg(
            "nv-stx-cp-018-authz",
            meta(Some("static")),
            &["nv-stx-auth/mint"],
        )]);
        assert!(check_feature_grants(&provider, &l).has("INV-WS-40"));
        let md = ws(vec![test_pkg(
            "nv-stx-metadata",
            json!({}),
            &["nv-stx-types/mint-ids"],
        )]);
        assert!(check_feature_grants(&md, &l).has("INV-WS-40"));
        let ok = ws(vec![
            test_pkg(
                "nv-stx-kernel",
                json!({}),
                &["nv-stx-types/mint-context,mint-ids"],
            ),
            test_pkg("nv-stx-verifier", json!({}), &["nv-stx-types/mint-ids"]),
            test_pkg("nv-stx-console", json!({}), &["nv-stx-types/mint-ids"]),
        ]);
        assert!(check_feature_grants(&ok, &l).ok());
    }

    /// CT-WS-66 (SEAM-01 0.69, nv-stx's changes 1 and 4): the kernel's buffer broker crate is bound by every kernel rule.
    /// DENY: nv-stx-kernel-buffers -> nv-stx-object-io (and -> a provider) under INV-WS-08; it enabling
    /// `nv-stx-types/mint-context` or `mint-ids` (it has no `[mint]` grant); the reverse same-layer edge to the kernel.
    /// PRESERVE: the kernel -> nv-stx-kernel-buffers (feature `buffers`), and the broker crate's own edges to
    /// nv-stx-transport, nv-stx-types and nv-stx-buffer-seal.
    #[test]
    fn ct_ws_66_the_broker_crate_is_bound_by_the_kernel_rules() {
        let l = layers();
        assert_eq!(l.layer_of("nv-stx-kernel-buffers"), Some("L3"));
        assert_eq!(l.layer_of("nv-stx-buffer-seal"), Some("L0"));
        // PRESERVE
        let good = ws(vec![
            test_pkg("nv-stx-kernel", json!({}), &["nv-stx-kernel-buffers"]),
            test_pkg(
                "nv-stx-kernel-buffers",
                json!({}),
                &["nv-stx-transport", "nv-stx-types", "nv-stx-buffer-seal"],
            ),
            test_pkg("nv-stx-transport", json!({}), &["nv-stx-buffer-seal"]),
        ]);
        assert!(only_edges(&good, &l).ok(), "{:?}", only_edges(&good, &l));
        // DENY: INV-WS-08, the kernel's forbidden edges
        for to in [
            "nv-stx-object-io",
            "nv-stx-cp-014-xfs-store",
            "nv-stx-extension",
        ] {
            let bad = ws(vec![test_pkg("nv-stx-kernel-buffers", json!({}), &[to])]);
            assert!(
                check_forbidden(&bad, &l).has("INV-WS-08"),
                "nv-stx-kernel-buffers -> {to}: {:?}",
                check_forbidden(&bad, &l)
            );
        }
        // DENY: no mint grant
        for feat in ["nv-stx-types/mint-context", "nv-stx-types/mint-ids"] {
            let bad = ws(vec![test_pkg("nv-stx-kernel-buffers", json!({}), &[feat])]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-40"), "{feat}");
        }
        // DENY: the broker crate never depends on the kernel (one same-layer direction only)
        let back = ws(vec![test_pkg(
            "nv-stx-kernel-buffers",
            json!({}),
            &["nv-stx-kernel"],
        )]);
        assert!(!only_edges(&back, &l).ok());
    }

    /// CT-WS-23 (SEAM-01 0.30): `[mint.dev-only]` seals `nv-stx-metadata/test-doubles` to CP-019's
    /// `[dev-dependencies]`.
    #[test]
    fn ct_ws_23_dev_only_features_are_sealed() {
        const CP019: &str = "nv-stx-cp-019-tikv-metadata";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get("nv-stx-metadata/test-doubles"),
            Some(&vec![CP019.to_owned()])
        );
        let owner = || {
            let mut p = test_pkg("nv-stx-metadata", json!({}), &["nv-stx-types"]);
            p.features.insert("test-doubles".into(), vec![]);
            p
        };
        let with_kind = |pkg: &str, kind: DepKind| {
            let mut p = test_pkg(pkg, json!({}), &["nv-stx-metadata/test-doubles"]);
            p.deps[0].kind = kind;
            p
        };
        // PRESERVE: the owner declares the feature, and CP-019's [dev-dependencies] enable it beside its normal edge
        let mut cp019 = with_kind(CP019, DepKind::Dev);
        cp019
            .deps
            .extend(test_pkg(CP019, json!({}), &["nv-stx-metadata"]).deps);
        // CP-019 owns a sealed feature too since 0.42 (LbAdapterFixture); the owner declares it, as the real one does
        cp019.features.insert("test-doubles".into(), vec![]);
        let ok = ws(vec![owner(), cp019]);
        let f = check_dev_only_features(&ok, &l);
        assert!(f.ok(), "{f:?}");
        // DENY (a): a normal or build edge enabling it, even CP-019's own
        for kind in [DepKind::Normal, DepKind::Build] {
            for pkg in [CP019, "nv-stx-storage"] {
                let bad = ws(vec![owner(), with_kind(pkg, kind)]);
                assert!(
                    check_dev_only_features(&bad, &l).has("INV-WS-40"),
                    "{pkg} {kind:?}"
                );
            }
        }
        // DENY (b): another package's [dev-dependencies]
        let bad = ws(vec![owner(), with_kind("nv-stx-kernel", DepKind::Dev)]);
        assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"));
        // DENY (c): a [features] entry naming it, plain or weak
        for entry in [
            "nv-stx-metadata/test-doubles",
            "nv-stx-metadata?/test-doubles",
        ] {
            let mut p = test_pkg(CP019, json!({}), &["nv-stx-metadata"]);
            p.features.insert("testing".into(), vec![entry.into()]);
            let bad = ws(vec![owner(), p]);
            assert!(
                check_dev_only_features(&bad, &l).has("INV-WS-40"),
                "{entry}"
            );
        }
        // DENY (d): an owner feature chaining to it (default, or any name a normal edge could enable)
        for name in ["default", "doubles"] {
            let mut o = owner();
            o.features.insert(name.into(), vec!["test-doubles".into()]);
            let bad = ws(vec![o]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // DENY: a sealed feature the owner does not declare (a stale table)
        let bad = ws(vec![test_pkg("nv-stx-metadata", json!({}), &[])]);
        assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"));
    }

    /// CT-WS-23 (SEAM-01 0.39, D36 S2b-2 B1): `nv-stx-kernel/test-doubles` (`AuthenticatedNamespaceAuthority::for_test`)
    /// is sealed to the `[dev-dependencies]` of nv-stx-storage and nv-stx-object-io, and `[kernel-features]`
    /// (INV-WS-09) leaves a sealed kernel feature to the dev-only rule and still refuses every unsealed one.
    #[test]
    fn ct_ws_23_kernel_test_doubles_are_sealed_and_exempt_from_kernel_features() {
        const SEALED: &str = "nv-stx-kernel/test-doubles";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get(SEALED),
            Some(&vec![
                "nv-stx-storage".to_owned(),
                "nv-stx-object-io".to_owned()
            ])
        );
        let kernel = || {
            let mut p = test_pkg("nv-stx-kernel", json!({}), &["nv-stx-types"]);
            for feat in ["object", "keys", "buffers", "test-doubles"] {
                p.features.insert(feat.into(), vec![]);
            }
            p
        };
        // `pkg` with its product edge `nv-stx-kernel/<normal>` and a [dev-dependencies] edge `nv-stx-kernel/<dev>`
        let with_dev = |pkg: &str, normal: &str, dev: &str| {
            let mut p = test_pkg(pkg, json!({}), &[normal]);
            let mut d = test_pkg(pkg, json!({}), &[dev]).deps;
            d[0].kind = DepKind::Dev;
            p.deps.extend(d);
            p
        };
        let both = |w: &Workspace| {
            let mut f = check_feature_grants(w, &l);
            f.extend(check_dev_only_features(w, &l));
            f
        };
        // PRESERVE: storage (listed in [kernel-features]) and object-io (not listed) enable it on their dev edges
        let ok = ws(vec![
            kernel(),
            with_dev(
                "nv-stx-storage",
                "nv-stx-kernel/object,keys,buffers",
                SEALED,
            ),
            with_dev("nv-stx-object-io", "nv-stx-kernel/object", SEALED),
        ]);
        let f = both(&ok);
        assert!(f.ok(), "{f:?}");
        // DENY: storage's normal edge, an unlisted package's dev edge (lb, and the agent whose [kernel-features] is
        // empty), and a [features] entry naming it are each refused by the dev-only rule
        let mut normal = test_pkg("nv-stx-storage", json!({}), &[]);
        normal.deps = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-kernel/object,test-doubles"],
        )
        .deps;
        let mut feature_entry = test_pkg("nv-stx-object-io", json!({}), &["nv-stx-kernel"]);
        feature_entry
            .features
            .insert("testing".into(), vec![SEALED.into()]);
        for (name, p) in [
            ("storage normal edge", normal),
            (
                "lb dev edge",
                with_dev("nv-stx-lb", "nv-stx-kernel/keys", SEALED),
            ),
            (
                "agent dev edge",
                with_dev("nv-stx-agent", "nv-stx-kernel", SEALED),
            ),
            ("object-io [features] entry", feature_entry),
        ] {
            let bad = ws(vec![kernel(), p]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // DENY: an unsealed kernel feature outside storage's [kernel-features] list is still INV-WS-09, on a dev edge
        // as on a normal one (the exemption covers sealed features only)
        for kind in [DepKind::Dev, DepKind::Normal] {
            let mut p = test_pkg("nv-stx-storage", json!({}), &["nv-stx-kernel/hazmat"]);
            p.deps[0].kind = kind;
            let bad = ws(vec![kernel(), p]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-09"), "{kind:?}");
        }
    }

    /// S6.25 (F) (SEAM-14 ruling of 9 November 2026, D1/ruling 2): the kernel minting features `outbox-scan-mint` and
    /// `recovery-mint` are granted to nv-stx-storage alone. PRESERVE: storage's data-path feature enabling both, and
    /// the real tree's `bed-config-source` reaching `outbox-scan-mint`. DENY: lb (listed, without them), the agent
    /// (listed, empty) and an unlisted library (object-io), each by a normal edge and by a `[features]` entry.
    #[test]
    fn s625f_kernel_minting_features_are_storage_only() {
        let l = layers();
        assert!(
            l.kernel_features
                .get("nv-stx-storage")
                .is_some_and(|v| v.iter().any(|f| f == "outbox-scan-mint")),
            "the storage row grants outbox-scan-mint"
        );
        let kernel = || {
            let mut p = test_pkg("nv-stx-kernel", json!({}), &["nv-stx-types"]);
            for feat in [
                "object",
                "keys",
                "buffers",
                "recovery-mint",
                "outbox-scan-mint",
                "bucket-binding-mint",
                "installation-admin-mint",
            ] {
                p.features.insert(feat.into(), vec![]);
            }
            p
        };
        let via_feature = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &["nv-stx-kernel"]);
            p.features
                .insert("data-path".into(), vec![format!("nv-stx-kernel/{feat}")]);
            p
        };
        // S2.7 task 3 (nv-stx's SEAM-01 ruling of 14 November 2026): bucket-binding-mint is storage's alone too
        // S2.7 task 3 slice 1: installation-admin-mint likewise
        for feat in [
            "outbox-scan-mint",
            "recovery-mint",
            "bucket-binding-mint",
            "installation-admin-mint",
        ] {
            let ok = ws(vec![kernel(), via_feature("nv-stx-storage", feat)]);
            let f = check_feature_grants(&ok, &l);
            assert!(f.ok(), "storage {feat}: {f:?}");
            for pkg in ["nv-stx-lb", "nv-stx-agent", "nv-stx-object-io"] {
                let edge = format!("nv-stx-kernel/{feat}");
                let bad = ws(vec![kernel(), test_pkg(pkg, json!({}), &[edge.as_str()])]);
                assert!(
                    check_feature_grants(&bad, &l).has("INV-WS-09"),
                    "{pkg} normal edge {feat}"
                );
                let bad = ws(vec![kernel(), via_feature(pkg, feat)]);
                assert!(
                    check_feature_grants(&bad, &l).has("INV-WS-09"),
                    "{pkg} [features] entry {feat}"
                );
            }
        }
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let storage = real.pkgs.get("nv-stx-storage").expect("storage");
        assert!(
            feature_closure(storage, "bed-config-source")
                .contains("nv-stx-kernel/outbox-scan-mint"),
            "storage's data path enables the grant mint"
        );
        assert!(
            feature_closure(storage, "provider-cp-019")
                .contains("nv-stx-kernel/bucket-binding-mint"),
            "storage's CP-019 build enables the bucket-binding mint"
        );
        assert!(
            feature_closure(storage, "provider-cp-019")
                .contains("nv-stx-kernel/installation-admin-mint"),
            "storage's CP-019 build enables the installation-admin mint"
        );
        let f = check_feature_grants(&real, &l);
        assert!(f.ok(), "the real tree: {f:?}");
    }

    /// S4.18 B3a (nv-stx's condition 2, CT fixture "second enabler"): `nv-stx-kernel/backup-read-mint` is storage's
    /// alone and only through its `backup-loopback` feature (S4.18 F1; `dev-gate` reaches it only by implying that
    /// feature). PRESERVE: storage's `backup-loopback` naming it, and the real tree (where `backup-loopback` and
    /// `dev-gate` reach it and neither the default nor the generic set does). DENY: an lb `[features]` entry and a
    /// library's, storage through another feature (`data-path`, and `dev-gate` naming it directly) or a dependency edge,
    /// and a kernel feature implying it.
    #[test]
    fn s418_b3a_backup_read_mint_is_storage_backup_loopback_only() {
        let l = layers();
        let kernel = || {
            let mut p = test_pkg("nv-stx-kernel", json!({}), &["nv-stx-types"]);
            p.features.insert(BACKUP_READ_MINT.into(), vec![]);
            p.features.insert("object".into(), vec![]);
            p
        };
        let named = format!("nv-stx-kernel/{BACKUP_READ_MINT}");
        let with = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &["nv-stx-kernel"]);
            p.features.insert(feat.into(), vec![named.clone()]);
            p
        };
        let ok = check_feature_grants(
            &ws(vec![
                kernel(),
                with(BACKUP_READ_MINT_GRANTEE, "backup-loopback"),
            ]),
            &l,
        );
        assert!(ok.ok(), "storage backup-loopback: {ok:?}");
        for pkg in ["nv-stx-lb", "nv-stx-object-io"] {
            let bad = ws(vec![kernel(), with(pkg, "x")]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-40"), "{pkg}");
        }
        for other in ["data-path", "dev-gate", "generic"] {
            let other_feature = ws(vec![kernel(), with(BACKUP_READ_MINT_GRANTEE, other)]);
            assert!(
                check_feature_grants(&other_feature, &l).has("INV-WS-40"),
                "{other}"
            );
        }
        let edge = ws(vec![
            kernel(),
            test_pkg(BACKUP_READ_MINT_GRANTEE, json!({}), &[named.as_str()]),
        ]);
        assert!(check_feature_grants(&edge, &l).has("INV-WS-40"));
        let mut implied = kernel();
        implied
            .features
            .insert("object".into(), vec![BACKUP_READ_MINT.into()]);
        let bad = ws(vec![
            implied,
            with(BACKUP_READ_MINT_GRANTEE, "backup-loopback"),
        ]);
        assert!(check_feature_grants(&bad, &l).has("INV-WS-40"));
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let storage = real.pkgs.get("nv-stx-storage").expect("storage");
        assert!(feature_closure(storage, "backup-loopback").contains(&named));
        assert!(feature_closure(storage, "dev-gate").contains(&named));
        assert!(!feature_closure(storage, "default").contains(&named));
        assert!(!feature_closure(storage, "generic").contains(&named));
        assert!(!feature_closure(storage, "bed-config-source").contains(&named));
        let f = check_feature_grants(&real, &l);
        assert!(f.ok(), "the real tree: {f:?}");
    }

    /// S4.32 slice S2 (the SEAM-14 owner's condition): `nv-stx-kernel/replica-write-mint` is storage's alone.
    /// PRESERVE: storage's `data-path` naming it, and the real tree (where `data-path` reaches it). DENY: an lb and a
    /// library `[features]` entry, even with the feature added to lb's `[kernel-features]` row, and a kernel feature
    /// implying it.
    #[test]
    fn s432_s2_replica_write_mint_is_storage_only() {
        let l = layers();
        let kernel = || {
            let mut p = test_pkg(KERNEL, json!({}), &["nv-stx-types"]);
            p.features.insert(REPLICA_WRITE_MINT.into(), vec![]);
            p.features.insert("object".into(), vec![]);
            p
        };
        let named = format!("{KERNEL}/{REPLICA_WRITE_MINT}");
        let with = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &[KERNEL]);
            p.features.insert(feat.into(), vec![named.clone()]);
            p
        };
        let ok = check_feature_grants(
            &ws(vec![
                kernel(),
                with(REPLICA_WRITE_MINT_GRANTEE, "data-path"),
            ]),
            &l,
        );
        assert!(ok.ok(), "storage data-path: {ok:?}");
        for pkg in ["nv-stx-lb", "nv-stx-object-io", "nv-stx-agent"] {
            let bad = ws(vec![kernel(), with(pkg, "x")]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-40"), "{pkg}");
        }
        // the grantee rule holds even where a [kernel-features] row would admit it
        let mut granted = l.clone();
        granted
            .kernel_features
            .entry("nv-stx-lb".into())
            .or_default()
            .push(REPLICA_WRITE_MINT.into());
        let bad = ws(vec![kernel(), with("nv-stx-lb", "x")]);
        assert!(check_feature_grants(&bad, &granted).has("INV-WS-40"));
        let mut implied = kernel();
        implied
            .features
            .insert("object".into(), vec![REPLICA_WRITE_MINT.into()]);
        let bad = ws(vec![implied, with(REPLICA_WRITE_MINT_GRANTEE, "data-path")]);
        assert!(check_feature_grants(&bad, &l).has("INV-WS-40"));
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let storage = real.pkgs.get(REPLICA_WRITE_MINT_GRANTEE).expect("storage");
        assert!(feature_closure(storage, "data-path").contains(&named));
        let f = check_feature_grants(&real, &l);
        assert!(f.ok(), "the real tree: {f:?}");
    }

    /// S4.32 slice S2f: `nv-stx-kernel/peer-fetch-mint` is storage's alone. PRESERVE: storage's `data-path` naming it,
    /// and the real tree (where `data-path` reaches it). DENY: the lb, object-io and the agent enabling it, the lb even
    /// with the feature added to its `[kernel-features]` row, and a kernel feature implying it.
    #[test]
    fn s432_s2f_peer_fetch_mint_is_storage_only() {
        let l = layers();
        let kernel = || {
            let mut p = test_pkg(KERNEL, json!({}), &["nv-stx-types"]);
            p.features.insert(PEER_FETCH_MINT.into(), vec![]);
            p.features.insert("object".into(), vec![]);
            p
        };
        let named = format!("{KERNEL}/{PEER_FETCH_MINT}");
        let with = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &[KERNEL]);
            p.features.insert(feat.into(), vec![named.clone()]);
            p
        };
        let ok = check_feature_grants(
            &ws(vec![kernel(), with(PEER_FETCH_MINT_GRANTEE, "data-path")]),
            &l,
        );
        assert!(ok.ok(), "storage data-path: {ok:?}");
        for pkg in ["nv-stx-lb", "nv-stx-object-io", "nv-stx-agent"] {
            let bad = ws(vec![kernel(), with(pkg, "x")]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-40"), "{pkg}");
        }
        let mut granted = l.clone();
        granted
            .kernel_features
            .entry("nv-stx-lb".into())
            .or_default()
            .push(PEER_FETCH_MINT.into());
        let bad = ws(vec![kernel(), with("nv-stx-lb", "x")]);
        assert!(check_feature_grants(&bad, &granted).has("INV-WS-40"));
        let mut implied = kernel();
        implied
            .features
            .insert("object".into(), vec![PEER_FETCH_MINT.into()]);
        let bad = ws(vec![implied, with(PEER_FETCH_MINT_GRANTEE, "data-path")]);
        assert!(check_feature_grants(&bad, &l).has("INV-WS-40"));
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let storage = real.pkgs.get(PEER_FETCH_MINT_GRANTEE).expect("storage");
        assert!(feature_closure(storage, "data-path").contains(&named));
        let f = check_feature_grants(&real, &l);
        assert!(f.ok(), "the real tree: {f:?}");
    }

    /// S4.18 T5-1b (SEAM-14 owner nv-stx7's C2; the XO's mint-seal condition): `nv-stx-kernel/export-read-mint` is
    /// storage's alone, through its `data-path` feature alone. PRESERVE: storage's `data-path` naming it, and the real
    /// tree (where `data-path` and the default set reach it). DENY: the lb, object-io and the agent enabling it (even
    /// with the feature added to lb's `[kernel-features]` row), storage naming it from another feature or on its
    /// dependency edge, and a kernel feature implying it.
    #[test]
    fn s418_t51b_export_read_mint_is_storage_data_path_only() {
        let l = layers();
        let kernel = || {
            let mut p = test_pkg(KERNEL, json!({}), &["nv-stx-types"]);
            p.features.insert(EXPORT_READ_MINT.into(), vec![]);
            p.features.insert("object".into(), vec![]);
            p
        };
        let named = format!("{KERNEL}/{EXPORT_READ_MINT}");
        let with = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &[KERNEL]);
            p.features.insert(feat.into(), vec![named.clone()]);
            p
        };
        let ok = check_feature_grants(
            &ws(vec![kernel(), with(EXPORT_READ_MINT_GRANTEE, "data-path")]),
            &l,
        );
        assert!(ok.ok(), "storage data-path: {ok:?}");
        for pkg in ["nv-stx-lb", "nv-stx-object-io", "nv-stx-agent"] {
            let bad = ws(vec![kernel(), with(pkg, "x")]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-40"), "{pkg}");
        }
        // the grantee rule holds even where a [kernel-features] row would admit it
        let mut granted = l.clone();
        granted
            .kernel_features
            .entry("nv-stx-lb".into())
            .or_default()
            .push(EXPORT_READ_MINT.into());
        let bad = ws(vec![kernel(), with("nv-stx-lb", "x")]);
        assert!(check_feature_grants(&bad, &granted).has("INV-WS-40"));
        // storage itself, from another feature
        let bad = ws(vec![kernel(), with(EXPORT_READ_MINT_GRANTEE, "dev-gate")]);
        assert!(check_feature_grants(&bad, &l).has("INV-WS-40"));
        let mut implied = kernel();
        implied
            .features
            .insert("object".into(), vec![EXPORT_READ_MINT.into()]);
        let bad = ws(vec![implied, with(EXPORT_READ_MINT_GRANTEE, "data-path")]);
        assert!(check_feature_grants(&bad, &l).has("INV-WS-40"));
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let storage = real.pkgs.get(EXPORT_READ_MINT_GRANTEE).expect("storage");
        assert!(feature_closure(storage, "data-path").contains(&named));
        assert!(feature_closure(storage, "default").contains(&named));
        let f = check_feature_grants(&real, &l);
        assert!(f.ok(), "the real tree: {f:?}");
    }

    /// S4.32 S2 (#3643 review, MAJOR keys): `nv-stx-auth/mint`, the generic minter (any kind), reaches a product
    /// build only through a kernel feature nv-stx-lb enables. PRESERVE: lb enabling `capabilities`, storage enabling
    /// `replica-write-mint` when it reaches `nv-stx-auth/mint-replica-write` only, and the real tree. DENY: storage
    /// enabling `capabilities` (by feature or edge, even with its `[kernel-features]` row admitting it), storage enabling
    /// `replica-write-mint` when that reaches `nv-stx-auth/mint` (the shape of #3643 at f328538dab), and a kernel feature
    /// implying `capabilities`.
    #[test]
    fn s432_s2_generic_auth_mint_is_lb_only() {
        let l = layers();
        let reach = format!("reaches {AUTH}/mint");
        let kernel = |replica: &str| {
            let mut p = test_pkg(KERNEL, json!({}), &["nv-stx-types", AUTH]);
            p.features.insert(
                "capabilities".into(),
                vec![format!("dep:{AUTH}"), format!("{AUTH}/mint")],
            );
            p.features.insert(
                REPLICA_WRITE_MINT.into(),
                vec![format!("dep:{AUTH}"), format!("{AUTH}/{replica}")],
            );
            p.features.insert("object".into(), vec![]);
            p
        };
        let with = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &[KERNEL, AUTH]);
            p.features
                .insert("x".into(), vec![format!("{KERNEL}/{feat}")]);
            p
        };
        let lb = test_pkg(
            GENERIC_MINT_GRANTEE,
            json!({}),
            &["nv-stx-kernel/keys,buffers,capabilities"],
        );
        let ok = check_feature_grants(
            &ws(vec![
                kernel("mint-replica-write"),
                lb.clone(),
                with(REPLICA_WRITE_MINT_GRANTEE, REPLICA_WRITE_MINT),
            ]),
            &l,
        );
        assert!(
            ok.ok(),
            "lb capabilities, storage replica-write-mint: {ok:?}"
        );
        // DENY: the PR's first shape, replica-write-mint reaching the generic minter, refused for storage
        let bad = check_feature_grants(
            &ws(vec![
                kernel("mint"),
                lb.clone(),
                with(REPLICA_WRITE_MINT_GRANTEE, REPLICA_WRITE_MINT),
            ]),
            &l,
        );
        assert!(bad.has(&reach), "{bad:?}");
        // DENY: storage (and a library in its graph) enabling capabilities, even where its row would admit it
        let mut granted = l.clone();
        granted
            .kernel_features
            .entry(REPLICA_WRITE_MINT_GRANTEE.into())
            .or_default()
            .push("capabilities".into());
        for pkg in [REPLICA_WRITE_MINT_GRANTEE, "nv-stx-object-io"] {
            let bad = ws(vec![
                kernel("mint-replica-write"),
                with(pkg, "capabilities"),
            ]);
            assert!(check_feature_grants(&bad, &granted).has(&reach), "{pkg}");
        }
        let edge = ws(vec![
            kernel("mint-replica-write"),
            test_pkg(
                REPLICA_WRITE_MINT_GRANTEE,
                json!({}),
                &["nv-stx-kernel/object,capabilities"],
            ),
        ]);
        assert!(check_feature_grants(&edge, &granted).has(&reach));
        // DENY: a kernel feature implying capabilities carries the generic minter with it
        let mut implied = kernel("mint-replica-write");
        implied
            .features
            .insert("object".into(), vec!["capabilities".into()]);
        let bad = ws(vec![implied, with(REPLICA_WRITE_MINT_GRANTEE, "object")]);
        assert!(check_feature_grants(&bad, &l).has(&reach));
        // the real tree: the kernel's replica-write-mint reaches mint-replica-write and never the generic mint, and
        // only capabilities reaches it
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let k = real.pkgs.get(KERNEL).expect("kernel");
        let closure = feature_closure(k, REPLICA_WRITE_MINT);
        assert!(closure.contains(&format!("{AUTH}/mint-replica-write")));
        assert!(!closure.contains(&format!("{AUTH}/mint")));
        assert_eq!(
            kernel_features_reaching_generic_mint(&real),
            BTreeSet::from(["capabilities".to_owned()])
        );
        let f = check_feature_grants(&real, &l);
        assert!(f.ok(), "the real tree: {f:?}");
    }

    /// S4.18 T5-1b (nv-stx7's C2, pin alone): the export-read mint is named in product code only by storage's export
    /// product. PRESERVE: that file, the kernel, a test target, a `#[cfg(test)]` item. DENY: another storage file
    /// (the export's own RPC module among them), object-io, the lb.
    #[test]
    fn s418_t51b_export_read_mint_has_one_call_site() {
        let call = "fn f() { let _ = nv_stx_kernel::authority::mint_export_read_context(a, b, c, d, e, f, g); }";
        let product = "src/recovery_methods/export/product.rs";
        assert!(export_read_call_violations("nv-stx-storage", product, call, false).is_empty());
        assert!(export_read_call_violations(KERNEL, "src/authority.rs", call, false).is_empty());
        assert!(export_read_call_violations("nv-stx-storage", "tests/t.rs", call, true).is_empty());
        let in_test = format!("#[cfg(test)]\nmod t {{\n    {call}\n}}\n");
        assert!(
            export_read_call_violations("nv-stx-storage", "src/cp011.rs", &in_test, false)
                .is_empty()
        );
        for (pkg, rel) in [
            ("nv-stx-storage", "src/recovery_methods/export.rs"),
            ("nv-stx-storage", "src/exec/serve.rs"),
            ("nv-stx-object-io", "src/pipeline/get.rs"),
            ("nv-stx-lb", "src/pipeline/authz.rs"),
        ] {
            assert_eq!(
                export_read_call_violations(pkg, rel, call, false).len(),
                1,
                "{pkg} {rel}"
            );
        }
    }

    /// S4.18 B3a (nv-stx's condition 2, CT fixture "second call site"): the mint and its acceptance are named in
    /// product code only by storage's `repository.get` handler. PRESERVE: that file, the kernel, a test target, a
    /// `#[cfg(test)]` item. DENY: another storage file, another package.
    #[test]
    fn s418_b3a_backup_read_mint_has_one_call_site() {
        let call = "fn f() { let _ = nv_stx_kernel::authority::mint_backup_read_context(a, b, c, d, e, f, g); }";
        let accept =
            "fn f() { let _ = authority::accept_owner_read_decision(a, b, c, d, e, f, g); }";
        let handler = "src/scc_metadata/repository_get.rs";
        assert!(backup_read_call_violations("nv-stx-storage", handler, call, false).is_empty());
        assert!(backup_read_call_violations("nv-stx-storage", handler, accept, false).is_empty());
        assert!(
            backup_read_call_violations(KERNEL, "src/authority/backup_read.rs", call, false)
                .is_empty()
        );
        assert!(backup_read_call_violations("nv-stx-storage", "tests/t.rs", call, true).is_empty());
        let in_test = format!("#[cfg(test)]\nmod t {{\n    {call}\n}}\n");
        assert!(
            backup_read_call_violations("nv-stx-storage", "src/lib.rs", &in_test, false).is_empty()
        );
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", "src/exec/serve.rs", call, false).len(),
            1
        );
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", "src/scc_metadata.rs", accept, false)
                .len(),
            1
        );
        assert_eq!(
            backup_read_call_violations("nv-stx-lb", "src/pipeline/authz.rs", accept, false).len(),
            1
        );
    }

    /// S4.18 T5-2 (nv-stx5's ruling (f), nv-stx's condition 3): the import package mint is named in product code only by
    /// storage's import handler, which may also accept its decision. DENY: the import mint in the repository handler or
    /// another storage file, the repository mint in the import handler.
    #[test]
    fn t52_the_import_package_mint_has_one_call_site() {
        let import = "fn f() { let _ = authority::mint_import_read_context(a, b, c, d, e, f, g); }";
        let repo = "fn f() { let _ = authority::mint_backup_read_context(a, b, c, d, e, f, g); }";
        let accept =
            "fn f() { let _ = authority::accept_owner_read_decision(a, b, c, d, e, f, g); }";
        let imports = "src/scc_metadata/imports.rs";
        let repo_get = "src/scc_metadata/repository_get.rs";
        assert!(backup_read_call_violations("nv-stx-storage", imports, import, false).is_empty());
        assert!(backup_read_call_violations("nv-stx-storage", imports, accept, false).is_empty());
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", repo_get, import, false).len(),
            1
        );
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", imports, repo, false).len(),
            1
        );
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", "src/scc_metadata.rs", import, false)
                .len(),
            1
        );
    }

    /// S4.18 T5-2 (the SEAM-14 owner nv-stx7's ruling of 22 November 2026, points 1-4): the import handler names its own
    /// mint, never main's ServiceIdentity export-read mint, and main's export product keeps main's. Both scans of
    /// `mint_scan` that own these names run. DENY: `imports.rs` naming `mint_export_read_context`; the export product
    /// naming `mint_import_read_context`. ALLOW: `imports.rs` naming `mint_import_read_context`; the export product
    /// naming `mint_export_read_context` (main's rule, unchanged).
    #[test]
    fn t52_imports_names_the_import_mint_never_mains_export_read_mint() {
        let scan = |rel: &str, text: &str| {
            let mut v = backup_read_call_violations("nv-stx-storage", rel, text, false);
            v.extend(export_read_call_violations(
                "nv-stx-storage",
                rel,
                text,
                false,
            ));
            v
        };
        let export = "fn f() { let _ = nv_stx_kernel::authority::mint_export_read_context(a, b, c, d, e, f, g); }";
        let import = "fn f() { let _ = nv_stx_kernel::authority::mint_import_read_context(a, b, c, d, e, f, g); }";
        let imports = "src/scc_metadata/imports.rs";
        let product = "src/recovery_methods/export/product.rs";
        // DENY: the import handler naming main's export-read mint
        let deny = scan(imports, export);
        assert_eq!(deny.len(), 1, "{deny:?}");
        assert!(deny[0].contains("mint_export_read_context"), "{deny:?}");
        // ALLOW: the import handler naming its own mint
        assert!(scan(imports, import).is_empty());
        // main's export product keeps main's mint and never names the import's
        assert!(scan(product, export).is_empty());
        assert_eq!(scan(product, import).len(), 1);
    }

    /// S3.9 slice 5b B2: `nv-stx-kernel/job-source-mint` is storage's alone and only through its `dev-gate`; the mint
    /// and the purpose-45 constructor are named only by the requested feed's mint module. ALLOW: storage's `dev-gate`,
    /// the mint module, the definers, a test target, a `#[cfg(test)]` item, and the real tree. DENY: another package's
    /// enabler, another storage feature, a dependency edge, a kernel feature implying it; another storage file (the
    /// feed itself, the job request handler) and another package (CP-019).
    #[test]
    fn s39b2_job_source_mint_is_storage_dev_gate_only_with_one_call_site() {
        let l = layers();
        let kernel = || {
            let mut p = test_pkg("nv-stx-kernel", json!({}), &["nv-stx-types"]);
            p.features.insert(JOB_SOURCE_MINT.into(), vec![]);
            p.features.insert("object".into(), vec![]);
            p
        };
        let named = format!("nv-stx-kernel/{JOB_SOURCE_MINT}");
        let with = |pkg: &str, feat: &str| {
            let mut p = test_pkg(pkg, json!({}), &["nv-stx-kernel"]);
            p.features.insert(feat.into(), vec![named.clone()]);
            p
        };
        let ok = check_feature_grants(&ws(vec![kernel(), with("nv-stx-storage", "dev-gate")]), &l);
        assert!(ok.ok(), "storage dev-gate: {ok:?}");
        for pkg in ["nv-stx-lb", "nv-stx-object-io"] {
            let bad = ws(vec![kernel(), with(pkg, "x")]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-40"), "{pkg}");
        }
        let other = ws(vec![kernel(), with("nv-stx-storage", "data-path")]);
        assert!(check_feature_grants(&other, &l).has("INV-WS-40"));
        let edge = ws(vec![
            kernel(),
            test_pkg("nv-stx-storage", json!({}), &[named.as_str()]),
        ]);
        assert!(check_feature_grants(&edge, &l).has("INV-WS-40"));
        let mut implied = kernel();
        implied
            .features
            .insert("object".into(), vec![JOB_SOURCE_MINT.into()]);
        let bad = ws(vec![implied, with("nv-stx-storage", "dev-gate")]);
        assert!(check_feature_grants(&bad, &l).has("INV-WS-40"));
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let storage = real.pkgs.get("nv-stx-storage").expect("storage");
        assert!(feature_closure(storage, "dev-gate").contains(&named));
        assert!(!feature_closure(storage, "default").contains(&named));
        let mint =
            "fn f() { let _ = authority::mint_requested_job_source_context(a, b, c, d, e, f); }";
        let ctor = "fn f() { let _ = MetadataScope::for_job_requested_mint(&p, pins, c); }";
        let module = "src/exec/committed_feed/requested_mint.rs";
        for call in [mint, ctor] {
            assert!(job_source_call_violations("nv-stx-storage", module, call, false).is_empty());
            assert!(
                job_source_call_violations("nv-stx-storage", "tests/t.rs", call, true).is_empty()
            );
            let in_test = format!("#[cfg(test)]\nmod t {{\n    {call}\n}}\n");
            assert!(
                job_source_call_violations("nv-stx-storage", "src/lib.rs", &in_test, false)
                    .is_empty()
            );
            for (pkg, rel) in [
                ("nv-stx-storage", "src/exec/committed_feed.rs"),
                ("nv-stx-storage", "src/scc_metadata/job_request.rs"),
                ("nv-stx-cp-019-tikv-metadata", "src/job_mint.rs"),
            ] {
                assert_eq!(
                    job_source_call_violations(pkg, rel, call, false).len(),
                    1,
                    "{pkg} {rel}"
                );
            }
        }
        assert!(
            job_source_call_violations(KERNEL, "src/authority/job_source.rs", mint, false)
                .is_empty()
        );
        assert!(
            job_source_call_violations("nv-stx-metadata", "src/authority.rs", ctor, false)
                .is_empty()
        );
    }

    /// S3.9 slice 5 (nv-stx's kernel ruling (A), nv-stx7's A1): storage's job request handler may name the decision
    /// acceptance and nothing else of the pair. ALLOW: `accept_owner_read_decision` there. DENY: the backup read mint
    /// there, and the acceptance in any other job file.
    #[test]
    fn s39_5_the_job_request_handler_names_only_the_acceptance() {
        let call = "fn f() { let _ = nv_stx_kernel::authority::mint_backup_read_context(a, b, c, d, e, f, g); }";
        let accept =
            "fn f() { let _ = authority::accept_owner_read_decision(a, b, c, d, e, f, g); }";
        let job = "src/scc_metadata/job_request.rs";
        assert!(backup_read_call_violations("nv-stx-storage", job, accept, false).is_empty());
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", job, call, false).len(),
            1
        );
        assert_eq!(
            backup_read_call_violations("nv-stx-storage", "src/exec/jobs.rs", accept, false).len(),
            1
        );
    }

    /// S4.20 slice 1 (XO, 16 November 2026, #2725 M1): the LbAdapter meter scope is minted in product code only by
    /// CP-019's adapter meter path. PRESERVE: that file, the defining package, a test target, a `#[cfg(test)]` item.
    /// DENY: storage (which compiles the constructor through feature unification), another CP-019 file, the lb.
    #[test]
    fn s420_lb_meter_scope_has_one_call_site() {
        let call = "fn f() { let _ = MetadataScope::for_lb_meter_append(scope, producer, deadline, commit); }";
        let cp019 = "nv-stx-cp-019-tikv-metadata";
        assert!(lb_meter_call_violations(cp019, "src/lb_adapter_meter.rs", call, false).is_empty());
        assert!(
            lb_meter_call_violations("nv-stx-metadata", "src/authority.rs", call, false).is_empty()
        );
        assert!(lb_meter_call_violations(cp019, "tests/t.rs", call, true).is_empty());
        let in_test = format!("#[cfg(test)]\nmod t {{\n    {call}\n}}\n");
        assert!(
            lb_meter_call_violations("nv-stx-storage", "src/meter_log.rs", &in_test, false)
                .is_empty()
        );
        assert_eq!(
            lb_meter_call_violations("nv-stx-storage", "src/meter_log.rs", call, false).len(),
            1
        );
        assert_eq!(
            lb_meter_call_violations("nv-stx-storage", "src/meta_host.rs", call, false).len(),
            1
        );
        assert_eq!(
            lb_meter_call_violations(cp019, "src/lb_adapter.rs", call, false).len(),
            1
        );
        assert_eq!(
            lb_meter_call_violations("nv-stx-lb", "src/pipeline/metering.rs", call, false).len(),
            1
        );
    }

    /// S3.6 slice 1a (nv-stx's SEAM-02 rulings Q1 and Q2; the XO's extra test): `nv-stx-kernel/tenant-create-mint` is
    /// storage's alone; its funnel draws a TenantKind and never a NamespaceKind; a TenantKind or NamespaceKind draw
    /// anywhere outside the two funnels still fails (the funnel stays closed); and only storage's tenant-create handler
    /// names the funnel's mint.
    #[test]
    fn s36_tenant_create_mint_is_storage_only_and_its_funnel_stays_closed() {
        let l = layers();
        assert!(
            l.kernel_features
                .get(TENANT_CREATE_MINT_GRANTEE)
                .is_some_and(|v| v.iter().any(|x| x == TENANT_CREATE_MINT))
        );
        let kernel = |implied_by: Option<&str>| {
            let mut p = test_pkg(KERNEL, json!({}), &["nv-stx-types"]);
            p.features.insert("object".into(), vec![]);
            p.features
                .insert(TENANT_CREATE_MINT.into(), vec!["object".into()]);
            if let Some(name) = implied_by {
                p.features
                    .insert(name.into(), vec![TENANT_CREATE_MINT.into()]);
            }
            p
        };
        // ALLOW: storage enables it
        let ok = ws(vec![
            kernel(None),
            test_pkg(
                TENANT_CREATE_MINT_GRANTEE,
                json!({}),
                &["nv-stx-kernel/object,tenant-create-mint"],
            ),
        ]);
        let f = check_feature_grants(&ok, &l);
        assert!(f.ok(), "{f:?}");
        // DENY: another package, and a kernel feature implying it
        for (name, w) in [
            (
                "cp-019",
                ws(vec![
                    kernel(None),
                    test_pkg(
                        "nv-stx-cp-019-tikv-metadata",
                        json!({}),
                        &["nv-stx-kernel/tenant-create-mint"],
                    ),
                ]),
            ),
            ("kernel feature", ws(vec![kernel(Some("object-plus"))])),
        ] {
            assert!(check_feature_grants(&w, &l).has("INV-WS-40"), "{name}");
        }
        // ALLOW: the tenant-create funnel draws the tenant and its root
        let draw = "fn draw(e: &mut E) { let _ = ids::mint::<Storage, TenantKind>(e); let _ = ids::mint::<Storage, PrincipalKind>(e); }";
        assert!(
            bootstrap_pair_violations(KERNEL, TENANT_CREATE_FUNNEL, draw, false, &l).is_empty()
        );
        // DENY: the funnel never draws a namespace in its tenant draw (S3.6 slice 1b: only in its namespace draw fn)
        let ns = "fn draw(e: &mut E) { let _ = ids::mint::<Storage, NamespaceKind>(e); }";
        assert_eq!(
            bootstrap_pair_violations(KERNEL, TENANT_CREATE_FUNNEL, ns, false, &l).len(),
            1
        );
        // DENY (the XO's test): a TenantKind or NamespaceKind mint outside the two funnels still fails, in the kernel
        // and in storage, product and test code alike
        let tenant =
            "fn f(e: &mut E) { let _ = nv_stx_kernel::ids::mint::<Storage, TenantKind>(e); }";
        let namespace = tenant.replace("TenantKind", "NamespaceKind");
        for (pkg, rel, src, test) in [
            (KERNEL, "src/authority.rs", tenant, false),
            (KERNEL, "src/authority.rs", namespace.as_str(), false),
            (
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/tenant_create.rs",
                tenant,
                false,
            ),
            (
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/tenant_create.rs",
                namespace.as_str(),
                false,
            ),
            (TENANT_CREATE_MINT_GRANTEE, "tests/t.rs", tenant, true),
        ] {
            assert_eq!(
                bootstrap_pair_violations(pkg, rel, src, test, &l).len(),
                2,
                "{pkg} {rel} {src}"
            );
        }
        // the funnel's mint: named by storage's handler only; another storage file is refused, a test is not
        let call = "fn g() { let _ = nv_stx_kernel::tenant_create::mint_tenant_create_grant(a, b, &mut e, d); }";
        assert!(
            bootstrap_pair_violations(
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/tenant_create.rs",
                call,
                false,
                &l
            )
            .is_empty()
        );
        assert_eq!(
            bootstrap_pair_violations(
                TENANT_CREATE_MINT_GRANTEE,
                "src/first_tenant.rs",
                call,
                false,
                &l
            )
            .len(),
            1
        );
        assert!(
            bootstrap_pair_violations(TENANT_CREATE_MINT_GRANTEE, "tests/t.rs", call, true, &l)
                .is_empty()
        );
        // and the bootstrap funnel's functions stay refused in the tenant-create handler
        let boot = "fn g() { let _ = draw_first_tenant_ids(&mut e); }";
        assert_eq!(
            bootstrap_pair_violations(
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/tenant_create.rs",
                boot,
                false,
                &l
            )
            .len(),
            1
        );
    }

    /// S85 (nv-stx5's SEAM-03 owner ruling of 19 November 2026): the BindingState scope is built in product code only
    /// by storage's binding state store. PRESERVE: that file, the defining package, a test target, a `#[cfg(test)]`
    /// item. DENY: another storage file, CP-019 (which serves the scope but never builds one), the extension crate.
    #[test]
    fn s85_binding_state_scope_has_one_call_site() {
        let call = "fn f() { let _ = MetadataScope::for_binding_state(t, n, b, binding, commit, deadline); }";
        let storage = "nv-stx-storage";
        assert!(
            binding_state_call_violations(storage, "src/exec/binding_state_store.rs", call, false)
                .is_empty()
        );
        assert!(
            binding_state_call_violations("nv-stx-metadata", "src/authority.rs", call, false)
                .is_empty()
        );
        assert!(binding_state_call_violations(storage, "tests/t.rs", call, true).is_empty());
        let in_test = format!("#[cfg(test)]\nmod t {{\n    {call}\n}}\n");
        assert!(
            binding_state_call_violations(storage, "src/exec/resolver.rs", &in_test, false)
                .is_empty()
        );
        for (pkg, rel) in [
            (storage, "src/exec/resolver.rs"),
            ("nv-stx-cp-019-tikv-metadata", "src/binding_state.rs"),
            ("nv-stx-extension", "src/broker/state.rs"),
        ] {
            assert_eq!(
                binding_state_call_violations(pkg, rel, call, false).len(),
                1,
                "{pkg} {rel}"
            );
        }
    }

    /// S3.6 slice 1b (nv-stx's SEAM-02 Q1 YES): the tenant-create funnel draws a NamespaceKind only in its one
    /// `draw_namespace`, which never draws a TenantKind; a NamespaceKind draw anywhere else (the kernel outside the
    /// funnels, storage's handlers, tests) still fails; only storage's namespace-create handler names the namespace mint,
    /// and the tenant-create handler does not.
    #[test]
    fn s36b_the_namespace_draw_has_one_fn_and_one_caller() {
        let l = layers();
        // ALLOW: the funnel's tenant draw and its one namespace draw fn
        let ok = "fn draw(e: &mut E) { let _ = ids::mint::<Storage, TenantKind>(e); } \
                  fn draw_namespace(e: &mut E) -> R { ids::mint::<Storage, NamespaceKind>(e) }";
        let v = bootstrap_pair_violations(KERNEL, TENANT_CREATE_FUNNEL, ok, false, &l);
        assert!(v.is_empty(), "{v:?}");
        // DENY: a tenant draw inside the namespace draw fn; a namespace draw in a second fn of that name (two spans,
        // so none is the one fn); a namespace draw in another fn
        for (src, n) in [
            (
                "fn draw_namespace(e: &mut E) { let _ = ids::mint::<Storage, TenantKind>(e); let _ = ids::mint::<Storage, NamespaceKind>(e); }",
                1,
            ),
            (
                "fn draw_namespace(e: &mut E) { let _ = ids::mint::<Storage, NamespaceKind>(e); } \
                 mod m { fn draw_namespace(e: &mut E) { let _ = ids::mint::<Storage, NamespaceKind>(e); } }",
                2,
            ),
            (
                "fn other(e: &mut E) { let _ = ids::mint::<Storage, NamespaceKind>(e); }",
                1,
            ),
        ] {
            assert_eq!(
                bootstrap_pair_violations(KERNEL, TENANT_CREATE_FUNNEL, src, false, &l).len(),
                n,
                "{src}"
            );
        }
        // DENY: the funnel stays closed: a NamespaceKind draw in the kernel elsewhere and in storage's new handler
        let namespace =
            "fn f(e: &mut E) { let _ = nv_stx_kernel::ids::mint::<Storage, NamespaceKind>(e); }";
        for (pkg, rel) in [
            (KERNEL, "src/authority.rs"),
            (
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/namespace_create.rs",
            ),
        ] {
            assert_eq!(
                bootstrap_pair_violations(pkg, rel, namespace, false, &l).len(),
                2,
                "{pkg} {rel}"
            );
        }
        // the namespace mint: named by storage's namespace handler only; the tenant handler is refused, a test is not
        let call = "fn g() { let _ = nv_stx_kernel::tenant_create::mint_namespace_create_grant(a, b, t, &mut e, d); }";
        assert!(
            bootstrap_pair_violations(
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/namespace_create.rs",
                call,
                false,
                &l
            )
            .is_empty()
        );
        assert_eq!(
            bootstrap_pair_violations(
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/tenant_create.rs",
                call,
                false,
                &l
            )
            .len(),
            1
        );
        assert!(
            bootstrap_pair_violations(TENANT_CREATE_MINT_GRANTEE, "tests/t.rs", call, true, &l)
                .is_empty()
        );
        // and the tenant mint stays refused in the namespace handler
        let tenant = "fn g() { let _ = mint_tenant_create_grant(a, b, &mut e, d); }";
        assert_eq!(
            bootstrap_pair_violations(
                TENANT_CREATE_MINT_GRANTEE,
                "src/scc_metadata/namespace_create.rs",
                tenant,
                false,
                &l
            )
            .len(),
            1
        );
    }

    /// P9 9b-2 (nv-stx's SEAM-02 ruling on Q3 (a), conditions 1 and 2): `nv-stx-kernel/bootstrap-mint` is storage's
    /// alone, and the first tenant's pair is drawn only in the kernel's funnel, which only its listed callers call.
    #[test]
    fn p9_bootstrap_mint_is_storage_only_and_drawn_in_one_place() {
        let l = layers();
        assert!(
            l.kernel_features
                .get(BOOTSTRAP_MINT_GRANTEE)
                .is_some_and(|v| v.iter().any(|x| x == BOOTSTRAP_MINT))
        );
        let kernel = |implied_by: Option<&str>| {
            let mut p = test_pkg(KERNEL, json!({}), &["nv-stx-types"]);
            for feat in ["object", "keys", "buffers", "recovery-mint"] {
                p.features.insert(feat.into(), vec![]);
            }
            p.features
                .insert(BOOTSTRAP_MINT.into(), vec!["object".into()]);
            if let Some(name) = implied_by {
                p.features.insert(name.into(), vec![BOOTSTRAP_MINT.into()]);
            }
            p
        };
        // ALLOW: storage enables it
        let ok = ws(vec![
            kernel(None),
            test_pkg(
                BOOTSTRAP_MINT_GRANTEE,
                json!({}),
                &["nv-stx-kernel/object,bootstrap-mint"],
            ),
        ]);
        let f = check_feature_grants(&ok, &l);
        assert!(f.ok(), "{f:?}");
        // DENY: a library with no [kernel-features] row, a package whose row lacks it, a kernel feature implying it
        for (name, w) in [
            (
                "cp-019",
                ws(vec![
                    kernel(None),
                    test_pkg(
                        "nv-stx-cp-019-tikv-metadata",
                        json!({}),
                        &["nv-stx-kernel/bootstrap-mint"],
                    ),
                ]),
            ),
            (
                "lb",
                ws(vec![
                    kernel(None),
                    test_pkg(
                        "nv-stx-lb",
                        json!({}),
                        &["nv-stx-kernel/keys,bootstrap-mint"],
                    ),
                ]),
            ),
            ("kernel feature", ws(vec![kernel(Some("object-plus"))])),
        ] {
            assert!(check_feature_grants(&w, &l).has("INV-WS-40"), "{name}");
        }
        // draw sites: only the funnel; any other file, tests included, is refused for either kind
        let draw =
            "fn f(e: &mut E) { let _ = nv_stx_kernel::ids::mint::<Storage, TenantKind>(e); }";
        assert!(bootstrap_pair_violations(KERNEL, BOOTSTRAP_FUNNEL, draw, false, &l).is_empty());
        let ns = draw.replace("TenantKind", "nv_stx_types::id::NamespaceKind");
        for (pkg, rel, src, test) in [
            (BOOTSTRAP_MINT_GRANTEE, "src/exec/serve.rs", draw, false),
            (BOOTSTRAP_MINT_GRANTEE, "tests/t.rs", draw, true),
            (KERNEL, "src/authority.rs", draw, false),
            (BOOTSTRAP_MINT_GRANTEE, "src/lib.rs", ns.as_str(), false),
        ] {
            assert_eq!(
                bootstrap_pair_violations(pkg, rel, src, test, &l).len(),
                // the kernel and storage also refuse the pair's turbofish itself (#1769 M1)
                if pkg == KERNEL || pkg == BOOTSTRAP_MINT_GRANTEE {
                    2
                } else {
                    1
                },
                "{pkg} {rel}"
            );
        }
        // PRESERVE: another kind, and the names in a comment or a string
        let commit = draw.replace("TenantKind", "CommitKind");
        assert!(
            bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, "src/lib.rs", &commit, false, &l)
                .is_empty()
        );
        let quiet = "// ids::mint::<Storage, TenantKind> and draw_first_tenant_ids\nconst S: &str = \"draw_first_tenant_ids\";";
        assert!(
            bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, "src/lib.rs", quiet, false, &l)
                .is_empty()
        );
        // funnel calls: refused in product code outside BOOTSTRAP_CALLERS; a test target or a cfg(test) item is not
        let call = "fn g() { let _ = nv_stx_kernel::bootstrap::draw_first_tenant_ids(&mut e); }";
        assert_eq!(
            bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, "src/exec/serve.rs", call, false, &l)
                .len(),
            1
        );
        assert!(
            bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, "tests/t.rs", call, true, &l)
                .is_empty()
        );
        let in_test = format!("#[cfg(test)]\nmod t {{\n    {call}\n}}\n");
        assert!(
            bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, "src/lib.rs", &in_test, false, &l)
                .is_empty()
        );
        // 9b-2: storage's listed driver calls both funnel functions; any other storage file is refused for each
        let both = "fn g() { let _ = draw_first_tenant_ids(&mut e); let _ = mint_cluster_bootstrap_grant(a, b, c, d, f); }";
        assert!(
            bootstrap_pair_violations(
                BOOTSTRAP_MINT_GRANTEE,
                "src/first_tenant.rs",
                both,
                false,
                &l
            )
            .is_empty()
        );
        assert_eq!(
            bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, "src/serve.rs", both, false, &l)
                .len(),
            2
        );
        // #1769 M1: in the kernel outside the funnel, an inferred or generic kind, or the pair's turbofish on any
        // callee, is refused; a concrete other kind is not
        for src in [
            "fn f(e: &mut E) { let _ = ids::mint::<Storage, _>(e); }",
            "fn f<K>(e: &mut E) { let _ = ids::mint::<Storage, K>(e); }",
            "fn f(b: [u8; 16]) { let _ = TypedId::<nv_stx_types::id::NamespaceKind>::from_bytes(b); }",
        ] {
            assert_eq!(
                bootstrap_pair_violations(KERNEL, "src/authority.rs", src, false, &l).len(),
                1,
                "{src}"
            );
        }
        let other = "fn f(e: &mut E) { let _ = ids::mint::<Storage, CommitKind>(e); }";
        assert!(bootstrap_pair_violations(KERNEL, "src/authority.rs", other, false, &l).is_empty());
        // #1769 M1 in storage (pilot review HIGH-1 on 9b-2): the pair through a generic helper's turbofish, an inferred
        // kind, and a generic helper returning a TypedId are refused, in product and test code alike
        for src in [
            "fn f() { let _ = mint_bytes::<TenantKind>(); }",
            "fn f() { let _ = fresh::<nv_stx_types::id::NamespaceKind>(); }",
            "fn f(e: &mut E) { let _: TenantId = ids::mint::<Storage, _>(e).unwrap(); }",
            "fn mint_id<K: ids::IssuedBy<Storage>>() -> Result<TypedId<K>, E> { ids::mint::<Storage, K>(&mut O) }",
        ] {
            for (rel, test) in [("src/exec/serve.rs", false), ("tests/t.rs", true)] {
                assert_eq!(
                    bootstrap_pair_violations(BOOTSTRAP_MINT_GRANTEE, rel, src, test, &l).len(),
                    1,
                    "{rel} {src}"
                );
            }
        }
        // PRESERVE: storage's byte helpers, generic over the kind, and their concrete calls
        let helper = "fn mint_bytes<K: ids::IssuedBy<Storage>>() -> Result<[u8; 16], E> { ids::mint::<Storage, K>(&mut O).map(|i| *i.as_bytes()) }\nfn g() { let _ = mint_bytes::<CommitKind>(); }";
        assert!(
            bootstrap_pair_violations(
                BOOTSTRAP_MINT_GRANTEE,
                "src/exec/jobs.rs",
                helper,
                false,
                &l
            )
            .is_empty()
        );
    }

    /// CT-WS-23 (SEAM-01 0.39): the call-site table and `[mint.dev-only]` name the same sealed features, so a new seal
    /// without a call-site rule fails here (an edge seal alone leaks through feature unification, #463 review).
    ///
    /// Since 0.49 each row names its constructor, and the second oracle is the owner's source: the row's constructor
    /// must be an associated function of the row's type there (`impl Type { … fn ctor( … }`). A row naming a
    /// constructor the type does not have (`BedCa::for_test`) would scan for nothing: a vacuous seal.
    #[test]
    fn ct_ws_23_every_dev_only_seal_has_a_call_site_rule() {
        let sealed: BTreeSet<String> = layers().dev_only_grants().into_keys().collect();
        let ruled: BTreeSet<String> = DEV_ONLY_CONSTRUCTORS
            .iter()
            .map(|(s, _, _)| (*s).to_owned())
            .collect();
        assert_eq!(sealed, ruled);
        assert!(sealed.contains("nv-stx-kernel/test-doubles"));
        assert!(sealed.contains("nv-stx-identity/bed-test-pki"));
        assert!(sealed.contains("nv-stx-agent/bed-probe-root"));
        // the owners' sources, read independently of the table
        let sources: &[(&str, &str)] = &[
            (
                "MetadataScope",
                include_str!("../../../crates/nv-stx-metadata/src/authority.rs"),
            ),
            (
                "AuthenticatedNamespaceAuthority",
                include_str!("../../../crates/nv-stx-kernel/src/authority.rs"),
            ),
            (
                "AuthenticatedPeer",
                include_str!("../../../crates/nv-stx-kernel/src/authority.rs"),
            ),
            (
                "AcceptedDecision",
                include_str!("../../../crates/nv-stx-kernel/src/authority/accept.rs"),
            ),
            (
                "LbAdapterFixture",
                include_str!("../../../providers/cp-019-tikv-metadata/src/test_doubles.rs"),
            ),
            (
                "BedCa",
                include_str!("../../../crates/nv-stx-identity/src/cert/bed_pki.rs"),
            ),
            (
                "PlatformProber",
                include_str!("../../../services/nv-stx-agent/src/lifecycle/probe.rs"),
            ),
        ];
        // the inherent impl block of `ty` (from `impl Ty {` to the first column-0 `}`)
        let inherent = |src: &'static str, ty: &str| -> Option<&'static str> {
            let start = src.find(&format!("\nimpl {ty} {{\n"))?;
            let body = &src[start..];
            Some(&body[..body.find("\n}\n").unwrap_or(body.len())])
        };
        let has_ctor = |ty: &str, ctor: &str| {
            sources
                .iter()
                .filter(|(t, _)| *t == ty)
                .filter_map(|(_, src)| inherent(src, ty))
                .any(|block| block.contains(&format!("fn {ctor}(")))
        };
        for (sealed, ty, ctor) in DEV_ONLY_CONSTRUCTORS {
            assert!(has_ctor(ty, ctor), "{sealed}: {ty} has no fn {ctor}");
        }
        // DENY (falsification of the oracle): the vacuous row this table once risked is caught
        assert!(!has_ctor("BedCa", "for_test"));
        assert!(!has_ctor("AuthenticatedPeer", "new"));
        assert!(!has_ctor("PlatformProber", "for_test"));
    }

    /// CT-WS-23 (SEAM-01 0.58): `nv-stx-agent/bed-probe-root` has no grantee, so its constructor
    /// `PlatformProber::bed_probe_root` is the owner's alone. PRESERVE: the agent itself, in product code (the
    /// feature-gated argv path) and in its tests. DENY: any other package, its tests included (nobody is granted), and
    /// a rename.
    #[test]
    fn ct_ws_23_agent_bed_probe_root_is_owner_only() {
        const CALL: &str = "let p = PlatformProber::bed_probe_root(root);\n";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get("nv-stx-agent/bed-probe-root"),
            Some(&Vec::<String>::new())
        );
        let check = |pkg: &str, rel: &str, src: &str| {
            dev_only_constructor_violations(pkg, rel, src, false, &l)
        };
        assert!(check("nv-stx-agent", "src/lifecycle/serve.rs", CALL).is_empty());
        assert!(check("nv-stx-agent", "tests/serve.rs", CALL).is_empty());
        let v = check("nv-stx-storage", "tests/probe.rs", CALL);
        assert!(
            v.iter()
                .any(|m| m.contains("PlatformProber::bed_probe_root")),
            "{v:?}"
        );
        let v = check("nv-stx-lb", "src/main.rs", CALL);
        assert!(!v.is_empty(), "{v:?}");
        let v = check(
            "nv-stx-storage",
            "src/x.rs",
            "use nv_stx_agent::PlatformProber as P;\n",
        );
        assert!(
            v.iter().any(|m| m.contains("renames PlatformProber")),
            "{v:?}"
        );
    }

    /// CT-WS-23 (SEAM-01 0.49, D36 D9-1 plan §2.3): `AuthenticatedPeer::for_test` (D9-0) sits behind the sealed
    /// `nv-stx-kernel/test-doubles` and now has its own call-site row. PRESERVE: the kernel, storage's `tests/` and a
    /// storage `#[cfg(test)]` item (D9-1's `exec/tests.rs` is one). DENY: storage product code, nv-stx-lb's tests (not a
    /// grantee), object-io product code (a grantee), and a rename.
    #[test]
    fn ct_ws_23_kernel_peer_for_test_is_sealed() {
        const PEER: &str = "let p = AuthenticatedPeer::for_test(lb, namespaces);\n";
        let l = layers();
        let check = |pkg: &str, rel: &str, src: &str| {
            dev_only_constructor_violations(pkg, rel, src, false, &l)
        };
        let in_cfg_test = format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ {PEER} }}\n}}\n");
        for (pkg, rel, src) in [
            ("nv-stx-kernel", "src/authority.rs", PEER.to_owned()),
            ("nv-stx-storage", "tests/exec.rs", PEER.to_owned()),
            ("nv-stx-storage", "src/exec.rs", in_cfg_test),
            ("nv-stx-object-io", "tests/engine.rs", PEER.to_owned()),
        ] {
            let v = check(pkg, rel, &src);
            assert!(v.is_empty(), "{pkg} {rel}: {v:?}");
        }
        for (pkg, rel, src) in [
            ("nv-stx-storage", "src/exec.rs", PEER),
            (
                "nv-stx-storage",
                "src/acceptor.rs",
                "let f = AuthenticatedPeer::for_test;",
            ),
            ("nv-stx-lb", "tests/gateway.rs", PEER),
            ("nv-stx-object-io", "src/engine.rs", PEER),
            (
                "nv-stx-storage",
                "tests/alias.rs",
                "use nv_stx_kernel::authority::AuthenticatedPeer as P;\n",
            ),
        ] {
            let v = check(pkg, rel, src);
            assert!(
                v.iter().any(|e| e.contains("AuthenticatedPeer")),
                "{pkg} {rel}: {v:?}"
            );
        }
    }

    /// CT-WS-23 (SEAM-01 0.49, D36 D9-1 plan §2.3; #576's follow-up): `nv-stx-identity/bed-test-pki` (`BedCa::new`, the
    /// bed tests' scratch CA, SEAM-13 §3.15a) is sealed to the `[dev-dependencies]` of nv-stx-storage, (since #584,
    /// P5-3c-2's bed session tests) nv-stx-lb, (WP-M0-20 task 4c slice 2d, the KMS relay's mutual-TLS tests)
    /// nv-stx-agent and (S5.4 slice 3, the production serve's operator-provisioned leaf in
    /// `tests/verifier_prod_serve_e2e.rs`) nv-stx-verifier, and its constructor, which is `new`, not `for_test`, stays in
    /// nv-stx-identity and the grantees' test code.
    #[test]
    fn ct_ws_23_bed_test_pki_is_sealed_to_storage() {
        const SEALED: &str = "nv-stx-identity/bed-test-pki";
        const CA: &str = "let ca = BedCa::new(\"bed-ca\", s - 3600, s + 86_400).expect(\"CA\");\n";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get(SEALED),
            Some(&vec![
                "nv-stx-storage".to_owned(),
                "nv-stx-lb".to_owned(),
                "nv-stx-agent".to_owned(),
                "nv-stx-verifier".to_owned()
            ])
        );
        let identity = || {
            let mut p = test_pkg("nv-stx-identity", json!({}), &["nv-stx-types"]);
            p.features.insert("bed-files".into(), vec![]);
            p.features
                .insert("bed-test-pki".into(), vec!["bed-files".into()]);
            p
        };
        let with_dev = |pkg: &str, normal: &str, dev: &str| {
            let mut p = test_pkg(pkg, json!({}), &[normal]);
            let mut d = test_pkg(pkg, json!({}), &[dev]).deps;
            d[0].kind = DepKind::Dev;
            p.deps.extend(d);
            p
        };
        // PRESERVE: storage's dev edge (bed-files and bed-test-pki) beside its normal edge, and storage's product
        // feature `bed-file-identity`, which names only bed-files
        let mut storage = with_dev(
            "nv-stx-storage",
            "nv-stx-identity",
            "nv-stx-identity/bed-files,bed-test-pki",
        );
        storage.features.insert(
            "bed-file-identity".into(),
            vec!["nv-stx-identity/bed-files".into()],
        );
        // and nv-stx-lb's dev edge (bed-files and bed-test-pki, as #584 declares it) beside its normal edge
        let lb = with_dev(
            "nv-stx-lb",
            "nv-stx-identity",
            "nv-stx-identity/bed-files,bed-test-pki",
        );
        // and nv-stx-agent's dev edge, as its manifest declares it
        let mut agent = with_dev(
            "nv-stx-agent",
            "nv-stx-identity",
            "nv-stx-identity/bed-files,bed-test-pki",
        );
        // the agent's own sealed feature, which layers.toml's [mint.dev-only] names
        agent.features.insert("bed-probe-root".into(), vec![]);
        let f = check_dev_only_features(&ws(vec![identity(), storage, lb, agent]), &l);
        assert!(f.ok(), "{f:?}");
        // DENY: storage's and nv-stx-lb's normal edges, nv-stx-object-io's dev edge (not a grantee), and a
        // [features] entry naming it
        let mut lb_normal = test_pkg("nv-stx-lb", json!({}), &[]);
        lb_normal.deps = test_pkg("nv-stx-lb", json!({}), &[SEALED]).deps;
        let mut agent_normal = test_pkg("nv-stx-agent", json!({}), &[]);
        agent_normal.deps = test_pkg("nv-stx-agent", json!({}), &[SEALED]).deps;
        agent_normal
            .features
            .insert("bed-probe-root".into(), vec![]);
        let mut normal = test_pkg("nv-stx-storage", json!({}), &[]);
        normal.deps = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-identity/bed-files,bed-test-pki"],
        )
        .deps;
        let mut feature_entry = test_pkg("nv-stx-storage", json!({}), &["nv-stx-identity"]);
        feature_entry
            .features
            .insert("bed-file-identity".into(), vec![SEALED.into()]);
        for (name, p) in [
            ("storage normal edge", normal),
            ("lb normal edge", lb_normal),
            ("agent normal edge", agent_normal),
            (
                "object-io dev edge",
                with_dev("nv-stx-object-io", "nv-stx-identity", SEALED),
            ),
            ("storage [features] entry", feature_entry),
        ] {
            let bad = ws(vec![identity(), p]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // call sites. PRESERVE: the owner's source, storage's bed support file, nv-stx-lb's tests and a #[cfg(test)]
        // module of its src (#584's `session/tests.rs` and `admission/fixtures.rs` shape), and a mention in a comment
        let check = |pkg: &str, rel: &str, src: &str| {
            dev_only_constructor_violations(pkg, rel, src, false, &l)
        };
        let lb_cfg_test = format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ {CA} }}\n}}\n");
        for (pkg, rel, src) in [
            ("nv-stx-identity", "src/cert/bed_pki.rs", CA.to_owned()),
            ("nv-stx-storage", "tests/support/bed.rs", CA.to_owned()),
            ("nv-stx-storage", "tests/storage_acceptor.rs", CA.to_owned()),
            ("nv-stx-lb", "tests/support/bed.rs", CA.to_owned()),
            ("nv-stx-lb", "src/session.rs", lb_cfg_test.clone()),
            ("nv-stx-agent", "src/mgmt/kms_relay.rs", lb_cfg_test),
            (
                "nv-stx-storage",
                "src/main.rs",
                "// tests build a BedCa::new scratch CA\n".to_owned(),
            ),
        ] {
            let v = check(pkg, rel, &src);
            assert!(v.is_empty(), "{pkg} {rel}: {v:?}");
        }
        // DENY: storage product code, a qualified path, an impl for the type, product code after a #[cfg(test)] item
        // ends, nv-stx-lb product code, and nv-stx-object-io's tests (not a grantee)
        let after_item = format!("#[cfg(test)]\nfn helper() {{}}\nfn product() {{ {CA} }}\n");
        for (pkg, rel, src) in [
            ("nv-stx-storage", "src/main.rs", CA.to_owned()),
            (
                "nv-stx-storage",
                "src/acceptor.rs",
                "let ca = <BedCa>::new(n, a, b);\n".to_owned(),
            ),
            (
                "nv-stx-storage",
                "src/acceptor.rs",
                "trait Make { fn make(); }\nimpl Make for BedCa { fn make() { let _ = Self::new; } }\n"
                    .to_owned(),
            ),
            ("nv-stx-storage", "src/serve.rs", after_item),
            ("nv-stx-lb", "src/session.rs", CA.to_owned()),
            ("nv-stx-agent", "src/mgmt/kms_relay.rs", CA.to_owned()),
            ("nv-stx-object-io", "tests/support/bed.rs", CA.to_owned()),
        ] {
            let v = check(pkg, rel, &src);
            assert!(v.iter().any(|e| e.contains("BedCa")), "{pkg} {rel}: {v:?}");
        }
        // DENY: the finding names the row's constructor, never a hardwired `for_test`
        let v = check("nv-stx-storage", "src/main.rs", CA);
        assert!(
            v.iter()
                .any(|e| e.contains("BedCa::new") && !e.contains("for_test")),
            "{v:?}"
        );
    }

    /// CT-WS-23 (SEAM-01 0.42, D36 D12 part 2b): `nv-stx-cp-019-tikv-metadata/test-doubles` (`LbAdapterFixture::for_test`,
    /// SEAM-03 OD-MD-29) is sealed to nv-stx-storage's `[dev-dependencies]` only, and its constructor stays in CP-019
    /// and storage's test code.
    #[test]
    fn ct_ws_23_cp019_test_doubles_are_sealed_to_storage() {
        const SEALED: &str = "nv-stx-cp-019-tikv-metadata/test-doubles";
        const FIX: &str = "let f = LbAdapterFixture::for_test(parts);\n";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get(SEALED),
            Some(&vec!["nv-stx-storage".to_owned()])
        );
        let cp019 = || {
            let mut p = test_pkg(
                "nv-stx-cp-019-tikv-metadata",
                json!({}),
                &["nv-stx-metadata"],
            );
            p.features.insert("test-doubles".into(), vec![]);
            p
        };
        let with_dev = |pkg: &str, normal: &str, dev: &str| {
            let mut p = test_pkg(pkg, json!({}), &[normal]);
            let mut d = test_pkg(pkg, json!({}), &[dev]).deps;
            d[0].kind = DepKind::Dev;
            p.deps.extend(d);
            p
        };
        // PRESERVE: storage enables it on its [dev-dependencies] edge, beside its product edge to CP-019
        let ok = ws(vec![
            cp019(),
            with_dev("nv-stx-storage", "nv-stx-cp-019-tikv-metadata", SEALED),
        ]);
        let f = check_dev_only_features(&ok, &l);
        assert!(f.ok(), "{f:?}");
        // DENY: storage's normal edge, object-io's and lb's dev edges, and a [features] entry naming it
        let mut normal = test_pkg("nv-stx-storage", json!({}), &[]);
        normal.deps = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-cp-019-tikv-metadata/test-doubles"],
        )
        .deps;
        let mut feature_entry = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-cp-019-tikv-metadata"],
        );
        feature_entry
            .features
            .insert("skeleton".into(), vec![SEALED.into()]);
        for (name, p) in [
            ("storage normal edge", normal),
            (
                "object-io dev edge",
                with_dev("nv-stx-object-io", "nv-stx-types", SEALED),
            ),
            ("lb dev edge", with_dev("nv-stx-lb", "nv-stx-types", SEALED)),
            ("storage [features] entry", feature_entry),
        ] {
            let bad = ws(vec![cp019(), p]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // call sites. PRESERVE: CP-019 itself and storage's tests; DENY: storage's product code and lb's tests
        let check =
            |pkg: &str, rel: &str| dev_only_constructor_violations(pkg, rel, FIX, false, &l);
        assert!(check("nv-stx-cp-019-tikv-metadata", "src/lb_adapter.rs").is_empty());
        assert!(check("nv-stx-storage", "tests/skeleton.rs").is_empty());
        assert!(!check("nv-stx-storage", "src/main.rs").is_empty());
        assert!(!check("nv-stx-lb", "tests/gateway.rs").is_empty());
    }

    /// CT-WS-23 (SEAM-01 0.39, #463 review F1): a `[mint.dev-only]` constructor is named only by its owner and in the
    /// dev-only code of its grantees, whatever features a unified build turned on.
    #[test]
    fn ct_ws_23_dev_only_constructors_stay_in_dev_only_code() {
        const AUTH: &str =
            "let a = AuthenticatedNamespaceAuthority::for_test(s, e, p, f, g, v, n);\n";
        const SCOPE: &str = "let s = MetadataScope::for_test(parts);\n";
        let l = layers();
        let check = |pkg: &str, rel: &str, src: &str, test_only: bool| {
            dev_only_constructor_violations(pkg, rel, src, test_only, &l)
        };
        let in_cfg_test =
            |body: &str| format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ {body} }}\n}}\n");
        // PRESERVE: the owner anywhere; the grantees' tests, benches, examples, test-only files and #[cfg(test)] items
        for (pkg, rel, src, test_only) in [
            ("nv-stx-kernel", "src/authority.rs", AUTH.to_owned(), false),
            ("nv-stx-storage", "tests/put_get.rs", AUTH.to_owned(), false),
            (
                "nv-stx-object-io",
                "benches/engine.rs",
                AUTH.to_owned(),
                false,
            ),
            (
                "nv-stx-object-io",
                "examples/skeleton.rs",
                AUTH.to_owned(),
                false,
            ),
            (
                "nv-stx-object-io",
                "src/engine_tests.rs",
                AUTH.to_owned(),
                true,
            ),
            ("nv-stx-storage", "src/lib.rs", in_cfg_test(AUTH), false),
            (
                "nv-stx-metadata",
                "src/authority.rs",
                SCOPE.to_owned(),
                false,
            ),
            (
                "nv-stx-cp-019-tikv-metadata",
                "src/authority_tests.rs",
                SCOPE.to_owned(),
                true,
            ),
            (
                "nv-stx-cp-019-tikv-metadata",
                "examples/tikv-pd-fit/scenarios.rs",
                SCOPE.to_owned(),
                false,
            ),
        ] {
            let v = check(pkg, rel, &src, test_only);
            assert!(v.is_empty(), "{pkg} {rel}: {v:?}");
        }
        // DENY: product code of a non-grantee (the reviewer's probe: nv-stx-lb src/main.rs), a non-grantee's tests, a
        // grantee's product code, product code after a #[cfg(test)] item ends, a grantee of the other seal
        let after_item = format!("#[cfg(test)]\nfn helper() {{}}\nfn product() {{ {AUTH} }}\n");
        for (pkg, rel, src) in [
            ("nv-stx-lb", "src/main.rs", AUTH.to_owned()),
            ("nv-stx-lb", "tests/forge.rs", AUTH.to_owned()),
            ("nv-stx-storage", "src/lib.rs", AUTH.to_owned()),
            ("nv-stx-object-io", "src/engine.rs", after_item),
            (
                "nv-stx-object-io",
                "src/x.rs",
                "let a = <AuthenticatedNamespaceAuthority>::for_test(x);\n".to_owned(),
            ),
            ("nv-stx-storage", "tests/scope.rs", SCOPE.to_owned()),
            (
                "nv-stx-cp-019-tikv-metadata",
                "tests/auth.rs",
                AUTH.to_owned(),
            ),
        ] {
            assert!(!check(pkg, rel, &src, false).is_empty(), "{pkg} {rel}");
        }
        // DENY (#463 review F2): the routes that name no `Type::for_test` call: `Self::` in an impl for the type, a macro
        // metavariable, and a function pointer; refused in nv-stx-lb, and in a grantee's product code
        for (pkg, rel, src) in [
            (
                "nv-stx-lb",
                "src/main.rs",
                "trait Local { fn f(); }\nimpl Local for AuthenticatedNamespaceAuthority {\n    fn f() { let _ = Self::for_test; }\n}",
            ),
            (
                "nv-stx-lb",
                "src/main.rs",
                "macro_rules! r { ($t:ty) => { <$t>::for_test } }",
            ),
            (
                "nv-stx-storage",
                "src/lib.rs",
                "macro_rules! r { ($t:ident) => { $t::for_test(a) } }",
            ),
            (
                "nv-stx-lb",
                "src/main.rs",
                "let f = AuthenticatedNamespaceAuthority::for_test;",
            ),
            // #463 review F4/F5: the constructor's name as a macro token, and a raw identifier
            (
                "nv-stx-lb",
                "src/main.rs",
                "macro_rules! call { ($c:ident) => { AuthenticatedNamespaceAuthority::$c } }",
            ),
            (
                "nv-stx-lb",
                "src/main.rs",
                "let f = AuthenticatedNamespaceAuthority::r#for_test;",
            ),
        ] {
            assert!(!check(pkg, rel, src, false).is_empty(), "{pkg} {src}");
        }
        // PRESERVE: `Self::` in an impl for the type, in a grantee's dev-only code
        let v = check(
            "nv-stx-storage",
            "tests/w.rs",
            "trait Local { fn f(); }\nimpl Local for AuthenticatedNamespaceAuthority { fn f() { let _ = Self::for_test; } }",
            false,
        );
        assert!(v.is_empty(), "{v:?}");
        // DENY (fail closed): a metavariable hides the type, so it counts against every seal; nv-stx-storage holds the
        // kernel seal but not the metadata seal, so even its test-only file is refused, while CP-019 holds only the
        // metadata seal and is refused the same way
        for pkg in ["nv-stx-storage", "nv-stx-cp-019-tikv-metadata"] {
            let v = check(
                pkg,
                "src/harness.rs",
                "macro_rules! r { ($t:ty) => { <$t>::for_test } }",
                true,
            );
            assert!(
                v.iter().any(|e| e.contains("a macro metavariable")),
                "{pkg}: {v:?}"
            );
        }
        // DENY: a rename escapes a name scan, so it is refused outside the owner, in tests too
        for (pkg, src) in [
            (
                "nv-stx-storage",
                "use nv_stx_kernel::authority::AuthenticatedNamespaceAuthority as A;\n",
            ),
            (
                "nv-stx-cp-019-tikv-metadata",
                "type S = nv_stx_metadata::MetadataScope;\n",
            ),
        ] {
            assert!(
                !check(pkg, "tests/alias.rs", src, false).is_empty(),
                "{pkg}"
            );
        }
        // PRESERVE: a mention in a comment or string is not a call
        let quiet = "// AuthenticatedNamespaceAuthority::for_test is test-only\nlet s = \"MetadataScope::for_test\";\n";
        assert!(check("nv-stx-lb", "src/main.rs", quiet, false).is_empty());
    }

    /// CT-WS-23 (SEAM-01 0.39): which `src/` files count as test-only. `#[cfg(test)] mod x;` (plain or with
    /// `#[path]`) and the files below it do; a commented-out declaration, a `cfg(not(test))` one, and a file that a
    /// product declaration also reaches do not.
    #[test]
    fn ct_ws_23_test_only_src_files_follow_cfg_test_declarations() {
        let f = |rel: &str, src: &str| (rel.to_owned(), src.to_owned());
        let files = vec![
            f(
                "src/lib.rs",
                "mod engine;\n#[cfg(test)]\nmod harness;\n// #[cfg(test)] mod product;\nmod product;\n\
                 #[cfg(not(test))]\nmod real;\n#[cfg(test)]\n#[path = \"product.rs\"]\nmod twice;\n",
            ),
            f(
                "src/engine.rs",
                "#[cfg(test)]\n#[path = \"engine_tests.rs\"]\nmod tests;\n",
            ),
            f("src/engine_tests.rs", ""),
            f("src/harness/mod.rs", "mod fixtures;\n"),
            f("src/harness/fixtures.rs", ""),
            f("src/product.rs", ""),
            f("src/real.rs", ""),
            f("tests/x.rs", ""),
        ];
        let got = test_only_src_files(&files);
        let want: BTreeSet<String> = [
            "src/engine_tests.rs",
            "src/harness/fixtures.rs",
            "src/harness/mod.rs",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(got, want);
    }

    /// SEAM-01 §3.5, XO ruling of 1 November 2026: nv-stx-kms mints through the nv-stx-kernel it links, never through
    /// a mint grant of its own; the OD-DM-17 allowlist stays kernel, verifier, console and agent. Since 0.53 that
    /// route is `ids::mint::<Kms, Kind>` within its `[mint.kernel-kinds]` row, today 0x0016 `RequestId`. Its own KEY
    /// (0x0060-0x0064) and KMS (0x0070-0x0076) kinds are **not yet** drawable: SEAM-02 lists them as range rows naming
    /// `nv-stx-kms` only, so they are not kernel-issued; a kms path needs single-kind SEAM-02 rows naming the kernel
    /// (recorded for the XO in the 0.53 plan, §17).
    #[test]
    fn ct_ws_23_kms_mints_through_the_kernel() {
        let l = layers();
        // DENY: a direct mint grant for the KMS service or its client library is refused (INV-WS-40) ...
        for pkg in ["nv-stx-kms", "nv-stx-kms-client"] {
            let direct = ws(vec![test_pkg(pkg, json!({}), &["nv-stx-types/mint-ids"])]);
            assert!(check_feature_grants(&direct, &l).has("INV-WS-40"), "{pkg}");
        }
        // ... and nv-stx-kms has no [mint.kinds] entry, so no `TypedId::generate` call site of its own is allowed
        assert!(!l.mint_kinds().contains_key("nv-stx-kms"));
        assert!(!l.mint_kinds().contains_key("nv-stx-kms-client"));
        // PRESERVE: the route exists: nv-stx-kms links nv-stx-kernel (an allowed edge) and the kernel holds
        // mint-ids for every kind (no [mint.kinds] restriction applies to it)
        let route = ws(vec![
            test_pkg("nv-stx-kms", json!({}), &["nv-stx-kernel", "nv-stx-types"]),
            test_pkg(
                "nv-stx-kernel",
                json!({}),
                &["nv-stx-types/mint-context,mint-ids"],
            ),
        ]);
        assert!(check_feature_grants(&route, &l).ok());
        let edges = only_edges(&route, &l);
        assert!(edges.ok(), "{edges:?}");
        assert!(!l.mint_kinds().contains_key("nv-stx-kernel"));
        // 0.53: the kms kernel row is exactly RequestId, and the kms reaches TypedId::generate by no route of its own
        assert_eq!(
            l.kernel_kinds().get("nv-stx-kms"),
            Some(&vec!["0x0016".to_owned()])
        );
        assert!(
            !mint_call_violations("nv-stx-kms", "let c = CommitId::generate(&mut e);", &l)
                .is_empty()
        );
    }

    #[test]
    fn ct_ws_23_mint_kind_call_sites() {
        let l = layers();
        let bad = |pkg: &str, kind: &str| {
            !mint_call_violations(
                pkg,
                &format!("fn f() {{ let _ = {kind}::generate(&mut r); }}"),
                &l,
            )
            .is_empty()
        };
        assert!(bad("nv-stx-verifier", "BucketId"));
        assert!(bad("nv-stx-verifier", "EnrollmentGrantId"));
        assert!(bad("nv-stx-console", "AdmissionId"));
        assert!(!bad("nv-stx-verifier", "AdmissionId"));
        for k in [
            "DeploymentJobId",
            "EnrollmentGrantId",
            "RequestId",
            "OperationId",
            "DevSessionId",
        ] {
            assert!(!bad("nv-stx-console", k), "{k}");
        }
        assert!(
            !mint_call_violations("nv-stx-verifier", "let v = ResolvedVersion::new(x);", &l)
                .is_empty()
        );
        assert!(
            !mint_call_violations("nv-stx-console", "let _ = generate::<BucketId>();", &l)
                .is_empty()
        );
        // text in comments and strings is not a call site
        assert!(
            mint_call_violations(
                "nv-stx-console",
                "// BucketId::generate\nlet s = \"BucketId::generate\";",
                &l
            )
            .is_empty()
        );
    }

    /// SEAM-01 0.29 (nv-stx ruling, 3 November 2026), 0.52 (XO ruling, 4 November 2026) and 0.63: nv-stx-agent mints
    /// exactly these six of the kinds whose SEAM-02 §3.2 issuer cell names its management host: `PrincipalId` 0x000F,
    /// `NodeId` 0x0010, `CredentialId` 0x0018 (SEAM-02 0.30, node realm), `EnrollmentClaimId` 0x001B, `AuditEventId`
    /// 0x00A3 (SEAM-02 0.31: the J1 writer, SEAM-18 OD-TEL-23 (a)) and `RealmId` 0x00D0.
    /// `nv-stx-kernel::ids::mint` draws none of them for it (0.53: the agent's `[mint.kernel-kinds]` row is 0x0016
    /// only); 0x00A3 is also kernel-issued since SEAM-02 0.36, for the storage kernel's audit admission alone. Its sibling binaries in the same package directory (`nv-stx-helper`) get no grant.
    #[test]
    fn ct_ws_23_agent_mints_its_issuer_kinds_only() {
        let l = layers();
        // PRESERVE: the grant and a call site per granted kind, in both spellings SEAM-01 0.53 admits for a listed
        // package: `Alias::generate(` and `TypedId::<KindMarker>::generate(` (the marker is the alias with `Id`
        // replaced by `Kind`, as the DM registry generates it)
        let agent = ws(vec![test_pkg(
            "nv-stx-agent",
            json!({}),
            &["nv-stx-types/mint-ids"],
        )]);
        assert!(check_feature_grants(&agent, &l).ok());
        let forms = |kind: &str| {
            let marker = format!("{}Kind", kind.trim_end_matches("Id"));
            [
                format!("fn activate() {{ let id = {kind}::generate(&mut e); }}"),
                format!("fn activate() {{ let id = TypedId::<{marker}>::generate(&mut e); }}"),
            ]
        };
        // DENY: the inferred `generate::<X>()` spelling, even for a granted kind (SEAM-01 0.53, G8)
        let inferred = mint_call_violations(
            "nv-stx-agent",
            "fn activate() { let id = generate::<NodeId>(&mut e); }",
            &l,
        );
        assert!(
            inferred
                .iter()
                .any(|m| m.contains("reaches TypedId::generate through")),
            "{inferred:?}"
        );
        for k in [
            "PrincipalId",
            "NodeId",
            "CredentialId",
            "EnrollmentClaimId",
            "AuditEventId",
            "RealmId",
            // the upload session ID (S1.7 PR-1, XO ruling Q1 of 7 November 2026, code first)
            "PackageUploadId",
            // the console binding ID (WP-D0-09 slice 1, XO GO of 7 November 2026, code first)
            "ConsoleBindingId",
            // the operation ID (S1.6 task 3, nv-stx ruling (a) of 8 November 2026, code first)
            "OperationId",
            // the installation ID (S1.7 PR-2, nv-stx ruling of 10 November 2026, code first)
            "InstallationId",
            // the login transaction ID (WP-D3-07 slice 4b, XO GO option 4, code first)
            "LoginTransactionId",
            // the dump capture ID (S2.11 slice 2, XO rulings of 17 November 2026, code first)
            "CaptureId",
        ] {
            for src in forms(k) {
                let v = mint_call_violations("nv-stx-agent", &src, &l);
                assert!(v.is_empty(), "{k}: {v:?}");
            }
        }
        // DENY: every other kind, refused as outside the grant (never for a missing kind code, which would pass
        // vacuously).
        for k in ["TenantId", "BucketId", "AdmissionId", "RequestId"] {
            for src in forms(k) {
                let v = mint_call_violations("nv-stx-agent", &src, &l);
                assert!(
                    v.iter().any(|m| m.contains("outside its [mint.kinds]")),
                    "{k}: {v:?}"
                );
            }
        }
        // DENY: DebugGrantId 0x001E is retired (operator ruling q78), so it is refused as a retired kind
        for src in forms("DebugGrantId") {
            let v = mint_call_violations("nv-stx-agent", &src, &l);
            assert!(
                v.iter().any(|m| m.contains("a retired DM registry kind")),
                "DebugGrantId: {v:?}"
            );
        }
        // DENY: the helper binary and the CLI have no mint-ids grant
        for pkg in ["nv-stx-helper", "nv-stxctl"] {
            let direct = ws(vec![test_pkg(pkg, json!({}), &["nv-stx-types/mint-ids"])]);
            assert!(check_feature_grants(&direct, &l).has("INV-WS-40"), "{pkg}");
        }
        assert_eq!(
            l.mint_kinds().get("nv-stx-agent").cloned(),
            Some(
                [
                    "0x000F", "0x0010", "0x0017", "0x0018", "0x001A", "0x001B", "0x0042", "0x004E",
                    "0x00A3", "0x00A8", "0x00D0", "0x00D5"
                ]
                .map(String::from)
                .to_vec()
            )
        );
    }

    /// S1.7 PR-2, as amended (nv-stx amended ruling of 14 November 2026): `InstallationId` 0x0042 for a SYSTEM
    /// installation (host journal 0x8032) is minted by nv-stx-agent alone, through `[mint.kinds]`; for a TENANT
    /// installation (MD 0x07) by the nv-stx-storage kernel alone, through `ids::mint` (`STORAGE_PILOT_ISSUED`); no other
    /// crate mints it. DENY: no other `[mint.kinds]` row grants it, and its generate path is refused in the console and
    /// the verifier. ALLOW: the agent's row holds it, the agent's generate call passes, and the storage kernel's pilot
    /// list names it.
    #[test]
    fn ct_ws_23_only_the_agent_mints_installation_ids() {
        let l = layers();
        let grants = |kinds: &[String]| {
            kinds.iter().any(|k| match k.split_once('-') {
                Some((lo, hi)) => {
                    let n = |s: &str| u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
                    (n(lo)..=n(hi)).contains(&0x0042)
                }
                None => k == "0x0042",
            })
        };
        let rows = l.mint_kinds();
        assert!(rows.len() >= 3, "{rows:?}");
        for (pkg, kinds) in &rows {
            assert_eq!(grants(kinds), pkg == "nv-stx-agent", "{pkg}: {kinds:?}");
        }
        for src in [
            "fn install() { let id = InstallationId::generate(&mut e); }",
            "fn install() { let id = TypedId::<InstallationKind>::generate(&mut e); }",
        ] {
            for pkg in ["nv-stx-console", "nv-stx-verifier"] {
                let v = mint_call_violations(pkg, src, &l);
                assert!(
                    v.iter().any(|m| m.contains("outside its [mint.kinds]")),
                    "{pkg}: {v:?}"
                );
            }
            assert!(mint_call_violations("nv-stx-agent", src, &l).is_empty());
        }
        // the amended ruling's storage half: the kernel's STORAGE_PILOT_ISSUED list names InstallationKind (0x0042)
        let ids = include_str!("../../../crates/nv-stx-kernel/src/ids.rs");
        let pilot = ids
            .split_once("pub const STORAGE_PILOT_ISSUED: &[u16] = &[")
            .and_then(|(_, rest)| rest.split_once("];"))
            .map(|(list, _)| list)
            .unwrap_or_default();
        assert!(
            pilot.contains("<nv_stx_types::id::InstallationKind as IdKind>::KIND_CODE"),
            "STORAGE_PILOT_ISSUED: {pilot}"
        );
    }

    /// The console's twin of [`ct_ws_23_agent_mints_its_issuer_kinds_only`] (nv-stx's SEAM-01 grant of 8 November 2026,
    /// condition 4): nv-stx-console mints `AuditEventId` 0x00A3 for its own C1 records, and its grant is exactly this
    /// list, so a later widening fails here. WP-D1-14 #1382 (in #1652) widens it by `PackageUploadId` 0x004E (`pu_`),
    /// the console's upload sessions (SEAM-23 §3.16.3, the SEAM-17 §3.14.2 contract the node serves).
    #[test]
    fn ct_ws_23_console_mints_its_c1_audit_event_ids() {
        let l = layers();
        for src in [
            "fn audit() { let id = AuditEventId::generate(&mut e); }",
            "fn audit() { let id = TypedId::<AuditEventKind>::generate(&mut e); }",
        ] {
            let v = mint_call_violations("nv-stx-console", src, &l);
            assert!(v.is_empty(), "{v:?}");
        }
        for src in [
            "fn audit() { let id = NodeId::generate(&mut e); }",
            "fn audit() { let id = TenantId::generate(&mut e); }",
        ] {
            let v = mint_call_violations("nv-stx-console", src, &l);
            assert!(
                v.iter().any(|m| m.contains("outside its [mint.kinds]")),
                "{v:?}"
            );
        }
        assert_eq!(
            l.mint_kinds().get("nv-stx-console").cloned(),
            Some(
                [
                    "0x000F",
                    "0x0016",
                    "0x0017",
                    "0x0018",
                    "0x001D",
                    "0x004E",
                    "0x00A3",
                    "0x00C0-0x00CF",
                    "0x00D0",
                    "0x00E8"
                ]
                .map(String::from)
                .to_vec()
            )
        );
    }

    /// SEAM-01 CT-WS-72 (0.68; SEAM-12 INV-NET-39): `PeerCred::from_socket_peer` is refused outside nv-stx-net and
    /// nv-stx-peer-seal by every route (path with and without a call, qualified path, `impl … for`, `use … as`,
    /// `type X =`, a macro metavariable), and passes in the two holders. PRESERVE: nv-stx-transport's unrelated
    /// `PeerCred` literal and field reads, the getters and mentions in comments or strings.
    #[test]
    fn ct_ws_72_peer_cred_constructor_is_net_only() {
        let deny = [
            "let c = PeerCred::from_socket_peer(0, 0, 1);",
            "let c = nv_stx_peer_seal::PeerCred::from_socket_peer(0, 0, 1);",
            "let c = nv_stx_net::bind::PeerCred :: from_socket_peer (0, 0, 1);",
            "let f = PeerCred::from_socket_peer;",
            "let c = <nv_stx_peer_seal::PeerCred>::from_socket_peer(0, 0, 1);",
            "trait Forge { fn forge() -> Self; }\nimpl Forge for PeerCred { fn forge() -> Self { Self::from_socket_peer(0, 0, 1) } }",
            "use nv_stx_net::bind::PeerCred as Cred;\nfn f() -> Cred { Cred::from_socket_peer(0, 0, 1) }",
            "type Cred = nv_stx_peer_seal::PeerCred;\nfn f() -> Cred { Cred::from_socket_peer(0, 0, 1) }",
            "macro_rules! forge { ($t:ty) => { <$t>::from_socket_peer(0, 0, 1) } }",
            "macro_rules! forge { ($t:ident) => { $t::from_socket_peer(0, 0, 1) } }",
            "let c = PeerCred::r#from_socket_peer(0, 0, 1);",
            // the type-name half: a macro pasting both the type and the function (the call-site forms miss it) still
            // needs the seal, and naming the seal is refused
            "macro_rules! m { ($a:ident, $b:ident, $s:ident) => { $a::$b($s::new(), 0, 0, 1) } }\nlet c = m!(PeerCred, from_socket_peer, NetSeal);",
            "use nv_stx_peer_seal::NetSeal;",
            "let s = nv_stx_peer_seal::NetSeal::new();",
        ];
        for src in deny {
            for pkg in [
                "nv-stx-auth",
                "nv-stx-agent",
                "nv-stx-mgmt-api",
                "nv-stx-transport",
            ] {
                let v = net_only_constructor_violations(pkg, src);
                assert!(
                    v.iter().any(|m| m.contains("INV-NET-39")),
                    "{pkg}: {src}: {v:?}"
                );
            }
            // PRESERVE: the holders
            for pkg in NET_ONLY_HOLDERS {
                assert!(
                    net_only_constructor_violations(pkg, src).is_empty(),
                    "{pkg}: {src}"
                );
            }
        }
        // PRESERVE: nv-stx-transport's own PeerCred (a struct literal, field reads), the sealed type's getters, and
        // the constructor's name in a comment or string
        for src in [
            "fn peer() -> PeerCred { PeerCred { pid: 1, uid: 0, gid: 0 } }",
            "let ok = cred.uid() == 0 && cred.is_root();",
            "use nv_stx_net::bind::{PeerCred, UnixListenerHandle};\nfn f(c: PeerCred) -> u32 { c.uid() }",
            "// PeerCred::from_socket_peer is nv-stx-net's\nlet s = \"PeerCred::from_socket_peer\";",
            "use nv_stx_peer_seal::PeerCred;\n// NetSeal stays nv-stx-net's\nlet s = \"NetSeal\";",
            "struct NetSealed; struct MyNetSeal;",
        ] {
            assert!(
                net_only_constructor_violations("nv-stx-auth", src).is_empty(),
                "{src}"
            );
        }
    }

    /// SEAM-03 OD-MD-36 C1 (S1.23 P11): the catalog's unsigned doors are refused outside nv-stx-metadata, CP-019 and
    /// nv-stx-lb. DENY: each route in nv-stx-storage, nv-stx-agent and a plugin. PRESERVE: the holders, storage's
    /// signed door (`SignedCatalog::load_signed`), the accessors, and the names in a comment or a string.
    #[test]
    fn catalog_unsigned_doors_refused_outside_their_holders() {
        let deny = [
            "let c = Catalog::from_verified(9, &doc, 1, \"prod\", &cluster)?;",
            "let c = nv_stx_metadata::catalog::Catalog::from_verified(9, &doc, 1, td, &cl);",
            "let (c, _) = Catalog::parse_unsigned(&bytes, |_| Ok(()))?;",
            "let f = Catalog::from_verified;",
            "use nv_stx_metadata::catalog::Catalog as C;\nlet c = C::from_verified(9, &d, 1, td, &cl);",
            "type C = nv_stx_metadata::catalog::Catalog;",
            "macro_rules! forge { ($t:ident) => { $t::parse_unsigned(&b, |_| Ok(())) } }",
        ];
        for src in deny {
            for pkg in [
                "nv-stx-storage",
                "nv-stx-agent",
                "nv-stx-cp-001-notifications",
            ] {
                let v = catalog_door_violations(pkg, src);
                assert!(
                    v.iter().any(|m| m.contains("OD-MD-36")),
                    "{pkg}: {src}: {v:?}"
                );
            }
            for pkg in CATALOG_DOOR_HOLDERS {
                assert!(catalog_door_violations(pkg, src).is_empty(), "{pkg}: {src}");
            }
        }
        for src in [
            "use nv_stx_cp_019_tikv_metadata::catalog::{Catalog, SignedCatalog};\nlet c = Catalog::load_signed(&p, &b, f)?;",
            "fn rows(c: &Catalog) -> usize { c.pools().len() + c.front_endpoints().len() }",
            "let g = catalog.generation();",
            "// Catalog::from_verified is the lb's and CP-019's\nlet s = \"Catalog::parse_unsigned\";",
            "let v = serde_json::from_slice::<V>(&b)?; let n: u64 = s.parse()?;",
        ] {
            assert!(
                catalog_door_violations("nv-stx-storage", src).is_empty(),
                "{src}"
            );
        }
    }

    /// SEAM-02 INV-DM-32 / CT-DM-12 (#360 review): the kernel-only constructors are refused in every other package,
    /// including the lb probe nv-stx2 compiled through feature unification. PRESERVE: the kernel's own call, an
    /// `nv-stx-types` test, the safe accessors and mentions in comments or strings pass.
    #[test]
    fn ct_dm_12_kernel_only_constructors_refused_outside_the_kernel() {
        // DENY: nv-stx2's probe, verbatim shape (services/nv-stx-lb/examples/review_mint_probe.rs)
        let probe = "fn forge(p: RequestContextParts) {\n    let _ = nv_stx_types::context::RequestContext::mint(p);\n}";
        let e = kernel_only_constructor_violations("nv-stx-lb", probe);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("RequestContext::mint"));
        for (pkg, src) in [
            ("nv-stx-storage", "let c = ctx.with_resolved(r)?;"),
            (
                "nv-stx-agent",
                "let r = ResolvedVersion::new(i, s, p, k, m, l);",
            ),
            (
                "nv-stx-metadata",
                "let i = ObjectVersionIdentity::new(o, g);",
            ),
            ("nv-stx-kms", "RequestContext :: mint (parts)"),
        ] {
            assert_eq!(
                kernel_only_constructor_violations(pkg, src).len(),
                1,
                "{pkg}: {src}"
            );
        }
        // CT-DM-12 and CT-DM-35 (SEAM-02 0.22, D36 D4a): the capability binding is sealed the same way, every route
        for src in [
            "let b = CapabilityBinding::new(v, r, o, w, None, p, None, g);",
            "let f = nv_stx_types::context::CapabilityBinding::new;",
            "impl From<CapabilityBindingClaim> for CapabilityBinding { fn from(c: CapabilityBindingClaim) -> Self { todo() } }",
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-auth", src).is_empty(),
                "{src}"
            );
            assert!(kernel_only_constructor_violations("nv-stx-kernel", src).is_empty());
        }
        // PRESERVE: a holder decodes the claim and compares it; the claim type is not the sealed type
        for src in [
            "let c = CapabilityBindingClaim::from_cbe_slice(b)?; let ok = binding.is_claimed_by(&c);",
            "let bytes = binding.to_cbe_vec(); let w = binding.worker();",
        ] {
            let e = kernel_only_constructor_violations("nv-stx-auth", src);
            assert!(e.is_empty(), "{src}: {e:?}");
        }
        // PRESERVE: the kernel and the declaring crate may call them; accessors and non-code mentions are fine
        assert!(kernel_only_constructor_violations("nv-stx-kernel", probe).is_empty());
        assert!(kernel_only_constructor_violations("nv-stx-types", probe).is_empty());
        for src in [
            "let s = ctx.scope(); let v = ctx.object_version();",
            "// RequestContext::mint is kernel-only\nlet t = \"ResolvedVersion::new\";",
            "let r = ResolvedVersion::identity(&v);",
        ] {
            assert!(
                kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
        }
    }

    /// (S4.19 T1 slice 5, SEAM-03 purpose 44) the system inventory read grant is minted only by the kernel: a mint in
    /// storage, the agent or CP-019 (direct, as a path, or through the full type path) is refused. PRESERVE: the
    /// kernel's own mint, the declaring crate and the grant's accessors.
    #[test]
    fn s419_t1e_system_inventory_read_grant_mint_refused_outside_the_kernel() {
        for (pkg, src) in [
            (
                "nv-stx-storage",
                "let g = SystemInventoryReadGrant::mint(&seal, issuer, deadline);",
            ),
            ("nv-stx-agent", "let f = SystemInventoryReadGrant::mint;"),
            (
                "cp-019-tikv-metadata",
                "let g = nv_stx_types::context::SystemInventoryReadGrant::mint(s, i, d);",
            ),
        ] {
            let e = kernel_only_constructor_violations(pkg, src);
            assert_eq!(e.len(), 1, "{pkg}: {src}: {e:?}");
            assert!(e[0].contains("SystemInventoryReadGrant::mint"), "{e:?}");
        }
        let kernel = "Ok(SystemInventoryReadGrant::mint(&SEAL, local.issuer, deadline))";
        assert!(kernel_only_constructor_violations("nv-stx-kernel", kernel).is_empty());
        assert!(kernel_only_constructor_violations("nv-stx-types", kernel).is_empty());
        let use_only = "let d = grant.deadline(); let by = grant.minted_by();";
        assert!(kernel_only_constructor_violations("nv-stx-storage", use_only).is_empty());
    }

    /// SEAM-02 INV-DM-32 / CT-DM-12, SEAM-01 0.39 (#463 review F3, nv-stx7): every route to a kernel-only constructor is
    /// refused, not only a direct call. The reviewer's probes: `Self::mint` inside `impl LocalTrait for RequestContext`
    /// (a release nv-stx-lb build compiled it) and `let f = RequestContext::mint;`. PRESERVE: using the types, a
    /// trait impl for a wrapper, and a macro with no metavariable constructor.
    #[test]
    fn ct_dm_12_every_route_to_a_kernel_only_constructor_is_refused() {
        for src in [
            "trait Forge { fn forge(p: RequestContextParts) -> Self; }\nimpl Forge for RequestContext {\n    fn forge(p: RequestContextParts) -> Self { Self::mint(p).unwrap() }\n}",
            "impl Forge for nv_stx_types::context::RequestContext { fn forge() {} }",
            "let f = RequestContext::mint;",
            "let f = ResolvedVersion::new;",
            "let c = <RequestContext>::mint(p);",
            "let c = <nv_stx_types::context::RequestContext as Tr>::with_resolved(c, r);",
            "use nv_stx_types::context::RequestContext as Rc;",
            "type Rv = nv_stx_types::version::ResolvedVersion;",
            "macro_rules! m { ($t:ty) => { <$t>::new(a, b) } }",
            "macro_rules! m { ($t:ident) => { $t::mint(p) } }",
            "impl From<u8> for ObjectVersionIdentity { fn from(_: u8) -> Self { todo() } }",
            // #463 review F4: the constructor's name supplied as a macro token
            "macro_rules! call { ($c:ident, $p:expr) => { RequestContext::$c($p) } }\nlet c = call!(mint, p);",
            "macro_rules! call { ($($c:tt)*) => { <RequestContext>::$($c)* } }",
            // #463 review F5: raw identifiers
            "let c = RequestContext::r#mint(p);",
            "let c = r#RequestContext::mint(p);",
            "let r = ResolvedVersion::r#new(a, b, c, d, e, f);",
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
            // the owners stay free
            assert!(kernel_only_constructor_violations("nv-stx-kernel", src).is_empty());
        }
        for src in [
            "fn f(c: &RequestContext) -> &NamespaceScope { c.scope() }",
            "struct W(RequestContext);\nimpl core::fmt::Debug for W { fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }",
            "macro_rules! v { () => { Vec::new() } }\nlet x = Vec::<u8>::new();",
            "let r: Option<ResolvedVersion> = None;",
            // a raw identifier that is not a constructor, and a raw string that only mentions one
            "let r#type = 1; let s = r#\"RequestContext::mint\"#;",
        ] {
            let e = kernel_only_constructor_violations("nv-stx-lb", src);
            assert!(e.is_empty(), "{src}: {e:?}");
        }
    }

    #[test]
    fn ct_ws_24_l0_l1_no_async_runtime() {
        let l = layers();
        let mut p = test_pkg("nv-stx-format", json!({}), &[]);
        p.deps.push(crate::workspace::Dep {
            name: "tokio".into(),
            kind: DepKind::Normal,
            optional: false,
            features: vec![],
            first_party: false,
            vendored: false,
        });
        assert!(check_forbidden(&ws(vec![p]), &l).has("tokio"));
        assert!(
            check_forbidden(
                &ws(vec![test_pkg(
                    "nv-stx-format",
                    json!({}),
                    &["nv-stx-errors"]
                )]),
                &l
            )
            .ok()
        );
    }

    #[test]
    fn ct_ws_35_cycles_and_auth_edges() {
        let mut l = layers();
        assert!(
            check_allowlist_cycles(&l).ok(),
            "the committed allowlist is acyclic"
        );
        l.same_layer
            .get_mut("L2")
            .unwrap()
            .push(["nv-stx-net".into(), "nv-stx-admission".into()]);
        let f = check_allowlist_cycles(&l);
        // the shortest cycle the new edge closes: net -> admission -> topology -> net (reported from its first node)
        assert!(
            f.has("nv-stx-admission -> nv-stx-topology -> nv-stx-net -> nv-stx-admission"),
            "{f:?}"
        );
        let l = layers();
        let auth = ws(vec![
            test_pkg("nv-stx-auth", json!({}), &["nv-stx-identity"]),
            test_pkg("nv-stx-identity", json!({}), &[]),
        ]);
        assert!(!only_edges(&auth, &l).ok());
    }

    #[test]
    fn ct_ws_36_native_providers_only() {
        let l = layers();
        let bad = ws(vec![test_pkg(
            "nv-stx-cp-013-placement",
            meta(Some("static")),
            &["nv-stx-nvidia"],
        )]);
        assert!(!only_edges(&bad, &l).ok());
        let good = ws(vec![test_pkg(
            "nv-stx-cp-015-nvidia-transport",
            meta(Some("static")),
            &["nv-stx-nvidia"],
        )]);
        assert!(only_edges(&good, &l).ok());
        let sys = ws(vec![test_pkg(
            "nv-stx-cp-015-nvidia-transport",
            meta(Some("static")),
            &["nv-stx-nvidia-sys"],
        )]);
        assert!(!only_edges(&sys, &l).ok());
    }

    /// CT-WS-54 (SEAM-01 §3.3): only `[fabric-providers]` reach `nv-stx-fabric`, only `nv-stx-fabric` reaches
    /// `nv-stx-fabric-sys`, and the kernel and core-only artifacts reach no `nv-stx-fabric*` crate.
    #[test]
    fn ct_ws_54_fabric_providers_only() {
        let l = layers();
        // PRESERVE: the listed provider -> nv-stx-fabric, and the safe crate -> its -sys crate.
        let good = ws(vec![
            test_pkg(
                "nv-stx-fabric-transport",
                meta(Some("static")),
                &["nv-stx-fabric", "nv-stx-transport"],
            ),
            test_pkg("nv-stx-fabric", meta(None), &["nv-stx-fabric-sys"]),
        ]);
        assert!(only_edges(&good, &l).ok(), "{:?}", only_edges(&good, &l));
        // DENY: a provider outside [fabric-providers] -> nv-stx-fabric.
        let other = ws(vec![test_pkg(
            "nv-stx-cp-015-nvidia-transport",
            meta(Some("static")),
            &["nv-stx-fabric"],
        )]);
        assert!(!only_edges(&other, &l).ok());
        // DENY: the listed provider straight to the -sys crate.
        let sys = ws(vec![test_pkg(
            "nv-stx-fabric-transport",
            meta(Some("static")),
            &["nv-stx-fabric-sys"],
        )]);
        assert!(!only_edges(&sys, &l).ok());
        // DENY: the NVIDIA safe crate -> the fabric -sys crate (no same-layer row).
        let cross = ws(vec![test_pkg(
            "nv-stx-nvidia",
            meta(None),
            &["nv-stx-fabric-sys"],
        )]);
        assert!(!only_edges(&cross, &l).ok());
        // DENY: a service straight to the safe crate (L7 never reaches L2n).
        let svc = ws(vec![test_pkg(
            "nv-stx-storage",
            meta(None),
            &["nv-stx-fabric"],
        )]);
        assert!(!only_edges(&svc, &l).ok());
        // DENY: the kernel and the core-only artifacts, through the provider (INV-WS-08, INV-WS-09).
        for from in ["nv-stx-kernel", "nv-stx-agent", "nv-stxctl"] {
            let w = ws(vec![
                test_pkg(from, meta(None), &["nv-stx-fabric-transport"]),
                test_pkg(
                    "nv-stx-fabric-transport",
                    meta(Some("static")),
                    &["nv-stx-fabric"],
                ),
                test_pkg("nv-stx-fabric", meta(None), &["nv-stx-fabric-sys"]),
            ]);
            assert!(
                !check_forbidden(&w, &l).ok(),
                "{from} must not reach nv-stx-fabric*"
            );
        }
        // nv-stx-helper is not a package: it is a bin target of the core-only nv-stx-agent package, so the
        // nv-stx-agent case above covers it, and xtask dist checks the linked helper artifact.
        assert!(l.core_only.bins.iter().any(|b| b == "nv-stx-helper"));
        assert!(l.core_only.packages.iter().any(|p| p == "nv-stx-agent"));
        assert!(l.layer_of("nv-stx-helper").is_none());
    }

    /// A service package as `cargo metadata` sees it: the `[features]` table and the optional fabric provider edge.
    fn service_from_manifest(name: &str, manifest: &str) -> Pkg {
        let t: toml::Table = manifest.parse().unwrap();
        let mut p = test_pkg(name, meta(None), &[]);
        if let Some(fs) = t.get("features").and_then(|v| v.as_table()) {
            for (k, v) in fs {
                let list = v.as_array().unwrap();
                let vals = list.iter().map(|x| x.as_str().unwrap().to_owned());
                p.features.insert(k.clone(), vals.collect());
            }
        }
        let deps = t.get("dependencies").and_then(|v| v.as_table()).unwrap();
        for (n, v) in deps {
            let optional = v.get("optional").and_then(|o| o.as_bool()).unwrap_or(false);
            let mut d = test_pkg("x", meta(None), &[n.as_str()]).deps.remove(0);
            d.optional = optional;
            p.deps.push(d);
        }
        p
    }

    /// CT-WS-54 (SEAM-01 §3.22): no `default` or `generic` feature closure of an `[artifacts]` package enables the
    /// fabric provider, and no artifact depends on it unconditionally.
    #[test]
    fn ct_ws_54_fabric_stays_out_of_default_and_generic() {
        let l = layers();
        let fabric = || {
            let mut d = test_pkg("x", meta(None), &["nv-stx-fabric-transport"])
                .deps
                .remove(0);
            d.optional = true;
            d
        };
        let feats = |pairs: &[(&str, &[&str])]| -> BTreeMap<String, Vec<String>> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
                .collect()
        };
        // DENY: default enables provider-fabric directly.
        let mut p = test_pkg("nv-stx-storage", meta(None), &[]);
        p.deps.push(fabric());
        p.features = feats(&[
            ("default", &["provider-fabric"]),
            ("provider-fabric", &["dep:nv-stx-fabric-transport"]),
        ]);
        assert!(!check_fabric_feature_sets(&ws(vec![p.clone()]), &l).ok());
        // DENY: generic reaches it through a chain and a dependency-feature form.
        p.features = feats(&[
            ("default", &[]),
            ("generic", &["rdma"]),
            ("rdma", &["nv-stx-fabric-transport?/x"]),
        ]);
        assert!(!check_fabric_feature_sets(&ws(vec![p.clone()]), &l).ok());
        // DENY: an unconditional edge, whatever the features say.
        let mut always = test_pkg("nv-stx-lb", meta(None), &["nv-stx-fabric-transport"]);
        always.features = feats(&[("default", &[])]);
        assert!(!check_fabric_feature_sets(&ws(vec![always]), &l).ok());
        // PRESERVE: the real lb and storage manifests pass, while their provider-fabric feature does enable the
        // provider (the detector is live on the real tables, so the pass is not vacuous).
        for (name, manifest) in [
            (
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
        ] {
            let real = service_from_manifest(name, manifest);
            assert!(real.features.contains_key("default") && real.features.contains_key("generic"));
            assert!(
                enables_fabric(&feature_closure(&real, "provider-fabric")),
                "{name}"
            );
            let f = check_fabric_feature_sets(&ws(vec![real]), &l);
            assert!(f.ok(), "{name}: {f:?}");
        }
    }

    #[test]
    fn ct_ws_37_kms_providers_custody_only() {
        let l = layers();
        let m = &l.kms_providers["nv-stx-cp-022-kms-adapters"].modules;
        assert!(
            kms_module_violations("use nv_stx_kms_core::custody::CustodyProvider;", m).is_empty()
        );
        assert!(!kms_module_violations("use nv_stx_kms_core::policy::Decision;", m).is_empty());
        assert!(!kms_module_violations("use nv_stx_kms_core::{custody, policy};", m).is_empty());
        let cp19 = ws(vec![test_pkg(
            "nv-stx-cp-019-tikv-metadata",
            meta(Some("static")),
            &["nv-stx-kms-core"],
        )]);
        assert!(!only_edges(&cp19, &l).ok());
        let cp22 = ws(vec![test_pkg(
            "nv-stx-cp-022-kms-adapters",
            meta(Some("static")),
            &["nv-stx-kms-core"],
        )]);
        assert!(only_edges(&cp22, &l).ok());
    }

    /// S5.4 slice 2 (WP-D4-04 task 0; nv-stx's SEAM-01 ruling, condition 1): the verifier's replicated journal copies
    /// the KMS consensus adapter's pattern (openraft over redb) into its own module and never links the KMS crates.
    /// DENY: an nv-stx-verifier edge to nv-stx-kms-core fails check-layers (INV-WS-19), directly and through another
    /// crate, and edges to CP-022 and nv-stx-kms-proto are outside its [artifacts] row. ALLOW: the real verifier
    /// manifest, openraft and redb included, passes the layer table, its [artifacts] row and every [[forbidden]] row.
    #[test]
    fn s54_the_verifier_journal_never_links_the_kms_crates() {
        let l = layers();
        let direct = ws(vec![test_pkg(
            "nv-stx-verifier",
            meta(None),
            &["nv-stx-kms-core"],
        )]);
        let f = check_forbidden(&direct, &l);
        assert!(
            f.has("INV-WS-19: nv-stx-verifier must never depend on nv-stx-kms-core"),
            "{f:?}"
        );
        assert!(!only_edges(&direct, &l).ok());
        let via = ws(vec![
            test_pkg("nv-stx-verifier", meta(None), &["nv-stx-identity"]),
            test_pkg("nv-stx-identity", meta(None), &["nv-stx-kms-core"]),
        ]);
        let f = check_forbidden(&via, &l);
        assert!(
            f.has(
                "INV-WS-19: nv-stx-verifier must never depend on nv-stx-kms-core (via nv-stx-identity)"
            ),
            "{f:?}"
        );
        for to in ["nv-stx-cp-022-kms-adapters", "nv-stx-kms-proto"] {
            let w = ws(vec![test_pkg("nv-stx-verifier", meta(None), &[to])]);
            let f = check(&w, &l);
            assert!(
                f.has(&format!(
                    "INV-WS-07: nv-stx-verifier -> {to} is not in its [artifacts] linkage list"
                )),
                "{to}: {f:?}"
            );
        }
        // ALLOW: the real manifest
        let real = service_from_manifest(
            "nv-stx-verifier",
            include_str!("../../../services/nv-stx-verifier/Cargo.toml"),
        );
        for dep in ["openraft", "redb"] {
            assert!(real.deps.iter().any(|d| d.name == dep), "{dep}");
        }
        let w = ws(vec![real]);
        let f = only_edges(&w, &l);
        assert!(f.ok(), "{f:?}");
        let f = check(&w, &l);
        assert!(
            !f.has("INV-WS-19") && !f.has("[artifacts] linkage list"),
            "{f:?}"
        );
    }

    #[test]
    fn core_only_closure_rejects_provider_and_kernel_object_feature() {
        let l = layers();
        let w = ws(vec![
            test_pkg(
                "nv-stx-agent",
                json!({}),
                &["nv-stx-metadata", "nv-stx-kernel/object"],
            ),
            test_pkg(
                "nv-stx-metadata",
                json!({}),
                &["nv-stx-cp-019-tikv-metadata"],
            ),
            test_pkg("nv-stx-cp-019-tikv-metadata", meta(Some("static")), &[]),
            test_pkg("nv-stx-kernel", json!({}), &[]),
        ]);
        let f = only_edges(&w, &l);
        assert!(f.has("INV-WS-09: nv-stx-agent must never depend on nv-stx-cp-019-tikv-metadata (via nv-stx-metadata)"), "{f:?}");
        assert!(f.has("kernel feature object"));
    }

    /// A temporary package directory with `files` written (path relative to it, text). The package is `pkg/` inside a
    /// directory of this run's own, so its parent (where a test puts an out-of-package target such as `elsewhere.rs`)
    /// is private to the run: never the shared temp root, where another lane's run on the same builder could write or
    /// delete the same name mid-test.
    fn pkg_dir(tag: &str, files: &[(&str, &str)]) -> PkgDir {
        let root = RunDir::new(&format!("nvstx-ct-ws-23-g-{tag}"));
        let path = root.0.join("pkg");
        for (rel, text) in files {
            let p = path.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
        }
        PkgDir { _root: root, path }
    }

    /// A directory this run created (`create_dir`, which fails on an existing path, so it is never another run's) and
    /// the only path it ever removes: on drop, its own stored path, never one derived from a parent.
    struct RunDir(PathBuf);

    /// The suffix counter of [`RunDir::new`] (one per process).
    static RUN_DIR_N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    impl RunDir {
        /// A fresh directory under the temp root. A leftover of an earlier process with the same pid (pid wrap on a
        /// long-lived builder /tmp) is never adopted or removed: the next suffix is tried, up to 64 times, then it fails.
        fn new(prefix: &str) -> RunDir {
            for _ in 0..64 {
                let n = RUN_DIR_N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let p = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
                match std::fs::create_dir(&p) {
                    Ok(()) => return RunDir(p),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("{}: {e}", p.display()),
                }
            }
            panic!(
                "no free {prefix}-{}-<n> under the temp root in 64 tries",
                std::process::id()
            )
        }

        fn create(p: PathBuf) -> RunDir {
            std::fs::create_dir(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            RunDir(p)
        }
    }

    impl Drop for RunDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A `pkg_dir` package: `pkg/` inside its own `RunDir`, removed with it.
    struct PkgDir {
        _root: RunDir,
        path: PathBuf,
    }

    impl std::ops::Deref for PkgDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.path
        }
    }

    impl PkgDir {
        /// The package path for a caller that keeps it past this value (stored in a `Pkg`): the run directory is then
        /// left in place (still private to the run, never the temp root), as these callers did before.
        fn keep(self) -> PathBuf {
            std::mem::ManuallyDrop::new(self).path.clone()
        }
    }

    impl AsRef<Path> for PkgDir {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    /// A leftover directory with the next suffix (an earlier process with the same pid) is skipped, neither adopted
    /// nor removed, and `new` still returns a fresh directory (review M1 of #1904).
    #[test]
    fn ct_ws_23_run_dir_skips_a_leftover_name() {
        let prefix = "nvstx-ct-ws-23-g-wrap";
        let next = RUN_DIR_N.load(std::sync::atomic::Ordering::Relaxed);
        // the leftovers are this test's own directories (create, never adopt), removed by their own drop
        let leftovers: Vec<RunDir> = (next..next + 4)
            .map(|n| {
                RunDir::create(
                    std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id())),
                )
            })
            .collect();
        let fresh = RunDir::new(prefix);
        assert!(fresh.0.is_dir());
        assert!(leftovers.iter().all(|l| l.0 != fresh.0 && l.0.is_dir()));
    }

    /// DENY: a `RunDir` never adopts an existing directory, the shared temp root included: creating one there panics
    /// before a `RunDir` exists, so nothing is owned and nothing is removed.
    #[test]
    #[should_panic(expected = "File exists")]
    fn ct_ws_23_run_dir_never_adopts_an_existing_directory() {
        // ManuallyDrop: even if creation ever succeeded, this RunDir must never drop and remove the temp root
        let _never_dropped = std::mem::ManuallyDrop::new(RunDir::create(std::env::temp_dir()));
    }

    /// What `check-layers` reports for `entry` of a package at `dir` (SEAM-01 0.43): the follow refusals plus the
    /// kernel-only scan of every reached file, as the source-level rule runs them.
    fn scan_with_includes(dir: &Path, entry: &str, product: bool) -> Vec<String> {
        let raw = std::fs::read_to_string(dir.join(entry)).unwrap();
        let (reached, mut errs) = follow_includes(dir, &dir.join(entry), &raw, product);
        for (_, t, _) in reached {
            errs.extend(kernel_only_constructor_violations("nv-stx-lb", &t));
        }
        errs
    }

    const MINT: &str = "fn f(a: A) { let c = RequestContext::mint(a); }\n";

    /// CT-WS-23 (SEAM-01 0.43, follow-up G): `include!` and `#[path]` hide nothing from the sealed-constructor scans.
    /// DENY: a `.txt` included by `include!` or `#[path]` (also via `cfg_attr`) that calls `RequestContext::mint`, a
    /// two-level chain, a computed include, an out-of-package include in product code, a missing target, a renamed
    /// include macro (plain and grouped) and a `#[path]` inside an inline module (#509 review F1, F2).
    #[test]
    fn ct_ws_23_include_and_path_targets_are_scanned() {
        let d = pkg_dir(
            "deny",
            &[
                ("src/lib.rs", "include!(\"hidden.txt\");\n"),
                ("src/hidden.txt", MINT),
                ("src/m.rs", "#[path = \"hidden.txt\"]\nmod m;\n"),
                (
                    "src/c.rs",
                    "#[cfg_attr(feature = \"x\", path = \"hidden.txt\")]\nmod m;\n",
                ),
                ("src/chain.rs", "include!(\"a.txt\");\n"),
                ("src/a.txt", "include!(\"b.txt\");\n"),
                ("src/b.txt", MINT),
                (
                    "src/computed.rs",
                    "include!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));\n",
                ),
                ("src/escaped.rs", "include!(\"hid\\x64en.txt\");\n"),
                (
                    "src/outside.rs",
                    "#[path = \"../../elsewhere.rs\"]\nmod m;\n",
                ),
                ("src/missing.rs", "include!(\"nope.txt\");\n"),
                // #509 review F1: a renamed include macro, plain and grouped (multi-line)
                (
                    "src/alias.rs",
                    "use std::include as nvinc;\nnvinc!(\"hidden.txt\");\n",
                ),
                (
                    "src/group.rs",
                    "use std::{\n    include as nvinc,\n    vec,\n};\nnvinc!(\"hidden.txt\");\n",
                ),
                // #509 review F2: rustc compiles src/inl/forge.txt; the decoy src/forge.txt is clean
                (
                    "src/inline.rs",
                    "mod inl {\n    #[path = \"forge.txt\"]\n    mod f;\n}\n",
                ),
                ("src/forge.txt", "fn clean() {}\n"),
                ("src/inl/forge.txt", MINT),
            ],
        );
        // the out-of-package target exists, so the refusal is the package rule, not a missing file
        let elsewhere = d.parent().unwrap().join("elsewhere.rs");
        std::fs::write(&elsewhere, "fn clean() {}\n").unwrap();
        for (entry, needle) in [
            ("src/lib.rs", "RequestContext::mint"),
            ("src/m.rs", "RequestContext::mint"),
            ("src/c.rs", "RequestContext::mint"),
            ("src/chain.rs", "RequestContext::mint"),
            ("src/computed.rs", "a computed include!"),
            ("src/escaped.rs", "a computed include!"),
            ("src/outside.rs", "reaches outside the package"),
            ("src/missing.rs", "names no readable file"),
            ("src/alias.rs", "a renamed include macro"),
            ("src/group.rs", "a renamed include macro"),
            ("src/inline.rs", "inside an inline module"),
        ] {
            let e = scan_with_includes(&d, entry, true);
            assert!(e.iter().any(|x| x.contains(needle)), "{entry}: {e:?}");
        }
        // `d`'s RunDir removes the package and `elsewhere.rs` with it on drop
    }

    /// The out-of-package target of CT-WS-23 is private to the run. Two lanes' runs share one builder and one temp
    /// root, and the target once sat at `<temp root>/elsewhere.rs`, where another run's cleanup deleted it mid-test
    /// (the refusal then read "names no readable file"). Deleting that shared name, as another run does, must leave
    /// this run's target and its "reaches outside the package" refusal untouched.
    #[test]
    fn ct_ws_23_out_of_package_target_is_private_to_the_run() {
        let d = pkg_dir(
            "private",
            &[(
                "src/outside.rs",
                "#[path = \"../../elsewhere.rs\"]\nmod m;\n",
            )],
        );
        let parent = d.parent().unwrap();
        assert_ne!(
            parent,
            std::env::temp_dir().as_path(),
            "the package's parent is the shared temp root"
        );
        let elsewhere = parent.join("elsewhere.rs");
        // never the shared name another lane's run writes and deletes (this test touches nothing outside its RunDir)
        assert_ne!(elsewhere, std::env::temp_dir().join("elsewhere.rs"));
        std::fs::write(&elsewhere, "fn clean() {}\n").unwrap();
        let e = scan_with_includes(&d, "src/outside.rs", true);
        assert!(
            e.iter().any(|x| x.contains("reaches outside the package")),
            "{e:?}"
        );
    }

    /// PRESERVE: a clean included file, an out-of-package `#[path]` from test code, `include_str!` of text naming the
    /// constructor (data, not code) and a site inside a comment or string all pass.
    #[test]
    fn ct_ws_23_clean_includes_pass() {
        let d = pkg_dir(
            "preserve",
            &[
                (
                    "src/lib.rs",
                    "include!(\"clean.txt\");\nconst T: &str = include_str!(\"data.txt\");\n// include!(\"data.txt\");\nconst S: &str = \"include!(\\\"data.txt\\\")\";\n",
                ),
                ("src/clean.txt", "fn ok() {}\n"),
                ("src/data.txt", MINT),
                (
                    "tests/t.rs",
                    "#[path = \"../../shared-preserve.rs\"]\nmod shared;\n",
                ),
                // near misses of #509 F1/F2: a file-level #[path] after an inline module, a cast of a local named
                // `include`, a rename of another item whose name starts with `include`
                (
                    "src/near.rs",
                    "mod inl {\n    fn x() {}\n}\n#[path = \"clean.txt\"]\nmod f;\nuse crate::include_helpers as h;\nfn g(include: u8) -> u32 {\n    include as u32\n}\n",
                ),
                // an inline-module #[path] in test code: refused since 0.53 (mint_scan reads dev code, MED-2 x5b)
                (
                    "tests/inl.rs",
                    "mod inl {\n    #[path = \"x.txt\"]\n    mod f;\n}\n",
                ),
            ],
        );
        let shared = d.parent().unwrap().join("shared-preserve.rs");
        std::fs::write(&shared, "fn helper() {}\n").unwrap();
        assert!(scan_with_includes(&d, "src/lib.rs", true).is_empty());
        assert!(scan_with_includes(&d, "tests/t.rs", false).is_empty());
        let near = scan_with_includes(&d, "src/near.rs", true);
        assert!(near.is_empty(), "{near:?}");
        // since 0.53 (/check-security MED-2 x5b on #614) the inline-module #[path] is refused in test code as in
        // product code, since mint_scan and the kernel-only scan read dev code too (was a PRESERVE case before 0.53)
        assert!(!scan_with_includes(&d, "tests/inl.rs", false).is_empty());
        assert!(!scan_with_includes(&d, "tests/inl.rs", true).is_empty());
        // the same out-of-package #[path] from product code is refused (the paired negative)
        assert!(!scan_with_includes(&d, "tests/t.rs", true).is_empty());
        let _ = std::fs::remove_file(&shared);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The single-kind SEAM-02 §3.2 rows whose "Issued by" cell names the kernel, as (code, cell), read from the seam
    /// document itself (the CT-WS-65 oracle; never the table it checks).
    fn seam02_kernel_rows() -> Vec<(u16, String)> {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
        let s32 = doc
            .split("\n### 3.2 ")
            .nth(1)
            .and_then(|s| s.split("\n### 3.3 ").next())
            .expect("SEAM-02 has a §3.2 section");
        let mut out = Vec::new();
        for line in s32.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            if cells.len() < 7 || cells[1].len() != 6 || !cells[1].starts_with("0x") {
                continue;
            }
            if cells[5].to_ascii_lowercase().contains("kernel") {
                let code = u16::from_str_radix(&cells[1][2..], 16).expect("hex code");
                out.push((code, cells[5].to_owned()));
            }
        }
        out
    }

    /// The kind codes of the kernel's `AGENT_PILOT_ISSUED` list in `ids_rs`, each `<X>Kind` resolved through the DM
    /// registry (S4.20 P1b-3b2).
    fn agent_pilot_issued(ids_rs: &str, l: &Layers) -> BTreeSet<u16> {
        let list = ids_rs
            .split_once("pub const AGENT_PILOT_ISSUED: &[u16] = &[")
            .and_then(|(_, rest)| rest.split_once("];"))
            .map(|(list, _)| list)
            .expect("ids.rs declares AGENT_PILOT_ISSUED");
        Regex::new(r"([A-Za-z]+Kind) as IdKind")
            .unwrap()
            .captures_iter(list)
            .map(|c| {
                let (code, active) = l.kinds.marker(&c[1]).expect("a DM registry kind marker");
                assert!(active, "{} is retired", &c[1]);
                code
            })
            .collect()
    }

    /// CT-WS-65 (SEAM-01 0.53; SEAM-02 0.29 §3.2): every `[mint.kernel-kinds]` row equals the kernel-issued
    /// single-kind §3.2 rows whose cell names its package or says "kernel-linked services"; storage's row is `"*"`; and
    /// every row's marker is a `pub enum <M> {}` of `crates/nv-stx-kernel/src/ids.rs`, and every such enum has a row.
    #[test]
    fn ct_ws_65_kernel_kinds_rows_match_seam_02() {
        let l = layers();
        let rows = l.kernel_kinds();
        let doc = seam02_kernel_rows();
        assert!(
            doc.len() >= 20,
            "the §3.2 parse found only {} rows (harness)",
            doc.len()
        );
        assert_eq!(rows.get("nv-stx-storage"), Some(&vec!["*".to_owned()]));
        let ids_rs = include_str!("../../../crates/nv-stx-kernel/src/ids.rs");
        let enums: BTreeSet<String> = Regex::new(r"(?m)^\s*pub enum ([A-Za-z]+) \{\}")
            .unwrap()
            .captures_iter(ids_rs)
            .map(|c| c[1].to_owned())
            .collect();
        assert!(enums.len() >= 4, "{enums:?} (harness)");
        let mut markers = BTreeSet::new();
        for (pkg, row) in &rows {
            let m = kernel_marker(pkg, row);
            assert!(
                enums.contains(&m),
                "{pkg}: marker {m} is not a pub enum of ids.rs"
            );
            markers.insert(m);
            if pkg == "nv-stx-storage" {
                continue;
            }
            let got: BTreeSet<u16> = row
                .iter()
                .map(|c| u16::try_from(parse_code(c).unwrap()).unwrap())
                .collect();
            let mut want: BTreeSet<u16> = doc
                .iter()
                .filter(|(_, cell)| {
                    cell.contains(pkg.as_str()) || cell.contains("kernel-linked services")
                })
                .map(|(c, _)| *c)
                .collect();
            // S4.20 P1b-3b2 (pilot; nv-stx's SEAM-01/02 YES of 19 November 2026): the agent's row also holds the kinds
            // of its kernel's AGENT_PILOT_ISSUED list (read from ids.rs, resolved through the DM registry), whose
            // §3.2 row is owed in the docs PR; that list is exactly GapRecordId 0x009B and (S4.20 P2-5, nv-stx's Q8b YES)
            // UsageCorrectionId 0x009C, and (S4.20 P3 prerequisite, XO ruling of 23 November 2026) InvoiceId 0x0095,
            // and (S4.20 P4a, XO ruling of 24 November 2026) CreditNoteId 0x0097 and PaymentRecordId 0x0098 for the
            // route lend, and (S4.20 P4b2, XO ruling 24 Nov (mint 0x0096/0x009A/0x009C route)) AdjustmentId 0x0096
            // and ReconciliationId 0x009A
            if pkg == "nv-stx-agent" {
                let pilot = agent_pilot_issued(ids_rs, &l);
                assert_eq!(
                    pilot,
                    BTreeSet::from([0x009B, 0x009C, 0x0095, 0x0097, 0x0098, 0x0096, 0x009A]),
                    "AGENT_PILOT_ISSUED"
                );
                want.extend(pilot);
            }
            assert_eq!(got, want, "{pkg}: [mint.kernel-kinds] vs SEAM-02 §3.2");
        }
        assert_eq!(markers, enums, "every ids.rs marker has a row and back");
        // guard against a vacuous parse: the lb row holds the scoped capability and not the storage kernel's CommitId
        assert!(rows["nv-stx-lb"].iter().any(|c| c == "0x00D6"));
        assert!(!rows["nv-stx-lb"].iter().any(|c| c == "0x0006"));
        // X7 (SEAM-02 0.28): a PUT's generation is the lb's, never the agent's or the kms's
        assert!(rows["nv-stx-lb"].iter().any(|c| c == "0x0004"));
        assert!(!rows["nv-stx-agent"].iter().any(|c| c == "0x0004"));
        assert!(!rows["nv-stx-kms"].iter().any(|c| c == "0x0004"));
    }

    /// CT-WS-65 (SEAM-01 0.53): the DM registry replaces the retired `[mint.kind-codes]` excerpt; each of its 32 names
    /// resolves to the same code, the excerpt cannot come back, and a missing or broken registry fails closed.
    #[test]
    fn ct_ws_65_registry_replaces_kind_codes() {
        let l = layers();
        let retired: &[(&str, u16)] = &[
            ("TenantId", 0x0001),
            ("NamespaceId", 0x0002),
            ("BucketId", 0x0003),
            ("InternalGenerationId", 0x0004),
            ("UploadId", 0x0005),
            ("CommitId", 0x0006),
            ("NodeId", 0x0010),
            ("RequestId", 0x0016),
            ("OperationId", 0x0017),
            ("CredentialId", 0x0018),
            ("AdmissionId", 0x0019),
            ("ConsoleBindingId", 0x001A),
            ("EnrollmentClaimId", 0x001B),
            ("DevSessionId", 0x001D),
            ("DebugGrantId", 0x001E),
            ("InstanceId", 0x002B),
            ("ConsoleId", 0x00C0),
            ("DeviceAuthorizationId", 0x00C1),
            ("DeploymentJobId", 0x00C2),
            ("DeviceGroupId", 0x00C3),
            ("PackageSourceId", 0x00C4),
            ("ChannelSessionId", 0x00C5),
            ("TransferAuthorizationId", 0x00C6),
            ("ChallengeId", 0x00E0),
            ("EvidenceId", 0x00E1),
            ("ReferenceSetId", 0x00E2),
            ("AdmissionPolicyId", 0x00E3),
            ("IssuedCertId", 0x00E4),
            ("VerifierMemberId", 0x00E5),
            ("RevocationId", 0x00E6),
            ("TrustBundleId", 0x00E7),
            ("EnrollmentGrantId", 0x00E8),
        ];
        assert_eq!(retired.len(), 32);
        for (n, c) in retired {
            // DebugGrantId 0x001E was retired by operator ruling q78 (it keeps its code and emits no type)
            let active = *n != "DebugGrantId";
            assert_eq!(l.kinds.alias(n), Some((*c, active)), "{n}");
            let m = format!("{}Kind", n.strip_suffix("Id").unwrap());
            assert_eq!(l.kinds.marker(&m), Some((*c, active)), "{m}");
        }
        // the registry knows the kind the excerpt lacked, and a retired kind resolves as retired
        assert_eq!(l.kinds.alias("ScopedCapabilityId"), Some((0x00D6, true)));
        assert_eq!(l.kinds.alias("UpgradeId"), Some((0x001C, false)));
        assert_eq!(l.kinds.alias("DebugGrantId"), Some((0x001E, false)));
        let text = include_str!("../../../schemas/workspace/layers.toml");
        assert!(!l.mint.contains_key("kind-codes"));
        assert!(
            !Regex::new(r"(?m)^\[mint\.kind-codes\]")
                .unwrap()
                .is_match(text)
        );
        let f = check_kernel_kinds_table(&l);
        assert!(f.ok(), "{f:?}");
        // DENY: the excerpt coming back, a row for a package that links no kernel, a range or unknown code
        let mut back = layers();
        back.mint.insert(
            "kind-codes".to_owned(),
            toml::Value::Table(toml::Table::new()),
        );
        assert!(check_kernel_kinds_table(&back).has("[mint.kind-codes] was retired"));
        let row = "\"nv-stx-kms\"     = [\"0x0016\"]";
        assert!(
            text.contains(row),
            "the kms kernel row moved; update this test"
        );
        for (bad, needle) in [
            (
                "\"nv-stx-console\" = [\"0x0016\"]",
                "not a kernel-linked [artifacts] package",
            ),
            (
                "\"nv-stx-kms\" = [\"0x0060-0x0064\"]",
                "is not one active DM registry kind code",
            ),
            (
                "\"nv-stx-kms\" = [\"0x7FFF\"]",
                "is not one active DM registry kind code",
            ),
            ("\"nv-stx-kms\" = [\"*\", \"0x0016\"]", "stands alone"),
        ] {
            let mut t = Layers::parse(&text.replace(row, bad)).unwrap();
            t.kinds = l.kinds.clone();
            assert!(check_kernel_kinds_table(&t).has(needle), "{bad}");
        }
        // fail closed: no registry loaded, an unparsable or invalid registry, and a root without one
        let bare = Layers::parse(text).unwrap();
        assert!(check_kernel_kinds_table(&bare).has("is not loaded"));
        assert!(KindNames::from_registry_json("{").is_err());
        let reg = include_str!("../../../schemas/records/dm/id-kinds.v1.json");
        assert!(
            reg.contains("\"code\": \"0x0002\""),
            "registry layout moved (harness)"
        );
        assert!(
            KindNames::from_registry_json(&reg.replacen(
                "\"code\": \"0x0002\"",
                "\"code\": \"0x0001\"",
                1
            ))
            .is_err()
        );
        let d = pkg_dir("ct65-root", &[("schemas/workspace/layers.toml", text)]);
        assert!(Layers::load(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// CT-WS-65 (SEAM-01 0.53 §3.5, plan §5): the `nv-stx-kernel::ids::mint` call sites, both halves. The lb draws
    /// 0x00D6 and 0x0016 and is refused 0x0006 (the scan half; the `E0277` doctest is the type half); every package
    /// names only its own marker and its row's kinds; inferred, imported, renamed, generic and metavariable forms are
    /// refused; text in comments and strings is not a site.
    #[test]
    fn ct_ws_65_kernel_mint_call_sites() {
        let l = layers();
        let v = |pkg: &str, src: &str| kernel_mint_violations(pkg, src, &l);
        let pass = |pkg: &str, src: &str| {
            let e = v(pkg, src);
            assert!(e.is_empty(), "{pkg}: {src}: {e:?}");
        };
        let deny = |pkg: &str, src: &str, needle: &str| {
            let e = v(pkg, src);
            assert_eq!(e.len(), 1, "{pkg}: {src}: {e:?}");
            assert!(e[0].contains(needle), "{pkg}: {src}: {e:?}");
        };
        // the lb: PRESERVE its two kinds (plain, fully qualified, a turbofished function value)
        pass(
            "nv-stx-lb",
            "let s = ids::mint::<Lb, ScopedCapabilityKind>(&mut e)?;",
        );
        pass(
            "nv-stx-lb",
            "let r = nv_stx_kernel::ids::mint::<Lb, RequestKind>(&mut e)?;",
        );
        pass(
            "nv-stx-lb",
            "let r = ::nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Lb, nv_stx_types::id::ScopedCapabilityKind>(&mut e)?;",
        );
        pass("nv-stx-lb", "let f = ids::mint::<Lb, RequestKind>;");
        // rustfmt's broken turbofish ends with a trailing comma, which is no third argument (/check-your-work on #614)
        pass(
            "nv-stx-lb",
            "let g = nv_stx_kernel::ids::mint::<\n    nv_stx_kernel::ids::Lb,\n    nv_stx_types::id::InternalGenerationKind,\n>(e)?;",
        );
        pass("nv-stx-lb", "use nv_stx_kernel::ids::{self, Lb};");
        // a qualified path through the marker is not a rename of it
        pass(
            "nv-stx-lb",
            "let p = <Lb as nv_stx_kernel::ids::Issuer>::PACKAGE;",
        );
        pass(
            "nv-stx-lb",
            "// ids::mint::<Lb, CommitKind>(e)\nlet s = \"ids::mint(e)\";",
        );
        // the lb: DENY
        deny(
            "nv-stx-lb",
            "let c = ids::mint::<Lb, CommitKind>(&mut e)?;",
            "outside its [mint.kernel-kinds]",
        );
        deny(
            "nv-stx-lb",
            "let c = ids::mint::<Storage, CommitKind>(&mut e)?;",
            "its marker is Lb",
        );
        // the trailing comma opens nothing: the kind is still judged, and a lone issuer is still one argument
        deny(
            "nv-stx-lb",
            "let c = ids::mint::<\n    Lb,\n    CommitKind,\n>(&mut e)?;",
            "outside its [mint.kernel-kinds]",
        );
        deny(
            "nv-stx-lb",
            "let c = ids::mint::<Lb,>(&mut e)?;",
            "without exactly an issuer and a kind",
        );
        deny(
            "nv-stx-lb",
            "let s: ScopedCapabilityId = ids::mint(&mut e)?;",
            "without `::<Lb, Kind>`",
        );
        deny("nv-stx-lb", "let f = ids::mint;", "without `::<Lb, Kind>`");
        deny(
            "nv-stx-lb",
            "use nv_stx_kernel::ids::mint as m;",
            "imports nv-stx-kernel::ids::mint",
        );
        deny(
            "nv-stx-lb",
            "use nv_stx_kernel::ids::{Lb, mint};",
            "imports nv-stx-kernel::ids::mint",
        );
        deny("nv-stx-lb", "use nv_stx_kernel::ids::*;", "glob-imports");
        deny(
            "nv-stx-lb",
            "use nv_stx_kernel::ids::Lb as L;",
            "renames the issuer marker Lb",
        );
        deny(
            "nv-stx-lb",
            "type L = nv_stx_kernel::ids::Lb;",
            "renames the issuer marker Lb",
        );
        deny(
            "nv-stx-lb",
            "use nv_stx_kernel::ids as k;",
            "renames nv-stx-kernel::ids",
        );
        deny(
            "nv-stx-lb",
            "use nv_stx_kernel::ids::{self as k};",
            "renames nv-stx-kernel::ids",
        );
        // 0.62, /check-gaps on 13291be7: past an inner group
        deny(
            "nv-stx-lb",
            "use nv_stx_kernel::ids::{{}, self as k};",
            "renames nv-stx-kernel::ids",
        );
        deny(
            "nv-stx-lb",
            "let s = ids::mint::<Lb, _>(&mut e)?;",
            "not a concrete DM registry kind marker",
        );
        deny(
            "nv-stx-lb",
            "let s = ids::mint::<_, ScopedCapabilityKind>(&mut e)?;",
            "an inferred issuer",
        );
        deny(
            "nv-stx-lb",
            "fn d<I: Issuer, K: IssuedBy<I>>(e: &mut E) -> R<K> { ids::mint::<I, K>(e) }",
            "its marker is Lb",
        );
        deny(
            "nv-stx-lb",
            "fn d<K: IssuedBy<Lb>>(e: &mut E) -> R<K> { ids::mint::<Lb, K>(e) }",
            "not a DM registry kind marker",
        );
        deny(
            "nv-stx-lb",
            "macro_rules! m { ($i:ty, $k:ty) => { ids::mint::<$i, $k>(e) } }",
            "macro metavariable as the issuer",
        );
        deny(
            "nv-stx-lb",
            "macro_rules! m { ($f:ident) => { ids::$f::<Lb, RequestKind>(e) } }",
            "macro token",
        );
        deny(
            "nv-stx-lb",
            "let s = ids::mint::<Lb, NotAKind>(&mut e)?;",
            "not a DM registry kind marker",
        );
        deny(
            "nv-stx-lb",
            "let s = ids::mint::<Lb, UpgradeKind>(&mut e)?;",
            "a retired DM registry kind",
        );
        // storage: every kind, generics included; never another marker
        pass(
            "nv-stx-storage",
            "let c = ids::mint::<Storage, CommitKind>(&mut e)?;",
        );
        pass(
            "nv-stx-storage",
            "let s = ids::mint::<Storage, SegmentKind>(&mut e)?;",
        );
        pass(
            "nv-stx-storage",
            "fn d<K: IssuedBy<Storage>>(e: &mut E) -> R<K> { ids::mint::<Storage, K>(e) }",
        );
        deny(
            "nv-stx-storage",
            "let s = ids::mint::<Lb, ScopedCapabilityKind>(&mut e)?;",
            "its marker is Storage",
        );
        // the agent and kms: RequestId only, under their own marker
        pass(
            "nv-stx-agent",
            "let r = ids::mint::<Agent, RequestKind>(&mut e)?;",
        );
        deny(
            "nv-stx-agent",
            "let s = ids::mint::<Agent, ScopedCapabilityKind>(&mut e)?;",
            "outside its [mint.kernel-kinds]",
        );
        // S4.20 P1b-3b2 (nv-stx's SEAM-01 YES): the agent draws the GapRecordIds it lends to a tick and (S4.20 P2-5,
        // nv-stx's Q8b YES) the UsageCorrectionIds, (S4.20 P4b2, XO ruling 24 Nov (mint 0x0096/0x009A/0x009C route))
        // the AdjustmentIds and ReconciliationIds it lends to a route, and no other BIL kind: ReconciliationKind moves
        // from the deny list to the pass list, and BillingExportKind (0x0099) and PlanAssignmentKind (0x0094) take its
        // place as the refused BIL kinds
        for lent in [
            "GapRecordKind",
            "UsageCorrectionKind",
            "AdjustmentKind",
            "ReconciliationKind",
        ] {
            pass(
                "nv-stx-agent",
                &format!("let g = ids::mint::<Agent, {lent}>(&mut e)?;"),
            );
        }
        for other in [
            "BillingAccountKind",
            "BillingExportKind",
            "PlanAssignmentKind",
            "EntitlementKind",
            "BillingContactKind",
        ] {
            deny(
                "nv-stx-agent",
                &format!("let g = ids::mint::<Agent, {other}>(&mut e)?;"),
                "outside its [mint.kernel-kinds]",
            );
        }
        deny(
            "nv-stx-agent",
            "let r = ids::mint::<Lb, RequestKind>(&mut e)?;",
            "its marker is Agent",
        );
        pass(
            "nv-stx-kms",
            "let r = ids::mint::<Kms, RequestKind>(&mut e)?;",
        );
        deny(
            "nv-stx-kms",
            "let c = ids::mint::<Kms, CommitKind>(&mut e)?;",
            "outside its [mint.kernel-kinds]",
        );
        // a package with no row: every site; and the agent's helper binary is such a package
        for pkg in ["nv-stx-console", "nv-stx-object-io", "nv-stx-helper"] {
            deny(
                pkg,
                "let r = ids::mint::<Agent, RequestKind>(&mut e)?;",
                "has no [mint.kernel-kinds] row",
            );
        }
        assert_eq!(
            scanned_as("nv-stx-agent", "src/bin/nv-stx-helper.rs"),
            "nv-stx-helper"
        );
        assert_eq!(scanned_as("nv-stx-agent", "src/main.rs"), "nv-stx-agent");
        // the owners are not read here (the kernel's funnel is its own rule)
        assert!(v("nv-stx-kernel", "ids::mint::<Lb, CommitKind>(e)").is_empty());
        assert!(v("nv-stx-types", "ids::mint(e)").is_empty());
    }

    /// CT-WS-65 G1-G8 (SEAM-01 0.53, plan §5): `TypedId::generate` is reached only through the two allowed spellings,
    /// for a kind in the package's `[mint.kinds]` row. DENY: every other route, for the lb (no row) and for the
    /// console even where the kind is in its row (G8), and a rename in the verifier (G3). PRESERVE: the console's two
    /// spellings, other types' `generate`, and the existing verifier and console call sites.
    #[test]
    fn ct_ws_65_generate_routes_g1_g8() {
        let l = layers();
        let v = |pkg: &str, src: &str| mint_call_violations(pkg, src, &l);
        // DENY (G1, G2, G7): the lb has no [mint.kinds] row
        for src in [
            "let c = CommitId::generate(&mut e)?;",
            "let c = TypedId::<CommitKind>::generate(&mut e)?;",
            "let c = <CommitId>::generate(&mut e)?;",
            "let c = <TypedId<CommitKind>>::generate(&mut e)?;",
            "let c = <CommitId as Gen>::generate(&mut e)?;",
        ] {
            assert_eq!(
                v("nv-stx-lb", src).len(),
                1,
                "{src}: {:?}",
                v("nv-stx-lb", src)
            );
        }
        // DENY (G8): the same route shapes for the lb (CommitId) and for the console with a kind in its row
        for (pkg, alias, marker) in [
            ("nv-stx-lb", "CommitId", "CommitKind"),
            ("nv-stx-console", "RequestId", "RequestKind"),
        ] {
            for src in [
                format!("let c: {alias} = TypedId::generate(&mut e)?;"),
                "let c = TypedId::<_>::generate(&mut e)?;".to_owned(),
                "fn f<K: IdKind>(e: &mut E) -> TypedId<K> { TypedId::<K>::generate(e).unwrap() }"
                    .to_owned(),
                "let f = TypedId::generate;".to_owned(),
                format!("let f = {alias}::generate;"),
                format!("let f = TypedId::<{marker}>::generate;"),
                format!(
                    "trait Mine {{ fn n(e: &mut E) -> Self; }}\nimpl Mine for {alias} {{ fn n(e: &mut E) -> Self {{ Self::generate(e).unwrap() }} }}"
                ),
                "impl<K: IdKind> Mine for nv_stx_types::id::TypedId<K> { fn n(e: &mut E) -> Self { Self::generate(e).unwrap() } }"
                    .to_owned(),
                format!(
                    "use nv_stx_types::id::TypedId as T;\nlet r = T::<{marker}>::generate(&mut e);"
                ),
                format!("type T = TypedId<{marker}>;\nlet r = T::generate(&mut e);"),
                format!("use nv_stx_types::id::{alias} as Mine;\nlet r = Mine::generate(&mut e);"),
                "let c = CommitId::r#generate(&mut e);".to_owned(),
                format!("let c = <{alias}>::generate(&mut e);"),
                "macro_rules! g { ($t:ty) => { <$t>::generate(e) } }".to_owned(),
                "macro_rules! g { ($t:ident) => { $t::generate(e) } }".to_owned(),
                format!("macro_rules! g {{ ($f:ident) => {{ {alias}::$f(e) }} }}"),
                format!("let x = generate::<{alias}>(&mut e);"),
                "let x = FooId::generate(&mut e);".to_owned(),
                "let x = UpgradeId::generate(&mut e);".to_owned(),
            ] {
                let e = v(pkg, &src);
                assert!(!e.is_empty(), "{pkg}: {src}");
            }
        }
        // the inferred route's message names the shape (G8)
        assert!(
            v(
                "nv-stx-console",
                "let r: RequestId = TypedId::generate(&mut e)?;"
            )[0]
            .contains("an inferred TypedId::generate")
        );
        // DENY (G3): a rename of another kind to a granted name
        let g3 = v(
            "nv-stx-verifier",
            "use nv_stx_types::id::CommitId as AdmissionId;\nlet a = AdmissionId::generate(&mut e);",
        );
        assert!(
            g3.iter().any(|x| x.contains("a rename of CommitId")),
            "{g3:?}"
        );
        // PRESERVE: the console's two allowed spellings, plain and path-qualified
        for src in [
            "let r = RequestId::generate(&mut e)?;",
            "let r = TypedId::<RequestKind>::generate(&mut e)?;",
            "let r = nv_stx_types::id::RequestId::generate(&mut e)?;",
            "let r = nv_stx_types::id::TypedId::<nv_stx_types::id::RequestKind>::generate(&mut e)?;",
            "let r = RequestId :: generate (&mut e)?;",
        ] {
            let e = v("nv-stx-console", src);
            assert!(e.is_empty(), "{src}: {e:?}");
        }
        // PRESERVE: other types' generate, a type position, and non-code mentions, in a package with no row
        for src in [
            "let s = CapKeyShare::generate()?;",
            "let k = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)?;",
            "let b = store.generate(MK_KEY_NAME)?;",
            "impl KeyStore for FileKeyStore { fn generate(&self, n: &str) -> R { Self::generate_inner(n) } }",
            "impl KeyStore for FileKeyStore { fn g(&self) -> R { Self::generate(self) } }",
            "let r: TypedId<RequestKind> = x; let c: Option<CommitId> = None;",
            "type MaybeCommit = Option<CommitId>;",
            "// CommitId::generate(&mut e)\nlet s = \"TypedId::generate\";",
        ] {
            let e = v("nv-stx-lb", src);
            assert!(e.is_empty(), "{src}: {e:?}");
        }
    }

    /// One package of a [`pkg_dir`] tree: `name` with its directory under `root`.
    /// A package rooted in a scratch tree. It declares each feature `[mint.dev-only]` seals on it, as its real manifest
    /// does (since 0.58 the agent's `bed-probe-root`), so a scan fixture never trips the seal table's "does not declare"
    /// check; that check's own DENY builds its package with `test_pkg`.
    fn tree_pkg(root: &Path, name: &str, sub: &str) -> Pkg {
        let mut p = test_pkg(name, json!({}), &[]);
        p.dir = root.join(sub);
        for sealed in layers().dev_only_grants().keys() {
            if let Some((owner, feat)) = sealed.split_once('/')
                && owner == name
            {
                p.features.entry(feat.to_owned()).or_default();
            }
        }
        p
    }

    /// The mint findings (INV-WS-40) of a `check()` run.
    fn mint_findings(f: &Findings) -> Vec<String> {
        f.errors
            .iter()
            .filter(|e| e.starts_with("INV-WS-40"))
            .cloned()
            .collect()
    }

    /// CT-WS-65, the XO's two-sided G7 test (SEAM-01 0.53, plan §5): `check()` over one tree reads `TypedId::generate`
    /// in every package, listed or not. DENY: lb `src/main.rs` calling `CommitId::generate`, nv-stx-object-io
    /// `tests/t.rs` calling it, lb `src/infer.rs` calling inferred `TypedId::generate` (G8), and the agent package's
    /// helper binary calling `NodeId::generate`. PRESERVE: the agent's `NodeId::generate`, the console's
    /// `RequestId::generate` and storage's `ids::mint::<Storage, CommitKind>`. Exactly the four DENY findings, each
    /// naming its package and file, so neither a vacuous green nor a refuse-all red passes.
    #[test]
    fn ct_ws_65_generate_scanned_in_every_package() {
        let call = |s: &str| format!("fn main() {{ let mut e = E; {s} }}\n");
        let root = pkg_dir(
            "ct65-g7",
            &[
                (
                    "lb/src/main.rs",
                    &call("let c = CommitId::generate(&mut e);"),
                ),
                (
                    "lb/src/infer.rs",
                    "fn f(e: &mut E) -> Result<(), D> { let c: CommitId = TypedId::generate(e)?; Ok(()) }\n",
                ),
                ("object-io/src/lib.rs", "pub fn engine() {}\n"),
                (
                    "object-io/tests/t.rs",
                    &call("let c = CommitId::generate(&mut e);"),
                ),
                (
                    "agent/src/main.rs",
                    &call("let n = NodeId::generate(&mut e);"),
                ),
                (
                    "agent/src/bin/nv-stx-helper.rs",
                    &call("let n = NodeId::generate(&mut e);"),
                ),
                (
                    "console/src/main.rs",
                    &call("let r = RequestId::generate(&mut e);"),
                ),
                (
                    "storage/src/main.rs",
                    &call(
                        "let c = nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, CommitKind>(&mut e);",
                    ),
                ),
            ],
        );
        let w = ws(vec![
            tree_pkg(&root, "nv-stx-lb", "lb"),
            tree_pkg(&root, "nv-stx-object-io", "object-io"),
            tree_pkg(&root, "nv-stx-agent", "agent"),
            tree_pkg(&root, "nv-stx-console", "console"),
            tree_pkg(&root, "nv-stx-storage", "storage"),
        ]);
        let got = mint_findings(&check(&w, &layers()));
        let _ = std::fs::remove_dir_all(&root);
        let want = [
            ("nv-stx-lb: src/main.rs:", "CommitId"),
            ("nv-stx-lb: src/infer.rs:", "an inferred TypedId::generate"),
            ("nv-stx-object-io: tests/t.rs:", "CommitId"),
            ("nv-stx-helper: src/bin/nv-stx-helper.rs:", "NodeId"),
        ];
        assert_eq!(got.len(), want.len(), "{got:#?}");
        for (at, what) in want {
            assert!(
                got.iter().any(|e| e.contains(at) && e.contains(what)),
                "no finding {at} … {what}: {got:#?}"
            );
        }
    }

    /// CT-WS-65 (SEAM-01 0.53, G5): an `include!` or `#[path]` target of any extension is read by the new scans under
    /// its includer's package. DENY: a `.txt` drawing 0x0006 through `ids::mint::<Lb, CommitKind>` and a `.txt`
    /// calling `CommitId::generate`, both reached from lb `src/main.rs`; nothing else.
    #[test]
    fn ct_ws_65_include_targets_are_scanned() {
        let root = pkg_dir(
            "ct65-inc",
            &[
                (
                    "lb/src/main.rs",
                    "include!(\"hidden.txt\");\n#[path = \"p.txt\"]\nmod p;\nfn main() {}\n",
                ),
                (
                    "lb/src/hidden.txt",
                    "fn f(e: &mut E) { let c = ids::mint::<Lb, CommitKind>(e); }\n",
                ),
                (
                    "lb/src/p.txt",
                    "fn g(e: &mut E) { let c = CommitId::generate(e); }\n",
                ),
            ],
        );
        let w = ws(vec![tree_pkg(&root, "nv-stx-lb", "lb")]);
        let got = mint_findings(&check(&w, &layers()));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(got.len(), 2, "{got:#?}");
        assert!(
            got.iter()
                .any(|e| e.contains("hidden.txt (included from src/main.rs)")
                    && e.contains("CommitKind")),
            "{got:#?}"
        );
        assert!(
            got.iter()
                .any(|e| e.contains("p.txt (included from src/main.rs)") && e.contains("CommitId")),
            "{got:#?}"
        );
    }

    /// CT-WS-65 (SEAM-01 0.53): the kernel's own funnel. PRESERVE: `TypedId::generate` in `src/ids.rs`, `ids::mint`
    /// with `Storage`, and anything in `#[cfg(test)]` code or a test-only file. DENY: a public function drawing an lb
    /// kind, a generic `TypedId::generate` outside `src/ids.rs` (mutant M7's shape) and a generic-issuer wrapper.
    #[test]
    fn ct_ws_65_the_kernel_funnels_its_draws() {
        let root = pkg_dir(
            "ct65-kernel",
            &[
                (
                    "kernel/src/lib.rs",
                    "pub mod ids;\npub mod authority;\npub mod any;\npub mod wrap;\npub mod publish;\n#[cfg(test)]\nmod harness;\n",
                ),
                (
                    "kernel/src/ids.rs",
                    "pub fn mint<I: Issuer, K: IssuedBy<I>>(e: &mut impl IdEntropy) -> R<K> { TypedId::generate(e) }\n\
                     #[cfg(test)]\nmod tests { fn t() { let _ = mint::<Lb, RequestKind>(&mut C); } }\n",
                ),
                (
                    "kernel/src/authority.rs",
                    "pub fn f(e: &mut E) -> ScopedCapabilityId { crate::ids::mint::<Lb, ScopedCapabilityKind>(e).unwrap() }\n\
                     #[cfg(test)]\nmod t { fn g() { let _ = crate::ids::mint::<Lb, RequestKind>(&mut C); let _ = TypedId::<RequestKind>::generate(&mut C); } }\n",
                ),
                (
                    "kernel/src/any.rs",
                    "pub fn any<K: IdKind>(e: &mut E) -> TypedId<K> { TypedId::generate(e).unwrap() }\n",
                ),
                (
                    "kernel/src/wrap.rs",
                    "pub fn draw<I: Issuer, K: IssuedBy<I>>(e: &mut E) -> TypedId<K> { crate::ids::mint::<I, K>(e).unwrap() }\n",
                ),
                (
                    "kernel/src/publish.rs",
                    "#[cfg(feature = \"object\")]\npub fn c(e: &mut E) -> CommitId { crate::ids::mint::<crate::ids::Storage, CommitKind>(e).unwrap() }\n",
                ),
                (
                    "kernel/src/harness.rs",
                    "pub fn h() { let _ = TypedId::<RequestKind>::generate(&mut C); }\n",
                ),
            ],
        );
        // the real kernel declares its sealed `test-doubles` feature ([mint.dev-only] checks it does)
        let mut kernel = tree_pkg(&root, "nv-stx-kernel", "kernel");
        kernel
            .features
            .insert("test-doubles".to_owned(), Vec::new());
        let w = ws(vec![kernel]);
        let got = mint_findings(&check(&w, &layers()));
        let _ = std::fs::remove_dir_all(&root);
        let want = [
            ("src/authority.rs:", "its marker is Storage"),
            ("src/any.rs:", "outside src/ids.rs"),
            ("src/wrap.rs:", "its marker is Storage"),
            // P9 9b-2 (#1769 M1): a generic kind outside the bootstrap funnel could carry the first tenant's pair
            ("src/wrap.rs:", "without a concrete kind marker"),
        ];
        assert_eq!(got.len(), want.len(), "{got:#?}");
        for (at, what) in want {
            assert!(
                got.iter().any(|e| e.contains(at) && e.contains(what)),
                "no finding {at} … {what}: {got:#?}"
            );
        }
    }

    /// The macros of the real tree that paste path segments (nv-stx-metadata `outbox.rs`, nv-stx-format `desc.rs`,
    /// nv-stx-transport `class.rs`, abridged) and ordinary macros that paste none: the PRESERVE half of MED-1.
    const PASTE_PRESERVE: &[&str] = &[
        "macro_rules! event_classes { ($($v:ident = $s:literal),+ $(,)?) => { pub enum EventClass { $($v),+ }\n\
         impl EventClass { pub const ALL: &'static [EventClass] = &[$(EventClass::$v),+];\n\
         pub fn parse(s: &str) -> Option<Self> { match s { $($s => Some(EventClass::$v),)+ _ => None } } } }; }",
        "macro_rules! code_enum { ($name:ident { $($var:ident = $code:literal),+ $(,)? }) => { pub enum $name { $($var),+ }\n\
         impl $name { pub fn code(self) -> u16 { match self { $(Self::$var => $code),+ } }\n\
         pub fn from_code(c: u16) -> Option<Self> { match c { $($code => Some(Self::$var),)+ _ => None } } } }; }",
        "macro_rules! class { ($t:ty, $tag:ident) => { impl sealed::Sealed for $t {}\n\
         impl BufferClass for $t { const TAG: BufferClassTag = BufferClassTag::$tag; } }; }\nclass!(Raw, Raw);",
        "macro_rules! d { ($t:ident) => { $t::default() } }\nlet x = d!(Config);",
        "macro_rules! t { ($($f:ident),*) => { $crate::fields::Table::of(&[$(stringify!($f)),*]) } }",
        "macro_rules! p { ($($seg:ident)::+) => { 0 } }",
        "macro_rules! n { ($e:expr) => { NodeId::generate($e) } }\nlet n = n!(&mut e);",
        "macro_rules! r { ($e:expr) => { ids::mint::<Agent, RequestKind>($e) } }\nlet r = r!(&mut e);",
        "assert!(matches!(store.generate(\"svc\"), Err(KeyStoreError::Exists)));",
        "std::assert!(store.generate(\"a\").is_ok()); debug_assert_eq!(k.mint(), 1);",
        "let v = vec![CapKeyShare::generate().unwrap(), CapKeyShare::generate().unwrap()];",
        "if !(a && b) { return !(c); } let y = x.mint_request_context(); let generate_all = 1;",
    ];

    /// CT-WS-65, /check-security MED-1 (SEAM-01 0.53): a macro that pastes path segments can spell `TypedId::generate`
    /// or `nv-stx-kernel::ids::mint` out of the scans' sight. DENY, in nv-stx-agent (MED-1's probe package): P1
    /// `$m::mint`, P2 `$a::$b` and its invocation `p2!(CommitId, generate, e)`, P3 `$($p)::*` and its invocation
    /// `p3!(nv_stx_kernel ids mint; e)`, each side alone, and the variants (`$s generate`, a `tt` reorder, a turbofish
    /// or `<…>` qualifier, `Self::$f`, an impl for `$t`, an unbalanced `>`, a shadowed std macro). PRESERVE: the real
    /// tree's pasting macros and ordinary macros (`PASTE_PRESERVE`), each with no finding at all.
    #[test]
    fn ct_ws_65_token_pasted_paths_are_refused() {
        let l = layers();
        let all = |pkg: &str, src: &str| {
            let mut v = mint_scan(pkg, "src/lib.rs", src, false, &l);
            v.extend(kernel_only_constructor_violations(pkg, src));
            v
        };
        let deny = |src: &str, needle: &str| {
            let e = all("nv-stx-agent", src);
            assert!(
                e.iter().any(|x| x.contains(needle)),
                "no `{needle}` for {src}: {e:#?}"
            );
        };
        // P1, P2, P3 (definition and invocation together, as probed)
        deny(
            "macro_rules! p1 { ($m:ident, $e:expr) => { $m::mint::<nv_stx_kernel::ids::Lb, ScopedCapabilityKind>($e) } }\n\
             let s = p1!(ids, &mut e);",
            "names `::mint` after a macro metavariable",
        );
        let p2_def = "macro_rules! p2 { ($a:ident, $b:ident, $e:expr) => { $a::$b($e) } }";
        let p2_inv = "let c = p2!(CommitId, generate, &mut E);";
        let p3_def = "macro_rules! p3 { ($($p:ident)*; $e:expr) => { \
                      $($p)::*::<nv_stx_kernel::ids::Lb, ScopedCapabilityKind>($e) } }";
        let p3_inv = "let s = p3!(nv_stx_kernel ids mint; &mut e);";
        for (src, needle) in [
            (p2_def, "after a macro metavariable (`$a::$b`)"),
            (p2_inv, "passes `generate` into the macro `p2!`"),
            (p3_def, "a macro repetition joined by `::`"),
            (p3_inv, "passes `mint` into the macro `p3!`"),
        ] {
            deny(src, needle);
            deny(&format!("{p2_def}\n{p2_inv}\n{p3_def}\n{p3_inv}"), needle);
        }
        // the variants
        for (src, needle) in [
            (
                "macro_rules! g { ($c:ident $s:tt) => { $c $s generate(e) } }",
                "right before `generate`",
            ),
            (
                "macro_rules! g { ($($p:ident)*) => { $($p)* mint::<Lb, CommitKind>(e) } }",
                "a macro repetition right before `mint`",
            ),
            (
                "let c = evil!(Foo :: generate ; CommitId);",
                "passes `generate` into the macro `evil!`",
            ),
            (
                "let c = my::assert!(CommitId, generate);",
                "passes `generate` into the macro `assert!`",
            ),
            (
                "macro_rules! g { ($t:ident) => { $t::<CommitKind>::generate(e) } }",
                "a macro metavariable $t::<…>::generate",
            ),
            (
                "macro_rules! g { ($($p:ident)*) => { $($p)::*::generate(e) } }",
                "after no literal qualifier",
            ),
            (
                "macro_rules! g { ($f:ident) => { <CommitId>::$f(e) } }",
                "a qualified path `<…>::$f`",
            ),
            (
                "macro_rules! g { ($t:ident, $f:ident) => { $t::<CommitKind>::$f(e) } }",
                "a turbofish on a macro metavariable",
            ),
            (
                "macro_rules! g { ($f:ident) => { impl Mine for CommitId { fn n(e: &mut E) -> Self { Self::$f(e).unwrap() } } } }",
                "after `Self`",
            ),
            (
                "macro_rules! g { ($t:ty) => { impl Mine for $t { fn n(e: &mut E) -> Self { Self::generate(e).unwrap() } } } }",
                "Self::generate inside an impl",
            ),
            (
                "macro_rules! g { ($a:tt $t:ident) => { $a $t>::generate(e) } }",
                "an unbalanced `>::generate`",
            ),
            (
                "macro_rules! assert { ($($t:tt)*) => { $($t)* } }",
                "takes a std macro's name",
            ),
            ("use crate::evil as vec;", "takes a std macro's name"),
            // the INV-DM-32 constructor scan: `Self::new` in an impl for `$t`
            (
                "macro_rules! g { ($t:ty) => { impl Mine for $t { fn n(x: X) -> Self { Self::new(x) } } } }",
                "Self:: in an impl for a macro metavariable",
            ),
        ] {
            deny(src, needle);
        }
        // PRESERVE: no finding at all, in the agent and (but for the agent's own two draws) in a package with no
        // mint row
        for src in PASTE_PRESERVE {
            for pkg in ["nv-stx-agent", "nv-stx-transport"] {
                if pkg == "nv-stx-transport"
                    && (src.contains("NodeId::generate") || src.contains("ids::mint"))
                {
                    continue;
                }
                let e = all(pkg, src);
                assert!(e.is_empty(), "{pkg}: {src}: {e:#?}");
            }
        }
        assert!(
            all(
                "nv-stx-transport",
                "assert!(mint::<Raw>(&mut t, 0, 1).is_ok());"
            )
            .is_empty()
        );
        // `nv-stx-types` is not read; every kernel file but src/ids.rs is, tests included (the nv-stx-metadata
        // dev-only seal binds the kernel's tests)
        assert!(token_paste_violations("nv-stx-types", p2_def, &l).is_empty());
        assert!(!kernel_funnel_violations("src/authority.rs", p2_def, false, &l).is_empty());
        assert!(!kernel_funnel_violations("src/authority.rs", p2_def, true, &l).is_empty());
        assert!(!kernel_funnel_violations("tests/t.rs", p3_def, true, &l).is_empty());
        assert!(
            !kernel_funnel_violations(
                "src/authority.rs",
                &format!("#[cfg(test)]\nmod t {{ {p3_def} }}\n"),
                false,
                &l
            )
            .is_empty()
        );
        // src/ids.rs is not read by the paste rule; since nv-stx7 L1 its product code is held to its shape instead
        // (one `pub fn mint`, one draw), which a lone macro definition does not have
        let ids = kernel_funnel_violations("src/ids.rs", p2_def, false, &l);
        assert!(
            !ids.is_empty() && ids.iter().all(|x| x.contains("nv-stx7 L1")),
            "{ids:#?}"
        );
    }

    /// CT-WS-65 and CT-DM-12, MED-1 for the constructor seals (SEAM-01 0.53): the general `$a::$b` and `$(…)::*`
    /// forms and the macro-argument rule cover the kernel-only (`ResolvedVersion::new`, `RequestContext::mint`) and
    /// the `[mint.dev-only]` (`MetadataScope::for_test`) constructors too, since every seal scan reads [`scan_code`].
    /// DENY in nv-stx-lb (no grant of any seal): each shape, definition and invocation. PRESERVE: `Foo::new()` in
    /// `json!` and `thread_local!` (the real tree's uses), and `$t::new()` with no sealed name in sight is left to the
    /// CT-DM-12 metavariable rule, which refuses it on its own.
    #[test]
    fn ct_ws_65_token_pasted_paths_cover_the_constructor_seals() {
        let l = layers();
        let paste = |src: &str| token_paste_violations("nv-stx-lb", src, &l);
        for (src, needle) in [
            (
                "macro_rules! p { ($a:ident, $b:ident, $e:expr) => { $a::$b($e) } }",
                "(`$a::$b`)",
            ),
            (
                "macro_rules! p { ($($p:ident)*; $e:expr) => { $($p)::*($e) } }",
                "joined by `::`",
            ),
            (
                "let v = p!(ResolvedVersion, new, x);",
                "passes `ResolvedVersion` into the macro `p!`",
            ),
            (
                "let c = p!(RequestContext, mint, a, b);",
                "passes `RequestContext` into the macro `p!`",
            ),
            (
                "let s = p!(nv_stx_metadata MetadataScope for_test; o);",
                "passes `MetadataScope` into the macro `p!`",
            ),
            (
                "let v = evil!(Foo :: new ; ResolvedVersion);",
                "passes `ResolvedVersion` into the macro `evil!`",
            ),
            (
                "macro_rules! g { ($s:tt $f:ident) => { ResolvedVersion $s $f(x) } }",
                "right after `ResolvedVersion`",
            ),
            (
                "macro_rules! g { ($t:ident $s:tt) => { $t $s new(x) } }",
                "right before `new`",
            ),
            (
                "macro_rules! g { ($t:ident $s:tt) => { $t $s for_test(o) } }",
                "right before `for_test`",
            ),
            // #583's triple-shaped `DEV_ONLY_CONSTRUCTORS` (SEAM-01 0.49): `BedCa`'s constructor is `new`
            (
                "let c = p!(nv_stx_identity BedCa new; d);",
                "passes `BedCa` into the macro `p!`",
            ),
            (
                "macro_rules! g { ($s:tt $f:ident) => { BedCa $s $f(d) } }",
                "right after `BedCa`",
            ),
        ] {
            let e = paste(src);
            assert!(
                e.iter().any(|x| x.contains(needle)),
                "no `{needle}` for {src}: {e:#?}"
            );
        }
        // every sealed constructor of both tables is a guarded name, and every sealed type a guarded qualifier, so a new
        // `DEV_ONLY_CONSTRUCTORS` row cannot escape the paste rule by its constructor's name
        let types = sealed_type_names();
        for (_, ty, ctor) in DEV_ONLY_CONSTRUCTORS {
            assert!(SEALED_FNS.contains(ctor), "{ty}::{ctor} not in SEALED_FNS");
            assert!(types.contains(ty), "{ty} not a sealed type name");
        }
        for (ty, ctor) in KERNEL_ONLY_CONSTRUCTORS {
            assert!(types.contains(ty), "{ty} not a sealed type name");
            assert!(SEALED_FNS.contains(ctor), "{ty}::{ctor} not in SEALED_FNS");
        }
        for src in [
            "let v = json!({ \"a\": Foo::new(), \"b\": Bar::new(1) });",
            "thread_local!(static X: Cell<u8> = Cell::new(0));",
            "macro_rules! d { ($t:ident) => { $t::new() } }",
        ] {
            let e = paste(src);
            assert!(e.is_empty(), "{src}: {e:#?}");
        }
        // the CT-DM-12 metavariable rule still refuses `$t::new` by itself
        assert!(
            !kernel_only_constructor_violations(
                "nv-stx-lb",
                "macro_rules! d { ($t:ident) => { $t::new() } }"
            )
            .is_empty()
        );
    }

    /// CT-WS-65, /check-your-work on 1ed504ac (SEAM-01 0.53): seven shapes compiled in nv-stx-agent and passed
    /// `check-layers`, each binding a name to `nv-stx-kernel::ids`, `ids::mint` or `TypedId` where the scans could not
    /// read it, then calling through it: (a) `use nv_stx_kernel::ids::{*};` and a bare `mint::<Lb, …>`; (b) `use
    /// nv_stx_kernel::$k::*;` with `g!(ids)`; (c) `use nv_stx_kernel::$k as zz;` with `r!(ids)` and `zz::mint`; (d) `use
    /// nv_stx_types::id::$k as Q;` with `t!(TypedId)` and `Q::<CommitKind>::generate`; (e) `type Key = $key;` in an
    /// impl with `k!(CommitId)` and `<X as Tr>::Key::generate`; (f) `type Q2<K> = $t<K>;` with `ta!(TypedId)`; (g) a
    /// bound `T: Tr2<Key = TypedId<CommitKind>>` and `T::Key::generate`. DENY: each probe as compiled. PRESERVE: the
    /// real tree's other types' `generate` behind a module path, nv-stx-metadata's `type Key = $key;` impl macro,
    /// CP-019's associated `type Snapshot = <…>::Snapshot;`, `$crate` in a `use`, and a free alias of a plain type.
    #[test]
    fn ct_ws_65_names_bound_out_of_sight_are_refused() {
        let l = layers();
        let all = |src: &str| mint_scan("nv-stx-agent", "src/lib.rs", src, false, &l);
        for (src, needle) in [
            (
                "use nv_stx_kernel::ids::{*};\nfn a(e: &mut E) -> R { mint::<Lb, ScopedCapabilityKind>(e) }",
                "glob-imports nv-stx-kernel::ids",
            ),
            (
                "use nv_stx_kernel::ids::{Lb::{self}, *};",
                "glob-imports nv-stx-kernel::ids",
            ),
            (
                "macro_rules! g { ($k:ident) => { use nv_stx_kernel::$k::*; }; }\ng!(ids);\n\
                 fn b(e: &mut E) -> R { mint::<Lb, ScopedCapabilityKind>(e) }",
                "pastes a macro token into a `use` declaration",
            ),
            (
                "macro_rules! r { ($k:ident) => { use nv_stx_kernel::$k as zz; }; }\nr!(ids);\n\
                 fn c(e: &mut E) -> R { zz::mint::<zz::Lb, ScopedCapabilityKind>(e) }",
                "pastes a macro token into a `use` declaration",
            ),
            (
                "macro_rules! t { ($k:ident) => { use nv_stx_types::id::$k as Q; }; }\nt!(TypedId);\n\
                 fn d(e: &mut E) -> R { Q::<CommitKind>::generate(e) }",
                "pastes a macro token into a `use` declaration",
            ),
            (
                "macro_rules! t { ($k:ident) => { use nv_stx_types::id::$k as Q; }; }\nt!(TypedId);\n\
                 fn d(e: &mut E) -> R { Q::<CommitKind>::generate(e) }",
                "a turbofish naming TypedId or a DM kind on another name",
            ),
            (
                "pub trait Tr { type Key; }\npub struct X;\n\
                 macro_rules! k { ($key:ty) => { impl Tr for X { type Key = $key; } }; }\nk!(CommitId);\n\
                 fn e(e: &mut E) -> R { <X as Tr>::Key::generate(e) }",
                "an associated type Key::generate",
            ),
            (
                "macro_rules! ta { ($t:ident) => { type Q2<K> = $t<K>; }; }\nta!(TypedId);\n\
                 fn f(e: &mut E) -> R { Q2::<CommitKind>::generate(e) }",
                "a free type alias of a pasted type",
            ),
            (
                "macro_rules! ta { ($t:ident) => { type Q2<K> = $t<K>; }; }\nta!(TypedId);\n\
                 fn f(e: &mut E) -> R { Q2::<CommitKind>::generate(e) }",
                "a turbofish naming TypedId or a DM kind on another name",
            ),
            (
                "pub trait Tr2 { type Key; }\n\
                 fn g<T: Tr2<Key = TypedId<CommitKind>>>(e: &mut E) -> R { T::Key::generate(e) }",
                "an associated type Key::generate",
            ),
            (
                "fn h(e: &mut E) -> R { Self::Key::generate(e) }",
                "an associated type Key::generate",
            ),
            (
                "type Z = <X as Tr>::Key;\nfn z(e: &mut E) -> R { Z::generate(e) }",
                "a free type alias of a pasted type or a qualified path",
            ),
        ] {
            let e = all(src);
            assert!(
                e.iter().any(|x| x.contains(needle)),
                "no `{needle}` for {src}: {e:#?}"
            );
        }
        for src in [
            "let k = pki::RunPki::generate(&dir)?; let p = agreement::PrivateKey::generate(&X25519)?;",
            "let s = capability::CapKeyShare::generate()?;",
            "macro_rules! publication_record { ($body:ty, $key:ty, $family:expr) => {\n\
             impl Record for $body { const FAMILY: u8 = $family; type Key = $key; } }; }\n\
             publication_record!(ObjectHead, ObjectHeadKey, FAMILY_OBJECT_HEAD);",
            "impl PolicyStateStore for S9Store<'_> {\n    type Snapshot = <TikvAuthority as PolicyStateStore>::Snapshot;\n}",
            "macro_rules! m { () => { use $crate::fields::Table; }; }",
            "type MaybeCommit = Option<CommitId>; type Res<T> = Result<T, MdError>;",
            "use nv_stx_kernel::ids::{self, Agent};\nlet r = ids::mint::<Agent, RequestKind>(&mut e);",
        ] {
            let e = all(src);
            assert!(e.is_empty(), "{src}: {e:#?}");
        }
    }

    /// CT-WS-65 G3 after the rebase onto #577 (SEAM-01 0.53): a `use … as` rename is a route when its source is
    /// `TypedId` or a registry alias, or its target a registry name. DENY: `CommitKind as RequestKind` in the console
    /// (an allowed spelling meaning 0x0006), `CommitId as AdmissionId` in the verifier, `TypedId as T`, `CommitId as
    /// C`. PRESERVE: CP-019's `CredentialKind as StoredKind` (SEAM-03's enum, which shares the DM marker's name), and
    /// a marker renamed to an unknown name, whose turbofish is refused on its own.
    #[test]
    fn ct_ws_65_renames_read_source_and_target() {
        let l = layers();
        let v = |pkg: &str, src: &str| mint_call_violations(pkg, src, &l);
        for (pkg, src) in [
            (
                "nv-stx-console",
                "use nv_stx_types::id::CommitKind as RequestKind;\nlet r = TypedId::<RequestKind>::generate(&mut e);",
            ),
            (
                "nv-stx-verifier",
                "use nv_stx_types::id::CommitId as AdmissionId;\nlet a = AdmissionId::generate(&mut e);",
            ),
            (
                "nv-stx-console",
                "use nv_stx_types::id::TypedId as T;\nlet r = T::<RequestKind>::generate(&mut e);",
            ),
            (
                "nv-stx-console",
                "use nv_stx_types::id::RequestId as R;\nlet r = R::generate(&mut e);",
            ),
        ] {
            let e = v(pkg, src);
            assert!(
                e.iter().any(|x| x.contains("a rename of")),
                "{pkg}: {src}: {e:#?}"
            );
        }
        let cp019 = "use nv_stx_metadata::records::credential::{\n    CredentialKind as StoredKind, CredentialState as StoredState,\n};\nlet k = StoredKind::Permanent;";
        assert!(v("nv-stx-cp-019-tikv-metadata", cp019).is_empty());
        let unknown =
            "use nv_stx_types::id::CommitKind as Ck;\nlet r = TypedId::<Ck>::generate(&mut e);";
        let e = v("nv-stx-console", unknown);
        assert_eq!(e.len(), 1, "{e:#?}");
        assert!(e[0].contains("not a DM registry kind marker"), "{e:#?}");
    }

    /// CT-DM-12 and CT-WS-65, #599's review B1 and B2 (SEAM-01 0.53), the halves that outlive CT-WS-66's text scan
    /// (retired in 0.69). B1, DENY: `['\'','"']` before a sealed name (the reviewer's shape) does not hide it from the
    /// kernel-only constructor scan; PRESERVE: the same file with another type's `mint` passes. B2, DENY: a
    /// metavariable right before `mint` (`$m::mint::<Raw>` with `g!(mint)`) is refused by the MED-1 rules, because
    /// `$m` can be the kernel's `ids`. (`nv_stx_transport::mint::$f` is no longer refused by text: since 0.69 the
    /// transport's entry points take a `&BufferSeal`, which rustc keeps from every crate but the two holders.)
    #[test]
    fn ct_ws_65_char_literals_and_a_metavariable_before_mint_are_refused() {
        let l = layers();
        let trick = "let a = ['\\'','\"'];";
        let b1c = format!("{trick} let c = RequestContext::mint(x); let s = \"\";");
        assert!(!kernel_only_constructor_violations("nv-stx-lb", &b1c).is_empty());
        assert!(
            kernel_only_constructor_violations(
                "nv-stx-lb",
                &format!("{trick} let c = Other::mint(x); let s = \"\";")
            )
            .is_empty()
        );
        let src = "macro_rules! g { ($m:ident) => { $m::mint::<Raw>(s) } }\nlet b = g!(mint);";
        let paste = mint_scan("nv-stx-lb", "src/lib.rs", src, false, &l);
        assert!(!paste.is_empty(), "the MED-1 rules: {src}");
    }

    /// CT-WS-65, MED-1 P4 in the INV-WS-40 constructor scans (SEAM-01 0.53): they read the same [`scan_code`] text, so
    /// a U+200E or U+200F between path segments (which the regex `\s` misses) no longer hides a kernel-only or a
    /// dev-only constructor. DENY: `RequestContext::\u{200E}mint` and `ResolvedVersion\u{200F}::new` in the lb, and
    /// `MetadataScope::\u{200E}for_test` in nv-stx-storage's product code. PRESERVE: the same characters in a string.
    #[test]
    fn ct_ws_65_pattern_white_space_in_the_constructor_scans() {
        let l = layers();
        for src in [
            "let c = RequestContext::\u{200E}mint(a, b);",
            "let r = ResolvedVersion\u{200F}::new(v);",
        ] {
            let e = kernel_only_constructor_violations("nv-stx-lb", src);
            assert!(e.iter().any(|x| x.contains("kernel-only")), "{src}: {e:?}");
        }
        let e = dev_only_constructor_violations(
            "nv-stx-storage",
            "src/lib.rs",
            "fn f() { let s = MetadataScope::\u{200E}for_test(o); }",
            false,
            &l,
        );
        assert!(
            e.iter().any(|x| x.contains("outside dev-only code")),
            "{e:?}"
        );
        assert!(
            kernel_only_constructor_violations(
                "nv-stx-lb",
                "let s = \"RequestContext::\u{200E}mint(a)\";"
            )
            .is_empty()
        );
    }

    /// CT-WS-65, MED-1 two-sided over `check()` (SEAM-01 0.53): the four probes of /check-security MED-1, as files of
    /// nv-stx-agent. DENY: P1 `$m::mint` (the new `::mint` check and the older INV-DM-32 metavariable scan; CT-WS-66's
    /// text scan, a third finding here until SEAM-01 0.69, is retired), P2 and P3 (definition and invocation each),
    /// and P4 (U+200E/U+200F between path segments, drawing an lb kind and `CommitId`). PRESERVE in the same files:
    /// the agent's own `NodeId::\u{200E}generate` and `ids::mint\u{2028}::<Agent, RequestKind>`, and the real tree's
    /// pasting macros. Exactly eight findings.
    #[test]
    fn ct_ws_65_med1_probes_refused_in_check() {
        let preserve = PASTE_PRESERVE.join("\n");
        let root = pkg_dir(
            "ct65-med1",
            &[
                (
                    "agent/src/main.rs",
                    "mod p1;\nmod p2;\nmod p3;\nmod p4;\nmod ok;\nfn main() {}\n",
                ),
                (
                    "agent/src/p1.rs",
                    "macro_rules! p1 { ($m:ident, $e:expr) => { $m::mint::<nv_stx_kernel::ids::Lb, ScopedCapabilityKind>($e) } }\n\
                     pub fn f(e: &mut E) { let _ = p1!(ids, e); }\n",
                ),
                (
                    "agent/src/p2.rs",
                    "macro_rules! p2 { ($a:ident, $b:ident, $e:expr) => { $a::$b($e) } }\n\
                     pub fn f(e: &mut E) { let _ = p2!(CommitId, generate, e); }\n",
                ),
                (
                    "agent/src/p3.rs",
                    "macro_rules! p3 { ($($p:ident)*; $e:expr) => { $($p)::*::<nv_stx_kernel::ids::Lb, ScopedCapabilityKind>($e) } }\n\
                     pub fn f(e: &mut E) { let _ = p3!(nv_stx_kernel ids mint; e); }\n",
                ),
                (
                    "agent/src/p4.rs",
                    "pub fn f(e: &mut E) {\n\
                     let _ = nv_stx_kernel::ids::\u{200E}mint::<nv_stx_kernel::ids::Lb, ScopedCapabilityKind>(e);\n\
                     let _ = CommitId::\u{200F}generate(e);\n\
                     let _ = NodeId::\u{200E}generate(e);\n\
                     let _ = ids::mint\u{2028}::<Agent, RequestKind>(e);\n}\n",
                ),
                ("agent/src/ok.rs", &format!("{preserve}\n")),
            ],
        );
        let w = ws(vec![tree_pkg(&root, "nv-stx-agent", "agent")]);
        let got = mint_findings(&check(&w, &layers()));
        let _ = std::fs::remove_dir_all(&root);
        let want = [
            ("p1.rs", "names `::mint` after a macro metavariable"),
            ("p1.rs", "calls ::mint on a macro metavariable"),
            ("p2.rs", "after a macro metavariable (`$a::$b`)"),
            ("p2.rs", "passes `generate` into the macro `p2!`"),
            ("p3.rs", "a macro repetition joined by `::`"),
            ("p3.rs", "passes `mint` into the macro `p3!`"),
            ("p4.rs", "its marker is Agent"),
            ("p4.rs", "generates CommitId"),
        ];
        assert_eq!(got.len(), want.len(), "{got:#?}");
        for (at, what) in want {
            assert!(
                got.iter().any(|e| e.contains(at) && e.contains(what)),
                "no finding {at} … {what}: {got:#?}"
            );
        }
    }

    /// CT-WS-60 R1: no hardware or vendor library in the core (L0-L4, the plugin SDK and the core-only artifacts),
    /// directly or through a first-party dependency; the native adapters and the providers keep theirs.
    #[test]
    fn ct_ws_60_r1_no_hardware_or_vendor_library_in_the_core() {
        let l = layers();
        // DENY: a contract crate names a TPM device library.
        let tpm = ws(vec![test_pkg(
            "nv-stx-identity",
            meta(None),
            &["tss-esapi"],
        )]);
        let f = check_forbidden(&tpm, &l);
        assert!(
            f.has("INV-WS-60: nv-stx-identity must never depend on tss-esapi"),
            "{f:?}"
        );
        // DENY: transitively, an engine crate through a contract crate that names an RDMA library.
        let via = ws(vec![
            test_pkg("nv-stx-object-io", meta(None), &["nv-stx-transport"]),
            test_pkg("nv-stx-transport", meta(None), &["ibverbs"]),
        ]);
        let f = check_forbidden(&via, &l);
        assert!(
            f.has(
                "INV-WS-60: nv-stx-object-io must never depend on ibverbs (via nv-stx-transport)"
            ),
            "{f:?}"
        );
        // DENY: the core-only agent and the plugin SDK reaching NVIDIA code.
        for (from, to) in [
            ("nv-stx-agent", "nv-stx-nvidia"),
            ("nv-stx-plugin-sdk", "nvml-wrapper"),
        ] {
            let w = ws(vec![test_pkg(from, meta(None), &[to])]);
            assert!(
                check_forbidden(&w, &l)
                    .has(&format!("INV-WS-60: {from} must never depend on {to}")),
                "{from} -> {to}"
            );
        }
        // PRESERVE: a provider and a native adapter keep their vendor edges (R1 is not a blanket ban), and a core
        // crate naming an ordinary third-party crate (one sharing a prefix with a CUDA crate) passes.
        let fine = ws(vec![
            test_pkg(
                "nv-stx-cp-015-nvidia-transport",
                meta(Some("static")),
                &["nv-stx-nvidia"],
            ),
            test_pkg("nv-stx-nvidia", meta(None), &["nv-stx-nvidia-sys"]),
            test_pkg("nv-stx-transport", meta(None), &["custom_derive"]),
        ]);
        let f = check_forbidden(&fine, &l);
        assert!(!f.has("INV-WS-60"), "{f:?}");
        // DENY (0.50): the attestation providers are linked only by nv-stx-verifier (SEAM-16 §3.19.6), so the core
        // (here a contract crate and the agent) never reaches one, transitively.
        for (from, to) in [
            ("nv-stx-identity", "nv-stx-attest-tpm"),
            ("nv-stx-agent", "nv-stx-attest-bf3"),
        ] {
            let w = ws(vec![test_pkg(from, meta(None), &[to])]);
            assert!(
                check_forbidden(&w, &l)
                    .has(&format!("INV-WS-60: {from} must never depend on {to}")),
                "{from} -> {to}"
            );
        }
        // PRESERVE (0.50): the verifier, the one linker, keeps its provider edges under R1.
        let verifier = ws(vec![test_pkg(
            "nv-stx-verifier",
            meta(None),
            &["nv-stx-attest-tpm", "nv-stx-attest-bf3"],
        )]);
        let f = check_forbidden(&verifier, &l);
        assert!(!f.has("INV-WS-60"), "{f:?}");
        // DENY (the data services' row): lb, storage and kms naming a vendor family, an L2n adapter or (0.50) an
        // attestation provider themselves.
        for (from, to) in [
            ("nv-stx-storage", "ibverbs"),
            ("nv-stx-kms", "tss-esapi"),
            ("nv-stx-lb", "nv-stx-nvidia"),
            ("nv-stx-lb", "nv-stx-attest-bf3"),
        ] {
            let w = ws(vec![test_pkg(from, meta(None), &[to])]);
            assert!(
                check_forbidden(&w, &l)
                    .has(&format!("INV-WS-60: {from} must never depend on {to}")),
                "{from} -> {to}"
            );
        }
        // PRESERVE (the data services' row is direct only): storage's optional CP-015 edge, whose closure reaches
        // nv-stx-nvidia, passes, and so does the same edge from lb.
        for from in ["nv-stx-storage", "nv-stx-lb"] {
            let mut w = ws(vec![
                test_pkg(from, meta(None), &["nv-stx-cp-015-nvidia-transport"]),
                test_pkg(
                    "nv-stx-cp-015-nvidia-transport",
                    meta(Some("static")),
                    &["nv-stx-nvidia"],
                ),
                test_pkg("nv-stx-nvidia", meta(None), &["nv-stx-nvidia-sys"]),
            ]);
            if let Some(p) = w.pkgs.get_mut(from) {
                p.deps[0].optional = true;
            }
            let f = check_forbidden(&w, &l);
            assert!(!f.has("INV-WS-60"), "{from}: {f:?}");
            assert!(check_core_plugin_boundary(&w, &l).ok(), "{from}");
        }
    }

    /// SEAM-16 CT-EXT-95: no artifact enables the provisional C ABI loader, neither on its `nv-stx-extension` edge nor
    /// through a feature forward; the real lb, storage and kms manifests pass.
    #[test]
    fn ct_ext_95_no_artifact_enables_the_cabi_prototype() {
        let l = layers();
        // DENY: on the dependency edge
        let edge = ws(vec![test_pkg(
            "nv-stx-storage",
            meta(None),
            &["nv-stx-extension/full,cabi-prototype"],
        )]);
        let f = check_cabi_prototype_absent(&edge, &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-storage enables nv-stx-extension/cabi-prototype"),
            "{f:?}"
        );
        // DENY: through a feature forward, plain and weak
        for fwd in [
            "nv-stx-extension/cabi-prototype",
            "nv-stx-extension?/cabi-prototype",
        ] {
            let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
            p.features.insert("default".into(), vec![fwd.into()]);
            let f = check_cabi_prototype_absent(&ws(vec![p]), &l);
            assert!(
                f.has("SEAM-16 CT-EXT-95: nv-stx-lb feature `default` enables"),
                "{fwd}: {f:?}"
            );
        }
        // DENY: through a renamed dependency key (`ext = { package = "nv-stx-extension" }`)
        let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
        p.features
            .insert("default".into(), vec!["ext?/cabi-prototype".into()]);
        let f = check_cabi_prototype_absent(&ws(vec![p]), &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-lb feature `default` enables"),
            "renamed: {f:?}"
        );
        // DENY: nv-stx-extension's own `full` (which storage enables) chaining to the loader, with storage's edge clean
        let mut ext = service_from_manifest(
            "nv-stx-extension",
            include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
        );
        ext.features
            .insert("full".into(), vec!["gate".into(), "cabi-prototype".into()]);
        let storage = test_pkg("nv-stx-storage", meta(None), &["nv-stx-extension/full"]);
        let f = check_cabi_prototype_absent(&ws(vec![ext, storage]), &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-extension feature `full` enables cabi-prototype"),
            "{f:?}"
        );
        // PRESERVE: the real nv-stx-extension manifest (its `cabi-prototype` feature only names its own dependencies)
        let real_ext = service_from_manifest(
            "nv-stx-extension",
            include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
        );
        assert!(
            real_ext.features.contains_key("cabi-prototype"),
            "harness: the real feature is parsed"
        );
        let f = check_cabi_prototype_absent(&ws(vec![real_ext]), &l);
        assert!(f.ok(), "real nv-stx-extension: {f:?}");
        // PRESERVE: the same edges with the services' real features, and a non-artifact (a test crate) may enable it
        let fine = ws(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-extension/full"]),
            test_pkg(
                "nv-stx-scenarios",
                meta(None),
                &["nv-stx-extension/cabi-prototype"],
            ),
        ]);
        assert!(check_cabi_prototype_absent(&fine, &l).ok());
        // PRESERVE: the real manifests
        for (name, manifest) in [
            (
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            (
                "nv-stx-kms",
                include_str!("../../../services/nv-stx-kms/Cargo.toml"),
            ),
        ] {
            let real = service_from_manifest(name, manifest);
            let f = check_cabi_prototype_absent(&ws(vec![real]), &l);
            assert!(f.ok(), "{name}: {f:?}");
        }
    }

    /// SEAM-16 CT-EXT-95 (S4.12 coder review M2): a library crate an artifact links, directly or through another
    /// library, cannot enable the loader for it either: Cargo unifies features, so the loader would be in the artifact.
    #[test]
    fn ct_ext_95_no_library_an_artifact_links_enables_the_cabi_prototype() {
        let l = layers();
        let lb = || {
            test_pkg(
                "nv-stx-lb",
                meta(None),
                &["nv-stx-extension/gate", "nv-stx-libx"],
            )
        };
        // DENY: on the library's edge, one hop and two hops from the lb artifact
        let lib = test_pkg(
            "nv-stx-libx",
            meta(None),
            &["nv-stx-extension/cabi-prototype"],
        );
        let f = check_cabi_prototype_absent(&ws(vec![lb(), lib.clone()]), &l);
        assert!(
            f.has(
                "SEAM-16 CT-EXT-95: nv-stx-libx enables nv-stx-extension/cabi-prototype on its dependency edge \
                 (linked by the artifact nv-stx-lb)"
            ),
            "{f:?}"
        );
        let mid = test_pkg("nv-stx-libx", meta(None), &["nv-stx-liby"]);
        let deep = test_pkg(
            "nv-stx-liby",
            meta(None),
            &["nv-stx-extension/cabi-prototype"],
        );
        let f = check_cabi_prototype_absent(&ws(vec![lb(), mid, deep]), &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-liby enables nv-stx-extension/cabi-prototype"),
            "two hops: {f:?}"
        );
        // DENY: through the library's own feature forward
        let mut fwd = test_pkg("nv-stx-libx", meta(None), &["nv-stx-extension"]);
        fwd.features.insert(
            "default".into(),
            vec!["nv-stx-extension/cabi-prototype".into()],
        );
        let f = check_cabi_prototype_absent(&ws(vec![lb(), fwd]), &l);
        assert!(
            f.has(
                "SEAM-16 CT-EXT-95: nv-stx-libx feature `default` enables nv-stx-extension/cabi-prototype \
                 (linked by the artifact nv-stx-lb)"
            ),
            "{f:?}"
        );
        // PRESERVE: the same library linked by no artifact, or only on the lb's dev edge (never in a release graph)
        let alone = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
        assert!(check_cabi_prototype_absent(&ws(vec![alone, lib.clone()]), &l).ok());
        let mut dev = lb();
        dev.deps[1].kind = DepKind::Dev;
        let f = check_cabi_prototype_absent(&ws(vec![dev, lib]), &l);
        assert!(f.ok(), "dev edge: {f:?}");
    }

    /// SEAM-16 CT-EXT-95's allow-list (S4.12; the XO's ruling of 12 November 2026 under OD-EXT-03 interim (b)).
    /// ALLOW: storage's `data-path` forwarding the loader (and the real storage manifest, which does). DENY: storage
    /// forwarding it through any other feature, another artifact through a feature named `data-path`, the lb through
    /// any feature; and a core crate with an edge of any kind (normal, optional, dev) to CP-012. PRESERVE: the test
    /// crate `nv-stx-scenarios` depending on CP-012.
    #[test]
    fn ct_ext_95_only_storage_data_path_enables_the_loader_and_no_core_crate_links_cp012() {
        let l = layers();
        let fwd = |name: &str, feat: &str| {
            let mut p = test_pkg(name, meta(None), &["nv-stx-extension/full"]);
            p.features
                .insert(feat.into(), vec!["nv-stx-extension/cabi-prototype".into()]);
            p
        };
        assert!(
            check_cabi_prototype_absent(&ws(vec![fwd("nv-stx-storage", "data-path")]), &l).ok(),
            "ALLOW: storage data-path"
        );
        for (name, feat) in [
            ("nv-stx-storage", "generic"),
            ("nv-stx-storage", "default"),
            ("nv-stx-storage", "bed-config-source"),
            ("nv-stx-lb", "data-path"),
            ("nv-stx-lb", "default"),
            ("nv-stx-kms", "data-path"),
        ] {
            let f = check_cabi_prototype_absent(&ws(vec![fwd(name, feat)]), &l);
            assert!(
                f.has(&format!(
                    "SEAM-16 CT-EXT-95: {name} feature `{feat}` enables"
                )),
                "DENY {name}/{feat}: {f:?}"
            );
        }
        // ALLOW: the real storage manifest, whose data-path forwards the loader
        let storage = service_from_manifest(
            "nv-stx-storage",
            include_str!("../../../services/nv-stx-storage/Cargo.toml"),
        );
        assert!(
            storage.features["data-path"]
                .iter()
                .any(|v| v == "nv-stx-extension/cabi-prototype"),
            "harness: the real data-path forwards the loader"
        );
        assert!(check_cabi_prototype_absent(&ws(vec![storage]), &l).ok());
        // DENY: an edge of any kind from a core crate to CP-012
        for (name, kind, optional) in [
            ("nv-stx-storage", DepKind::Normal, true),
            ("nv-stx-storage", DepKind::Dev, false),
            ("nv-stx-storage", DepKind::Build, false),
            ("nv-stx-object-io", DepKind::Dev, false),
            ("nv-stx-extension", DepKind::Normal, true),
            ("nv-stx-kernel", DepKind::Dev, false),
        ] {
            let mut p = test_pkg(name, meta(None), &["nv-stx-cp-012-ec"]);
            p.deps[0].kind = kind;
            p.deps[0].optional = optional;
            let f = check_cabi_prototype_absent(&ws(vec![p]), &l);
            assert!(
                f.has(&format!(
                    "SEAM-16 CT-EXT-95: {name} has a {kind:?} edge to nv-stx-cp-012-ec"
                )),
                "DENY {name} {kind:?}: {f:?}"
            );
        }
        // PRESERVE: the test tooling crate
        let mut p = test_pkg("nv-stx-scenarios", meta(None), &["nv-stx-cp-012-ec"]);
        p.deps[0].kind = DepKind::Dev;
        assert!(check_cabi_prototype_absent(&ws(vec![p]), &l).ok());
        // PRESERVE: the real storage and object-io manifests name CP-012 in no table (dependencies, dev, build)
        for (name, manifest) in [
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            (
                "nv-stx-object-io",
                include_str!("../../../crates/nv-stx-object-io/Cargo.toml"),
            ),
        ] {
            let t: toml::Table = manifest.parse().unwrap();
            for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
                let deps = t.get(table).and_then(|v| v.as_table());
                assert!(
                    deps.is_none_or(|d| !d.contains_key("nv-stx-cp-012-ec")),
                    "{name} [{table}] names CP-012"
                );
            }
        }
    }

    /// SEAM-16 CT-EXT-95's family half. DENY: an allowed artifact's source naming the loader module or `CAbiModule`
    /// (comments do not count); a pinned module that pins another family, or names a second family. PRESERVE: the
    /// real storage sources and the real pinned module.
    #[test]
    fn ct_ext_95_the_allowed_artifact_loads_only_the_pinned_family() {
        let src = |t: &str| vec![("services/nv-stx-storage/src/x.rs".to_owned(), t.to_owned())];
        for bad in [
            "use nv_stx_extension::providers::cabi::CAbiModule;",
            "fn f() { let _ = nv_stx_extension::providers::cabi::BASIC_RECORD_FAMILIES; }",
            "fn f(m: &CAbiModule) {}",
        ] {
            assert!(
                !cabi_artifact_violations(&src(bad)).is_empty(),
                "DENY {bad}"
            );
        }
        assert!(
            cabi_artifact_violations(&src(
                "// CAbiModule is reached through providers::cabi only via providers::ec\n\
                 use nv_stx_extension::providers::ec::EcModule;"
            ))
            .is_empty(),
            "PRESERVE: the pinned module, and comments"
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let real = rust_sources(&root.join("services/nv-stx-storage/src"));
        assert!(
            real.iter().any(|(p, _)| p.ends_with("src/ec/cabi.rs")),
            "harness: storage's sources are read"
        );
        assert_eq!(cabi_artifact_violations(&real), Vec::<String>::new());
        let pinned = read(
            &root
                .join("crates/nv-stx-extension")
                .join(CABI_PINNED_MODULE),
        )
        .unwrap();
        assert_eq!(cabi_pinned_family_violation(&pinned, "nv-stx.ec.v1"), None);
        assert!(cabi_pinned_family_violation(&pinned, "nv-stx.test.xor.v1").is_some());
        let swapped = pinned.replace(
            "pub const EC_FAMILY: &str = \"nv-stx.ec.v1\";",
            "pub const EC_FAMILY: &str = \"nv-stx.transform.codec.v1\";",
        );
        assert!(cabi_pinned_family_violation(&swapped, "nv-stx.ec.v1").is_some());
        let second = format!("{pinned}\nconst X: &str = \"nv-stx.test.null.v1\";\n");
        assert!(cabi_pinned_family_violation(&second, "nv-stx.ec.v1").is_some());
    }

    /// S0.19 (XO condition, 10 November 2026), DENY: a fixture manifest enabling `nv-stx-identity/mgmt-report` is
    /// refused on a normal edge, a build edge, a plain, weak or renamed feature forward, and through a chain from
    /// another nv-stx-identity feature.
    #[test]
    fn mgmt_report_enabled_by_a_product_manifest_is_refused() {
        let edge = ws(vec![test_pkg(
            "nv-stx-lb",
            meta(None),
            &["nv-stx-identity/endpoint,mgmt-report"],
        )]);
        let f = check_mgmt_report_confined(&edge);
        assert!(
            f.has("S0.19 mgmt-report: nv-stx-lb enables nv-stx-identity/mgmt-report on its dependency edge"),
            "{f:?}"
        );
        let mut build = test_pkg("nv-stx-agent", meta(None), &["nv-stx-identity/mgmt-report"]);
        build.deps[0].kind = DepKind::Build;
        let f = check_mgmt_report_confined(&ws(vec![build]));
        assert!(
            f.has("S0.19 mgmt-report: nv-stx-agent enables nv-stx-identity/mgmt-report"),
            "build edge: {f:?}"
        );
        for fwd in [
            "nv-stx-identity/mgmt-report",
            "nv-stx-identity?/mgmt-report",
            "id?/mgmt-report",
        ] {
            let mut p = test_pkg("nv-stx-storage", meta(None), &["nv-stx-identity"]);
            p.features.insert("default".into(), vec![fwd.into()]);
            let f = check_mgmt_report_confined(&ws(vec![p]));
            assert!(
                f.has("S0.19 mgmt-report: nv-stx-storage feature `default` enables"),
                "{fwd}: {f:?}"
            );
        }
        let mut id = service_from_manifest(
            "nv-stx-identity",
            include_str!("../../../crates/nv-stx-identity/Cargo.toml"),
        );
        id.features
            .insert("endpoint".into(), vec![MGMT_REPORT.into()]);
        let lb = test_pkg("nv-stx-lb", meta(None), &["nv-stx-identity/endpoint"]);
        let f = check_mgmt_report_confined(&ws(vec![id, lb]));
        assert!(
            f.has("S0.19 mgmt-report: nv-stx-identity feature `endpoint` enables mgmt-report"),
            "chain: {f:?}"
        );
    }

    /// S0.19 (XO condition, 10 November 2026), ALLOW: the real tree passes (nv-stx-identity declares `mgmt-report`
    /// and its crypto-probe example requires it), and a dev-dependency edge enabling it is allowed.
    #[test]
    fn mgmt_report_real_tree_and_dev_edge_pass() {
        let real = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let id = real.pkgs.get("nv-stx-identity").expect("nv-stx-identity");
        assert!(
            id.features.contains_key(MGMT_REPORT),
            "harness: the real feature is parsed"
        );
        let f = check_mgmt_report_confined(&real);
        assert!(f.ok(), "the real tree: {f:?}");
        let mut dev = test_pkg(
            "nv-stx-scenarios",
            meta(None),
            &["nv-stx-identity/mgmt-report"],
        );
        dev.deps[0].kind = DepKind::Dev;
        assert!(check_mgmt_report_confined(&ws(vec![dev])).ok());
    }

    /// CT-WS-60 R1, erasure coding (operator, 3 November 2026: "erasure coding is a plugin"): no EC or Galois-field
    /// library in the core or named by a data service; CP-012 keeps its own, and storage reaches it only through CP-012.
    #[test]
    fn ct_ws_60_r1_erasure_coding_stays_in_its_provider() {
        let l = layers();
        // DENY: the core directly (the object engine, the agent), transitively (via the format crate), and a data
        // service directly.
        for (pkgs, msg) in [
            (
                vec![test_pkg(
                    "nv-stx-object-io",
                    meta(None),
                    &["reed-solomon-erasure"],
                )],
                "INV-WS-60: nv-stx-object-io must never depend on reed-solomon-erasure",
            ),
            (
                vec![test_pkg("nv-stx-agent", meta(None), &["isa-l"])],
                "INV-WS-60: nv-stx-agent must never depend on isa-l",
            ),
            (
                vec![
                    test_pkg("nv-stx-object-io", meta(None), &["nv-stx-format"]),
                    test_pkg("nv-stx-format", meta(None), &["galois_2p8"]),
                ],
                "INV-WS-60: nv-stx-object-io must never depend on galois_2p8 (via nv-stx-format)",
            ),
            (
                vec![test_pkg(
                    "nv-stx-storage",
                    meta(None),
                    &["reed-solomon-simd"],
                )],
                "INV-WS-60: nv-stx-storage must never depend on reed-solomon-simd",
            ),
            (
                vec![test_pkg("nv-stx-kms", meta(None), &["gf256"])],
                "INV-WS-60: nv-stx-kms must never depend on gf256",
            ),
        ] {
            let f = check_forbidden(&ws(pkgs), &l);
            assert!(f.has(msg), "{msg}: {f:?}");
        }
        // PRESERVE: CP-012 names an EC library, and storage's optional CP-012 edge reaches it through the provider.
        let mut w = ws(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-cp-012-ec"]),
            test_pkg(
                "nv-stx-cp-012-ec",
                meta(Some("static")),
                &["reed-solomon-erasure"],
            ),
        ]);
        if let Some(p) = w.pkgs.get_mut("nv-stx-storage") {
            p.deps[0].optional = true;
        }
        let f = check_forbidden(&w, &l);
        assert!(!f.has("INV-WS-60"), "{f:?}");
        assert!(check_core_plugin_boundary(&w, &l).ok());
    }

    /// CT-WS-60 R2 and R3: an artifact's provider edges are optional, and no package links a plugin.
    #[test]
    fn ct_ws_60_r2_r3_optional_provider_edges_and_no_plugin_links() {
        let l = layers();
        // DENY (R2): a service depends on a provider unconditionally.
        let required = ws(vec![test_pkg(
            "nv-stx-lb",
            meta(None),
            &["nv-stx-cp-021-s3"],
        )]);
        let f = check_core_plugin_boundary(&required, &l);
        assert!(
            f.has("INV-WS-60: nv-stx-lb depends on provider nv-stx-cp-021-s3 unconditionally"),
            "{f:?}"
        );
        // PRESERVE (R2): the same edge as an optional dependency passes.
        let mut optional = required.clone();
        if let Some(p) = optional.pkgs.get_mut("nv-stx-lb") {
            p.deps[0].optional = true;
        }
        let f = check_core_plugin_boundary(&optional, &l);
        assert!(f.ok(), "{f:?}");
        // DENY (R3): a service, and a test crate, link a plugin.
        for from in ["nv-stx-storage", "nv-stx-scenarios"] {
            let w = ws(vec![test_pkg(
                from,
                meta(None),
                &["nv-stx-cp-007-validator"],
            )]);
            assert!(
                check_core_plugin_boundary(&w, &l).has(&format!(
                    "INV-WS-60: {from} depends on plugin nv-stx-cp-007-validator"
                )),
                "{from}"
            );
        }
        // PRESERVE: the real lb, storage and kms manifests pass R2 (every provider edge optional), and each names at
        // least one provider, so the pass is not vacuous.
        for (name, manifest) in [
            (
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            (
                "nv-stx-kms",
                include_str!("../../../services/nv-stx-kms/Cargo.toml"),
            ),
        ] {
            let real = service_from_manifest(name, manifest);
            assert!(
                real.deps
                    .iter()
                    .any(|d| l.layer_of(&d.name) == Some(PROVIDER_LAYER)),
                "{name} names no provider"
            );
            let f = check_core_plugin_boundary(&ws(vec![real]), &l);
            assert!(f.ok(), "{name}: {f:?}");
        }
    }

    /// CT-WS-61 (INV-WS-61, 0.48; nv-stx ruling, 3 November 2026): `nv-stx-journal`, the NVJ1 codec and the updater
    /// step journal, is linked only by the agent, the helper and (WP-D0-10 slice 1, its ConsoleStore) the console; lb,
    /// storage, kms, verifier and every L5 provider (the row's `@L5`) never reach it, directly or through a first-party
    /// dependency.
    #[test]
    fn ct_ws_61_journal_only_in_agent_and_helper() {
        let l = layers();
        let journal = || {
            test_pkg(
                "nv-stx-journal",
                meta(None),
                &["nv-stx-config", "nv-stx-types"],
            )
        };
        // DENY: lb, storage and providers name the crate directly, including the two providers without a CP number
        // that an `nv-stx-cp-*` row would miss (nv-stx ruling on #568, 3 November 2026).
        for (from, m) in [
            ("nv-stx-lb", meta(None)),
            ("nv-stx-storage", meta(None)),
            ("nv-stx-cp-014-xfs-store", meta(Some("static"))),
            ("nv-stx-authn-reference", meta(Some("static"))),
            ("nv-stx-fabric-transport", meta(Some("static"))),
        ] {
            let w = ws(vec![test_pkg(from, m, &["nv-stx-journal"]), journal()]);
            let f = check_forbidden(&w, &l);
            assert!(
                f.has(&format!(
                    "INV-WS-61: {from} must never depend on nv-stx-journal"
                )),
                "{from}: {f:?}"
            );
        }
        // DENY: transitively, storage through an L2 crate that names it.
        let via = ws(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-encoded-store"]),
            test_pkg("nv-stx-encoded-store", meta(None), &["nv-stx-journal"]),
            journal(),
        ]);
        let f = check_forbidden(&via, &l);
        assert!(
            f.has(
                "INV-WS-61: nv-stx-storage must never depend on nv-stx-journal (via nv-stx-encoded-store)"
            ),
            "{f:?}"
        );
        // The provider half rests on the row's `@L5`: the real layer table puts both non-CP providers in it.
        let row = l
            .forbidden
            .iter()
            .find(|r| r.rule == "INV-WS-61")
            .expect("the INV-WS-61 row");
        assert!(row.from.iter().any(|s| s == "@L5"), "{:?}", row.from);
        let l5 = l.members("@L5");
        for p in [
            "nv-stx-cp-014-xfs-store",
            "nv-stx-authn-reference",
            "nv-stx-fabric-transport",
        ] {
            assert!(l5.iter().any(|x| x == p), "{p} not in @L5: {l5:?}");
        }
        // PRESERVE: the agent's edge passes the layer table, its [artifacts] row and every [[forbidden]] row, and the
        // crate's own edges (down to L1 config and L0 types) pass the layer table.
        let agent = ws(vec![
            test_pkg("nv-stx-agent", meta(None), &["nv-stx-journal"]),
            journal(),
        ]);
        let f = only_edges(&agent, &l);
        assert!(f.ok(), "{f:?}");
        assert!(
            l.artifacts
                .get("nv-stx-agent")
                .is_some_and(|a| a.iter().any(|x| x == "nv-stx-journal"))
        );
        // PRESERVE (WP-D0-10 slice 1): nv-stx-console's ConsoleStore journal (SEAM-23 §3.24, OD-CON-01 (a)) passes
        // the same three tables.
        let console = ws(vec![
            test_pkg("nv-stx-console", meta(None), &["nv-stx-journal"]),
            journal(),
        ]);
        let f = only_edges(&console, &l);
        assert!(f.ok(), "{f:?}");
        assert!(
            l.artifacts
                .get("nv-stx-console")
                .is_some_and(|a| a.iter().any(|x| x == "nv-stx-journal"))
        );
        // PRESERVE: the helper's linked artifact may contain the crate's code (xtask dist's INV-WS-09 check), while
        // a crate outside its [artifacts] list is still refused (the check is not vacuous).
        let linked = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|s| (*s).to_owned()).collect()
        };
        let mut f = Findings::default();
        crate::dist::check_linked(
            "nv-stx-helper",
            &linked(&["nv_stx_helper", "nv_stx_journal", "nv_stx_config"]),
            &l,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        crate::dist::check_linked(
            "nv-stx-helper",
            &linked(&["nv_stx_journal", "nv_stx_topology"]),
            &l,
            &mut f,
        );
        assert!(
            f.has("nv-stx-helper contains code of nv-stx-topology"),
            "{f:?}"
        );
        assert!(!f.has("nv-stx-journal"), "{f:?}");
    }

    /// CT-WS-61, the admitted optional edge (SEAM-01 0.77; nv-stx's OK of 10 November 2026): the kernel names
    /// `nv-stx-journal` only optionally, under `audit-spool` alone, and only nv-stx-storage enables that feature.
    /// PRESERVE: lb and storage over such a kernel pass, and storage may enable it. DENY: a non-optional kernel edge,
    /// a second kernel feature naming the journal, a kernel feature chaining to `audit-spool`, a non-grantee (lb, or a
    /// crate in its closure) enabling it on an edge or from its `[features]`; storage's direct edge still fails.
    #[test]
    fn ct_ws_61_kernel_journal_edge_only_through_storage_audit_spool() {
        let l = layers();
        let row = l
            .forbidden
            .iter()
            .find(|r| r.rule == "INV-WS-61")
            .expect("the INV-WS-61 row");
        let v = row.optional_via.as_ref().expect("the row's optional_via");
        assert_eq!(
            (
                v.package.as_str(),
                v.feature.as_str(),
                v.grantees.as_slice()
            ),
            (
                "nv-stx-kernel",
                "audit-spool",
                ["nv-stx-storage".to_owned()].as_slice()
            )
        );
        let journal = || test_pkg("nv-stx-journal", meta(None), &[]);
        let kernel = |optional: bool, extra: &[(&str, &[&str])]| {
            let mut k = test_pkg("nv-stx-kernel", meta(None), &["nv-stx-journal"]);
            k.deps[0].optional = optional;
            k.features.insert(
                "audit-spool".into(),
                vec!["buffers".into(), "dep:nv-stx-journal".into()],
            );
            k.features.insert("buffers".into(), vec![]);
            for (name, vals) in extra {
                k.features.insert(
                    (*name).into(),
                    vals.iter().map(|s| (*s).to_owned()).collect(),
                );
            }
            k
        };
        let run = |pkgs: Vec<Pkg>| check_forbidden(&ws(pkgs), &l);
        // PRESERVE
        let f = run(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-kernel/audit-spool"]),
            test_pkg("nv-stx-lb", meta(None), &["nv-stx-kernel/buffers"]),
            kernel(true, &[]),
            journal(),
        ]);
        assert!(f.ok(), "{f:?}");
        // DENY: the edge is not optional
        let f = run(vec![
            test_pkg("nv-stx-lb", meta(None), &["nv-stx-kernel"]),
            kernel(false, &[]),
            journal(),
        ]);
        assert!(
            f.has("INV-WS-61: nv-stx-lb must never depend on nv-stx-journal (via nv-stx-kernel)"),
            "{f:?}"
        );
        // DENY: a second kernel feature names the journal
        let f = run(vec![
            test_pkg("nv-stx-lb", meta(None), &["nv-stx-kernel"]),
            kernel(true, &[("journal-too", &["dep:nv-stx-journal"])]),
            journal(),
        ]);
        assert!(
            f.has("INV-WS-61: nv-stx-lb must never depend on nv-stx-journal (via nv-stx-kernel)"),
            "{f:?}"
        );
        // DENY: a kernel feature chains to audit-spool
        let f = run(vec![
            kernel(true, &[("default", &["audit-spool"])]),
            journal(),
        ]);
        assert!(
            f.has("INV-WS-61: nv-stx-kernel's feature default enables audit-spool"),
            "{f:?}"
        );
        // DENY: lb enables it on its edge; a crate in lb's closure enables it from its [features]
        let f = run(vec![
            test_pkg("nv-stx-lb", meta(None), &["nv-stx-kernel/audit-spool"]),
            kernel(true, &[]),
            journal(),
        ]);
        assert!(
            f.has("INV-WS-61: nv-stx-lb enables nv-stx-kernel/audit-spool"),
            "{f:?}"
        );
        let mut via = test_pkg("nv-stx-object-io", meta(None), &["nv-stx-kernel"]);
        via.features
            .insert("spool".into(), vec!["nv-stx-kernel/audit-spool".into()]);
        let f = run(vec![via, kernel(true, &[]), journal()]);
        assert!(
            f.has("INV-WS-61: nv-stx-object-io enables nv-stx-kernel/audit-spool"),
            "{f:?}"
        );
        // DENY: the grant never admits storage's own direct edge
        let f = run(vec![
            test_pkg(
                "nv-stx-storage",
                meta(None),
                &["nv-stx-journal", "nv-stx-kernel/audit-spool"],
            ),
            kernel(true, &[]),
            journal(),
        ]);
        assert!(
            f.has("INV-WS-61: nv-stx-storage must never depend on nv-stx-journal"),
            "{f:?}"
        );
    }

    /// CT-WS-62 (SEAM-01 0.46; SEAM-02 0.27 INV-DM-32): the source half of the MintToken seal.
    /// DENY: a non-holder naming the type (a by-name `mem::zeroed` or `transmute` forgery; an unsafe-allowlisted
    /// module is no exception, and an inferred forgery is refused at its constructor call by CT-WS-23) or the seal crate; nv-stx-types re-exporting the crate, a glob or
    /// `token`, or calling `token` in product code; the kernel re-exporting the seal or the type, or a public item that
    /// returns or holds a token. PRESERVE: types' one `pub use nv_stx_mint_seal::MintToken;`, the kernel's
    /// `pub(crate) const SEAL`, and both holders' own tests taking a token.
    #[test]
    fn ct_ws_62_mint_seal_source_rules() {
        for (pkg, src) in [
            (
                "nv-stx-nvidia-sys",
                "let t: MintToken = unsafe { core::mem::zeroed() };",
            ),
            (
                "nv-stx-transport",
                "let t = unsafe { core::mem::transmute::<(), nv_stx_types::MintToken>(()) };",
            ),
            ("nv-stx-lb", "let t = nv_stx_mint_seal::token();"),
            ("nv-stx-storage", "use nv_stx_types::MintToken as Seal;"),
            ("nv-stx-auth", "fn f(_: &MintToken) {}"),
        ] {
            assert!(
                !mint_seal_violations(pkg, "src/lib.rs", src).is_empty(),
                "{pkg}: {src}"
            );
            // a non-holder is refused in its tests too: its test build links the kernel's graph
            assert!(
                !mint_seal_violations(pkg, "tests/t.rs", src).is_empty(),
                "{pkg} tests: {src}"
            );
        }
        for src in [
            "pub use nv_stx_mint_seal;",
            "pub use nv_stx_mint_seal::*;",
            "pub use nv_stx_mint_seal::{MintToken, token};",
            "pub use nv_stx_mint_seal::token;",
            "fn f() { let _ = nv_stx_mint_seal::token(); }",
            "use nv_stx_mint_seal::{token}; fn f() { let _ = token(); }",
        ] {
            assert!(
                !mint_seal_violations("nv-stx-types", "src/lib.rs", src).is_empty(),
                "types: {src}"
            );
        }
        for src in [
            "pub use nv_stx_mint_seal::MintToken;",
            "pub use nv_stx_types::MintToken;",
            "pub fn seal() -> MintToken { nv_stx_mint_seal::token() }",
            "pub const SEAL: nv_stx_types::MintToken = nv_stx_mint_seal::token();",
            "pub static SEAL: MintToken = nv_stx_mint_seal::token();",
            "pub struct Leak { pub seal: MintToken }",
        ] {
            assert!(
                !mint_seal_violations("nv-stx-kernel", "src/authority.rs", src).is_empty(),
                "kernel: {src}"
            );
        }
        // PRESERVE
        assert!(
            mint_seal_violations(
                "nv-stx-types",
                "src/lib.rs",
                "pub use nv_stx_mint_seal::MintToken;"
            )
            .is_empty()
        );
        assert!(
            mint_seal_violations(
                "nv-stx-types",
                "src/context.rs",
                "pub fn mint(_seal: &crate::MintToken, p: Parts) -> Self { Self::from(p) }"
            )
            .is_empty()
        );
        assert!(
            mint_seal_violations(
                "nv-stx-kernel",
                "src/authority.rs",
                "pub(crate) const SEAL: nv_stx_types::MintToken = nv_stx_mint_seal::token();\n\
             pub fn mint_request_context(a: &A) -> R { RequestContext::mint(&SEAL, p) }"
            )
            .is_empty()
        );
        for pkg in MINT_SEAL_HOLDERS {
            assert!(
                mint_seal_violations(pkg, "tests/t.rs", "let seal = nv_stx_mint_seal::token();")
                    .is_empty(),
                "{pkg}"
            );
        }
        // the seal crate defines the type and its constructor
        assert!(
            mint_seal_violations(
                "nv-stx-mint-seal",
                "src/lib.rs",
                "pub struct MintToken { _private: () }\npub const fn token() -> MintToken { MintToken { _private: () } }"
            )
            .is_empty()
        );
        // comments and string literals are not code
        assert!(
            mint_seal_violations(
                "nv-stx-lb",
                "src/lib.rs",
                "// MintToken\nlet s = \"nv_stx_mint_seal\";"
            )
            .is_empty()
        );
    }

    /// INV-WS-40 (since SEAM-01 0.69): a symlinked file or directory inside a package is listed, so check-layers
    /// refuses it (the source walk skips it, so it would compile unread by every scan), and so is a directory the
    /// walk cannot list; a plain file, a plain directory and an absent directory are not.
    #[test]
    fn ct_ws_40_symlinked_and_unreadable_package_paths_are_listed() {
        // A symlinked file or directory inside a package is listed (check-layers refuses it: the source walk skips
        // it, so `src/forge.rs -> mint.rs` would compile unread); a plain file and a plain directory are not.
        let d = std::env::temp_dir().join(format!("nvstx-ct-ws-40-ln-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src/plain")).unwrap();
        std::fs::write(d.join("src/mint.rs"), "pub fn mint() {}").unwrap();
        std::fs::write(d.join("src/plain/x.rs"), "").unwrap();
        std::os::unix::fs::symlink(d.join("src/mint.rs"), d.join("src/forge.rs")).unwrap();
        std::os::unix::fs::symlink(d.join("src/plain"), d.join("src/linked")).unwrap();
        let (got, unreadable) = package_symlinks(&d.join("src"));
        // #664 owner review L3: a directory the walk cannot list is a finding (fail closed), not a silent skip; an
        // absent directory (a package without `benches/`) is neither
        std::fs::create_dir_all(d.join("src/sealed/inner")).unwrap();
        std::fs::write(d.join("src/sealed/inner/forge.rs"), "pub fn mint() {}").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(d.join("src/sealed"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let (_, locked) = package_symlinks(&d.join("src"));
        let (absent_links, absent) = package_symlinks(&d.join("benches"));
        std::fs::set_permissions(d.join("src/sealed"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(
            got.iter()
                .filter_map(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["forge.rs".to_owned(), "linked".to_owned()]
        );
        assert_eq!(unreadable, Vec::<PathBuf>::new());
        assert_eq!(
            locked
                .iter()
                .filter_map(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["sealed".to_owned()],
            "an unreadable directory must be listed (a test run as root cannot lock it; this one must not be)"
        );
        assert_eq!((absent_links, absent), (Vec::new(), Vec::new()));
    }

    /// CT-WS-64 (SEAM-01 0.55; SEAM-13 §3.5 item 1, INV-ID-58): product code reads no process uid itself. DENY: each
    /// form planted in a product file of a package outside layer T, reported on its line. PRESERVE: the allowlisted
    /// reader, comments, `#[cfg(test)]` items, dev targets, the longer harness literals, a test-only `src/` file and a
    /// layer-T package; each paired with the DENY of the same text, so no pass is vacuous.
    #[test]
    fn ct_ws_64_product_code_reads_no_process_uids() {
        let product =
            |src: &str| proc_self_reader_violations("nv-stx-lb", "src/config.rs", src, false);
        let lit = |l: &str| format!("the string literal {l:?}");
        // DENY: every literal form, plain, raw, byte and escaped; the site's line is reported
        for (src, found) in [
            ("let _ = std::fs::metadata(\"/proc/self\");", "/proc/self"),
            (
                "let _ = std::fs::symlink_metadata(\"/proc/self\");",
                "/proc/self",
            ),
            (
                "let _ = std::fs::read_to_string(\"/proc/self/status\");",
                "/proc/self/status",
            ),
            (
                "let _ = s.lines().find_map(|l| l.strip_prefix(\"Uid:\"));",
                "Uid:",
            ),
            (
                "let _ = std::fs::read(\"/proc/sys/kernel/overflowuid\");",
                "/proc/sys/kernel/overflowuid",
            ),
            (
                "let _ = Path::new(\"/proc/self/\").join(\"status\");",
                "/proc/self/",
            ),
            ("let _ = r\"/proc/self/status\";", "/proc/self/status"),
            ("let _ = r#\"Uid:\"#;", "Uid:"),
            ("let _ = b\"Uid:\";", "Uid:"),
            ("let _ = br\"/proc/self\";", "/proc/self"),
            ("let _ = \"Uid\\x3a\";", "Uid:"),
            ("let _ = \"/proc/self\\u{2f}status\";", "/proc/self/status"),
            (
                "let q = '\"'; let _ = std::fs::metadata(\"/proc/self\");",
                "/proc/self",
            ),
        ] {
            let text = format!("// line one\nfn f(s: &str) {{\n    {src}\n}}\n");
            assert_eq!(product(&text), vec![(3, lit(found))], "{src}");
        }
        // DENY: a simulated view built in product code, an impl block on the type, and the crate-private parse
        let built = "fn f() -> u32 {\n    let v = nv_stx_net::proc_ids::ProcessIds { euid: 0, overflow: 1 };\n    v.euid\n}\n";
        assert_eq!(
            product(built),
            vec![(2, "a ProcessIds struct literal or impl block".to_owned())]
        );
        // (0.55 rev 10) a trait impl is also the U1 impl form, so the site carries both findings
        let imp = "trait Forge { fn forge() -> Self; }\nimpl Forge for ProcessIds {\n    fn forge() -> Self { todo() }\n}\n";
        assert_eq!(
            product(imp),
            vec![
                (2, "a ProcessIds struct literal or impl block".to_owned()),
                (2, "a trait impl for ProcessIds".to_owned())
            ]
        );
        for src in [
            "fn f() { let _ = crate::proc_ids::parse(a, b); }",
            "use crate::proc_ids::{current, parse};",
        ] {
            assert_eq!(
                proc_self_reader_violations("nv-stx-net", "src/tls/bed_file.rs", src, false),
                vec![(1, "proc_ids::parse".to_owned())],
                "{src}"
            );
        }
        // DENY: product code after a #[cfg(test)] item ends, and in a binary
        let after =
            "#[cfg(test)]\nfn t() {}\nfn p() { let _ = std::fs::metadata(\"/proc/self\"); }\n";
        assert_eq!(product(after), vec![(3, lit("/proc/self"))]);
        assert_eq!(
            proc_self_reader_violations("nv-stx-storage", "src/main.rs", after, false),
            vec![(3, lit("/proc/self"))]
        );
        // PRESERVE: the allowlisted reader holds every form; the same text in another package's product file is refused
        let reader = "const S: &str = \"/proc/self/status\";\nconst O: &str = \"/proc/sys/kernel/overflowuid\";\n\
                      fn p(s: &str) -> Option<&str> { s.strip_prefix(\"Uid:\") }\n\
                      fn i() -> ProcessIds { ProcessIds { euid: 1, overflow: 2 } }\n\
                      fn q() { let _ = proc_ids::parse(\"\", \"\"); }\n";
        assert!(
            proc_self_reader_violations(PROC_IDS_PACKAGE, PROC_IDS_FILE, reader, false).is_empty()
        );
        assert_eq!(
            proc_self_reader_violations("nv-stx-net", "src/bind.rs", reader, false).len(),
            5
        );
        assert_eq!(
            proc_self_reader_violations("nv-stx-lb", PROC_IDS_FILE, reader, false).len(),
            5
        );
        // PRESERVE: comments (line, block, doc) and a #[cfg(test)] item; a return type builds nothing; reading the
        // reader's API is the point
        for src in [
            "// let _ = std::fs::metadata(\"/proc/self\");\nfn f() {}\n",
            "/* strip_prefix(\"Uid:\") /* nested \"/proc/self\" */ */\nfn f() {}\n",
            "/// The owner of `\"/proc/self\"` was the old idiom.\nfn f() {}\n",
            "#[cfg(test)]\nmod t {\n    fn own() -> u32 { let _ = std::fs::read_to_string(\"/proc/self/status\"); let _ = ProcessIds { euid: 1, overflow: 2 }; 0 }\n}\n",
            "fn v(key: &str) -> Result<ProcessIds, E> { proc_ids::current().map_err(|_| e(key)) }\n",
            "fn v() -> nv_stx_net::proc_ids::ProcessIds {\n    nv_stx_net::proc_ids::current().unwrap_or_else(|_| todo())\n}\n",
            "fn r(o: u32, ids: ProcessIds) -> bool { proc_ids::owner_rule(o, ids).is_ok() }\n",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
        // PRESERVE: longer literals that only contain a form (harness messages, other /proc files)
        for src in [
            "let _ = \"harness: /proc/self unreadable\";",
            "let _ = std::fs::read_dir(\"/proc/self/fd\");",
            "let _ = \"Uid: \";",
            "let _ = \"/proc/self/status is unreadable\";",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
        // PRESERVE: dev targets and a test-only file; DENY: the same text as product code
        let planted = "fn f() { let _ = std::fs::metadata(\"/proc/self\"); }\n";
        for rel in ["tests/ct.rs", "benches/b.rs", "examples/e/main.rs"] {
            assert!(
                proc_self_reader_violations("nv-stx-lb", rel, planted, false).is_empty(),
                "{rel}"
            );
        }
        assert!(
            proc_self_reader_violations("nv-stx-lb", "src/config/tests.rs", planted, true)
                .is_empty()
        );
        assert_eq!(product(planted), vec![(1, lit("/proc/self"))]);
    }

    /// CT-WS-64 over a package: an out-of-line `#[cfg(test)] mod tests;` file is a test-only file (exempt), the same file
    /// behind a plain `mod tests;` is product code (refused); a layer-T package's `src/` passes (testkit's
    /// `native_absence` reads `/proc/self/status` for `VmLck`), the same files in an L7 package are refused. Each finding
    /// names the file from the repository root.
    #[test]
    fn ct_ws_64_test_only_files_and_layer_t_are_exempt() {
        let planted = "fn helper() { let _ = std::fs::metadata(\"/proc/self\").unwrap(); }\n";
        let with = |tag: &str, decl: &str| {
            ct64_pkg(
                tag,
                &[
                    (
                        "src/config.rs",
                        &format!("fn product() {{}}\n{decl}\nmod tests;\n"),
                    ),
                    ("src/config/tests.rs", planted),
                ],
            )
        };
        let shown = "services/nv-stx-storage";
        let (d, files) = with("exempt-test", "#[cfg(test)]");
        assert!(
            proc_self_reader_findings("nv-stx-storage", Some("L7"), shown, &d, &files).is_empty()
        );
        let (d, files) = with("exempt-plain", "");
        assert_eq!(
            proc_self_reader_findings("nv-stx-storage", Some("L7"), shown, &d, &files),
            vec![format!(
                "INV-ID-58 (SEAM-13, CT-WS-64): services/nv-stx-storage/src/config/tests.rs:1: the string literal \
                 \"/proc/self\" outside {PROC_IDS_READER}; product code takes the process's uids only from \
                 nv_stx_net::proc_ids::current()"
            )]
        );
        let (d, testkit) = ct64_pkg(
            "exempt-t",
            &[(
                "src/native_absence.rs",
                "fn vmlck() { let _ = std::fs::read_to_string(\"/proc/self/status\"); }\n",
            )],
        );
        assert!(
            proc_self_reader_findings(
                "nv-stx-testkit",
                Some("T"),
                "crates/nv-stx-testkit",
                &d,
                &testkit
            )
            .is_empty()
        );
        assert_eq!(
            proc_self_reader_findings(
                "nv-stx-agent",
                Some("L7"),
                "services/nv-stx-agent",
                &d,
                &testkit
            )
            .len(),
            1
        );
    }

    /// A scratch package on disk for CT-WS-64 (`files` relative to it) and its walked files, collected as `check`
    /// collects them: every `.rs` file under `src/`, `examples/`, `tests/` and `benches/`, relative to the package.
    fn ct64_pkg(tag: &str, files: &[(&str, &str)]) -> (std::path::PathBuf, Vec<(String, String)>) {
        let d = pkg_dir(&format!("ct64-{tag}"), files);
        let mut walked = Vec::new();
        for sub in ["src", "examples", "tests", "benches"] {
            for (path, text) in rust_sources(&d.join(sub)) {
                let rel = Path::new(&path)
                    .strip_prefix(&d)
                    .map(|r| r.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| path.clone());
                walked.push((rel, text));
            }
        }
        (d.keep(), walked)
    }

    /// The CT-WS-64 finding text for `at` (from the repository root), as `proc_self_reader_findings` writes it.
    fn ct64_finding(at: &str, what: &str) -> String {
        format!(
            "INV-ID-58 (SEAM-13, CT-WS-64): {at}: {what} outside {PROC_IDS_READER}; product code takes the \
             process's uids only from nv_stx_net::proc_ids::current()"
        )
    }

    /// CT-WS-64 (0.55 rev 14, /check-your-work advisory at 0b78b59e): since SEAM-01 0.53 `follow_includes` also reaches
    /// the out-of-line `mod x;` children of every reached file, with the route `"mod"`. A child reached from a file
    /// read as product is product, whether or not the walk calls it test-only, because rustc compiles it into the
    /// includer; an `include!` in a test-only file reaches nothing product. Each PRESERVE has a DENY of the same text.
    #[test]
    fn ct_ws_64_mod_children_of_reached_files_are_read() {
        const SHOWN: &str = "services/nv-stx-storage";
        let lit = "fn f() { let _ = std::fs::read_to_string(\"/proc/self/status\"); }\n";
        let clean = "fn g() {}\n";
        let status = "the string literal \"/proc/self/status\"";
        let run = |tag: &str, files: &[(&str, &str)]| {
            let (d, walked) = ct64_pkg(tag, files);
            proc_self_reader_findings("nv-stx-storage", Some("L7"), SHOWN, &d, &walked)
        };
        // DENY: a product `include!` of a non-walked file whose `mod sub;` child (beside it) holds the literal
        assert_eq!(
            run(
                "mod-inc",
                &[
                    ("src/lib.rs", "include!(\"../gen/x.inc\");\n"),
                    ("gen/x.inc", "mod sub;\n"),
                    ("gen/sub.rs", lit)
                ]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/gen/sub.rs:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // DENY: the child is a walked file the walk calls test-only (a `#[cfg(test)] mod inc;` owns it), but an
        // included file in product code declares it too, so it is compiled into product code
        assert_eq!(
            run(
                "mod-test-only",
                &[
                    ("src/lib.rs", "mod a;\n#[cfg(test)]\nmod inc;\n"),
                    ("src/inc.rs", "mod h2;\n"),
                    ("src/a.rs", "include!(\"inc/x.inc\");\n"),
                    ("src/inc/x.inc", "mod h2;\n"),
                    ("src/inc/h2.rs", lit)
                ]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/src/inc/h2.rs:1"),
                &format!("{status} (reached from src/a.rs)")
            )]
        );
        // PRESERVE: the first DENY's shape with a clean child
        assert!(
            run(
                "mod-clean",
                &[
                    ("src/lib.rs", "include!(\"../gen/x.inc\");\n"),
                    ("gen/x.inc", "mod sub;\n"),
                    ("gen/sub.rs", clean)
                ]
            )
            .is_empty()
        );
        // PRESERVE: the first DENY's text, included from a test-only file
        assert!(
            run(
                "mod-from-test",
                &[
                    ("src/lib.rs", "#[cfg(test)]\nmod t;\n"),
                    ("src/t.rs", "include!(\"../gen/x.inc\");\n"),
                    ("gen/x.inc", "mod sub;\n"),
                    ("gen/sub.rs", lit)
                ]
            )
            .is_empty()
        );
    }

    /// CT-WS-64 (0.55 rev 7, nv-stx's N2 (a), (b)): a file reached through `include!` or `#[path]` is read under its
    /// includer's kind, through the one function `check` calls, on packages on disk. Each DENY names the exact file,
    /// line and form; each PRESERVE has a DENY of the same text.
    #[test]
    fn ct_ws_64_include_and_path_targets_are_read_as_their_includer() {
        const SHOWN: &str = "services/nv-stx-storage";
        let lit = "fn f() { let _ = std::fs::read_to_string(\"/proc/self/status\"); }\n";
        let status = "the string literal \"/proc/self/status\"";
        let run = |tag: &str, layer: &str, files: &[(&str, &str)]| {
            let (d, walked) = ct64_pkg(tag, files);
            proc_self_reader_findings("nv-stx-storage", Some(layer), SHOWN, &d, &walked)
        };
        // DENY (a): a product `include!` of a `.inc` holding the literal
        assert_eq!(
            run(
                "a-inc",
                "L7",
                &[("src/lib.rs", "include!(\"x.inc\");\n"), ("src/x.inc", lit)]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/src/x.inc:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // DENY (b): the included `.rs` file is also a `#[cfg(test)] mod`, so the walked scan exempts it; the
        // `include!` compiles it into product code
        assert_eq!(
            run(
                "b-rs",
                "L7",
                &[
                    ("src/lib.rs", "#[cfg(test)]\nmod x;\ninclude!(\"x.rs\");\n"),
                    ("src/x.rs", lit)
                ]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/src/x.rs:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // DENY (a): a dev target pulled into product code by `#[path]`
        assert_eq!(
            run(
                "a-dev",
                "L7",
                &[
                    ("src/lib.rs", "#[path = \"../tests/x.rs\"]\nmod x;\n"),
                    ("tests/x.rs", lit)
                ]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/tests/x.rs:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // DENY: a file reached first through a test-only module and again through a product `include!` chain (the
        // routes are all kept, so the order of the follow does not hide it)
        assert_eq!(
            run(
                "two-routes",
                "L7",
                &[
                    (
                        "src/lib.rs",
                        "#[cfg(test)]\n#[path = \"t.rs\"]\nmod t;\ninclude!(\"x.inc\");\n"
                    ),
                    ("src/t.rs", "include!(\"y.inc\");\n"),
                    ("src/x.inc", "include!(\"y.inc\");\n"),
                    ("src/y.inc", lit),
                ]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/src/y.inc:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // fail-closed limit: an `include!` inside an inline `#[cfg(test)]` item of a product file is read as product
        assert_eq!(
            run(
                "inline-test",
                "L7",
                &[
                    (
                        "src/lib.rs",
                        "#[cfg(test)]\nmod t {\n    include!(\"x.inc\");\n}\n"
                    ),
                    ("src/x.inc", lit)
                ]
            ),
            vec![ct64_finding(
                &format!("{SHOWN}/src/x.inc:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // PRESERVE: the same include from an out-of-line test-only module and from a `tests/` file
        assert!(
            run(
                "p-test-mod",
                "L7",
                &[
                    ("src/lib.rs", "#[cfg(test)]\nmod t;\n"),
                    ("src/t.rs", "include!(\"x.inc\");\n"),
                    ("src/x.inc", lit),
                ]
            )
            .is_empty()
        );
        assert!(
            run(
                "p-tests-dir",
                "L7",
                &[
                    ("tests/it.rs", "include!(\"x.inc\");\n"),
                    ("tests/x.inc", lit)
                ]
            )
            .is_empty()
        );
        // PRESERVE: the real tree's shape (CP-019's `bed_source.rs:835-837`): a `#[cfg(test)] #[path]` test module
        // holding a simulated view and the literal; the DENY (b) above is the same file reached by `include!`
        assert!(run(
            "p-real-shape",
            "L5",
            &[
                (
                    "src/a.rs",
                    "fn p() {}\n#[cfg(test)]\n#[path = \"a_tests.rs\"]\nmod tests;\n"
                ),
                (
                    "src/a_tests.rs",
                    "fn t() {\n    let _ = ProcessIds { euid: 1, overflow: 2 };\n    let _ = std::fs::read_to_string(\"/proc/self/status\");\n}\n"
                ),
            ]
        )
        .is_empty());
        // PRESERVE: a layer-T package's product `include!`; DENY: the same package in L7
        let t_files: &[(&str, &str)] =
            &[("src/lib.rs", "include!(\"x.inc\");\n"), ("src/x.inc", lit)];
        assert!(run("p-layer-t", "T", t_files).is_empty());
        assert_eq!(
            run("p-layer-t-l7", "L7", t_files),
            vec![ct64_finding(
                &format!("{SHOWN}/src/x.inc:1"),
                &format!("{status} (reached from src/lib.rs)")
            )]
        );
        // PRESERVE: the reader including a helper; DENY: another nv-stx-net file including the reader
        let net = |tag: &str, files: &[(&str, &str)]| {
            let (d, walked) = ct64_pkg(tag, files);
            proc_self_reader_findings(
                PROC_IDS_PACKAGE,
                Some("L2"),
                "crates/nv-stx-net",
                &d,
                &walked,
            )
        };
        assert!(
            net(
                "p-reader-helper",
                &[
                    ("src/proc_ids.rs", "include!(\"helper.inc\");\n"),
                    ("src/helper.inc", lit)
                ]
            )
            .is_empty()
        );
        assert_eq!(
            net(
                "reader-included",
                &[
                    ("src/proc_ids.rs", lit),
                    ("src/bind.rs", "include!(\"proc_ids.rs\");\n")
                ]
            ),
            vec![ct64_finding(
                "crates/nv-stx-net/src/proc_ids.rs:1",
                &format!("{status} (reached from src/bind.rs)")
            )]
        );
    }

    /// CT-WS-64 (0.55 rev 7, nv-stx's N2 (c)-(f)): renames, Pattern_White_Space, `concat!` joins and field writes.
    /// Each DENY is reported on its line with its form; each PRESERVE is the nearest legitimate text.
    #[test]
    fn ct_ws_64_renames_whitespace_concat_and_field_writes() {
        let product =
            |src: &str| proc_self_reader_violations("nv-stx-lb", "src/config.rs", src, false);
        let rename = "a ProcessIds rename (`as` or a type alias)".to_owned();
        let built = "a ProcessIds struct literal or impl block".to_owned();
        let write = "a write to a ProcessIds field (.euid or .overflow)".to_owned();
        let joined = |j: &str| format!("a concat! joining to {j:?}");
        // DENY (c): a `use` rename and type aliases, plain and qualified
        for src in [
            "use nv_stx_net::proc_ids::ProcessIds as Ids;",
            "use nv_stx_net::proc_ids::{current, ProcessIds as Ids};",
            "type Ids = ProcessIds;",
            "type Ids = nv_stx_net::proc_ids::ProcessIds;",
            // (0.55 rev 16, the delta /check-security MED-1) the grouped self-rename SEAM-01 0.62 reads in `renames`
            "use nv_stx_net::proc_ids::ProcessIds::{self as P};",
            "use nv_stx_net::proc_ids::{current, ProcessIds::{self as P}};",
            "use nv_stx_net::proc_ids::ProcessIds :: { self as P };",
        ] {
            assert_eq!(product(src), vec![(1, rename.clone())], "{src}");
        }
        // PRESERVE (c): the import without a rename, the reader itself, and a rename in a test module
        for src in [
            "use nv_stx_net::proc_ids::ProcessIds;",
            "use nv_stx_net::proc_ids::ProcessIds::{self};",
            "#[cfg(test)]\nmod t {\n    use super::ProcessIds as Ids;\n}\n",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
        assert!(
            proc_self_reader_violations(
                PROC_IDS_PACKAGE,
                PROC_IDS_FILE,
                "type Ids = ProcessIds;",
                false
            )
            .is_empty()
        );
        // DENY (d): U+200E (and the other Pattern_White_Space marks) between the type and its brace
        for mark in ['\u{200e}', '\u{200f}', '\u{2028}', '\u{85}'] {
            let src =
                format!("fn f() {{\n    let _ = ProcessIds{mark}{{ euid: 0, overflow: 1 }};\n}}\n");
            assert_eq!(product(&src), vec![(2, built.clone())], "{mark:?}");
        }
        // PRESERVE (d): the same text in a test module
        assert!(product(
            "#[cfg(test)]\nmod t {\n    fn v() { let _ = ProcessIds\u{200e}{ euid: 0, overflow: 1 }; }\n}\n"
        )
        .is_empty());
        // DENY (d), the offset case: 20 marks (60 bytes) before a product literal, then a `#[cfg(test)]` item within
        // 40 bytes after it. A map of one space per code point would move the item's span 40 bytes earlier, over the
        // literal; one space per byte keeps it refused, on its own line
        let marks = "\u{200e}".repeat(20);
        let offset = format!(
            "fn a() {{}}{marks}\nfn p() {{ let _ = std::fs::read_to_string(\"/proc/self/status\"); }}\n\
             #[cfg(test)]\nmod t {{\n    // padding padding padding padding padding padding\n}}\n"
        );
        assert_eq!(
            product(&offset),
            vec![(2, "the string literal \"/proc/self/status\"".to_owned())]
        );
        // DENY (e): string and char pieces joined, also escaped; reported on the `concat!` line
        for (src, j) in [
            (
                "let _ = concat!(\"/proc/se\", \"lf/status\");",
                "/proc/self/status",
            ),
            (
                "let _ = concat!(\"/proc/sel\", 'f', \"/status\");",
                "/proc/self/status",
            ),
            (
                "let _ = concat!(\"/proc/sel\", '\\x66', \"/status\");",
                "/proc/self/status",
            ),
            ("let _ = concat!(\"U\", \"id\", ':');", "Uid:"),
            (
                "let _ = concat![\"/proc/sys/kernel/\", \"overflowuid\"];",
                "/proc/sys/kernel/overflowuid",
            ),
            // the prefix rule, wider than the plain literal's on purpose: `"/proc/self/fd"` passes as a literal
            ("let _ = concat!(\"/proc/sel\", \"f/fd\");", "/proc/self/fd"),
        ] {
            assert_eq!(product(src), vec![(1, joined(j))], "{src}");
        }
        assert_eq!(
            product(
                "fn f() {\n    let _ = concat!(\n        \"/proc/se\",\n        \"lf/status\"\n    );\n}\n"
            ),
            vec![(2, joined("/proc/self/status"))]
        );
        // PRESERVE (e): joins that name nothing, and the same split path in a test module
        for src in [
            "let _ = concat!(\"a\", \"b\");",
            "let _ = concat!(\"/proc/\", \"cpuinfo\");",
            "let _ = concat!(env!(\"CARGO_PKG_NAME\"), \"/x\");",
            "#[cfg(test)]\nmod t {\n    const S: &str = concat!(\"/proc/se\", \"lf/status\");\n}\n",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
        // DENY (f): a field write, a compound assignment and a shift-assignment
        for src in [
            "ids.euid = 0;",
            "ids.overflow = ids.euid;",
            "ids.euid ^= ids.euid;",
            "ids.euid &= 0;",
            "ids . euid <<= 1;",
        ] {
            assert_eq!(product(src), vec![(1, write.clone())], "{src}");
        }
        // PRESERVE (f): comparisons and reads, and a write in a test module
        for src in [
            "let z = ids.euid == 0;",
            "let e = ids.euid;",
            "let s = ids.euid <= 5;",
            "let n = ids.euid != 0;",
            "let g = ids.overflow >= 1;",
            "let m = match x { y => ids.euid };",
            "let m = match x { _ if ids.overflow => 1, _ => 0 };",
            "#[cfg(test)]\nmod t {\n    fn w(mut ids: ProcessIds) { ids.euid = 0; }\n}\n",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
    }

    /// CT-WS-64 (0.55 rev 10, plan REVISION 7b U1, U2): a trait impl for `ProcessIds` with a `where` clause (whose
    /// `Self { .. }` escapes the struct-literal form) and a renamed `concat` macro (which the (e) join cannot follow).
    /// Each DENY names its line and form; each PRESERVE is the same text in a test module, the reader, or unrenamed.
    #[test]
    fn ct_ws_64_trait_impls_and_concat_renames() {
        let product =
            |src: &str| proc_self_reader_violations("nv-stx-lb", "src/config.rs", src, false);
        let built = "a ProcessIds struct literal or impl block".to_owned();
        let imp = "a trait impl for ProcessIds".to_owned();
        let cc = "a concat rename (`use … concat as …`)".to_owned();
        let where_form = "pub trait Mk { fn mk() -> Self; }\n\
             impl Mk for ProcessIds where Self: Sized {\n    fn mk() -> Self { Self { euid: 0, overflow: 0 } }\n}\n";
        // DENY (U1): the `where` form, found by the impl form alone, and a qualified one
        assert_eq!(product(where_form), vec![(2, imp.clone())]);
        assert_eq!(
            product(
                "impl<T> Mk for nv_stx_net::proc_ids::ProcessIds\nwhere\n    T: Sized,\n{\n}\n"
            ),
            vec![(1, imp.clone())]
        );
        // DENY (U1): `impl Default for ProcessIds {` (the struct-literal form also sees its brace)
        assert_eq!(
            product(
                "impl Default for ProcessIds {\n    fn default() -> Self { Self { euid: 0, overflow: 0 } }\n}\n"
            ),
            vec![(1, built.clone()), (1, imp.clone())]
        );
        // the inherent `impl ProcessIds {` stays caught by the struct-literal form, and (rev 11) by the inherent form
        let inherent = "an inherent impl of ProcessIds".to_owned();
        assert_eq!(
            product("impl ProcessIds {\n}\n"),
            vec![(1, built.clone()), (1, inherent.clone())]
        );
        // DENY (rev 11, CYW r16 P1): a parenthesised self type and a root path, each compiled by rustc in the probe
        let paren_form = "impl Mk for (ProcessIds) {\n    fn mk() -> Self { Self { euid: 0, overflow: 0 } }\n}\n";
        for src in [
            paren_form,
            "impl Mk for ((ProcessIds)) where Self: Sized {\n}\n",
            "impl Mk for ::nv_stx_net::proc_ids::ProcessIds where Self: Sized {\n}\n",
            "impl Mk for(ProcessIds) {\n}\n",
        ] {
            assert_eq!(product(src), vec![(1, imp.clone())], "{src}");
        }
        // DENY (rev 11, CYW r16 P2): an inherent impl with a `where` clause, parenthesised, or with a lifetime
        let inherent_where = "impl ProcessIds where Self: Sized {\n    fn mk() -> Self { Self { euid: 0, overflow: 0 } }\n}\n";
        for src in [
            inherent_where,
            "impl (ProcessIds) {\n}\n",
            "impl<'a> crate::proc_ids::ProcessIds where Self: 'a {\n}\n",
        ] {
            assert_eq!(product(src), vec![(1, inherent.clone())], "{src}");
        }
        // PRESERVE (U1): the same in a test module and in the reader; an impl for another type naming it elsewhere
        let in_test = format!("#[cfg(test)]\nmod t {{\n{where_form}}}\n");
        assert!(product(&in_test).is_empty());
        assert!(
            proc_self_reader_violations(PROC_IDS_PACKAGE, PROC_IDS_FILE, where_form, false)
                .is_empty()
        );
        // PRESERVE (rev 11): the P1 and P2 forms in a test module and in the reader
        for src in [paren_form, inherent_where] {
            let in_test = format!("#[cfg(test)]\nmod t {{\n{src}}}\n");
            assert!(product(&in_test).is_empty(), "{src}");
            assert!(
                proc_self_reader_violations(PROC_IDS_PACKAGE, PROC_IDS_FILE, src, false).is_empty(),
                "{src}"
            );
        }
        for src in [
            "impl From<ProcessIds> for Other {\n}\n",
            "impl Mk for ProcessIdsView where Self: Sized {\n}\n",
            "fn f(ids: &ProcessIds) -> u32 { for x in [1] { let _ = x; } ids.euid() }\n",
            // (rev 11) the self type is another type: an argument, a bound, a generic parameter, an `impl Trait`
            "impl<T: Into<ProcessIds>> Mk for T {\n}\n",
            "impl Mk for Wrapper where Wrapper: Into<ProcessIds> {\n}\n",
            "impl (ProcessIdsView) {\n}\n",
            "fn g(x: impl Into<ProcessIds>) -> impl Iterator<Item = ProcessIds> { todo() }\n",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
        // DENY (U2): `concat` renamed through `std` and `core`, also grouped
        for src in [
            "use std::concat as cc;",
            "use core::concat as c2;",
            "use std::{concat as cc, vec};",
        ] {
            assert_eq!(product(src), vec![(1, cc.clone())], "{src}");
        }
        // PRESERVE (U2): the import without a rename, the plain macro, a slice `concat()` cast, and a test module
        for src in [
            "use std::concat;",
            "let _ = concat!(\"a\", \"b\");",
            "let n = [[1u8], [2u8]].concat().len() as u32;",
            "#[cfg(test)]\nmod t {\n    use std::concat as cc;\n}\n",
        ] {
            assert!(product(src).is_empty(), "{src}");
        }
    }

    /// CT-WS-64: the allowlist is exactly one real file, the reader, and that file really holds the forms the rule
    /// refuses elsewhere (so the exemption is what lets it pass, not an absence of forms).
    #[test]
    fn ct_ws_64_the_allowlist_is_one_real_file() {
        assert_eq!(
            PROC_IDS_READER,
            format!("crates/{PROC_IDS_PACKAGE}/{PROC_IDS_FILE}")
        );
        let real = read(&crate::root().join(PROC_IDS_READER)).expect("harness: the reader file");
        assert!(
            proc_self_reader_violations(PROC_IDS_PACKAGE, PROC_IDS_FILE, &real, false).is_empty()
        );
        let elsewhere = proc_self_reader_violations("nv-stx-lb", "src/config.rs", &real, false);
        for form in ["/proc/self/status", "/proc/sys/kernel/overflowuid", "Uid:"] {
            assert!(
                elsewhere
                    .iter()
                    .any(|(_, w)| w == &format!("the string literal {form:?}")),
                "{form}: {elsewhere:?}"
            );
        }
    }

    /// CT-WS-64 on the real tree: no product file outside the reader reads the process's uids (every copy, nv-stx-lb's,
    /// nv-stx-storage's, CP-019's and the bed file identity's, is on `nv_stx_net::proc_ids` since SEAM-13 0.24); the failure
    /// prints each finding.
    #[test]
    fn ct_ws_64_the_real_tree_reads_process_uids_only_in_the_reader() {
        let root = crate::root();
        let w = Workspace::load(&root).expect("harness: the workspace loads");
        let l = Layers::load(&root).expect("harness: layers.toml");
        assert!(
            w.pkgs.contains_key(PROC_IDS_PACKAGE),
            "harness: {PROC_IDS_PACKAGE} is a member"
        );
        let found: Vec<String> = check(&w, &l)
            .errors
            .into_iter()
            .filter(|e| e.contains("(SEAM-13, CT-WS-64)"))
            .collect();
        assert!(found.is_empty(), "{found:#?}");
    }

    // ---- CT-WS-63 (SEAM-01 0.51, INV-WS-62; SEAM-16 CT-EXT-92's identifier half) ----

    const TPM: &str = "nv-stx-attest-tpm";
    const BF3: &str = "nv-stx-attest-bf3";

    /// A synthetic package whose sources are real files in a temporary directory, so rules (c) and (d) read them
    /// (`test_pkg` has no source directory; plan-check L5).
    fn src_pkg(name: &str, tag: &str, files: &[(&str, &str)]) -> Pkg {
        let mut p = test_pkg(name, meta(None), &[]);
        p.dir = pkg_dir(&format!("ws63-{tag}"), files).keep();
        p
    }

    /// The INV-WS-62 scan of a synthetic workspace under the committed tables; the temporary directories are removed.
    fn scan62(pkgs: Vec<Pkg>) -> AttestationScan {
        let dirs: Vec<std::path::PathBuf> = pkgs.iter().map(|p| p.dir.clone()).collect();
        let scan = attestation_scan(&ws(pkgs), &layers());
        for d in dirs.iter().filter(|d| d.starts_with(std::env::temp_dir())) {
            let _ = std::fs::remove_dir_all(d);
        }
        scan
    }

    /// Records `want` as missed when `f` lacks it, so a DENY test reports every missing INV-WS-62 finding at once (a
    /// mutant that disables a rule then names every DENY case it turns red, not only the first).
    fn miss(f: &Findings, want: &str, misses: &mut Vec<String>) {
        if !f.has(want) {
            misses.push(format!("{want}\n    got: {:?}", f.errors));
        }
    }

    /// Fails with every missed finding.
    fn assert_no_misses(misses: &[String]) {
        assert!(
            misses.is_empty(),
            "{} INV-WS-62 finding(s) missing:\n{}",
            misses.len(),
            misses.join("\n")
        );
    }

    /// `from` with one first-party edge to `to` of the given kind.
    fn edge(from: &str, to: &str, kind: DepKind, optional: bool) -> Pkg {
        let mut p = test_pkg(from, meta(None), &[to]);
        p.deps[0].kind = kind;
        p.deps[0].optional = optional;
        p
    }

    /// CT-WS-63 (INV-WS-62): the one tokenizer of rules (b), (c) and (d). DENY: each banned form yields its banned
    /// token, through acronym ends, digit runs and case folding. PRESERVE: the near misses (BF3 hardware-class names
    /// included, since `bf3` is not a banned word) yield none.
    #[test]
    fn ct_ws_63_tokenizer_splits_acronyms_digits_and_case() {
        let b = layers().attestation_boundary;
        assert_eq!(attestation_tokens("Tpm20QuoteV1"), ["tpm", "quote", "v"]);
        assert_eq!(attestation_tokens("TPM2B_DIGEST"), ["tpm", "b", "digest"]);
        assert_eq!(
            attestation_tokens("SPDMResponse"),
            ["spdm", "spdmr", "response"]
        );
        assert_eq!(
            attestation_tokens("PCRSelection"),
            ["pcr", "pcrs", "selection"]
        );
        // #592 MED-1: an acronym before a lower-case letter also yields the acronym with its last capital
        assert_eq!(
            attestation_tokens("TPMv2Quote"),
            ["tp", "tpm", "mv", "quote"]
        );
        assert_eq!(attestation_tokens("SPDMs"), ["spd", "spdm", "ms"]);
        assert_eq!(attestation_tokens("PCRs"), ["pc", "pcr", "rs"]);
        assert_eq!(attestation_tokens("bf3-b3220"), ["bf", "b"]);
        assert!(attestation_tokens("").is_empty() && attestation_tokens("_-3.").is_empty());
        for (text, tok) in [
            ("Tpm20QuoteV1", "tpm"),
            ("tpm2", "tpm"),
            ("PcrSelection", "pcr"),
            ("spdm_request", "spdm"),
            ("TPM2B_DIGEST", "tpm"),
            ("TPMQuote", "tpm"),
            ("SPDMResponse", "spdm"),
            ("TPMI_ALG_HASH", "tpmi"),
            ("TPMS_ATTEST", "tpms"),
            ("Esys_Quote", "esys"),
            ("tpm2-quote", "tpm"),
            ("TPM", "tpm"),
            ("TSSContext", "tss"),
            ("tss2Esys", "tss"),
            ("read_pcrs", "pcrs"),
            ("NitroTPM", "nitro"),
            ("nitrotpm", "nitrotpm"),
            ("redfish.v1", "redfish"),
            ("Tss2_Tcti_Init", "tss"),
            ("tcti_ctx", "tcti"),
            ("fapi_get", "fapi"),
            ("TPMv2Quote", "tpm"),
            ("SPDMv1Session", "spdm"),
            ("TPMs", "tpm"),
            ("SPDMs", "spdm"),
            ("PCRs", "pcr"),
        ] {
            assert_eq!(b.banned_token(text).as_deref(), Some(tok), "{text}");
        }
        for near in [
            "PcreRegex",
            "Pcre2",
            "nitrogen",
            "Severity",
            "stpm",
            "pcrc",
            "LookupCredential",
            "filesystem",
            "Bf3Dpu",
            "bf3_dpu",
            "bf3-b3220",
            "nv-stx-attest-bf3",
            "provider-attest-bf3",
            // the acronym-end run of MED-1 on acronyms that are not attestation vocabulary
            "HTTPServer",
            "PCIe",
            "TLSv13",
            "DPUs",
        ] {
            assert_eq!(b.banned_token(near), None, "{near}");
        }
    }

    /// CT-WS-63 (INV-WS-62 (d)): the literals rule (d) reads are the compiler's: comments and char literals hold none,
    /// escapes are decoded, raw strings are read as written, and a raw identifier is not a raw string.
    #[test]
    fn ct_ws_63_string_literals_are_read_like_the_compiler() {
        let src = "// \"tpm\" in a comment\n/* \"spdm\" /* nested \"pcr\" */ */\nlet a = \"plain \\\"q\\\" \\x54\\u{50}M\";\nlet b = r#\"raw \"tpm\" \"#;\nlet c = br\"bytes\";\nlet d = '\"'; let e: &'x u8; let f = \"after\";\nlet g = r#tpm;\nlet h = \"line \\\n    cont\";\nlet i = 'é';\n";
        let lits: Vec<String> = string_literals(src).into_iter().map(|(_, s)| s).collect();
        assert_eq!(
            lits,
            [
                "plain \"q\" TPM",
                "raw \"tpm\" ",
                "bytes",
                "after",
                "line cont"
            ]
        );
        // the offset is the literal's own, so a #[cfg(test)] span computed on the stripped text contains it
        let at = string_literals("fn a() {}\nconst X: &str = \"x\";\n")[0].0;
        assert_eq!(at, "fn a() {}\nconst X: &str = ".len());
    }

    /// CT-WS-63 (INV-WS-62 rule (c)), DENY: an identifier with a banned token in a core package is refused, in `src/`,
    /// in `tests/`, in `build.rs` and in a non-`.rs` file an `include!` reaches. Each finding names the rule, the
    /// package, the file and line, and the identifier.
    #[test]
    fn ct_ws_63_core_identifiers_with_attestation_names_are_refused() {
        let mut misses = Vec::new();
        for (i, (id, src)) in [
            ("Tpm20QuoteV1", "pub enum F { Tpm20QuoteV1 }\n"),
            ("tpm2", "use x::tpm2;\n"),
            ("PcrSelection", "pub struct PcrSelection;\n"),
            ("spdm_request", "fn spdm_request() {}\n"),
            ("TPM2B_DIGEST", "const TPM2B_DIGEST: u16 = 0;\n"),
            ("TPMQuote", "struct TPMQuote;\n"),
            ("SPDMResponse", "struct SPDMResponse;\n"),
            ("TPMI_ALG_HASH", "type TPMI_ALG_HASH = u16;\n"),
            ("Esys_Quote", "fn Esys_Quote() {}\n"),
            ("TSSContext", "struct TSSContext;\n"),
            ("tss2Esys", "fn tss2Esys() {}\n"),
            // #592 MED-1: an acronym before a lower-case letter
            ("TPMv2Quote", "struct TPMv2Quote;\n"),
            ("SPDMv1Session", "struct SPDMv1Session;\n"),
            ("TPMs", "struct TPMs;\n"),
            ("SPDMs", "struct SPDMs;\n"),
            ("PCRs", "type PCRs = u8;\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let p = src_pkg("nv-stx-identity", &format!("c-{i}"), &[("src/lib.rs", src)]);
            let f = scan62(vec![p]).findings;
            let want =
                format!("INV-WS-62: (c) nv-stx-identity: src/lib.rs:1: identifier `{id}` carries");
            miss(&f, &want, &mut misses);
        }
        let p = src_pkg(
            "nv-stx-agent",
            "c-more",
            &[
                ("src/lib.rs", "include!(\"gen.in\");\n"),
                ("src/gen.in", "fn pcr_extend() {}\n"),
                ("tests/t.rs", "#[test]\nfn tpm_quote_roundtrip() {}\n"),
                ("build.rs", "fn main() {\n    let spdm = 1;\n}\n"),
            ],
        );
        let f = scan62(vec![p]).findings;
        for want in [
            "INV-WS-62: (c) nv-stx-agent: src/gen.in (included from src/lib.rs):1: identifier `pcr_extend`",
            "INV-WS-62: (c) nv-stx-agent: tests/t.rs:2: identifier `tpm_quote_roundtrip`",
            "INV-WS-62: (c) nv-stx-agent: build.rs:2: identifier `spdm`",
        ] {
            miss(&f, want, &mut misses);
        }
        assert_no_misses(&misses);
    }

    /// CT-WS-63 (INV-WS-62 rule (d)), DENY: a product literal with a banned token is refused unless it equals an allowed
    /// entry of its own package: `"tpm2-quote"`, `"TPM"`, an escaped spelling, literals that contain an allowed entry
    /// without equalling it (`"tpm-vendor-2"` in nv-stx-identity and `"x-provider-attest-tpm"` in nv-stx-verifier,
    /// where the contained entry is allowed), an allowed literal outside its packages (plan-check M1), a literal in
    /// `build.rs`, and one in a `tests/` file that product code pulls in with `#[path]`.
    #[test]
    fn ct_ws_63_core_product_literals_with_attestation_names_are_refused() {
        let lib = "pub const A: &str = \"tpm2-quote\";\npub const B: &str = \"TPM\";\npub const C: &str = \"tpm-vendor-2\";\npub const E: &[u8] = b\"\\x54PM-quote\";\n";
        let identity = src_pkg(
            "nv-stx-identity",
            "d-identity",
            &[
                ("src/lib.rs", lib),
                ("build.rs", "fn main() {\n    let _ = \"spdm\";\n}\n"),
            ],
        );
        let verifier = src_pkg(
            "nv-stx-verifier",
            "d-verifier",
            &[(
                "src/main.rs",
                "fn main() {\n    let _ = \"x-provider-attest-tpm\";\n}\n",
            )],
        );
        let agent = src_pkg(
            "nv-stx-agent",
            "d-agent",
            &[(
                "src/lib.rs",
                "pub const T: &str = \"tpm-vendor\";\n#[cfg(feature = \"provider-attest-tpm\")]\npub fn f() {}\n",
            )],
        );
        let kms = src_pkg(
            "nv-stx-kms-core",
            "d-kms",
            &[
                (
                    "src/lib.rs",
                    "#[path = \"../tests/shared.rs\"]\nmod shared;\n",
                ),
                ("tests/shared.rs", "pub const X: &str = \"pcr-bank\";\n"),
            ],
        );
        let f = scan62(vec![identity, verifier, agent, kms]).findings;
        let mut misses = Vec::new();
        let none = "and equals no [attestation-boundary] allowed-literals entry (exact match)";
        for want in [
            format!("INV-WS-62: (d) nv-stx-identity: src/lib.rs:1: product literal \"tpm2-quote\" carries the banned token `tpm` {none}"),
            format!("INV-WS-62: (d) nv-stx-identity: src/lib.rs:2: product literal \"TPM\" carries the banned token `tpm` {none}"),
            format!("INV-WS-62: (d) nv-stx-identity: src/lib.rs:3: product literal \"tpm-vendor-2\" carries the banned token `tpm` {none}"),
            format!("INV-WS-62: (d) nv-stx-identity: src/lib.rs:4: product literal \"TPM-quote\" carries the banned token `tpm` {none}"),
            format!("INV-WS-62: (d) nv-stx-identity: build.rs:2: product literal \"spdm\" carries the banned token `spdm` {none}"),
            format!("INV-WS-62: (d) nv-stx-verifier: src/main.rs:2: product literal \"x-provider-attest-tpm\" carries the banned token `tpm` {none}"),
            "INV-WS-62: (d) nv-stx-agent: src/lib.rs:1: product literal \"tpm-vendor\" carries the banned token `tpm`; it is an allowed literal only in [\"nv-stx-identity\"]".to_owned(),
            "INV-WS-62: (d) nv-stx-agent: src/lib.rs:2: product literal \"provider-attest-tpm\" carries the banned token `tpm`; it is an allowed literal only in [\"nv-stx-verifier\"]".to_owned(),
            format!("INV-WS-62: (d) nv-stx-kms-core: tests/shared.rs (included from src/lib.rs):1: product literal \"pcr-bank\" carries the banned token `pcr` {none}"),
        ] {
            miss(&f, &want, &mut misses);
        }
        assert_no_misses(&misses);
    }

    /// CT-WS-63 (INV-WS-62 rule (b)). DENY: a core feature naming a format (`verify-tpm` on nv-stx-identity,
    /// `collect-spdm` on nv-stx-agent); the linker's `provider-attest-tpm` that does not enable the dependency, and a
    /// `provider-attest-*` name for no member; a member whose `default` set enables `verify`, directly or through a
    /// chain (plan-check M7). PRESERVE: a core `pcre-regex` feature, the real verifier and provider manifests, and the
    /// features of out-of-scope packages (a tool, a CP provider).
    #[test]
    fn ct_ws_63_feature_names_and_the_default_off_verifier_half() {
        let with = |name: &str, feats: &[(&str, &[&str])]| {
            let mut p = test_pkg(name, meta(None), &[]);
            for (k, v) in feats {
                let vals = v.iter().map(|x| (*x).to_owned()).collect();
                p.features.insert((*k).to_owned(), vals);
            }
            p
        };
        let mut misses = Vec::new();
        let f = scan62(vec![
            with("nv-stx-identity", &[("verify-tpm", &[])]),
            with("nv-stx-agent", &[("collect-spdm", &[])]),
            with(
                "nv-stx-verifier",
                &[
                    ("provider-attest-tpm", &["nv-stx-attest-tpm/verify"]),
                    ("provider-attest-tpm2", &["dep:nv-stx-attest-tpm"]),
                ],
            ),
        ])
        .findings;
        for want in [
            "INV-WS-62: (b) nv-stx-identity: feature `verify-tpm` carries the banned token `tpm`",
            "INV-WS-62: (b) nv-stx-agent: feature `collect-spdm` carries the banned token `spdm`",
            "INV-WS-62: (b) nv-stx-verifier: feature `provider-attest-tpm` carries the banned token `tpm`",
            "INV-WS-62: (b) nv-stx-verifier: feature `provider-attest-tpm2` carries the banned token `tpm`",
        ] {
            miss(&f, want, &mut misses);
        }
        for default in [&["verify"][..], &["full"][..]] {
            let p = with(
                TPM,
                &[("default", default), ("full", &["verify"]), ("verify", &[])],
            );
            let f = scan62(vec![p]).findings;
            let want =
                "INV-WS-62: (b) nv-stx-attest-tpm: its `default` feature set enables `verify`";
            if !f.has(want) {
                misses.push(format!(
                    "{want} (default = {default:?})\n    got: {:?}",
                    f.errors
                ));
            }
        }
        assert_no_misses(&misses);
        let verifier = service_from_manifest(
            "nv-stx-verifier",
            include_str!("../../../services/nv-stx-verifier/Cargo.toml"),
        );
        assert!(
            verifier.features.contains_key("provider-attest-tpm")
                && verifier.features.contains_key("provider-attest-bf3"),
            "harness: the real verifier features are parsed"
        );
        let members = [
            (
                TPM,
                include_str!("../../../providers/attest-tpm/Cargo.toml"),
            ),
            (
                BF3,
                include_str!("../../../providers/attest-bf3/Cargo.toml"),
            ),
        ]
        .map(|(n, m)| service_from_manifest(n, m));
        assert!(
            members
                .iter()
                .all(|m| m.features.contains_key(VERIFY_FEATURE))
        );
        let mut pkgs = vec![
            verifier,
            with("nv-stx-format", &[("pcre-regex", &[])]),
            with("xtask", &[("tpm-sim", &[])]),
            with("nv-stx-cp-019-tikv-metadata", &[("tpm-seal", &[])]),
        ];
        pkgs.extend(members);
        let f = scan62(pkgs).findings;
        assert!(f.ok(), "{f:?}");
    }

    /// CT-WS-63 (INV-WS-62 rule (a)). DENY: a dev edge nv-stx-identity → attest-tpm, nv-stx-agent → attest-bf3 (even
    /// optional), a non-optional verifier edge, the verifier's build and dev edges, nv-stx-scenarios (layer T, which
    /// the layer table lets depend on anything) and an lb build edge, and a member → member edge; each finding names
    /// rule (a) and the edge. Rule (a) is the only rule that refuses the T-layer and build edges, and its finding is
    /// what the agent and non-optional verifier cases must meet (older rules refuse those two too). PRESERVE: the
    /// verifier's optional normal edges.
    #[test]
    fn ct_ws_63_edges_to_attestation_providers_are_confined() {
        let l = layers();
        let only = "only the linker nv-stx-verifier may depend on an attestation provider";
        let mut misses = Vec::new();
        for (p, want) in [
            (
                edge("nv-stx-identity", TPM, DepKind::Dev, false),
                format!("INV-WS-62: (a) nv-stx-identity -> nv-stx-attest-tpm (Dev edge): {only}"),
            ),
            (
                edge("nv-stx-agent", BF3, DepKind::Normal, true),
                format!("INV-WS-62: (a) nv-stx-agent -> nv-stx-attest-bf3 (Normal edge): {only}"),
            ),
            (
                edge("nv-stx-verifier", TPM, DepKind::Normal, false),
                "INV-WS-62: (a) nv-stx-verifier -> nv-stx-attest-tpm is not optional".to_owned(),
            ),
            (
                edge("nv-stx-verifier", TPM, DepKind::Build, true),
                "INV-WS-62: (a) nv-stx-verifier -> nv-stx-attest-tpm is a Build edge".to_owned(),
            ),
            (
                edge("nv-stx-verifier", BF3, DepKind::Dev, false),
                "INV-WS-62: (a) nv-stx-verifier -> nv-stx-attest-bf3 is a Dev edge".to_owned(),
            ),
            (
                edge("nv-stx-scenarios", TPM, DepKind::Normal, false),
                format!(
                    "INV-WS-62: (a) nv-stx-scenarios -> nv-stx-attest-tpm (Normal edge): {only}"
                ),
            ),
            (
                edge("nv-stx-lb", BF3, DepKind::Build, false),
                format!("INV-WS-62: (a) nv-stx-lb -> nv-stx-attest-bf3 (Build edge): {only}"),
            ),
            (
                edge(TPM, BF3, DepKind::Normal, false),
                format!(
                    "INV-WS-62: (a) nv-stx-attest-tpm -> nv-stx-attest-bf3 (Normal edge): {only}"
                ),
            ),
        ] {
            let f = attestation_scan(&ws(vec![p]), &l).findings;
            miss(&f, &want, &mut misses);
        }
        assert_no_misses(&misses);
        // the older rules do not see the T-layer edge or a build edge of an artifact to a provider
        let t = ws(vec![edge("nv-stx-scenarios", TPM, DepKind::Normal, false)]);
        let f = only_edges(&t, &l);
        assert!(f.ok() && check_core_plugin_boundary(&t, &l).ok(), "{f:?}");
        let build = ws(vec![edge("nv-stx-lb", BF3, DepKind::Build, false)]);
        assert!(check_core_plugin_boundary(&build, &l).ok() && check_forbidden(&build, &l).ok());
        // the provider → provider rule already refuses member → member (INV-WS-07)
        let mm = ws(vec![edge(TPM, BF3, DepKind::Normal, false)]);
        assert!(
            only_edges(&mm, &l).has("L5 nv-stx-attest-tpm -> L5 nv-stx-attest-bf3 is not allowed")
        );
        // two DENYs are refused by older rules as well, so their INV-WS-62 assertions above are what rule (a) must meet
        let agent = ws(vec![edge("nv-stx-agent", BF3, DepKind::Normal, true)]);
        assert!(check(&agent, &l).has(
            "INV-WS-07: nv-stx-agent -> nv-stx-attest-bf3 is not in its [artifacts] linkage list"
        ));
        let strict = ws(vec![edge("nv-stx-verifier", TPM, DepKind::Normal, false)]);
        assert!(check_core_plugin_boundary(&strict, &l).has(
            "INV-WS-60: nv-stx-verifier depends on provider nv-stx-attest-tpm unconditionally"
        ));
        // PRESERVE: the linker's two optional normal edges
        let mut v = edge("nv-stx-verifier", TPM, DepKind::Normal, true);
        v.deps
            .extend(edge("nv-stx-verifier", BF3, DepKind::Normal, true).deps);
        let f = attestation_scan(&ws(vec![v]), &l).findings;
        assert!(f.ok(), "{f:?}");
    }

    /// CT-WS-63 (INV-WS-62), PRESERVE: a member's own TPM identifiers and literals; core comments and doc comments
    /// naming TPM, SPDM and PCR; each allowed literal in its own package; `"generic tpm"` inside `#[cfg(test)]`, a
    /// literal in an out-of-line `#[cfg(test)] mod` file (plan-check M4) and literals in `tests/`; topology's BF3
    /// vocabulary (`DpuClass::Bf3Dpu`, `"bf3_dpu"`, `"bf3-b3220"`); the verifier's `cfg(feature =
    /// "provider-attest-tpm")` and `nv_stx_attest_tpm::PROVIDER`; near-miss identifiers; and out-of-scope packages (a
    /// tool, a CP provider, the testkit) naming TPM. Each PRESERVE is paired: the same source moved into scope, out of
    /// `#[cfg(test)]` or out of the linker is refused.
    #[test]
    fn ct_ws_63_preserve_comments_tests_members_allowed_literals_and_out_of_scope() {
        let mut member = src_pkg(
            TPM,
            "p-member",
            &[(
                "src/lib.rs",
                "pub struct Tpm20QuoteV1;\npub fn tpms_attest() -> &'static str { \"tpm2-quote\" }\n",
            )],
        );
        member.features.insert(VERIFY_FEATURE.into(), vec![]);
        let identity_lib = "//! The TPM quote format lives in nv-stx-attest-tpm (SPDM in nv-stx-attest-bf3).\n/// Verifies a TPM quote over the PCR selection (NitroTPM too).\npub fn verify() {}\n/* TPMS_ATTEST, Esys_Quote */\npub fn trust_root() -> &'static str { \"tpm-vendor\" }\npub const OWNER: &str = \"nv-stx-attest-tpm\";\npub const BF3: &str = \"nv-stx-attest-bf3\";\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let _ = \"generic tpm\"; }\n}\n#[cfg(test)]\nmod outofline;\n";
        let identity = src_pkg(
            "nv-stx-identity",
            "p-identity",
            &[
                ("src/lib.rs", identity_lib),
                ("src/outofline.rs", "const X: &str = \"tpm-bundle\";\n"),
                (
                    "tests/t.rs",
                    "const DEV: &str = \"/dev/tpmrm0\";\nconst C: &str = \"[case v-service-generic-tpm]\";\n",
                ),
            ],
        );
        let kms_core = src_pkg(
            "nv-stx-kms-core",
            "p-kms-core",
            &[(
                "src/lib.rs",
                "pub fn id() -> &'static str { \"kms-custody-tpm-bootstrap\" }\n",
            )],
        );
        let kms_proto = src_pkg(
            "nv-stx-kms-proto",
            "p-kms-proto",
            &[(
                "src/lib.rs",
                "pub const IDS: &[&str] = &[\"kms-custody-tpm-bootstrap\"];\n",
            )],
        );
        let verifier_main = "#[cfg(feature = \"provider-attest-bf3\")]\nfn link_bluefield() -> u8 { nv_stx_attest_bf3::PROVIDER }\n#[cfg(feature = \"provider-attest-tpm\")]\nfn link_generic() -> u8 { nv_stx_attest_tpm::PROVIDER }\nfn main() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { assert!(cfg!(feature = \"provider-attest-tpm\"), \"format 4 iff the TPM provider is linked\"); }\n}\n";
        let mut verifier = service_from_manifest(
            "nv-stx-verifier",
            include_str!("../../../services/nv-stx-verifier/Cargo.toml"),
        );
        verifier.dir = pkg_dir("ws63-p-verifier", &[("src/main.rs", verifier_main)]).keep();
        let topology = src_pkg(
            "nv-stx-topology",
            "p-topology",
            &[(
                "src/lib.rs",
                "pub enum DpuClass { Bf3Dpu }\npub const WIRE: &str = \"bf3_dpu\";\npub const SKU: &str = \"bf3-b3220\";\n",
            )],
        );
        let mut format = src_pkg(
            "nv-stx-format",
            "p-format",
            &[(
                "src/lib.rs",
                "pub struct PcreRegex;\npub fn nitrogen() {}\npub enum Severity { Low }\npub fn stpm() {}\npub fn pcrc() {}\n",
            )],
        );
        format.features.insert("pcre-regex".into(), vec![]);
        // the SEAM-26 §3.6 recovery-path selector name, in its one listed package
        let types = src_pkg(
            "nv-stx-types",
            "p-types",
            &[(
                "src/platform.rs",
                "pub fn rec(r: &str) -> bool { matches!(r, \"rshim\" | \"bmc-redfish\") }\n",
            )],
        );
        // the SEAM-26 §3.11 api.kind wire value, in its one listed package (a serde rename; the identifier is clean)
        let platform = src_pkg(
            "nv-stx-platform",
            "p-platform",
            &[(
                "src/descriptor.rs",
                "pub enum ApiKind {\n    Rest,\n    #[serde(rename = \"redfish\")]\n    BmcRest,\n}\n",
            )],
        );
        let tool_src = "fn tpm_probe() -> &'static str { \"tpm2-quote\" }\n";
        let outside = [
            src_pkg("xtask", "p-xtask", &[("src/main.rs", tool_src)]),
            src_pkg(
                "nv-stx-plugin",
                "p-plugin",
                &[("src/main.rs", "fn spdm_dump() {}\n")],
            ),
            src_pkg(
                "nv-stx-cp-019-tikv-metadata",
                "p-cp019",
                &[("src/lib.rs", "pub struct TpmSeal;\n")],
            ),
            src_pkg(
                "nv-stx-testkit",
                "p-testkit",
                &[("src/lib.rs", "pub struct PcrBank;\n")],
            ),
        ];
        let mut pkgs = vec![
            member, identity, kms_core, kms_proto, verifier, topology, format, types, platform,
        ];
        pkgs.extend(outside);
        let scan = scan62(pkgs);
        assert!(scan.findings.ok(), "{:?}", scan.findings);
        // not vacuous: the core was read, every allowed literal matched its own package's site, and both crate paths
        // were exempted in the linker
        for p in [
            "nv-stx-identity",
            "nv-stx-kms-core",
            "nv-stx-kms-proto",
            "nv-stx-verifier",
            "nv-stx-topology",
            "nv-stx-platform",
        ] {
            assert!(scan.scope.contains(p), "{p}");
        }
        for p in [
            TPM,
            "xtask",
            "nv-stx-plugin",
            "nv-stx-cp-019-tikv-metadata",
            "nv-stx-testkit",
        ] {
            assert!(!scan.scope.contains(p), "{p}");
        }
        let all: BTreeSet<String> = ALLOWED_LITERALS_CEILING
            .iter()
            .map(|(l, _)| (*l).to_owned())
            .collect();
        assert_eq!(scan.literals_matched, all);
        let paths: Vec<&String> = scan.linker_paths.keys().collect();
        assert_eq!(paths, ["nv_stx_attest_bf3", "nv_stx_attest_tpm"]);
        // the paired negatives: the tool's source as a core crate, the member's under nv-stx-identity, `"generic tpm"`
        // outside #[cfg(test)], and the linker's crate path in another package
        let mut misses = Vec::new();
        let f = scan62(vec![
            src_pkg("nv-stx-kernel", "p-neg-kernel", &[("src/lib.rs", tool_src)]),
            src_pkg(
                "nv-stx-identity",
                "p-neg-identity",
                &[(
                    "src/lib.rs",
                    "pub struct Tpm20QuoteV1;\nfn t() { let _ = \"generic tpm\"; }\n",
                )],
            ),
            src_pkg(
                "nv-stx-agent",
                "p-neg-agent",
                &[(
                    "src/lib.rs",
                    "fn f() -> u8 { nv_stx_attest_tpm::PROVIDER }\n",
                )],
            ),
        ])
        .findings;
        for want in [
            "INV-WS-62: (c) nv-stx-kernel: src/lib.rs:1: identifier `tpm_probe`",
            "INV-WS-62: (d) nv-stx-kernel: src/lib.rs:1: product literal \"tpm2-quote\"",
            "INV-WS-62: (c) nv-stx-identity: src/lib.rs:1: identifier `Tpm20QuoteV1`",
            "INV-WS-62: (d) nv-stx-identity: src/lib.rs:2: product literal \"generic tpm\"",
            "INV-WS-62: (c) nv-stx-agent: src/lib.rs:1: identifier `nv_stx_attest_tpm`",
        ] {
            miss(&f, want, &mut misses);
        }
        assert_no_misses(&misses);
    }

    /// CT-WS-63 (INV-WS-62; plan-check M2, M6): the tables. PRESERVE: the committed tables pass. DENY, each one edit to
    /// `layers.toml` that would widen the check: a banned word, the prefix or a scope layer dropped below xtask's
    /// floor; an allowed literal added or allowed in another package beyond xtask's ceiling; an entry without a banned
    /// token; another linker; a member missing from the linker's `[artifacts]` row or outside L5; a word that no token
    /// can match. And an `nv-stx-attest-*` package that is not a member is refused (it would escape rule (a)).
    #[test]
    fn ct_ws_63_tables_floor_ceiling_and_registration() {
        let text = include_str!("../../../schemas/workspace/layers.toml");
        let table = |t: &str, w: &Workspace| {
            let mut f = Findings::default();
            check_attestation_table(w, &Layers::parse(t).unwrap(), &mut f);
            f
        };
        let none = Workspace::default();
        let f = table(text, &none);
        assert!(f.ok(), "{f:?}");
        let edit = |from: &str, to: &str| {
            assert!(
                text.contains(from),
                "the layers.toml text {from:?} moved; update this test"
            );
            text.replacen(from, to, 1)
        };
        let t = "INV-WS-62: [attestation-boundary]";
        let mut misses = Vec::new();
        for (changed, want) in [
            (
                edit("\"tpm\", \"tss\", \"pcr\"", "\"tpm\", \"pcr\""),
                format!("{t} banned-words lacks \"tss\", which xtask's floor keeps"),
            ),
            (
                edit("banned-prefixes = [\"tpm\"]", "banned-prefixes = []"),
                format!("{t} banned-prefixes lacks \"tpm\""),
            ),
            (
                edit("\"L1\", \"L2\", \"L2n\"", "\"L1\", \"L2n\""),
                format!("{t} scope-layers lacks \"L2\""),
            ),
            (
                edit(
                    "{ literal = \"tpm-vendor\", packages = [\"nv-stx-identity\"]",
                    "{ literal = \"tpm-vendor\", packages = [\"nv-stx-identity\", \"nv-stx-agent\"]",
                ),
                format!("{t} allowed literal \"tpm-vendor\" is allowed in nv-stx-agent, which xtask's ALLOWED_LITERALS_CEILING does not allow"),
            ),
            (
                edit(
                    "allowed-literals = [\n",
                    "allowed-literals = [\n  { literal = \"tpm-quote\", packages = [\"nv-stx-identity\"], reason = \"x\" },\n",
                ),
                format!("{t} allowed literal \"tpm-quote\" is not in xtask's ALLOWED_LITERALS_CEILING"),
            ),
            (
                edit(
                    "allowed-literals = [\n",
                    "allowed-literals = [\n  { literal = \"nv-stx-attest-bf3\", packages = [\"nv-stx-identity\"], reason = \"x\" },\n",
                ),
                format!("{t} allowed literal \"nv-stx-attest-bf3\" carries no banned token"),
            ),
            (
                edit("linker          = \"nv-stx-verifier\"", "linker          = \"nv-stx-console\""),
                format!("{t} linker is \"nv-stx-console\""),
            ),
            (
                edit("\"nv-stx-attest-tpm\", \"nv-stx-attest-bf3\"]   # only under", "\"nv-stx-attest-bf3\"]   # only under"),
                "INV-WS-62: [attestation-providers] member nv-stx-attest-tpm is not in the linker nv-stx-verifier's [artifacts] row".to_owned(),
            ),
            (
                edit("[attestation-providers]", "[attestation-providers]\n\"nv-stx-identity\" = \"x\""),
                "INV-WS-62: [attestation-providers] member nv-stx-identity is not an L5 provider".to_owned(),
            ),
            (
                edit("banned-prefixes = [\"tpm\"]", "banned-prefixes = [\"tpm\", \"tpm2\"]"),
                format!("{t} \"tpm2\" is not a non-empty run of lower-case letters"),
            ),
        ] {
            let f = table(&changed, &none);
            miss(&f, &want, &mut misses);
        }
        assert_no_misses(&misses);
        let unregistered = ws(vec![test_pkg(
            "nv-stx-attest-nitro",
            meta(Some("static")),
            &[],
        )]);
        assert!(table(text, &unregistered).has(
            "INV-WS-62: package nv-stx-attest-nitro is named like an attestation provider but is not an [attestation-providers] member"
        ));
        // the baked lists are the ones the contract registers (SEAM-01 §3.3 and INV-WS-62)
        assert_eq!(BANNED_WORDS_FLOOR.len(), 11);
        assert_eq!(BANNED_PREFIXES_FLOOR, ["tpm"]);
        assert_eq!(ALLOWED_LITERALS_CEILING.len(), 6);
        assert_eq!(ATTESTATION_LINKER, "nv-stx-verifier");
    }

    /// CT-WS-63 (INV-WS-62): an `allowed-literals` entry that matches no product site of its packages is stale and
    /// refused. PRESERVE: one product site per entry, each in its own package, leaves no finding at all. DENY: the
    /// verifier's site moved into `#[cfg(test)]`, and the identity sites moved to nv-stx-agent (where they are refused
    /// too, and do not count for the entry).
    #[test]
    fn ct_ws_63_a_stale_allowed_literal_is_refused() {
        let l = layers();
        let identity = |tag: &str, pkg: &str| {
            src_pkg(
                pkg,
                tag,
                &[(
                    "src/lib.rs",
                    "pub const A: &str = \"tpm-vendor\";\npub const B: &str = \"nv-stx-attest-tpm\";\n",
                )],
            )
        };
        let kms = || {
            src_pkg(
                "nv-stx-kms-proto",
                "s-kms",
                &[(
                    "src/lib.rs",
                    "pub const P: &str = \"kms-custody-tpm-bootstrap\";\n",
                )],
            )
        };
        let verifier =
            |src: &str| src_pkg("nv-stx-verifier", "s-verifier", &[("src/main.rs", src)]);
        let types = || {
            src_pkg(
                "nv-stx-types",
                "s-types",
                &[(
                    "src/platform.rs",
                    "pub const REC: &[&str] = &[\"bmc-redfish\"];\n",
                )],
            )
        };
        let platform = || {
            src_pkg(
                "nv-stx-platform",
                "s-platform",
                &[(
                    "src/descriptor.rs",
                    "pub enum ApiKind {\n    #[serde(rename = \"redfish\")]\n    BmcRest,\n}\n",
                )],
            )
        };
        let run = |pkgs: Vec<Pkg>| {
            let dirs: Vec<std::path::PathBuf> = pkgs.iter().map(|p| p.dir.clone()).collect();
            let f = check_attestation_boundary(&ws(pkgs), &l);
            for d in dirs {
                let _ = std::fs::remove_dir_all(d);
            }
            f
        };
        let product = "#[cfg(feature = \"provider-attest-tpm\")]\nfn f() {}\nfn main() {}\n";
        let f = run(vec![
            identity("s-identity", "nv-stx-identity"),
            kms(),
            types(),
            platform(),
            verifier(product),
        ]);
        assert!(f.ok(), "{f:?}");
        let in_test = "fn main() {}\n#[cfg(test)]\nmod tests {\n    #[cfg(feature = \"provider-attest-tpm\")]\n    fn f() {}\n}\n";
        let f = run(vec![
            identity("s-identity2", "nv-stx-identity"),
            kms(),
            types(),
            platform(),
            verifier(in_test),
        ]);
        assert!(
            f.has("INV-WS-62: [attestation-boundary] allowed literal \"provider-attest-tpm\" matches no product site of [\"nv-stx-verifier\"]"),
            "{f:?}"
        );
        assert_eq!(f.errors.len(), 1, "{f:?}");
        let f = run(vec![
            identity("s-agent", "nv-stx-agent"),
            kms(),
            types(),
            platform(),
            verifier(product),
        ]);
        for lit in ["tpm-vendor", "nv-stx-attest-tpm"] {
            assert!(
                f.has(&format!("INV-WS-62: [attestation-boundary] allowed literal {lit:?} matches no product site")),
                "{lit}: {f:?}"
            );
            assert!(f.has("INV-WS-62: (d) nv-stx-agent: src/lib.rs"), "{f:?}");
        }
        // DENY: the SEAM-26 selector name is allowed in nv-stx-types only; in another core package it is refused, and
        // the entry, with no site left in its own package, is stale
        let f = run(vec![
            identity("s-identity3", "nv-stx-identity"),
            kms(),
            src_pkg(
                "nv-stx-net",
                "s-net",
                &[(
                    "src/lib.rs",
                    "pub const REC: &[&str] = &[\"bmc-redfish\"];\n",
                )],
            ),
            platform(),
            verifier(product),
        ]);
        assert!(
            f.has("INV-WS-62: [attestation-boundary] allowed literal \"bmc-redfish\" matches no product site of [\"nv-stx-types\"]"),
            "{f:?}"
        );
        assert!(f.has("INV-WS-62: (d) nv-stx-net: src/lib.rs"), "{f:?}");
        // DENY (XO ruling (A) on #1570): "redfish" is allowed in nv-stx-platform only. With nv-stx-platform's own site
        // present (the entry satisfied), the same literal in another core package is still refused, and so is the
        // `Redfish` identifier, in nv-stx-platform itself too (the allowance covers the literal, never an identifier)
        let f = run(vec![
            identity("s-identity4", "nv-stx-identity"),
            kms(),
            types(),
            platform(),
            src_pkg(
                "nv-stx-agent",
                "s-agent-redfish",
                &[("src/lib.rs", "pub const KIND: &str = \"redfish\";\n")],
            ),
            src_pkg(
                "nv-stx-net",
                "s-net-redfish",
                &[("src/lib.rs", "pub enum ApiKind {\n    Redfish,\n}\n")],
            ),
            // S4.28 R2 (XO ruling: INV-WS-62 is not widened): a hosting name carrying the token, the BMC adapter's
            // pre-rename account, is refused in the core crate that holds the hosting tables
            src_pkg(
                "nv-stx-config",
                "s-config-redfish",
                &[(
                    "src/bootstrap.rs",
                    "pub const A: &str = \"nvstx-nvi11redfish\";\n",
                )],
            ),
            verifier(product),
        ]);
        assert!(f.has("INV-WS-62: (d) nv-stx-agent: src/lib.rs"), "{f:?}");
        assert!(
            f.has("INV-WS-62: (d) nv-stx-config: src/bootstrap.rs"),
            "{f:?}"
        );
        assert!(
            f.has("INV-WS-62: (c) nv-stx-net: src/lib.rs:2: identifier `Redfish`"),
            "{f:?}"
        );
        assert!(
            !f.has("allowed literal \"redfish\" matches no product site"),
            "{f:?}"
        );
        let f = run(vec![
            identity("s-identity5", "nv-stx-identity"),
            kms(),
            types(),
            src_pkg(
                "nv-stx-platform",
                "s-platform-ident",
                &[("src/descriptor.rs", "pub enum ApiKind {\n    Redfish,\n}\n")],
            ),
            verifier(product),
        ]);
        assert!(
            f.has("INV-WS-62: (c) nv-stx-platform: src/descriptor.rs:2: identifier `Redfish`"),
            "{f:?}"
        );
        // and with the literal only outside nv-stx-platform, the entry is stale
        assert!(
            f.has("INV-WS-62: [attestation-boundary] allowed literal \"redfish\" matches no product site of [\"nv-stx-platform\"]"),
            "{f:?}"
        );
    }

    /// CT-WS-63 (INV-WS-62 rule (d); check-security MED-1): a `#[cfg(test)]` on a struct field, an enum variant or a match
    /// arm excludes nothing, although [`cfg_test_spans`] (unchanged for its other callers) would give it the span of the
    /// NEXT item's braces. DENY: the product literals after each are refused. PRESERVE: a `#[cfg(test)]` on a `mod`, a
    /// `pub(crate) unsafe fn` behind a further attribute, an `impl` and a `pub async fn` still excludes its item, with
    /// the same spans as before.
    #[test]
    fn ct_ws_63_cfg_test_on_a_field_variant_or_arm_hides_no_product_literal() {
        let deny = "pub struct S {\n    #[cfg(test)]\n    a: u8,\n    b: u8,\n}\nimpl S {\n    pub fn f() -> &'static str { \"tpm-quote\" }\n}\npub enum E {\n    #[cfg(test)]\n    A,\n    B,\n}\npub fn g() -> &'static str { \"spdm-x\" }\npub fn h(x: u8) -> u8 {\n    match x {\n        #[cfg(test)]\n        0 => 1,\n        _ => 2,\n    }\n}\npub fn k() -> &'static str { \"pcr-y\" }\n";
        // the old span rule hides all three (that is the bypass), and the item rule gives none
        assert_eq!(cfg_test_spans(&scan_code(deny)).len(), 3);
        assert!(cfg_test_item_spans(&scan_code(deny)).is_empty());
        let f = scan62(vec![src_pkg(
            "nv-stx-identity",
            "m1-deny",
            &[("src/lib.rs", deny)],
        )])
        .findings;
        let mut misses = Vec::new();
        for (line, lit) in [(7, "tpm-quote"), (14, "spdm-x"), (22, "pcr-y")] {
            let want = format!(
                "INV-WS-62: (d) nv-stx-identity: src/lib.rs:{line}: product literal {lit:?}"
            );
            miss(&f, &want, &mut misses);
        }
        assert_no_misses(&misses);
        let keep = "pub struct Q;\n#[cfg(test)]\nmod tests {\n    fn t() -> &'static str { \"tpm-a\" }\n}\n#[cfg(test)]\n#[allow(dead_code)]\npub(crate) unsafe fn helper() -> &'static str { \"tpm-b\" }\n#[cfg(test)]\nimpl Q {\n    fn q() -> &'static str { \"tpm-c\" }\n}\n#[cfg(test)]\npub async fn w() -> &'static str { \"tpm-d\" }\n";
        assert_eq!(
            cfg_test_item_spans(&scan_code(keep)),
            cfg_test_spans(&scan_code(keep))
        );
        assert_eq!(cfg_test_item_spans(&scan_code(keep)).len(), 4);
        let f = scan62(vec![src_pkg(
            "nv-stx-identity",
            "m1-keep",
            &[("src/lib.rs", keep)],
        )])
        .findings;
        assert!(f.ok(), "{f:?}");
    }

    /// `p` with cargo targets (kind, name, path relative to its directory).
    fn with_targets(mut p: Pkg, targets: &[(&str, &str, &str)]) -> Pkg {
        p.targets = targets
            .iter()
            .map(|(kind, name, rel)| crate::workspace::Target {
                kind: vec![(*kind).to_owned()],
                name: (*name).to_owned(),
                src_path: p.dir.join(rel),
            })
            .collect();
        p
    }

    /// CT-WS-63 (INV-WS-62 rules (c) and (d); check-security MED-2 and LOW-1): every declared target root is read, and an
    /// include the follow refuses is a finding. DENY: a `[[bin]]` rooted in `tools/` (and its `mod` file there), a
    /// `[[bin]]` rooted in `tests/` (product code, though under `tests/`), a custom `build = "gen/build_script.rs"`, an
    /// unreadable target root, an `include!` of a missing file in `src/` and a computed `include!` in `build.rs`.
    /// PRESERVE: a `[[test]]` rooted in `harness/` (and its `mod` file) holds test literals, and a followable `include!`
    /// passes; paired, the same `harness/` root as a `[[bin]]` is refused.
    #[test]
    fn ct_ws_63_target_roots_and_unfollowable_includes_are_read() {
        let agent = with_targets(
            src_pkg(
                "nv-stx-agent",
                "m2-deny",
                &[
                    ("src/lib.rs", "include!(\"missing.in\");\n"),
                    (
                        "build.rs",
                        "fn main() {\n    include!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));\n}\n",
                    ),
                    (
                        "tools/run.rs",
                        "mod helper;\nfn main() { let _ = \"tpm-run\"; }\n",
                    ),
                    (
                        "tools/helper.rs",
                        "pub fn spdm_helper() {}\npub const H: &str = \"pcr-helper\";\n",
                    ),
                    ("tests/prod.rs", "fn main() { let _ = \"spdm-prod\"; }\n"),
                    (
                        "gen/build_script.rs",
                        "fn main() { let _ = \"tss-build\"; }\n",
                    ),
                ],
            ),
            &[
                ("lib", "nv_stx_agent", "src/lib.rs"),
                ("bin", "run", "tools/run.rs"),
                ("bin", "prod", "tests/prod.rs"),
                ("custom-build", "build-script-build", "gen/build_script.rs"),
                ("bin", "ghost", "bin/ghost.rs"),
            ],
        );
        let f = scan62(vec![agent]).findings;
        let mut misses = Vec::new();
        for want in [
            "INV-WS-62: (d) nv-stx-agent: tools/run.rs:2: product literal \"tpm-run\"",
            "INV-WS-62: (c) nv-stx-agent: tools/helper.rs:1: identifier `spdm_helper`",
            "INV-WS-62: (d) nv-stx-agent: tools/helper.rs:2: product literal \"pcr-helper\"",
            "INV-WS-62: (d) nv-stx-agent: tests/prod.rs:1: product literal \"spdm-prod\"",
            "INV-WS-62: (d) nv-stx-agent: gen/build_script.rs:1: product literal \"tss-build\"",
            "INV-WS-62: nv-stx-agent: target `ghost` root bin/ghost.rs cannot be read",
        ] {
            miss(&f, want, &mut misses);
        }
        for (prefix, body) in [
            (
                "INV-WS-62: nv-stx-agent: src/lib.rs: ",
                "names no readable file",
            ),
            ("INV-WS-62: nv-stx-agent: build.rs: ", "a computed"),
        ] {
            if !f
                .errors
                .iter()
                .any(|e| e.starts_with(prefix) && e.contains(body))
            {
                misses.push(format!("{prefix}… {body}\n    got: {:?}", f.errors));
            }
        }
        assert_no_misses(&misses);
        let harness = |kind: &str, tag: &str| {
            with_targets(
                src_pkg(
                    "nv-stx-identity",
                    tag,
                    &[
                        ("src/lib.rs", "include!(\"ok.in\");\n"),
                        ("src/ok.in", "pub fn fine() {}\n"),
                        (
                            "harness/t.rs",
                            "mod util;\n#[test]\nfn t() { let _ = \"tpm-harness\"; }\n",
                        ),
                        ("harness/util.rs", "pub const U: &str = \"spdm-util\";\n"),
                    ],
                ),
                &[
                    ("lib", "nv_stx_identity", "src/lib.rs"),
                    (kind, "t", "harness/t.rs"),
                ],
            )
        };
        let f = scan62(vec![harness("test", "m2-keep")]).findings;
        assert!(f.ok(), "{f:?}");
        let f = scan62(vec![harness("bin", "m2-pair")]).findings;
        let mut misses = Vec::new();
        for want in [
            "INV-WS-62: (d) nv-stx-identity: harness/t.rs:3: product literal \"tpm-harness\"",
            "INV-WS-62: (d) nv-stx-identity: harness/util.rs:1: product literal \"spdm-util\"",
        ] {
            miss(&f, want, &mut misses);
        }
        assert_no_misses(&misses);
    }

    /// CT-WS-63 (INV-WS-62 rules (c) and (d); #592 review B1): every out-of-line `mod x;` is followed from every scanned
    /// file, under the Reference's module rules. DENY (the two probe shapes of the review, then the other resolution
    /// rules): a `[lib] path = "lib.rs"` at the package root with `mod quote;` (`quote.rs` holds `Tpm20Quote` and
    /// `"tpm-quote"`); a `build.rs` with `mod gen;` (`gen.rs` holds `spdm_gen` and `"tpm-gen"`); a nested `quote/inner.rs`
    /// (a non-`mod.rs` file nests below its stem); `outer/deep.rs` declared inside an inline `mod outer { }`; a
    /// `viadir/mod.rs` and its `viadir/leaf.rs`; a module that resolves to no file; one whose file leaves the package; a
    /// renamed include macro and an inline-module `#[path]` in `tests/` (refused in all scanned code, review A2).
    /// PRESERVE: the same shapes with clean names pass, as do a plain `#[path]` module (followed as an include, its
    /// default file never required), a `cfg_attr(…, path = …)` module without a default file, and a literal in a
    /// `#[cfg(test)] mod` file beside a package-root `lib.rs`; paired, the same file without `#[cfg(test)]` is refused.
    #[test]
    fn ct_ws_63_out_of_line_modules_are_followed() {
        let agent = with_targets(
            src_pkg(
                "nv-stx-agent",
                "b1-deny",
                &[
                    (
                        "lib.rs",
                        "mod quote;\nmod outer {\n    pub mod deep;\n}\nmod viadir;\nmod ghost;\n",
                    ),
                    (
                        "quote.rs",
                        "pub struct Tpm20Quote;\npub const Q: &str = \"tpm-quote\";\nmod inner;\n",
                    ),
                    ("quote/inner.rs", "pub fn spdm_inner() {}\n"),
                    ("outer/deep.rs", "pub const D: &str = \"pcr-deep\";\n"),
                    ("viadir/mod.rs", "pub fn tss_dir() {}\nmod leaf;\n"),
                    ("viadir/leaf.rs", "pub fn esys_leaf() {}\n"),
                    ("build.rs", "mod gen;\nfn main() {}\n"),
                    (
                        "gen.rs",
                        "pub fn spdm_gen() {}\npub const G: &str = \"tpm-gen\";\n",
                    ),
                    (
                        "tests/t.rs",
                        "use std::include as inc;\nmod m {\n    #[path = \"x.rs\"]\n    mod x;\n}\n",
                    ),
                    ("tests/x.rs", "\n"),
                ],
            ),
            &[
                ("lib", "nv_stx_agent", "lib.rs"),
                ("custom-build", "build-script-build", "build.rs"),
                ("test", "t", "tests/t.rs"),
            ],
        );
        let outside = std::env::temp_dir().join(format!(
            "nvstx-ct-ws-63-b1-outside-{}.rs",
            std::process::id()
        ));
        std::fs::write(&outside, "pub fn pcr_outside() {}\n").unwrap();
        let esc = with_targets(
            src_pkg("nv-stx-identity", "b1-escape", &[("lib.rs", "mod away;\n")]),
            &[("lib", "nv_stx_identity", "lib.rs")],
        );
        std::os::unix::fs::symlink(&outside, esc.dir.join("away.rs")).unwrap();
        let f = scan62(vec![agent, esc]).findings;
        let _ = std::fs::remove_file(&outside);
        let mut misses = Vec::new();
        for want in [
            "INV-WS-62: (c) nv-stx-agent: quote.rs (module reached from lib.rs):1: identifier `Tpm20Quote`",
            "INV-WS-62: (d) nv-stx-agent: quote.rs (module reached from lib.rs):2: product literal \"tpm-quote\"",
            "INV-WS-62: (c) nv-stx-agent: gen.rs (module reached from build.rs):1: identifier `spdm_gen`",
            "INV-WS-62: (d) nv-stx-agent: gen.rs (module reached from build.rs):2: product literal \"tpm-gen\"",
            "INV-WS-62: (c) nv-stx-agent: quote/inner.rs (module reached from lib.rs):1: identifier `spdm_inner`",
            "INV-WS-62: (d) nv-stx-agent: outer/deep.rs (module reached from lib.rs):1: product literal \"pcr-deep\"",
            "INV-WS-62: (c) nv-stx-agent: viadir/mod.rs (module reached from lib.rs):1: identifier `tss_dir`",
            "INV-WS-62: (c) nv-stx-agent: viadir/leaf.rs (module reached from lib.rs):1: identifier `esys_leaf`",
        ] {
            miss(&f, want, &mut misses);
        }
        for (prefix, body) in [
            (
                "INV-WS-62: nv-stx-agent: lib.rs: module `ghost` declared in ",
                "resolves to no file",
            ),
            (
                "INV-WS-62: nv-stx-identity: lib.rs: module `away` declared in ",
                "outside the package (fail closed)",
            ),
            (
                "INV-WS-62: nv-stx-agent: tests/t.rs: ",
                "a renamed include macro (`use … include as …`) in test code",
            ),
            (
                "INV-WS-62: nv-stx-agent: tests/t.rs: ",
                "a #[path] inside an inline module in test code",
            ),
        ] {
            if !f
                .errors
                .iter()
                .any(|e| e.starts_with(prefix) && e.contains(body))
            {
                misses.push(format!("{prefix}… {body}\n    got: {:?}", f.errors));
            }
        }
        assert_no_misses(&misses);
        // PRESERVE: the same shapes with clean names, a plain #[path] module, a cfg_attr path module without a
        // default file, and a #[cfg(test)] module's literal
        let clean = |test_attr: &str, tag: &str| {
            with_targets(
                src_pkg(
                    "nv-stx-agent",
                    tag,
                    &[
                        (
                            "lib.rs",
                            &format!(
                                "mod quote;\nmod outer {{\n    pub mod deep;\n}}\nmod viadir;\n#[path = \"elsewhere/p.rs\"]\nmod q;\n#[cfg_attr(unix, path = \"alt.rs\")]\nmod opt;\n{test_attr}mod checks;\n"
                            ),
                        ),
                        ("quote.rs", "pub struct Quote;\nmod inner;\n"),
                        ("quote/inner.rs", "pub fn inner() {}\n"),
                        ("outer/deep.rs", "pub const D: &str = \"deep\";\n"),
                        ("viadir/mod.rs", "mod leaf;\n"),
                        ("viadir/leaf.rs", "pub fn leaf() {}\n"),
                        ("elsewhere/p.rs", "pub fn p() {}\n"),
                        ("alt.rs", "pub fn alt() {}\n"),
                        ("checks.rs", "const T: &str = \"generic tpm\";\n"),
                        ("build.rs", "mod gen;\nfn main() {}\n"),
                        ("gen.rs", "pub fn generate() {}\n"),
                    ],
                ),
                &[
                    ("lib", "nv_stx_agent", "lib.rs"),
                    ("custom-build", "build-script-build", "build.rs"),
                ],
            )
        };
        let f = scan62(vec![clean("#[cfg(test)]\n", "b1-keep")]).findings;
        assert!(f.ok(), "{f:?}");
        let f = scan62(vec![clean("", "b1-pair")]).findings;
        let mut misses = Vec::new();
        miss(
            &f,
            "INV-WS-62: (d) nv-stx-agent: checks.rs (module reached from lib.rs):1: product literal \"generic tpm\"",
            &mut misses,
        );
        assert_no_misses(&misses);
        assert_eq!(f.errors.len(), 1, "{f:?}");
    }

    /// CT-WS-63 (INV-WS-62; SEAM-16 CT-EXT-92 "The real workspace is green after the move"): the real tree passes, and
    /// not vacuously. The scope holds the core packages that carry the registered strings, every `allowed-literals`
    /// entry matched a product site of its own packages (no stale entry), and the linker's crate-path exemption was
    /// used for both providers. This proves consistency with the scanner only; the independent inventory
    /// (`tools/fixture-ref/attestation_inventory.py`, its result in the verification manifest) is the second source.
    #[test]
    fn ct_ws_63_real_tree_is_green_and_not_vacuous() {
        let root = crate::root();
        let w = Workspace::load(&root).expect("workspace loads (harness)");
        let l = Layers::load(&root).expect("layers.toml loads (harness)");
        let scan = attestation_scan(&w, &l);
        assert!(scan.findings.ok(), "{:?}", scan.findings);
        for p in [
            "nv-stx-identity",
            "nv-stx-kms-core",
            "nv-stx-kms-proto",
            "nv-stx-verifier",
            "nv-stx-agent",
            "nv-stx-lb",
            "nv-stx-storage",
            "nv-stx-kms",
            "nv-stx-console",
            "nv-stxctl",
            "nv-stx-kernel",
            "nv-stx-plugin-sdk",
            "nv-stx-nvidia",
        ] {
            assert!(scan.scope.contains(p), "{p} is out of scope");
        }
        for p in [
            TPM,
            BF3,
            "xtask",
            "nv-stx-testkit",
            "nv-stx-scenarios",
            "nv-stx-plugin",
        ] {
            assert!(!scan.scope.contains(p), "{p} is in scope");
        }
        let listed: BTreeSet<String> = l
            .attestation_boundary
            .allowed_literals
            .iter()
            .map(|a| a.literal.clone())
            .collect();
        assert_eq!(listed.len(), 6, "the committed allowlist");
        assert_eq!(scan.literals_matched, listed);
        for c in ["nv_stx_attest_tpm", "nv_stx_attest_bf3"] {
            assert!(
                scan.linker_paths.get(c).is_some_and(|&n| n >= 1),
                "{c}: {:?}",
                scan.linker_paths
            );
        }
        // #592 B1: the module follow ran on the real tree: it resolved the out-of-line `mod x;` declarations of the
        // in-scope crates, nv-stx-identity's and nv-stx-agent's among them (290 module files on 4 November 2026)
        assert!(
            scan.module_files.len() >= 250,
            "{} module files followed",
            scan.module_files.len()
        );
        for p in ["nv-stx-identity", "nv-stx-agent"] {
            assert!(
                scan.module_files.iter().any(|(n, _)| n == p),
                "no module of {p} followed"
            );
        }
        let members: Vec<&String> = l.attestation_providers.keys().collect();
        assert_eq!(members, [BF3, TPM]);
        let f = check_attestation_boundary(&w, &l);
        assert!(f.ok(), "{f:?}");
    }

    /// CT-WS-65, nv-stx7 MED-1 on #614 (SEAM-01 0.53): a generic parameter or a type named after `TypedId`, a DM
    /// registry name or an issuer marker passed all three scans, since they compare names. DENY: nv-stx7's probes as
    /// written (the agent drawing `sk_…` and `cm_…` through `Agent`/`RequestKind` and `NodeKind` parameters; the kernel's
    /// `probe614_draw<Storage, K>`), each declaration form (fn, struct, enum, union, trait, type, GAT, impl, const,
    /// where-clause list, pasted), associated types (`type NodeKind = K;` and `TypedId::<T::NodeKind>`), free aliases,
    /// and projections into `ids::mint`. PRESERVE: ordinary generics (`K: IssuedBy<Lb>`, `T`, lifetimes, `for<'a>`),
    /// SEAM-13's associated `type NodeId`, lb's test alias `type Storage`, and the planned lb draw.
    #[test]
    fn ct_ws_65_generic_and_type_names_cannot_shadow_markers_or_kinds() {
        let l = layers();
        let agent = |src: &str| mint_scan("nv-stx-agent", "tests/p.rs", src, true, &l);
        for (src, needles) in [
            (
                "fn draw<Agent: Issuer, RequestKind: IssuedBy<Agent>>(e: &mut E) -> R { ids::mint::<Agent, RequestKind>(e) }",
                &[
                    "generic parameter named Agent",
                    "generic parameter named RequestKind",
                ][..],
            ),
            (
                "fn gen_any<NodeKind: IdKind>(e: &mut E) -> R { TypedId::<NodeKind>::generate(e) }",
                &["generic parameter named NodeKind"],
            ),
            (
                "fn g<TypedId: Gen>(e: &mut E) -> R { TypedId::generate(e) }",
                &["generic parameter named TypedId"],
            ),
            (
                "fn g<CommitId: Gen>(e: &mut E) -> R { CommitId::generate(e) }",
                &["generic parameter named CommitId, which shadows the DM registry alias"],
            ),
            (
                "struct W<Lb>(PhantomData<Lb>);",
                &["generic parameter named Lb"],
            ),
            ("enum En<Kms> { A(Kms) }", &["generic parameter named Kms"]),
            (
                "union U<Storage: Copy> { a: Storage }",
                &["generic parameter named Storage"],
            ),
            (
                "trait Tr<NodeKind> {}",
                &["generic parameter named NodeKind"],
            ),
            (
                "impl<RequestKind: IdKind> Tr for W<RequestKind> {}",
                &["generic parameter named RequestKind"],
            ),
            (
                "type A<CommitKind> = Vec<CommitKind>;",
                &["generic parameter named CommitKind"],
            ),
            (
                "trait D { type K<Agent>; }",
                &["generic parameter named Agent"],
            ),
            (
                "fn f<const Lb: usize>() {}",
                &["generic parameter named Lb"],
            ),
            (
                "fn f<'a, T, Agent: Issuer>() where Agent: Clone {}",
                &["generic parameter named Agent"],
            ),
            (
                "macro_rules! m { ($g:ident) => { fn gen<$g: IdKind>(e: &mut E) -> R { TypedId::<NodeKind>::generate(e) } } }",
                &["generic parameter $g whose name a macro pastes"],
            ),
            (
                "trait D { type NodeKind: IdKind; }",
                &["associated type NodeKind"],
            ),
            (
                "impl<K: IdKind> D for W<K> { type NodeKind = K; }",
                &["associated type NodeKind"],
            ),
            (
                "fn f<T: D>(e: &mut E) -> R { TypedId::<T::NodeKind>::generate(e) }",
                &["an associated type as the kind"],
            ),
            ("type TypedId = u8;", &["a type alias TypedId"]),
            (
                "type NodeId = <CommitKind as Tr>::Id;",
                &["a type alias NodeId, which shadows the DM registry alias"],
            ),
            (
                "impl W { fn f() { type NodeId = <CommitKind as Tr>::Id; } }",
                &["a type alias NodeId"],
            ),
            ("trait I { type Agent; }", &["associated type Agent"]),
            (
                "macro_rules! t { ($n:ident) => { type $n = u8; } }",
                &["a name a macro pastes"],
            ),
            (
                "fn f<T: I>(e: &mut E) -> R { ids::mint::<Agent, T::RequestKind>(e) }",
                &["with an associated type as the issuer or kind"],
            ),
        ] {
            let e = agent(src);
            for n in needles {
                assert!(
                    e.iter().any(|x| x.contains(n)),
                    "no `{n}` for {src}: {e:#?}"
                );
            }
        }
        // the kernel funnel: nv-stx7's product-code probe, and the funnel file itself
        let k = kernel_funnel_violations(
            "src/lib.rs",
            "pub fn probe614_draw<Storage: ids::Issuer, K: ids::IssuedBy<Storage>>(e: &mut E) -> R { ids::mint::<Storage, K>(e) }",
            false,
            &l,
        );
        assert!(
            k.iter()
                .any(|x| x.contains("generic parameter named Storage")),
            "{k:#?}"
        );
        let real_ids = include_str!("../../../crates/nv-stx-kernel/src/ids.rs");
        let k = kernel_funnel_violations(
            KERNEL_IDS,
            &format!("{real_ids}\nfn helper<Lb: Issuer>() {{}}\n"),
            false,
            &l,
        );
        assert!(
            k.iter().any(|x| x.contains("generic parameter named Lb")),
            "{k:#?}"
        );
        // PRESERVE
        for (pkg, rel, src) in [
            ("nv-stx-lb", "src/lib.rs", "fn bound<K: IssuedBy<Lb>>() {}"),
            ("nv-stx-lb", "src/lib.rs", "fn f<T>(x: T) -> T { x }"),
            ("nv-stx-lb", "src/lib.rs", "impl<K: IdKind> Tr for W<K> {}"),
            ("nv-stx-lb", "src/lib.rs", "struct S<'a, T: 'a>(&'a T);"),
            (
                "nv-stx-lb",
                "src/lib.rs",
                "fn f<A>() where A: IssuedBy<Lb> {}",
            ),
            (
                "nv-stx-lb",
                "src/lib.rs",
                "fn f<F>(g: F) where F: for<'a> Fn(&'a u8) {}",
            ),
            (
                "nv-stx-lb",
                "src/lib.rs",
                "fn draw(e: &mut E) -> R { ids::mint::<Lb, ScopedCapabilityKind>(e) }",
            ),
            (
                "nv-stx-lb",
                "src/lib.rs",
                "fn t(x: TypedId<RequestKind>) -> Option<CommitId> { None }",
            ),
            (
                "nv-stx-identity",
                "src/evidence.rs",
                "pub trait IdentityTypes { type NodeId: Clone; type ChallengeId: Clone; }\nimpl IdentityTypes for T { type NodeId = u32; type ChallengeId = u64; }",
            ),
            (
                "nv-stx-lb",
                "tests/ct_ffi_11_artifact.rs",
                "type Storage = std::thread::JoinHandle<acceptor::Report>;",
            ),
        ] {
            let test = !rel.starts_with("src/");
            let e = mint_scan(pkg, rel, src, test, &l);
            assert!(e.is_empty(), "{pkg} {src}: {e:#?}");
        }
    }

    /// CT-WS-65, /check-security MED-1 on #614 (SEAM-01 0.53): the nested-macro dollar escape. `outer!($)` hands `$` to
    /// a transcriber that defines `inner`, whose `$d a :: generate($d e)` the scans read as a literal `a::generate`.
    /// DENY: the probe (refused twice: the nested definition and the lone `$`), a lone `$` passed alone, and a `$`
    /// that starts nothing, in a package and in the kernel. PRESERVE: metavariables, repetitions, `$crate` and
    /// nv-stx-metadata's `type Key = $key;` impl macro.
    #[test]
    fn ct_ws_65_nested_macro_dollar_escape_is_refused() {
        let l = layers();
        let probe = "macro_rules! outer { ($d:tt) => { macro_rules! inner { ($d a:ident; $d e:expr) => { $d a :: generate($d e) } } } }\nouter!($);\nfn f(e: &mut E) -> R { inner!(CommitId; e) }";
        for (src, needle) in [
            (probe, "inside a macro transcriber"),
            (probe, "outside every macro_rules!"),
            ("fn f() { outer!($); }", "outside every macro_rules!"),
            ("macro_rules! m { () => { $$ } }", "starts no metavariable"),
        ] {
            let e = token_paste_violations("nv-stx-agent", src, &l);
            assert!(
                e.iter().any(|x| x.contains(needle)),
                "no `{needle}` for {src}: {e:#?}"
            );
        }
        let k = kernel_funnel_violations("src/lib.rs", probe, false, &l);
        assert!(
            k.iter().any(|x| x.contains("inside a macro transcriber")),
            "{k:#?}"
        );
        for src in [
            "macro_rules! d { ($t:ident) => { $t::default() } }",
            "macro_rules! r { ($($x:expr),* $(,)?) => { vec![$($x),*] } }",
            "macro_rules! c { () => { $crate::x::y() } }",
            "macro_rules! k { ($key:ty) => { impl Tr for W { type Key = $key; } } }",
        ] {
            let e = token_paste_violations("nv-stx-agent", src, &l);
            assert!(e.is_empty(), "{src}: {e:#?}");
        }
    }

    /// CT-WS-65, nv-stx7 L1 on #614 (SEAM-01 0.53): `src/ids.rs` is exempt from the funnel's own scans, so its product
    /// code holds one function, `pub fn mint`, and one route to `TypedId::generate`, inside it. PRESERVE: the committed
    /// file. DENY: a second public function drawing any kind, a draw outside `mint`, and a private `mint`.
    #[test]
    fn ct_ws_65_the_funnel_file_holds_only_mint() {
        let l = layers();
        let real = include_str!("../../../crates/nv-stx-kernel/src/ids.rs");
        assert_eq!(kernel_ids_shape_violations(real, &l), Vec::<String>::new());
        assert_eq!(
            kernel_funnel_violations(KERNEL_IDS, real, false, &l),
            Vec::<String>::new()
        );
        let extra = format!(
            "{real}\npub fn draw_any<K: KernelIssued>(e: &mut impl IdEntropy) -> Result<TypedId<K>, DomainError> {{ TypedId::generate(e) }}\n"
        );
        let e = kernel_ids_shape_violations(&extra, &l);
        assert!(
            e.iter().any(|x| x.contains("declares 2 function(s)")),
            "{e:#?}"
        );
        assert!(
            e.iter()
                .any(|x| x.contains("reaches TypedId::generate 2 time(s)")),
            "{e:#?}"
        );
        let outside =
            format!("{real}\nconst _: () = {{ let _ = TypedId::<CommitKind>::generate; }};\n");
        let e = kernel_ids_shape_violations(&outside, &l);
        assert!(
            e.iter()
                .any(|x| x.contains("reaches TypedId::generate 2 time(s)")),
            "{e:#?}"
        );
        assert!(
            real.contains("pub fn mint<"),
            "the minter moved; update this test"
        );
        let private = real.replace("pub fn mint<", "fn mint<");
        let e = kernel_ids_shape_violations(&private, &l);
        assert!(
            e.iter().any(|x| x.contains("exactly one, `pub fn mint`")),
            "{e:#?}"
        );
        // /check-your-work on #614: a re-export and an exported macro declare no function and no second draw, yet
        // hand out the minter with a fixed issuer (the macro compiled in nv-stx-agent and passed check-layers)
        for add in [
            "pub use self::mint as draw;",
            "#[macro_export]\nmacro_rules! draw_sk { ($e:expr) => { $crate::ids::mint::<$crate::ids::Lb, ::nv_stx_types::id::ScopedCapabilityKind>($e) }; }",
        ] {
            let e = kernel_ids_shape_violations(&format!("{real}\n{add}\n"), &l);
            assert!(
                e.iter()
                    .any(|x| x.contains("names `mint` 2 time(s) in product code")),
                "{add}: {e:#?}"
            );
        }
        // PRESERVE: `mint` in a comment or a `#[cfg(test)]` item is not product code
        let tested = format!(
            "{real}\n// pub use self::mint as draw;\n#[cfg(test)]\nmod more {{ use super::mint as m; }}\n"
        );
        assert_eq!(
            kernel_ids_shape_violations(&tested, &l),
            Vec::<String>::new()
        );
    }

    /// CT-WS-65, /check-security LOW-1 on #614 (SEAM-01 0.53): `check()` reads every target `cargo metadata` lists,
    /// not only `src/`, `examples/`, `tests/` and `benches/`. DENY: an `[[example]] path = "probe/t1.rs"` of the agent
    /// whose `mod helper;` calls `CommitId::generate`. PRESERVE: the same tree without the example target (the
    /// directory walk alone never reads `probe/`), and a `#[path]` module declaration left to the include follow.
    #[test]
    fn ct_ws_65_every_target_root_is_scanned() {
        let l = layers();
        let call = |s: &str| format!("fn f() {{ let mut e = E; {s} }}\n");
        let root = pkg_dir(
            "ws65-targets",
            &[
                ("agent/src/lib.rs", "pub fn ok() {}\n"),
                (
                    "agent/probe/t1.rs",
                    "mod helper;\n#[path = \"other.rs\"]\nmod other;\nfn main() {}\n",
                ),
                (
                    "agent/probe/helper.rs",
                    &call("let _ = CommitId::generate(&mut e);"),
                ),
                ("agent/probe/other.rs", "fn clean() {}\n"),
            ],
        );
        let mut p = tree_pkg(&root, "nv-stx-agent", "agent");
        let target = |kind: &str, path: &str| crate::workspace::Target {
            kind: vec![kind.to_owned()],
            name: kind.to_owned(),
            src_path: root.join("agent").join(path),
        };
        p.targets = vec![
            target("lib", "src/lib.rs"),
            target("example", "probe/t1.rs"),
        ];
        let files: Vec<String> = target_module_files(&root.join("agent/probe/t1.rs"))
            .into_iter()
            .map(|(f, _)| f.to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 2, "{files:?}");
        assert!(
            files.iter().any(|f| f.ends_with("probe/helper.rs")),
            "{files:?}"
        );
        let f = mint_findings(&check(&ws(vec![p.clone()]), &l));
        assert!(
            f.iter()
                .any(|x| x.contains("probe/helper.rs") && x.contains("generates CommitId")),
            "{f:#?}"
        );
        p.targets.truncate(1);
        let f = mint_findings(&check(&ws(vec![p]), &l));
        assert!(!f.iter().any(|x| x.contains("probe/")), "{f:#?}");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// CT-WS-65, nv-stx7 L3 on #614 (SEAM-01 0.53): a walked file pulled in by `#[path]` is read again under its
    /// includer's identity. DENY: the helper binary's `#[path = "../node.rs"] mod node;` compiles the agent's
    /// `NodeId::generate` as nv-stx-helper, which holds no grant. PRESERVE: the agent's own `src/node.rs` alone.
    #[test]
    fn ct_ws_65_path_into_another_identity_is_read_as_the_includer() {
        let l = layers();
        let node = "fn activate() { let mut e = E; let _ = NodeId::generate(&mut e); }\n";
        let root = pkg_dir(
            "ws65-helper-path",
            &[
                ("agent/src/main.rs", "mod node;\nfn main() {}\n"),
                ("agent/src/node.rs", node),
                (
                    "agent/src/bin/nv-stx-helper.rs",
                    "#[path = \"../node.rs\"]\nmod node;\nfn main() {}\n",
                ),
            ],
        );
        let p = tree_pkg(&root, "nv-stx-agent", "agent");
        let f = mint_findings(&check(&ws(vec![p]), &l));
        assert!(
            f.iter().any(|x| x.contains("nv-stx-helper")
                && x.contains("included from src/bin/nv-stx-helper.rs")
                && x.contains("NodeId")),
            "{f:#?}"
        );
        let _ = std::fs::remove_file(root.join("agent/src/bin/nv-stx-helper.rs"));
        let p = tree_pkg(&root, "nv-stx-agent", "agent");
        let f = mint_findings(&check(&ws(vec![p]), &l));
        assert_eq!(f, Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// CT-WS-65, /check-security MED-1a on #614 (SEAM-01 0.53, plan §17.2 T1): a bracket inside a generic list or a
    /// turbofish (`[u8; 1]`, `{ 1 }`, `Fn(A, B)`) no longer ends the read, so the names after it are seen, and a list
    /// the scan cannot read is refused. DENY: a shadowing parameter after each bracket form, a turbofish whose kind
    /// follows `[u8; 1]`, and the macro-repetition list `impl<$($k: IdKind),*>` (/check-your-plan MED-3). PRESERVE:
    /// `const N` with `Into<[u8; N]>`, a const block inside a bracket, and an empty list `<>`.
    #[test]
    fn ct_ws_65_bracketed_generic_arguments_are_read() {
        let l = layers();
        let lb = |src: &str| mint_scan("nv-stx-lb", "src/lib.rs", src, false, &l);
        for src in [
            "fn g<X: Into<[u8;1]>, NodeKind: IdKind>() {}",
            "fn g<X: C<{1}>, NodeKind: IdKind>() {}",
            "fn g<F: Fn(A, B), NodeKind: IdKind>() {}",
            "struct S<X: Into<[u8; { 1 }]>, NodeKind>(X, NodeKind);",
        ] {
            let e = lb(src);
            assert!(
                e.iter()
                    .any(|x| x.contains("generic parameter named NodeKind")),
                "{src}: {e:#?}"
            );
        }
        let e = lb("fn f(e: &mut E) { let x = generate::<[u8;1], CommitId>(&mut e); }");
        assert!(
            e.iter().any(|x| x.contains("a free-function route")),
            "turbofish after [u8;1]: {e:#?}"
        );
        let e = lb(
            "macro_rules! m { ($($k:ident),*) => { impl<$($k: IdKind),*> Tr for W<$($k),*> {} } }",
        );
        assert!(
            e.iter()
                .any(|x| x.contains("generic parameter list check-layers cannot read")),
            "{e:#?}"
        );
        for src in [
            "fn f<const N: usize, T: Into<[u8; N]>>() {}",
            "fn f<const N: usize, T: Into<[u8; { N }]>>() {}",
            "fn f<>() {}",
            "fn f(e: &mut E) { let x = g::<[u8; 1], u8>(); }",
        ] {
            let e = lb(src);
            assert!(e.is_empty(), "{src}: {e:#?}");
        }
    }

    /// CT-WS-65, /check-security MED-1b on #614 (SEAM-01 0.53, plan §17.2 T2): an attribute before a generic parameter
    /// hides nothing. DENY: `#[cfg(all())] Agent`. PRESERVE: `#[cfg(all())] T`.
    #[test]
    fn ct_ws_65_attributed_generic_parameters_are_read() {
        let l = layers();
        let e = mint_scan(
            "nv-stx-agent",
            "src/lib.rs",
            "fn draw<#[cfg(all())] Agent: Issuer, T>() {}",
            false,
            &l,
        );
        assert!(
            e.iter()
                .any(|x| x.contains("generic parameter named Agent")),
            "{e:#?}"
        );
        let e = mint_scan(
            "nv-stx-agent",
            "src/lib.rs",
            "fn f<#[cfg(all())] T, #[cfg(any())] 'a>() {}",
            false,
            &l,
        );
        assert!(e.is_empty(), "{e:#?}");
    }

    /// CT-WS-65, /check-security LOW-1 on #614 (SEAM-01 0.53, plan §17.2 T3; /check-your-plan MED-2): parentheses
    /// around the implementing type hide it from neither `Self::generate` scan nor the sealed-constructor scan. DENY:
    /// `for (CommitId)`, `for ((CommitId))`, `for(CommitId)` and a pasted `for ($t)`. PRESERVE: `for (Local)`.
    #[test]
    fn ct_ws_65_parenthesized_impl_type_is_read() {
        let l = layers();
        let body = "{ fn n(e: &mut E) -> Self { Self::generate(e).unwrap() } }";
        for ty in ["(CommitId)", "((CommitId))", "(CommitId )"] {
            for sep in [" ", ""] {
                let src = format!("impl Mine for{sep}{ty} {body}");
                let e = mint_scan("nv-stx-lb", "src/lib.rs", &src, false, &l);
                assert!(
                    e.iter()
                        .any(|x| x.contains("Self::generate inside an impl")),
                    "{src}: {e:#?}"
                );
            }
        }
        let pasted = format!("macro_rules! g {{ ($t:ty) => {{ impl Mine for ($t) {body} }} }}");
        let e = mint_scan("nv-stx-lb", "src/lib.rs", &pasted, false, &l);
        assert!(
            e.iter()
                .any(|x| x.contains("Self::generate inside an impl")),
            "{pasted}: {e:#?}"
        );
        let local = format!("impl Mine for (Local) {body}");
        let e = mint_scan("nv-stx-lb", "src/lib.rs", &local, false, &l);
        assert!(e.is_empty(), "{local}: {e:#?}");
        // the sealed-constructor scan's "an impl for the type" form
        for src in [
            "impl Tr for (MetadataScope) { fn f() -> Self { Self::for_test(p) } }",
            "impl Tr for(MetadataScope) { fn f() -> Self { Self::for_test(p) } }",
        ] {
            let s = sealed_ctor_sites(src, "MetadataScope", "for_test");
            assert!(
                s.iter().any(|(_, f)| *f == "an impl for the type"),
                "{src}: {s:?}"
            );
        }
        let s = sealed_ctor_sites(
            "impl Tr for (Local) { fn f() -> Self { Self::for_test(p) } }",
            "MetadataScope",
            "for_test",
        );
        assert!(s.is_empty(), "{s:?}");
    }

    /// CT-WS-65 (SEAM-01 0.62; /check-security MED-1 and MED-2 on #614, nv-stx7's N1; plan
    /// `SEAM-01-0.53-followups-plan.md` §4): impl headers and type aliases are read with their brackets.
    /// DENY 1-5: `Self::generate` and `<Self…>::generate` inside an impl for a registry type whose header holds a
    /// bracketed `;` or `{`, a where clause, or a reference. DENY 8 and 11: aliases with a parenthesised right-hand side,
    /// nested `>` in their generics or a where clause, and `X::generate` on an alias the scan cannot resolve. DENY 6,
    /// 7, 9 and 10: the same readers in the sealed-constructor and issuer-marker scans. DENY 12: the alias reader in
    /// the token-paste rule on free aliases of a pasted type. PRESERVE: the same shapes for a local type, `impl` in
    /// parameter and return position, tuples and declarations, and an HRTB in a where clause.
    #[test]
    fn ct_ws_65_bracketed_impl_headers_and_aliases_are_read() {
        let l = layers();
        let gen_refused = |src: &str, needle: &str| {
            let e = mint_call_violations("nv-stx-lb", src, &l);
            assert!(e.iter().any(|x| x.contains(needle)), "{src}: {e:#?}");
        };
        let gen_clean = |src: &str| {
            let e = mint_call_violations("nv-stx-lb", src, &l);
            assert!(e.is_empty(), "{src}: {e:#?}");
        };
        let body = "{ fn n(e: &mut E) -> Self { Self::generate(e).unwrap() } }";
        let inside = "Self::generate inside an impl";
        // DENY 1-4 (MED-1a; DENY 4 is new in 0.62)
        for header in [
            "impl Tr<[u8; 2]> for CommitId",
            "impl<T> Tr for CommitId where [(); 1]: Sized",
            "impl Tr<{ 1 }> for CommitId",
            "impl Tr for &CommitId",
            "impl<'a> Tr for &'a mut CommitId",
            "impl Tr<[u8; 2]> for nv_stx_types::id::CommitId",
        ] {
            gen_refused(&format!("{header} {body}"), inside);
        }
        // a pasted type behind a bracketed header, `path::$t` and `$crate::X` (P6f)
        for header in [
            "impl Tr<[u8; 2]> for $t",
            "impl Tr for path::$t",
            "impl Tr for $crate::CommitId",
        ] {
            gen_refused(
                &format!("macro_rules! g {{ ($t:ty) => {{ {header} {body} }} }}"),
                inside,
            );
        }
        // DENY 5 (MED-1b)
        for call in [
            "<Self>::generate(e)",
            "< Self >::generate(e)",
            "<Self as Tr>::generate(e)",
        ] {
            gen_refused(
                &format!(
                    "impl Tr for CommitId {{ fn n(e: &mut E) -> Self {{ {call}.unwrap() }} }}"
                ),
                "a qualified path <Self…>::generate inside an impl",
            );
        }
        // DENY 8 (MED-2; 8e is a regression guard, refused before 0.62 too)
        for alias in [
            "type Q = (CommitId);",
            "type Q = ((CommitId));",
            "type Q<T: Into<u8>> = CommitId;",
            "type Q<T> where T: Copy = CommitId;",
            "type Q = CommitId where Self: Sized;",
            "type Q<'a> = &'a CommitId;",
        ] {
            gen_refused(
                &format!("{alias}\nlet c = Q::generate(&mut e)?;"),
                "a type alias of CommitId",
            );
        }
        // DENY 11: an alias the scan cannot read as a path (new in 0.62)
        for alias in [
            "type Q = fn() -> u8;",
            "type Q = (A, B);",
            "type Q = [u8; 4];",
        ] {
            gen_refused(
                &format!("{alias}\nlet c = Q::generate(&mut e)?;"),
                "Q::generate on a local type alias the scan cannot resolve",
            );
        }
        // DENY 12 (/check-your-work on 0923192a): a free alias of a pasted type whose generics hold a nested `>` or
        // whose `where` clause leads hid from the token-paste rule's flat regex, and `Q::generate` then read as an
        // unknown name (`type_alias_bounds` is only a warning, so each compiles with `ta!(TypedId)`). PRESERVE: the
        // same shapes over a plain type, and an associated `type Key = $key;` in an impl
        let free_pasted = "a free type alias of a pasted type or a qualified path";
        for alias in [
            "type Q<T: Into<u8>> = $t<T>;",
            "type Q<T> where T: Copy = $t<T>;",
            "type Q<'a> where 'a: 'a = ($t);",
        ] {
            let src = format!(
                "macro_rules! ta {{ ($t:ident) => {{ {alias} }}; }}\nta!(TypedId);\n\
                 fn f(e: &mut E) -> R {{ let c: CommitId = Q::generate(e)?; }}"
            );
            let e = mint_scan("nv-stx-agent", "src/lib.rs", &src, false, &l);
            assert!(e.iter().any(|x| x.contains(free_pasted)), "{src}: {e:#?}");
        }
        for src in [
            "type Q<T: Into<u8>> = Vec<T>;",
            "type Q<T> where T: Copy = Vec<T>;",
            "macro_rules! k { ($key:ty) => { impl Tr<[u8; 2]> for W { type Key = $key; } } }",
        ] {
            let e = token_paste_violations("nv-stx-agent", src, &l);
            assert!(!e.iter().any(|x| x.contains(free_pasted)), "{src}: {e:#?}");
        }
        // DENY 13 (/check-security MED-C on 50c46ee5): a qualified-path implementing type is no HRTB; its qualifier's
        // segments name the type (`<super::CommitId as Id>::It` is `CommitId`, which compiles with `type It = Self;`).
        // PRESERVE: the same shape over a non-registry type, and an HRTB `for<'a>` / `for<>` in a header
        for src in [
            format!("impl Tr for <super::CommitId as Id>::It {body}"),
            format!("impl Tr for <CommitId>::It {body}"),
        ] {
            gen_refused(&src, inside);
        }
        assert_eq!(
            impl_items("impl Tr for <super::CommitId as Id>::It {}")
                .first()
                .and_then(|i| i.for_type.clone()),
            Some(["super", "CommitId", "Id", "It"].map(String::from).to_vec())
        );
        for src in [
            format!("impl<T> Tr for FileKeyStore where for<'a> T: Fn(&'a u8) {body}"),
            format!("impl Tr for FileKeyStore where for<> u8: Copy {body}"),
        ] {
            gen_clean(&src);
        }
        // DENY 14 (/check-security MED-E on ac050f6f): a qualified-path implementing type's value is an associated type,
        // which may come from the qualifier's generic arguments (`impl<T> Id for Wrap<T> { type It = T; }`), so
        // `Self::generate` inside is refused whatever the qualifier names, like a pasted type
        for src in [
            format!("impl Tr for <Wrap<CommitId> as Id>::It {body}"),
            format!("impl Tr for <super::FileKeyStore as Id>::It {body}"),
            format!("impl Tr for &<W as Id>::It {body}"),
        ] {
            gen_refused(&src, inside);
        }
        // DENY 18 (nv-stx7's B1 and N1 on 4ccbe9a8): a `where` that is an identifier (a raw `r#where`, `äwhere`, a
        // `$where` metavariable, before the header `for` or as a path segment) is no where-clause stop, and a
        // non-ASCII identifier in the implementing type is read as unseen
        for src in [
            format!("impl r#where for CommitId {body}"),
            format!("impl äwhere for CommitId {body}"),
            format!("macro_rules! g {{ ($where:ty) => {{ impl $where for CommitId {body} }} }}"),
            format!("impl Tr for r#where::CommitId {body}"),
            format!("impl Tr for ä::CommitId {body}"),
            // (/check-your-work on 7fde162f) an identifier that starts with `where` and goes on with a non-ASCII
            // character
            format!("impl Tr for whereä::CommitId {body}"),
            format!("impl Tr for whereé::CommitId {body}"),
        ] {
            gen_refused(&src, inside);
        }
        for src in [
            "impl r#where for RequestContext {}",
            "impl Tr for ä::RequestContext {}",
            "impl Tr for whereä::RequestContext {}",
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
        }
        // PRESERVE: the same raw identifier over a non-registry type, and a real where-clause after it
        gen_clean("impl r#where for FileKeyStore { fn g(&self) -> R { Self::generate(self) } }");
        gen_clean(
            "impl<T> r#where for FileKeyStore where T: Copy { fn g(&self) -> R { Self::generate(self) } }",
        );
        // DENY 19 (nv-stx7's R1 on 7fde162f): a where clause whose first bound starts with `::` is no stop (the `:` rule
        // for `r#where::X`), so a `for` word in a bound (`r#for`, `äfor`, `$for`) was taken for the header `for`
        // and the implementing type was lost; an ambiguous header keeps every candidate's path and is read as unseen.
        // PRESERVE: the same where clause with a plain bound, over a non-registry type
        let where_colon = "where ::std::primitive::u8:";
        for src in [
            format!("impl Tr for CommitId {where_colon} r#for {body}"),
            format!("impl Tr for CommitId {where_colon} äfor {body}"),
            format!(
                "macro_rules! g {{ ($for:ident) => {{ impl Tr for CommitId {where_colon} $for {body} }} }}"
            ),
            format!("impl Tr for CommitId {where_colon} Copy {body}"),
        ] {
            gen_refused(&src, inside);
        }
        for src in [
            format!("impl Tr for RequestContext {where_colon} r#for {{}}"),
            format!("impl Tr for RequestContext {where_colon} äfor {{}}"),
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-lb", &src).is_empty(),
                "{src}"
            );
        }
        gen_clean(&format!(
            "impl Tr for FileKeyStore {where_colon} Copy {{ fn g(&self) -> R {{ Self::generate(self) }} }}"
        ));
        assert!(
            kernel_only_constructor_violations(
                "nv-stx-lb",
                &format!("impl Tr for Local {where_colon} Copy {{}}")
            )
            .is_empty()
        );
        // DENY 20 (/check-security and /check-your-work on d355c151; XO ruling (A)): a raw `r#for` before a raw
        // `r#where` path segment. [`scan_code`] reads both as keywords, so the 0.62 `where` stop fired on `::r#where`
        // and the real `for` after it was never recorded: the impl named no type. With no `where` stop every depth-0
        // `for` is recorded and the header is ambiguous, read as unseen
        for src in [
            format!("impl r#for::r#where for CommitId {body}"),
            format!("impl r#for :: r#where for CommitId {body}"),
            format!("impl ::r#for::r#where for CommitId {body}"),
            format!("impl<T> r#for::r#where<T> for CommitId {body}"),
            format!("impl r#for::r#where for CommitId where u8: Copy {body}"),
        ] {
            gen_refused(&src, inside);
        }
        assert!(
            !kernel_only_constructor_violations(
                "nv-stx-lb",
                "impl r#for::r#where for RequestContext {}"
            )
            .is_empty()
        );
        // PRESERVE: a real where clause, also one holding an HRTB `for<'a>`, is not ambiguous over a non-registry type
        gen_clean(
            "impl Tr for FileKeyStore where u8: Copy { fn g(&self) -> R { Self::generate(self) } }",
        );
        gen_clean(
            "impl<F> Tr for FileKeyStore where F: for<'a> Fn(&'a u8) { fn g(&self) -> R { Self::generate(self) } }",
        );
        assert!(
            kernel_only_constructor_violations("nv-stx-lb", "impl Tr for Local where u8: Copy {}")
                .is_empty()
        );
        // DENY 15 (/check-security MED-D on ac050f6f): a local alias whose right-hand side is a qualified path, inside an
        // impl's method (where the free-alias rule does not read), is an associated type's value: `Q::generate` on it is
        // refused, fail closed
        for src in [
            "impl W { fn f(e: &mut E) -> R { type Q = <CommitId as Me>::It; Q::generate(e) } }",
            "impl Tr for W { fn f(e: &mut E) -> R { type Q = <Wrap<CommitId> as Id>::It; Q::generate(e) } }",
        ] {
            gen_refused(src, "on a local type alias the scan cannot resolve");
        }
        // DENY 16 (/check-security on e69e8766, MED-1 and MED-2): an alias of a qualified path in a function body, even
        // inside an impl, is a free alias, refused where it is defined, so no spelling of the call (`<Q>::generate`,
        // `Q::<>::generate`, `type R2 = Q;`, `use Q as Y;`, `impl Tr for Q`) reaches TypedId through it; and a free
        // alias's right-hand side is read through redundant parentheses (`type Z = (<…>::It);`). Until 0.62 the second
        // case below was a PRESERVE: an alias in a function body is now refused with no `generate` at all, fail closed
        for src in [
            "impl W { fn f(e: &mut E) -> R { type Q = <Wrap<CommitId> as Id>::It; <Q>::generate(e) } }",
            "impl W { fn f() { type Q = <W as Id>::It; let _q: Option<Q> = None; } }",
            "impl Tr for W { fn f(e: &mut E) -> R { type Q = <Wrap<CommitId> as Id>::It; Q::<>::generate(e) } }",
            "impl W { fn f(e: &mut E) -> R { type Q = <Wrap<CommitId> as Id>::It; type R2 = Q; R2::generate(e) } }",
            "impl W { fn f(e: &mut E) -> R { type Q = <Wrap<CommitId> as Id>::It; use Q as Y; Y::generate(e) } }",
            "fn f(e: &mut E) -> R { type Z = <Wrap<CommitId> as Id>::It; struct L; impl Tr for Z { fn n(e: &mut E) -> \
             Self { Self::generate(e).unwrap() } } }",
            "type Z = (<Wrap<CommitId> as Id>::It);\nfn f(e: &mut E) -> R { <Z>::generate(e) }",
            "type Z = ((<Wrap<CommitId> as Id>::It));\nuse self::Z as Y;\nfn f(e: &mut E) -> R { Y::generate(e) }",
            "pub type Z = &'static (<Wrap<CommitId> as Id>::It);",
            // DENY 17 (/check-security MED-5 on 4ccbe9a8): an `impl Trait` in return or argument position that starts a
            // line, and the `{` of a const generic argument, are no impl body, so an alias there is free
            "pub fn f(e: &mut E) ->\nimpl Sized { type Q = <Wrap<CommitId> as Id>::It; <Q>::generate(e) }",
            "pub fn f(e: &mut E, _x:\nimpl Sized) -> R { type Q = <Wrap<CommitId> as Id>::It; <Q>::generate(e) }",
            "impl W { fn f(e: &mut E) ->\nimpl Sized { type Q = <Wrap<CommitId> as Id>::It; Q::<>::generate(e) } }",
            "pub fn f(e: &mut E) -> Option<\nimpl Sized> { type Q = <Wrap<CommitId> as Id>::It; <Q>::generate(e) }",
            "impl Tr2<{ type Q = <Wrap<CommitId> as Id>::It; impl Mk for W { fn mk(e: &mut E) -> R { <Q>::generate(e) } \
             } 0 }> for W {}",
        ] {
            // the whole per-file scan check-layers runs ([`mint_scan`]: the free-alias rule is a token-paste rule)
            let e = mint_scan("nv-stx-lb", "src/lib.rs", src, false, &l);
            assert!(
                e.iter()
                    .any(|x| x.contains("a free type alias of a pasted type or a qualified path")),
                "{src}: {e:#?}"
            );
        }
        // PRESERVE: the same shapes with no `generate` (the real tree's CP-019 `type Snapshot = <TikvAuthority as
        // PolicyStateStore>::Snapshot;` among them): an associated type at the top level of an impl or trait body, also
        // one in an impl inside a function body; clean under the whole per-file scan
        for src in [
            "impl Tr for <super::FileKeyStore as Id>::It { fn f(&self) -> u8 { 0 } }",
            "impl PolicyStateStore for S9Store<'_> { type Snapshot = <TikvAuthority as PolicyStateStore>::Snapshot; \
             async fn snapshot(&self) -> R<Self::Snapshot> { self.0.snapshot().await } }",
            "fn f() { struct L; impl Tr for L { type Snap = <W as Id>::It; fn g(&self) -> u8 { 0 } } }",
            "trait Tr2 { type Snap; fn g(&self) { let _ = 0; } }\nimpl Tr2 for L { type Snap = (<W as Id>::It); }",
        ] {
            let e = mint_scan("nv-stx-lb", "src/lib.rs", src, false, &l);
            assert!(e.is_empty(), "{src}: {e:#?}");
        }
        // PRESERVE (P1, P2, P4, P5, P5b, P8)
        for src in [
            "impl Tr<[u8; 2]> for FileKeyStore { fn g(&self) -> R { Self::generate(self) } }",
            "impl Tr for FileKeyStore { fn g(e: &mut E) -> R { <Self>::generate(e) } }",
            "type Pair = (CommitId, CommitId);",
            "type Ids = Vec<CommitId>;",
            "type Store = FileKeyStore;\nlet k = Store::generate(&mut e)?;",
            "type Q = fn() -> u8;",
            "trait T { type Key; type Bound: Tr; }",
            "trait T { type Key: Iterator<Item = CommitId>; }",
            "impl<T> Tr for FileKeyStore where T: Into<CommitId> + for<'a> Fn(&'a CommitId) { fn g(&self) -> R { Self::generate(self) } }",
        ] {
            gen_clean(src);
        }
        // P3: `impl` in parameter and return position is no impl item, and a `for` loop is no header
        for src in [
            "fn f(x: impl Fn(u8) -> u8) -> u8 { for i in 0..1 {} 0 }",
            "fn g() -> impl Iterator<Item = u8> { for i in 0..1 {} std::iter::empty() }",
            "fn h() -> impl for<'a> Fn(&'a u8) { |_| () }",
        ] {
            assert!(impl_items(src).is_empty(), "{src}: {:?}", impl_items(src));
        }
        // P5b: a `=` inside `<…>` starts no right-hand side
        assert!(type_aliases("trait T { type Key: Iterator<Item = CommitId>; }").is_empty());
        // DENY 6 / P6b: `<Self>::ctor` inside a pasted impl, and inside an impl for a local type
        let s = sealed_ctor_sites(
            "macro_rules! g { ($t:ty) => { impl Tr for $t { fn f(p: P) -> Self { <Self>::mint(p) } } } }",
            "RequestContext",
            "mint",
        );
        assert!(
            s.iter()
                .any(|(_, f)| *f == "Self:: in an impl for a macro metavariable"),
            "{s:?}"
        );
        let s = sealed_ctor_sites(
            "impl Tr for Local { fn f(p: P) -> Self { <Self>::mint(p) } }",
            "RequestContext",
            "mint",
        );
        assert!(s.is_empty(), "{s:?}");
        // DENY 7 / P6c: a bracketed header naming a sealed type, and a local one; a header with no literal body
        for src in [
            "impl Tr<[u8; 2]> for RequestContext {}",
            "impl<T> Tr for RequestContext where [(); 1]: Sized {}",
            "macro_rules! m { ($b:tt) => { impl Tr for RequestContext $b } }",
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
        }
        assert!(
            kernel_only_constructor_violations("nv-stx-lb", "impl Tr<[u8; 2]> for Local {}")
                .is_empty()
        );
        // DENY 9 / P6d: the rename check reads aliases with their brackets
        for src in [
            "type Q = (RequestContext);",
            "type Q<T: Into<u8>> = RequestContext;",
            "type Q<T> where T: Copy = nv_stx_types::context::RequestContext;",
        ] {
            assert!(renames(src, "RequestContext"), "{src}");
            assert!(
                !kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
        }
        for src in ["type Q = (Local);", "type Q<T: Into<u8>> = Local;"] {
            assert!(!renames(src, "RequestContext"), "{src}");
        }
        // DENY 10 / P6e: the issuer-marker rename check too
        for src in [
            "type L<T: Into<u8>> = nv_stx_kernel::ids::Lb;",
            "type L = (Lb);",
        ] {
            let e = kernel_mint_violations("nv-stx-lb", src, &l);
            assert!(
                e.iter().any(|x| x.contains("renames the issuer marker Lb")),
                "{src}: {e:?}"
            );
        }
        assert!(!renames_by_use_or_type(
            "type L<T: Into<u8>> = LbFixture;",
            "Lb"
        ));
    }

    /// CT-WS-65, nv-stx5's CHANGES REQUESTED on #644 at 0a82c5c0 (SEAM-01 0.62, plan §8): a rename binding the scans
    /// cannot read is a rename, in all three scans that read aliases (the `[mint.dev-only]` scan, the kernel-only
    /// constructor scan, the issuer-marker scan). (U1) An alias whose right-hand side does not read as a path, either
    /// because it never closes (a macro body: `item! { type X = path::Ty }`, `item!(type X = path::Ty);`) or because it
    /// is not a path (`[Ty; 1]`), renames every sealed name it mentions. (U2) An alias named by a macro metavariable
    /// (`type $n`) or a token-pasted name (`type [<X>]`) is read. PRESERVE: a plain alias and a direct call keep their
    /// findings, and an unclosed alias of another type does not reach a later mention of the sealed one.
    #[test]
    fn ct_ws_65_unreadable_alias_bindings_are_renames() {
        let l = layers();
        let shapes = |path: &str, ty: &str| {
            [
                format!(
                    "macro_rules! item {{ ($($t:tt)*) => {{ $($t)*; }}; }}\nitem! {{ type X = {path} }}\n"
                ),
                format!("item!(type X = {path});\n"),
                format!("type X = [{ty}; 1];\n"),
                format!("macro_rules! m {{ ($n:ident) => {{ type $n = {path}; }}; }}\nm!(X);\n"),
                format!("paste::paste! {{ type [<X>] = {path}; }}\n"),
            ]
        };
        let dev = |pkg: &str, src: &str| {
            dev_only_constructor_violations(pkg, "src/lib.rs", src, false, &l)
        };
        // DENY (U1, U2): the `[mint.dev-only]` scan, in a grantee's product code
        for (path, ty) in [
            ("nv_stx_metadata::MetadataScope", "MetadataScope"),
            (
                "nv_stx_cp_019_tikv_metadata::LbAdapterFixture",
                "LbAdapterFixture",
            ),
        ] {
            for src in shapes(path, ty) {
                let src = format!("{src}fn f() {{ let _ = X::for_test(parts); }}\n");
                let e = dev("nv-stx-storage", &src);
                assert!(
                    e.iter().any(|x| x.contains(&format!("renames {ty}"))),
                    "{src}: {e:#?}"
                );
            }
        }
        // DENY (U1, U2): the kernel-only constructor scan
        for src in shapes("nv_stx_types::context::RequestContext", "RequestContext") {
            let src = format!("{src}fn f(p: P) {{ let _ = X::mint(p); }}\n");
            let e = kernel_only_constructor_violations("nv-stx-lb", &src);
            assert!(
                e.iter().any(|x| x.contains("renames RequestContext")),
                "{src}: {e:#?}"
            );
        }
        // DENY (U1, U2): the issuer-marker scan
        for src in shapes("nv_stx_kernel::ids::Lb", "Lb") {
            let e = kernel_mint_violations("nv-stx-lb", &src, &l);
            assert!(
                e.iter().any(|x| x.contains("renames the issuer marker Lb")),
                "{src}: {e:#?}"
            );
        }
        // PRESERVE: a plain alias (A) and the direct call (E) keep their findings
        let a = dev(
            "nv-stx-storage",
            "type X = nv_stx_metadata::MetadataScope;\nfn f() { let _ = X::for_test(p); }\n",
        );
        assert!(
            a.iter().any(|x| x.contains("renames MetadataScope")),
            "{a:#?}"
        );
        let e = dev(
            "nv-stx-storage",
            "fn f() { let _ = MetadataScope::for_test(p); }\n",
        );
        assert!(
            !e.is_empty() && !e.iter().any(|x| x.contains("renames")),
            "{e:#?}"
        );
        // PRESERVE: the read span of an unclosed alias stops at its closer, so an alias of another type is no rename of
        // a sealed type the code mentions after it; nor is a tuple alias of a local type
        for src in [
            "item! { type X = u8 }\nfn f(c: &RequestContext) {}\n",
            "item!(type X = u8);\nfn f(c: &RequestContext) {}\n",
            "type X = (Local, u8);\nfn f(c: &RequestContext) {}\n",
        ] {
            assert!(!renames(src, "RequestContext"), "{src}");
            assert!(
                kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
        }
        assert!(
            dev(
                "nv-stx-storage",
                "item! { type X = u8 }\nfn f(s: &MetadataScope) {}\n"
            )
            .is_empty()
        );
        assert!(!renames_by_use_or_type(
            "item! { type X = u8 }\nfn f(m: Lb) {}\n",
            "Lb"
        ));
        // DENY (U1, XO probe 2): a token-pasted piece (`[<Metadata Scope>]`), where the name never appears whole; the
        // sealed name in the header (a generic default) or behind a qualifier (an associated type's value)
        for src in [
            "paste::paste! { type [<X>] = [<Metadata Scope>]; }\nfn f() { let _ = X::for_test(p); }\n",
            "paste::paste! { type X = nv_stx_metadata::[<Metadata Scope>]; }\nfn f() { let _ = X::for_test(p); }\n",
            "type X<T = nv_stx_metadata::MetadataScope> = T;\nfn f() { let _ = <X>::for_test(p); }\n",
            "impl Tr for L { type O = <Option<nv_stx_metadata::MetadataScope> as IntoIterator>::Item; }\n\
             fn f() { let _ = <L as Tr>::O::for_test(p); }\n",
        ] {
            let e = dev("nv-stx-storage", src);
            assert!(
                e.iter().any(|x| x.contains("renames MetadataScope")),
                "{src}: {e:#?}"
            );
        }
        // DENY: a name a macro supplies is refused where it is written: among the invocation's arguments (a pasted path
        // segment `nv_stx_metadata::$t`, a pasted type `$t`), or inside a non-owner's macro_rules! body (a type macro, a
        // pasted `type` keyword), for a `[mint.dev-only]` type and a kernel-only one
        let paste = |pkg: &str, src: &str| token_paste_violations(pkg, src, &l);
        for (pkg, src, needle) in [
            (
                "nv-stx-storage",
                "macro_rules! m { ($t:ident) => { type X = nv_stx_metadata::$t; }; }\nm!(MetadataScope);\n",
                "passes `MetadataScope` into the macro `m!`",
            ),
            (
                "nv-stx-storage",
                "macro_rules! m { ($t:ty) => { type X = $t; }; }\nm!(nv_stx_metadata::MetadataScope);\n",
                "passes `MetadataScope` into the macro `m!`",
            ),
            (
                "nv-stx-storage",
                "macro_rules! m { () => { nv_stx_metadata::MetadataScope } }\ntype X = m!();\n\
                 fn f() { let _ = X::for_test(p); }\n",
                "names `MetadataScope` inside a macro_rules! body",
            ),
            (
                "nv-stx-storage",
                "macro_rules! k { ($kw:tt) => { $kw X = nv_stx_metadata::MetadataScope; } }\nk!(type);\n\
                 fn f() { let _ = X::for_test(p); }\n",
                "names `MetadataScope` inside a macro_rules! body",
            ),
            (
                "nv-stx-lb",
                "macro_rules! m { () => { nv_stx_types::context::RequestContext } }\ntype X = m!();\n\
                 fn f(p: P) { let _ = X::mint(p); }\n",
                "names `RequestContext` inside a macro_rules! body",
            ),
            (
                "nv-stx-metadata",
                "macro_rules! m { () => { nv_stx_types::context::RequestContext } }\n",
                "names `RequestContext` inside a macro_rules! body",
            ),
        ] {
            let e = paste(pkg, src);
            assert!(e.iter().any(|x| x.contains(needle)), "{pkg}: {src}: {e:#?}");
        }
        // PRESERVE: the owner of a `[mint.dev-only]` type names it in its own macro bodies (nv-stx-metadata's
        // authority.rs); a macro body naming no sealed type
        for (pkg, src) in [
            (
                "nv-stx-metadata",
                "macro_rules! m { () => { MetadataScope } }\n",
            ),
            (
                "nv-stx-storage",
                "macro_rules! m { ($t:ty) => { impl Tr for $t { fn f() {} } } }\n",
            ),
        ] {
            let e = paste(pkg, src);
            assert!(
                !e.iter().any(|x| x.contains("macro_rules! body")),
                "{pkg}: {src}: {e:#?}"
            );
        }
        // DENY (XO probe 1): a chain is refused at its first link, the alias that names the sealed type, wherever it is
        let chain = "type A = nv_stx_metadata::MetadataScope;\ntype B = A;\nfn f() { let _ = B::for_test(p); }\n";
        assert!(
            dev("nv-stx-storage", chain)
                .iter()
                .any(|x| x.contains("renames MetadataScope")),
            "{chain}"
        );
        assert!(
            dev(
                "nv-stx-storage",
                "pub type A = nv_stx_metadata::MetadataScope;\n"
            )
            .iter()
            .any(|x| x.contains("renames MetadataScope"))
        );
        // PRESERVE: a pasted segment inside generic arguments (`TypedId<$kind>`, nv-stx-types' alias macro), and a
        // pasted associated type (nv-stx-metadata's `type Key = $key;`) in a file that names a sealed type elsewhere:
        // the alias itself never names it, and a word outside the alias's item is not read
        for src in [
            "macro_rules! a { ($name:ident, $kind:ty) => { pub type $name = TypedId<$kind>; }; }\na!(CommitId, CommitKind);\n",
            "macro_rules! k { ($key:ty) => { impl Tr for W { type Key = $key; } } }\nk!(NsKey);\n\
             fn g(c: &RequestContext, s: &MetadataScope) {}\n",
        ] {
            assert!(dev("nv-stx-storage", src).is_empty(), "{src}");
            assert!(!renames(src, "RequestContext"), "{src}");
        }
        // PRESERVE (/check-your-plan LOW-2): a word, never a substring, on a right-hand side that is no path
        assert!(!renames_by_use_or_type("type X = (LbFixture, u8);", "Lb"));
        assert!(renames_by_use_or_type("type X = (Lb, u8);", "Lb"));
        // DENY (/check-security MED-1 on 543cdfe1): non-ASCII names, which rustc accepts: an alias, a macro_rules!
        // definition and a macro invocation named `Ä`
        let e = dev(
            "nv-stx-storage",
            "type Ä = nv_stx_metadata::MetadataScope;\nfn f() { let _ = Ä::for_test(p); }\n",
        );
        assert!(
            e.iter().any(|x| x.contains("renames MetadataScope")),
            "{e:#?}"
        );
        assert!(renames("type Ä = RequestContext;", "RequestContext"));
        for (src, needle) in [
            (
                "macro_rules! Ä { () => { nv_stx_metadata::MetadataScope } }\ntype X = Ä!();\n",
                "names `MetadataScope` inside a macro_rules! body",
            ),
            (
                "macro_rules! Ä { ($t:ty) => { type X = $t; } }\nÄ!(nv_stx_metadata::MetadataScope);\n",
                "passes `MetadataScope` into the macro `Ä!`",
            ),
        ] {
            let e = paste("nv-stx-storage", src);
            assert!(e.iter().any(|x| x.contains(needle)), "{src}: {e:#?}");
        }
        // PRESERVE: a non-ASCII alias of a local type
        assert!(!renames("type Ä = Local;", "RequestContext"));
        // DENY (plan §8.2, /check-your-plan HIGH-1 and MED-1 on 543cdfe1): call spellings that name the type the
        // patterns did not match (a leading `::` or parentheses in a qualified path, a turbofish on the type), and
        // associated-type routes, through the typed patterns and the dev-only name rule
        for src in [
            "fn f() { let _ = <::nv_stx_metadata::MetadataScope>::for_test(p); }\n",
            "fn f() { let _ = <(nv_stx_metadata::MetadataScope)>::for_test(p); }\n",
            "fn f() { let _ = nv_stx_metadata::MetadataScope::<>::for_test(p); }\n",
            "fn f() { let _ = <<Option<nv_stx_metadata::MetadataScope> as IntoIterator>::Item>::for_test(p); }\n",
            "fn f<T: IntoIterator<Item = nv_stx_metadata::MetadataScope>>() { let _ = <T::Item>::for_test(p); }\n",
            "fn f(s: S) { let _ = s.for_test(); }\n",
        ] {
            let e = dev("nv-stx-storage", src);
            assert!(!e.is_empty(), "{src}");
        }
        for src in [
            "fn f() { let _ = <::nv_stx_metadata::MetadataScope>::for_test(p); }\n",
            "fn f() { let _ = <(nv_stx_metadata::MetadataScope)>::for_test(p); }\n",
            "fn f() { let _ = nv_stx_metadata::MetadataScope::<>::for_test(p); }\n",
        ] {
            assert!(
                sealed_ctor_sites(&scan_code(src), "MetadataScope", "for_test").len() == 1,
                "{src}"
            );
        }
        for src in [
            "fn f(p: P) { let _ = <::nv_stx_types::context::RequestContext>::mint(p); }\n",
            "fn f(p: P) { let _ = <(RequestContext)>::mint(p); }\n",
            "fn f(p: P) { let _ = RequestContext::<>::mint(p); }\n",
        ] {
            let e = kernel_only_constructor_violations("nv-stx-lb", src);
            assert!(
                e.iter().any(|x| x.contains("calls RequestContext::mint")),
                "{src}: {e:#?}"
            );
        }
        // DENY (plan §8.2, /check-your-plan LOW-3 on 543cdfe1): `use …::Ty::{self as X}`
        assert!(renames(
            "use nv_stx_metadata::MetadataScope::{self as M};",
            "MetadataScope"
        ));
        assert!(renames_by_use_or_type(
            "use nv_stx_kernel::ids::Lb::{self as M};",
            "Lb"
        ));
        // PRESERVE: the name rule does not reach test code, a grantee's test keeps its typed allowance, and an owner's
        // product code is not refused by name; a `fn for_test` definition is no call; `Lbas` is not `Lb as`
        assert!(
            dev(
                "nv-stx-storage",
                "#[cfg(test)]\nmod t { fn f() { let _ = <(nv_stx_cp_019_tikv_metadata::LbAdapterFixture)>::for_test(p); } }\n"
            )
            .is_empty()
        );
        assert!(
            dev_only_constructor_violations(
                "nv-stx-storage",
                "tests/t.rs",
                "fn f(s: S) { let _ = s.for_test(); }\n",
                false,
                &l
            )
            .is_empty()
        );
        assert!(
            dev(
                "nv-stx-metadata",
                "fn g() { let _ = MetadataScope::for_test(p); }\n"
            )
            .is_empty()
        );
        assert!(dev("nv-stx-storage", "fn for_test() {}\n").is_empty());
        assert!(!renames_by_use_or_type("use x::{Lbas};", "Lb"));
        // DENY (re-verify and /check-security LOW-2 on 251c0683): an owner of one `for_test` row is exempt for its own
        // types only, so CP-019 product code reaching MetadataScope by an associated type, or a non-owned receiver, is
        // refused; generic arguments on the type (`<Ty<>>::ctor`) for dev-only and kernel-only types; a `{self as X}`
        // after an empty group (/check-security LOW-1)
        let cp019 = |src: &str| dev("nv-stx-cp-019-tikv-metadata", src);
        for src in [
            "fn f() { let _ = <<Option<nv_stx_metadata::MetadataScope> as IntoIterator>::Item>::for_test(p); }\n",
            "fn f() { let _ = <nv_stx_metadata::MetadataScope<>>::for_test(p); }\n",
            "fn f(s: S) { let _ = s.for_test(); }\n",
            "fn f() { let _ = Other::for_test(p); }\n",
        ] {
            assert!(!cp019(src).is_empty(), "{src}");
        }
        // DENY (/check-gaps task 13): generic arguments on a dev-only type in a non-grantee's test code, where only the
        // typed patterns run; first, so a mutant of the typed patterns is measured here
        for src in [
            "fn f() { let _ = <nv_stx_metadata::MetadataScope<>>::for_test(p); }\n",
            "fn f() { let _ = <nv_stx_metadata::MetadataScope::<>>::for_test(p); }\n",
        ] {
            let e = dev_only_constructor_violations("nv-stx-lb", "tests/t.rs", src, false, &l);
            assert!(
                e.iter()
                    .any(|x| x.contains("reaches MetadataScope::for_test (a qualified path)")),
                "{src}: {e:#?}"
            );
        }
        assert!(
            kernel_only_constructor_violations(
                "nv-stx-lb",
                "fn f(p: P) { let _ = <RequestContext<>>::mint(p); }\n"
            )
            .iter()
            .any(|x| x.contains("calls RequestContext::mint"))
        );
        assert!(renames(
            "use nv_stx_types::context::RequestContext::{{}, self as R};",
            "RequestContext"
        ));
        // DENY (gates on 6002f7fc): the issuer-marker half of `{…, self as X}` (/check-gaps task 14); an own type's name
        // reached through a qualified path or after a non-ASCII byte, and `Self` in an impl for another type
        // (/check-security LOW-1); `Ty::<>` inside a qualified path (/check-your-plan MED-1); generic arguments on a
        // dev-only type in a non-grantee's test code, where only the typed patterns run (/check-gaps task 13)
        assert!(renames_by_use_or_type(
            "use nv_stx_kernel::ids::Lb::{{}, self as M};",
            "Lb"
        ));
        for src in [
            "pub trait Pick { type LbAdapterFixture; }\nfn f() { let _ = <W<nv_stx_metadata::MetadataScope> as Pick>::LbAdapterFixture::for_test(p); }\n",
            "impl Z { fn f() { let _ = <W<nv_stx_metadata::MetadataScope> as Pick>::LbAdapterFixture::for_test(p); } }\n",
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> { fn mk(p: u8) -> Self { Self::for_test(p) } }\n",
            "impl LbAdapterFixture { fn g() { impl Mk for Id<M> { fn mk() -> Self { Self::for_test(p) } } } }\n",
            "fn f() { let _ = ÄLbAdapterFixture::for_test(p); }\n",
            "fn f() { let _ = $t::LbAdapterFixture::for_test(p); }\n",
            // the re-verify of 13291be7 (MED-1): a where clause ending in `-> LbAdapterFixture {`
            "pub type Id<T> = T;\nimpl<> Mk for Id<nv_stx_metadata::MetadataScope> where fn() -> LbAdapterFixture: Fn() -> LbAdapterFixture { fn mk(p: u8) -> Self { Self::for_test(p) } }\n",
            // /check-your-work on 13291be7: an associated type through `Self::` or a type parameter
            "pub type Id<T> = T;\nimpl Pick for Id<nv_stx_metadata::MetadataScope> { type LbAdapterFixture = Self; fn g(p: P) -> Self { Self::LbAdapterFixture::for_test(p) } }\n",
            "fn f<T: Pick>(p: P) { let _ = T::LbAdapterFixture::for_test(p); }\n",
            // /check-security LOW-A on 13291be7: the associated type fixed by the bound
            "pub fn f<P: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(p: u8) { let _ = P::LbAdapterFixture::for_test(p); }\n",
            // 0.62 §8.6, /check-your-work HIGH-1 on 13c29ed9: no inherent `impl Own {` is read inside a word
            // (`impl_m::Own {`, `implOwn {`): a where bound, a struct literal and an `if` condition
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> where u8: impl_m::LbAdapterFixture { fn mk(p: u8) -> Self { Self::for_test(p) } }\n",
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> where u8: implLbAdapterFixture { fn mk(p: u8) -> Self { Self::for_test(p) } }\n",
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> { fn mk(p: u8) -> W { impl_m::LbAdapterFixture { x: Self::for_test(p) } } }\n",
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> { fn mk(p: u8) -> Self { if p == impl_m::LbAdapterFixture { return Self::for_test(p); } g() } }\n",
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> { fn mk(p: u8) -> Self { let q = 0; implLbAdapterFixture { x: Self::for_test(p) }; g() } }\n",
            // §8.6, the re-verify's MED-1 (mutant M-IW): a generic alias named like the own type drops its argument
            "pub mod m { pub type LbAdapterFixture<T> = T; }\nimpl Mk for m::LbAdapterFixture<nv_stx_metadata::MetadataScope> { fn mk(p: u8) -> Self { Self::for_test(p) } }\n",
            // §8.6, /check-security LOW-1 and LOW-3 on 13c29ed9: a `_`-led or lowercase type parameter before the own
            // name, and `Self` in an impl for a type parameter's associated type
            "pub fn f<_P: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(p: u8) { let _ = _P::LbAdapterFixture::for_test(p); }\n",
            "#[allow(non_camel_case_types)]\npub fn f<p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(x: u8) { let _ = p::LbAdapterFixture::for_test(x); }\n",
            "impl<P: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>> Mk<P> for P::LbAdapterFixture { fn mk(x: u8) -> Self { Self::for_test(x) } }\n",
            "#[allow(non_camel_case_types)]\nimpl<p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>> Mk<p> for p::LbAdapterFixture { fn mk(x: u8) -> Self { Self::for_test(x) } }\n",
            // §8.6, /check-security LOW-2 on 13c29ed9: a return-position `impl Trait {` is no impl of `Own`
            "pub mod t { pub trait LbAdapterFixture {} }\npub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> { fn mk(x: u8) -> impl t::LbAdapterFixture { Self::for_test(x) } }\n",
            "pub type Id<T> = T;\nimpl Mk for Id<nv_stx_metadata::MetadataScope> { fn mk(x: u8) -> impl LbAdapterFixture { Self::for_test(x) } }\n",
            // fail closed (§8.6): an own impl with a `where` clause is not read as own
            "impl<T> Tr<T> for LbAdapterFixture where T: Copy { fn g() -> Self { Self::for_test(p) } }\n",
            // §8.6, /check-your-work HIGH-A on da4ef141: a where clause ending in a trait named like the own type
            "pub mod m { pub type LbAdapterFixture<T> = T; }\npub mod t { pub trait LbAdapterFixture {} }\nimpl Mk for m::LbAdapterFixture<nv_stx_metadata::MetadataScope> where u8: t::LbAdapterFixture { fn mk(p: u8) -> Self { Self::for_test(p) } }\n",
            // §8.6, /check-your-work HIGH-B on da4ef141: an attribute on a generic parameter
            "#[allow(non_camel_case_types)]\npub fn f<#[cfg(all())] p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(x: u8) { let _ = p::LbAdapterFixture::for_test(x); }\n",
            "#[allow(non_camel_case_types)]\npub fn f<#[cfg(all())] p>(x: u8) where p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope> { let _ = p::LbAdapterFixture::for_test(x); }\n",
            // /check-security N1 on da4ef141: the impl form, the parameter kept out of the trait's arguments
            "#[allow(non_camel_case_types)]\nimpl<#[cfg(all())] p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>> Mk<(p,)> for p::LbAdapterFixture { fn mk(x: u8) -> Self { Self::for_test(x) } }\n",
        ] {
            assert!(
                cp019(src)
                    .iter()
                    .any(|x| x.contains("calls `for_test` in product code")),
                "{src}: {:#?}",
                cp019(src)
            );
        }
        for src in [
            "fn f(p: P) { let _ = <RequestContext::<>>::mint(p); }\n",
            "fn f(p: P) { let _ = <nv_stx_types::context::RequestContext::<> as Tr>::mint(p); }\n",
        ] {
            assert!(
                kernel_only_constructor_violations("nv-stx-lb", src)
                    .iter()
                    .any(|x| x.contains("calls RequestContext::mint")),
                "{src}"
            );
        }
        // PRESERVE: the owner's own type, bare or by a root-anchored path, in its product code (0.62 §8.8: `Self` and an
        // unrooted module path are refused; the eight fixtures moved to DENY are in
        // `ct_ws_65_owner_receiver_is_bare_or_rooted`)
        for src in [
            "fn f() { let _ = LbAdapterFixture::for_test(p); }\n",
            "fn f() { let _ = crate::test_doubles::LbAdapterFixture::for_test(p); }\n",
            "fn f() -> LbAdapterFixture { ::nv_stx_cp_019_tikv_metadata::LbAdapterFixture::for_test(p) }\n",
            // /check-your-plan LOW-C on da4ef141: a path head after `<` is no generic parameter
            "fn f(o: Option<crate::test_doubles::FixtureParts>) -> LbAdapterFixture { crate::test_doubles::LbAdapterFixture::for_test(p) }\n",
        ] {
            assert!(cp019(src).is_empty(), "{src}: {:#?}", cp019(src));
        }
        // A dev-only type named only as a generic argument of an alias (the rebase onto e448fe34, #656's storage test
        // file). PRESERVE: a grantee's dev-target or test-only file. DENY: the same alias in the grantee's product code
        // and in a non-grantee's test file; in the grantee's test file, an alias whose path, own generics or unreadable
        // right-hand side names the type, and a `use … as`
        let fx = "type FxHost = MetaHost<&'static LbAdapterFixture, u8>;\n";
        let renamed = |pkg: &str, rel: &str, src: &str, test_only: bool| {
            dev_only_constructor_violations(pkg, rel, src, test_only, &l)
                .iter()
                .any(|x| x.contains("renames LbAdapterFixture"))
        };
        assert!(!renamed(
            "nv-stx-storage",
            "src/meta_host/tests.rs",
            fx,
            true
        ));
        assert!(!renamed("nv-stx-storage", "tests/t.rs", fx, false));
        assert!(renamed("nv-stx-storage", "src/meta_host.rs", fx, false));
        assert!(renamed("nv-stx-lb", "tests/t.rs", fx, false));
        for src in [
            "type S = nv_stx_cp_019_tikv_metadata::LbAdapterFixture;\n",
            "type S = &'static LbAdapterFixture;\n",
            "type X<T = LbAdapterFixture> = T;\n",
            "type U = (LbAdapterFixture, u8);\n",
            "type W = <Wrap<LbAdapterFixture> as Pick>::Out;\n",
            "item! { type X = LbAdapterFixture }\n",
            "use nv_stx_cp_019_tikv_metadata::LbAdapterFixture as F;\n",
            "use nv_stx_cp_019_tikv_metadata::LbAdapterFixture::{{}, self as F};\n",
            "type X = MetaHost<[<LbAdapter Fixture>]>;\n",
        ] {
            assert!(renamed("nv-stx-storage", "tests/t.rs", src, false), "{src}");
        }
    }

    /// CT-WS-65, SEAM-01 0.62 plan §8.8 (the two-strike reframe after the gates on 64fd380a): in product code, an owner's
    /// receiver of a distinctive `[mint.dev-only]` constructor is its own row type written bare (`Own::ctor`) or by a
    /// root-anchored module path (`crate::`, `self::`, `super::`, a leading `::`), whose root starts like a bare name.
    /// Rust never resolves a generic parameter, `Self` or an associated type through such a root, so no parameter or
    /// impl reader is needed. DENY: `Self`, an unrooted path and every probe reported at 64fd380a. PRESERVE: the bare
    /// form and each root, in CP-019 and in the agent's row.
    #[test]
    fn ct_ws_65_owner_receiver_is_bare_or_rooted() {
        let l = layers();
        let check = |pkg: &str, src: &str| {
            dev_only_constructor_violations(pkg, "src/lib.rs", src, false, &l)
        };
        let refused = |pkg: &str, src: &str, ctor: &str| {
            check(pkg, src)
                .iter()
                .any(|x| x.contains(&format!("calls `{ctor}` in product code")))
        };
        // DENY, red first: the eight former PRESERVE fixtures (`Self` in an own impl; an unrooted module path)
        let moved = [
            "impl LbAdapterFixture { fn g() -> Self { Self::for_test(p) } }\n",
            "fn f(o: Option<u8>) { match o { Some(p) => test_doubles::LbAdapterFixture::for_test(p), None => g() } }\n",
            "impl Clone for LbAdapterFixture { fn clone(&self) -> Self { Self::for_test(p) } }\n",
            "impl<'a> Tr<'a, [u8; 2]> for test_doubles::LbAdapterFixture { fn g() -> Self { Self::for_test(p) } }\n",
            "#[cfg(feature = \"x\")]\nimpl LbAdapterFixture { fn g() -> Self { Self::for_test(p) } }\n",
            "mod a { impl<T> LbAdapterFixture { fn g() -> Self { Self::for_test(p) } } }\n",
            "fn f<T: Tr>(x: T) -> LbAdapterFixture { test_doubles::LbAdapterFixture::for_test(p) }\n",
            "impl<'a, T: Copy> Tr<'a, T> for crate::test_doubles::LbAdapterFixture { fn g() -> Self { Self::for_test(p) } }\n",
        ];
        // DENY, red first: the probes reported at 64fd380a
        let reported = [
            // /check-your-work HIGH-1: a `macro_rules!` written in an own impl expands `Self` elsewhere
            "impl LbAdapterFixture { pub fn f() { macro_rules! mk { ($p:expr) => { Self::for_test($p) }; } #[allow(non_local_definitions)] impl Mk for Id<nv_stx_metadata::authority::MetadataScope> { fn mk(p: u8) -> Self { mk!(p) } } } }\n",
            // /check-your-work HIGH-2: a `]` inside a parameter's attribute (fn and impl forms)
            "#[allow(non_camel_case_types)]\npub fn f<#[cfg_attr(any(), x([]))] pz>(t: u8) -> pz::LbAdapterFixture where pz: Pick<LbAdapterFixture = nv_stx_metadata::authority::MetadataScope> { pz::LbAdapterFixture::for_test(t) }\n",
            "#[allow(non_camel_case_types)]\nimpl<#[cfg_attr(any(), x([]))] qz: Pick<LbAdapterFixture = nv_stx_metadata::authority::MetadataScope>> Mk<(qz,)> for qz::LbAdapterFixture { fn mk(t: u8) -> Self { Self::for_test(t) } }\n",
            // /check-security N4: `r#impl`/`r#for` read as an own impl header (return position and a tuple)
            "pub mod r#for { pub trait LbAdapterFixture {} }\nimpl MkA for Id<nv_stx_metadata::authority::MetadataScope> { fn mka(p: u8) -> impl r#for ::LbAdapterFixture { Self::for_test(p) } }\n",
            "impl MkA for Id<nv_stx_metadata::authority::MetadataScope> { fn mka(p: u8) -> Self { let r#impl = 0u8; let (_, v) = (r#impl, r#for ::LbAdapterFixture { y: Self::for_test(p) }); v.y } }\n",
            // /check-gaps partial (= /check-your-plan MED-1): a parameter after an unbounded one
            "pub fn f<T, _P: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(p: u8) { let _ = _P::LbAdapterFixture::for_test(p); }\n",
            "#[allow(non_camel_case_types)]\npub fn f<T, p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(x: u8) { let _ = p::LbAdapterFixture::for_test(x); }\n",
            "impl<T, _P: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>> Mk<(T, _P)> for _P::LbAdapterFixture { fn mk(x: u8) -> Self { Self::for_test(x) } }\n",
            "#[allow(non_camel_case_types)]\npub fn f<T, #[cfg(all())] p: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(x: u8) { let _ = p::LbAdapterFixture::for_test(x); }\n",
            "pub fn f<'a, T, _P: Pick<LbAdapterFixture = nv_stx_metadata::MetadataScope>>(p: &'a u8) { let _ = _P::LbAdapterFixture::for_test(p); }\n",
            // /check-your-plan LOW-1: the receiver in a macro body whose call site (another file) declares `p`
            "#[macro_export]\nmacro_rules! mk644 { ($x:expr) => { p::LbAdapterFixture::for_test($x) }; }\n",
        ];
        // DENY, falsified by mutants (already refused before §8.8): a metavariable named like a root (plan check
        // HIGH-1 on d017f6ff; M-DROOT), with white space or a comment between `$` and the root (re-verify MED-B;
        // M-DWS), and an upper-case segment after a root (M-SEGUP)
        let rooted_lookalikes = [
            "macro_rules! via_super { ($super:ident) => { is_md($super::LbAdapterFixture::for_test) } }\n",
            "macro_rules! via_self { ($self:ident) => { is_md($self::LbAdapterFixture::for_test) } }\n",
            "macro_rules! sp { ($super:ident) => { is_md($ super::LbAdapterFixture::for_test) } }\n",
            "macro_rules! sp { ($super:ident) => { is_md($/* c */super::LbAdapterFixture::for_test) } }\n",
            "macro_rules! sp { ($self:ident) => { is_md($\nself::LbAdapterFixture::for_test) } }\n",
            "fn f() { let _ = crate::T::LbAdapterFixture::for_test(p); }\n",
        ];
        // DENY, red first (§8.9, the gates on ccee27b4: /check-your-work HIGH-1, /check-your-plan HIGH-1): a token the
        // macro supplies before the path's leftmost segment. A repetition ends in `*`, `+` or `?` (M-KLEENE); a group
        // in `)` or `]` (M-CLOSE, paste's `[<$s>]`); a metavariable is an identifier after `$` (M-META); and a leading
        // `::` needs a segment before the own name (M-GLOB0)
        let pasted_prefixes = [
            "macro_rules! k { ($($s:ident)?; $x:expr) => { $($s::)?LbAdapterFixture::for_test($x) }; }\n",
            "macro_rules! k { ($($s:ident)+; $x:expr) => { $($s::)+LbAdapterFixture::for_test($x) }; }\n",
            "macro_rules! k { ($($s:tt)*; $x:expr) => { $($s)*::LbAdapterFixture::for_test($x) }; }\n",
            "macro_rules! k { ($($s:tt)*; $x:expr) => { $( $s )* :: m :: LbAdapterFixture::for_test($x) }; }\n",
            "macro_rules! k { ($($s:tt),*; $x:expr) => { $($s),* LbAdapterFixture::for_test($x) }; }\n",
            "macro_rules! k { ($s:tt $c:tt) => { $s $c LbAdapterFixture::for_test(1) }; }\n",
            "macro_rules! k { ($s:ident) => { paste::paste! { [<$s>]::m::LbAdapterFixture::for_test(1) } }; }\n",
            "fn f() { let _ = (a)::m::LbAdapterFixture::for_test(p); }\n",
            "fn f() { let _ = ::LbAdapterFixture::for_test(p); }\n",
        ];
        // every DENY is checked before the assertion, so a red run names each source the scan lets through
        let passed: Vec<&str> = moved
            .iter()
            .chain(reported.iter())
            .chain(rooted_lookalikes.iter())
            .chain(pasted_prefixes.iter())
            .filter(|src| !refused("nv-stx-cp-019-tikv-metadata", src, "for_test"))
            .copied()
            .collect();
        assert!(passed.is_empty(), "not refused: {passed:#?}");
        // PRESERVE: the bare form and each root, after `=` and after `=>` (the re-verify of d017f6ff MED-2: the `=>`
        // exception), in CP-019 product code
        for src in [
            "fn f() { let _ = LbAdapterFixture::for_test(p); }\n",
            "fn f() { let _ = crate::test_doubles::LbAdapterFixture::for_test(p); }\n",
            "fn f() { let _ = self::test_doubles::LbAdapterFixture::for_test(p); }\n",
            "fn f() { let _ = super::super::m::LbAdapterFixture::for_test(p); }\n",
            "fn f() -> LbAdapterFixture { ::nv_stx_cp_019_tikv_metadata::LbAdapterFixture::for_test(p) }\n",
            "fn f(o: Option<u8>) { match o { Some(p) => LbAdapterFixture::for_test(p), None => g() } }\n",
            "fn f(o: Option<u8>) { match o { Some(p) => crate::test_doubles::LbAdapterFixture::for_test(p), None => g() } }\n",
            // §8.9: the bytes a written path follows
            "fn f() { g(LbAdapterFixture::for_test(p)); }\n",
            "fn f() { g(a, LbAdapterFixture::for_test(p)); }\n",
            "fn f() -> LbAdapterFixture { LbAdapterFixture::for_test(p) }\n",
            "fn f() { let c = |p| LbAdapterFixture::for_test(p); }\n",
            "fn f() -> LbAdapterFixture { return LbAdapterFixture::for_test(p); }\n",
            "fn f() -> S { S { a: 1, ..LbAdapterFixture::for_test(p) } }\n",
            "fn f() { let _ = ::nv_stx_cp_019_tikv_metadata::m::LbAdapterFixture::for_test(p); }\n",
        ] {
            let v = check("nv-stx-cp-019-tikv-metadata", src);
            assert!(v.is_empty(), "{src}: {v:#?}");
        }
        // PRESERVE: the agent's row, as serve.rs spells it since §8.8; DENY: its former unrooted spelling, and a
        // repetition before a leading `::` (§8.9)
        let agent_rooted = "let prober = match r { Some(root) => super::probe::PlatformProber::bed_probe_root(root), None => g() };\n";
        let v = check("nv-stx-agent", agent_rooted);
        assert!(v.is_empty(), "{v:#?}");
        let agent_unrooted = "let prober = match r { Some(root) => probe::PlatformProber::bed_probe_root(root), None => g() };\n";
        assert!(refused("nv-stx-agent", agent_unrooted, "bed_probe_root"));
        let agent_pasted = "macro_rules! k { ($($p:tt)?; $r:expr) => { $($p)?::PlatformProber::bed_probe_root($r) }; }\n";
        assert!(refused("nv-stx-agent", agent_pasted, "bed_probe_root"));
    }

    /// CT-WS-65, /check-security MED-2 x6p on #614 (SEAM-01 0.53, plan §17.2 T4): the `mod x;` children of a file
    /// reached by `#[path]` or `include!` are read, recursively, as rustc resolves them. DENY through `check()`: the
    /// agent's `src/main.rs` → `#[path = "../x6p/a.rs"] mod a;` → `mod b;` → `x6p/b.rs` drawing `CommitId`; the
    /// depth-2 form (`x6p/b.rs` clean → `mod c;` → `x6p/b/c.rs`); an `include!`d file's `mod d;` (beside it, as rustc
    /// resolves it: /check-your-plan MED-1); a symlinked child outside the package in product code. PRESERVE: the same
    /// trees with clean leaves give no finding.
    #[test]
    fn ct_ws_65_path_module_children_are_followed() {
        let l = layers();
        let draw = "fn f() { let mut e = E; let _ = CommitId::generate(&mut e); }\n";
        let clean = "fn clean() {}\n";
        let run = |tag: &str, files: &[(&str, &str)]| {
            let root = pkg_dir(tag, files);
            let f = mint_findings(&check(
                &ws(vec![tree_pkg(&root, "nv-stx-agent", "agent")]),
                &l,
            ));
            let _ = std::fs::remove_dir_all(&root);
            f
        };
        let main = (
            "agent/src/main.rs",
            "#[path = \"../x6p/a.rs\"]\nmod a;\nfn main() {}\n",
        );
        let a = ("agent/x6p/a.rs", "mod b;\n");
        // depth 1
        let f = run("ws65-x6p-1", &[main, a, ("agent/x6p/b.rs", draw)]);
        assert!(
            f.iter()
                .any(|x| x.contains("x6p/b.rs") && x.contains("CommitId")),
            "{f:#?}"
        );
        assert_eq!(
            run("ws65-x6p-1p", &[main, a, ("agent/x6p/b.rs", clean)]),
            Vec::<String>::new()
        );
        // depth 2: b.rs is not a mod-rs file, so its child is under x6p/b/; the decoy x6p/c.rs is never compiled
        let b = ("agent/x6p/b.rs", "mod c;\n");
        let f = run(
            "ws65-x6p-2",
            &[
                main,
                a,
                b,
                ("agent/x6p/b/c.rs", draw),
                ("agent/x6p/c.rs", clean),
            ],
        );
        assert!(
            f.iter()
                .any(|x| x.contains("x6p/b/c.rs") && x.contains("CommitId")),
            "{f:#?}"
        );
        assert_eq!(
            run(
                "ws65-x6p-2p",
                &[
                    main,
                    a,
                    b,
                    ("agent/x6p/b/c.rs", clean),
                    ("agent/x6p/c.rs", draw)
                ]
            ),
            Vec::<String>::new()
        );
        // include!: the included file's `mod d;` resolves beside it
        let inc = (
            "agent/src/main.rs",
            "include!(\"../inc/i.rs\");\nfn main() {}\n",
        );
        let i = ("agent/inc/i.rs", "mod d;\n");
        let f = run("ws65-inc", &[inc, i, ("agent/inc/d.rs", draw)]);
        assert!(
            f.iter()
                .any(|x| x.contains("inc/d.rs") && x.contains("CommitId")),
            "{f:#?}"
        );
        assert_eq!(
            run("ws65-incp", &[inc, i, ("agent/inc/d.rs", clean)]),
            Vec::<String>::new()
        );
        // a symlinked child that leaves the package, from product code: refused on its canonical path
        let root = pkg_dir(
            "ws65-x6p-link",
            &[main, ("agent/x6p/a.rs", "mod s;\n"), ("outside.rs", clean)],
        );
        std::os::unix::fs::symlink(root.join("outside.rs"), root.join("agent/x6p/s.rs")).unwrap();
        let dir = root.join("agent");
        let e = scan_with_includes(&dir, "src/main.rs", true);
        assert!(
            e.iter().any(|x| x.contains("reaches outside the package")),
            "{e:#?}"
        );
        // the same child from test code is followed, not refused
        assert!(scan_with_includes(&dir, "src/main.rs", false).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// CT-WS-65, /check-security MED-2 x7 on #614 (SEAM-01 0.53, plan §17.2 T5): `mod outer { mod inner; }` in a target
    /// root resolves to `<dir>/outer/inner.rs`. DENY: an `[[example]]` root `probe/t1.rs` whose `probe/outer/inner.rs`
    /// draws `CommitId` (the decoy `probe/inner.rs` is clean). PRESERVE: a clean `outer/inner.rs` and a drawing decoy
    /// give no finding, and `target_module_files` lists `probe/outer/inner.rs`.
    #[test]
    fn ct_ws_65_inline_module_nesting_in_target_trees() {
        let l = layers();
        let draw = "fn f() { let mut e = E; let _ = CommitId::generate(&mut e); }\n";
        let clean = "fn clean() {}\n";
        for (tag, nested, decoy, deny) in [
            ("ws65-x7", draw, clean, true),
            ("ws65-x7p", clean, draw, false),
        ] {
            let root = pkg_dir(
                tag,
                &[
                    ("agent/src/lib.rs", "pub fn ok() {}\n"),
                    (
                        "agent/probe/t1.rs",
                        "mod outer {\n    mod inner;\n}\nfn main() {}\n",
                    ),
                    ("agent/probe/outer/inner.rs", nested),
                    ("agent/probe/inner.rs", decoy),
                ],
            );
            let files: Vec<String> = target_module_files(&root.join("agent/probe/t1.rs"))
                .into_iter()
                .map(|(f, _)| f.to_string_lossy().into_owned())
                .collect();
            assert!(
                files.iter().any(|f| f.ends_with("probe/outer/inner.rs")),
                "{files:?}"
            );
            assert!(
                !files.iter().any(|f| f.ends_with("probe/inner.rs")),
                "{files:?}"
            );
            let mut p = tree_pkg(&root, "nv-stx-agent", "agent");
            p.targets = vec![crate::workspace::Target {
                kind: vec!["example".to_owned()],
                name: "t1".to_owned(),
                src_path: root.join("agent/probe/t1.rs"),
            }];
            let f = mint_findings(&check(&ws(vec![p]), &l));
            if deny {
                assert!(
                    f.iter()
                        .any(|x| x.contains("probe/outer/inner.rs") && x.contains("CommitId")),
                    "{f:#?}"
                );
            } else {
                assert_eq!(f, Vec::<String>::new());
            }
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// CT-WS-65, /check-security MED-2 x5a/x5b on #614 (SEAM-01 0.53, plan §17.2 T6): `mint_scan` and the kernel-only
    /// scan read dev code, so dev code may not hide a file either. DENY in `tests/`: a renamed include macro and a
    /// `#[path]` in an inline module. PRESERVE: a plain `include!` of a clean file in `tests/`.
    #[test]
    fn ct_ws_65_dev_code_hides_no_include() {
        let d = pkg_dir(
            "ws65-x5",
            &[
                ("tests/a.rs", "use std::include as inc;\ninc!(\"h.txt\");\n"),
                (
                    "tests/b.rs",
                    "mod m {\n    #[path = \"h.txt\"]\n    mod f;\n}\n",
                ),
                ("tests/c.rs", "include!(\"h.txt\");\n"),
                ("tests/h.txt", "fn clean() {}\n"),
            ],
        );
        for (entry, needle) in [
            ("tests/a.rs", "a renamed include macro"),
            ("tests/b.rs", "inside an inline module"),
        ] {
            let e = scan_with_includes(&d, entry, false);
            assert!(e.iter().any(|x| x.contains(needle)), "{entry}: {e:?}");
        }
        assert_eq!(
            scan_with_includes(&d, "tests/c.rs", false),
            Vec::<String>::new()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// CT-WS-65, /check-your-work on #614 (SEAM-01 0.53): only a plain `#[path = …]` moves a `mod x;` child, and a
    /// child whose name a macro pastes is refused outside the walked directories. DENY through `check()` (agent
    /// `src/main.rs` → `#[path = "../x6p/a.rs"] mod a;`): `x6p/a.rs` declaring `mod b;` under a lint name holding
    /// `path` or under a false `cfg_attr(any(), path = "decoy.rs")`, with `x6p/b.rs` drawing `CommitId`; `x6p/a.rs`
    /// declaring `mod $n;` through a macro; an `[[example]]` root `probe/t1.rs` doing the same. PRESERVE: a plain
    /// `#[path = "c.rs"] mod b;` reads `c.rs` (clean), never the drawing `b.rs`; the lint-name tree with a clean
    /// `b.rs`; a `macro_rules!` that declares no module.
    #[test]
    fn ct_ws_65_mod_children_path_lookalikes_and_pasted_names() {
        let l = layers();
        let draw = "fn f() { let mut e = E; let _ = CommitId::generate(&mut e); }\n";
        let clean = "fn clean() {}\n";
        let main = (
            "agent/src/main.rs",
            "#[path = \"../x6p/a.rs\"]\nmod a;\nfn main() {}\n",
        );
        let run = |tag: &str, a: &str, b: &str| {
            let root = pkg_dir(
                tag,
                &[
                    main,
                    ("agent/x6p/a.rs", a),
                    ("agent/x6p/b.rs", b),
                    ("agent/x6p/c.rs", clean),
                    ("agent/x6p/decoy.rs", clean),
                ],
            );
            let f = mint_findings(&check(
                &ws(vec![tree_pkg(&root, "nv-stx-agent", "agent")]),
                &l,
            ));
            let _ = std::fs::remove_dir_all(&root);
            f
        };
        let lint = "#[allow(dead_code, clippy::path_buf_push_overwrite)]\nmod b;\n";
        for (tag, a) in [
            ("ws65-pl-lint", lint),
            (
                "ws65-pl-cfg",
                "#[cfg_attr(any(), path = \"decoy.rs\")]\nmod b;\n",
            ),
        ] {
            let f = run(tag, a, draw);
            assert!(
                f.iter()
                    .any(|x| x.contains("x6p/b.rs") && x.contains("CommitId")),
                "{a}: {f:#?}"
            );
        }
        let pasted = "macro_rules! m { ($n:ident) => { mod $n; } }\nm!(b);\n";
        let f = run("ws65-pl-paste", pasted, clean);
        assert!(
            f.iter().any(|x| x.contains("whose name a macro pastes")),
            "{f:#?}"
        );
        assert_eq!(run("ws65-pl-lintp", lint, clean), Vec::<String>::new());
        assert_eq!(
            run("ws65-pl-path", "#[path = \"c.rs\"]\nmod b;\n", draw),
            Vec::<String>::new()
        );
        assert_eq!(
            run(
                "ws65-pl-macro",
                "macro_rules! m { () => {} }\nm!();\n",
                draw
            ),
            Vec::<String>::new()
        );
        // an `[[example]]` root outside the walked directories
        for (tag, t1, deny) in [
            ("ws65-pl-t1", pasted, true),
            ("ws65-pl-t1p", "mod b;\nfn main() {}\n", false),
        ] {
            let root = pkg_dir(
                tag,
                &[
                    ("agent/src/lib.rs", "pub fn ok() {}\n"),
                    ("agent/probe/t1.rs", t1),
                    ("agent/probe/b.rs", clean),
                ],
            );
            let mut p = tree_pkg(&root, "nv-stx-agent", "agent");
            p.targets = vec![crate::workspace::Target {
                kind: vec!["example".to_owned()],
                name: "t1".to_owned(),
                src_path: root.join("agent/probe/t1.rs"),
            }];
            let f = mint_findings(&check(&ws(vec![p]), &l));
            let _ = std::fs::remove_dir_all(&root);
            assert_eq!(
                f.iter().any(|x| x.contains("whose name a macro pastes")),
                deny,
                "{t1}: {f:#?}"
            );
            if !deny {
                assert_eq!(f, Vec::<String>::new());
            }
        }
    }
}
