//! The bed's `lb.s3` endpoint directory (WP-D0-16 P5-3d-2, plan D5; XO ruling Q3, 5 November 2026): the namespace
//! bindings the S3 front end resolves an SNI against, until SEAM-12's endpoint subscription exists. A stand-in under
//! SEAM-03 OD-MD-29, loaded from `identity.files.endpoints` in a `bed-file-identity` build only, and refused on a
//! non-dev trust domain.
//!
//! The file, `nv-stx.lb-endpoints.v1`, is a strict TOML subset parsed here (the lb links no TOML parser): blank lines,
//! whole-line `#` comments, one `schema = "nv-stx.lb-endpoints.v1"` line first, then one `[[endpoint]]` table per
//! endpoint with exactly these keys, each once, `key = "text"` or `key = <decimal>`:
//!
//! | Key | Value |
//! |---|---|
//! | `alias` | the DNS name the SNI is matched against (lowercase), one of the `lb.s3` leaf's SAN names |
//! | `endpoint` | SEAM-02 `EndpointId` text (`ep_...`) |
//! | `generation` | `EndpointGeneration`, non-zero |
//! | `tenant`, `namespace` | SEAM-02 `TenantId`, `NamespaceId` text |
//! | `signing_region` | the SigV4 region (SEAM-07 OD-S3-06) |
//! | `state` | `pending`, `active`, `suspended` or `retired` |
//! | `profile_id` | SEAM-02 `NamespaceProfileId` text |
//! | `profile_version`, `policy_generation`, `namespace_epoch`, `storage_format_version` | the advisory envelope generations (SEAM-08 §3.4), non-zero |
//!
//! Anything else (an unknown or repeated key, an escape, an inline comment, a value out of range, a duplicate alias, more
//! than [`MAX_ENDPOINTS`] tables, a file over [`MAX_FILE`]) refuses the whole file (exit 78). It holds no secret. It is
//! a subset of SEAM-12 §3.8.1's `EndpointRecord`: `security_profile`, `exposure`, `tls_identity` and `port` are not
//! carried, so SEAM-07 §3.5 step 6 is not enforced in the interim.
//!
//! A product build has no endpoint directory file (the file reader is bed-only, and never a product fallback). Its
//! directory comes from the root-signed metadata catalog storage loads too (S1.23 P11): the lb's catalog door
//! (`super::catalog_door`) verifies it and hands it to [`EndpointDirectory::from_catalog`], which builds one
//! [`Endpoint`] from each `endpoints[].front` row whose alias this lb's endpoint certificate serves. Without a catalog,
//! or with a refused one, the directory is [`EndpointDirectory::empty`] and every `lb.s3` request is 421.
#![cfg_attr(
    not(feature = "bed-file-identity"),
    allow(
        dead_code,
        reason = "the file parser serves the bed's directory only (S1.23 P11)"
    )
)]

#[cfg(feature = "bed-file-identity")]
use std::path::Path;

#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_metadata::catalog::{Catalog, DocumentError, FrontEndpoint, FrontState};
use nv_stx_rpc::proto;
use nv_stx_s3::adapter::EndpointStateView;
use nv_stx_s3::sigv4::{EndpointBindingRef, SigningRegion};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::EndpointBinding;
use nv_stx_types::generation::EndpointGeneration;
use nv_stx_types::id::{EndpointId, NamespaceId, NamespaceProfileId, TenantId};

#[cfg(feature = "bed-file-identity")]
use crate::admission::{open_regular, read_bounded};
use crate::config::{LbConfigError, field};

/// The file's schema line value.
pub(crate) const SCHEMA: &str = "nv-stx.lb-endpoints.v1";
/// At most this many endpoints.
pub(crate) const MAX_ENDPOINTS: usize = 64;
/// The file is at most 64 KiB.
pub(crate) const MAX_FILE: usize = 64 * 1024;
const KEY: &str = "identity.files.endpoints";

/// One namespace endpoint binding.
#[derive(Clone)]
pub(crate) struct Endpoint {
    /// The alias, lowercase.
    pub(crate) alias: String,
    /// The binding and its namespace scope: the namespace authority of every request it resolves (INV-S3-01).
    pub(crate) binding: EndpointBindingRef,
    /// The SigV4 region.
    pub(crate) region: SigningRegion,
    /// Its lifecycle state.
    pub(crate) state: EndpointStateView,
    /// The SEAM-08 envelope scope of every META call made for it: tenant, namespace and advisory generations.
    pub(crate) scope: proto::EnvelopeScope,
}

impl core::fmt::Debug for Endpoint {
    // SEAM-07 INV-S3-39: shapes only; no host name in diagnostics
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Endpoint")
            .field("alias_len", &self.alias.len())
            .field("endpoint", &self.binding.binding.endpoint)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// The directory: at most [`MAX_ENDPOINTS`] bindings with distinct aliases.
#[derive(Clone, Debug, Default)]
pub(crate) struct EndpointDirectory {
    entries: Vec<Endpoint>,
}

impl EndpointDirectory {
    /// No endpoint: every request is 421.
    pub(crate) fn empty() -> Self {
        Self::default()
    }

    /// How many endpoints it holds.
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// The file at `path`, for an lb whose admission-signers file names `trust_domain`.
    ///
    /// # Errors
    /// A field refusal of `identity.files.endpoints` (exit 78): a non-dev trust domain, an unreadable file, or any
    /// rule of the module documentation.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn load(path: &Path, trust_domain: &str) -> Result<Self, LbConfigError> {
        // SEAM-03 OD-MD-29: the stand-in exists only on a dev trust domain, re-checked here so it never rests on the
        // admission-signers rule alone
        if !is_dev_trust_domain(trust_domain) {
            return Err(field(KEY, "refused outside a dev trust domain (OD-MD-29)"));
        }
        let (f, _) = open_regular(path, KEY)?;
        let bytes = read_bounded(f, MAX_FILE, KEY, "is over 64 KiB")?;
        let text = core::str::from_utf8(&bytes).map_err(|_| field(KEY, "is not UTF-8"))?;
        Self::parse(text)
    }

    /// Parses the file text (module documentation).
    ///
    /// # Errors
    /// A field refusal of `identity.files.endpoints`.
    pub(crate) fn parse(text: &str) -> Result<Self, LbConfigError> {
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        match lines.next().map(pair) {
            Some(Ok(("schema", Value::Text(s)))) if s == SCHEMA => {}
            _ => {
                return Err(field(
                    KEY,
                    "must start with schema = \"nv-stx.lb-endpoints.v1\"",
                ));
            }
        }
        let mut tables: Vec<Vec<(&str, Value<'_>)>> = Vec::new();
        for line in lines {
            if line == "[[endpoint]]" {
                if tables.len() == MAX_ENDPOINTS {
                    return Err(field(KEY, "holds more than 64 endpoints"));
                }
                tables.push(Vec::new());
                continue;
            }
            let Some(t) = tables.last_mut() else {
                return Err(field(KEY, "a key outside an [[endpoint]] table"));
            };
            let (k, v) = pair(line)?;
            if t.iter().any(|(seen, _)| *seen == k) {
                return Err(field(KEY, "a key repeated in one endpoint"));
            }
            t.push((k, v));
        }
        let mut entries: Vec<Endpoint> = Vec::with_capacity(tables.len());
        for t in &tables {
            let e = entry(t)?;
            if entries.iter().any(|x| x.alias == e.alias) {
                return Err(field(KEY, "an alias appears twice"));
            }
            entries.push(e);
        }
        Ok(Self { entries })
    }

    /// The directory of a verified catalog's `endpoints[].front` rows (S1.23 P11) for an lb whose endpoint certificate
    /// serves `covered` (the `load_endpoint` resolver's alias: `EndpointResolver` answers that one SNI only, SEAM-12
    /// INV-NET-25). Gives the directory and how many rows were not bound.
    ///
    /// Every row is checked first, so a malformed row refuses the whole catalog, never only itself. Then only the rows
    /// whose alias is `covered` are bound: a cluster catalog lists endpoints other lbs hold, and a row whose alias this
    /// lb's certificate does not serve is counted, never bound (an SNI for it is 421 at the TLS layer and again here).
    /// A row is bound with its state: only `active` serves; `pending` and `retired` are 421 and `suspended` is 403
    /// `S3_ENDPOINT_SUSPENDED` in CP-021's `parse_head` (SEAM-07 §3.5 step 5), never a default namespace.
    ///
    /// Each [`Endpoint`] is the bed parser's: the binding (endpoint, generation, the row's tenant and namespace), the
    /// SigV4 region, the state, and the envelope scope with the row's tenant and namespace, its advisory
    /// `policy_generation` and its namespace's `namespace_authority` values. That scope is advisory and fills only the
    /// C2 `LookupCredential` and `ReadPolicyState` envelopes; the EXEC envelope takes its generations from the
    /// `PolicyStateAnswer.namespace_authority` the decision was read with (`relay::envelope_scope`, SEAM-08 §3.4).
    ///
    /// # Errors
    /// A [`DocumentError::Field`] naming the row's key and rule, never a value.
    #[cfg_attr(
        all(feature = "bed-file-identity", not(test)),
        allow(
            dead_code,
            reason = "a bed build's directory is its identity.files.endpoints file; its tests run catalogs through here"
        )
    )]
    pub(crate) fn from_catalog(
        catalog: &Catalog,
        covered: &str,
    ) -> Result<(Self, usize), DocumentError> {
        let mut checked: Vec<Endpoint> = Vec::with_capacity(catalog.front_endpoints().len());
        for f in catalog.front_endpoints() {
            checked.push(front_entry(f)?);
        }
        let total = checked.len();
        // SEAM-12 INV-NET-25: only an alias this lb's certificate serves is bound; the others are not this lb's
        let entries: Vec<Endpoint> = checked.into_iter().filter(|e| e.alias == covered).collect();
        if entries.len() > MAX_ENDPOINTS {
            return Err(DocumentError::Field {
                key: "endpoints[].front",
                rule: "binds more than 64 endpoints",
            });
        }
        let unbound = total.saturating_sub(entries.len());
        Ok((Self { entries }, unbound))
    }

    /// The binding whose alias is `sni`, or of which `sni` is one label under the alias (virtual-hosted addressing);
    /// `None` otherwise (421, SEAM-12 INV-NET-25). Matched in lowercase; the namespace comes only from here
    /// (INV-S3-01).
    pub(crate) fn lookup(&self, sni: &str) -> Option<&Endpoint> {
        let sni = sni.to_ascii_lowercase();
        // SEAM-07 INV-S3-01: §3.5 step 2 before step 4, over every entry and never in file order: an exact alias
        // wins, so `bed.invalid` listed first never captures `x.bed.invalid` when `x.bed.invalid` is itself an alias
        if let Some(e) = self.entries.iter().find(|e| e.alias == sni) {
            return Some(e);
        }
        // step 4: strip exactly one non-empty first label, then the rest must equal an alias exactly
        let (label, rest) = sni.split_once('.')?;
        if label.is_empty() {
            return None;
        }
        self.entries.iter().find(|e| e.alias == rest)
    }

    /// (S4.20) The SEAM-08 envelope scope of the first binding of `namespace`, for a C2 call made for the namespace
    /// itself rather than for a request's endpoint (`AppendMeterCheckpoint`); `None` when no binding names it. Its
    /// generations are the endpoint record's, advisory (SEAM-08 §3.28, 0.11).
    pub(crate) fn scope_of_namespace(
        &self,
        namespace: NamespaceId,
    ) -> Option<proto::EnvelopeScope> {
        self.entries
            .iter()
            .find(|e| e.binding.scope.namespace == namespace)
            .map(|e| e.scope.clone())
    }
}

enum Value<'a> {
    Text(&'a str),
    Number(u64),
}

/// One `key = value` line.
fn pair(line: &str) -> Result<(&str, Value<'_>), LbConfigError> {
    let bad = || field(KEY, "a line that is not key = \"text\" or key = <decimal>");
    let (k, v) = line.split_once('=').ok_or_else(bad)?;
    let (k, v) = (k.trim(), v.trim());
    if k.is_empty() || !k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return Err(bad());
    }
    if let Some(s) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        // no escapes, no embedded quotes, printable ASCII only
        if s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return Ok((k, Value::Text(s)));
        }
        return Err(bad());
    }
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return v.parse().map(|n| (k, Value::Number(n))).map_err(|_| bad());
    }
    Err(bad())
}

const KEYS: [&str; 12] = [
    "alias",
    "endpoint",
    "generation",
    "tenant",
    "namespace",
    "signing_region",
    "state",
    "profile_id",
    "profile_version",
    "policy_generation",
    "namespace_epoch",
    "storage_format_version",
];

fn entry(t: &[(&str, Value<'_>)]) -> Result<Endpoint, LbConfigError> {
    // SEAM-19 INV-DEP-41: an unknown key refuses the file, never ignored
    if t.iter().any(|(k, _)| !KEYS.contains(k)) {
        return Err(field(KEY, "an unknown key in an endpoint"));
    }
    let text = |name: &str| -> Result<&str, LbConfigError> {
        match t.iter().find(|(k, _)| *k == name) {
            Some((_, Value::Text(s))) => Ok(s),
            Some(_) => Err(field(KEY, "a text key holds a number")),
            None => Err(field(KEY, "an endpoint misses a key")),
        }
    };
    let number = |name: &str| -> Result<u64, LbConfigError> {
        match t.iter().find(|(k, _)| *k == name) {
            Some((_, Value::Number(n))) if *n != 0 => Ok(*n),
            Some((_, Value::Number(_))) => Err(field(KEY, "a generation is 0")),
            Some(_) => Err(field(KEY, "a number key holds text")),
            None => Err(field(KEY, "an endpoint misses a key")),
        }
    };
    let id = |name: &str| -> Result<[u8; 16], LbConfigError> {
        let s = text(name)?;
        let b = match name {
            "endpoint" => s.parse::<EndpointId>().map(|i| *i.as_bytes()),
            "tenant" => s.parse::<TenantId>().map(|i| *i.as_bytes()),
            "namespace" => s.parse::<NamespaceId>().map(|i| *i.as_bytes()),
            _ => s.parse::<NamespaceProfileId>().map(|i| *i.as_bytes()),
        };
        b.map_err(|_| field(KEY, "an id is not its SEAM-02 kind's canonical text"))
    };
    let alias = text("alias")?;
    // SEAM-07 INV-S3-01: an empty alias, or an empty label (`a..b`), would let `lookup`'s one-label-under match take
    // SNIs no alias names; every label is 1..=63 bytes
    if alias.len() > 253
        || alias.split('.').any(|l| l.is_empty() || l.len() > 63)
        || !alias
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(field(KEY, "an alias is not a lowercase DNS name"));
    }
    let state = match text("state")? {
        "pending" => EndpointStateView::Pending,
        "active" => EndpointStateView::Active,
        "suspended" => EndpointStateView::Suspended,
        "retired" => EndpointStateView::Retired,
        _ => {
            return Err(field(
                KEY,
                "state is not pending, active, suspended or retired",
            ));
        }
    };
    let region = SigningRegion::new(text("signing_region")?.as_bytes())
        .ok_or_else(|| field(KEY, "signing_region is not a SigV4 region"))?;
    let endpoint = EndpointId::from_bytes(id("endpoint")?)
        .map_err(|_| field(KEY, "endpoint is not an EndpointId"))?;
    let tenant_b = id("tenant")?;
    let namespace_b = id("namespace")?;
    let tenant =
        TenantId::from_bytes(tenant_b).map_err(|_| field(KEY, "tenant is not a TenantId"))?;
    let namespace = NamespaceId::from_bytes(namespace_b)
        .map_err(|_| field(KEY, "namespace is not a NamespaceId"))?;
    let generation = EndpointGeneration::new(number("generation")?)
        .ok_or_else(|| field(KEY, "generation is 0"))?;
    let storage_format_version = u32::try_from(number("storage_format_version")?)
        .ok()
        .filter(|v| *v <= u32::from(u16::MAX))
        .ok_or_else(|| field(KEY, "storage_format_version is not 1..=65535"))?;
    let scope = proto::EnvelopeScope {
        tenant: tenant_b.to_vec(),
        namespace: namespace_b.to_vec(),
        profile_id: id("profile_id")?.to_vec(),
        profile_version: number("profile_version")?,
        policy_generation: number("policy_generation")?,
        namespace_epoch: number("namespace_epoch")?,
        storage_format_version,
    };
    Ok(Endpoint {
        alias: alias.to_owned(),
        binding: EndpointBindingRef {
            binding: EndpointBinding {
                endpoint,
                generation,
            },
            scope: NamespaceScope { tenant, namespace },
        },
        region,
        state,
        scope,
    })
}

/// One catalog `front` row as the bed parser's [`Endpoint`] (S1.23 P11; [`EndpointDirectory::from_catalog`]). The
/// catalog parser checked the alias, the region's shape, the state and every generation; the region is checked again
/// here as the SigV4 type the front end takes, so the two can never disagree silently.
#[cfg_attr(
    all(feature = "bed-file-identity", not(test)),
    allow(
        dead_code,
        reason = "a bed build's directory is its identity.files.endpoints file"
    )
)]
fn front_entry(f: &FrontEndpoint) -> Result<Endpoint, DocumentError> {
    let region = SigningRegion::new(f.signing_region.as_bytes()).ok_or(DocumentError::Field {
        key: "endpoints[].front.signing_region",
        rule: "is not a SigV4 region",
    })?;
    let state = match f.state {
        FrontState::Pending => EndpointStateView::Pending,
        FrontState::Active => EndpointStateView::Active,
        FrontState::Suspended => EndpointStateView::Suspended,
        FrontState::Retired => EndpointStateView::Retired,
    };
    // the advisory envelope of the C2 calls (SEAM-08 §3.4), as the bed parser fills it
    let scope = proto::EnvelopeScope {
        tenant: f.scope.tenant.as_bytes().to_vec(),
        namespace: f.scope.namespace.as_bytes().to_vec(),
        profile_id: f.profile_id.as_bytes().to_vec(),
        profile_version: f.profile_version.get(),
        policy_generation: f.policy_generation.get(),
        namespace_epoch: f.namespace_epoch.get(),
        storage_format_version: u32::from(f.storage_format_version.get()),
    };
    Ok(Endpoint {
        alias: f.alias.clone(),
        binding: EndpointBindingRef {
            binding: EndpointBinding {
                endpoint: f.endpoint,
                generation: f.generation,
            },
            scope: f.scope,
        },
        region,
        state,
        scope,
    })
}
