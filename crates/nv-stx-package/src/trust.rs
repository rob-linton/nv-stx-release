//! The package trust policy (SEAM-19 §3.15, host journal record 0x8011; `schemas/formats/trust-policy.v1.schema.json`).

use crate::digest::{ArtifactDigest, parse_artifact_digest, sha256};
use crate::dsse::b64_decode;
use crate::manifest::{ArtifactKind, ExecutionClass, key_id_ok, name_ok, publisher_id_ok};
use serde::Deserialize;
use std::collections::BTreeMap;

/// Signature algorithm of a trust key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum SigAlg {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
}

impl SigAlg {
    /// The schema string.
    pub fn as_str(self) -> &'static str {
        match self {
            SigAlg::Ed25519 => "ed25519",
            SigAlg::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            SigAlg::MlDsa65 => "ml-dsa-65",
        }
    }
}

/// Policy class (MASTER_PLAN F83). A card never accepts `Fixture` through `/v1/system/trust`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyClass {
    Production,
    PreRelease,
    Fixture,
}

/// A package-trust signing key (not SEAM-15's `KeyRef`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustKeyRef {
    pub key_id: String,
    pub alg: SigAlg,
    pub public_key: Vec<u8>,
    pub fingerprint: [u8; 32],
}

/// Publisher rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherRule {
    pub publisher_id: String,
    pub keys: Vec<TrustKeyRef>,
    pub allowed_kinds: Vec<ArtifactKind>,
    pub allowed_classes: Vec<ExecutionClass>,
}

/// Builder rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderRule {
    pub builder_id: String,
    pub keys: Vec<TrustKeyRef>,
    pub allowed_source_repos: Vec<String>,
}

/// The last accepted trust timestamp (its trust-root signature was checked by the trust route).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshnessState {
    pub sequence: u64,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    pub revoked_digests: Vec<ArtifactDigest>,
    pub revoked_keys: Vec<String>,
    pub min_security_version: BTreeMap<String, u32>,
}

/// A validated trust policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustPolicy {
    pub policy_class: PolicyClass,
    pub generation: u64,
    pub roots: Vec<TrustKeyRef>,
    pub publishers: Vec<PublisherRule>,
    pub builders: Vec<BuilderRule>,
    pub freshness: FreshnessState,
    pub freshness_max_age_s: u32,
    pub anti_rollback: BTreeMap<String, u32>,
    /// The retired `allowed_kinds`/`allowed_classes` entries the policy named and the parse skipped, as
    /// `<publisher_id>.<field>: <value>` (operator ruling q78: a policy written before `debug-tool` was retired still
    /// loads, and the retired form is never allowed). A publisher left with an empty list is dropped and recorded as
    /// `<publisher_id>: dropped`. The loader logs each one as a WARN.
    pub retired_skipped: Vec<String>,
}

/// The allowed entries of one list, in order, with each retired form skipped into `skipped`; any other unknown form
/// fails the whole policy, as before (fail closed: a retired form can only narrow what is allowed).
fn allowed<T: serde::de::DeserializeOwned>(
    publisher_id: &str,
    field: &str,
    list: Vec<String>,
    retired: impl Fn(&str) -> bool,
    skipped: &mut Vec<String>,
) -> Result<Vec<T>, PolicyInvalid> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        if retired(&s) {
            skipped.push(format!("{publisher_id}.{field}: {s}"));
            continue;
        }
        out.push(
            serde_json::from_value(serde_json::Value::String(s))
                .map_err(|e| PolicyInvalid(format!("publisher {publisher_id:?} {field}: {e}")))?,
        );
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    key_id: String,
    alg: SigAlg,
    public_key: String,
    fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPublisher {
    publisher_id: String,
    keys: Vec<RawKey>,
    // text first: a retired form is skipped, never a parse failure of the whole policy (operator ruling q78)
    allowed_kinds: Vec<String>,
    allowed_classes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuilder {
    builder_id: String,
    keys: Vec<RawKey>,
    allowed_source_repos: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFreshness {
    sequence: u64,
    issued_at_s: u64,
    expires_at_s: u64,
    revoked_digests: Vec<String>,
    revoked_keys: Vec<String>,
    min_security_version: BTreeMap<String, u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema: String,
    policy_class: PolicyClass,
    generation: u64,
    roots: Vec<RawKey>,
    publishers: Vec<RawPublisher>,
    builders: Vec<RawBuilder>,
    freshness: RawFreshness,
    freshness_max_age_s: u32,
    anti_rollback: BTreeMap<String, u32>,
}

/// Why a policy was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyInvalid(pub String);

fn key(raw: RawKey, class: PolicyClass) -> Result<TrustKeyRef, PolicyInvalid> {
    if !key_id_ok(&raw.key_id) {
        return Err(PolicyInvalid(format!("key id {:?}", raw.key_id)));
    }
    // SEAM-19 INV-DEP-52: the `fixture-` prefix is never trusted outside a fixture-class policy (F83)
    if class != PolicyClass::Fixture && raw.key_id.starts_with("fixture-") {
        return Err(PolicyInvalid(format!(
            "{class:?} policy lists reserved fixture key {}",
            raw.key_id
        )));
    }
    let pk = b64_decode(&raw.public_key)
        .ok_or_else(|| PolicyInvalid(format!("{}: public_key base64", raw.key_id)))?;
    let fp = raw
        .fingerprint
        .strip_prefix("sha256:")
        .and_then(crate::digest::parse_hex64);
    if fp != Some(sha256(&pk)) {
        return Err(PolicyInvalid(format!(
            "{}: fingerprint does not match the public key",
            raw.key_id
        )));
    }
    let len_ok = match raw.alg {
        SigAlg::Ed25519 => pk.len() == 32,
        SigAlg::EcdsaP256Sha256 => pk.len() == 65 && pk.first() == Some(&0x04),
        SigAlg::MlDsa65 => pk.len() == 1952,
    };
    if !len_ok {
        return Err(PolicyInvalid(format!(
            "{}: public key length for {}",
            raw.key_id,
            raw.alg.as_str()
        )));
    }
    let fingerprint = sha256(&pk);
    Ok(TrustKeyRef {
        key_id: raw.key_id,
        alg: raw.alg,
        public_key: pk,
        fingerprint,
    })
}

impl TrustPolicy {
    /// Parses and validates a policy (strict I-JSON bytes).
    pub fn from_json(bytes: &[u8]) -> Result<TrustPolicy, PolicyInvalid> {
        let v = crate::json::parse_strict(bytes, false).map_err(PolicyInvalid)?;
        let raw: RawPolicy = serde_json::from_value(v).map_err(|e| PolicyInvalid(e.to_string()))?;
        if raw.schema != "nv-stx.trust-policy.v1" {
            return Err(PolicyInvalid(format!("schema {:?}", raw.schema)));
        }
        if raw.generation == 0
            || raw.freshness_max_age_s == 0
            || raw.freshness_max_age_s > 31_536_000
            || raw.freshness.sequence == 0
        {
            return Err(PolicyInvalid(
                "generation, sequence or freshness_max_age_s out of range".into(),
            ));
        }
        let class = raw.policy_class;
        let keys = |ks: Vec<RawKey>| {
            ks.into_iter()
                .map(|k| key(k, class))
                .collect::<Result<Vec<_>, _>>()
        };
        let mut publishers = Vec::new();
        let mut retired_skipped = Vec::new();
        for p in raw.publishers {
            if !publisher_id_ok(&p.publisher_id)
                || p.keys.is_empty()
                || p.allowed_kinds.is_empty()
                || p.allowed_classes.is_empty()
            {
                return Err(PolicyInvalid(format!("publisher {:?}", p.publisher_id)));
            }
            let allowed_kinds: Vec<ArtifactKind> = allowed(
                &p.publisher_id,
                "allowed_kinds",
                p.allowed_kinds,
                ArtifactKind::is_retired,
                &mut retired_skipped,
            )?;
            let allowed_classes: Vec<ExecutionClass> = allowed(
                &p.publisher_id,
                "allowed_classes",
                p.allowed_classes,
                |s| crate::manifest::RETIRED_EXECUTION_CLASSES.contains(&s),
                &mut retired_skipped,
            )?;
            let pkeys = keys(p.keys)?;
            // a publisher that allowed only retired forms can admit nothing: dropped, never a failed policy
            if allowed_kinds.is_empty() || allowed_classes.is_empty() {
                retired_skipped.push(format!("{}: dropped", p.publisher_id));
                continue;
            }
            publishers.push(PublisherRule {
                publisher_id: p.publisher_id,
                keys: pkeys,
                allowed_kinds,
                allowed_classes,
            });
        }
        let mut builders = Vec::new();
        for b in raw.builders {
            if b.builder_id.is_empty() || b.keys.is_empty() || b.allowed_source_repos.is_empty() {
                return Err(PolicyInvalid(format!("builder {:?}", b.builder_id)));
            }
            builders.push(BuilderRule {
                builder_id: b.builder_id,
                keys: keys(b.keys)?,
                allowed_source_repos: b.allowed_source_repos,
            });
        }
        let f = raw.freshness;
        let revoked_digests = f
            .revoked_digests
            .iter()
            .map(|d| {
                parse_artifact_digest(d)
                    .ok_or_else(|| PolicyInvalid(format!("revoked digest {d:?}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !f.revoked_keys.iter().all(|k| key_id_ok(k))
            || !raw.anti_rollback.keys().all(|k| name_ok(k))
        {
            return Err(PolicyInvalid("revoked key id or anti_rollback name".into()));
        }
        Ok(TrustPolicy {
            policy_class: class,
            generation: raw.generation,
            roots: keys(raw.roots)?,
            publishers,
            builders,
            freshness: FreshnessState {
                sequence: f.sequence,
                issued_at_s: f.issued_at_s,
                expires_at_s: f.expires_at_s,
                revoked_digests,
                revoked_keys: f.revoked_keys,
                min_security_version: f.min_security_version,
            },
            freshness_max_age_s: raw.freshness_max_age_s,
            anti_rollback: raw.anti_rollback,
            retired_skipped,
        })
    }

    /// Whether a card may accept this policy through `/v1/system/trust` (never a fixture policy, F83).
    pub fn acceptable_on_card(&self) -> bool {
        self.policy_class != PolicyClass::Fixture
    }

    /// Whether `key_id` may be admitted under this policy (INV-DEP-52).
    pub(crate) fn admits_key_id(&self, key_id: &str) -> bool {
        self.policy_class == PolicyClass::Fixture || !key_id.starts_with("fixture-")
    }
}
