//! The package trust policy (SEAM-19 §3.15, host journal record 0x8011; `schemas/formats/trust-policy.v1.schema.json`),
//! and the trust-root-signed timestamp envelope its `freshness` block comes from ([`verify_trust_timestamp`]).

use crate::digest::{ArtifactDigest, parse_artifact_digest, sha256};
use crate::dsse::{Envelope, b64_decode, pae, verify_signature};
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

/// The last accepted trust timestamp (its trust-root signature is checked by [`verify_trust_timestamp`]).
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
        let revoked_digests = revoked_digests(&f.revoked_digests)?;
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

/// The parsed `revoked_digests` of a freshness block or a trust timestamp.
fn revoked_digests(list: &[String]) -> Result<Vec<ArtifactDigest>, PolicyInvalid> {
    list.iter()
        .map(|d| {
            parse_artifact_digest(d).ok_or_else(|| PolicyInvalid(format!("revoked digest {d:?}")))
        })
        .collect()
}

/// The DSSE `payloadType` of a trust timestamp (SEAM-19 §3.15; `tools/signing/nvx-sign.py` `TIMESTAMP_TYPE`).
pub const TRUST_TIMESTAMP_TYPE: &str = "application/vnd.nv-stx.trust-timestamp.v1+json";
/// The `schema` of a trust timestamp's signed body.
pub const TRUST_TIMESTAMP_SCHEMA: &str = "nv-stx.trust-timestamp.v1";
/// The most signatures a timestamp envelope carries (the DSSE envelope schema's bound).
const MAX_TIMESTAMP_SIGNATURES: usize = 8;
/// The largest base64 payload or signature text taken (the DSSE envelope schema's bound).
const MAX_TIMESTAMP_FIELD: usize = 65_536;

/// Why a trust timestamp envelope was refused. Each variant is a refusal; none is ever skipped into acceptance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimestampError {
    /// Not one strict I-JSON DSSE envelope `{payloadType, payload, signatures}` with standard base64 fields and
    /// 1..=8 signatures.
    Envelope,
    /// `payloadType` is not [`TRUST_TIMESTAMP_TYPE`].
    PayloadType,
    /// A signature names a key that is not one of the roots, uses an algorithm this version never admits, or does not
    /// verify over the PAE of the payload.
    Signature,
    /// The signed body is not a `nv-stx.trust-timestamp.v1` document (unknown members refused).
    Payload,
}

impl TimestampError {
    /// A stable word for logs (never the envelope's bytes).
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Envelope => "envelope",
            Self::PayloadType => "payload_type",
            Self::Signature => "signature",
            Self::Payload => "payload",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimestamp {
    schema: String,
    sequence: u64,
    issued_at_s: u64,
    expires_at_s: u64,
    revoked_digests: Vec<String>,
    revoked_keys: Vec<String>,
    min_security_version: BTreeMap<String, u32>,
}

/// Verifies a trust timestamp envelope (`application/vnd.nv-stx.trust-timestamp.v1+json`, SEAM-19 §3.15) against
/// `roots` and returns the [`FreshnessState`] it signs.
///
/// The envelope is strict I-JSON DSSE whose `payloadType` is exactly [`TRUST_TIMESTAMP_TYPE`]. EVERY signature must
/// name one of `roots` by `keyid` and verify over `PAE(payloadType, payload)`: a signature by an unknown key, an
/// ML-DSA-65 root (never admitted in this version) or a bad signature refuses the whole envelope, so at least one root
/// signature verifies and none is skipped. The body is `{schema, sequence, issued_at_s, expires_at_s,
/// revoked_digests[], revoked_keys[], min_security_version{}}` with unknown members refused, `sequence` ≥ 1, each
/// digest an artifact digest and each revoked key a key ID, as the policy's own `freshness` block.
///
/// # Errors
/// [`TimestampError`], naming the first rule the envelope breaks.
pub fn verify_trust_timestamp(
    envelope: &[u8],
    roots: &[TrustKeyRef],
) -> Result<FreshnessState, TimestampError> {
    let v = crate::json::parse_strict(envelope, false).map_err(|_| TimestampError::Envelope)?;
    let env: Envelope = serde_json::from_value(v).map_err(|_| TimestampError::Envelope)?;
    if env.payload_type != TRUST_TIMESTAMP_TYPE {
        return Err(TimestampError::PayloadType);
    }
    if env.payload.len() > MAX_TIMESTAMP_FIELD
        || env.signatures.is_empty()
        || env.signatures.len() > MAX_TIMESTAMP_SIGNATURES
    {
        return Err(TimestampError::Envelope);
    }
    let body = b64_decode(&env.payload).ok_or(TimestampError::Envelope)?;
    let msg = pae(TRUST_TIMESTAMP_TYPE, &body);
    for s in &env.signatures {
        if s.sig.len() > MAX_TIMESTAMP_FIELD {
            return Err(TimestampError::Envelope);
        }
        let sig = b64_decode(&s.sig).ok_or(TimestampError::Envelope)?;
        let root = roots
            .iter()
            .find(|r| r.key_id == s.keyid)
            .ok_or(TimestampError::Signature)?;
        if verify_signature(root, &msg, &sig) != Some(true) {
            return Err(TimestampError::Signature);
        }
    }
    let v = crate::json::parse_strict(&body, false).map_err(|_| TimestampError::Payload)?;
    let raw: RawTimestamp = serde_json::from_value(v).map_err(|_| TimestampError::Payload)?;
    if raw.schema != TRUST_TIMESTAMP_SCHEMA
        || raw.sequence == 0
        || !raw.revoked_keys.iter().all(|k| key_id_ok(k))
    {
        return Err(TimestampError::Payload);
    }
    let revoked_digests =
        revoked_digests(&raw.revoked_digests).map_err(|_| TimestampError::Payload)?;
    Ok(FreshnessState {
        sequence: raw.sequence,
        issued_at_s: raw.issued_at_s,
        expires_at_s: raw.expires_at_s,
        revoked_digests,
        revoked_keys: raw.revoked_keys,
        min_security_version: raw.min_security_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsse::{EnvelopeSignature, RELEASE_STATEMENT_TYPE, b64_encode};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};

    const POLICY: &[u8] = include_bytes!("../../../packaging/trust/pre-release.trust-policy.json");
    const TIMESTAMP: &[u8] =
        include_bytes!("../../../packaging/trust/pre-release-trust-timestamp-1.dsse.json");

    fn shipped() -> (TrustPolicy, Envelope) {
        let p = TrustPolicy::from_json(POLICY).expect("the shipped pre-release policy");
        let env = serde_json::from_slice(TIMESTAMP).expect("the shipped envelope");
        (p, env)
    }

    /// A test root (no secret: derived from a fixed label) and its key reference under `key_id`.
    fn test_root(key_id: &str) -> (Ed25519KeyPair, TrustKeyRef) {
        let kp = Ed25519KeyPair::from_seed_unchecked(&sha256(b"trust timestamp test root"))
            .expect("seed");
        let public_key = kp.public_key().as_ref().to_vec();
        let fingerprint = sha256(&public_key);
        let k = TrustKeyRef {
            key_id: key_id.to_owned(),
            alg: SigAlg::Ed25519,
            public_key,
            fingerprint,
        };
        (kp, k)
    }

    /// The envelope of `body` under `payload_type`, signed by `kp` as `keyid`.
    fn signed(payload_type: &str, body: &[u8], keyid: &str, kp: &Ed25519KeyPair) -> Vec<u8> {
        let sig = kp.sign(&pae(payload_type, body));
        serde_json::to_vec(&Envelope {
            payload_type: payload_type.to_owned(),
            payload: b64_encode(body),
            signatures: vec![EnvelopeSignature {
                keyid: keyid.to_owned(),
                sig: b64_encode(sig.as_ref()),
            }],
        })
        .expect("envelope JSON")
    }

    fn body_of(env: &Envelope) -> Vec<u8> {
        b64_decode(&env.payload).expect("payload")
    }

    #[test]
    fn the_shipped_timestamp_verifies_under_its_policy_roots_and_equals_its_freshness() {
        let (p, _) = shipped();
        assert_eq!(verify_trust_timestamp(TIMESTAMP, &p.roots), Ok(p.freshness));
    }

    #[test]
    fn a_payload_with_one_byte_changed_is_refused() {
        let (p, mut env) = shipped();
        let mut body = body_of(&env);
        // `"sequence":1` -> `"sequence":2`: the last digit of the body
        let at = body.iter().rposition(|b| *b == b'1').expect("a 1");
        *body.get_mut(at).unwrap() = b'2';
        env.payload = b64_encode(&body);
        let bytes = serde_json::to_vec(&env).unwrap();
        assert_eq!(
            verify_trust_timestamp(&bytes, &p.roots),
            Err(TimestampError::Signature)
        );
    }

    #[test]
    fn a_wrong_payload_type_is_refused() {
        let (p, mut env) = shipped();
        env.payload_type = RELEASE_STATEMENT_TYPE.to_owned();
        let bytes = serde_json::to_vec(&env).unwrap();
        assert_eq!(
            verify_trust_timestamp(&bytes, &p.roots),
            Err(TimestampError::PayloadType)
        );
        // the same body re-signed by a root under the wrong type is refused as well
        let (kp, k) = test_root("test-root-1");
        let other = signed(RELEASE_STATEMENT_TYPE, &body_of(&env), "test-root-1", &kp);
        assert_eq!(
            verify_trust_timestamp(&other, &[k]),
            Err(TimestampError::PayloadType)
        );
    }

    #[test]
    fn a_signature_by_a_key_not_in_roots_is_refused() {
        let (p, env) = shipped();
        let body = body_of(&env);
        let (kp, k) = test_root("test-root-1");
        // DENY: an unknown keyid, and a root's keyid over another key's signature
        for keyid in ["test-root-1", p.roots.first().unwrap().key_id.as_str()] {
            let forged = signed(TRUST_TIMESTAMP_TYPE, &body, keyid, &kp);
            assert_eq!(
                verify_trust_timestamp(&forged, &p.roots),
                Err(TimestampError::Signature),
                "{keyid}"
            );
        }
        // DENY: a valid root signature beside an unknown one is not skipped into acceptance
        let mut both = env.clone();
        both.signatures.push(EnvelopeSignature {
            keyid: "test-root-1".to_owned(),
            sig: b64_encode(kp.sign(&pae(TRUST_TIMESTAMP_TYPE, &body)).as_ref()),
        });
        assert_eq!(
            verify_trust_timestamp(&serde_json::to_vec(&both).unwrap(), &p.roots),
            Err(TimestampError::Signature)
        );
        // ALLOW: the same envelope verifies once that key is a root
        let ok = signed(TRUST_TIMESTAMP_TYPE, &body, "test-root-1", &kp);
        assert_eq!(verify_trust_timestamp(&ok, &[k]), Ok(p.freshness));
    }

    #[test]
    fn a_root_signed_body_that_is_not_a_timestamp_is_refused() {
        let (kp, k) = test_root("test-root-1");
        let roots = [k];
        let good = br#"{"expires_at_s":20,"issued_at_s":10,"min_security_version":{},"revoked_digests":[],"revoked_keys":[],"schema":"nv-stx.trust-timestamp.v1","sequence":2}"#;
        let ok = signed(TRUST_TIMESTAMP_TYPE, good, "test-root-1", &kp);
        assert_eq!(
            verify_trust_timestamp(&ok, &roots).map(|f| (f.sequence, f.issued_at_s)),
            Ok((2, 10))
        );
        let text = std::str::from_utf8(good).unwrap();
        for bad in [
            text.replace("\"sequence\":2", "\"sequence\":2,\"extra\":1"),
            text.replace("\"sequence\":2", "\"sequence\":0"),
            text.replace("trust-timestamp.v1", "trust-policy.v1"),
            text.replace(
                "\"revoked_digests\":[]",
                "\"revoked_digests\":[\"sha256:00\"]",
            ),
            text.replace(",\"sequence\":2", ""),
        ] {
            let env = signed(TRUST_TIMESTAMP_TYPE, bad.as_bytes(), "test-root-1", &kp);
            assert_eq!(
                verify_trust_timestamp(&env, &roots),
                Err(TimestampError::Payload),
                "{bad}"
            );
        }
        // not an envelope at all, an envelope with no signature, and one with an unknown member
        let with = |k: &str, v: serde_json::Value| {
            let mut e: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&ok).unwrap();
            e.insert(k.to_owned(), v);
            e
        };
        let none = with("signatures", serde_json::json!([]));
        let extra = with("x", serde_json::json!(1));
        for bad in [
            b"not json".to_vec(),
            serde_json::to_vec(&none).unwrap(),
            serde_json::to_vec(&extra).unwrap(),
        ] {
            assert_eq!(
                verify_trust_timestamp(&bad, &roots),
                Err(TimestampError::Envelope)
            );
        }
    }
}
