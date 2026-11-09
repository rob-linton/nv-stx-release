//! **Stand-in** state for `serve` (WP-D3-14 slice 1 PR-B): the `StateView` `decide_lease` reads, built from files a
//! development genesis wrote, until kms-core has its state families (plan task 2, SEAM-22 §3.12). Nothing here is the
//! SEAM-22 store; it lives in the service crate so kms-core never carries it.
//!
//! Inputs, both under `--state-dir`:
//! - `unseal/manifest.v1`: the `UnsealManifest` v1 (struct `0x22A0`), trusted only after its AuSK signature verifies
//!   against the pinned public key (`--ausk-public`, SEC1 P-384) and its release floor admits this binary (SEAM-22
//!   INV-KMS-29). It gives the authority ID and the epoch, used as the `AuthorityStamp` term.
//! - `feasibility/keys.v1`: the key state the `kms-feasibility` genesis writes (PR #1429, `KeyState`): the authority
//!   (which must be the manifest's), the member, the development recipient (node, instance, admission), one
//!   namespace key domain (tenant, namespace, security domain; purpose `object-record`), its key ID, the revocation
//!   sequence and the states of versions 1..=n. IDs and states only, no secret; tool-private text.
//!
//! Development values this view fixes, as #1429 did (no source exists for them yet):
//! - policy: role `Storage` with every operation, mode `prewrapped-pool` only, at most 900 s, `hybrid-kms@1`
//!   required, policy generation 1, export permitted. The pool mode is the one a decision-only grant can carry: the
//!   nvkms/1 codec requires material in a `leased-working-key` grant, and this slice releases none, so a
//!   `leased-working-key` request is refused at row 8 (`MODE_NOT_PERMITTED`);
//! - admission: only the development recipient's admission is known (any other is floored); the session's admitted
//!   role is `Storage`; admission, evidence and feed freshness run to one hour past receipt (no verifier);
//! - audit reserve tier `Normal` (no K1 store); the domain is `Active`; no LB purposes, no restore, no BEP;
//! - time and lease IDs are the caller's (the session draws them: wall clock ± 1 s, `SystemRandom`).

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use nv_stx_kms_core::policy::{
    AuditIndex, AuditReserveTier, BepView, DomainState, DomainView, KeyVersionState, LeaseRecord,
    PolicyView, Recipient, RevocationSeq, StateView, VersionView,
};
use nv_stx_kms_core::seal::manifest::{PinnedKey, UnsealManifest};
use nv_stx_kms_proto::keyref::{KeyDomain, KeyRef, KeyVersion};
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::{KeyOps, KeyPurpose, KmsClientRole, ReleaseMode, SigAlg};
use nv_stx_locks::UnixMillis;
use nv_stx_types::generation::KeyPolicyGeneration;
use nv_stx_types::id::{
    AdmissionId, BucketEncryptionProfileId, InstanceId, KeyAuthorityId, KeyId, KmsMemberId,
    LeaseId, NamespaceId, NodeId, SecurityDomainId, TenantId,
};
use nv_stx_types::profile::ProfileRef;
use nv_stx_types::scope::NamespaceScope;

/// The release-floor artifacts this binary accepts: its own, and the development genesis tool that writes the
/// stand-in state (`kms-feasibility`, #1429).
const FLOOR_ARTIFACTS: [&str; 2] = ["nv-stx-kms", "kms-feasibility"];
/// This build's SEAM-19 `security_version`; a manifest whose floor is higher is refused (INV-KMS-29).
pub(crate) const SECURITY_VERSION: u32 = 1;
/// Largest manifest read.
const MANIFEST_MAX: u64 = 1 << 20;
/// Largest key-state file read.
const KEY_STATE_MAX: u64 = 64 * 1024;
/// The development policy's longest lease.
pub(crate) const DEV_MAX_TTL_MS: u32 = 900_000;
/// The transport profile every development domain requires.
const REQUIRED_PROFILE: &str = "hybrid-kms";

/// The key state's ID lines, in file order (#1429 `KEY_STATE_IDS`). Index 0 is the authority.
pub(crate) const KEY_STATE_IDS: [&str; 9] = [
    "authority",
    "member",
    "node",
    "instance",
    "admission",
    "tenant",
    "namespace",
    "security_domain",
    "key",
];
pub(crate) const KEY_STATE_HEADER: &str = "nv-stx-kms-feasibility-keys v1";

pub(crate) fn manifest_path(state_dir: &Path) -> PathBuf {
    state_dir.join("unseal").join("manifest.v1")
}

pub(crate) fn key_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("feasibility").join("keys.v1")
}

/// The parsed key state (#1429's `KeyState`, decode only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyState {
    /// In [`KEY_STATE_IDS`] order.
    pub(crate) ids: [[u8; 16]; KEY_STATE_IDS.len()],
    /// Revocations so far (SEAM-22 §3.11 `RevocationSeq`).
    pub(crate) revocation_seq: u64,
    /// The states of key versions 1..=n.
    pub(crate) versions: Vec<KeyVersionState>,
}

/// A decimal `u64` with no sign, no leading zero and at least one digit.
fn decimal_u64(s: &str) -> Option<u64> {
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    canonical.then(|| s.parse().ok()).flatten()
}

/// 32 lowercase hex digits.
fn unhex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl KeyState {
    /// Strict, as #1429 writes it: the header, every ID line once in order, the sequence, then versions 1..=n (n ≥ 1)
    /// in order, each `active` or `revoked`.
    pub(crate) fn decode(text: &str) -> Result<KeyState, String> {
        let body = text
            .strip_suffix('\n')
            .ok_or("key state does not end with a newline")?;
        let mut lines = body.split('\n');
        if lines.next() != Some(KEY_STATE_HEADER) {
            return Err("key state header refused".to_owned());
        }
        let mut ids = [[0u8; 16]; KEY_STATE_IDS.len()];
        for (name, id) in KEY_STATE_IDS.iter().zip(ids.iter_mut()) {
            let v = lines
                .next()
                .and_then(|l| l.strip_prefix(name))
                .and_then(|l| l.strip_prefix(' '))
                .ok_or_else(|| format!("key state: the `{name}` line is missing"))?;
            *id = unhex16(v)
                .ok_or_else(|| format!("key state: `{name}` is not 32 lowercase hex digits"))?;
        }
        let revocation_seq = lines
            .next()
            .and_then(|l| l.strip_prefix("revocation_seq "))
            .and_then(decimal_u64)
            .ok_or("key state: the `revocation_seq` line is refused")?;
        let mut versions = Vec::new();
        for l in lines {
            let (n, st) = l
                .strip_prefix("version ")
                .and_then(|r| r.split_once(' '))
                .ok_or_else(|| format!("key state: unexpected line `{l}`"))?;
            if decimal_u64(n) != u64::try_from(versions.len() + 1).ok() {
                return Err("key state: versions are numbered 1, 2, ... in order".to_owned());
            }
            versions.push(match st {
                "active" => KeyVersionState::Active,
                "revoked" => KeyVersionState::Revoked,
                _ => return Err(format!("key state: unknown version state `{st}`")),
            });
        }
        if versions.is_empty() {
            return Err("key state: no key version".to_owned());
        }
        Ok(KeyState {
            ids,
            revocation_seq,
            versions,
        })
    }
}

/// Reads at most `max` bytes of `path`; a larger file is refused.
fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.len() as u64 > max {
        return Err(format!("{}: larger than {max} bytes", path.display()));
    }
    Ok(raw)
}

/// The manifest, trusted only after its AuSK signature verifies against the pinned key and its release floor admits
/// this binary.
fn signed_manifest(state_dir: &Path, ausk_public: &[u8]) -> Result<UnsealManifest, String> {
    let raw = read_bounded(&manifest_path(state_dir), MANIFEST_MAX)?;
    // SEAM-22 INV-KMS-29: an unknown struct code, schema version or malformed manifest is refused
    let m = UnsealManifest::from_cbe_bytes(&raw).map_err(|e| format!("manifest refused: {e}"))?;
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .map(|s| s.signer_key_id)
        .ok_or("manifest has no ecdsa-p384-sha384 signature")?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: ausk_public,
    }];
    // SEAM-22 INV-KMS-29: a manifest whose signature does not verify against the pinned AuSK is never trusted
    m.verify_signatures(&pinned)
        .map_err(|e| format!("manifest signature refused: {e}"))?;
    if !FLOOR_ARTIFACTS.contains(&m.min_software.artifact_name.as_str())
        || m.min_software.security_version > SECURITY_VERSION
    {
        return Err(format!(
            "release floor {}@{} is above this binary (nv-stx-kms@{SECURITY_VERSION})",
            m.min_software.artifact_name, m.min_software.security_version
        ));
    }
    Ok(m)
}

fn id_err(what: &'static str) -> impl Fn(nv_stx_types::error::DomainError) -> String {
    move |e| format!("{what}: {e:?}")
}

/// The applied state of one load (stand-in; module docs).
#[derive(Debug, Clone)]
pub(crate) struct DevState {
    pub(crate) authority: KeyAuthorityId,
    /// The manifest's epoch: the `AuthorityStamp` term.
    pub(crate) term: u64,
    pub(crate) member: KmsMemberId,
    pub(crate) admission: AdmissionId,
    pub(crate) instance: InstanceId,
    pub(crate) node: NodeId,
    pub(crate) scope: NamespaceScope,
    pub(crate) security_domain: SecurityDomainId,
    pub(crate) domain: KeyDomain,
    pub(crate) key_id: KeyId,
    pub(crate) versions: Vec<(KeyVersion, KeyVersionState)>,
    pub(crate) revocation_seq: RevocationSeq,
    pub(crate) required: ProfileRef,
    pub(crate) policy_generation: KeyPolicyGeneration,
}

impl DevState {
    /// Loads and checks both files (module docs).
    ///
    /// # Errors
    /// Any unreadable, malformed or unverified input, or a key state of another authority.
    pub(crate) fn load(state_dir: &Path, ausk_public: &[u8]) -> Result<DevState, String> {
        let m = signed_manifest(state_dir, ausk_public)?;
        let raw = read_bounded(&key_state_path(state_dir), KEY_STATE_MAX)?;
        let text = String::from_utf8(raw).map_err(|_| "key state is not UTF-8".to_owned())?;
        let ks = KeyState::decode(&text)?;
        let [
            authority,
            member,
            node,
            instance,
            admission,
            tenant,
            namespace,
            sd,
            key,
        ] = ks.ids;
        // SEAM-22 INV-KMS-29: state that is not this authority's is refused, never merged
        if authority != m.authority_id.0 {
            return Err("the key state belongs to another authority than the manifest".to_owned());
        }
        let scope = NamespaceScope {
            tenant: TenantId::from_bytes(tenant).map_err(id_err("tenant"))?,
            namespace: NamespaceId::from_bytes(namespace).map_err(id_err("namespace"))?,
        };
        let security_domain =
            SecurityDomainId::from_bytes(sd).map_err(id_err("security domain"))?;
        let domain = KeyDomain::new(scope, Some(security_domain), KeyPurpose::ObjectRecord)
            .map_err(|e| format!("key domain: {e:?}"))?;
        let mut versions = Vec::with_capacity(ks.versions.len());
        for (i, st) in ks.versions.iter().enumerate() {
            let n = u64::try_from(i + 1).map_err(|_| "too many key versions")?;
            versions.push((
                KeyVersion::new(n).map_err(|e| format!("key version: {e:?}"))?,
                *st,
            ));
        }
        Ok(DevState {
            authority: KeyAuthorityId::from_bytes(authority).map_err(id_err("authority"))?,
            term: u64::from(m.epoch),
            member: KmsMemberId::from_bytes(member).map_err(id_err("member"))?,
            admission: AdmissionId::from_bytes(admission).map_err(id_err("admission"))?,
            instance: InstanceId::from_bytes(instance).map_err(id_err("instance"))?,
            node: NodeId::from_bytes(node).map_err(id_err("node"))?,
            scope,
            security_domain,
            domain,
            key_id: KeyId::from_bytes(key).map_err(id_err("key"))?,
            versions,
            revocation_seq: RevocationSeq(ks.revocation_seq),
            required: ProfileRef {
                id: REQUIRED_PROFILE
                    .parse()
                    .map_err(|e| format!("profile {REQUIRED_PROFILE}: {e:?}"))?,
                version: 1,
            },
            policy_generation: KeyPolicyGeneration::new(1).ok_or("policy generation")?,
        })
    }

    fn version_view(&self, v: KeyVersion, state: KeyVersionState) -> VersionView {
        VersionView {
            key: KeyRef::new(self.authority, self.domain, self.key_id, v),
            state,
            export_permitted: true,
        }
    }

    /// The state of the version `key` names, if it is this domain's.
    pub(crate) fn version_state(&self, key: &KeyRef) -> Option<KeyVersionState> {
        (*key.domain() == self.domain && *key.key_id() == self.key_id)
            .then(|| {
                self.versions
                    .iter()
                    .find(|(v, _)| *v == key.version())
                    .map(|&(_, st)| st)
            })
            .flatten()
    }
}

/// One decision's view: the loaded state, the leases granted so far by this process, and the request's development
/// horizon.
pub(crate) struct DevView<'a> {
    pub(crate) state: &'a DevState,
    pub(crate) leases: &'a [LeaseRecord],
    pub(crate) facts_until: UnixMillis,
}

impl StateView for DevView<'_> {
    fn authority_id(&self) -> KeyAuthorityId {
        self.state.authority
    }
    /// The stand-in reads only the files it validated at load into memory, so no read here can fault.
    fn read_fault(&self) -> bool {
        false
    }
    fn applying(&self) -> (AuthorityStamp, AuditIndex) {
        // the entry this decision would commit: one past the grants recorded so far
        let index = u64::try_from(self.leases.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        (
            AuthorityStamp::new(self.state.term, index, self.state.member),
            AuditIndex(index),
        )
    }
    fn revocation_seq(&self) -> RevocationSeq {
        self.state.revocation_seq
    }
    fn audit_tier(&self) -> AuditReserveTier {
        // stand-in: no K1 audit store exists yet
        AuditReserveTier::Normal
    }
    fn admission_floored(&self, admission: AdmissionId) -> bool {
        // stand-in: no verifier feed; only the development recipient's admission is known
        admission != self.state.admission
    }
    fn admission_feed_valid_until(&self) -> Option<UnixMillis> {
        Some(self.facts_until)
    }
    fn domain(&self, scope: &NamespaceScope) -> Option<DomainView> {
        (*scope == self.state.scope).then(|| DomainView {
            state: DomainState::Active,
            restore_phase: None,
            security_domains: [self.state.security_domain].into_iter().collect(),
            required_transport: self.state.required.clone(),
        })
    }
    fn policy(&self, domain: &KeyDomain) -> Option<PolicyView> {
        (*domain == self.state.domain).then(|| PolicyView {
            policy_generation: self.state.policy_generation,
            allowed_roles: vec![(KmsClientRole::Storage, KeyOps::ALL)],
            modes: vec![ReleaseMode::PrewrappedPool],
            export_permitted: true,
            max_ttl_ms: DEV_MAX_TTL_MS,
            required_transport: self.state.required.clone(),
            pool_max_batch: 0,
        })
    }
    fn current_version(&self, domain: &KeyDomain) -> Option<VersionView> {
        if *domain != self.state.domain {
            return None;
        }
        self.state
            .versions
            .iter()
            .rev()
            .find(|(_, st)| *st == KeyVersionState::Active)
            .map(|&(v, st)| self.state.version_view(v, st))
    }
    fn version(
        &self,
        scope: &NamespaceScope,
        key_id: KeyId,
        version: KeyVersion,
    ) -> Option<VersionView> {
        // looked up only within the namespace (SEAM-22 §3.10 row 6)
        if *scope != self.state.scope || key_id != self.state.key_id {
            return None;
        }
        self.state
            .versions
            .iter()
            .find(|(v, _)| *v == version)
            .map(|&(v, st)| self.state.version_view(v, st))
    }
    fn lease(&self, scope: &NamespaceScope, lease_id: LeaseId) -> Option<LeaseRecord> {
        if *scope != self.state.scope {
            return None;
        }
        self.leases.iter().find(|l| l.lease_id == lease_id).cloned()
    }
    fn instance_assigned(&self, scope: &NamespaceScope, recipient: &Recipient) -> bool {
        *scope == self.state.scope && recipient.instance_id == self.state.instance
    }
    fn lb_configured(&self, _scope: &NamespaceScope) -> Vec<KeyPurpose> {
        Vec::new()
    }
    fn is_restore_target(&self, _scope: &NamespaceScope, _recipient: &Recipient) -> bool {
        false
    }
    fn bep(&self, _scope: &NamespaceScope, _bep: BucketEncryptionProfileId) -> Option<BepView> {
        None
    }
}
