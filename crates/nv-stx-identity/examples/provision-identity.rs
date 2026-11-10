//! `provision-identity`: provisions a product service identity (SEAM-13 §3.4 trust bundle, §3.12 leaf, §3.10 decision)
//! for `nv_stx_identity::service_identity::load`. A tool, never packaged (an `example`).
//!
//! It plays the offline cluster identity root (P-384), the `svc` issuing CA and one verifier member, and so stands in
//! for the verifier's service admission until the agent's RequestServiceAdmission relay exists (product data path G13).
//! Whoever holds the PKI directory holds the cluster's trust root: keep it offline, and keep its keys in SSM.
//!
//! ```text
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- init \
//!   --pki <new dir> --trust-domain <prod|dev-…> --cluster-id <32 hex> --now-ms "$(date +%s%3N)"
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- issue \
//!   --pki <dir> --role <lb|storage> --node <nd_…> --key-store <dir> --out <new dir> --now-ms "$(date +%s%3N)" \
//!   [--key-name service] [--ttl-s 86400]
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- sign-catalog \
//!   --pki <dir> --catalog <catalog.json> --generation <n> --out <new file>
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- ring \
//!   --pki <dir> --identity <issue's --out> --key-store <dir> --purpose <s3-credential-seal|cp019-token-root> \
//!   --generation <n> --out-file <new file> --now-ms "$(date +%s%3N)" [--key-name service] \
//!   [--ring-key-name ring-recipient] [--key-id 1] [--ttl-s 604800]
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- endpoint-ca \
//!   --ca <new dir> --now-ms "$(date +%s%3N)"
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- endpoint \
//!   --ca <dir> --alias <dns name> --key-store <dir> --out <new dir> --now-ms "$(date +%s%3N)" \
//!   [--key-name endpoint] [--ttl-s 86400]
//! ```
//!
//! - `endpoint-ca` and `endpoint` (P4, interim `EndpointIdentity`, SEAM-13 §3.18): `endpoint-ca` makes a self-signed
//!   P-256 endpoint CA, the stand-in for the customer's PKI, outside the cluster root and the trust bundle (rule 8),
//!   and writes `endpoint-ca.p8`, `endpoint-ca.der`, `endpoint-ca.pem` and `endpoint-ca-pin.hex`. `endpoint` generates
//!   key `--key-name` in the key store, issues a serverAuth leaf naming `--alias`, writes `endpoint-ca.pem` and
//!   `endpoint-chain.pem` into `--out`, and loads them with `endpoint::EndpointResolver::load` before it returns.
//!
//! - `init` writes `root.p8`, `root.der`, `svc-ca.p8`, `svc-ca.der`, `member.p8` and `member.der`. It also writes
//!   `trust-bundle.cbor` (generation 1, the `svc` plane, the member with `admission-sign` and `feed-sign`) and
//!   `root-pin.hex` (SHA-256 of the root's SPKI, which the service is configured with).
//! - `issue` makes the role's key in its key store. It opens the store, or creates it 0700 when absent, and generates
//!   key `--key-name`, so the private key never leaves the store. It issues the leaf from the svc CA with the §3.12
//!   URI and signs the service decision with the member key. It writes `chain.pem`, `admission.cbor` and a copy of
//!   `trust-bundle.cbor` into `--out`. Before it returns, it loads the result with `service_identity::load`, so it
//!   never leaves an identity the service would refuse.
//! - `sign-catalog` (S1.23 P6) signs a metadata catalog file (`nv-stx.bed-metadata-source.v1` JSON) with the root as a
//!   v1 metadata catalog (`trust::sign_catalog`) at `--generation` (at least 1; give each new catalog a higher one, a
//!   node refuses one below the highest it has accepted), for CP-019's product catalog source.
//! - `ring` (P9r 9r-2, SEAM-13 §3.19) makes the storage role's cluster ring of `--purpose` at `--generation`: one
//!   `Active` AES-256-GCM key `--key-id`, valid for `--ttl-s` (7 days by default, the §3.19 rotation). The key is fresh
//!   from the system RNG, or (S1.23 R-E1) read from `--key-file`: 64 lowercase hex characters, one trailing newline
//!   allowed, a regular file (never a symlink) of mode 0600 owned by this process, the format of CP-019's
//!   `bed-seed-credential --seal-key-file`, so a bed's ring and its seeded credential share one seal key. The file is
//!   read before anything is written and its bytes are never printed. It
//!   generates the ring-recipient key `--ring-key-name` in the role's key store when absent; that key is never the
//!   service key `--key-name` (INV-ID-50). It seals the ring to that key and the leaf serial of `--identity`'s
//!   `chain.pem`, signs the envelope with the member key, and writes it to `--out-file`. Before it returns, it loads
//!   the identity and opens the envelope as storage does (without moving the store's generation floor).
//! - `init --tenant-bootstrap-member` (S1.23 P9) also makes a second member key, `bootstrap.p8`/`bootstrap.der`,
//!   whose only capability is `tenant-bootstrap`. `bootstrap` signs the first-tenant statement (tenant, namespace,
//!   root principal and bucket names; the bundle's trust domain and cluster; a fresh nonce; `--ttl-s`, at most one
//!   hour) with it, checks it with `verify_bootstrap` under the bundle, and writes it to `--out-file`: storage's
//!   `identity.store.bootstrap_statement`.
//! - Times are arguments; the tool reads no clock. Files are created 0600 and never overwrite an existing path. Exit 0 on
//!   success, 2 on a usage error, 1 on any other failure (the message names the file, never key bytes).
//! - Built with `bed-files` only for the raw decision signer (`decision::sign_decision`, INV-ID-02). The decisions it
//!   signs are production decisions in `prod` and development decisions in a `dev-*` domain.
#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a command-line tool reports to stdout and stderr"
)]

#[path = "../tests/support/cluster_pki.rs"]
mod pki;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::endpoint::{EndpointResolver, EndpointSource};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore};
use nv_stx_identity::names;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::secrets::{
    RingKey, RingKeyState, RingPurpose, RingRecipient, RingScope, ServiceSecretRing, open_ring,
    seal_ring,
};
use nv_stx_identity::service_identity::{ServiceIdentitySource, load};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256, verify_trust_bundle,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{ClusterId, NodeId};

const ROOT_LIFETIME_S: u64 = 10 * 365 * 86_400;
const CA_LIFETIME_S: u64 = 365 * 86_400;
const SKEW_S: u64 = 300;

fn usage(msg: &str) -> ExitCode {
    eprintln!("provision-identity: {msg}");
    eprintln!(
        "usage: provision-identity init --pki <dir> --trust-domain <td> --cluster-id <32 hex> --now-ms <ms>\n       \
         provision-identity issue --pki <dir> --role <lb|storage> --node <nd_…> --key-store <dir> --out <dir> \
         --now-ms <ms> [--key-name <name>] [--ttl-s <n>]\n       \
         provision-identity sign-catalog --pki <dir> --catalog <json file> --generation <n> --out <new file>\n       \
         provision-identity ring --pki <dir> --identity <dir> --key-store <dir> --purpose <p> --generation <n> \
         --out-file <file> --now-ms <ms> [--key-name <name>] [--ring-key-name <name>] [--key-id <n>] [--ttl-s <n>] \
         [--key-file <0600 file of 64 hex>]\n       \
         provision-identity bootstrap --pki <dir> --tenant <name> --namespace <name> --principal <name> \
         --bucket <name> --out-file <file> --now-ms <ms> [--ttl-s <n>]\n       \
         provision-identity endpoint-ca --ca <dir> --now-ms <ms>\n       \
         provision-identity endpoint --ca <dir> --alias <dns> --key-store <dir> --out <dir> --now-ms <ms> \
         [--key-name <name>] [--ttl-s <n>]\n       \
         (init also takes --tenant-bootstrap-member, with no value)"
    );
    ExitCode::from(2)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Writes `bytes` to a new 0600 file; an existing path is an error.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Parsed `--flag value` pairs; every flag takes one value.
fn flags(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        // the one switch (init): it takes no value
        if k == "--tenant-bootstrap-member" {
            out.push((k.clone(), String::new()));
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        if !k.starts_with("--") {
            return Err(format!("unexpected {k}"));
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

fn get<'a>(f: &'a [(String, String)], k: &str) -> Result<&'a str, String> {
    f.iter()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| format!("{k} is required"))
}

fn init(f: &[(String, String)]) -> Result<(), String> {
    let pki = PathBuf::from(get(f, "--pki")?);
    let td = get(f, "--trust-domain")?;
    if !names::is_trust_domain(td) {
        return Err(format!("--trust-domain {td}: not `prod` or `dev-<id>`"));
    }
    let cluster = hex16(get(f, "--cluster-id")?).ok_or("--cluster-id: 32 hex digits")?;
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let now = now_ms / 1000;
    fs::create_dir(&pki).map_err(|e| format!("{}: {e}", pki.display()))?;
    let root = pki::new_root(now - SKEW_S, now + ROOT_LIFETIME_S)?;
    let svc_ca = root.issue_ca(pki::SVC_CA_CN, now - SKEW_S, now + CA_LIFETIME_S)?;
    let rng = SystemRandom::new();
    let member_p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "member key".to_owned())?;
    let member = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, member_p8.as_ref())
        .map_err(|_| "member key".to_owned())?;
    let member_cert = root.issue_leaf(
        member.public_key().as_ref(),
        "nv-stx verifier member",
        None,
        now - SKEW_S,
        now + CA_LIFETIME_S,
    )?;
    let member_spki = cert_spki_sha256(&member_cert).ok_or("member certificate")?;
    let mut member_id = [0u8; 16];
    rng.fill(&mut member_id)
        .map_err(|_| "randomness".to_owned())?;
    member_id[0] |= 1;
    let mut members = vec![BundleMember {
        id: member_id,
        node: member_id,
        cert: member_cert.clone(),
        capabilities: vec![Capability::AdmissionSign, Capability::FeedSign],
    }];
    // S1.23 P9: a separate key for the first-tenant statement, never the admission member's (SEAM-13 one key per use)
    let boot = if get(f, "--tenant-bootstrap-member").is_ok() {
        let p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "tenant-bootstrap key".to_owned())?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p8.as_ref())
            .map_err(|_| "tenant-bootstrap key".to_owned())?;
        let cert = root.issue_leaf(
            key.public_key().as_ref(),
            "nv-stx tenant-bootstrap member",
            None,
            now - SKEW_S,
            now + CA_LIFETIME_S,
        )?;
        let mut id = [0u8; 16];
        rng.fill(&mut id).map_err(|_| "randomness".to_owned())?;
        id[0] |= 1;
        members.push(BundleMember {
            id,
            node: id,
            cert: cert.clone(),
            capabilities: vec![Capability::TenantBootstrap],
        });
        Some((p8, cert))
    } else {
        None
    };
    let content = TrustBundleContent {
        trust_domain: td.to_owned(),
        cluster_id: cluster,
        generation: 1,
        issued_at_ms: now_ms,
        planes: vec![(Plane::Svc, vec![svc_ca.cert_der().to_vec()])],
        members,
        feed_signers: vec![member_spki],
        retired: Vec::new(),
        min_peer_bundle: 1,
        nvidia_roots: Vec::new(),
    };
    let bundle = root
        .sign_bundle(&content)
        .map_err(|e| format!("trust bundle: {e}"))?;
    let pin = root.pin()?;
    write_new(&pki.join("root.p8"), &root.pkcs8())?;
    write_new(&pki.join("root.der"), root.cert_der())?;
    write_new(&pki.join("svc-ca.p8"), &svc_ca.pkcs8())?;
    write_new(&pki.join("svc-ca.der"), svc_ca.cert_der())?;
    write_new(&pki.join("member.p8"), member_p8.as_ref())?;
    write_new(&pki.join("member.der"), &member_cert)?;
    if let Some((p8, cert)) = &boot {
        write_new(&pki.join("bootstrap.p8"), p8.as_ref())?;
        write_new(&pki.join("bootstrap.der"), cert)?;
    }
    write_new(&pki.join("trust-bundle.cbor"), &bundle)?;
    write_new(
        &pki.join("root-pin.hex"),
        format!("{}\n", hex(&pin)).as_bytes(),
    )?;
    println!("root pin {}", hex(&pin));
    Ok(())
}

fn issue(f: &[(String, String)]) -> Result<(), String> {
    let pki = PathBuf::from(get(f, "--pki")?);
    let role = match get(f, "--role")? {
        "lb" => ServiceRole::Lb,
        "storage" => ServiceRole::Storage,
        r => return Err(format!("--role {r}: lb or storage")),
    };
    let node =
        NodeId::parse_text(get(f, "--node")?).map_err(|_| "--node: a SEAM-02 NodeId (nd_…)")?;
    let store_dir = PathBuf::from(get(f, "--key-store")?);
    let out = PathBuf::from(get(f, "--out")?);
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let key_name = get(f, "--key-name").unwrap_or("service").to_owned();
    let ttl_s: u64 = match get(f, "--ttl-s") {
        Ok(v) => v.parse().map_err(|_| "--ttl-s: a number")?,
        Err(_) => 86_400,
    };
    let now = now_ms / 1000;
    let bundle_bytes = read(&pki.join("trust-bundle.cbor"))?;
    let root_der = read(&pki.join("root.der"))?;
    let pin = cert_spki_sha256(&root_der).ok_or("root.der")?;
    let bundle =
        verify_trust_bundle(&bundle_bytes, &pin).map_err(|e| format!("trust-bundle.cbor: {e}"))?;
    let svc_ca = pki::load_svc_ca(
        &read(&pki.join("svc-ca.p8"))?,
        &read(&pki.join("svc-ca.der"))?,
    )?;
    let member_p8 = zeroize::Zeroizing::new(read(&pki.join("member.p8"))?);
    let member = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &member_p8)
        .map_err(|_| "member.p8: not a P-256 key".to_owned())?;
    let member_id = bundle
        .content()
        .members
        .iter()
        .find(|m| m.capabilities.contains(&Capability::AdmissionSign))
        .map(|m| m.id)
        .ok_or("trust bundle: no admission-sign member")?;
    let td = bundle.trust_domain().to_owned();
    let cluster = ClusterId::from_bytes(bundle.cluster_id()).map_err(|_| "cluster id")?;
    let store = if store_dir.exists() {
        FileKeyStore::open(&store_dir)
    } else {
        FileKeyStore::create(&store_dir)
    }
    .map_err(|e| format!("{}: {e}", store_dir.display()))?;
    let spki = store
        .generate(&key_name)
        .map_err(|e| format!("{}: key {key_name}: {e}", store_dir.display()))?;
    let uri = format!(
        "nvstx://{td}/{}/node/{}/role/{}",
        cluster.to_text(),
        node.to_text(),
        names::role_token(role)
    );
    let cn = format!("{}.{}", names::role_token(role), node.to_text());
    let leaf = svc_ca.issue_leaf(
        pki::p256_point(&spki)?,
        &cn,
        Some(&uri),
        now - SKEW_S,
        now + ttl_s,
    )?;
    let rng = SystemRandom::new();
    let mut ids = [[0u8; 16]; 3];
    for id in &mut ids {
        rng.fill(id).map_err(|_| "randomness".to_owned())?;
        id[0] |= 1;
    }
    let dev = names::is_dev_trust_domain(&td);
    let d = AdmissionDecision {
        common: DecisionCommon {
            admission_id: ids[0],
            generation: 1,
            trust_domain: td.clone(),
            cluster_id: bundle.cluster_id(),
            node_id: *node.as_bytes(),
            key_epoch: 1,
            hardware_class: "provisioned".to_owned(),
            evidence_digest: [0; 32],
            challenge_id: ids[1],
            claims: Vec::new(),
            policy: (ids[2], 1),
            reference_set: (ids[2], 1),
            collateral_generation: 1,
            verifier: (member_id, "provision-identity".to_owned()),
            issued_at_ms: now_ms,
            not_after_ms: now_ms.saturating_add(ttl_s.saturating_mul(1000)),
            audience: vec![nv_stx_identity::service_identity::SERVICE_AUDIENCE.to_owned()],
            mode: if dev {
                DecisionMode::Development
            } else {
                DecisionMode::Production
            },
            extensions: Vec::new(),
            separation: Separation::Host,
            trust_root: None,
        },
        service: Some(ServiceTerms {
            device_decision: (ids[0], 1),
            role: u64::from(role.code()),
            qualifier: None,
            service_key_spki_sha256: leaf_spki_sha256(&leaf).ok_or("leaf")?,
            cert_serial: Vec::new(),
            software: Vec::new(),
            scope: ServiceScope {
                pools: Vec::new(),
                namespaces: NamespaceScope::Pool,
                scope_generation: 1,
            },
            config_generation: 1,
            development_epoch: 1,
        }),
    };
    let decision = sign_decision(&d, |tbs| {
        member.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
    })
    .map_err(|e| format!("decision: {e}"))?;
    fs::create_dir(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let src = ServiceIdentitySource {
        root_spki_sha256: pin,
        trust_bundle: out.join("trust-bundle.cbor"),
        service_cert_chain: out.join("chain.pem"),
        key_store: store_dir,
        key_name,
        admission_result: out.join("admission.cbor"),
        min_bundle_generation: 0,
    };
    write_new(&src.trust_bundle, &bundle_bytes)?;
    write_new(&src.service_cert_chain, pki::cert_pem(&leaf).as_bytes())?;
    write_new(&src.admission_result, &decision)?;
    // the same check the service runs before READY
    let id = load(&src, role, now_ms).map_err(|e| format!("self-check refused: {e}"))?;
    println!(
        "{} identity for node {} under bundle generation {} (decision generation {})",
        names::role_token(role),
        node.to_text(),
        id.bundle().generation(),
        id.admission_generation()
    );
    Ok(())
}

/// (S1.23 P6) Signs the catalog file `--catalog` with the root in `--pki` as a v1 metadata catalog
/// (`trust::sign_catalog`) and writes it to the new file `--out`. The bytes are signed as they are; CP-019 checks the
/// document, and that its trust domain and cluster are the bundle's, when it loads it.
fn sign_catalog(f: &[(String, String)]) -> Result<(), String> {
    let pki = PathBuf::from(get(f, "--pki")?);
    let doc = read(Path::new(get(f, "--catalog")?))?;
    let out = PathBuf::from(get(f, "--out")?);
    let generation: u64 = get(f, "--generation")?
        .parse()
        .ok()
        .filter(|g| *g >= 1)
        .ok_or("--generation: a number, at least 1 (above every catalog signed before)")?;
    let root = pki::load_root(&read(&pki.join("root.p8"))?, &read(&pki.join("root.der"))?)?;
    let signed = root
        .sign_catalog(generation, &doc)
        .map_err(|e| format!("catalog: {e}"))?;
    write_new(&out, &signed)?;
    println!("catalog signed under root pin {}", hex(&root.pin()?));
    Ok(())
}

/// S1.23 R-E1: a ring secret from `path`, the format of CP-019's `bed-seed-credential --seal-key-file` (exactly 64
/// lowercase hex characters, one trailing newline allowed), so the two tools can share one key. The file must be a
/// regular file, not a symlink, of mode 0600 (no group or other bit) and owned by this process. Its bytes stay in
/// wiped memory and no error names them: only the path and the rule.
fn read_ring_key_file(path: &Path) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let refuse = |rule: &str| format!("--key-file {}: {rule}", path.display());
    let lstat = fs::symlink_metadata(path).map_err(|e| refuse(&e.to_string()))?;
    if !lstat.file_type().is_file() {
        return Err(refuse("is not a regular file (a symlink is refused)"));
    }
    if lstat.permissions().mode() & 0o7777 != 0o600 {
        return Err(refuse("is not mode 0600"));
    }
    // SEAM-13 INV-ID-58: the one owner rule, through the key store's check, never an own st_uid compare
    nv_stx_identity::keystore::check_owned_by_process(&lstat)
        .map_err(|e| refuse(&e.to_string()))?;
    let file = fs::File::open(path).map_err(|e| refuse(&e.to_string()))?;
    // the file opened is the one checked: a swap between the check and the open is refused
    let opened = file.metadata().map_err(|e| refuse(&e.to_string()))?;
    if (opened.dev(), opened.ino()) != (lstat.dev(), lstat.ino()) {
        return Err(refuse("changed while it was read"));
    }
    let mut text = zeroize::Zeroizing::new(Vec::with_capacity(66));
    file.take(66)
        .read_to_end(&mut text)
        .map_err(|e| refuse(&e.to_string()))?;
    if text.last() == Some(&b'\n') {
        text.pop();
    }
    let bad = || refuse("is not exactly 64 lowercase hex characters");
    if text.len() != 64 {
        return Err(bad());
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    // the length is exactly 64 (checked above), so there is no remainder
    let (pairs, _) = text.as_chunks::<2>();
    for (k, pair) in key.iter_mut().zip(pairs) {
        *k = (nibble(pair[0]).ok_or_else(bad)? << 4) | nibble(pair[1]).ok_or_else(bad)?;
    }
    Ok(key)
}

fn ring(f: &[(String, String)]) -> Result<(), String> {
    // S1.23 R-E1: a given key is read first, so a refused file leaves nothing written (no ring key, no envelope)
    let given = match get(f, "--key-file") {
        Ok(p) => Some(read_ring_key_file(Path::new(p))?),
        Err(_) => None,
    };
    let pki = PathBuf::from(get(f, "--pki")?);
    let ident = PathBuf::from(get(f, "--identity")?);
    let store_dir = PathBuf::from(get(f, "--key-store")?);
    let out_file = PathBuf::from(get(f, "--out-file")?);
    let purpose = match get(f, "--purpose")? {
        "s3-credential-seal" => RingPurpose::S3CredentialSeal,
        "cp019-token-root" => RingPurpose::Cp019TokenRoot,
        p => {
            return Err(format!(
                "--purpose {p}: s3-credential-seal or cp019-token-root"
            ));
        }
    };
    let num = |k: &str, default: Option<u64>| -> Result<u64, String> {
        match (get(f, k), default) {
            (Ok(v), _) => v.parse().map_err(|_| format!("{k}: a number")),
            (Err(_), Some(d)) => Ok(d),
            (Err(e), None) => Err(e),
        }
    };
    let generation = num("--generation", None)?;
    let now_ms = num("--now-ms", None)?;
    let key_id =
        u32::try_from(num("--key-id", Some(1))?).map_err(|_| "--key-id: a u32".to_owned())?;
    let ttl_s = num("--ttl-s", Some(7 * 86_400))?;
    let key_name = get(f, "--key-name").unwrap_or("service").to_owned();
    let ring_key_name = get(f, "--ring-key-name")
        .unwrap_or("ring-recipient")
        .to_owned();
    // SEAM-13 INV-ID-50: the ring-recipient key is its own key, never the service key
    if ring_key_name == key_name {
        return Err("--ring-key-name: must differ from the service key name".to_owned());
    }
    let root_der = read(&pki.join("root.der"))?;
    let src = ServiceIdentitySource {
        root_spki_sha256: cert_spki_sha256(&root_der).ok_or("root.der")?,
        trust_bundle: ident.join("trust-bundle.cbor"),
        service_cert_chain: ident.join("chain.pem"),
        key_store: store_dir.clone(),
        key_name,
        admission_result: ident.join("admission.cbor"),
        min_bundle_generation: 0,
    };
    let id = load(&src, ServiceRole::Storage, now_ms).map_err(|e| format!("identity: {e}"))?;
    let store =
        FileKeyStore::open(&store_dir).map_err(|e| format!("{}: {e}", store_dir.display()))?;
    let spki = match store.generate(&ring_key_name) {
        Ok(spki) => spki,
        Err(KeyStoreError::Exists) => store
            .public_key_spki(&ring_key_name)
            .map_err(|e| format!("key {ring_key_name}: {e}"))?,
        Err(e) => return Err(format!("key {ring_key_name}: {e}")),
    };
    let rng = SystemRandom::new();
    let secret = match given {
        Some(key) => key,
        None => {
            let mut secret = zeroize::Zeroizing::new([0u8; 32]);
            rng.fill(&mut secret[..])
                .map_err(|_| "randomness".to_owned())?;
            secret
        }
    };
    let r = ServiceSecretRing {
        purpose,
        scope: RingScope::Cluster,
        generation,
        keys: vec![RingKey {
            key_id,
            state: RingKeyState::Active,
            not_after_ms: now_ms.saturating_add(ttl_s.saturating_mul(1000)),
            secret,
        }],
    };
    let member_p8 = zeroize::Zeroizing::new(read(&pki.join("member.p8"))?);
    let member = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &member_p8)
        .map_err(|_| "member.p8: not a P-256 key".to_owned())?;
    let envelope = seal_ring(&r, &spki, id.leaf_serial(), |tbs| {
        member.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
    })
    .map_err(|e| format!("ring: {e}"))?;
    // the same open storage runs, without the floor: the store's floor moves only when storage installs it
    let recipient = RingRecipient {
        store: id.keystore(),
        key_name: &ring_key_name,
        leaf_serial: id.leaf_serial(),
    };
    open_ring(
        &envelope,
        id.bundle(),
        &recipient,
        purpose,
        RingScope::Cluster,
        now_ms,
        None,
    )
    .map_err(|e| format!("self-check refused: {e}"))?;
    write_new(&out_file, &envelope)?;
    println!(
        "{} ring generation {generation} (key {key_id}) for the storage leaf of node {}",
        purpose.name(),
        id.node_id().to_text()
    );
    Ok(())
}

/// S1.23 P9: signs the first-tenant statement with `bootstrap.p8` (the bundle's tenant-bootstrap member, `init
/// --tenant-bootstrap-member`) for the bundle's trust domain and cluster, valid from `--now-ms` for `--ttl-s` (at most
/// the statement's one hour), and checks it with `verify_bootstrap` under the verified bundle before writing it.
fn bootstrap(f: &[(String, String)]) -> Result<(), String> {
    let pki = PathBuf::from(get(f, "--pki")?);
    let out_file = PathBuf::from(get(f, "--out-file")?);
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let ttl_ms = match get(f, "--ttl-s") {
        Ok(v) => v
            .parse::<u64>()
            .map_err(|_| "--ttl-s: a number")?
            .saturating_mul(1000),
        Err(_) => nv_stx_identity::bootstrap::MAX_LIFETIME_MS,
    };
    let bundle_bytes = read(&pki.join("trust-bundle.cbor"))?;
    let root_der = read(&pki.join("root.der"))?;
    let pin = cert_spki_sha256(&root_der).ok_or("root.der")?;
    let bundle =
        verify_trust_bundle(&bundle_bytes, &pin).map_err(|e| format!("trust-bundle.cbor: {e}"))?;
    let p8 = zeroize::Zeroizing::new(read(&pki.join("bootstrap.p8"))?);
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &p8)
        .map_err(|_| "bootstrap.p8: not a P-256 key".to_owned())?;
    let mut nonce = [0u8; 16];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "randomness".to_owned())?;
    let s = nv_stx_identity::bootstrap::TenantBootstrap {
        trust_domain: bundle.trust_domain().to_owned(),
        cluster_id: bundle.cluster_id(),
        tenant_name: get(f, "--tenant")?.to_owned(),
        namespace_name: get(f, "--namespace")?.to_owned(),
        principal_name: get(f, "--principal")?.to_owned(),
        bucket_name: get(f, "--bucket")?.to_owned(),
        nonce,
        issued_at_ms: now_ms,
        not_after_ms: now_ms.saturating_add(ttl_ms),
    };
    let bytes = nv_stx_identity::bootstrap::sign_bootstrap(&s, |tbs| {
        key.sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|sig| sig.as_ref().to_vec())
    })
    .map_err(|e| format!("statement: {e}"))?;
    // never leave a statement storage would refuse
    nv_stx_identity::bootstrap::verify_bootstrap(&bytes, &bundle, now_ms)
        .map_err(|e| format!("statement does not verify under trust-bundle.cbor: {e}"))?;
    write_new(&out_file, &bytes)?;
    println!("bootstrap statement {} bytes", bytes.len());
    Ok(())
}

/// `endpoint-ca`: a new interim endpoint CA in `--ca` (the customer-PKI stand-in, outside the cluster root).
fn endpoint_ca(f: &[(String, String)]) -> Result<(), String> {
    let dir = PathBuf::from(get(f, "--ca")?);
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let now = now_ms / 1000;
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let ca = pki::new_endpoint_ca(now - SKEW_S, now + CA_LIFETIME_S)?;
    let pin = cert_spki_sha256(ca.cert_der()).ok_or("endpoint CA certificate")?;
    write_new(&dir.join("endpoint-ca.p8"), &ca.pkcs8())?;
    write_new(&dir.join("endpoint-ca.der"), ca.cert_der())?;
    write_new(
        &dir.join("endpoint-ca.pem"),
        pki::cert_pem(ca.cert_der()).as_bytes(),
    )?;
    write_new(
        &dir.join("endpoint-ca-pin.hex"),
        format!("{}\n", hex(&pin)).as_bytes(),
    )?;
    println!("endpoint CA pin {}", hex(&pin));
    Ok(())
}

/// `endpoint`: the endpoint key in `--key-store` and its leaf for `--alias` from the endpoint CA in `--ca`.
fn endpoint(f: &[(String, String)]) -> Result<(), String> {
    let ca_dir = PathBuf::from(get(f, "--ca")?);
    let alias = get(f, "--alias")?.to_owned();
    let store_dir = PathBuf::from(get(f, "--key-store")?);
    let out = PathBuf::from(get(f, "--out")?);
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let key_name = get(f, "--key-name").unwrap_or("endpoint").to_owned();
    let ttl_s: u64 = match get(f, "--ttl-s") {
        Ok(v) => v.parse().map_err(|_| "--ttl-s: a number")?,
        Err(_) => 86_400,
    };
    let now = now_ms / 1000;
    let ca_der = read(&ca_dir.join("endpoint-ca.der"))?;
    let ca = pki::load_endpoint_ca(&read(&ca_dir.join("endpoint-ca.p8"))?, &ca_der)?;
    let store = if store_dir.exists() {
        FileKeyStore::open(&store_dir)
    } else {
        FileKeyStore::create(&store_dir)
    }
    .map_err(|e| format!("{}: {e}", store_dir.display()))?;
    let spki = store
        .generate(&key_name)
        .map_err(|e| format!("{}: key {key_name}: {e}", store_dir.display()))?;
    let leaf =
        ca.issue_endpoint_leaf(pki::p256_point(&spki)?, &alias, now - SKEW_S, now + ttl_s)?;
    fs::create_dir(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    let src = EndpointSource {
        endpoint_ca_spki_sha256: cert_spki_sha256(&ca_der).ok_or("endpoint-ca.der")?,
        endpoint_ca: out.join("endpoint-ca.pem"),
        endpoint_cert_chain: out.join("endpoint-chain.pem"),
        key_store: store_dir,
        endpoint_key_name: key_name,
        endpoint_alias: alias,
    };
    write_new(&src.endpoint_ca, pki::cert_pem(&ca_der).as_bytes())?;
    write_new(&src.endpoint_cert_chain, pki::cert_pem(&leaf).as_bytes())?;
    // the same check the lb runs before it serves the alias
    let r = EndpointResolver::load(&src, now_ms).map_err(|e| format!("self-check refused: {e}"))?;
    println!("endpoint certificate for {}", r.alias());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        return usage("a command is required");
    };
    let f = match flags(rest) {
        Ok(f) => f,
        Err(e) => return usage(&e),
    };
    let r = match cmd.as_str() {
        "init" => init(&f),
        "issue" => issue(&f),
        "sign-catalog" => sign_catalog(&f),
        "ring" => ring(&f),
        "bootstrap" => bootstrap(&f),
        "endpoint-ca" => endpoint_ca(&f),
        "endpoint" => endpoint(&f),
        c => return usage(&format!("unknown command {c}")),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.ends_with("is required") || e.starts_with("--") => usage(&e),
        Err(e) => {
            eprintln!("provision-identity: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_identity::evidence::IdCode;
    use nv_stx_identity::secrets::RingInstall;
    use nv_stx_identity::service_identity::install_ring_file;

    fn s(v: &[&str]) -> Vec<(String, String)> {
        flags(&v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    /// S1.23 P9. ALLOW: `init --tenant-bootstrap-member` then `bootstrap` writes a statement that verifies under the
    /// bundle, signed by the tenant-bootstrap member (never the admission member). DENY: without the switch there is no
    /// `bootstrap.p8` and `bootstrap` refuses; a statement checked at a time past its window is refused.
    #[test]
    fn init_with_a_bootstrap_member_then_bootstrap_verifies() {
        let dir = std::env::temp_dir().join(format!("nvstx-provision-boot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let now = "1800000000000";
        let init_args = |pki: &Path, boot: bool| {
            let mut v = vec![
                "--pki".to_owned(),
                pki.to_str().unwrap().to_owned(),
                "--trust-domain".to_owned(),
                "prod".to_owned(),
                "--cluster-id".to_owned(),
                "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c".to_owned(),
                "--now-ms".to_owned(),
                now.to_owned(),
            ];
            if boot {
                v.push("--tenant-bootstrap-member".to_owned());
            }
            flags(&v).unwrap()
        };
        let boot_args = |pki: &Path, out: &Path| {
            s(&[
                "--pki",
                pki.to_str().unwrap(),
                "--tenant",
                "acme",
                "--namespace",
                "acme-ns",
                "--principal",
                "acme-root",
                "--bucket",
                "acme-data",
                "--out-file",
                out.to_str().unwrap(),
                "--now-ms",
                now,
            ])
        };
        let pki = dir.join("pki");
        init(&init_args(&pki, true)).unwrap();
        let out = dir.join("statement");
        bootstrap(&boot_args(&pki, &out)).unwrap();
        let bundle = verify_trust_bundle(
            &read(&pki.join("trust-bundle.cbor")).unwrap(),
            &cert_spki_sha256(&read(&pki.join("root.der")).unwrap()).unwrap(),
        )
        .unwrap();
        let bytes = read(&out).unwrap();
        let v = nv_stx_identity::bootstrap::verify_bootstrap(&bytes, &bundle, 1_800_000_000_000)
            .unwrap();
        assert_eq!(v.statement().bucket_name, "acme-data");
        let boot_member = bundle
            .content()
            .members
            .iter()
            .find(|m| m.capabilities == vec![Capability::TenantBootstrap])
            .unwrap();
        assert_eq!(v.signer(), boot_member.id);
        assert!(
            nv_stx_identity::bootstrap::verify_bootstrap(
                &bytes,
                &bundle,
                1_800_000_000_000 + 3_600_000
            )
            .is_err(),
            "past its window"
        );

        let plain = dir.join("pki-plain");
        init(&init_args(&plain, false)).unwrap();
        assert!(!plain.join("bootstrap.p8").exists());
        assert!(bootstrap(&boot_args(&plain, &dir.join("statement-2"))).is_err());
    }

    /// ALLOW: init then issue for storage and lb yields identities `service_identity::load` accepts (the tool's own
    /// self-check plus a second load here). DENY: issuing twice into the same output refuses (no overwrite).
    #[test]
    fn init_then_issue_loads() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-provision-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pki = dir.join("pki");
        let now = "1800000000000";
        init(&s(&[
            "--pki",
            pki.to_str().unwrap(),
            "--trust-domain",
            "prod",
            "--cluster-id",
            "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
            "--now-ms",
            now,
        ]))
        .unwrap();
        let node = NodeId::from_bytes([0x3A; 16]).unwrap().to_text();
        for role in ["storage", "lb"] {
            let out = dir.join(format!("out-{role}"));
            let keys = dir.join(format!("keys-{role}"));
            let args = s(&[
                "--pki",
                pki.to_str().unwrap(),
                "--role",
                role,
                "--node",
                &node,
                "--key-store",
                keys.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
                "--now-ms",
                now,
            ]);
            issue(&args).unwrap();
            assert!(issue(&args).is_err(), "never overwrites");
        }
        let pin = cert_spki_sha256(&fs::read(pki.join("root.der")).unwrap()).unwrap();
        let src = ServiceIdentitySource {
            root_spki_sha256: pin,
            trust_bundle: dir.join("out-storage/trust-bundle.cbor"),
            service_cert_chain: dir.join("out-storage/chain.pem"),
            key_store: dir.join("keys-storage"),
            key_name: "service".to_owned(),
            admission_result: dir.join("out-storage/admission.cbor"),
            min_bundle_generation: 1,
        };
        load(&src, ServiceRole::Storage, 1_800_000_000_000).unwrap();
        assert!(load(&src, ServiceRole::Lb, 1_800_000_000_000).is_err());
        // (S1.23 P6) sign-catalog: the output verifies under the root pin and holds the file byte for byte; a second
        // run into the same output refuses
        let doc = dir.join("catalog.json");
        fs::write(&doc, b"{}").unwrap();
        let out = dir.join("catalog.cbor");
        let args = s(&[
            "--pki",
            pki.to_str().unwrap(),
            "--catalog",
            doc.to_str().unwrap(),
            "--generation",
            "3",
            "--out",
            out.to_str().unwrap(),
        ]);
        sign_catalog(&args).unwrap();
        assert!(sign_catalog(&args).is_err(), "never overwrites");
        let signed = fs::read(&out).unwrap();
        let v = nv_stx_identity::trust::verify_catalog(&signed, &pin).unwrap();
        assert_eq!((v.generation, v.document), (3, b"{}".to_vec()));
        // DENY: generation 0 is a usage error and writes nothing
        let zero = dir.join("catalog-0.cbor");
        let mut a0 = args.clone();
        a0.retain(|(k, _)| k != "--generation" && k != "--out");
        a0.push(("--generation".to_owned(), "0".to_owned()));
        a0.push(("--out".to_owned(), zero.to_str().unwrap().to_owned()));
        assert!(sign_catalog(&a0).is_err());
        assert!(!zero.exists());

        // P9r 9r-2: a ring for the storage identity, then storage's install path
        let ring_args = |generation: &str, file: &str, ring_key: &str| {
            s(&[
                "--pki",
                pki.to_str().unwrap(),
                "--identity",
                dir.join("out-storage").to_str().unwrap(),
                "--key-store",
                dir.join("keys-storage").to_str().unwrap(),
                "--purpose",
                "s3-credential-seal",
                "--generation",
                generation,
                "--out-file",
                dir.join(file).to_str().unwrap(),
                "--now-ms",
                now,
                "--ring-key-name",
                ring_key,
            ])
        };
        // DENY: the ring key is never the service key
        assert!(ring(&ring_args("1", "ring-svc.cose", "service")).is_err());
        assert!(!dir.join("ring-svc.cose").exists());
        ring(&ring_args("2", "ring-2.cose", "ring-recipient")).unwrap();
        assert!(
            ring(&ring_args("2", "ring-2.cose", "ring-recipient")).is_err(),
            "never overwrites"
        );
        ring(&ring_args("1", "ring-1.cose", "ring-recipient")).unwrap();
        let id = load(&src, ServiceRole::Storage, 1_800_000_000_000).unwrap();
        let install = |file: &str, key: &str| {
            install_ring_file(
                &id,
                &dir.join(file),
                key,
                RingPurpose::S3CredentialSeal,
                RingScope::Cluster,
                1_800_000_000_000,
            )
        };
        // ALLOW: generation 2 installs, the same file again is unchanged
        let r = install("ring-2.cose", "ring-recipient").unwrap();
        assert!(matches!(r, RingInstall::Advanced(_)));
        assert_eq!(r.ring().keys.len(), 1);
        assert!(matches!(
            install("ring-2.cose", "ring-recipient").unwrap(),
            RingInstall::Unchanged(_)
        ));
        // DENY: the older generation, the service key as the ring key, a missing file, a symlink
        assert_eq!(
            install("ring-1.cose", "ring-recipient").unwrap_err().code(),
            IdCode::FloorRollback
        );
        assert!(install("ring-2.cose", "service").is_err());
        assert!(install("absent.cose", "ring-recipient").is_err());
        std::os::unix::fs::symlink(dir.join("ring-2.cose"), dir.join("link.cose")).unwrap();
        assert!(install("link.cose", "ring-recipient").is_err());

        // S1.23 R-E1: --key-file, bed-seed-credential's --seal-key-file format, so both tools share the seal key
        let key_file = |name: &str, text: &[u8], mode: u32| {
            use std::os::unix::fs::PermissionsExt as _;
            let p = dir.join(name);
            fs::write(&p, text).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        let hex = "00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210";
        let want: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let with_key = |generation: &str, file: &str, key: &Path| {
            let mut a = ring_args(generation, file, "ring-recipient");
            a.push(("--key-file".to_owned(), key.to_str().unwrap().to_owned()));
            a
        };
        // ALLOW: the ring made from the file installs through storage's own open, holding exactly that secret
        let good = key_file("seal.hex", format!("{hex}\n").as_bytes(), 0o600);
        ring(&with_key("3", "ring-3.cose", &good)).unwrap();
        let r = install("ring-3.cose", "ring-recipient").unwrap();
        assert!(matches!(r, RingInstall::Advanced(_)));
        assert_eq!(r.ring().keys[0].secret.as_slice(), want.as_slice());
        // ALLOW: no trailing newline reads the same key
        let bare = key_file("seal-bare.hex", hex.as_bytes(), 0o600);
        assert_eq!(
            read_ring_key_file(&bare).unwrap().as_slice(),
            want.as_slice()
        );
        // DENY: each refused before anything is written, and no refusal names the key
        std::os::unix::fs::symlink(&good, dir.join("seal-link.hex")).unwrap();
        for (i, bad) in [
            key_file("seal-0644.hex", format!("{hex}\n").as_bytes(), 0o644),
            dir.join("seal-link.hex"),
            key_file("seal-upper.hex", hex.to_uppercase().as_bytes(), 0o600),
            key_file("seal-short.hex", &hex.as_bytes()[..62], 0o600),
            key_file("seal-33.hex", format!("{hex}00").as_bytes(), 0o600),
            key_file(
                "seal-two-newlines.hex",
                format!("{hex}\n\n").as_bytes(),
                0o600,
            ),
            dir.join("seal-absent.hex"),
        ]
        .into_iter()
        .enumerate()
        {
            let out = format!("ring-bad-{i}.cose");
            let e = ring(&with_key("4", &out, &bad)).unwrap_err();
            assert!(e.starts_with("--key-file "), "{e}");
            assert!(!e.contains(hex) && !e.contains(&hex[..16]), "{e}");
            assert!(!dir.join(&out).exists(), "{}", bad.display());
        }
        // DENY: the lb identity's leaf is not the recipient (another serial and another store)
        let lb_src = ServiceIdentitySource {
            trust_bundle: dir.join("out-lb/trust-bundle.cbor"),
            service_cert_chain: dir.join("out-lb/chain.pem"),
            key_store: dir.join("keys-lb"),
            admission_result: dir.join("out-lb/admission.cbor"),
            ..src.clone()
        };
        let lb = load(&lb_src, ServiceRole::Lb, 1_800_000_000_000).unwrap();
        assert_ne!(lb.leaf_serial(), id.leaf_serial());
        assert!(
            install_ring_file(
                &lb,
                &dir.join("ring-2.cose"),
                "ring-recipient",
                RingPurpose::S3CredentialSeal,
                RingScope::Cluster,
                1_800_000_000_000,
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// ALLOW: endpoint-ca then endpoint yields a certificate `EndpointResolver::load` accepts for its alias (the
    /// tool's self-check plus a load here). DENY: the same files for another alias, and a second issue into the
    /// same output (no overwrite).
    #[test]
    fn endpoint_ca_then_endpoint_loads() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-provision-endpoint-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca");
        let now = "1800000000000";
        endpoint_ca(&s(&["--ca", ca.to_str().unwrap(), "--now-ms", now])).unwrap();
        let out = dir.join("out");
        let keys = dir.join("keys");
        let args = s(&[
            "--ca",
            ca.to_str().unwrap(),
            "--alias",
            "ns-a.s3.example.test",
            "--key-store",
            keys.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--now-ms",
            now,
        ]);
        endpoint(&args).unwrap();
        assert!(endpoint(&args).is_err(), "never overwrites");
        let mut src = EndpointSource {
            endpoint_ca_spki_sha256: cert_spki_sha256(
                &fs::read(ca.join("endpoint-ca.der")).unwrap(),
            )
            .unwrap(),
            endpoint_ca: out.join("endpoint-ca.pem"),
            endpoint_cert_chain: out.join("endpoint-chain.pem"),
            key_store: keys,
            endpoint_key_name: "endpoint".to_owned(),
            endpoint_alias: "ns-a.s3.example.test".to_owned(),
        };
        EndpointResolver::load(&src, 1_800_000_000_000).unwrap();
        src.endpoint_alias = "ns-b.s3.example.test".to_owned();
        assert!(EndpointResolver::load(&src, 1_800_000_000_000).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
