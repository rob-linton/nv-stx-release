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
//!   [--key-name <storage-service|service>] [--ttl-s 86400] [--instance <is_…>]
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- sign-catalog \
//!   --pki <dir> --catalog <catalog.json> --generation <n> --out <new file>
//! cargo run -p nv-stx-identity --features bed-files,endpoint --example provision-identity -- ring \
//!   --pki <dir> --identity <issue's --out> --key-store <dir> --purpose <s3-credential-seal|cp019-token-root> \
//!   --generation <n> --out-file <new file> --now-ms "$(date +%s%3N)" [--key-name storage-service] \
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
//! - The default `--key-name` of `issue` is the name the role's service loads: `storage-service` for storage
//!   (nv-stx-storage's acceptor `KEY_NAME`) and `service` for lb (nv-stx-lb's `SERVICE_KEY_NAME`), so a default issue
//!   is loadable as is. `ring` serves storage only and defaults to `storage-service`.
//!
//! - `init` writes `root.p8`, `root.der`, `svc-ca.p8`, `svc-ca.der`, `member.p8` and `member.der`. It also writes
//!   `trust-bundle.cbor` (generation 1, planes `svc` and `meta`, plus `frontend` in a `dev-<id>` domain, below; the
//!   member with `admission-sign` and `feed-sign`) and
//!   `root-pin.hex` (SHA-256 of the root's SPKI, which the service is configured with).
//! - `issue` makes the role's key in its key store. It opens the store, or creates it 0700 when absent, and generates
//!   key `--key-name`, so the private key never leaves the store. It issues the leaf from the svc CA with the §3.12
//!   URI and signs the service decision with the member key. It writes `chain.pem`, `admission.cbor` and a copy of
//!   `trust-bundle.cbor` into `--out`. Before it returns, it loads the result with `service_identity::load`, so it
//!   never leaves an identity the service would refuse.
//! - `issue --role storage --instance <is_…>` (S6.29 H1, SEAM-13 decision key 39) puts that SEAM-02 `InstanceId` in
//!   the storage decision's `instance_id`: give it the `holders[].instance` text of `--node`'s row in the catalog the
//!   node serves. nv-stx-lb refuses a `tcp://` storage peer whose decision carries no instance (`ID_ADMISSION_MISSING`)
//!   or another instance than the one its HELLO_ACK asserts (`ID_ROLE_MISMATCH`), so a multi-host product cluster
//!   needs it. Without the flag the decision carries none (a unix-socket peer needs none). Storage only: the lb's own
//!   decision has no key 39 reader, so `--role lb --instance` is a usage error, as is a non-canonical or all-zero ID.
//! - (S6.29 H2) every `issue` leaf carries two SAN URIs (SEAM-13 §3.12): the identity URI and the admission URI
//!   `nvstx://<td>/<cluster>/admission/<ad_…>` naming the decision's `admission_id`, drawn before the leaf. Both peers
//!   of a `tls.service` session (lb to a `tcp://` storage) refuse a leaf without it in the TLS handshake
//!   (`service_peer` check 3a, `ID_CERT_CHAIN_INVALID`).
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
//!   `identity.store.bootstrap_statement`. (P9 root login) `--root-login` names the root's local account and
//!   `--root-password-file` a 0600 file holding its password (one line, trailing newline dropped): the tool puts only
//!   an Argon2id v1.3 PHC of it in the statement (SEAM-14 §3.4 default parameters m = 65,536 KiB, t = 3, p = 1, a fresh
//!   16-byte salt, 32-byte output), never the password, and prints neither.
//! - Times are arguments; the tool reads no clock. Files are created 0600 and never overwrite an existing path. Exit 0 on
//!   success, 2 on a usage error, 1 on any other failure (the message names the file, never key bytes).
//! - Built with `bed-files` only for the raw decision signer (`decision::sign_decision`, INV-ID-02). The decisions it
//!   signs are production decisions in `prod` and development decisions in a `dev-*` domain.
//!
//! The `meta` plane (SEAM-13 §3.1; S1.23 P10 gap (a)): `init` also issues the meta issuing CA under the root, writes
//! `meta-ca.p8` and `meta-ca.der`, and puts it as the bundle's `meta` plane (the PKI directory is created 0700).
//! `issue --plane meta` issues a `meta` leaf from it, either CP-019's client leaf `storage/q/cp-019` (the storage
//! identity's node, from `--identity`, an `issue --role storage --out` directory) or a TiKV/PD server leaf
//! (`--server`). It generates a fresh P-256 key and writes, into a new 0700 `--out`, `meta-ca.pem` (exactly the
//! bundle's `meta` plane), `meta-chain.pem` (the leaf) and `meta-key.pem` (PKCS#8, 0600; the pinned TiKV client and
//! TiKV/PD read PEM by path, so this key is a file, not a key-store entry). It prints the leaf's CN, the
//! `cert-allowed-cn` entry.
//! Before it returns, the client form loads the result with `meta_identity::load` and the server form verifies the
//! chain to the `meta` plane for both usages and the key against the leaf.
//!
//! ```text
//! provision-identity issue --plane meta --pki <dir> --identity <storage issue --out> --key-store <dir> \
//!   --out <new dir> --now-ms <ms> [--key-name storage-service] [--ttl-s 86400]
//! provision-identity issue --plane meta --server <metadata-pd|metadata-tikv> --pki <dir> --node <nd_…> \
//!   --out <new dir> --now-ms <ms> (--ip <addr> | --dns <name>)… [--ttl-s 86400]
//! ```
//!
//! The `frontend` plane (SEAM-13 §3.1, INV-ID-48; bed tooling for HAProxy's `lb.readiness` probe, card row 53s58),
//! in a `dev-<id>` trust domain only (§3.15a): there `init` also makes a self-signed P-256 frontend CA, outside the
//! cluster root and with its own key, writes `frontend-ca.p8` and `frontend-ca.der`, and puts it in the bundle as its
//! own `frontend` plane entry; a `prod` init makes none. `issue --plane frontend` refuses a bundle whose trust domain is
//! not `dev-<id>`. It issues, from the frontend CA, a clientAuth-only leaf (`frontend-client-v1`) whose identity URI is
//! `nvstx://<td>/<cluster>/node/<--node>/role/frontend/q/<--group>` (the role/qualifier form `lb.readiness` reads, built
//! from the typed IDs and checked by the §3.12 parser), for a fresh P-256 key. Under `--frontend-dir` (HAProxy's
//! `/var/lib/nv-stx/keys/frontend` layout, from nv-stx-net's `haproxy` paths) it writes
//! `<group>/readiness-client.pem` (leaf, frontend CA, PKCS#8 key; 0600) and `trust/service-ca.pem` (0644): the
//! self-signed cluster root and the bundle's `svc` plane CAs, the path HAProxy's OpenSSL check builds to the lb's svc
//! leaf that `lb.readiness` serves (residual in `issue_frontend`: any plane's serverAuth leaf under the root passes
//! that check until a readiness server-identity check exists). An existing client file is
//! never replaced without `--force`, and an existing CA file that differs is never replaced without it. Before it
//! returns it reads the client file back and checks the leaf against the frontend plane (clientAuth, the group), not
//! against the svc plane or for serverAuth, and the key against the leaf. It prints no key or certificate bytes.
//!
//! ```text
//! provision-identity issue --plane frontend --pki <dir> --group <ig_…> --node <nd_…> --frontend-dir <dir> \
//!   --now-ms <ms> [--ttl-s 86400] [--force]
//! ```
#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a command-line tool reports to stdout and stderr"
)]

#[path = "../tests/support/cluster_pki.rs"]
mod pki;

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode, sign_decision};
use nv_stx_identity::endpoint::{EndpointResolver, EndpointSource};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore};
use nv_stx_identity::meta_identity::{self, META_QUALIFIER, MetaIdentitySource};
use nv_stx_identity::names::{self, LeafUsage, VerifiedLeaf};
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_identity::secrets::{
    RingKey, RingKeyState, RingPurpose, RingRecipient, RingScope, ServiceSecretRing, open_ring,
    seal_ring,
};
use nv_stx_identity::service_identity::{ServiceIdentitySource, load};
use nv_stx_identity::trust::{
    BundleMember, Capability, Plane, TrustBundleContent, cert_spki_sha256, verify_trust_bundle,
};
use nv_stx_net::haproxy;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::{AdmissionId, ClusterId, IngressGroupId, InstanceId, NodeId};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use zeroize::Zeroizing;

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
         --bucket <name> --root-login <login> --root-password-file <0600 file> --out-file <file> --now-ms <ms> \
         [--ttl-s <n>]\n       \
         provision-identity endpoint-ca --ca <dir> --now-ms <ms>\n       \
         provision-identity endpoint --ca <dir> --alias <dns> --key-store <dir> --out <dir> --now-ms <ms> \
         [--key-name <name>] [--ttl-s <n>]\n       \
         (init also takes --tenant-bootstrap-member, with no value)"
    );
    eprintln!(
        "       provision-identity issue --plane meta --pki <dir> --identity <dir> --key-store <dir> --out <dir> \
         --now-ms <ms> [--key-name <name>] [--ttl-s <n>]\n       \
         provision-identity issue --plane meta --server <metadata-pd|metadata-tikv> --pki <dir> --node <nd_…> \
         --out <dir> --now-ms <ms> (--ip <addr> | --dns <name>)… [--ttl-s <n>]\n       \
         provision-identity issue --plane frontend --pki <dir> --group <ig_…> --node <nd_…> --frontend-dir <dir> \
         --now-ms <ms> [--ttl-s <n>] [--force]"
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
    write_new_mode(path, bytes, 0o600)
}

/// Writes `bytes` to a new file of exactly `mode` (whatever the umask); an existing path is an error. A file this call
/// created and could not finish writing is removed, so no partial key file is left behind.
fn write_new_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let written = f
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| f.write_all(bytes))
        .and_then(|()| f.sync_all());
    drop(f);
    written.map_err(|e| {
        let _ = fs::remove_file(path);
        format!("{}: {e}", path.display())
    })
}

/// Writes `bytes` to `path` with `mode`: a new file, or with `replace` a new file beside it renamed over it, so an
/// existing file is never truncated in place. The parent directory is synced after the file appears.
fn write_file(path: &Path, bytes: &[u8], mode: u32, replace: bool) -> Result<(), String> {
    if replace {
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        write_new_mode(&tmp, bytes, mode)?;
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("{}: {e}", path.display())
        })?;
    } else {
        write_new_mode(path, bytes, mode)?;
    }
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", parent.display()))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Parsed `--flag value` pairs; every flag takes one value.
fn flags(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        // the two switches (init's, issue --plane frontend's): they take no value
        if k == "--tenant-bootstrap-member" || k == "--force" {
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
    // SEAM-13 INV-ID-14: the root, CA and member private keys are written 0600 under this 0700 directory only
    DirBuilder::new()
        .mode(0o700)
        .create(&pki)
        .map_err(|e| format!("{}: {e}", pki.display()))?;
    let root = pki::new_root(now - SKEW_S, now + ROOT_LIFETIME_S)?;
    let svc_ca = root.issue_ca(pki::SVC_CA_CN, now - SKEW_S, now + CA_LIFETIME_S)?;
    // SEAM-13 INV-ID-25: the meta plane has its own issuing CA, so no svc leaf (the lb's included) authenticates to PD/TiKV
    let meta_ca = root.issue_ca(pki::META_CA_CN, now - SKEW_S, now + CA_LIFETIME_S)?;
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
    let mut planes = vec![
        (Plane::Svc, vec![svc_ca.cert_der().to_vec()]),
        (Plane::Meta, vec![meta_ca.cert_der().to_vec()]),
    ];
    // SEAM-13 INV-ID-01: no unadmitted production credential; the bed frontend CA exists only in a dev-<id> domain
    let frontend_ca = if names::is_dev_trust_domain(td) {
        // SEAM-13 INV-ID-48: its own self-signed key and its own plane entry, so it never chains a svc or meta leaf
        let ca = pki::new_frontend_ca(now - SKEW_S, now + CA_LIFETIME_S)?;
        planes.push((Plane::Frontend, vec![ca.cert_der().to_vec()]));
        Some(ca)
    } else {
        None
    };
    let content = TrustBundleContent {
        trust_domain: td.to_owned(),
        cluster_id: cluster,
        generation: 1,
        issued_at_ms: now_ms,
        planes,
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
    write_new(&pki.join("meta-ca.p8"), &meta_ca.pkcs8())?;
    write_new(&pki.join("meta-ca.der"), meta_ca.cert_der())?;
    if let Some(ca) = &frontend_ca {
        write_new(&pki.join("frontend-ca.p8"), &ca.pkcs8())?;
        write_new(&pki.join("frontend-ca.der"), ca.cert_der())?;
    }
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

/// The key name `role`'s service loads from its key store (storage: `storage-service`; lb: `service`).
fn default_key_name(role: ServiceRole) -> &'static str {
    match role {
        ServiceRole::Storage => "storage-service",
        _ => "service",
    }
}

/// `issue --plane <svc|meta>`: `svc` is [`issue`], `meta` is [`issue_meta`].
fn issue_plane(f: &[(String, String)]) -> Result<(), String> {
    match get(f, "--plane")? {
        "svc" => issue(f),
        "meta" => issue_meta(f),
        "frontend" => issue_frontend(f),
        p => Err(format!("--plane {p}: svc, meta or frontend")),
    }
}

/// Every value of the repeatable flag `k`, in order.
fn all<'a>(f: &'a [(String, String)], k: &'a str) -> impl Iterator<Item = &'a str> {
    f.iter()
        .filter(move |(n, _)| n == k)
        .map(|(_, v)| v.as_str())
}

/// `der` as an RFC 7468 `PRIVATE KEY` PEM section, built in one zeroizing buffer of its final size (no copy left behind
/// by a reallocation).
fn key_pem(der: &[u8]) -> Zeroizing<String> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let body = der.len().div_ceil(3) * 4;
    let mut out = Zeroizing::new(String::with_capacity(body + body / 64 + 64));
    // the RFC 7468 label, never the whole boundary line as one literal (check-secrets' pem-private-key pattern)
    const LABEL: &str = "PRIVATE KEY";
    let boundary = |out: &mut String, word: &str| {
        for part in ["-----", word, " ", LABEL, "-----\n"] {
            out.push_str(part);
        }
    };
    boundary(&mut out, "BEGIN");
    let mut col = 0;
    for chunk in der.chunks(3) {
        let x = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(x[0]) << 16) | (u32::from(x[1]) << 8) | u32::from(x[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() {
                char::from(B64[((n >> shift) & 0x3f) as usize])
            } else {
                '='
            });
        }
        col += 4;
        if col == 64 {
            out.push('\n');
            col = 0;
        }
    }
    if col != 0 {
        out.push('\n');
    }
    boundary(&mut out, "END");
    out
}

/// `issue --plane meta`: a `meta` leaf from the PKI's meta CA, CP-019's client (`storage/q/cp-019`, the node of the
/// storage identity in `--identity`) or, with `--server`, a TiKV/PD server; its fresh key, the leaf and the meta CA set
/// go into the new 0700 directory `--out` (module docs).
fn issue_meta(f: &[(String, String)]) -> Result<(), String> {
    let pki = PathBuf::from(get(f, "--pki")?);
    let out = PathBuf::from(get(f, "--out")?);
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let ttl_s: u64 = match get(f, "--ttl-s") {
        Ok(v) => v.parse().map_err(|_| "--ttl-s: a number")?,
        Err(_) => 86_400,
    };
    // SEAM-13 INV-ID-25: a meta client is only ever storage's CP-019 broker, so no role is taken (never an lb meta leaf)
    if get(f, "--role").is_ok() {
        return Err(
            "--role: not with --plane meta (the client is storage/q/cp-019; --server for TiKV/PD)"
                .into(),
        );
    }
    let now = now_ms / 1000;
    let root_der = read(&pki.join("root.der"))?;
    let pin = cert_spki_sha256(&root_der).ok_or("root.der")?;
    let bundle = verify_trust_bundle(&read(&pki.join("trust-bundle.cbor"))?, &pin)
        .map_err(|e| format!("trust-bundle.cbor: {e}"))?;
    let meta_der = read(&pki.join("meta-ca.der"))?;
    if bundle.plane(Plane::Meta) != std::slice::from_ref(&meta_der) {
        return Err("trust-bundle.cbor: its meta plane is not meta-ca.der".into());
    }
    let meta_ca = pki::load_meta_ca(&read(&pki.join("meta-ca.p8"))?, &meta_der)?;
    let td = bundle.trust_domain().to_owned();
    let cluster = ClusterId::from_bytes(bundle.cluster_id()).map_err(|_| "cluster id")?;
    let uri = |node: NodeId, role_q: &str| {
        format!(
            "nvstx://{td}/{}/node/{}/role/{role_q}",
            cluster.to_text(),
            node.to_text()
        )
    };
    let rng = SystemRandom::new();
    let p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "meta key".to_owned())?;
    let p8 = Zeroizing::new(p8.as_ref().to_vec());
    let point = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &p8)
        .map_err(|_| "meta key".to_owned())?
        .public_key()
        .as_ref()
        .to_vec();
    let (leaf, cn, svc) = if let Ok(server) = get(f, "--server") {
        let role = match server {
            "metadata-pd" => ServiceRole::MetadataPd,
            "metadata-tikv" => ServiceRole::MetadataTikv,
            r => return Err(format!("--server {r}: metadata-pd or metadata-tikv")),
        };
        let node =
            NodeId::parse_text(get(f, "--node")?).map_err(|_| "--node: a SEAM-02 NodeId (nd_…)")?;
        let ips = all(f, "--ip")
            .map(|s| {
                s.parse::<IpAddr>()
                    .map_err(|_| format!("--ip {s}: an IP address"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let dns: Vec<String> = all(f, "--dns").map(str::to_owned).collect();
        if ips.is_empty() && dns.is_empty() {
            return Err("--ip or --dns is required".into());
        }
        let token = names::role_token(role);
        let cn = format!("{token}.{}", node.to_text());
        let leaf = meta_ca.issue_leaf_with_sans(
            &point,
            &cn,
            &uri(node, token),
            (&dns, &ips),
            (now - SKEW_S, now + ttl_s),
        )?;
        (leaf, cn, None)
    } else {
        let ident = PathBuf::from(get(f, "--identity")?);
        let src = ServiceIdentitySource {
            root_spki_sha256: pin,
            trust_bundle: ident.join("trust-bundle.cbor"),
            service_cert_chain: ident.join("chain.pem"),
            key_store: PathBuf::from(get(f, "--key-store")?),
            // the storage service key's default name, as `issue` and `ring` (nv-stx-storage's acceptor KEY_NAME)
            key_name: get(f, "--key-name")
                .unwrap_or_else(|_| default_key_name(ServiceRole::Storage))
                .to_owned(),
            admission_result: ident.join("admission.cbor"),
            min_bundle_generation: 0,
        };
        // SEAM-13 INV-ID-25: the client leaf is issued only for an identity that loads as storage (an lb's is refused)
        let svc = load(&src, ServiceRole::Storage, now_ms)
            .map_err(|e| format!("{}: not a storage identity: {e}", ident.display()))?;
        let role_q = format!(
            "{}/q/{META_QUALIFIER}",
            names::role_token(ServiceRole::Storage)
        );
        let cn = format!("{role_q}.{}", svc.node_id().to_text());
        let leaf = meta_ca.issue_leaf(
            &point,
            &cn,
            Some(&uri(svc.node_id(), &role_q)),
            now - SKEW_S,
            now + ttl_s,
        )?;
        (leaf, cn, Some(svc))
    };
    // SEAM-13 INV-ID-14: the meta private key goes only into a new 0600 file under this new 0700 directory
    DirBuilder::new()
        .mode(0o700)
        .create(&out)
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let files = MetaIdentitySource {
        ca: out.join("meta-ca.pem"),
        cert_chain: out.join("meta-chain.pem"),
        key: out.join("meta-key.pem"),
    };
    write_new(&files.ca, pki::cert_pem(&meta_der).as_bytes())?;
    write_new(&files.cert_chain, pki::cert_pem(&leaf).as_bytes())?;
    write_new(&files.key, key_pem(&p8).as_bytes())?;
    drop(p8);
    if let Some(svc) = svc {
        // the same check storage runs before READY
        meta_identity::load(&files, &svc, ServiceRole::Storage, now_ms)
            .map_err(|e| format!("self-check refused: {e}"))?;
        println!(
            "meta client storage/q/{META_QUALIFIER} for node {} under bundle generation {}; cert-allowed-cn \"{cn}\"",
            svc.node_id().to_text(),
            bundle.generation()
        );
    } else {
        // SEAM-13 INV-ID-57: the server leaf chains to the bundle's meta plane for both sides PD and TiKV take
        let anchors: Vec<CertificateDer<'_>> = bundle
            .plane(Plane::Meta)
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let at = UnixTime::since_unix_epoch(Duration::from_millis(now_ms));
        for usage in [LeafUsage::ServerAuth, LeafUsage::ClientAuth] {
            VerifiedLeaf::verify(
                &[CertificateDer::from(leaf.as_slice())],
                &anchors,
                at,
                usage,
            )
            .map_err(|c| format!("self-check refused: {c}"))?;
        }
        // SEAM-13 INV-ID-57: A4, the key file as written holds the leaf's key
        let written = Zeroizing::new(read(&files.key)?);
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(&written)
            .map_err(|_| "self-check refused: meta-key.pem is not a PKCS#8 PEM".to_owned())?;
        let key_point =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.secret_pkcs8_der())
                .map_err(|_| "self-check refused: meta-key.pem is not a P-256 key".to_owned())?
                .public_key()
                .as_ref()
                .to_vec();
        let leaf_spki = leaf_spki(&leaf).ok_or("self-check refused: leaf SPKI")?;
        if pki::p256_point(&leaf_spki)? != key_point.as_slice() {
            return Err("self-check refused: meta-key.pem is not the leaf's key".into());
        }
        println!(
            "meta server {cn} under bundle generation {}; cert-allowed-cn \"{cn}\"",
            bundle.generation()
        );
    }
    Ok(())
}

/// The `frontend/q/<group>` identity URI of `node` in trust domain `td` and `cluster` (§3.12 `svc-uri`): built from the
/// typed IDs and the role token, then read back through the §3.12 parser that `lb.readiness`'s `VerifiedLeaf` uses, so
/// the leaf carries the parser's value, never a free-text string.
fn frontend_uri(
    td: &str,
    cluster: ClusterId,
    node: NodeId,
    group: &IngressGroupId,
) -> Result<names::SvcUri, String> {
    let text = format!(
        "nvstx://{td}/{}/node/{}/role/{}/q/{}",
        cluster.to_text(),
        node.to_text(),
        names::role_token(ServiceRole::Frontend),
        group.to_text()
    );
    let uri = names::parse_svc_uri(&text).map_err(|c| format!("frontend URI: {c}"))?;
    // SEAM-13 INV-ID-48: role frontend, qualified by exactly this ingress group
    if uri.role() != ServiceRole::Frontend || uri.qualifier() != Some(group.to_text().as_str()) {
        return Err("frontend URI: not role frontend qualified by --group".into());
    }
    Ok(uri)
}

/// `group`'s readiness client file and the readiness CA file under `dir`, at the paths HAProxy reads below nv-stx-net's
/// `FRONTEND_KEYS_DIR` (`haproxy::readiness_client_pem`, `haproxy::READINESS_CA_FILE`), so the layout is not restated.
fn frontend_paths(dir: &Path, group: &IngressGroupId) -> Result<(PathBuf, PathBuf), String> {
    let under = |abs: &str| {
        abs.strip_prefix(haproxy::FRONTEND_KEYS_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .map(|r| dir.join(r))
            .ok_or_else(|| format!("{abs}: not under {}", haproxy::FRONTEND_KEYS_DIR))
    };
    Ok((
        under(&haproxy::readiness_client_pem(group))?,
        under(haproxy::READINESS_CA_FILE)?,
    ))
}

/// `issue --plane frontend`: HAProxy's readiness client certificate for `--group` from the PKI's frontend CA, and the
/// readiness CA file, under `--frontend-dir` (module docs). Bed tooling: a `dev-<id>` trust domain only.
fn issue_frontend(f: &[(String, String)]) -> Result<(), String> {
    let pki = PathBuf::from(get(f, "--pki")?);
    let group = IngressGroupId::parse_text(get(f, "--group")?)
        .map_err(|_| "--group: a SEAM-02 IngressGroupId (ig_…)".to_owned())?;
    let node =
        NodeId::parse_text(get(f, "--node")?).map_err(|_| "--node: a SEAM-02 NodeId (nd_…)")?;
    let dir = PathBuf::from(get(f, "--frontend-dir")?);
    let now_ms: u64 = get(f, "--now-ms")?
        .parse()
        .map_err(|_| "--now-ms: a number")?;
    let ttl_s: u64 = match get(f, "--ttl-s") {
        Ok(v) => v.parse().map_err(|_| "--ttl-s: a number")?,
        Err(_) => 86_400,
    };
    let force = get(f, "--force").is_ok();
    if get(f, "--role").is_ok() {
        return Err("--role: not with --plane frontend (the role is frontend)".into());
    }
    let now = now_ms / 1000;
    // the bundle verifies under this root's pin, so root.der is the bundle's root
    let root_der = read(&pki.join("root.der"))?;
    let pin = cert_spki_sha256(&root_der).ok_or("root.der")?;
    let bundle = verify_trust_bundle(&read(&pki.join("trust-bundle.cbor"))?, &pin)
        .map_err(|e| format!("trust-bundle.cbor: {e}"))?;
    let td = bundle.trust_domain().to_owned();
    // SEAM-13 INV-ID-01: bed tooling issues no production credential: a trust domain that is not dev-<id> is refused
    // before any key or file
    if !names::is_dev_trust_domain(&td) {
        return Err(format!(
            "trust-bundle.cbor: trust domain {td} is not dev-<id>; frontend issuance is bed tooling only"
        ));
    }
    let fe_der = read(&pki.join("frontend-ca.der"))?;
    if bundle.plane(Plane::Frontend) != std::slice::from_ref(&fe_der) {
        return Err("trust-bundle.cbor: its frontend plane is not frontend-ca.der".into());
    }
    // SEAM-13 INV-ID-48: the frontend CA is its own bundle entry, outside the root, and anchors no svc, meta or kms
    // leaf (so it is never in service-ca.pem below)
    if fe_der == root_der
        || [Plane::Svc, Plane::Meta, Plane::Kms]
            .into_iter()
            .any(|p| bundle.plane(p).contains(&fe_der))
    {
        return Err(
            "trust-bundle.cbor: frontend-ca.der is also the root or another plane's CA".into(),
        );
    }
    let fe_ca =
        pki::load_frontend_ca(&Zeroizing::new(read(&pki.join("frontend-ca.p8"))?), &fe_der)?;
    let cluster = ClusterId::from_bytes(bundle.cluster_id()).map_err(|_| "cluster id")?;
    let uri = frontend_uri(&td, cluster, node, &group)?;
    let (client_path, ca_path) = frontend_paths(&dir, &group)?;
    // an existing client key is never replaced without --force (checked before a key is made)
    if !force && fs::symlink_metadata(&client_path).is_ok() {
        return Err(format!(
            "{}: exists; --force replaces it",
            client_path.display()
        ));
    }
    // service-ca.pem: the self-signed cluster root, then the svc plane's CAs. The lb serves its svc leaf alone on
    // lb.readiness (chain.pem), and HAProxy's `ca-file … verify required` is OpenSSL, which accepts only a self-signed
    // anchor (HAProxy never sets X509_V_FLAG_PARTIAL_CHAIN), so the svc CA alone fails with "unable to get issuer
    // certificate"; the file carries the root as the anchor and the svc CA as the intermediate.
    // Named residual (accepted for bed tooling by the SEAM-13 owner, 20 Nov): with the root in the file, HAProxy's
    // readiness check accepts a serverAuth leaf of ANY plane under the cluster root (svc, meta, kms; there is no
    // verifyhost). Bed and dev-<id> domains only (refused above); tightened by a readiness server-identity check (a DNS
    // SAN on the lb's readiness leaf plus `verifyhost`) in a later slice (MINOR-LOG). The frontend CA is outside the
    // root and never in this file, so a frontend leaf never passes as the lb.
    let svc_anchors = bundle.plane_anchor_certs(Plane::Svc);
    if svc_anchors.is_empty() {
        return Err("trust-bundle.cbor: no usable svc plane CA for service-ca.pem".into());
    }
    let ca_pem: String = core::iter::once(&root_der)
        .chain(&svc_anchors)
        .map(|c| pki::cert_pem(c))
        .collect();
    let ca_now = match fs::read(&ca_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", ca_path.display())),
    };
    if !force && ca_now.as_ref().is_some_and(|b| b != ca_pem.as_bytes()) {
        return Err(format!(
            "{}: exists with other CAs; --force replaces it",
            ca_path.display()
        ));
    }
    let rng = SystemRandom::new();
    let p8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "frontend key".to_owned())?;
    let p8 = Zeroizing::new(p8.as_ref().to_vec());
    let point = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &p8)
        .map_err(|_| "frontend key".to_owned())?
        .public_key()
        .as_ref()
        .to_vec();
    let role_q = format!(
        "{}/q/{}",
        names::role_token(ServiceRole::Frontend),
        group.to_text()
    );
    let cn = format!("{role_q}.{}", node.to_text());
    // SEAM-13 INV-ID-48: frontend-client-v1, clientAuth only, from the frontend CA (never the svc or meta CA)
    let leaf =
        fe_ca.issue_client_leaf(&point, &cn, &uri.to_string(), (now - SKEW_S, now + ttl_s))?;
    let (leaf_pem, fe_pem, key) = (pki::cert_pem(&leaf), pki::cert_pem(&fe_der), key_pem(&p8));
    drop(p8);
    // one buffer of its final size: no copy of the key left behind by a reallocation
    let mut body = Zeroizing::new(String::with_capacity(
        leaf_pem.len() + fe_pem.len() + key.len(),
    ));
    body.push_str(&leaf_pem);
    body.push_str(&fe_pem);
    body.push_str(&key);
    drop(key);
    for d in [client_path.parent(), ca_path.parent()]
        .into_iter()
        .flatten()
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
            .map_err(|e| format!("{}: {e}", d.display()))?;
    }
    // the frontend private key goes only into this 0600 file, never to argv or stdout (owner condition (d)); --force
    // renames over it, never truncates it
    write_file(&client_path, body.as_bytes(), 0o600, force)?;
    drop(body);
    if ca_now.as_deref() != Some(ca_pem.as_bytes()) {
        // the CA file is public (haproxy::READINESS_CA_FILE, 0644)
        write_file(&ca_path, ca_pem.as_bytes(), 0o644, force)?;
    }
    // the self-check: the file as written is what lb.readiness accepts for this group, and nothing more
    let written = Zeroizing::new(read(&client_path)?);
    let chain = nv_stx_identity::cert::pem_certificates(&written)
        .map_err(|c| format!("self-check refused: {c}"))?;
    let at = UnixTime::since_unix_epoch(Duration::from_millis(now_ms));
    let der_of = |certs: &[Vec<u8>]| -> Vec<CertificateDer<'static>> {
        certs
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect()
    };
    let fe_anchors = der_of(&bundle.plane_anchor_certs(Plane::Frontend));
    let v = VerifiedLeaf::verify(&chain, &fe_anchors, at, LeafUsage::ClientAuth)
        .map_err(|c| format!("self-check refused: {c}"))?;
    if v.uri() != &uri {
        return Err("self-check refused: the leaf's URI is not the group's".into());
    }
    // SEAM-13 INV-ID-48: never a server leaf, and never a svc-plane identity
    if VerifiedLeaf::verify(&chain, &fe_anchors, at, LeafUsage::ServerAuth).is_ok()
        || VerifiedLeaf::verify(&chain, &der_of(&svc_anchors), at, LeafUsage::ClientAuth).is_ok()
    {
        return Err(
            "self-check refused: the leaf verifies for serverAuth or on the svc plane".into(),
        );
    }
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(&written)
        .map_err(|_| "self-check refused: no PKCS#8 key in the client file".to_owned())?;
    let key_point =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key_der.secret_pkcs8_der())
            .map_err(|_| "self-check refused: the client key is not a P-256 key".to_owned())?
            .public_key()
            .as_ref()
            .to_vec();
    let leaf_spki = leaf_spki(&leaf).ok_or("self-check refused: leaf SPKI")?;
    if pki::p256_point(&leaf_spki)? != key_point.as_slice() {
        return Err("self-check refused: the client key is not the leaf's key".into());
    }
    println!(
        "frontend readiness client {role_q} for node {} under bundle generation {}: {} and {}",
        node.to_text(),
        bundle.generation(),
        client_path.display(),
        ca_path.display()
    );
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
    let key_name = get(f, "--key-name")
        .unwrap_or_else(|_| default_key_name(role))
        .to_owned();
    let ttl_s: u64 = match get(f, "--ttl-s") {
        Ok(v) => v.parse().map_err(|_| "--ttl-s: a number")?,
        Err(_) => 86_400,
    };
    // S6.29 H1 (SEAM-13 key 39): the instance `--node`'s catalog `holders[]` row names; checked before anything is
    // written, so a typo never yields a decision without the binding
    let instance_id = match get(f, "--instance") {
        Err(_) => None,
        Ok(_) if role != ServiceRole::Storage => {
            return Err(
                "--instance: storage only (the lb reads key 39 from storage's decision)".to_owned(),
            );
        }
        Ok(v) => Some(
            *InstanceId::parse_text(v)
                .map_err(|_| {
                    format!("--instance {v}: a canonical SEAM-02 InstanceId (is_…), never all zero")
                })?
                .as_bytes(),
        ),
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
    let rng = SystemRandom::new();
    let mut ids = [[0u8; 16]; 3];
    for id in &mut ids {
        rng.fill(id).map_err(|_| "randomness".to_owned())?;
        id[0] |= 1;
    }
    // S6.29 H2 (SEAM-13 §3.12 SAN URI 2): the leaf names its decision's admission, which both peers of a tls.service
    // session require (lb `mtls_names_decision` of storage's leaf, storage's of the lb's); without it the
    // TLS handshake refuses the leaf (`service_peer` check 3a, ID_CERT_CHAIN_INVALID)
    let adm_uri = format!(
        "nvstx://{td}/{}/admission/{}",
        cluster.to_text(),
        AdmissionId::from_bytes(ids[0])
            .map_err(|_| "admission id".to_owned())?
            .to_text()
    );
    let leaf = svc_ca.issue_leaf_with_uris(
        pki::p256_point(&spki)?,
        &cn,
        &[&uri, &adm_uri],
        (now - SKEW_S, now + ttl_s),
    )?;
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
            instance_id,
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
    let key_name = get(f, "--key-name").unwrap_or("storage-service").to_owned();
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

/// (P9 root login) The Argon2id v1.3 PHC of the password in `file` (0600, owned by this user; one line, a trailing
/// newline dropped), at SEAM-14 §3.4's default parameters with a fresh 16-byte salt and a 32-byte output: the form
/// nv-stx-auth's `PasswordPolicy::hash` writes, which storage checks before its latch. The password is never printed
/// and is zeroized after use; the error names the file only.
fn root_phc(file: &Path) -> Result<String, String> {
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
    use std::os::unix::fs::MetadataExt;
    let what = || format!("{}: root password file", file.display());
    let meta = fs::metadata(file).map_err(|_| what())?;
    if meta.mode() & 0o077 != 0 {
        return Err(format!("{}: not 0600", what()));
    }
    let mut pw = zeroize::Zeroizing::new(read(file)?);
    if pw.last() == Some(&b'\n') {
        pw.pop();
    }
    if pw.len() < 15 {
        return Err(format!("{}: shorter than 15 bytes", what()));
    }
    let mut salt = [0u8; 16];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| "randomness".to_owned())?;
    let params = Params::new(65_536, 3, 1, Some(32)).map_err(|_| "argon2 parameters".to_owned())?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(&pw[..], &salt)
        .map(|h| h.to_string())
        .map_err(|_| "argon2 hash".to_owned())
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
        root_login: get(f, "--root-login")?.to_owned(),
        root_password_phc: root_phc(Path::new(get(f, "--root-password-file")?))?,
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
        "issue" if get(&f, "--plane").is_ok() => issue_plane(&f),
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

    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The meta plane (S1.23 P10 gap (a)). ALLOW: `init` puts its meta CA in the bundle's `meta` plane; the storage svc
    /// issuance still loads with `service_identity::load`; `issue --plane meta` writes a CP-019 client credential that
    /// `meta_identity::load` accepts (key 0600, directories 0700); a `--server metadata-pd` leaf chains to the meta plane
    /// for serverAuth and clientAuth. DENY: the meta client leaf presented on the svc plane (`service_identity::load`)
    /// and the PD leaf checked against the svc plane are refused; `meta_identity::load` refuses the client credential for
    /// the lb role and refuses the PD server leaf (not the cp-019 client); no meta client is issued for an lb identity or
    /// with `--role`; `--plane` other than svc/meta is a usage error; a second issue into the same `--out` refuses.
    #[test]
    fn meta_plane_issue_loads_and_stays_off_the_svc_plane() {
        let dir = std::env::temp_dir().join(format!("nvstx-provision-meta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let p = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        let now = "1800000000000";
        let now_ms = 1_800_000_000_000;
        let cluster = "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c";
        init(&s(&[
            "--pki",
            &p("pki"),
            "--trust-domain",
            "prod",
            "--cluster-id",
            cluster,
            "--now-ms",
            now,
        ]))
        .unwrap();
        assert_eq!(mode(&dir.join("pki")), 0o700);
        assert_eq!(mode(&dir.join("pki/meta-ca.p8")), 0o600);
        let pin = cert_spki_sha256(&fs::read(dir.join("pki/root.der")).unwrap()).unwrap();
        let bundle =
            verify_trust_bundle(&fs::read(dir.join("pki/trust-bundle.cbor")).unwrap(), &pin)
                .unwrap();
        let meta_der = fs::read(dir.join("pki/meta-ca.der")).unwrap();
        assert_eq!(bundle.plane(Plane::Meta), std::slice::from_ref(&meta_der));
        assert_ne!(bundle.plane(Plane::Svc), [meta_der]);

        let node = NodeId::from_bytes([0x3A; 16]).unwrap().to_text();
        for role in ["storage", "lb"] {
            issue(&s(&[
                "--pki",
                &p("pki"),
                "--role",
                role,
                "--node",
                &node,
                "--key-store",
                &p(&format!("keys-{role}")),
                "--out",
                &p(&format!("id-{role}")),
                "--now-ms",
                now,
            ]))
            .unwrap();
        }
        let svc_src = ServiceIdentitySource {
            root_spki_sha256: pin,
            trust_bundle: dir.join("id-storage/trust-bundle.cbor"),
            service_cert_chain: dir.join("id-storage/chain.pem"),
            key_store: dir.join("keys-storage"),
            // issue's default key name for storage, the one nv-stx-storage loads
            key_name: "storage-service".to_owned(),
            admission_result: dir.join("id-storage/admission.cbor"),
            min_bundle_generation: 1,
        };
        let svc = load(&svc_src, ServiceRole::Storage, now_ms).unwrap();

        let client = |ident: &str, out: &str| {
            s(&[
                "--plane",
                "meta",
                "--pki",
                &p("pki"),
                "--identity",
                &p(&format!("id-{ident}")),
                "--key-store",
                &p(&format!("keys-{ident}")),
                "--out",
                &p(out),
                "--now-ms",
                now,
            ])
        };
        issue_plane(&client("storage", "meta-storage")).unwrap();
        assert!(
            issue_plane(&client("storage", "meta-storage")).is_err(),
            "never overwrites"
        );
        let meta = MetaIdentitySource {
            ca: dir.join("meta-storage/meta-ca.pem"),
            cert_chain: dir.join("meta-storage/meta-chain.pem"),
            key: dir.join("meta-storage/meta-key.pem"),
        };
        assert_eq!(mode(&dir.join("meta-storage")), 0o700);
        assert_eq!(mode(&meta.key), 0o600);
        meta_identity::load(&meta, &svc, ServiceRole::Storage, now_ms).unwrap();

        // DENY: the meta client leaf on the svc plane (INV-ID-25: the planes never cross)
        let mut on_svc = svc_src.clone();
        on_svc.service_cert_chain = meta.cert_chain.clone();
        let e =
            load(&on_svc, ServiceRole::Storage, now_ms).expect_err("meta leaf on the svc plane");
        assert_eq!(
            (e.input, e.code),
            (
                "service_cert_chain",
                nv_stx_identity::evidence::IdCode::CertChainInvalid
            )
        );
        // DENY: the storage cp-019 credential is not the lb's
        let e = meta_identity::load(&meta, &svc, ServiceRole::Lb, now_ms).expect_err("lb role");
        assert_eq!(e.code, nv_stx_identity::evidence::IdCode::RoleMismatch);
        // DENY: no meta client for an lb identity, none with --role, and no unknown plane
        let e = issue_plane(&client("lb", "meta-lb")).expect_err("lb identity");
        assert!(e.contains("not a storage identity"), "{e}");
        assert!(!dir.join("meta-lb").exists());
        let mut with_role = client("storage", "meta-role");
        with_role.push(("--role".to_owned(), "lb".to_owned()));
        assert!(issue_plane(&with_role).unwrap_err().starts_with("--role"));
        let mut bogus = client("storage", "meta-bogus");
        bogus[0] = ("--plane".to_owned(), "kms".to_owned());
        assert!(issue_plane(&bogus).unwrap_err().starts_with("--plane"));

        // the TiKV/PD server leaf: ALLOW on the meta plane for both usages, DENY on the svc plane and as the client
        let server = s(&[
            "--plane",
            "meta",
            "--server",
            "metadata-pd",
            "--pki",
            &p("pki"),
            "--node",
            &node,
            "--out",
            &p("meta-pd"),
            "--now-ms",
            now,
            "--ip",
            "127.0.0.1",
            "--dns",
            "pd.meta.test",
        ]);
        issue_plane(&server).unwrap();
        let pd_pem = fs::read(dir.join("meta-pd/meta-chain.pem")).unwrap();
        let pd_chain = nv_stx_identity::cert::pem_certificates(&pd_pem).unwrap();
        let at = UnixTime::since_unix_epoch(Duration::from_millis(now_ms));
        let meta_anchors: Vec<CertificateDer<'_>> = bundle
            .plane(Plane::Meta)
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        let svc_anchors: Vec<CertificateDer<'_>> = bundle
            .plane(Plane::Svc)
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        for usage in [LeafUsage::ServerAuth, LeafUsage::ClientAuth] {
            let v = VerifiedLeaf::verify(&pd_chain, &meta_anchors, at, usage).unwrap();
            assert_eq!(v.uri().role(), ServiceRole::MetadataPd);
            assert_eq!(
                VerifiedLeaf::verify(&pd_chain, &svc_anchors, at, usage),
                Err(nv_stx_identity::evidence::IdCode::CertChainInvalid)
            );
        }
        let pd = MetaIdentitySource {
            ca: dir.join("meta-pd/meta-ca.pem"),
            cert_chain: dir.join("meta-pd/meta-chain.pem"),
            key: dir.join("meta-pd/meta-key.pem"),
        };
        assert_eq!(mode(&pd.key), 0o600);
        let e = meta_identity::load(&pd, &svc, ServiceRole::Storage, now_ms).expect_err("PD leaf");
        assert_eq!(e.code, nv_stx_identity::evidence::IdCode::RoleMismatch);
        let mut no_san = server.clone();
        no_san.retain(|(k, _)| k != "--ip" && k != "--dns" && k != "--out");
        no_san.push(("--out".to_owned(), p("meta-pd-2")));
        assert!(issue_plane(&no_san).unwrap_err().ends_with("is required"));
        let _ = fs::remove_dir_all(&dir);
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
        let pw = dir.join("root-password");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&pw)
                .unwrap();
            std::io::Write::write_all(&mut f, b"correct-horse-battery-staple\n").unwrap();
        }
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
                "--root-login",
                "acme-admin",
                "--root-password-file",
                pw.to_str().unwrap(),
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
        // (P9 root login) the statement carries the login and an Argon2id PHC of the password, never the password
        assert_eq!(v.statement().root_login, "acme-admin");
        let phc = &v.statement().root_password_phc;
        assert!(phc.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"), "{phc}");
        assert!(!phc.contains("correct-horse"));
        let parsed = argon2::password_hash::phc::PasswordHash::new(phc).unwrap();
        argon2::PasswordVerifier::verify_password(
            &argon2::Argon2::default(),
            b"correct-horse-battery-staple",
            &parsed,
        )
        .unwrap();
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

    /// S6.29 H1 (SEAM-13 key 39). ALLOW: `issue --role storage --instance <is_…>` signs a decision whose verified
    /// `instance_id` is exactly that instance (the one nv-stx-lb's TCP session check binds); PRESERVE: without the flag
    /// it carries none. DENY: `--role lb --instance`, a non-canonical and an all-zero instance are usage errors that
    /// write nothing (no `--out`, no key store), so a typo never yields a decision without the binding.
    #[test]
    fn issue_instance_sets_key_39_for_storage_only() {
        use nv_stx_identity::decision::{DecisionKind, VerifyContext, verify_decision};
        let dir = std::env::temp_dir().join(format!(
            "nvstx-provision-identity-inst-{}",
            std::process::id()
        ));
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
        let inst = InstanceId::from_bytes([0x5B; 16]).unwrap();
        let args = |role: &str, tag: &str, instance: Option<&str>| {
            let out = dir.join(format!("out-{tag}"));
            let keys = dir.join(format!("keys-{tag}"));
            let mut v = vec![
                "--pki".to_owned(),
                pki.to_str().unwrap().to_owned(),
                "--role".to_owned(),
                role.to_owned(),
                "--node".to_owned(),
                node.clone(),
                "--key-store".to_owned(),
                keys.to_str().unwrap().to_owned(),
                "--out".to_owned(),
                out.to_str().unwrap().to_owned(),
                "--now-ms".to_owned(),
                now.to_owned(),
            ];
            if let Some(i) = instance {
                v.extend(["--instance".to_owned(), i.to_owned()]);
            }
            (flags(&v).unwrap(), out, keys)
        };
        let pin = cert_spki_sha256(&fs::read(pki.join("root.der")).unwrap()).unwrap();
        let bundle =
            verify_trust_bundle(&fs::read(pki.join("trust-bundle.cbor")).unwrap(), &pin).unwrap();
        let keys = bundle.member_keys(Capability::AdmissionSign);
        let never = |_: &[u8; 16], _: u64| false;
        let verified = |out: &Path| {
            // the key binding a peer checks: the issued leaf's SPKI (chain.pem's first certificate)
            let leaf = CertificateDer::pem_file_iter(out.join("chain.pem"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap();
            let ctx = VerifyContext {
                trust_domain: bundle.trust_domain(),
                cluster_id: bundle.cluster_id(),
                audience: nv_stx_identity::service_identity::SERVICE_AUDIENCE,
                expected_kind: DecisionKind::Service,
                now_ms: 1_800_000_000_001,
                member_keys: &keys,
                require_production: true,
                is_revoked: &never,
                presented_spki_sha256: leaf_spki_sha256(leaf.as_ref()),
            };
            let d = verify_decision(&fs::read(out.join("admission.cbor")).unwrap(), &ctx)
                .unwrap()
                .decision;
            (leaf.as_ref().to_vec(), d)
        };
        let instance_of = |out: &Path| verified(out).1.service.unwrap().instance_id;
        // S6.29 H2 (SEAM-13 §3.12): the leaf names its decision exactly as both tls.service peers check it (lb and
        // storage `mtls_names_decision`, through these same two functions): SAN URI 1 the decision's node and the
        // role, SAN URI 2 the decision's admission. A leaf without SAN URI 2 is the lb handshake's DENY
        // (`session::product_tests`, `Leaf::NoAdmissionUri`: refused in the TLS handshake, check 3a)
        let names_its_decision = |out: &Path, role: ServiceRole| {
            let (leaf, d) = verified(out);
            let uri = names::svc_uri_of(&leaf).unwrap();
            assert_eq!(
                (*uri.node().as_bytes(), uri.role()),
                (d.common.node_id, role)
            );
            assert_eq!(
                *names::admission_uri_of(&leaf).unwrap().as_bytes(),
                d.common.admission_id
            );
        };
        // ALLOW: the verified decision names exactly the given instance
        let text = inst.to_text();
        let (a, out, _) = args("storage", "st", Some(&text));
        issue(&a).unwrap();
        assert_eq!(instance_of(&out), Some(*inst.as_bytes()));
        names_its_decision(&out, ServiceRole::Storage);
        // ALLOW (H2): the lb's leaf names its decision's admission too (storage checks it)
        let (a, out, _) = args("lb", "lb-ok", None);
        issue(&a).unwrap();
        names_its_decision(&out, ServiceRole::Lb);
        // PRESERVE: no flag, no key 39
        let (a, out, _) = args("storage", "st-none", None);
        issue(&a).unwrap();
        assert_eq!(instance_of(&out), None);
        // DENY: lb, non-canonical, all zero; each refused before anything is written
        let zero = format!("is_{}", "0".repeat(26));
        for (role, tag, i) in [
            ("lb", "lb", text.as_str()),
            ("storage", "bad", "is_not-an-id"),
            ("storage", "hex", "5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"),
            ("storage", "zero", zero.as_str()),
        ] {
            let (a, out, keys) = args(role, tag, Some(i));
            let e = issue(&a).unwrap_err();
            assert!(e.starts_with("--instance"), "{tag}: {e}");
            assert!(!out.exists() && !keys.exists(), "{tag}: nothing written");
        }
        let _ = fs::remove_dir_all(&dir);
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
            // the name nv-stx-storage loads (its acceptor's KEY_NAME), the tool's default for storage
            key_name: "storage-service".to_owned(),
            admission_result: dir.join("out-storage/admission.cbor"),
            min_bundle_generation: 1,
        };
        load(&src, ServiceRole::Storage, 1_800_000_000_000).unwrap();
        assert!(load(&src, ServiceRole::Lb, 1_800_000_000_000).is_err());
        // DENY: the store holds no `service` key for storage, so the old shared default would not load
        let old = ServiceIdentitySource {
            key_name: "service".to_owned(),
            ..src.clone()
        };
        assert!(load(&old, ServiceRole::Storage, 1_800_000_000_000).is_err());
        // ALLOW: lb's default stays `service`, the name nv-stx-lb loads
        let lb = ServiceIdentitySource {
            trust_bundle: dir.join("out-lb/trust-bundle.cbor"),
            service_cert_chain: dir.join("out-lb/chain.pem"),
            key_store: dir.join("keys-lb"),
            key_name: "service".to_owned(),
            admission_result: dir.join("out-lb/admission.cbor"),
            ..src
        };
        load(&lb, ServiceRole::Lb, 1_800_000_000_000).unwrap();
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
        assert!(ring(&ring_args("1", "ring-svc.cose", "storage-service")).is_err());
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
        assert!(install("ring-2.cose", "storage-service").is_err());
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
            key_name: "service".to_owned(),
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

    // The frontend plane (card row 53s58): HAProxy's readiness client certificate.

    const FE_NOW: &str = "1800000000000";
    const FE_NOW_MS: u64 = 1_800_000_000_000;

    fn ig(b: u8) -> String {
        IngressGroupId::from_bytes([b; 16]).unwrap().to_text()
    }

    /// A fresh directory with `init`'s PKI for trust domain `td` in `pki/`.
    fn fe_pki(tag: &str, td: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("nvstx-provision-fe-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        init(&s(&[
            "--pki",
            dir.join("pki").to_str().unwrap(),
            "--trust-domain",
            td,
            "--cluster-id",
            "5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c",
            "--now-ms",
            FE_NOW,
        ]))
        .unwrap();
        dir
    }

    /// `issue --plane frontend` for `group` into `<dir>/fe`.
    fn fe_args(dir: &Path, group: &str) -> Vec<(String, String)> {
        s(&[
            "--plane",
            "frontend",
            "--pki",
            dir.join("pki").to_str().unwrap(),
            "--group",
            group,
            "--node",
            &NodeId::from_bytes([0x3A; 16]).unwrap().to_text(),
            "--frontend-dir",
            dir.join("fe").to_str().unwrap(),
            "--now-ms",
            FE_NOW,
        ])
    }

    fn fe_bundle(dir: &Path) -> nv_stx_identity::trust::VerifiedTrustBundle {
        let pin = cert_spki_sha256(&fs::read(dir.join("pki/root.der")).unwrap()).unwrap();
        verify_trust_bundle(&fs::read(dir.join("pki/trust-bundle.cbor")).unwrap(), &pin).unwrap()
    }

    fn fe_anchors(
        b: &nv_stx_identity::trust::VerifiedTrustBundle,
        p: Plane,
    ) -> Vec<CertificateDer<'static>> {
        b.plane_anchor_certs(p)
            .into_iter()
            .map(CertificateDer::from)
            .collect()
    }

    fn fe_at() -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_millis(FE_NOW_MS))
    }

    fn pem_file_certs(p: &Path) -> Vec<CertificateDer<'static>> {
        nv_stx_identity::cert::pem_certificates(&fs::read(p).unwrap()).unwrap()
    }

    /// An lb svc identity issued from the PKI in `dir` (its `chain.pem` leaf is what `lb.readiness` serves).
    fn fe_lb_leaf(dir: &Path) -> Vec<CertificateDer<'static>> {
        issue(&s(&[
            "--pki",
            dir.join("pki").to_str().unwrap(),
            "--role",
            "lb",
            "--node",
            &NodeId::from_bytes([0x3B; 16]).unwrap().to_text(),
            "--key-store",
            dir.join("keys-lb").to_str().unwrap(),
            "--out",
            dir.join("id-lb").to_str().unwrap(),
            "--now-ms",
            FE_NOW,
        ]))
        .unwrap();
        pem_file_certs(&dir.join("id-lb/chain.pem"))
    }

    /// `lb.readiness`'s client rule for an lb whose ingress group is `group`. The lb's own `readiness::verify::judge` is
    /// crate-private to nv-stx-lb, so this repeats its steps on the same library calls (`VerifiedLeaf::verify`,
    /// clientAuth, the bundle's `frontend` plane; the dev rule; role frontend) and adds the qualifier match that
    /// `judge` still owes (its `TODO(S5.8 reconciler)`).
    fn readiness_rule(
        chain: &[CertificateDer<'_>],
        anchors: &[CertificateDer<'_>],
        own_dev: bool,
        group: &str,
    ) -> Result<(), String> {
        let leaf = VerifiedLeaf::verify(chain, anchors, fe_at(), LeafUsage::ClientAuth)
            .map_err(|c| format!("chain: {c}"))?;
        let uri = leaf.uri();
        if uri.is_dev() && !own_dev {
            return Err("dev leaf at a production lb".into());
        }
        if uri.role() != ServiceRole::Frontend {
            return Err("role".into());
        }
        if uri.qualifier() != Some(group) {
            return Err("another ingress group".into());
        }
        Ok(())
    }

    /// ALLOW: a dev `init` puts its own frontend CA in the bundle's `frontend` plane (not the svc or meta CA); `issue
    /// --plane frontend` writes `<group>/readiness-client.pem` (0600, directory 0700) whose leaf passes the readiness
    /// rule for its group, and `trust/service-ca.pem` (0644) holding exactly the svc plane, against which the lb's svc
    /// leaf (what `lb.readiness` serves) verifies for serverAuth. PRESERVE INV-ID-17: a production lb refuses it.
    #[test]
    fn frontend_allow_issued_leaf_passes_the_readiness_rule_for_its_group() {
        let dir = fe_pki("allow", "dev-bed1");
        let bundle = fe_bundle(&dir);
        let fe_der = fs::read(dir.join("pki/frontend-ca.der")).unwrap();
        assert_eq!(bundle.plane(Plane::Frontend), std::slice::from_ref(&fe_der));
        assert!(!bundle.plane(Plane::Svc).contains(&fe_der));
        assert!(!bundle.plane(Plane::Meta).contains(&fe_der));
        assert_eq!(mode(&dir.join("pki/frontend-ca.p8")), 0o600);
        let g = ig(0x21);
        issue_plane(&fe_args(&dir, &g)).unwrap();
        let client = dir.join(format!("fe/{g}/readiness-client.pem"));
        assert_eq!(mode(&client), 0o600, "the key file is 0600");
        assert_eq!(mode(&dir.join(format!("fe/{g}"))), 0o700);
        let ca = dir.join("fe/trust/service-ca.pem");
        assert_eq!(mode(&ca), 0o644);
        // one file: leaf, frontend CA, key
        let text = fs::read_to_string(&client).unwrap();
        assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 2);
        assert_eq!(text.matches("PRIVATE KEY-----").count(), 2);
        let chain = pem_file_certs(&client);
        assert_eq!(chain[1].as_ref(), fe_der.as_slice());
        let fe = fe_anchors(&bundle, Plane::Frontend);
        readiness_rule(&chain, &fe, true, &g).unwrap();
        readiness_rule(&chain[..1], &fe, true, &g).unwrap();
        assert!(readiness_rule(&chain, &fe, false, &g).is_err());
        // service-ca.pem is the root, then the svc plane (the chain tests are the service_ca ones below)
        let mut want = vec![CertificateDer::from(
            fs::read(dir.join("pki/root.der")).unwrap(),
        )];
        want.extend(fe_anchors(&bundle, Plane::Svc));
        assert_eq!(pem_file_certs(&ca), want);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Whether `der` is self-signed: issuer equals subject and its signature verifies with its own key (an oracle on
    /// x509-parser and aws-lc-rs, not on webpki).
    fn self_signed(der: &[u8]) -> bool {
        use aws_lc_rs::signature::{
            ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, UnparsedPublicKey,
        };
        let (_, c) = x509_parser::parse_x509_certificate(der).unwrap();
        if c.issuer().as_raw() != c.subject().as_raw() {
            return false;
        }
        let key: &[u8] = &c.public_key().subject_public_key.data;
        let tbs: &[u8] = c.tbs_certificate.as_ref();
        let sig: &[u8] = &c.signature_value.data;
        [&ECDSA_P384_SHA384_ASN1, &ECDSA_P256_SHA256_ASN1]
            .into_iter()
            .any(|alg| UnparsedPublicKey::new(alg, key).verify(tbs, sig).is_ok())
    }

    /// service-ca.pem's certificates split as OpenSSL's store uses them: (self-signed anchors, the others).
    fn split_ca_file(p: &Path) -> (Vec<CertificateDer<'static>>, Vec<CertificateDer<'static>>) {
        pem_file_certs(p)
            .into_iter()
            .partition(|c| self_signed(c.as_ref()))
    }

    /// A fresh P-256 public point (the key is dropped: these leaves are only presented, never used).
    fn fresh_point() -> Vec<u8> {
        let p8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p8.as_ref())
            .unwrap()
            .public_key()
            .as_ref()
            .to_vec()
    }

    /// The `frontend/q/<group>` URI of the PKI in `dir` (the one `issue --plane frontend` writes).
    fn fe_uri(dir: &Path, group: &str) -> String {
        let b = fe_bundle(dir);
        frontend_uri(
            b.trust_domain(),
            ClusterId::from_bytes(b.cluster_id()).unwrap(),
            NodeId::from_bytes([0x3A; 16]).unwrap(),
            &IngressGroupId::parse_text(group).unwrap(),
        )
        .unwrap()
        .to_string()
    }

    fn fe_validity() -> (u64, u64) {
        let now = FE_NOW_MS / 1000;
        (now - SKEW_S, now + 86_400)
    }

    /// The service-ca.pem anchor (H1, SEAM-13 owner condition (4)): exactly one self-signed certificate, the bundle's
    /// root; the others are the svc plane; the frontend CA (self-signed too, outside the root) is never in the file.
    #[test]
    fn frontend_service_ca_has_one_self_signed_anchor_the_root_and_never_the_frontend_ca() {
        let dir = fe_pki("ca-anchor", "dev-bed1");
        issue_plane(&fe_args(&dir, &ig(0x21))).unwrap();
        let bundle = fe_bundle(&dir);
        let root = fs::read(dir.join("pki/root.der")).unwrap();
        assert_eq!(&cert_spki_sha256(&root).unwrap(), bundle.root_pin());
        let file = dir.join("fe/trust/service-ca.pem");
        let (anchors, others) = split_ca_file(&file);
        assert_eq!(anchors, vec![CertificateDer::from(root)]);
        assert_eq!(others, fe_anchors(&bundle, Plane::Svc));
        // the oracle sees a non-self-signed CA as such, and the frontend CA as self-signed
        assert!(others.iter().all(|c| !self_signed(c.as_ref())));
        let fe_der = fs::read(dir.join("pki/frontend-ca.der")).unwrap();
        assert!(self_signed(&fe_der));
        assert!(
            pem_file_certs(&file)
                .iter()
                .all(|c| c.as_ref() != fe_der.as_slice())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The lb's svc leaf (what lb.readiness serves, alone) chains leaf → svc CA → root with only service-ca.pem's
    /// certificates as the store: its self-signed certificate the one anchor, the rest intermediates. DENY: without the
    /// file's intermediates it does not chain (the root alone is not its issuer); a serverAuth leaf of the frontend CA,
    /// presented with that CA, chains to the file's anchors for neither usage.
    #[test]
    fn frontend_service_ca_chains_the_lb_leaf_to_the_root_from_the_file_only() {
        let dir = fe_pki("ca-chain", "dev-bed1");
        issue_plane(&fe_args(&dir, &ig(0x21))).unwrap();
        let (anchors, others) = split_ca_file(&dir.join("fe/trust/service-ca.pem"));
        let lb = fe_lb_leaf(&dir);
        assert_eq!(lb.len(), 1, "the lb serves its leaf alone");
        // the lb's leaf, the file's intermediates as the untrusted store, the file's self-signed root as the only anchor
        assert_eq!(
            path_to(&lb[0], &others, &anchors, webpki::KeyUsage::server_auth()),
            Ok(())
        );
        assert!(
            path_to(&lb[0], &[], &anchors, webpki::KeyUsage::server_auth()).is_err(),
            "the root alone is not the lb leaf's issuer"
        );
        let fe_der = fs::read(dir.join("pki/frontend-ca.der")).unwrap();
        let fe_ca =
            pki::load_frontend_ca(&fs::read(dir.join("pki/frontend-ca.p8")).unwrap(), &fe_der)
                .unwrap();
        let (nb, na) = fe_validity();
        let rogue = fe_ca
            .issue_leaf(
                &fresh_point(),
                "lb.rogue",
                Some(&fe_uri(&dir, &ig(0x21))),
                nb,
                na,
            )
            .unwrap();
        let mut store = vec![CertificateDer::from(fe_der)];
        store.extend(others.iter().cloned());
        let rogue = CertificateDer::from(rogue);
        for usage in [
            webpki::KeyUsage::server_auth(),
            webpki::KeyUsage::client_auth(),
        ] {
            assert!(
                path_to(&rogue, &store, &anchors, usage).is_err(),
                "a frontend-CA leaf as the lb"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// An RFC 5280 path from `leaf` through `intermediates` to one of `anchors` (webpki, the svc/meta algorithms,
    /// `usage` checked on the leaf and on an intermediate only when it carries an EKU, as OpenSSL does). Not
    /// `VerifiedLeaf::verify`: its EKU is required on every intermediate too, and the plane CAs carry none, so it never
    /// builds a path through the svc CA (it serves the planes' own anchors, where there is no intermediate).
    fn path_to(
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        anchors: &[CertificateDer<'_>],
        usage: webpki::KeyUsage,
    ) -> Result<(), webpki::Error> {
        let ta: Vec<_> = anchors
            .iter()
            .map(|a| webpki::anchor_from_trusted_cert(a).unwrap())
            .collect();
        webpki::EndEntityCert::try_from(leaf)?
            .verify_for_usage(
                &[
                    webpki::aws_lc_rs::ECDSA_P256_SHA256,
                    webpki::aws_lc_rs::ECDSA_P384_SHA384,
                ],
                &ta,
                intermediates,
                fe_at(),
                usage,
                None,
                None,
            )
            .map(|_| ())
    }

    /// `openssl verify` at the certificates' time, as HAProxy's OpenSSL check sees them; (status ok, output).
    fn openssl_verify(
        purpose: &str,
        ca_file: &Path,
        untrusted: Option<&Path>,
        leaf: &Path,
    ) -> (bool, String) {
        let mut cmd = std::process::Command::new("openssl");
        cmd.args([
            "verify",
            "-purpose",
            purpose,
            "-attime",
            &(FE_NOW_MS / 1000).to_string(),
        ])
        .arg("-CAfile")
        .arg(ca_file);
        if let Some(u) = untrusted {
            cmd.arg("-untrusted").arg(u);
        }
        let out = match cmd.arg(leaf).output() {
            Ok(o) => o,
            Err(e) => panic!(
                "openssl is not runnable in this test environment ({e}): this test needs the OpenSSL CLI as the \
                 independent oracle for HAProxy's `ca-file … verify required` check; install it, never skip"
            ),
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    /// The H1 oracle: OpenSSL (HAProxy's verifier) accepts the lb's svc leaf against service-ca.pem. DENY: a leaf of a
    /// fresh root whose CA has the svc CA's very name (with that CA as untrusted); the lb leaf against the svc CA alone
    /// (the old file, "unable to get issuer certificate"); a frontend-CA serverAuth leaf with the frontend CA.
    #[test]
    fn frontend_service_ca_openssl_verifies_the_lb_leaf_and_refuses_others() {
        let dir = fe_pki("ca-openssl", "dev-bed1");
        issue_plane(&fe_args(&dir, &ig(0x21))).unwrap();
        let ca_file = dir.join("fe/trust/service-ca.pem");
        fe_lb_leaf(&dir);
        let lb_pem = dir.join("id-lb/chain.pem");
        let (ok, out) = openssl_verify("sslserver", &ca_file, None, &lb_pem);
        assert!(ok && out.contains(": OK"), "{out}");
        let write = |name: &str, ders: &[&[u8]]| {
            let p = dir.join(name);
            let pem: String = ders.iter().map(|d| pki::cert_pem(d)).collect();
            fs::write(&p, pem).unwrap();
            p
        };
        let (nb, na) = fe_validity();
        // another root, its CA named exactly as the svc CA
        let other_root = pki::new_root(nb, nb + 10 * 86_400).unwrap();
        let other_ca = other_root
            .issue_ca(pki::SVC_CA_CN, nb, nb + 10 * 86_400)
            .unwrap();
        let b = fe_bundle(&dir);
        let lb_uri = format!(
            "nvstx://{}/{}/node/{}/role/lb",
            b.trust_domain(),
            ClusterId::from_bytes(b.cluster_id()).unwrap().to_text(),
            NodeId::from_bytes([0x3B; 16]).unwrap().to_text()
        );
        let other_leaf = other_ca
            .issue_leaf(&fresh_point(), "lb.other", Some(&lb_uri), nb, na)
            .unwrap();
        let other_leaf_pem = write("other-leaf.pem", &[other_leaf.as_slice()]);
        let other_ca_pem = write("other-ca.pem", &[other_ca.cert_der()]);
        // the oracle accepts the other leaf under its own root (so the DENY below is about the anchor)
        let other_root_pem = write("other-root.pem", &[other_root.cert_der()]);
        let (ok, out) = openssl_verify(
            "sslserver",
            &other_root_pem,
            Some(&other_ca_pem),
            &other_leaf_pem,
        );
        assert!(ok, "{out}");
        let (ok, out) = openssl_verify("sslserver", &ca_file, Some(&other_ca_pem), &other_leaf_pem);
        assert!(!ok, "a leaf of another root passed: {out}");
        // H1 regression: the svc CA alone is not an OpenSSL anchor
        let svc_only = write(
            "svc-only.pem",
            &[fs::read(dir.join("pki/svc-ca.der")).unwrap().as_slice()],
        );
        let (ok, out) = openssl_verify("sslserver", &svc_only, None, &lb_pem);
        assert!(
            !ok && out.contains("unable to get issuer certificate"),
            "{out}"
        );
        // a frontend-CA serverAuth leaf presented with the frontend CA
        let fe_der = fs::read(dir.join("pki/frontend-ca.der")).unwrap();
        let fe_ca =
            pki::load_frontend_ca(&fs::read(dir.join("pki/frontend-ca.p8")).unwrap(), &fe_der)
                .unwrap();
        let rogue = fe_ca
            .issue_leaf(&fresh_point(), "lb.rogue", Some(&lb_uri), nb, na)
            .unwrap();
        let rogue_pem = write("rogue.pem", &[rogue.as_slice()]);
        let fe_pem = write("fe-ca.pem", &[fe_der.as_slice()]);
        let (ok, out) = openssl_verify("sslserver", &ca_file, Some(&fe_pem), &rogue_pem);
        assert!(!ok, "a frontend-CA leaf passed as the lb: {out}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// SEAM-13 owner condition (3): the lb readiness client rule refuses a client leaf of every plane other than
    /// frontend, even one carrying this group's `frontend/q/<group>` URI: a svc-CA leaf, a meta-CA leaf and a leaf the
    /// cluster root signs itself, each presented with its chain; and the lb's own svc leaf.
    #[test]
    fn frontend_readiness_rule_refuses_svc_meta_and_root_signed_client_leaves() {
        let dir = fe_pki("other-planes", "dev-bed1");
        let g = ig(0x21);
        issue_plane(&fe_args(&dir, &g)).unwrap();
        let fe = fe_anchors(&fe_bundle(&dir), Plane::Frontend);
        let uri = fe_uri(&dir, &g);
        let (nb, na) = fe_validity();
        let rd = |n: &str| fs::read(dir.join("pki").join(n)).unwrap();
        let root = pki::load_root(&rd("root.p8"), &rd("root.der")).unwrap();
        let svc = pki::load_svc_ca(&rd("svc-ca.p8"), &rd("svc-ca.der")).unwrap();
        let meta = pki::load_meta_ca(&rd("meta-ca.p8"), &rd("meta-ca.der")).unwrap();
        let cases = [
            (
                "svc",
                svc.issue_leaf(&fresh_point(), "svc", Some(&uri), nb, na)
                    .unwrap(),
                Some(rd("svc-ca.der")),
            ),
            (
                "meta",
                meta.issue_leaf(&fresh_point(), "meta", Some(&uri), nb, na)
                    .unwrap(),
                Some(rd("meta-ca.der")),
            ),
            (
                "root",
                root.issue_leaf(&fresh_point(), "root", Some(&uri), nb, na)
                    .unwrap(),
                None,
            ),
        ];
        for (name, leaf, inter) in cases {
            let mut chain = vec![CertificateDer::from(leaf)];
            chain.extend(inter.into_iter().map(CertificateDer::from));
            chain.push(CertificateDer::from(rd("root.der")));
            let e = readiness_rule(&chain, &fe, true, &g).unwrap_err();
            assert!(e.starts_with("chain: "), "{name}: {e}");
        }
        let lb = fe_lb_leaf(&dir);
        assert!(
            readiness_rule(&lb, &fe, true, &g)
                .unwrap_err()
                .starts_with("chain: ")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY: a leaf issued for one ingress group fails the readiness rule of an lb in another group.
    #[test]
    fn frontend_deny_wrong_group_refused() {
        let dir = fe_pki("group", "dev-bed1");
        let (a, b) = (ig(0x21), ig(0x22));
        issue_plane(&fe_args(&dir, &a)).unwrap();
        let chain = pem_file_certs(&dir.join(format!("fe/{a}/readiness-client.pem")));
        let fe = fe_anchors(&fe_bundle(&dir), Plane::Frontend);
        readiness_rule(&chain, &fe, true, &a).unwrap();
        assert_eq!(
            readiness_rule(&chain, &fe, true, &b),
            Err("another ingress group".into())
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY (INV-ID-48, planes never cross): the frontend leaf does not verify against the svc anchor, the lb's svc
    /// leaf does not verify against the frontend anchor, and the frontend leaf is never a server leaf.
    #[test]
    fn frontend_deny_cross_plane_both_ways() {
        let dir = fe_pki("planes", "dev-bed1");
        let g = ig(0x21);
        issue_plane(&fe_args(&dir, &g)).unwrap();
        let bundle = fe_bundle(&dir);
        let (svc, fe) = (
            fe_anchors(&bundle, Plane::Svc),
            fe_anchors(&bundle, Plane::Frontend),
        );
        let front = pem_file_certs(&dir.join(format!("fe/{g}/readiness-client.pem")));
        for usage in [LeafUsage::ClientAuth, LeafUsage::ServerAuth] {
            assert_eq!(
                VerifiedLeaf::verify(&front, &svc, fe_at(), usage),
                Err(IdCode::CertChainInvalid),
                "frontend leaf on the svc plane"
            );
        }
        let lb = fe_lb_leaf(&dir);
        VerifiedLeaf::verify(&lb, &svc, fe_at(), LeafUsage::ClientAuth).unwrap();
        assert_eq!(
            VerifiedLeaf::verify(&lb, &fe, fe_at(), LeafUsage::ClientAuth),
            Err(IdCode::CertChainInvalid),
            "svc leaf on the frontend plane"
        );
        assert!(readiness_rule(&lb, &fe, true, &g).is_err());
        // clientAuth only (frontend-client-v1)
        assert_eq!(
            VerifiedLeaf::verify(&front, &fe, fe_at(), LeafUsage::ServerAuth),
            Err(IdCode::CertChainInvalid)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY (§3.15a, INV-ID-56): a `prod` init makes no frontend CA or plane, and `issue --plane frontend` refuses a
    /// `prod` bundle even when frontend CA files are present, writing nothing.
    #[test]
    fn frontend_deny_non_dev_trust_domain() {
        let dev = fe_pki("dev-src", "dev-bed1");
        let dir = fe_pki("prod", "prod");
        assert!(!dir.join("pki/frontend-ca.p8").exists());
        assert!(!dir.join("pki/frontend-ca.der").exists());
        assert!(fe_bundle(&dir).plane(Plane::Frontend).is_empty());
        for f in ["frontend-ca.p8", "frontend-ca.der"] {
            fs::copy(dev.join("pki").join(f), dir.join("pki").join(f)).unwrap();
        }
        let e = issue_plane(&fe_args(&dir, &ig(0x21))).unwrap_err();
        assert!(e.contains("is not dev-<id>"), "{e}");
        assert!(!dir.join("fe").exists());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dev);
    }

    /// DENY (condition (d)): a second issue for the same group refuses without `--force` and leaves the file as it was;
    /// a service-ca.pem with other content refuses a new group without `--force`, before its key is written. ALLOW:
    /// `--force` replaces the client file (a new leaf, still 0600, still passing the readiness rule).
    #[test]
    fn frontend_deny_overwrite_without_force() {
        let dir = fe_pki("force", "dev-bed1");
        let g = ig(0x21);
        let client = dir.join(format!("fe/{g}/readiness-client.pem"));
        issue_plane(&fe_args(&dir, &g)).unwrap();
        let first = fs::read(&client).unwrap();
        let e = issue_plane(&fe_args(&dir, &g)).unwrap_err();
        assert!(e.contains("--force"), "{e}");
        assert_eq!(fs::read(&client).unwrap(), first);
        let mut forced = fe_args(&dir, &g);
        forced.push(("--force".to_owned(), String::new()));
        issue_plane(&forced).unwrap();
        let second = fs::read(&client).unwrap();
        assert_ne!(second, first);
        assert_eq!(mode(&client), 0o600);
        let fe = fe_anchors(&fe_bundle(&dir), Plane::Frontend);
        readiness_rule(&pem_file_certs(&client), &fe, true, &g).unwrap();
        // the shared CA file: other content refuses a new group without --force
        let ca = dir.join("fe/trust/service-ca.pem");
        let mut f = fs::OpenOptions::new().append(true).open(&ca).unwrap();
        std::io::Write::write_all(&mut f, b"\n").unwrap();
        let h = ig(0x22);
        let e = issue_plane(&fe_args(&dir, &h)).unwrap_err();
        assert!(e.contains("--force"), "{e}");
        assert!(!dir.join(format!("fe/{h}/readiness-client.pem")).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY (condition (c)): a group that is not a SEAM-02 `IngressGroupId` is refused before anything is written.
    #[test]
    fn frontend_deny_bad_group_id() {
        let dir = fe_pki("badgroup", "dev-bed1");
        let node = NodeId::from_bytes([0x21; 16]).unwrap().to_text();
        let upper = ig(0x21).to_uppercase();
        for bad in ["", "ig_", "ig_../../etc", "ig_test", &node, &upper] {
            let e = issue_plane(&fe_args(&dir, bad)).unwrap_err();
            assert!(e.starts_with("--group"), "{bad}: {e}");
        }
        assert!(!dir.join("fe").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
