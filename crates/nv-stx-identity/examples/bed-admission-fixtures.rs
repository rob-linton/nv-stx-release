//! `bed-admission-fixtures`: writes a bed's SEAM-13 §3.15a admission files (test tooling; an `example`, never packaged).
//!
//! The D36 loopback bed (`nvstx-local-start`) has a scratch PKI but no verifier. This tool plays one fixture verifier
//! member: it keeps (or creates) the member's P-256 key, writes the `admission_signers` file naming that member, and for
//! each service certificate writes a kind-2 development `ServiceAdmissionDecision` bound to that certificate's SPKI,
//! signed by the member. Every decision is verified with `verify_decision` against the written signers file before it
//! is written, so the tool never emits a file the lb would refuse at load.
//!
//! ```text
//! cargo run -p nv-stx-identity --features bed-files --example bed-admission-fixtures -- \
//!   --trust-domain dev-bed --cluster-id <32 hex> --member-key <path, PKCS#8 DER, created 0600 if absent> \
//!   --signers-out <path> --decision lb:<lb cert, PEM or DER>:<out> --decision storage:<cert>:<out> \
//!   [--node lb=<nd_...>] [--node storage=<nd_...>] [--instance storage:<32 hex>] \
//!   --now-ms "$(date +%s%3N)" [--audience peers]... [--audience-for storage=kms]... [--ttl-s 86400]
//! ```
//!
//! The issue time is an argument: the tool reads no clock (SEAM-06), and the bed passes its own.
//!
//! `--audience` lists every decision's audiences (`peers` when none is given). `--audience-for <role>=<a>` adds `a` to
//! that role's decisions only, so a bed that runs the colocated KMS gives storage's decision `kms` beside `peers`
//! (WP-M0-20 task 4c) while the lb's keeps `peers` alone.
//!
//! `--node` sets a decision's `node_id` to the bed's seeded node. Storage takes the lb peer's node, and its own, from the
//! verified decision and matches it against the bed's `assignments[]` and `holders[]`, so a random node there is
//! refused as not assigned. A role with no `--node` gets a random node; a value that is not a SEAM-02 `NodeId` is a
//! usage error.
//!
//! `--instance <role>:<32 hex>` (S5.6-3a slice 1c) sets that role's decision key 39 `instance_id`, the SEAM-11
//! `InstanceId` the bed configured for it, as a real verifier would from the Instance record: the lb refuses a
//! `tcp://` storage peer whose decision lacks it or whose HELLO_ACK asserts another instance. A role without one gets
//! no key 39; a value that is not 32 hex digits, or is all zero, is a usage error.
//!
//! Output files are created 0600 and never overwrite an existing path. Exit 0 on success, 2 on a usage error, 1 on any
//! other failure (the message names the file, never key bytes).
#![allow(
    clippy::print_stderr,
    reason = "a command-line test tool reports to stderr"
)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::ExitCode;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::{NamespaceScope, Separation, ServiceScope, ServiceTerms};
use nv_stx_identity::decision::signers::{AdmissionSigners, encode_admission_signers};
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionKind, DecisionMode, VerifyContext, sign_decision,
    verify_decision,
};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use zeroize::Zeroizing;

struct Args {
    trust_domain: String,
    cluster_id: [u8; 16],
    member_key: String,
    signers_out: String,
    decisions: Vec<(u64, String, String)>,
    /// `--node <role>=<nd_…>`: the `node_id` of that role's decision. A role without one gets a random node, as before.
    /// The bed seeds its assignments and holders by node, and storage takes the lb peer's node (and its own) from the
    /// verified decision, so a bed passes the seeded nodes here.
    nodes: Vec<(u64, [u8; 16])>,
    /// `--instance <role>:<32 hex>` (slice 1c): that role's decision key 39. A role without one carries no key 39.
    instances: Vec<(u64, [u8; 16])>,
    audience: Vec<String>,
    /// `--audience-for <role>=<a>`: audiences added to that role's decisions only.
    role_audience: Vec<(u64, String)>,
    ttl_s: u64,
    now_ms: u64,
}

impl Args {
    /// The audiences of `role`'s decisions: every `--audience`, then that role's `--audience-for`, each once.
    fn audience_of(&self, role: u64) -> Vec<String> {
        let mut out = self.audience.clone();
        for (r, a) in &self.role_audience {
            if *r == role && !out.contains(a) {
                out.push(a.clone());
            }
        }
        out
    }
}

fn usage(msg: &str) -> ExitCode {
    eprintln!("bed-admission-fixtures: {msg}");
    eprintln!(
        "usage: --trust-domain dev-<id> --cluster-id <32 hex> --member-key <path> --signers-out <path> \
         --decision <lb|storage>:<cert>:<out> [--decision ...] [--node <lb|storage>=<nd_...>]... \
         [--instance <lb|storage>:<32 hex>]... --now-ms <unix ms> [--audience <a>]... [--audience-for <lb|storage>=<a>]... [--ttl-s <n>]"
    );
    ExitCode::from(2)
}

fn role_code(role: &str) -> Option<u64> {
    match role {
        "lb" => Some(2),
        "storage" => Some(3),
        _ => None,
    }
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `--node <lb|storage>=<nd_…>`: the role and the SEAM-02 `NodeId` text. A value that does not parse is refused, so a
/// typo never falls back to a random node.
fn node_arg(v: &str) -> Result<(u64, [u8; 16]), String> {
    let (role, id) = v.split_once('=').ok_or("--node: <lb|storage>=<nd_...>")?;
    let role = role_code(role).ok_or("--node: role must be lb or storage")?;
    let id = nv_stx_types::id::NodeId::parse_text(id)
        .map_err(|e| format!("--node {v}: not a NodeId ({e})"))?;
    Ok((role, *id.as_bytes()))
}

/// `--instance <lb|storage>:<32 hex>`: the role and its 16-byte `InstanceId`. A value that does not parse, or is all
/// zero (never an `InstanceId`, SEAM-02 INV-DM-24), is refused, so a typo never yields a decision without the binding.
fn instance_arg(v: &str) -> Result<(u64, [u8; 16]), String> {
    let (role, id) = v
        .split_once(':')
        .ok_or("--instance: <lb|storage>:<32 hex>")?;
    let role = role_code(role).ok_or("--instance: role must be lb or storage")?;
    let id = hex16(id).ok_or(format!("--instance {v}: 32 hex digits"))?;
    if id == [0u8; 16] {
        return Err(format!("--instance {v}: all zero"));
    }
    Ok((role, id))
}

fn parse_from(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut it = args.into_iter();
    let (mut td, mut cluster, mut key, mut signers) = (None, None, None, None);
    let mut decisions = Vec::new();
    let mut nodes: Vec<(u64, [u8; 16])> = Vec::new();
    let mut instances: Vec<(u64, [u8; 16])> = Vec::new();
    let mut audience = Vec::new();
    let mut role_audience = Vec::new();
    let mut ttl_s = 86_400;
    let mut now_ms = None;
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--trust-domain" => td = Some(val()?),
            "--cluster-id" => cluster = Some(hex16(&val()?).ok_or("--cluster-id: 32 hex digits")?),
            "--member-key" => key = Some(val()?),
            "--signers-out" => signers = Some(val()?),
            "--audience" => audience.push(val()?),
            "--audience-for" => {
                let v = val()?;
                let (role, a) = v
                    .split_once('=')
                    .ok_or("--audience-for: <lb|storage>=<audience>")?;
                let role = role_code(role).ok_or("--audience-for: role must be lb or storage")?;
                if a.is_empty() {
                    return Err("--audience-for: an empty audience".into());
                }
                role_audience.push((role, a.to_owned()));
            }
            "--ttl-s" => ttl_s = val()?.parse().map_err(|_| "--ttl-s: an integer")?,
            "--now-ms" => now_ms = Some(val()?.parse().map_err(|_| "--now-ms: an integer")?),
            "--decision" => {
                let v = val()?;
                let mut p = v.splitn(3, ':');
                let role = p
                    .next()
                    .and_then(role_code)
                    .ok_or("--decision: role must be lb or storage")?;
                let (Some(cert), Some(out)) = (p.next(), p.next()) else {
                    return Err("--decision: <role>:<cert>:<out>".into());
                };
                decisions.push((role, cert.to_owned(), out.to_owned()));
            }
            "--node" => {
                let (role, id) = node_arg(&val()?)?;
                if nodes.iter().any(|(r, _)| *r == role) {
                    return Err("--node: one per role".into());
                }
                nodes.push((role, id));
            }
            "--instance" => {
                let (role, id) = instance_arg(&val()?)?;
                if instances.iter().any(|(r, _)| *r == role) {
                    return Err("--instance: one per role".into());
                }
                instances.push((role, id));
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if audience.is_empty() {
        audience.push("peers".to_owned());
    }
    if decisions.is_empty() {
        return Err("at least one --decision".into());
    }
    if let Some((r, _)) = nodes
        .iter()
        .find(|(r, _)| !decisions.iter().any(|(d, _, _)| d == r))
    {
        let role = if *r == 2 { "lb" } else { "storage" };
        return Err(format!("--node {role}=...: no --decision {role}:..."));
    }
    if let Some((r, _)) = instances
        .iter()
        .find(|(r, _)| !decisions.iter().any(|(d, _, _)| d == r))
    {
        let role = if *r == 2 { "lb" } else { "storage" };
        return Err(format!("--instance {role}:...: no --decision {role}:..."));
    }
    Ok(Args {
        trust_domain: td.ok_or("--trust-domain is required")?,
        cluster_id: cluster.ok_or("--cluster-id is required")?,
        member_key: key.ok_or("--member-key is required")?,
        signers_out: signers.ok_or("--signers-out is required")?,
        decisions,
        nodes,
        instances,
        audience,
        role_audience,
        ttl_s,
        now_ms: now_ms.ok_or("--now-ms is required (the tool reads no clock)")?,
    })
}

/// Creates `path` 0600 with `bytes`; an existing path is an error (never overwritten).
fn write_new(path: &str, bytes: &[u8]) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{path}: {e}"))
}

fn random16(rng: &SystemRandom) -> Result<[u8; 16], String> {
    let mut b = [0u8; 16];
    rng.fill(&mut b).map_err(|_| "random".to_owned())?;
    b[0] |= 1; // never all zero (SEAM-02 INV-DM-24)
    Ok(b)
}

fn member_key(path: &str, rng: &SystemRandom) -> Result<EcdsaKeyPair, String> {
    let pkcs8 = match fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
                .map_err(|_| "member key generation failed".to_owned())?;
            let b = Zeroizing::new(doc.as_ref().to_vec());
            write_new(path, &b)?;
            b
        }
        Err(e) => return Err(format!("{path}: {e}")),
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
        .map_err(|_| format!("{path}: not a P-256 PKCS#8 key"))
}

fn leaf_der(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    if raw.starts_with(b"-----") {
        let c = CertificateDer::from_pem_slice(&raw)
            .map_err(|_| format!("{path}: no PEM certificate"))?;
        Ok(c.as_ref().to_vec())
    } else {
        Ok(raw)
    }
}

/// The decision's `admission_id`: the one the leaf's admission URI (SEAM-13 §3.12 SAN URI 2) names, so an mTLS peer's
/// leaf names the admission of its own decision (S5.6-3a, the loopback-TCP bed); a leaf with none gets a random one, as
/// before.
fn leaf_admission(der: &[u8], rng: &SystemRandom) -> Result<[u8; 16], String> {
    match nv_stx_identity::names::admission_uri_of(der) {
        Ok(id) => Ok(*id.as_bytes()),
        Err(_) => random16(rng),
    }
}

fn run(a: &Args) -> Result<(), String> {
    let rng = SystemRandom::new();
    let key = member_key(&a.member_key, &rng)?;
    let mut point = [0u8; 65];
    point.copy_from_slice(key.public_key().as_ref());
    let mut member_id = [0u8; 16];
    member_id.copy_from_slice(&digest(&SHA256, &point).as_ref()[..16]);
    member_id[0] |= 1;
    let signers = AdmissionSigners::new(&a.trust_domain, a.cluster_id, vec![(member_id, point)])
        .map_err(|e| format!("signers file: {e}"))?;
    let signers_bytes =
        encode_admission_signers(&signers).map_err(|e| format!("signers file: {e}"))?;
    let now = a.now_ms;
    let keys = signers.member_keys();
    let mut outputs = Vec::new();
    for (role, cert, out) in &a.decisions {
        let der = leaf_der(cert)?;
        let spki = leaf_spki_sha256(&der).ok_or(format!("{cert}: not a certificate"))?;
        let d = AdmissionDecision {
            common: DecisionCommon {
                admission_id: leaf_admission(&der, &rng)?,
                generation: 1,
                trust_domain: a.trust_domain.clone(),
                cluster_id: a.cluster_id,
                node_id: match a.nodes.iter().find(|(r, _)| r == role) {
                    Some((_, id)) => *id,
                    None => random16(&rng)?,
                },
                key_epoch: 1,
                hardware_class: "dev-bed".to_owned(),
                evidence_digest: [0; 32],
                challenge_id: random16(&rng)?,
                claims: Vec::new(),
                policy: (random16(&rng)?, 1),
                reference_set: (random16(&rng)?, 1),
                collateral_generation: 1,
                verifier: (member_id, "bed-fixture".to_owned()),
                issued_at_ms: now,
                not_after_ms: now.saturating_add(a.ttl_s.saturating_mul(1000)),
                audience: a.audience_of(*role),
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: (random16(&rng)?, 1),
                role: *role,
                qualifier: None,
                service_key_spki_sha256: spki,
                cert_serial: Vec::new(),
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: NamespaceScope::Pool,
                    scope_generation: 1,
                },
                config_generation: 1,
                development_epoch: 1,
                instance_id: a.instances.iter().find(|(r, _)| r == role).map(|(_, i)| *i),
            }),
        };
        let cose = sign_decision(&d, |tbs| {
            key.sign(&rng, tbs).ok().map(|s| s.as_ref().to_vec())
        })
        .map_err(|e| format!("{out}: {e}"))?;
        // the same check the lb runs at load (§3.15a), for every listed audience
        let never = |_: &[u8; 16], _: u64| false;
        for aud in &a.audience_of(*role) {
            let ctx = VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: aud,
                expected_kind: DecisionKind::Service,
                now_ms: now,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(spki),
            };
            verify_decision(&cose, &ctx).map_err(|e| format!("{out}: self-check refused: {e}"))?;
        }
        outputs.push((out.clone(), cose));
    }
    write_new(&a.signers_out, &signers_bytes)?;
    for (out, cose) in outputs {
        write_new(&out, &cose)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_from(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(m) => return usage(&m),
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) => {
            eprintln!("bed-admission-fixtures: {m}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nv_stx_identity::decision::signers::decode_admission_signers;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "bed-admission-fixtures-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn cert(dir: &std::path::Path, name: &str) -> (String, [u8; 32]) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let c = rcgen::CertificateParams::new(vec![format!("{name}.invalid")])
            .unwrap()
            .self_signed(&k)
            .unwrap();
        let p = dir.join(format!("{name}.der"));
        fs::write(&p, c.der().as_ref()).unwrap();
        (
            p.display().to_string(),
            leaf_spki_sha256(c.der().as_ref()).unwrap(),
        )
    }

    fn args(dir: &std::path::Path, td: &str, decisions: Vec<(u64, String, String)>) -> Args {
        Args {
            trust_domain: td.to_owned(),
            cluster_id: [0xC7; 16],
            member_key: dir.join("member.p8").display().to_string(),
            signers_out: dir.join("signers.cbor").display().to_string(),
            decisions,
            nodes: Vec::new(),
            instances: Vec::new(),
            audience: vec!["peers".to_owned()],
            role_audience: Vec::new(),
            ttl_s: 3600,
            now_ms: NOW,
        }
    }

    const NOW: u64 = 1_800_000_000_000;

    fn node_text(b: u8) -> String {
        nv_stx_types::id::NodeId::from_bytes([b; 16])
            .unwrap()
            .to_text()
    }

    fn argv(extra: &[&str]) -> Vec<String> {
        [
            "--trust-domain",
            "dev-bed",
            "--cluster-id",
            "c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7c7",
            "--member-key",
            "m.p8",
            "--signers-out",
            "s.cbor",
            "--now-ms",
            "1",
            "--decision",
            "lb:lb.der:lb.cose",
        ]
        .iter()
        .chain(extra)
        .map(|s| (*s).to_owned())
        .collect()
    }

    /// PRESERVE: `--node` sets the decision's `node_id` to the seeded node (what storage compares with the bed's
    /// assignments and holders); a role with no `--node` still gets a random node.
    #[test]
    fn node_flag_sets_the_decision_node() {
        let dir = scratch("node");
        let (lb, lb_spki) = cert(&dir, "lb");
        let (st, st_spki) = cert(&dir, "storage");
        let lb_out = dir.join("lb.cose").display().to_string();
        let st_out = dir.join("storage.cose").display().to_string();
        let mut a = args(
            &dir,
            "dev-bed",
            vec![(2, lb, lb_out.clone()), (3, st, st_out.clone())],
        );
        let lb_node = node_arg(&format!("lb={}", node_text(0x5A))).unwrap();
        assert_eq!(lb_node, (2, [0x5A; 16]));
        a.nodes.push(lb_node);
        run(&a).unwrap();
        let signers = decode_admission_signers(&fs::read(&a.signers_out).unwrap()).unwrap();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let node_of = |out: &str, spki: [u8; 32]| {
            let cose = fs::read(out).unwrap();
            let ctx = VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: NOW + 1,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(spki),
            };
            verify_decision(&cose, &ctx)
                .unwrap()
                .decision
                .common
                .node_id
        };
        assert_eq!(node_of(&lb_out, lb_spki), [0x5A; 16]);
        assert_ne!(node_of(&st_out, st_spki), [0x5A; 16]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// S5.6-3a slice 1b: a leaf that names an admission (SAN URI 2) gets a decision with exactly that `admission_id`,
    /// so the mTLS check "the leaf names its decision's admission" holds; a leaf with none still gets a random one.
    #[test]
    fn a_leaf_admission_uri_is_the_decision_admission() {
        let dir = scratch("adm");
        let adm = nv_stx_types::id::AdmissionId::from_bytes([0x3A; 16]).unwrap();
        let cluster = nv_stx_types::id::ClusterId::from_bytes([0x17; 16]).unwrap();
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(vec!["st.invalid".to_owned()]).unwrap();
        let uri = format!(
            "nvstx://dev-bed/{}/admission/{}",
            cluster.to_text(),
            adm.to_text()
        );
        p.subject_alt_names
            .push(rcgen::SanType::URI(uri.as_str().try_into().unwrap()));
        let c = p.self_signed(&k).unwrap();
        let st = dir.join("st.der");
        fs::write(&st, c.der().as_ref()).unwrap();
        let st_spki = leaf_spki_sha256(c.der().as_ref()).unwrap();
        let (lb, lb_spki) = cert(&dir, "lb");
        let st_out = dir.join("st.cose").display().to_string();
        let lb_out = dir.join("lb.cose").display().to_string();
        let a = args(
            &dir,
            "dev-bed",
            vec![
                (3, st.display().to_string(), st_out.clone()),
                (2, lb, lb_out.clone()),
            ],
        );
        run(&a).unwrap();
        let signers = decode_admission_signers(&fs::read(&a.signers_out).unwrap()).unwrap();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let adm_of = |out: &str, spki: [u8; 32]| {
            let ctx = VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: NOW + 1,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(spki),
            };
            verify_decision(&fs::read(out).unwrap(), &ctx)
                .unwrap()
                .decision
                .common
                .admission_id
        };
        assert_eq!(adm_of(&st_out, st_spki), *adm.as_bytes());
        assert_ne!(adm_of(&lb_out, lb_spki), *adm.as_bytes());
        let _ = fs::remove_dir_all(&dir);
    }

    /// `--audience-for storage=kms` (WP-M0-20 task 4c): storage's decision verifies for `peers` and `kms`; the lb's in
    /// the same run keeps `peers` alone and is refused for `kms`. DENY: a malformed flag is a usage error.
    #[test]
    fn audience_for_adds_an_audience_to_one_role() {
        let dir = scratch("aud");
        let (lb, lb_spki) = cert(&dir, "lb");
        let (st, st_spki) = cert(&dir, "storage");
        let lb_out = dir.join("lb.cose").display().to_string();
        let st_out = dir.join("storage.cose").display().to_string();
        let mut a = args(
            &dir,
            "dev-bed",
            vec![(2, lb, lb_out.clone()), (3, st, st_out.clone())],
        );
        let parsed = parse_from(argv(&["--audience-for", "storage=kms"])).unwrap();
        assert_eq!(parsed.role_audience, vec![(3, "kms".to_owned())]);
        a.role_audience = parsed.role_audience;
        run(&a).unwrap();
        let signers = decode_admission_signers(&fs::read(&a.signers_out).unwrap()).unwrap();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let verifies = |out: &str, spki: [u8; 32], audience: &str| {
            let ctx = VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience,
                expected_kind: DecisionKind::Service,
                now_ms: NOW + 1,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(spki),
            };
            verify_decision(&fs::read(out).unwrap(), &ctx).is_ok()
        };
        assert!(verifies(&st_out, st_spki, "peers"));
        assert!(verifies(&st_out, st_spki, "kms"));
        assert!(verifies(&lb_out, lb_spki, "peers"));
        assert!(
            !verifies(&lb_out, lb_spki, "kms"),
            "the lb's decision is unchanged"
        );
        for extra in [
            vec!["--audience-for", "storage"],
            vec!["--audience-for", "agent=kms"],
            vec!["--audience-for", "storage="],
            vec!["--audience-for"],
        ] {
            assert!(parse_from(argv(&extra)).is_err(), "{extra:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY: a `--node` that does not parse as a `NodeId`, names an unknown role, repeats a role or names a role with
    /// no `--decision` is a usage error, never a silent random node.
    #[test]
    fn refuses_bad_node_flags() {
        let good = format!("lb={}", node_text(0x5A));
        let parsed = parse_from(argv(&["--node", &good])).unwrap();
        assert_eq!(parsed.nodes, vec![(2, [0x5A; 16])]);
        assert!(parse_from(argv(&[])).unwrap().nodes.is_empty());
        let typo = format!("lb={}", &node_text(0x5A)[..10]);
        let storage = format!("storage={}", node_text(0x5B));
        let bad_role = format!("agent={}", node_text(0x5A));
        let zero = format!("lb=nd_{}", "0".repeat(26));
        for extra in [
            vec!["--node", &typo],
            vec!["--node", "lb"],
            vec!["--node", &zero],
            vec!["--node", &bad_role],
            vec!["--node", &good, "--node", &good],
            vec!["--node", &storage],
            vec!["--node"],
        ] {
            assert!(parse_from(argv(&extra)).is_err(), "{extra:?}");
        }
    }

    /// S5.6-3a slice 1c: `--instance storage:<hex>` gives storage's decision exactly that key 39 and the lb's none.
    /// DENY: a value of 31 or 34 hex digits, all zero, an unknown role, a repeated role or a role with no `--decision`
    /// is a usage error.
    #[test]
    fn instance_flag_sets_key_39_and_refuses_bad_values() {
        let dir = scratch("inst");
        let (lb, lb_spki) = cert(&dir, "lb");
        let (st, st_spki) = cert(&dir, "storage");
        let lb_out = dir.join("lb.cose").display().to_string();
        let st_out = dir.join("storage.cose").display().to_string();
        let mut a = args(
            &dir,
            "dev-bed",
            vec![(2, lb, lb_out.clone()), (3, st, st_out.clone())],
        );
        let inst = instance_arg(&format!("storage:{}", "1d".repeat(16))).unwrap();
        assert_eq!(inst, (3, [0x1D; 16]));
        a.instances.push(inst);
        run(&a).unwrap();
        let signers = decode_admission_signers(&fs::read(&a.signers_out).unwrap()).unwrap();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let instance_of = |out: &str, spki: [u8; 32]| {
            let ctx = VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: NOW + 1,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(spki),
            };
            verify_decision(&fs::read(out).unwrap(), &ctx)
                .unwrap()
                .decision
                .service
                .unwrap()
                .instance_id
        };
        assert_eq!(instance_of(&st_out, st_spki), Some([0x1D; 16]));
        assert_eq!(instance_of(&lb_out, lb_spki), None);
        let _ = fs::remove_dir_all(&dir);

        let good = format!("lb:{}", "1d".repeat(16));
        assert_eq!(
            parse_from(argv(&["--instance", &good])).unwrap().instances,
            vec![(2, [0x1D; 16])]
        );
        let short = format!("lb:{}", &"1d".repeat(16)[..31]);
        let long = format!("lb:{}00", "1d".repeat(16));
        let zero = format!("lb:{}", "0".repeat(32));
        let bad_role = format!("agent:{}", "1d".repeat(16));
        let storage = format!("storage:{}", "1d".repeat(16));
        for extra in [
            vec!["--instance", &short],
            vec!["--instance", &long],
            vec!["--instance", &zero],
            vec!["--instance", &bad_role],
            vec!["--instance", &good, "--instance", &good],
            vec!["--instance", &storage],
            vec!["--instance", "lb"],
        ] {
            assert!(parse_from(argv(&extra)).is_err(), "{extra:?}");
        }
    }

    /// PRESERVE: the written files are what the lb's load check accepts: the signers file decodes, and each decision
    /// verifies with its file's member keys, bound to its own certificate's SPKI and to no other.
    #[test]
    fn writes_files_the_load_check_accepts() {
        let dir = scratch("ok");
        let (lb, lb_spki) = cert(&dir, "lb");
        let (st, st_spki) = cert(&dir, "storage");
        let lb_out = dir.join("lb.cose").display().to_string();
        let st_out = dir.join("storage.cose").display().to_string();
        let a = args(
            &dir,
            "dev-bed",
            vec![(2, lb, lb_out.clone()), (3, st, st_out.clone())],
        );
        run(&a).unwrap();
        let signers = decode_admission_signers(&fs::read(&a.signers_out).unwrap()).unwrap();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let now = NOW + 1;
        for (out, spki, other) in [(&lb_out, lb_spki, st_spki), (&st_out, st_spki, lb_spki)] {
            let cose = fs::read(out).unwrap();
            let ctx = |presented| VerifyContext {
                trust_domain: signers.trust_domain(),
                cluster_id: *signers.cluster_id(),
                audience: "peers",
                expected_kind: DecisionKind::Service,
                now_ms: now,
                member_keys: &keys,
                require_production: false,
                is_revoked: &never,
                presented_spki_sha256: Some(presented),
            };
            verify_decision(&cose, &ctx(spki)).unwrap();
            // DENY: the other service's key is not the one this decision binds
            assert!(verify_decision(&cose, &ctx(other)).is_err());
        }
        // a second run reuses the member key and refuses to overwrite the outputs
        assert!(run(&a).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// DENY: a production trust domain writes nothing; a non-certificate is refused.
    #[test]
    fn refuses_prod_and_bad_input() {
        let dir = scratch("deny");
        let (lb, _) = cert(&dir, "lb");
        let out = dir.join("lb.cose").display().to_string();
        let a = args(&dir, "prod", vec![(2, lb, out.clone())]);
        assert!(run(&a).is_err());
        assert!(!std::path::Path::new(&out).exists());
        assert!(!std::path::Path::new(&a.signers_out).exists());
        let junk = dir.join("junk.der");
        fs::write(&junk, b"not a certificate").unwrap();
        let b = args(
            &dir,
            "dev-bed",
            vec![(2, junk.display().to_string(), out.clone())],
        );
        assert!(run(&b).is_err());
        assert!(!std::path::Path::new(&out).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
