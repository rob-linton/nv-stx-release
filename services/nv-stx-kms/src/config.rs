//! The nv-stx-kms role configuration (`serve --config FILE`): the `values` of its SEAM-19 §3.10 effective config
//! (`nv-stx.effective-config.v1`, role `kms`; the unit's `/var/lib/nv-stx/services/kms/current.json`), holding every
//! non-secret setting `serve`'s flags carry. Code first: the SEAM-19 §3.10 `kms` values schema
//! (`schemas/config/kms-service.v1.schema.json`) is owed.
//!
//! ```text
//! values = {
//!   "state_dir": "/var/lib/nv-stx/kms", "ausk_public": "/…/ausk.pub", "separation": "dpu" | "host",
//!   "client_uids": [u32, …], "client_group": "nvstx-kmsclient"?, "kms_local_socket": "/run/nv-stx/kms/local.sock"?,
//!   "tls": { "cert_chain": "/…", "key_file": "/…", "client_ca": "/…" },
//!   "supervisor": { "agent_uid": u32, "agent_group": "nvstx-agent"?, "socket": "/run/nv-stx/supervisor/kms/supervisor.sock"? },
//!   "admin": { "svc_ca": "/…"?, "trust_domain": "…"?, "cluster_id": "<32 hex>"?, "node_id": "<32 hex>"?,
//!              "feed_file": "/…"?, "verifier_members": "/…"?, "verifier_api": "<ip>:<port>"?,
//!              "verifier_node": "<32 hex>"?,
//!              "svc_cert_chain": "/…"?, "svc_key_dir": "/…"? }?,
//!   "admission": { "signers": "/…", "trust_domain": "…", "cluster_id": "<32 hex>" }?,
//!   "peer": { "member_id": "<32 hex>", "cert_chain": "/…", "key_file": "/…", "ca": "/…",
//!             "admission_result": "/…", "members": "/…", "listen": "<ip>:<port>"?, "interface": "<ifname>"?,
//!             "peer_unseal": bool?, "unseal_from": { "address": "<ip>:<port>", "uri": "nvstx://…" }? }?
//! }
//! ```
//!
//! `peer` holds the `kms.peer` and U1 peer unseal inputs ([`crate::peer`]), under the flag form's set rules; a partial
//! or contradictory set is refused (78).
//!
//! `admission` holds the `kms.local` client admission inputs ([`crate::client_admission`]): all three keys or the
//! section absent (then every `HELLO` is refused, never the start). `signers` names the SEAM-13 §3.15a
//! admission-signers file (public keys only).
//!
//! `admin` (WP-D3-14 task 6 slice 3b) holds the `KmsAdmin` signer-check inputs ([`crate::admin`]); any key absent
//! refuses every `KmsAdmin`, never the start. The verifier members' keys are a file, never a value here.
//!
//! Every level refuses unknown keys (SEAM-19 INV-DEP-41). Paths are absolute. A configuration never carries a share
//! or any other secret (SEAM-22 §3.14, INV-KMS-13): before the envelope is checked, every key of `values` naming a
//! share, secret, password, token or private key is refused, and so is every string value that looks like one (a PEM
//! block, or a path segment of 40 or more hex digits or of base64 with digits and both cases, which an encoded
//! 33-byte share is). A refusal names the key, never the value. Any refusal is exit 78. The `--config` start is
//! always sealed: shares arrive over the supervisor socket only.

use std::path::{Component, Path, PathBuf};

use nv_stx_config::effective::{EffectiveConfig, MAX_FILE_BYTES};
use nv_stx_kms_proto::lease_types::Separation;
use serde::Deserialize;
use serde_json::Value;

use crate::admin::AdminArgs;
use crate::client_admission::AdmissionArgs;
use crate::peer::PeerArgs;
use crate::serve::{CLIENT_GROUP_DEFAULT, KMS_LOCAL_DEFAULT, ServeArgs, check_uids};
use crate::supervisor::{AGENT_GROUP_DEFAULT, SUPERVISOR_DEFAULT};

/// The SEAM-02 `ServiceRole` name the effective config must carry.
pub(crate) const ROLE: &str = "kms";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Values {
    state_dir: String,
    ausk_public: String,
    separation: String,
    client_uids: Vec<u32>,
    #[serde(default)]
    client_group: Option<String>,
    #[serde(default)]
    kms_local_socket: Option<String>,
    tls: TlsValues,
    supervisor: SupervisorValues,
    #[serde(default)]
    admin: Option<AdminValues>,
    #[serde(default)]
    admission: Option<AdmissionValues>,
    #[serde(default)]
    peer: Option<PeerValues>,
}

/// `values.peer` ([`crate::peer`], S5.7 slice 4b): the identity set whole, then a listener, a giver, or both.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerValues {
    member_id: String,
    cert_chain: String,
    key_file: String,
    ca: String,
    admission_result: String,
    members: String,
    #[serde(default)]
    listen: Option<String>,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    peer_unseal: bool,
    #[serde(default)]
    unseal_from: Option<UnsealFromValues>,
}

/// `values.peer.unseal_from`: the giver a sealed member dials.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsealFromValues {
    address: String,
    uri: String,
}

/// `values.admission` ([`crate::client_admission`]): all three keys, or the section absent.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionValues {
    signers: String,
    trust_domain: String,
    cluster_id: String,
}

/// `values.admin` (WP-D3-14 task 6 slice 3b; [`crate::admin`] "Signer-check inputs"): every key optional.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminValues {
    #[serde(default)]
    svc_ca: Option<String>,
    #[serde(default)]
    trust_domain: Option<String>,
    #[serde(default)]
    cluster_id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    feed_file: Option<String>,
    #[serde(default)]
    verifier_members: Option<String>,
    #[serde(default)]
    verifier_api: Option<String>,
    #[serde(default)]
    verifier_node: Option<String>,
    #[serde(default)]
    svc_cert_chain: Option<String>,
    #[serde(default)]
    svc_key_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsValues {
    cert_chain: String,
    key_file: String,
    client_ca: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SupervisorValues {
    agent_uid: u32,
    #[serde(default)]
    agent_group: Option<String>,
    #[serde(default)]
    socket: Option<String>,
}

/// Key fragments a configuration key never names (lower case).
const SECRET_KEY_WORDS: [&str; 5] = ["share", "secret", "password", "token", "private"];
/// A path segment this long made only of hex digits, or of base64 with digits and both cases, looks like key material.
const SECRET_SEGMENT_MIN: usize = 40;

/// Whether `s` looks like a secret (module docs).
pub(crate) fn secret_looking(s: &str) -> bool {
    if s.contains("-----BEGIN") || s.contains("PRIVATE KEY") {
        return true;
    }
    s.split('/').any(|seg| {
        if seg.len() < SECRET_SEGMENT_MIN {
            return false;
        }
        let hex = seg.bytes().all(|b| b.is_ascii_hexdigit());
        let b64 = seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b'_' | b'-'))
            && seg.bytes().any(|b| b.is_ascii_digit())
            && seg.bytes().any(|b| b.is_ascii_uppercase())
            && seg.bytes().any(|b| b.is_ascii_lowercase());
        hex || b64
    })
}

/// Walks `v` (at key path `at`) for a secret-naming key or a secret-looking string.
fn scan_secrets(v: &Value, at: &str) -> Result<(), String> {
    match v {
        Value::String(s) if secret_looking(s) => Err(format!(
            "`{at}` looks like a secret: a configuration never carries a share or key material (SEAM-22 §3.14)"
        )),
        Value::Array(a) => a.iter().try_for_each(|x| scan_secrets(x, at)),
        Value::Object(o) => o.iter().try_for_each(|(k, x)| {
            let lower = k.to_ascii_lowercase();
            if SECRET_KEY_WORDS.iter().any(|w| lower.contains(w)) {
                return Err(format!(
                    "`{at}.{k}`: a configuration never carries a share or secret (SEAM-22 §3.14)"
                ));
            }
            scan_secrets(x, &format!("{at}.{k}"))
        }),
        _ => Ok(()),
    }
}

fn abs_path(key: &str, s: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(s);
    let plain = p.is_absolute()
        && !s.split('/').any(|seg| seg == "." || seg == "..")
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)));
    if plain {
        Ok(p)
    } else {
        Err(format!(
            "`{key}` must be an absolute path without `.` or `..`"
        ))
    }
}

/// Reads and validates the role configuration in `bytes` into `serve`'s settings (no share descriptor: the start is
/// sealed). `Err` is exit 78.
pub(crate) fn parse(bytes: &[u8]) -> Result<ServeArgs, String> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(format!("larger than {MAX_FILE_BYTES} bytes"));
    }
    // SEAM-22 INV-KMS-13: a share or secret in the configuration is refused before anything else is judged
    let raw: Value = serde_json::from_slice(bytes).map_err(|e| format!("malformed: {e}"))?;
    if let Some(v) = raw.get("values") {
        scan_secrets(v, "values")?;
    }
    drop(raw);
    // SEAM-19 INV-DEP-41: the envelope, its digest, the role and every unknown key are refused here
    let eff =
        EffectiveConfig::<Values>::parse(bytes, ROLE).map_err(|e| format!("{} ({e})", e.rule()))?;
    let v = eff.values;
    let separation = match v.separation.as_str() {
        "dpu" => Separation::Dpu,
        "host" => Separation::Host,
        _ => return Err("`values.separation` must be dpu or host".to_owned()),
    };
    if v.client_uids.is_empty() {
        return Err(
            "`values.client_uids` must name the admitted lb and storage accounts".to_owned(),
        );
    }
    let mut client_uids = Vec::new();
    for uid in v.client_uids {
        if client_uids.contains(&uid) {
            return Err("`values.client_uids` repeats a uid".to_owned());
        }
        client_uids.push(uid);
    }
    check_uids(&client_uids, Some(v.supervisor.agent_uid))?;
    let a = v.admin.unwrap_or_default();
    let path = |key: &str, s: Option<String>| s.map(|s| abs_path(key, &s)).transpose();
    let admin = AdminArgs {
        svc_ca: path("values.admin.svc_ca", a.svc_ca)?,
        trust_domain: a.trust_domain,
        cluster_id: a.cluster_id,
        node_id: a.node_id,
        feed_file: path("values.admin.feed_file", a.feed_file)?,
        verifier_members: path("values.admin.verifier_members", a.verifier_members)?,
        verifier_api: a.verifier_api,
        verifier_node: a.verifier_node,
        svc_cert_chain: path("values.admin.svc_cert_chain", a.svc_cert_chain)?,
        svc_key_dir: path("values.admin.svc_key_dir", a.svc_key_dir)?,
    };
    let admission = match v.admission {
        None => AdmissionArgs::default(),
        Some(a) => AdmissionArgs {
            signers: Some(abs_path("values.admission.signers", &a.signers)?),
            trust_domain: Some(a.trust_domain),
            cluster_id: Some(a.cluster_id),
        },
    };
    let peer = match v.peer {
        None => PeerArgs::default(),
        Some(p) => {
            let (unseal_from, unseal_from_uri) = match p.unseal_from {
                Some(u) => (Some(u.address), Some(u.uri)),
                None => (None, None),
            };
            PeerArgs {
                member_id: Some(p.member_id),
                cert_chain: Some(abs_path("values.peer.cert_chain", &p.cert_chain)?),
                key_file: Some(abs_path("values.peer.key_file", &p.key_file)?),
                ca: Some(abs_path("values.peer.ca", &p.ca)?),
                admission_result: Some(abs_path(
                    "values.peer.admission_result",
                    &p.admission_result,
                )?),
                members: Some(abs_path("values.peer.members", &p.members)?),
                listen: p.listen,
                interface: p.interface,
                peer_unseal: p.peer_unseal,
                unseal_from,
                unseal_from_uri,
            }
        }
    };
    // SEAM-22 INV-KMS-09: the same set rules as the flag form; a `--config` start is always sealed
    peer.check(true)
        .map_err(|e| format!("`values.peer`: {e}"))?;
    let args = ServeArgs {
        state_dir: abs_path("values.state_dir", &v.state_dir)?,
        ausk_public: abs_path("values.ausk_public", &v.ausk_public)?,
        share_fds: Vec::new(),
        socket: abs_path(
            "values.kms_local_socket",
            v.kms_local_socket.as_deref().unwrap_or(KMS_LOCAL_DEFAULT),
        )?,
        client_uids,
        client_group: v
            .client_group
            .unwrap_or_else(|| CLIENT_GROUP_DEFAULT.to_owned()),
        separation,
        cert_chain: abs_path("values.tls.cert_chain", &v.tls.cert_chain)?,
        key_file: abs_path("values.tls.key_file", &v.tls.key_file)?,
        client_ca: abs_path("values.tls.client_ca", &v.tls.client_ca)?,
        supervisor_socket: abs_path(
            "values.supervisor.socket",
            v.supervisor.socket.as_deref().unwrap_or(SUPERVISOR_DEFAULT),
        )?,
        agent_uid: Some(v.supervisor.agent_uid),
        agent_group: v
            .supervisor
            .agent_group
            .unwrap_or_else(|| AGENT_GROUP_DEFAULT.to_owned()),
        admin,
        admission,
        peer,
    };
    Ok(args)
}

/// Reads `path` and [`parse`]s it. `path` is the unit's `current.json`: a regular file, or the SEAM-19 §3.5 layout's
/// one link to a sibling `effective-<gen>.json` the agent installs (S1.6). Any other link is refused, and the file
/// itself is read without following a symlink, at most [`MAX_FILE_BYTES`].
pub(crate) fn load(path: &Path) -> Result<ServeArgs, String> {
    let max = u64::try_from(MAX_FILE_BYTES).unwrap_or(u64::MAX);
    // `current.json -> effective-<gen>.json`, exactly one sibling link (SEAM-19 §3.10)
    let file = nv_stx_runtime::effective_file::resolve_config(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = crate::serve::read_input(&file, max, false)?;
    parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}
