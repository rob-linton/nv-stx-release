//! Test only: a console double that speaks the SEAM-23 §3.4.2 device-authorization create and the §3.4.4 redeem over
//! `tls.console` (owner ruling G6 of 7 November 2026: nv-stx-console's own route still speaks the interim body, so
//! slice 2a tests against this double). It runs on its own thread and runtime, on an ephemeral loopback port, with a
//! self-signed `console-tls-v1` leaf issued from a temporary key store. It counts TCP connections, records every
//! request that got past the handshake, and answers a create from a [`Script`] and a redeem from a [`Redeem`] queue.
//!
//! A redeem is checked as the console checks it (enroll.rs): the device code, then the MK proof over
//! `redeem_digest(dz, nonce, poll_seq)` under the SPKI of the create's CSR, then `poll_seq` strictly above the last
//! accepted one (`CON_REPLAY_REJECTED`). A `200` carries a real management credential from the double's own
//! device-management CA ([`Pki`]), optionally broken by a [`Tweak`].
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_identity::cert::{
    CREDENTIAL_SIG_ALG, CredentialRequest, IssueTime, MGMT_CREDENTIAL_TTL_S, MgmtSan,
    enrollment_csr_spki, issue_console_tls_cert, issue_device_mgmt_ca, issue_mgmt_credential,
    redeem_digest,
};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::tls::console::ConsolePin;
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, TlsPolicyId, server_config};
use nv_stx_package::sha256;
use nv_stx_types::id::{ConsoleId, DeviceAuthorizationId, NodeId};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

use super::console::KeyEpochs;
use super::console_contact::{b64, unb64};
use crate::identity_floors::Keys;

/// The device code every scripted `201` carries (distinctive bytes, so a leak is findable in raw journal bytes).
pub(crate) const DEVICE_CODE: [u8; 32] = [
    0xd3, 0x5c, 0x0d, 0xe5, 0xec, 0x7e, 0x77, 0x1a, 0x5e, 0xa1, 0x9b, 0x2c, 0x60, 0x33, 0xf4, 0x87,
    0x18, 0xaa, 0x4d, 0xc2, 0x7b, 0x91, 0x0f, 0xe6, 0x3a, 0x55, 0xc8, 0x2e, 0x99, 0x04, 0xb7, 0x6d,
];
/// The `dz` every scripted `201` carries.
pub(crate) const DZ: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xd7];
/// The console ID every scripted `201` carries.
pub(crate) const CONSOLE: [u8; 16] = [0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0];
/// The user code every scripted `201` carries.
pub(crate) const USER_CODE: &str = "BCDF-GHJK";
const TLS_KEY: &str = "console-tls";

/// A role key store with a fresh `MK`, in `dir` (created).
pub(crate) fn mk_store(dir: &Path) -> Keys {
    let s = FileKeyStore::create(dir).unwrap();
    s.generate(MK_KEY_NAME).unwrap();
    Arc::new(s)
}

/// A fixed key epoch.
pub(crate) struct FixedEpoch(pub(crate) u64);
impl KeyEpochs for FixedEpoch {
    fn key_epoch(&self) -> Option<u64> {
        Some(self.0)
    }
}

/// The system clock in Unix seconds (the double's leaf validity only).
pub(crate) fn now_s() -> u64 {
    #[allow(
        clippy::disallowed_methods,
        reason = "test double: the console.api leaf's notBefore, as nv-stx-console's own does"
    )]
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    d.as_secs()
}

/// The device code in unpadded base64url, as the console sends it.
pub(crate) fn device_code_b64url() -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in DEVICE_CODE.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            }
        }
    }
    out
}

/// How the double answers the next create.
#[derive(Clone, Debug)]
pub(crate) enum Script {
    /// A `201`, its `binding_generation` the request's `binding_floor` + 1 + `g_delta`; `identity` replaces the echoed
    /// `expected_console_identity`, `verification_uri` the double's own origin.
    Created {
        g_delta: i64,
        identity: Option<String>,
        verification_uri: Option<String>,
    },
    /// A problem document with this status and `detail_code`.
    Problem { status: u16, detail_code: String },
    /// These exact response bytes.
    Raw(Vec<u8>),
}

impl Script {
    /// The conforming `201`.
    pub(crate) fn created() -> Self {
        Script::Created {
            g_delta: 0,
            identity: None,
            verification_uri: None,
        }
    }
}

/// How the double answers a redeem that passed its code, proof and seq checks.
#[derive(Clone, Debug)]
pub(crate) enum Redeem {
    /// A problem document with this status and `detail_code`.
    Problem { status: u16, detail_code: String },
    /// The concealed `404`: a problem document with no `detail_code`.
    Concealed,
    /// A `200` with a credential for the last create, varied by the tweak.
    Approve(Tweak),
    /// These exact response bytes.
    Raw(Vec<u8>),
}

impl Redeem {
    /// `CON_AUTHORIZATION_PENDING`, the double's default answer.
    pub(crate) fn pending() -> Self {
        Self::problem(400, "CON_AUTHORIZATION_PENDING")
    }

    /// A problem with `status` and `detail_code`.
    pub(crate) fn problem(status: u16, detail_code: &str) -> Self {
        Redeem::Problem {
            status,
            detail_code: detail_code.to_owned(),
        }
    }
}

/// One way to vary (or break) a `200` (slice-3 plan §8, "Credential"). Every broken chain is a legitimate issuance for
/// something else, since the issuer checks its own output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tweak {
    /// The conforming `200`.
    Good,
    /// A conforming `200` whose `alg.desired_state_sig` names another algorithm (`ed25519`).
    DesiredAlgOther,
    /// `binding_generation` = g + the delta (the chain stays for g).
    BodyG(i64),
    /// A chain issued for another node.
    ChainOtherNode,
    /// A chain issued for g + 1.
    ChainOtherG,
    /// A chain issued over another P-256 key than the MK.
    ChainOtherSpki,
    /// The leaf of CA 1 with the certificate of CA 2.
    LeafOtherCa,
    /// `[CA, leaf]`.
    Reversed,
    /// `[leaf]` only.
    Single,
    /// A leaf issued 8 days before the double's issue time (the TTL is 7 days).
    Expired,
    /// `credential_not_after` one second after the leaf's.
    NotAfterMismatch,
    /// The desired-state key is the CA's.
    DesiredIsCa,
    /// The desired-state key is the MK.
    DesiredIsMk,
    /// A delegated action outside the default ceiling (`transfer`).
    OutsideCeiling,
    /// A delegated action that is no §3.5.3 name.
    UnknownGroup,
    /// `channel_url` on another origin.
    ChannelOffOrigin,
    /// `console_identity` of another console (the chain stays for this one).
    WrongIdentity,
    /// `console_id` of another console.
    WrongConsoleId,
    /// A member the §3.4.4 table does not have.
    UnknownField,
    /// `console_role` `production` (the `201` said `pdk`): accepted, and audited as a change.
    RoleProduction,
    /// A whole chain from another device-management CA key (`ca2`): a re-authorization must keep the CA.
    OtherCaKey,
    /// `credential_generation` one more than the create's (a skipped generation).
    SkipGeneration,
}

/// What the double saw in the last create: what a redeem is checked and answered against.
#[derive(Clone, Debug)]
pub(crate) struct CreateSeen {
    pub(crate) nonce: [u8; 32],
    pub(crate) mk_spki: Vec<u8>,
    pub(crate) node_id: NodeId,
    pub(crate) g: u64,
    pub(crate) identity: String,
    /// The `credential_generation` a `200` for this create issues: 1 for a pairing, the registered one + 1 for a
    /// re-authorization.
    pub(crate) credential_generation: u64,
    /// The create's `key_epoch`.
    pub(crate) key_epoch: u64,
}

/// What the double holds of the card's binding after a `200`: what a re-authorization's create is checked against
/// (the SEAM-23 owner's wire of 15 November 2026, the console's half, nv-stx3's (c)).
#[derive(Clone, Debug)]
pub(crate) struct Registered {
    pub(crate) mk_spki: Vec<u8>,
    pub(crate) g: u64,
    pub(crate) credential_generation: u64,
    pub(crate) key_epoch: u64,
}

/// One redeem the double received, and what its checks found.
#[derive(Clone, Debug)]
pub(crate) struct RedeemSeen {
    pub(crate) seq: u64,
    pub(crate) code_ok: bool,
    pub(crate) pop_ok: bool,
    pub(crate) at: Instant,
}

/// The double's device-management PKI: two CA keys, a desired-state key and a stranger's P-256 key, in one store.
pub(crate) struct Pki {
    keys: Arc<dyn ServiceKeyStore + Send + Sync>,
}

impl Pki {
    /// A fresh PKI in `dir` (created).
    pub(crate) fn create(dir: &Path) -> Self {
        let s = FileKeyStore::create(dir).unwrap();
        for k in ["ca1", "ca2", "desired", "stranger"] {
            s.generate(k).unwrap();
        }
        Self { keys: Arc::new(s) }
    }

    /// The SPKI DER of key `name`.
    pub(crate) fn spki(&self, name: &str) -> Vec<u8> {
        self.keys.public_key_spki(name).unwrap()
    }

    /// Key `name`'s ES256 signature over `msg` in COSE's fixed `r || s` form (64 bytes), as the console's issuer
    /// converts its key store's DER signature (WP-D1-01 T5 receipts).
    pub(crate) fn sign_fixed(&self, name: &str, msg: &[u8]) -> Vec<u8> {
        let der = self.keys.sign(name, msg).unwrap();
        // SEQUENCE { INTEGER r, INTEGER s }, short-form lengths (at most 72 bytes)
        let mut out = Vec::with_capacity(64);
        let mut rest = &der[2..];
        for _ in 0..2 {
            assert_eq!(rest[0], 0x02, "a DER INTEGER");
            let len = usize::from(rest[1]);
            let v = &rest[2..2 + len];
            let v = v.strip_prefix(&[0]).unwrap_or(v);
            out.extend(std::iter::repeat_n(0u8, 32 - v.len()));
            out.extend_from_slice(v);
            rest = &rest[2 + len..];
        }
        out
    }

    /// A device-management CA certificate over key `ca` (the same key) for another console, so with another subject
    /// (`CN=device-mgmt-ca.<cs_…>`), issued at `at`.
    pub(crate) fn ca_other_subject(&self, ca: &str, at: u64) -> Vec<u8> {
        let other = ConsoleId::from_bytes([0xc7; 16]).unwrap();
        issue_device_mgmt_ca(self.keys.as_ref(), ca, &other, IssueTime(at))
            .unwrap()
            .as_ref()
            .to_vec()
    }

    fn ca(&self, ca: &str, at: u64) -> Vec<u8> {
        let cid = ConsoleId::from_bytes(CONSOLE).unwrap();
        issue_device_mgmt_ca(self.keys.as_ref(), ca, &cid, IssueTime(at))
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// `[leaf, CA]` from CA `ca` over `spki`, for `identity`, `node` and `g`, issued at `at`.
    pub(crate) fn issue(
        &self,
        ca: &str,
        spki: &[u8],
        identity: &str,
        node: &NodeId,
        g: u64,
        at: u64,
    ) -> Vec<Vec<u8>> {
        let cid = ConsoleId::from_bytes(CONSOLE).unwrap();
        let ca_cert = issue_device_mgmt_ca(self.keys.as_ref(), ca, &cid, IssueTime(at)).unwrap();
        let c = issue_mgmt_credential(
            self.keys.as_ref(),
            ca,
            &ca_cert,
            &cid,
            &CredentialRequest {
                mk_spki: spki,
                console_identity: identity,
                node_id: node,
                binding_generation: g,
            },
            IssueTime(at),
        )
        .unwrap();
        c.chain.iter().map(|d| d.as_ref().to_vec()).collect()
    }

    /// The §3.4.4 `200` body for `seen`, as a console at `https://localhost:<port>` answers it at `at`, varied by `t`.
    pub(crate) fn redeemed_body(&self, seen: &CreateSeen, port: u16, t: Tweak, at: u64) -> Vec<u8> {
        let other_node =
            NodeId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xee]).unwrap();
        let node = if t == Tweak::ChainOtherNode {
            other_node
        } else {
            seen.node_id
        };
        let cg = if t == Tweak::ChainOtherG {
            seen.g + 1
        } else {
            seen.g
        };
        let spki = if t == Tweak::ChainOtherSpki {
            self.spki("stranger")
        } else {
            seen.mk_spki.clone()
        };
        let at = if t == Tweak::Expired {
            at - 8 * 86_400
        } else {
            at
        };
        let ca = if t == Tweak::OtherCaKey { "ca2" } else { "ca1" };
        let mut chain = self.issue(ca, &spki, &seen.identity, &node, cg, at);
        match t {
            Tweak::LeafOtherCa => chain[1] = self.ca("ca2", at),
            Tweak::Reversed => chain.swap(0, 1),
            Tweak::Single => chain.truncate(1),
            _ => {}
        }
        let mut not_after = at + MGMT_CREDENTIAL_TTL_S;
        if t == Tweak::NotAfterMismatch {
            not_after += 1;
        }
        let desired = match t {
            Tweak::DesiredIsCa => self.spki("ca1"),
            Tweak::DesiredIsMk => seen.mk_spki.clone(),
            _ => self.spki("desired"),
        };
        let delegated = match t {
            Tweak::OutsideCeiling => vec!["observe", "transfer"],
            Tweak::UnknownGroup => vec!["observe", "bogus"],
            _ => vec!["observe", "packages"],
        };
        let origin = if t == Tweak::ChannelOffOrigin {
            "https://evil.test".to_owned()
        } else {
            format!("https://localhost:{port}")
        };
        let console_id = if t == Tweak::WrongConsoleId {
            ConsoleId::from_bytes([0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc1]).unwrap()
        } else {
            ConsoleId::from_bytes(CONSOLE).unwrap()
        };
        let mut v = serde_json::json!({
            "console_id": console_id.to_text(),
            "console_identity": if t == Tweak::WrongIdentity { "other.test" } else { seen.identity.as_str() },
            "console_role": if t == Tweak::RoleProduction { "production" } else { "pdk" },
            "binding_generation": match t {
                Tweak::BodyG(d) => u64::try_from(i128::from(seen.g) + i128::from(d)).unwrap_or(0),
                _ => seen.g,
            },
            "credential_generation": if t == Tweak::SkipGeneration {
                seen.credential_generation + 1
            } else {
                seen.credential_generation
            },
            "delegation_revision": 1,
            "delegated_actions": delegated,
            "credential_chain_der_b64": chain.iter().map(|c| b64(c)).collect::<Vec<_>>(),
            "credential_not_after": Rfc3339Millis::from_unix_millis(not_after * 1000).unwrap().as_str(),
            "desired_state_key_spki_b64": b64(&desired),
            "alg": {
                "credential_sig": CREDENTIAL_SIG_ALG,
                "desired_state_sig": if t == Tweak::DesiredAlgOther { "ed25519" } else { "ecdsa-p256-sha256" },
            },
            "channel_url": format!("{origin}/v1/system/registered-devices/{}/channel", seen.node_id.to_text()),
            "channel_params": {},
        });
        if t == Tweak::UnknownField {
            v["extra"] = serde_json::json!(1);
        }
        serde_json::to_vec(&v).unwrap()
    }
}

struct RedeemState {
    queue: VecDeque<Redeem>,
    default: Redeem,
    created: Option<CreateSeen>,
    /// The binding a `200` established (and each re-authorization's `200` renewed).
    registered: Option<Registered>,
    last_seq: u64,
    seen: Vec<RedeemSeen>,
    issue_at: u64,
    expires_in: u32,
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);
impl NodeCertSource for Fixed {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A running console double.
pub(crate) struct Double {
    pub(crate) port: u16,
    pub(crate) cert_der: Vec<u8>,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    script: Arc<Mutex<Script>>,
    /// How long the double waits after a request before it answers.
    delay: Arc<Mutex<Duration>>,
    redeem: Arc<Mutex<RedeemState>>,
    _dir: TmpDir,
}

impl Double {
    /// A double whose leaf names `sans` (DNS names), issued at `issued_at` (Unix seconds; 30-day lifetime).
    pub(crate) fn start(tag: &str, sans: &[&str], issued_at: u64) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nvstx-console-double-{}-{}-{tag}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store = FileKeyStore::create(dir.join("keys")).unwrap();
        store.generate(TLS_KEY).unwrap();
        let keys: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::new(store);
        let sans: Vec<MgmtSan> = sans.iter().map(|s| MgmtSan::Dns((*s).to_owned())).collect();
        let cert = issue_console_tls_cert(
            keys.as_ref(),
            TLS_KEY,
            &ConsoleId::from_bytes(CONSOLE).unwrap(),
            &sans,
            IssueTime(issued_at),
        )
        .unwrap();
        let cert_der = cert.cert.as_ref().to_vec();
        let key = KeyStoreTlsKey::new(Arc::clone(&keys), TLS_KEY).unwrap();
        let ck = CertifiedKey::new(vec![cert.cert], Arc::new(key));
        let mut cfg = server_config(
            TlsPolicyId::Console,
            ServerIdentity::Node(Arc::new(Fixed(Arc::new(ck)))),
        )
        .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(Script::created()));
        let delay = Arc::new(Mutex::new(Duration::ZERO));
        let pki = Arc::new(Pki::create(&dir.join("pki")));
        let redeem = Arc::new(Mutex::new(RedeemState {
            queue: VecDeque::new(),
            default: Redeem::pending(),
            created: None,
            registered: None,
            last_seq: 0,
            seen: Vec::new(),
            issue_at: now_s(),
            expires_in: 900,
        }));
        let (c, r, s, dl, rd) = (
            Arc::clone(&connections),
            Arc::clone(&requests),
            Arc::clone(&script),
            Arc::clone(&delay),
            Arc::clone(&redeem),
        );
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((tcp, _)) = l.accept().await else {
                        return;
                    };
                    c.fetch_add(1, Ordering::SeqCst);
                    let (acceptor, r, s, dl, rd, pki) = (
                        acceptor.clone(),
                        Arc::clone(&r),
                        Arc::clone(&s),
                        Arc::clone(&dl),
                        Arc::clone(&rd),
                        Arc::clone(&pki),
                    );
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return; // a refused handshake: nothing recorded
                        };
                        let req = read_request(&mut tls).await;
                        let resp = if is_redeem(&req) {
                            answer_redeem(&mut rd.lock().unwrap(), &pki, &req, port)
                        } else {
                            let script = s.lock().unwrap().clone();
                            answer(&script, &req, port, &mut rd.lock().unwrap())
                        };
                        r.lock().unwrap().push(req);
                        let wait = *dl.lock().unwrap();
                        if !wait.is_zero() {
                            tokio::time::sleep(wait).await;
                        }
                        let _ = tls.write_all(&resp).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
        });
        Self {
            port,
            cert_der,
            connections,
            requests,
            script,
            delay,
            redeem,
            _dir: TmpDir(dir),
        }
    }

    /// Answers the next requests only after `d`.
    pub(crate) fn set_delay(&self, d: Duration) {
        *self.delay.lock().unwrap() = d;
    }

    /// A conforming double: a current leaf for `localhost`.
    pub(crate) fn localhost(tag: &str) -> Self {
        Self::start(tag, &["localhost"], now_s())
    }

    /// The `console_url` that reaches it.
    pub(crate) fn url(&self) -> String {
        format!("https://localhost:{}", self.port)
    }

    /// SHA-256 of the leaf (its own anchor).
    pub(crate) fn anchor_sha256(&self) -> [u8; 32] {
        sha256(&self.cert_der)
    }

    /// SHA-256 of the leaf's SPKI.
    pub(crate) fn spki_sha256(&self) -> [u8; 32] {
        leaf_spki_sha256(&self.cert_der).unwrap()
    }

    /// The matching pin for identity `localhost`.
    pub(crate) fn pin(&self) -> ConsolePin {
        ConsolePin {
            anchor_sha256: self.anchor_sha256(),
            spki_sha256: Some(self.spki_sha256()),
            identity: "localhost".to_owned(),
        }
    }

    /// Answers the next creates with `s`.
    pub(crate) fn set(&self, s: Script) {
        *self.script.lock().unwrap() = s;
    }

    /// Answers every redeem not queued with `r` (default: pending).
    pub(crate) fn set_redeem(&self, r: Redeem) {
        self.redeem.lock().unwrap().default = r;
    }

    /// Answers the next accepted redeem with `r`, before the default.
    pub(crate) fn queue_redeem(&self, r: Redeem) {
        self.redeem.lock().unwrap().queue.push_back(r);
    }

    /// The `expires_in` of the next `201`s (default 900).
    pub(crate) fn set_expires_in(&self, s: u32) {
        self.redeem.lock().unwrap().expires_in = s;
    }

    /// The issue time of the credentials the double delivers (default: the system clock at start).
    pub(crate) fn set_issue_at(&self, s: u64) {
        self.redeem.lock().unwrap().issue_at = s;
    }

    /// How many queued answers no redeem has taken yet.
    pub(crate) fn queued(&self) -> usize {
        self.redeem.lock().unwrap().queue.len()
    }

    /// The redeems received so far.
    pub(crate) fn redeems(&self) -> Vec<RedeemSeen> {
        self.redeem.lock().unwrap().seen.clone()
    }

    /// The binding the double holds after its last `200`.
    pub(crate) fn registered(&self) -> Option<Registered> {
        self.redeem.lock().unwrap().registered.clone()
    }

    /// The last create the double answered `201`.
    pub(crate) fn created(&self) -> Option<CreateSeen> {
        self.redeem.lock().unwrap().created.clone()
    }

    /// TCP connections accepted so far.
    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// The requests that got past the handshake.
    pub(crate) fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }

    /// The JSON body of request `i`.
    pub(crate) fn request_json(&self, i: usize) -> serde_json::Value {
        let req = self.requests()[i].clone();
        let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        serde_json::from_slice(&req[at + 4..]).unwrap()
    }
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..at]).to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse::<usize>().unwrap());
            if buf.len() >= at + 4 + len {
                return buf;
            }
        }
        match s.read(&mut chunk).await {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn http(status: u16, reason: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn problem(status: u16, detail_code: Option<&str>) -> Vec<u8> {
    let mut body = serde_json::json!({
        "type": "about:blank",
        "title": "Refused",
        "status": status,
        "code": "state_conflict",
        "detail": "scripted",
        "request_id": "rq_double",
    });
    if let Some(d) = detail_code {
        body["detail_code"] = serde_json::json!(d);
    }
    http(status, "Refused", &serde_json::to_vec(&body).unwrap())
}

fn body_of(req: &[u8]) -> serde_json::Value {
    let at = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    serde_json::from_slice(&req[at + 4..]).unwrap_or(serde_json::Value::Null)
}

fn is_redeem(req: &[u8]) -> bool {
    let line_end = req.windows(2).position(|w| w == b"\r\n").unwrap_or(0);
    let line = String::from_utf8_lossy(&req[..line_end]);
    line.starts_with("POST /v1/system/device-authorizations/") && line.contains("/redeem ")
}

fn answer(script: &Script, req: &[u8], port: u16, rd: &mut RedeemState) -> Vec<u8> {
    match script {
        Script::Raw(b) => b.clone(),
        Script::Problem {
            status,
            detail_code,
        } => problem(*status, Some(detail_code)),
        Script::Created {
            g_delta,
            identity,
            verification_uri,
        } => {
            let v = body_of(req);
            let floor = v["binding_floor"].as_u64().unwrap();
            let g = i128::from(floor) + 1 + i128::from(*g_delta);
            let identity = identity
                .clone()
                .unwrap_or_else(|| v["expected_console_identity"].as_str().unwrap().to_owned());
            let uri = verification_uri
                .clone()
                .unwrap_or_else(|| format!("https://localhost:{port}/device"));
            // what a redeem is checked against; console_contact's own tests send a placeholder CSR, so a create
            // whose CSR or nonce does not parse records nothing (and any redeem after it fails the PoP check)
            let nonce = v["request_nonce_b64"]
                .as_str()
                .and_then(unb64)
                .and_then(|n| <[u8; 32]>::try_from(n).ok());
            let spki = v["csr_der_b64"]
                .as_str()
                .and_then(unb64)
                .and_then(|c| enrollment_csr_spki(&c).map(|s| s.to_vec()));
            let node_id = v["node_id"]
                .as_str()
                .and_then(|n| NodeId::parse_text(n).ok());
            let key_epoch = v["key_epoch"].as_u64().unwrap_or(0);
            let mut g = g;
            let mut credential_generation = 1;
            // the SEAM-23 owner's wire (15 November 2026): a create naming prior_binding is a re-authorization of the
            // registered binding; it keeps g, and a different CSR key needs recovery: true and a greater key_epoch
            if let Some(prior) = v.get("prior_binding") {
                let Some(reg) = rd.registered.clone() else {
                    return problem(409, Some("CON_OWNER_CONFLICT"));
                };
                let names_it = prior.as_object().is_some_and(|o| o.len() == 3)
                    && prior["console_id"].as_str()
                        == Some(ConsoleId::from_bytes(CONSOLE).unwrap().to_text().as_str())
                    && prior["console_identity"].as_str() == Some(identity.as_str())
                    && prior["binding_generation"].as_u64() == Some(reg.g);
                if !names_it {
                    return problem(409, Some("CON_OWNER_CONFLICT"));
                }
                let recovery = match v.get("recovery") {
                    None => false,
                    Some(serde_json::Value::Bool(b)) => *b,
                    Some(_) => return problem(400, Some("CON_SCHEMA_UNSUPPORTED")),
                };
                if spki.as_deref() != Some(reg.mk_spki.as_slice())
                    && (!recovery || key_epoch <= reg.key_epoch)
                {
                    return problem(409, Some("CON_FINGERPRINT_MISMATCH"));
                }
                g = i128::from(reg.g);
                credential_generation = reg.credential_generation + 1;
            }
            rd.created = match (nonce, spki, node_id) {
                (Some(nonce), Some(mk_spki), Some(node_id)) => Some(CreateSeen {
                    nonce,
                    mk_spki,
                    node_id,
                    g: u64::try_from(g).unwrap_or(0),
                    identity: identity.clone(),
                    credential_generation,
                    key_epoch,
                }),
                _ => None,
            };
            rd.last_seq = 0;
            let body = serde_json::json!({
                "device_authorization_id": DeviceAuthorizationId::from_bytes(DZ).unwrap().to_text(),
                "user_code": USER_CODE,
                "verification_uri": uri,
                "verification_uri_complete": format!("{uri}?user_code={USER_CODE}"),
                "expires_in": rd.expires_in,
                "interval": 5,
                "device_code": device_code_b64url(),
                "console_id": ConsoleId::from_bytes(CONSOLE).unwrap().to_text(),
                "console_identity": identity,
                "console_role": "pdk",
                "binding_generation": u64::try_from(g).unwrap_or(0),
            });
            http(201, "Created", &serde_json::to_vec(&body).unwrap())
        }
    }
}

fn answer_redeem(rd: &mut RedeemState, pki: &Pki, req: &[u8], port: u16) -> Vec<u8> {
    let v = body_of(req);
    let seq = v["poll_seq"].as_u64().unwrap_or(0);
    let Some(created) = rd.created.clone() else {
        return problem(404, None);
    };
    let code_ok = v["device_code"].as_str() == Some(device_code_b64url().as_str());
    let digest = redeem_digest(&DZ, &created.nonce, seq);
    let pop_ok = v["pop"]["alg"].as_str() == Some("ecdsa-p256-sha256")
        && v["pop"]["sig_b64"]
            .as_str()
            .and_then(unb64)
            .is_some_and(|sig| {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &created.mk_spki[26..])
                    .verify(&digest, &sig)
                    .is_ok()
            });
    rd.seen.push(RedeemSeen {
        seq,
        code_ok,
        pop_ok,
        at: Instant::now(),
    });
    if !code_ok {
        return problem(404, None);
    }
    if !pop_ok {
        return problem(401, Some("ID_KEY_POSSESSION_FAILED"));
    }
    if seq <= rd.last_seq {
        return problem(400, Some("CON_REPLAY_REJECTED"));
    }
    rd.last_seq = seq;
    let next = rd.queue.pop_front().unwrap_or_else(|| rd.default.clone());
    match next {
        Redeem::Problem {
            status,
            detail_code,
        } => problem(status, Some(&detail_code)),
        Redeem::Concealed => problem(404, None),
        Redeem::Raw(b) => b,
        Redeem::Approve(t) => {
            // the console's record of the binding, as a conforming approval and redeem leave it (a broken 200 is a
            // test's fault injection, which a real console never issues: the record stays where it was)
            if t == Tweak::Good {
                rd.registered = Some(Registered {
                    mk_spki: created.mk_spki.clone(),
                    g: created.g,
                    credential_generation: created.credential_generation,
                    key_epoch: created.key_epoch,
                });
            }
            http(
                200,
                "OK",
                &pki.redeemed_body(&created, port, t, rd.issue_at),
            )
        }
    }
}
