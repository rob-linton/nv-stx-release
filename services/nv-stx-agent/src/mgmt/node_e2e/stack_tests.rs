//! The node real stack ([`NodeStack`]): `agent.mgmt` served in process over real TLS, once per test binary, and the
//! shipping `nv-stxctl` run against it with a node profile and a token file per caller.
//!
//! - **Agent.** A fresh node identity (MK, MTK leaf, host journal) under a temporary directory, its claim host wired with
//!   the stores the 9 node and 12 system verbs read (packages with a staging budget, footprint, ownership, topology,
//!   resource policy, inventory) and, for S2.19 plan slice 15, the export-sink configuration store
//!   `lifecycle/serve.rs` wires (folded from the same journal), served by `listener::serve` at node authority on a loopback port, as
//!   `listener/tests.rs` serves it.
//! - **Callers.** The claim's restricted host-maintenance session (claimed by uid 0 through `local::respond`, the
//!   tests' door, as harness setup only); the administrator's session; full sessions of a `node.operator` and a
//!   `node.read-only` account the administrator creates through `system.accounts.create`; and a token the node never
//!   issued. Each has a 0600 token file. A third `node.read-only` account no caller logs in as is the target of
//!   `accounts disable` (S2.19 plan slice 15).
//! - **Oracle.** [`NodeStack::ask`] is this test's own client: `mgmt_client_config` pinned by the MK certificate the
//!   identity wrote, over std TCP, never the CLI's code (as `tools/nv-stxctl/tests/console_e2e.rs:5-6`).
//! - **nv-stxctl.** Built once per test binary by [`build_bin`] with the cargo that runs the tests (`$CARGO`), the
//!   executable taken from cargo's own `compiler-artifact` message. A failed or stalled build PANICS, never a skip.
//! - **Packages** (S2.19 plan slice 15 part (ii)): the signed generic-host `.nvx` files `nvx_fixture` writes at start
//!   with ephemeral keys; both trust policies ([`policy_json`]) list those keys, and the package store verifies against
//!   [`host_facts`].
//! - **Exit codes** come from `schemas/errors/cli-exit-codes.v1.toml`, parsed here ([`exit_for`]), never literals.
//!
//! The temporary directory lives as long as the test binary (the stack is a static) and is not removed.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use rustls::pki_types::{ServerName, UnixTime};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::bootstrap_store::Journal;
use crate::mgmt::identity::{self, NodeIdentity};
use crate::mgmt::local::{self, ClaimHost};
use crate::mgmt::{listener, session};

/// The nested build's bound: a cold build of one binary package on the builder.
pub(crate) const BUILD_TIMEOUT: Duration = Duration::from_secs(900);
/// The password of every account the stack creates.
pub(crate) const PW: &str = "correct horse battery staple";
/// The wall origin the claim hosts are opened at (as the session tests).
const WALL_ORIGIN_MS: u64 = 1_762_400_000_000;
/// The trust policies' freshness window starts here, a minute before the wall origin, and lasts a day: the package
/// store's clock (the wall origin plus the time since it opened) is inside it while the test binary runs (S2.19 plan
/// slice 15 part (ii): production verification checks it at SEAM-19 §3.15 step 12).
pub(crate) const FRESH_FROM_S: u64 = WALL_ORIGIN_MS / 1000 - 60;
/// The staging budget node.toml's `[resources]` declares (and the packages store enforces).
const STAGING_BUDGET: u64 = 1 << 30;
/// The trust policy generation in force when the stack starts (`trust update` moves it to the next one).
pub(crate) const TRUST_GENERATION: u64 = 5;
/// The export-sink document `system observability validate|apply` send (S2.19 plan slice 15): one OTLP metrics sink.
const SINKS_DOC: &str = r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"otel","kind":"otlp","endpoint":"https://c.example/v1","planes":["metrics"],"audit_ack":"none"}]}"#;
/// The SEAM-20 §3.26 exit table in its machine form.
const EXIT_TOML: &str = include_str!("../../../../../schemas/errors/cli-exit-codes.v1.toml");

/// Who a request is made as: one token file each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Who {
    /// The claim's administrator, full session (`node.admin`).
    Admin,
    /// A `node.operator` account.
    Operator,
    /// A `node.read-only` account.
    ReadOnly,
    /// The claim's restricted host-maintenance session.
    Restricted,
    /// A well-formed token this node never issued.
    Unknown,
}

impl Who {
    fn name(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::ReadOnly => "read-only",
            Self::Restricted => "restricted",
            Self::Unknown => "unknown",
        }
    }
}

/// One answer: the status, the head and the body.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) head: String,
    pub(crate) body: String,
}

impl Reply {
    pub(crate) fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("oracle: not JSON ({e}): {}", self.body))
    }
}

/// One `nv-stxctl` run: its exit code, stdout and stderr.
#[derive(Debug)]
pub(crate) struct Ran {
    pub(crate) code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Ran {
    /// The agent envelope stdout carries (S2.19 slice 2: one JSON document).
    pub(crate) fn envelope(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|e| {
            panic!(
                "nv-stxctl printed no envelope ({e}); exit {}, stdout {:?}, stderr {:?}",
                self.code, self.stdout, self.stderr
            )
        })
    }
}

/// The node real stack, started once per test binary ([`NodeStack::get`]).
pub(crate) struct NodeStack {
    addr: SocketAddr,
    dir: PathBuf,
    ca_pem: Vec<u8>,
    ctl: PathBuf,
    tokens: BTreeMap<Who, String>,
    /// This node's `nd_` ID.
    pub(crate) node_id: String,
    /// An operation the administrator initiated (a one-byte upload's completion), terminal before any test runs.
    pub(crate) op_id: String,
    /// The upload session whose completion is [`Self::op_id`] (S2.19 plan slice 15: `plugins uploads show`).
    pub(crate) upload_id: String,
    /// The `pr_` ID of the account no caller uses, `accounts disable`'s target (S2.19 plan slice 15).
    pub(crate) spare_id: String,
    /// The 0600 file holding [`PW`], `accounts create --password-file` (S2.19 plan slice 15).
    pub(crate) password_file: PathBuf,
    /// A valid `nv-stx.telemetry-sinks.v1` document, `system observability validate|apply --file` (S2.19 plan slice 15).
    pub(crate) sinks_file: PathBuf,
    /// The policy `trust update` sends: generation [`TRUST_GENERATION`] + 1.
    pub(crate) next_policy: PathBuf,
    /// The signed generic-host packages (S2.19 plan slice 15 part (ii)), whose ephemeral keys both policies list.
    pub(crate) nvx: super::nvx_fixture::Fixtures,
}

impl NodeStack {
    /// The stack, started on first use.
    pub(crate) fn get() -> &'static Self {
        static STACK: OnceLock<NodeStack> = OnceLock::new();
        STACK.get_or_init(Self::start)
    }

    /// The listener's address.
    pub(crate) fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `who`'s bearer token.
    pub(crate) fn token(&self, who: Who) -> &str {
        &self.tokens[&who]
    }

    /// `who`'s token file (0600).
    pub(crate) fn token_file(&self, who: Who) -> PathBuf {
        self.dir
            .join("tokens")
            .join(format!("{}.token", who.name()))
    }

    /// The pin from the MK certificate the identity wrote.
    pub(crate) fn pin(&self) -> MgmtPin {
        let certs = pem_certificates(&self.ca_pem).unwrap();
        MgmtPin::from_mk_certificate(&certs[0]).unwrap()
    }

    /// `nv-stxctl --profile node --token-file <admin> <args>`.
    pub(crate) fn run_ctl(&self, args: &[&str]) -> Ran {
        self.run_ctl_as(Who::Admin, args)
    }

    /// `nv-stxctl --profile node --token-file <who> <args>`.
    pub(crate) fn run_ctl_as(&self, who: Who, args: &[&str]) -> Ran {
        let tf = self.token_file(who);
        let mut all = vec!["--profile", "node", "--token-file", tf.to_str().unwrap()];
        all.extend_from_slice(args);
        run(&self.ctl, &self.dir, &all, None)
    }

    /// One request over this test's own pinned client, with `who`'s token (none for `None`).
    pub(crate) fn ask(
        &self,
        method: &str,
        target: &str,
        who: Option<Who>,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nhost: {}\r\naccept: application/json\r\n",
            self.addr
        );
        if let Some(w) = who {
            req.push_str(&format!("authorization: Bearer {}\r\n", self.token(w)));
        }
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if method != "GET" {
            req.push_str(&format!("content-length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        let mut bytes = req.into_bytes();
        bytes.extend_from_slice(body);
        tls_exchange(self.addr, self.pin(), &bytes)
    }

    fn start() -> Self {
        let started = Instant::now();
        let ctl = build_bin("nv-stxctl", "nv-stxctl");
        let dir = tmp_dir("stack");
        let (tx, rx) = std::sync::mpsc::channel();
        let serve_dir = dir.clone();
        std::thread::Builder::new()
            .name("node-e2e-agent".to_owned())
            .spawn(move || serve_forever(&serve_dir, &tx))
            .unwrap();
        let (addr, ca_file, node_id, restricted) = rx
            .recv_timeout(Duration::from_secs(120))
            .unwrap_or_else(|e| panic!("harness: the agent stack did not start (NO DATA): {e}"));
        let mut stack = Self {
            addr,
            ca_pem: std::fs::read(&ca_file).unwrap(),
            ctl,
            tokens: BTreeMap::new(),
            node_id,
            op_id: String::new(),
            upload_id: String::new(),
            spare_id: String::new(),
            password_file: dir.join("account-password"),
            sinks_file: dir.join("sinks.json"),
            next_policy: dir.join("policy-next.json"),
            nvx: super::nvx_fixture::Fixtures::write(&dir.join("nvx")),
            dir,
        };
        std::fs::create_dir_all(stack.dir.join("tokens")).unwrap();
        stack.set_token(Who::Restricted, restricted);
        stack.set_token(Who::Unknown, "nvx1s_unknown".to_owned());
        let admin = stack.login("admin");
        stack.set_token(Who::Admin, admin);
        for (who, login, role, n) in [
            (Who::Operator, "operator1", "node.operator", 1u32),
            (Who::ReadOnly, "readonly1", "node.read-only", 2),
        ] {
            let body = json!({"login": login, "password": PW, "roles": [role]}).to_string();
            let key = format!("ik_nodee2eaccount{n:010}");
            let r = stack.ask(
                "POST",
                nv_stx_mgmt_api::accounts::ACCOUNTS_PATH,
                Some(Who::Admin),
                &[
                    ("idempotency-key", &key),
                    ("content-type", "application/json"),
                ],
                body.as_bytes(),
            );
            assert_eq!(r.status, 201, "harness: account {login}: {}", r.body);
            let t = stack.login(login);
            stack.set_token(who, t);
        }
        // S2.19 plan slice 15: the account `accounts disable` disables; nobody logs in as it
        let body =
            json!({"login": "spare1", "password": PW, "roles": ["node.read-only"]}).to_string();
        let r = stack.ask(
            "POST",
            nv_stx_mgmt_api::accounts::ACCOUNTS_PATH,
            Some(Who::Admin),
            &[
                ("idempotency-key", "ik_nodee2eaccount0000000003"),
                ("content-type", "application/json"),
            ],
            body.as_bytes(),
        );
        assert_eq!(r.status, 201, "harness: account spare1: {}", r.body);
        stack.spare_id = r.json()["principal_id"].as_str().unwrap().to_owned();
        write_secret(&stack.password_file, &format!("{PW}\n"));
        std::fs::write(&stack.sinks_file, SINKS_DOC).unwrap();
        // the node profile (SEAM-17 §3.24.1): endpoint and CA file; the token file is passed per run
        let cfg = stack.dir.join("xdg-config/nv-stxctl");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(
            cfg.join("config.toml"),
            format!(
                "version = 1\n\n[profiles.node]\nauthority = \"node\"\nendpoint = \"https://{addr}\"\nca_file = \"{}\"\n",
                ca_file.display()
            ),
        )
        .unwrap();
        // the trust policy in force, and the next one `trust update` sends; both admit the stack's signed packages
        std::fs::write(
            stack.dir.join("trust/policy.json"),
            policy_json(TRUST_GENERATION, &stack.nvx),
        )
        .unwrap();
        std::fs::write(
            &stack.next_policy,
            policy_json(TRUST_GENERATION + 1, &stack.nvx),
        )
        .unwrap();
        (stack.upload_id, stack.op_id) = stack.one_operation();
        tracing::info!(
            elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "node e2e: stack up"
        );
        stack
    }

    fn set_token(&mut self, who: Who, token: String) {
        write_secret(&self.token_file(who), &format!("{token}\n"));
        self.tokens.insert(who, token);
    }

    /// The local login of `user` with [`PW`]: the access token.
    fn login(&self, user: &str) -> String {
        let body = login_body(user);
        let r = self.ask(
            "POST",
            "/v1/auth/sessions",
            None,
            &[("content-type", "application/json")],
            body.as_bytes(),
        );
        assert_eq!(r.status, 201, "harness: login {user}: {}", r.body);
        r.json()["access_token"].as_str().unwrap().to_owned()
    }

    /// Reserves a one-byte plugin upload session as the administrator under `key`, through this test's own client: the
    /// open session's upload ID.
    pub(crate) fn reserve_upload(&self, key: &str) -> String {
        let reserve = json!({
            "artifact_kind": "plugin",
            "release": {"package_id": "p", "release_id": "r", "version": "1.0.0"},
            "expected_digest": format!("sha256:{}", one_byte_digest()),
            "total_size": 1
        })
        .to_string();
        let r = self.ask(
            "POST",
            nv_stx_mgmt_api::package::UPLOADS_PATH,
            Some(Who::Admin),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            reserve.as_bytes(),
        );
        assert_eq!(r.status, 201, "harness: reserve {key}: {}", r.body);
        r.json()["upload_id"].as_str().unwrap().to_owned()
    }

    /// Reserves, sends and completes a one-byte upload as the administrator, then waits (bounded) for its operation to
    /// be terminal, so `operations list|show` answer the same body to the CLI and to the oracle: the upload ID and the
    /// operation ID.
    fn one_operation(&self) -> (String, String) {
        use nv_stx_mgmt_api::package::{CHUNK_SHA256_HEADER, UPLOADS_PATH};
        let digest = one_byte_digest();
        let id = self.reserve_upload("ik_nodee2ereserve0000000001");
        let r = self.ask(
            "PUT",
            &format!("{UPLOADS_PATH}/{id}/chunks/0"),
            Some(Who::Admin),
            &[
                ("idempotency-key", "ik_nodee2echunk00000000001"),
                (CHUNK_SHA256_HEADER, &digest),
            ],
            b"x",
        );
        assert_eq!(r.status, 200, "harness: chunk: {}", r.body);
        let r = self.ask(
            "POST",
            &format!("{UPLOADS_PATH}/{id}/complete"),
            Some(Who::Admin),
            &[("idempotency-key", "ik_nodee2ecomplete000000001")],
            b"",
        );
        assert_eq!(r.status, 202, "harness: complete: {}", r.body);
        let op = r.json()["operation_id"].as_str().unwrap().to_owned();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let r = self.ask(
                "GET",
                &format!("/v1/operations/{op}"),
                Some(Who::Admin),
                &[],
                b"",
            );
            assert_eq!(r.status, 200, "harness: operation {op}: {}", r.body);
            let state = r.json()["state"].as_str().unwrap_or_default().to_owned();
            if matches!(state.as_str(), "succeeded" | "failed" | "cancelled") {
                return (id, op);
            }
            assert!(
                Instant::now() < deadline,
                "harness: operation {op} still {state} after 30 s (NO DATA)"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The SHA-256 of the one byte every harness upload carries (`x`), lowercase hex.
fn one_byte_digest() -> String {
    nv_stx_package::sha256(b"x")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The agent half, on its own thread for the life of the test binary: identity, claim host, claim, listener.
fn serve_forever(dir: &Path, tx: &std::sync::mpsc::Sender<(SocketAddr, PathBuf, String, String)>) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let id = node_identity(&dir.join("node"));
        let host = wired_host(dir, &id);
        let restricted = claim_in_process(&host).await;
        let l = listener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let addr = l.local_addr().unwrap();
        let cfg = listener::tls_config(Arc::clone(&id.leaf)).unwrap();
        tokio::spawn(listener::serve(
            vec![l],
            cfg,
            host,
            session::Authority::Node,
        ));
        tx.send((addr, id.ca_file.clone(), id.node_id.to_text(), restricted))
            .unwrap();
        // the identity (its journal flock) and the listener live as long as the test binary
        std::future::pending::<()>().await;
        drop(id);
    });
}

/// A fresh node identity under `root` (the journal flock retry is `listener/tests.rs`'s).
pub(crate) fn node_identity(root: &Path) -> NodeIdentity {
    let now = UnixTime::now().as_secs();
    let lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7443);
    for _ in 0..500 {
        match identity::start(root, &identity::sans(&[lo]), now) {
            Err(identity::IdentityError::Journal(s)) if s.contains("another writer") => {
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r.unwrap(),
        }
    }
    panic!("harness: the journal stayed locked (NO DATA)");
}

/// The bare claim host over `id`'s journal.
pub(crate) fn bare_host(id: &NodeIdentity) -> ClaimHost {
    let j: Arc<Mutex<dyn Journal>> = id.journal.clone();
    ClaimHost::open(j, id.node_id, WALL_ORIGIN_MS).unwrap().0
}

/// The development-mode state machine over `id`'s journal and identity floors, opened as `lifecycle/serve.rs` opens it
/// (not a dedicated card; its development root under `dir`), for `agent.admin.local` (S2.19 plan slice 15).
pub(crate) fn dev_mode(id: &NodeIdentity, dir: &Path) -> Arc<crate::devmode::DevMode> {
    let j: Arc<Mutex<dyn Journal>> = id.journal.clone();
    Arc::new(
        crate::devmode::DevMode::open(
            id.floors.clone(),
            j,
            *id.node_id.as_bytes(),
            false,
            WALL_ORIGIN_MS,
            dir.join("dev-identity"),
        )
        .unwrap(),
    )
}

/// The generic-host platform facts the stack's package store verifies against (the signed packages target them).
pub(crate) fn host_facts() -> nv_stx_package::PlatformFacts {
    nv_stx_package::PlatformFacts {
        deployment_profile: nv_stx_package::DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        cpu_features: Vec::new(),
        glibc: "2.35".to_owned(),
        kernel: "6.8".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: BTreeMap::new(),
        installed_dependencies: Vec::new(),
        vendor_linked_dependencies: Vec::new(),
    }
}

/// The claim host with the stores the node and system verbs read, as `lifecycle/serve.rs` wires them on a generic host.
fn wired_host(dir: &Path, id: &NodeIdentity) -> Arc<ClaimHost> {
    use nv_stx_config::bootstrap::{PresetRef, Resources, Topology};
    use nv_stx_package::DeploymentProfile;
    use nv_stx_platform::ownership::{Registry, RegistryGuard, m0_baseline};
    let facts = host_facts();
    let packages = dir.join("packages");
    std::fs::create_dir_all(&packages).unwrap();
    std::fs::create_dir_all(dir.join("trust")).unwrap();
    let j: Arc<Mutex<dyn Journal>> = id.journal.clone();
    let staging = std::num::NonZeroU64::new(STAGING_BUDGET).unwrap();
    let store = crate::mgmt::package::PackageHost::open_with_budget(
        &packages,
        dir.join("trust/policy.json"),
        facts.clone(),
        WALL_ORIGIN_MS,
        Arc::clone(&j),
        staging,
    )
    .unwrap();
    let footprint = crate::footprint::FootprintHost::start(Arc::new(NoHostSources), facts);
    let snapshot = crate::lifecycle::facts::ProbeSnapshot {
        deployment_profile: DeploymentProfile::GenericHost,
        host_class: Some("generic-x86_64-nvme".to_owned()),
        triple: "x86_64-unknown-linux-gnu".to_owned(),
        os: "ubuntu-22.04".to_owned(),
        kernel: "6.8.0".to_owned(),
        ..Default::default()
    };
    let at = nv_stx_topology::report::ObservedAt {
        boot_id: [0xb0; 16],
        monotonic_ns: 0,
        wall_clock_advisory: Some(WALL_ORIGIN_MS),
    };
    let inventory = crate::mgmt::inventory::InventoryFacts::from_startup(
        &snapshot,
        8 << 30,
        vec!["lo".to_owned()],
        1,
        at,
    );
    Arc::new(
        bare_host(id)
            .with_packages(Some(Arc::new(store)))
            .with_footprint(Some(Arc::new(footprint)))
            .with_ownership(Some(Arc::new(RegistryGuard::new(Registry::with_records(
                m0_baseline(),
            )))))
            .with_topology(Some(local::NodeTopologySource {
                instance_label: "node-e2e-1".to_owned(),
                deployment_profile: DeploymentProfile::GenericHost,
                tags: Topology {
                    site: Some("site-a".to_owned()),
                    rack: Some("rack-1".to_owned()),
                    server: Some("server-1".to_owned()),
                    power_domain: Some("feed-a".to_owned()),
                },
            }))
            .with_resource_policy(Some(Resources {
                preset: PresetRef {
                    name: "empty-core".to_owned(),
                    revision: std::num::NonZeroU32::new(2).unwrap(),
                },
                state_budget_bytes: std::num::NonZeroU64::new(1 << 30).unwrap(),
                staging_budget_bytes: staging,
            }))
            .with_inventory(Some(inventory))
            // S2.19 plan slice 15: the export-sink configuration, folded from the same journal (as lifecycle/serve.rs)
            .with_observability(Some(Arc::new(
                crate::mgmt::observability_store::ObservabilityHost::open(
                    Arc::clone(&j),
                    WALL_ORIGIN_MS,
                )
                .unwrap(),
            ))),
    )
}

/// Footprint inputs that read nothing (every field `unavailable` with its reason, the clocks fixed), so two reads of
/// the report are equal.
struct NoHostSources;

impl crate::footprint::FootprintSources for NoHostSources {
    fn read_file(&self, _: &Path) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }
    fn systemctl_show(&self, _: &str, _: &[&str]) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }
    fn dir_apparent_size(&self, _: &Path) -> Result<u64, &'static str> {
        Err("missing")
    }
    fn monotonic_ms(&self) -> Option<u64> {
        Some(5_000)
    }
    fn wall_unix_millis(&self) -> Option<u64> {
        Some(1_762_300_000_000)
    }
    fn path_exists(&self, _: &Path) -> bool {
        false
    }
}

/// The local login body of `user` with [`PW`].
pub(crate) fn login_body(user: &str) -> String {
    json!({"mechanism": "local", "username": user, "password": PW}).to_string()
}

/// The claim body for `admin` with [`PW`].
pub(crate) fn claim_request(key: &str) -> Vec<u8> {
    let body = json!({"admin": "admin", "password": PW}).to_string();
    format!(
        "POST /local/v1/node/claim HTTP/1.1\r\nidempotency-key: {key}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// One request to `agent.mgmt.local`'s routes as peer `uid`, in process (`local::respond`): status and body.
pub(crate) async fn ask_local(host: &Arc<ClaimHost>, uid: u32, req: &[u8]) -> (u16, String) {
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let h = Arc::clone(host);
    let task = tokio::spawn(async move { local::respond(&mut server, uid, &h).await });
    client.write_all(req).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    split(&out)
}

/// One request to `agent.mgmt`'s routes, in process (`session::respond_peer`): status and body.
pub(crate) async fn ask_mgmt(host: &Arc<ClaimHost>, req: &[u8]) -> (u16, String) {
    let (mut client, mut server) = tokio::io::duplex(256 * 1024);
    let h = Arc::clone(host);
    let task = tokio::spawn(async move {
        session::respond_peer(
            &mut server,
            vec![4, 127, 0, 0, 1],
            &h,
            session::Authority::Node,
            None,
        )
        .await;
    });
    client.write_all(req).await.unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    task.await.unwrap();
    split(&out)
}

fn split(out: &[u8]) -> (u16, String) {
    let text = String::from_utf8(out.to_vec()).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (
        head.get(9..12).unwrap_or("0").parse().unwrap_or(0),
        body.to_owned(),
    )
}

/// The administrator claim by uid 0 (harness setup): the restricted session's access token.
async fn claim_in_process(host: &Arc<ClaimHost>) -> String {
    let (status, body) = ask_local(host, 0, &claim_request("ik_nodee2eclaim00000000001")).await;
    assert_eq!(status, 201, "harness: claim failed: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    v["session"]["access_token"].as_str().unwrap().to_owned()
}

/// One request over a client built only from SEAM-13's `mgmt_client_config` pinned by `pin`; the whole answer.
fn tls_exchange(addr: SocketAddr, pin: MgmtPin, req: &[u8]) -> Reply {
    let mut cfg = mgmt_client_config(pin).unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let conn =
        rustls::ClientConnection::new(Arc::new(cfg), ServerName::IpAddress(addr.ip().into()))
            .unwrap();
    let tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(req).unwrap();
    let mut out = Vec::new();
    // the agent closes after one answer; a close without close_notify still leaves the whole answer read
    let _ = tls.read_to_end(&mut out);
    let text = String::from_utf8(out).unwrap();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("oracle: no HTTP answer: {text:?}"));
    Reply {
        status: head[9..12].parse().unwrap(),
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

/// Runs `bin` with `args`, its profile and state directories under `dir`, `stdin` piped in when given.
pub(crate) fn run(bin: &Path, dir: &Path, args: &[&str], stdin: Option<&str>) -> Ran {
    let mut child = Command::new(bin)
        .args(args)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("harness: cannot run {}: {e}", bin.display()));
    if let Some(text) = stdin {
        let mut i = child.stdin.take().unwrap();
        i.write_all(text.as_bytes()).unwrap();
    }
    let o = child.wait_with_output().unwrap();
    Ran {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// The built `nv-stxctl`, for a test that runs it against its own agent.
pub(crate) fn ctl_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| build_bin("nv-stxctl", "nv-stxctl"))
}

/// Writes `text` to a new file created 0600.
pub(crate) fn write_secret(path: &Path, text: &str) {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

/// A new, empty directory under the system temporary directory.
pub(crate) fn tmp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-node-e2e-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// An admissible (pre-release) trust policy at `generation` whose publisher key is also its root, from the shipped
/// fixture with a non-reserved key ID (as `package/tests.rs`'s `admissible_policy_json`). S2.19 plan slice 15 part
/// (ii): it also lists `nvx`'s ephemeral publisher and builder keys, and its freshness window holds the package store's
/// clock ([`FRESH_FROM_S`]).
pub(crate) fn policy_json(generation: u64, nvx: &super::nvx_fixture::Fixtures) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/formats/fixtures/artifact/policy-pre-release-with-fixture-key.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["publishers"][0]["keys"][0]["key_id"] = json!("node-e2e-publisher-1");
    v["roots"] = v["publishers"][0]["keys"].clone();
    v["publishers"]
        .as_array_mut()
        .unwrap()
        .push(nvx.publisher.clone());
    v["builders"] = json!([nvx.builder]);
    v["freshness"]["issued_at_s"] = json!(FRESH_FROM_S);
    v["freshness"]["expires_at_s"] = json!(FRESH_FROM_S + 86_400);
    v["generation"] = json!(generation);
    serde_json::to_vec(&v).unwrap()
}

/// The exit code SEAM-20 §3.26 gives error kind `kind` (effect `none`): the one row of
/// `schemas/errors/cli-exit-codes.v1.toml` whose `kinds` names it.
pub(crate) fn exit_for(kind: &str) -> i32 {
    let rows: Vec<(i32, Vec<String>)> = EXIT_TOML
        .lines()
        .map(str::trim)
        .filter_map(|l| {
            let rest = l.strip_prefix("{ code = ")?;
            let code = rest.split(',').next()?.trim().parse().ok()?;
            // `kinds` (rule 5), and `effect_kinds` of a row whose effect is `none` (rule 3: transport_failure, 13)
            let list = |name: &str| -> Vec<String> {
                l.split_once(&format!(" {name} = ["))
                    .and_then(|(_, r)| r.split_once(']'))
                    .map(|(k, _)| {
                        k.split(',')
                            .map(|k| k.trim().trim_matches('"').to_owned())
                            .filter(|k| !k.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let mut kinds = list("kinds");
            if l.contains("effect = \"none\"") {
                kinds.extend(list("effect_kinds"));
            }
            Some((code, kinds))
        })
        .collect();
    assert!(rows.len() >= 16, "harness: the exit table did not parse");
    let hits: Vec<i32> = rows
        .iter()
        .filter(|(_, k)| k.iter().any(|x| x == kind))
        .map(|(c, _)| *c)
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "harness: kind {kind} in {} exit rows",
        hits.len()
    );
    hits[0]
}

/// Builds binary `bin` of `package` once with the cargo that runs the tests (`$CARGO`, the same target directory) and
/// returns the executable cargo names in its `compiler-artifact` message (never a guessed `target/debug` path). cargo
/// releases the build-directory lock before it runs test binaries, so the nested build does not wait on the outer one.
/// Bounded by [`BUILD_TIMEOUT`]; a timeout or a failure PANICS (never a skip).
pub(crate) fn build_bin(package: &str, bin: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let started = Instant::now();
    let mut child = Command::new(&cargo)
        .current_dir(&root)
        .args([
            "build",
            "--offline",
            "--locked",
            "-p",
            package,
            "--bin",
            bin,
            "--message-format=json-render-diagnostics",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("nested build: cannot run {cargo:?} build: {e}"));
    // both pipes drained on their own threads, so a chatty build never blocks on a full pipe
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out.read_to_string(&mut s);
        s
    });
    let err_t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if started.elapsed() > BUILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            let tail = err_t.join().unwrap_or_default();
            panic!(
                "nested build: `cargo build -p {package}` passed {BUILD_TIMEOUT:?} (a deadlock on the target \
                 directory lock or a stalled build); stderr tail:\n{}",
                tail_of(&tail, 40)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let stdout = out_t.join().unwrap();
    let stderr = err_t.join().unwrap();
    assert!(
        status.success(),
        "nested build: `cargo build -p {package}` failed ({status}):\n{}",
        tail_of(&stderr, 60)
    );
    let exe = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["target"]["name"] == bin)
        .filter(|m| {
            m["target"]["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "bin"))
        })
        .find_map(|m| m["executable"].as_str().map(PathBuf::from))
        .unwrap_or_else(|| {
            panic!(
                "nested build: cargo named no {bin} executable in its compiler-artifact messages"
            )
        });
    assert!(
        exe.is_file(),
        "nested build: {} is not a file",
        exe.display()
    );
    tracing::info!(
        package,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "nested build done"
    );
    exe
}

fn tail_of(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}
