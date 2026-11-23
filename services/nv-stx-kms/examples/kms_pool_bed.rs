//! Test tooling (WP-M0-20 task 4c slice 2b): a running development `nv-stx-kms serve` with pool DEKs, for another
//! package's end-to-end test. nv-stx-storage's `provider-cp-011` test builds this example and the `nv-stx-kms` binary
//! (nested `cargo build`, `--features dev-admission-signers`), runs it, and drives storage's real CP-011 sealer and
//! opener against the KMS it starts: the same bed as `tests/client_e2e.rs` (`bed_with(.., POOL, true)`), here as a
//! process because a test of another package cannot include this package's fixtures.
//!
//! `kms_pool_bed <serve-binary> <out-dir>`: writes the development genesis (`local-software` custody, a pool BEP of the
//! domain, `src/test_fixtures.rs`), a scratch development root with the KMS leaf and a storage client leaf on the
//! genesis node, a fixture admission signer and the storage client's development decision (audience `peers` and
//! `kms`), starts serve with its officer share on an inherited descriptor (SEAM-22 INV-KMS-13) and waits for `READY=1`.
//! Then it writes into `out-dir` what a storage client needs (`root.der`, `client.der`, `client.key` 0600, a scratch
//! PKCS#8 test key that only this bed's root certifies, `admission.cose`, and `bed.txt`: one `name=hex` line per ID),
//! prints `READY` on stdout and serves until its stdin closes, when it stops serve and removes its scratch directory.
//!
//! (S4.3 PR-B) While it serves, each stdin line is one offline change to the authority's key state, applied with serve
//! stopped (SIGTERM, then the state store opened with the officer share as serve opens it) and serve restarted on the
//! same socket: `rotate` adds the genesis key's next version (`Active`; the previous one becomes `DecryptOnly`, SEAM-22
//! INV-KMS-20), a fresh KEK wrapped under the namespace's NRK; `retire <n>` moves version `n` from `DecryptOnly` to
//! `Retired`. The bed answers `OK` once serve is back at `READY=1`, or `ERR <reason>` with serve still restarted.
//! Never packaged (SEAM-01 INV-WS-50): an example, built only on request.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test tooling

#[allow(dead_code)]
#[path = "../src/test_fixtures.rs"]
mod test_fixtures;

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevLeaf, DevRoot, dev_cluster, dev_svc_uri, pop_message};
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;

use test_fixtures::{AdmissionFixture, Genesis, Scratch, genesis, pem, write_file};

/// The development genesis in `local-software` custody with pool DEKs (`tests/client_e2e.rs` `POOL`).
const POOL: Genesis = Genesis {
    software: true,
    pool: true,
    ..Genesis::test_default()
};
/// Bound on serve's start (state load, TLS inputs, bind).
const READY_WITHIN: Duration = Duration::from_secs(30);

#[allow(
    clippy::disallowed_methods,
    reason = "the leaves must be valid on the clock rustls verifies them with"
)]
fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn dev_leaf(root: &DevRoot, node: &NodeId, role: ServiceRole) -> (DevLeaf, Vec<u8>) {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref()).unwrap();
    let nonce = root.nonce().unwrap();
    let pop = key
        .sign(&rng, &pop_message(root.trust_domain(), node, role, &nonce))
        .unwrap();
    let leaf = root
        .issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            node,
            role,
            &nonce,
            IssueTime(now_s()),
        )
        .unwrap();
    (leaf, doc.as_ref().to_vec())
}

/// The running binary; killed and reaped on drop.
struct Serve(Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Serve {
    /// Stops serve with SIGTERM (it removes its socket and closes the state store) and reaps it; killed past 10 s.
    fn stop(&mut self) {
        let pid = rustix::process::Pid::from_child(&self.0);
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The name of group `gid` in `/etc/group` (serve's `--client-group` takes a name).
fn group_name(gid: u32) -> String {
    let text = fs::read_to_string("/etc/group").unwrap();
    text.lines()
        .find_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let _pw = f.next()?;
            (f.next()?.parse::<u32>().ok()? == gid).then(|| name.to_owned())
        })
        .unwrap_or_else(|| panic!("harness: gid {gid} has no /etc/group entry"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Exactly 32 lowercase hex digits, as 16 bytes; anything else is `None`.
fn id16_hex(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// `scope=<tenant 32 hex>:<namespace 32 hex>` as (tenant, namespace); anything else is `None`.
fn scope_arg(arg: &str) -> Option<([u8; 16], [u8; 16])> {
    let (tenant, namespace) = arg.strip_prefix("scope=")?.split_once(':')?;
    Some((id16_hex(tenant)?, id16_hex(namespace)?))
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let (Some(serve_bin), Some(out)) = (args.next(), args.next()) else {
        panic!(
            "usage: kms_pool_bed <serve-binary> <out-dir> [manifest-auth|manifest-auth-revoked] \
             [second-bep] [scope=<tenant32hex>:<ns32hex>]"
        );
    };
    // S4.12b C2b-2: with `manifest-auth` the genesis also holds the domain's manifest-auth working key (storage's
    // stripe-descriptor tag key); `manifest-auth-revoked` revokes version 1 of each lineage; `scope=` pins the
    // domain's namespace scope (otherwise random); (S4.10d) `second-bep` adds a second BEP of the domain; each option
    // at most once
    let mut genesis_of = POOL;
    let (mut option, mut scope) = (false, false);
    let mut other_namespace = false;
    for arg in args {
        let arg = arg
            .to_str()
            .unwrap_or_else(|| panic!("kms_pool_bed: unknown option {arg:?}"));
        match arg {
            "manifest-auth" | "manifest-auth-revoked" if !option => {
                option = true;
                genesis_of.manifest_auth = true;
                genesis_of.revoke_v1 = arg == "manifest-auth-revoked";
            }
            // (S4.10c) `other-namespace`: bed.txt also names namespace B of the pool genesis (assigned to this instance,
            // so its storage session is admitted) and B's object-record security domain; off by default
            "other-namespace" if !other_namespace => other_namespace = true,
            "second-bep" if !genesis_of.second_bep => genesis_of.second_bep = true,
            _ if !scope && arg.starts_with("scope=") => {
                scope = true;
                genesis_of.scope = Some(
                    scope_arg(arg)
                        .unwrap_or_else(|| panic!("kms_pool_bed: malformed option {arg}")),
                );
            }
            other => panic!("kms_pool_bed: unknown option {other}"),
        }
    }
    let out = PathBuf::from(out);
    let scratch = Scratch::new("pool-bed");
    let dir = scratch.0.clone();
    let mkdir = |name: &str| {
        let p = dir.join(name);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    };
    let state_dir = mkdir("state");
    let fixture = genesis(&state_dir, genesis_of);
    let pool = fixture.pool.expect("a pool genesis");
    let ausk_public = dir.join("ausk.pub");
    write_file(&ausk_public, &fixture.ausk_public, 0o644);
    assert_eq!(fixture.shares.len(), 1, "harness: a 1-of-1 genesis");
    let share = dir.join("share-0");
    write_file(&share, &fixture.shares[0], 0o600);
    let root = DevRoot::create(&dir.join("dev-identity"), IssueTime(now_s())).unwrap();
    let node = NodeId::from_bytes(fixture.node).unwrap();
    let (kms_leaf, kms_key) = dev_leaf(&root, &node, ServiceRole::Kms);
    let (client_leaf, client_key) = dev_leaf(&root, &node, ServiceRole::Storage);
    let cert_chain = dir.join("chain.pem");
    write_file(
        &cert_chain,
        pem("CERTIFICATE", kms_leaf.cert_der.as_ref()).as_bytes(),
        0o644,
    );
    let key_file = dir.join("key.pem");
    write_file(&key_file, pem("PRIVATE KEY", &kms_key).as_bytes(), 0o600);
    let client_ca = dir.join("client-ca.pem");
    write_file(
        &client_ca,
        pem("CERTIFICATE", root.certificate().as_ref()).as_bytes(),
        0o644,
    );
    let runtime = mkdir("run");
    fs::set_permissions(
        &runtime,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let socket = runtime.join("kms").join("local.sock");
    let notify_path = dir.join("notify.sock");
    let notify = UnixDatagram::bind(&notify_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let own = fs::metadata(&dir).unwrap();
    let cluster = *dev_cluster(&node).unwrap().as_bytes();
    let adm = AdmissionFixture::new(root.trust_domain(), cluster);
    let signers_file = dir.join("signers.cbor");
    write_file(&signers_file, &adm.signers_file(), 0o644);
    let client_spki_sha256 = leaf_spki_sha256(client_leaf.cert_der.as_ref()).unwrap();
    // storage's decision as the bed mints it: development, audience `peers` and `kms`, bound to the client leaf
    let mut d = adm.decision(fixture.node, ServiceRole::Storage, client_spki_sha256);
    d.common.audience = vec!["peers".to_owned(), "kms".to_owned()];
    let admission = adm.sign(&d);
    let start_serve = || {
        // SEAM-22 INV-KMS-13: the share reaches serve only on an inherited descriptor, never as an argument
        let child = Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"share=$1; shift; exec "$0" "$@" 3<"$share""#)
            .arg(&serve_bin)
            .arg(&share)
            .arg("serve")
            .arg("--state-dir")
            .arg(&state_dir)
            .arg("--ausk-public")
            .arg(&ausk_public)
            .args(["--share-fd", "3"])
            .args(["--separation", "dpu"])
            .arg("--cert-chain")
            .arg(&cert_chain)
            .arg("--key-file")
            .arg(&key_file)
            .arg("--client-ca")
            .arg(&client_ca)
            .args(["--client-uid", &own.uid().to_string()])
            .args(["--client-group", &group_name(own.gid())])
            .arg("--socket")
            .arg(&socket)
            .arg("--admission-signers")
            .arg(&signers_file)
            .arg("--admission-trust-domain")
            .arg(root.trust_domain())
            .arg("--admission-cluster-id")
            .arg(hex(&cluster))
            .env("NOTIFY_SOCKET", &notify_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut serve = Serve(child);
        let started = Instant::now();
        let mut buf = [0u8; 256];
        loop {
            match notify.recv(&mut buf) {
                Ok(n) if buf[..n].split(|b| *b == b'\n').any(|l| l == b"READY=1") => break,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => panic!("harness: NOTIFY_SOCKET: {e}"),
            }
            if let Some(status) = serve.0.try_wait().unwrap() {
                panic!("nv-stx-kms serve exited before READY=1: {status}");
            }
            assert!(
                started.elapsed() < READY_WITHIN,
                "harness: no READY=1 from serve within {READY_WITHIN:?}"
            );
        }
        assert!(
            fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket(),
            "kms.local is bound before READY=1"
        );
        serve
    };
    let mut serve = start_serve();
    let put =
        |name: &str, bytes: &[u8], mode: u32| write_file(&Path::new(&out).join(name), bytes, mode);
    put("root.der", root.certificate().as_ref(), 0o644);
    put("client.der", client_leaf.cert_der.as_ref(), 0o644);
    put("client.key", &client_key, 0o600);
    put("admission.cose", &admission, 0o644);
    let sd = fixture
        .domain
        .security_domain()
        .expect("an object-record domain names its security domain");
    let kms_uri = dev_svc_uri(root.trust_domain(), &node, ServiceRole::Kms).unwrap();
    let lines = [
        format!("node={}", hex(&fixture.node)),
        format!("instance={}", hex(&fixture.instance)),
        format!("tenant={}", hex(fixture.scope.tenant.as_bytes())),
        format!("namespace={}", hex(fixture.scope.namespace.as_bytes())),
        format!("security_domain={}", hex(sd.as_bytes())),
        format!("bep={}", hex(pool.bep.as_bytes())),
        format!("other_bep={}", hex(pool.other_bep.as_bytes())),
        // S4.10c: namespace B and its own object-record security domain, with `other-namespace` (empty otherwise)
        format!(
            "other_tenant={}",
            if other_namespace {
                hex(pool.other_scope.tenant.as_bytes())
            } else {
                String::new()
            }
        ),
        format!(
            "other_namespace={}",
            if other_namespace {
                hex(pool.other_scope.namespace.as_bytes())
            } else {
                String::new()
            }
        ),
        format!(
            "other_security_domain={}",
            pool.other_domain
                .security_domain()
                .filter(|_| other_namespace)
                .map(|d| hex(d.as_bytes()))
                .unwrap_or_default()
        ),
        format!("kms_uri={}", hex(kms_uri.as_bytes())),
        format!("socket={}", hex(socket.as_os_str().as_encoded_bytes())),
        // S4.12b C2b-2: the manifest-auth working key's lineage, when the genesis has one
        format!(
            "working_id={}",
            fixture
                .manifest_auth
                .as_ref()
                .map(|m| hex(m.working_id.as_bytes()))
                .unwrap_or_default()
        ),
        // S4.10d: the domain's second BEP, when the genesis has one
        format!(
            "second_bep={}",
            pool.second_bep
                .map(|b| hex(b.as_bytes()))
                .unwrap_or_default()
        ),
    ];
    put("bed.txt", lines.join("\n").as_bytes(), 0o644);
    let mut stdout = io::stdout();
    stdout.write_all(b"READY\n").unwrap();
    stdout.flush().unwrap();
    // serve until the test closes our stdin (or exits), applying each command line between a stop and a restart; then
    // `serve` and `scratch` drop: serve stopped, state removed
    let mut versions = 1u64;
    for line in io::stdin().lines() {
        let Ok(line) = line else { break };
        serve.stop();
        drop(serve);
        let answer = apply(&state_dir, &fixture, line.trim(), &mut versions);
        serve = start_serve();
        let reply = match answer {
            Ok(()) => "OK\n".to_owned(),
            Err(e) => format!("ERR {e}\n"),
        };
        stdout.write_all(reply.as_bytes()).unwrap();
        stdout.flush().unwrap();
    }
    drop(serve);
    drop(scratch);
}

/// (S4.3 PR-B) Applies one stdin command (module docs) to the stopped authority's state under `state_dir`; `versions`
/// is the genesis key's newest version, advanced by `rotate`.
fn apply(
    state_dir: &Path,
    f: &test_fixtures::Fixture,
    cmd: &str,
    versions: &mut u64,
) -> Result<(), String> {
    use nv_stx_kms_core::hierarchy::{KEY_LEN, kwp_ctx_v1_wrap};
    use nv_stx_kms_core::policy::{AuditIndex, KeyVersionState};
    use nv_stx_kms_core::seal::manifest::{PinnedKey, ReleaseFloor, UnsealManifest};
    use nv_stx_kms_core::seal::unseal::open_store;
    use nv_stx_kms_core::state::records::{KeyMaterialRef, WRAP_ALG_KMS_KWP_CTX_V1};
    use nv_stx_kms_core::state::{EntryContext, OpenOptions, VersionCreate};
    use nv_stx_kms_proto::keyref::{KeyRef, KeyVersion};
    use nv_stx_kms_proto::lease_types::AuthorityStamp;
    use nv_stx_kms_proto::registry::SigAlg;
    use nv_stx_types::id::{KeyAuthorityId, KmsMemberId};
    let m = UnsealManifest::from_cbe_bytes(
        &fs::read(state_dir.join("unseal/manifest.v1")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("{e:?}"))?;
    let signer = m
        .signatures
        .iter()
        .find(|s| s.sig_alg == SigAlg::EcdsaP384Sha384)
        .ok_or("no AuSK signature")?
        .signer_key_id;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: &f.ausk_public,
    }];
    let authority = KeyAuthorityId::from_bytes(m.authority_id.0).map_err(|e| format!("{e:?}"))?;
    let opts = OpenOptions::new(
        authority,
        ReleaseFloor {
            artifact_name: "nv-stx-kms".to_owned(),
            security_version: 1,
        },
    );
    let opened = open_store(
        &state_dir.join("state"),
        &opts,
        &pinned,
        &m,
        &f.all_shares(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let next = opened.applied.commit_index() + 1;
    let e = EntryContext {
        stamp: AuthorityStamp::new(1, next, KmsMemberId::from_bytes(f.member).unwrap()),
        audit: AuditIndex(next),
        now: test_fixtures::test_now(),
    };
    let mut words = cmd.split_whitespace();
    match (words.next(), words.next()) {
        (Some("rotate"), None) => {
            let n = *versions + 1;
            let kek = KeyRef::new(authority, f.domain, f.key_id, KeyVersion::new(n).unwrap());
            let mut material = zeroize::Zeroizing::new([0u8; KEY_LEN]);
            aws_lc_rs::rand::SecureRandom::fill(&SystemRandom::new(), material.as_mut_slice())
                .unwrap();
            let create = opened
                .roots
                .with_nrk(&f.scope, |nrk_ref, nrk| VersionCreate {
                    material: KeyMaterialRef::Software {
                        blob: kwp_ctx_v1_wrap(
                            nrk,
                            &test_fixtures::kek_ctx(&kek, nrk_ref),
                            material.as_slice(),
                        )
                        .unwrap(),
                    },
                    wrap_alg: WRAP_ALG_KMS_KWP_CTX_V1,
                    wrapped_under: Some(*nrk_ref),
                    export_permitted: true,
                })
                .ok_or("the namespace has no roots here")?;
            opened
                .store
                .add_version(&e, &f.scope, &f.key_id, &create)
                .map_err(|e| format!("{e:?}"))?;
            *versions = n;
            Ok(())
        }
        (Some("retire"), Some(v)) => {
            let v = KeyVersion::new(v.parse().map_err(|_| "a version number")?)
                .map_err(|e| format!("{e:?}"))?;
            opened
                .store
                .transition_version(&e, &f.scope, &f.key_id, v, KeyVersionState::Retired, None)
                .map_err(|e| format!("{e:?}"))?;
            Ok(())
        }
        _ => Err(format!("unknown command {cmd:?}")),
    }
}
