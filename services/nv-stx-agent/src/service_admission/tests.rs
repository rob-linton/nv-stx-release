//! WP-D3-17 B3: local development-leaf issuance on `agent.svcadmit.local`, against a real development card
//! (`devmode::tests::dev_card`: the host journal, the identity floors and a real `DevRoot::create` in a temporary
//! directory) and on the real socket (`bind_unix`, the kernel's `SO_PEERCRED`) wherever the peer matters.
//!
//! Each DENY has its PRESERVE. ALLOW: a peer whose uid maps to the KMS unit gets a nonce, sends its key and a valid
//! proof, and receives a leaf for exactly that key, naming role `kms` on this node, chained to the card's development
//! root (checked with nv-stx-identity's `VerifiedLeaf`, the §3.15 verifier). DENY: an unknown uid (before any byte is
//! read), the agent's own role, a requested role other than the mapped one, a proof over another nonce, role or node,
//! a reused nonce, outside development, a faulted root, a root replaced mid-exchange, malformed frames. The reply holds
//! only certificates: it is scanned for the root's PKCS#8 document and its private scalar, read from the root's store.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::dev_root::{DEV_ROOT_ROLES, dev_svc_uri, pop_message};
use nv_stx_identity::names::{LeafUsage, VerifiedLeaf};
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::svcadmit::NonceGrant;
use rustls::pki_types::{CertificateDer, UnixTime};

use super::*;
use crate::devmode::tests::{DevCard, NODE, ROOT, TmpDir, dev_card, dev_identity, request, tmp};

/// The development KMS unit (the production table's row).
const KMS: SupervisedUnit = SUPERVISED_UNITS[0];
/// A unit running the agent's own role (never in the production table).
const AGENT: SupervisedUnit = SupervisedUnit {
    unit: "nv-stx-agent.service",
    account: "nvstx-agent",
    role: ServiceRole::Agent,
};
/// A unit of a role in `DEV_ROOT_ROLES` but not in [`ISSUABLE_ROLES`].
const LB: SupervisedUnit = SupervisedUnit {
    unit: "nv-stx-lb.service",
    account: "nvstx-lb",
    role: ServiceRole::Lb,
};

fn node() -> NodeId {
    NodeId::from_bytes(NODE).unwrap()
}

fn my_uid() -> u32 {
    nv_stx_net::proc_ids::current().unwrap().euid
}

/// A service's fresh key (the service holds it; the agent sees only the point and the proof).
struct Svc(EcdsaKeyPair);

impl Svc {
    fn new() -> Svc {
        Svc(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
    }

    fn point(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    /// The issue request whose proof signs `pop_message(td, node, sign_role, nonce)`, naming `role` (0: none).
    fn ask(
        &self,
        td: &str,
        node: &NodeId,
        sign_role: ServiceRole,
        nonce: &[u8; NONCE_LEN],
        role: u32,
    ) -> IssueRequest {
        let msg = pop_message(td, node, sign_role, nonce);
        IssueRequest {
            public_key: self.point(),
            pop: self
                .0
                .sign(&SystemRandom::new(), &msg)
                .unwrap()
                .as_ref()
                .to_vec(),
            role,
        }
    }

    /// The valid request of the KMS unit's service on this node, naming no role.
    fn kms(&self, td: &str, nonce: &[u8; NONCE_LEN]) -> IssueRequest {
        self.ask(td, &node(), ServiceRole::Kms, nonce, 0)
    }
}

/// A card under its own directory; `enter` puts it in `Development` (its root `Ready`).
fn card(tag: &str, enter: bool) -> (TmpDir, DevCard) {
    let d = tmp(&format!("svcadmit-{tag}"));
    let c = dev_card(&d.0, true);
    if enter {
        c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    }
    (d, c)
}

fn issuer(c: &DevCard, map: Vec<(u32, SupervisedUnit)>) -> Arc<LocalIssuer> {
    Arc::new(LocalIssuer::new(Arc::clone(&c.dev), node(), UnitSource::Fixed(map)).unwrap())
}

/// A runtime directory with `agent/` as the shipped unit makes it (`RuntimeDirectoryMode=0755`), and the group the
/// test process can give the socket (its own primary group).
fn runtime_dir(d: &TmpDir) -> (PathBuf, u32) {
    let run = d.0.join("run");
    std::fs::create_dir_all(run.join("agent")).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(run.join("agent"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let gid = std::fs::metadata(&run).unwrap().gid();
    (run, gid)
}

/// Binds the real socket and serves `n` connections as `serve` does (each joined), on a thread.
fn serve_n(
    d: &TmpDir,
    issuer: &Arc<LocalIssuer>,
    n: usize,
) -> (PathBuf, std::thread::JoinHandle<Vec<u32>>) {
    let (run, gid) = runtime_dir(d);
    let l = bind(&run, gid).unwrap();
    let path = l.path().to_path_buf();
    let issuer = Arc::clone(issuer);
    let h = std::thread::spawn(move || {
        let slots = Arc::new(AtomicUsize::new(0));
        let mut uids = Vec::new();
        for _ in 0..n {
            let (stream, cred) = l.accept().unwrap();
            uids.push(cred.uid());
            if let Some(t) = dispatch(stream, &cred, &issuer, &slots) {
                t.join().unwrap();
            }
        }
        uids
    });
    (path, h)
}

/// One whole frame from `c`: its kind, its body and its raw bytes.
fn read_raw(c: &mut StdUnixStream) -> (Kind, Vec<u8>, Vec<u8>) {
    let mut head = [0u8; HEADER_LEN];
    c.read_exact(&mut head).unwrap();
    assert_eq!(&head[..4], b"NVSA");
    assert_eq!(head[4], VERSION);
    let kind = Kind::from_code(head[5]).unwrap();
    let len = u16::from_be_bytes([head[6], head[7]]);
    assert!(len <= MAX_REPLY_BODY);
    let mut body = vec![0u8; usize::from(len)];
    c.read_exact(&mut body).unwrap();
    let mut whole = head.to_vec();
    whole.extend_from_slice(&body);
    (kind, body, whole)
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    /// The nonce, the trust domain and the node of a well-formed nonce reply.
    Nonce(NonceGrant),
    /// The chain and the raw reply frame.
    Issued(Vec<Vec<u8>>, Vec<u8>),
    Refused(String),
}

fn read_reply(c: &mut StdUnixStream) -> Reply {
    let (kind, body, whole) = read_raw(c);
    match kind {
        Kind::Nonce => {
            let n: NonceReply = decode_canonical(&body).unwrap();
            Reply::Nonce(n.grant().expect("a well-formed nonce reply"))
        }
        Kind::Issued => {
            let r: IssueReply = decode_canonical(&body).unwrap();
            Reply::Issued(r.chain, whole)
        }
        Kind::Refusal => Reply::Refused(decode_canonical::<RefusalBody>(&body).unwrap().code),
        k => panic!("the agent sent a request frame {k:?}"),
    }
}

fn refused(code: &str) -> Reply {
    Reply::Refused(code.to_owned())
}

/// After the last reply the agent has closed: nothing more is answered.
fn assert_closed(c: &mut StdUnixStream) {
    let mut rest = Vec::new();
    let _ = c.read_to_end(&mut rest);
    assert!(rest.is_empty(), "nothing more is answered: {rest:?}");
}

/// The whole exchange on one connection: the nonce request, then the request `make` builds from the nonce reply. Every
/// nonce reply names this node.
fn exchange_with(path: &Path, make: impl FnOnce(&NonceGrant) -> IssueRequest) -> Reply {
    let mut c = StdUnixStream::connect(path).unwrap();
    c.write_all(&encode_frame(Kind::NonceRequest, &NonceRequest {}).unwrap())
        .unwrap();
    let grant = match read_reply(&mut c) {
        Reply::Nonce(g) => g,
        other => {
            assert_closed(&mut c);
            return other;
        }
    };
    assert_eq!(grant.node, node(), "the nonce reply names this node");
    c.write_all(&encode_frame(Kind::IssueRequest, &make(&grant)).unwrap())
        .unwrap();
    let r = read_reply(&mut c);
    assert_closed(&mut c);
    r
}

/// [`exchange_with`], the request built from the nonce alone.
fn exchange(path: &Path, make: impl FnOnce(&[u8; NONCE_LEN]) -> IssueRequest) -> Reply {
    exchange_with(path, |g| make(&g.nonce))
}

/// The agent's clock as the leaf verifier's time.
fn at(c: &DevCard) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(c.dev.now_s()))
}

/// The independent check of an issued chain: exactly `[leaf, root]`, the root the card's own, the leaf for exactly
/// `point`, verifying to the root for serverAuth and clientAuth, its SAN URI 1 naming this trust domain, this node and
/// role `kms` with no qualifier (`dev_svc_uri`'s text).
fn assert_kms_leaf(c: &DevCard, chain: &[Vec<u8>], point: &[u8]) {
    let root = c.dev.dev_root().unwrap();
    assert_eq!(chain.len(), 2, "the leaf and the root certificate only");
    assert_eq!(
        chain[1].as_slice(),
        root.certificate().as_ref(),
        "the card's root"
    );
    let spki = leaf_spki(&chain[0]).unwrap();
    assert!(
        spki.ends_with(point),
        "the leaf certifies exactly the requested key"
    );
    let certs: Vec<CertificateDer<'_>> = chain
        .iter()
        .map(|b| CertificateDer::from(b.as_slice()))
        .collect();
    for usage in [LeafUsage::ServerAuth, LeafUsage::ClientAuth] {
        let v = VerifiedLeaf::verify(&certs[..1], &[root.certificate()], at(c), usage)
            .expect("the leaf chains to the card's development root");
        let uri = v.uri();
        assert_eq!(uri.trust_domain(), root.trust_domain());
        assert_eq!(uri.node(), node());
        assert_eq!(uri.role(), ServiceRole::Kms);
        assert_eq!(uri.qualifier(), None);
        assert_eq!(
            uri.to_string(),
            dev_svc_uri(root.trust_domain(), &node(), ServiceRole::Kms).unwrap()
        );
    }
}

/// The role list: a subset of `DEV_ROOT_ROLES`, never the agent's or the verifier's, and every production unit's role
/// in it (the production table is what `UnitSource::Passwd` reads).
#[test]
fn the_issuable_roles_are_dev_root_roles_and_never_the_agents() {
    for r in ISSUABLE_ROLES {
        assert!(DEV_ROOT_ROLES.contains(&r), "{r:?}");
        assert!(
            !matches!(r, ServiceRole::Agent | ServiceRole::Verifier),
            "{r:?}"
        );
    }
    for u in SUPERVISED_UNITS {
        assert!(ISSUABLE_ROLES.contains(&u.role), "{u:?}");
    }
    assert!(ISSUABLE_ROLES.contains(&ServiceRole::Kms));
}

/// ALLOW on the real socket: the test process's uid mapped to the KMS unit gets a nonce, sends its key and a proof
/// over `pop_message(trust domain, node, kms, nonce)`, and receives a leaf for exactly its key, role `kms` on this
/// node, chained to the card's root. Once with no role named, once naming `kms` (a confirmation, PRESERVE). The nonce
/// reply carries the root's trust domain and this node, and the proof is built from the reply alone.
#[test]
fn allow_a_kms_peer_gets_a_leaf_for_its_key_on_this_node() {
    let (d, c) = card("allow", true);
    let td = c.dev.dev_root().unwrap().trust_domain().to_owned();
    let (path, server) = serve_n(&d, &issuer(&c, vec![(my_uid(), KMS)]), 2);
    for role in [0, u32::from(ServiceRole::Kms.code())] {
        let svc = Svc::new();
        let r = exchange_with(&path, |g| {
            assert_eq!(
                g.trust_domain, td,
                "the nonce reply names the root's domain"
            );
            svc.ask(&g.trust_domain, &g.node, ServiceRole::Kms, &g.nonce, role)
        });
        let Reply::Issued(chain, _) = r else {
            panic!("role {role}: {r:?}");
        };
        assert_kms_leaf(&c, &chain, &svc.point());
    }
    assert_eq!(server.join().unwrap(), vec![my_uid(), my_uid()]);
}

/// The private root never leaves: the issued reply frame is exactly the encoding of `[leaf, root certificate]` (no
/// other field), and neither the root's PKCS#8 document nor its 32-byte private scalar, both read from the root's
/// store, appears anywhere in it. The scalar is found in the document first, so the scan is not vacuous.
#[test]
fn the_reply_carries_certificates_only_never_the_root_key() {
    let (d, c) = card("no-key", true);
    let root = c.dev.dev_root().unwrap();
    let td = root.trust_domain().to_owned();
    let (path, server) = serve_n(&d, &issuer(&c, vec![(my_uid(), KMS)]), 1);
    let svc = Svc::new();
    let Reply::Issued(chain, whole) =
        exchange(&path, |n| svc.ask(&td, &node(), ServiceRole::Kms, n, 0))
    else {
        panic!("not issued");
    };
    server.join().unwrap();
    assert_kms_leaf(&c, &chain, &svc.point());
    assert_eq!(
        whole,
        encode_frame(Kind::Issued, &IssueReply { chain }).unwrap(),
        "nothing but the two certificates"
    );
    let p8 = std::fs::read(dev_identity(&d.0).join("root.p8")).unwrap();
    // RFC 5915 ECPrivateKey inside the PKCS#8 document: version INTEGER 1, then the 32-byte privateKey OCTET STRING
    let at = p8
        .windows(5)
        .position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])
        .expect("the root's private scalar in its PKCS#8 document");
    let scalar = &p8[at + 5..at + 5 + 32];
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(!contains(&whole, &p8), "the root's PKCS#8 document");
    assert!(!contains(&whole, scalar), "the root's private scalar");
}

/// DENY on the real socket: a uid that is no supervised unit is refused at accept with `ID_ROLE_MISMATCH` while the
/// client has written nothing (the refusal arrives before any request), and the connection is closed: a request sent
/// afterwards is never answered. PRESERVE: the same uid mapped to the KMS unit is issued (the ALLOW above).
#[test]
fn deny_an_unknown_uid_is_refused_before_any_byte_is_read() {
    let (d, c) = card("unknown-uid", true);
    let (path, server) = serve_n(&d, &issuer(&c, vec![(my_uid().wrapping_add(1), KMS)]), 1);
    let mut s = StdUnixStream::connect(&path).unwrap();
    assert_eq!(read_reply(&mut s), refused("ID_ROLE_MISMATCH"));
    let _ = s.write_all(&encode_frame(Kind::NonceRequest, &NonceRequest {}).unwrap());
    assert_closed(&mut s);
    assert_eq!(server.join().unwrap(), vec![my_uid()]);
}

/// The `/etc/passwd` lines of a card with the service accounts.
const PASSWD_TEXT: &str = "root:x:0:0:root:/root:/bin/bash\n\
nvstx-agent:x:990:990::/var/lib/nv-stx/agent:/usr/sbin/nologin\n\
nvstx-kms:x:991:991::/nonexistent:/usr/sbin/nologin\n\
nvstx-lb:x:992:992::/nonexistent:/usr/sbin/nologin\n\
nvstx-tikv:x:993:993::/nonexistent:/usr/sbin/nologin\n\
operator:x:1000:1000::/home/operator:/bin/bash\n";

/// DENY (ported from #1511): the peer → unit map refuses every uid that is not exactly one supervised unit's: an
/// unknown uid, the agent's, root's, a uid two units share (TiKV and PD run as one account), an account listed twice,
/// a uid another account shares, a unit whose account is not installed; over a passwd file root and the overflow uid
/// are refused before it is read, and an unreadable file maps nothing. PRESERVE: `nvstx-kms`'s uid is the KMS unit.
/// The socket's enabling condition reads the same file: no KMS account, no socket.
#[test]
fn deny_the_peer_map_refuses_every_uid_that_is_not_exactly_one_unit() {
    let entries = crate::accounts::parse_passwd(PASSWD_TEXT).unwrap();
    let tikv = SupervisedUnit {
        unit: "nv-stx-tikv.service",
        account: "nvstx-tikv",
        role: ServiceRole::MetadataTikv,
    };
    let pd = SupervisedUnit {
        unit: "nv-stx-pd.service",
        account: "nvstx-tikv",
        role: ServiceRole::MetadataPd,
    };
    let table = [KMS, LB, tikv, pd];
    assert_eq!(unit_of_uid(&entries, &table, 991), Some(KMS));
    assert_eq!(unit_of_uid(&entries, &table, 992), Some(LB));
    for uid in [0, 990, 993, 1000, 4242] {
        assert_eq!(unit_of_uid(&entries, &table, uid), None, "uid {uid}");
    }
    assert_eq!(unit_of_uid(&entries, &SUPERVISED_UNITS, 991), Some(KMS));
    assert_eq!(unit_of_uid(&entries, &SUPERVISED_UNITS, 992), None);
    let twice = format!("{PASSWD_TEXT}nvstx-kms:x:995:995::/nonexistent:/usr/sbin/nologin\n");
    let entries = crate::accounts::parse_passwd(&twice).unwrap();
    assert_eq!(unit_of_uid(&entries, &table, 991), None);
    assert_eq!(unit_of_uid(&entries, &table, 995), None);
    let shared = format!("{PASSWD_TEXT}evil:x:991:991::/tmp:/bin/sh\n");
    let entries = crate::accounts::parse_passwd(&shared).unwrap();
    assert_eq!(unit_of_uid(&entries, &table, 991), None);
    let absent = PASSWD_TEXT.replace("nvstx-kms:", "nvstx-kmx:");
    let entries = crate::accounts::parse_passwd(&absent).unwrap();
    assert_eq!(unit_of_uid(&entries, &table, 991), None);

    let (d, c) = card("passwd", true);
    let file = d.0.join("passwd");
    std::fs::write(&file, PASSWD_TEXT).unwrap();
    let over = |p: &Path| {
        LocalIssuer::new(Arc::clone(&c.dev), node(), UnitSource::Passwd(p.to_owned())).unwrap()
    };
    let i = over(&file);
    assert_eq!(i.unit_for(991), Ok(KMS));
    assert_eq!(i.unit_for(992), Err(Refusal::Unsupervised));
    assert_eq!(i.unit_for(0), Err(Refusal::Unsupervised));
    let overflow = nv_stx_net::proc_ids::current().unwrap().overflow;
    assert_eq!(i.unit_for(overflow), Err(Refusal::Unsupervised));
    assert!(UnitSource::Passwd(file.clone()).any_installed());
    assert_eq!(
        over(&d.0.join("absent")).unit_for(991),
        Err(Refusal::Unsupervised)
    );
    assert!(!UnitSource::Passwd(d.0.join("absent")).any_installed());
    let no_kms = d.0.join("passwd-no-kms");
    std::fs::write(&no_kms, &absent).unwrap();
    assert!(
        !UnitSource::Passwd(no_kms).any_installed(),
        "no supervised account: no socket"
    );
}

/// DENY: a peer whose unit runs the agent's own role, or a role outside [`ISSUABLE_ROLES`] (lb), is refused at accept
/// on the real socket, before anything is read; `issue` itself refuses such a unit too (defence in depth: nothing is
/// issued even past the accept check, and the nonce stays unspent, so the PRESERVE issues on it). PRESERVE: the KMS
/// unit on the same card is issued.
#[test]
fn deny_the_agent_role_and_any_unlisted_role() {
    let (d, c) = card("agent-role", true);
    let td = c.dev.dev_root().unwrap().trust_domain().to_owned();
    for unit in [AGENT, LB] {
        let i = issuer(&c, vec![(my_uid(), unit)]);
        assert_eq!(i.unit_for(my_uid()), Err(Refusal::RoleNotIssuable));
        let (root, nonce) = i.nonce().unwrap();
        let svc = Svc::new();
        let ask = svc.ask(&td, &node(), unit.role, &nonce, 0);
        assert_eq!(
            i.issue(unit, &root, &nonce, &ask),
            Err(Refusal::RoleNotIssuable),
            "{unit:?}"
        );
        let kms = issuer(&c, vec![(my_uid(), KMS)]);
        let chain = kms
            .issue(KMS, &root, &nonce, &svc.kms(&td, &nonce))
            .unwrap();
        assert_kms_leaf(&c, &chain, &svc.point());
    }
    let sub = tmp("svcadmit-agent-role-sock");
    let (path, server) = serve_n(&sub, &issuer(&c, vec![(my_uid(), AGENT)]), 1);
    let mut s = StdUnixStream::connect(&path).unwrap();
    assert_eq!(read_reply(&mut s), refused("ID_ROLE_MISMATCH"));
    assert_closed(&mut s);
    server.join().unwrap();
    drop(d);
}

/// DENY on the real socket: the request names a role other than the peer's unit's: `lb` with a proof over `lb`, and
/// `agent` with a proof over `kms`; each is `ID_ROLE_MISMATCH`, never a leaf of the named role. PRESERVE: naming `kms`
/// is issued (the ALLOW).
#[test]
fn deny_a_requested_role_other_than_the_mapped_one() {
    let (d, c) = card("role", true);
    let td = c.dev.dev_root().unwrap().trust_domain().to_owned();
    let (path, server) = serve_n(&d, &issuer(&c, vec![(my_uid(), KMS)]), 2);
    let svc = Svc::new();
    let lb = u32::from(ServiceRole::Lb.code());
    let agent = u32::from(ServiceRole::Agent.code());
    assert_eq!(
        exchange(&path, |n| svc.ask(&td, &node(), ServiceRole::Lb, n, lb)),
        refused("ID_ROLE_MISMATCH")
    );
    assert_eq!(
        exchange(&path, |n| svc.ask(&td, &node(), ServiceRole::Kms, n, agent)),
        refused("ID_ROLE_MISMATCH")
    );
    server.join().unwrap();
}

/// DENY on the real socket: a proof over another nonce, another role (`lb`, the request naming none), another node,
/// another trust domain, or by another key is `ID_KEY_POSSESSION_FAILED`. PRESERVE: the valid proof on the next
/// connection is issued.
#[test]
fn deny_a_proof_over_another_nonce_role_or_node() {
    let (d, c) = card("pop", true);
    let td = c.dev.dev_root().unwrap().trust_domain().to_owned();
    let (path, server) = serve_n(&d, &issuer(&c, vec![(my_uid(), KMS)]), 6);
    let svc = Svc::new();
    let other_node = NodeId::from_bytes([7; 16]).unwrap();
    let mut other_nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut other_nonce).unwrap();
    let other_td = "dev-0123456789abcdef";
    assert_ne!(td, other_td);
    type Make<'a> = Box<dyn Fn(&[u8; NONCE_LEN]) -> IssueRequest + 'a>;
    let cases: [(&str, Make<'_>); 5] = [
        (
            "another nonce",
            Box::new(|_| svc.ask(&td, &node(), ServiceRole::Kms, &other_nonce, 0)),
        ),
        (
            "another role",
            Box::new(|n| svc.ask(&td, &node(), ServiceRole::Lb, n, 0)),
        ),
        (
            "another node",
            Box::new(|n| svc.ask(&td, &other_node, ServiceRole::Kms, n, 0)),
        ),
        (
            "another trust domain",
            Box::new(|n| svc.ask(other_td, &node(), ServiceRole::Kms, n, 0)),
        ),
        (
            "another key",
            Box::new(|n| {
                let mut r = svc.ask(&td, &node(), ServiceRole::Kms, n, 0);
                r.public_key = Svc::new().point();
                r
            }),
        ),
    ];
    for (what, make) in &cases {
        assert_eq!(
            exchange(&path, make),
            refused("ID_KEY_POSSESSION_FAILED"),
            "{what}"
        );
    }
    let Reply::Issued(chain, _) = exchange(&path, |n| svc.kms(&td, n)) else {
        panic!("the valid proof is issued");
    };
    assert_kms_leaf(&c, &chain, &svc.point());
    server.join().unwrap();
}

/// DENY: a nonce is spent by the first issue that names it (`DevRoot` spends it whatever the outcome): a second issue
/// on it, even with a fresh valid proof, is `ID_EVIDENCE_NONCE_MISMATCH`, and so is one after a failed proof. Over the
/// socket, a proof made for an earlier connection's nonce never verifies on a later connection (the agent issues only
/// on the nonce it drew for this connection): `ID_KEY_POSSESSION_FAILED`. PRESERVE: the first issue on each nonce.
#[test]
fn deny_a_reused_nonce() {
    let (d, c) = card("reuse", true);
    let td = c.dev.dev_root().unwrap().trust_domain().to_owned();
    let i = issuer(&c, vec![(my_uid(), KMS)]);
    let (root, nonce) = i.nonce().unwrap();
    let svc = Svc::new();
    let first = i.issue(KMS, &root, &nonce, &svc.kms(&td, &nonce)).unwrap();
    assert_kms_leaf(&c, &first, &svc.point());
    let again = Svc::new();
    assert_eq!(
        i.issue(KMS, &root, &nonce, &again.kms(&td, &nonce)),
        Err(Refusal::NonceUnknown)
    );
    assert_eq!(Refusal::NonceUnknown.code(), "ID_EVIDENCE_NONCE_MISMATCH");
    // a failed proof spends the nonce too
    let (root, nonce) = i.nonce().unwrap();
    let mut bad = svc.kms(&td, &nonce);
    bad.pop = Svc::new().kms(&td, &nonce).pop;
    assert_eq!(
        i.issue(KMS, &root, &nonce, &bad),
        Err(Refusal::KeyPossession)
    );
    assert_eq!(
        i.issue(KMS, &root, &nonce, &svc.kms(&td, &nonce)),
        Err(Refusal::NonceUnknown)
    );
    // over the socket: the first connection's proof replayed on the second
    let (path, server) = serve_n(&d, &i, 2);
    let mut kept = None;
    let Reply::Issued(..) = exchange(&path, |n| {
        let r = svc.kms(&td, n);
        kept = Some(r.clone());
        r
    }) else {
        panic!("the first connection is issued");
    };
    let replay = kept.unwrap();
    assert_eq!(
        exchange(&path, move |_| replay),
        refused("ID_KEY_POSSESSION_FAILED")
    );
    server.join().unwrap();
}

/// DENY: outside `Development` the nonce request itself is refused (`ID_DEVELOPMENT_MODE_FORBIDDEN`, nothing issued);
/// a disable between the nonce and the issue refuses the issue the same way; a disable and a re-entry in between (a new
/// root) refuses it as `ID_EVIDENCE_NONCE_MISMATCH` (the new root never drew that nonce); a damaged root in
/// `Development` is `ERR_DEPENDENCY_UNAVAILABLE`. PRESERVE: after the enable the same card is issued.
#[test]
fn deny_outside_development_and_without_a_ready_root() {
    let (d, c) = card("not-dev", false);
    let td = || c.dev.dev_root().unwrap().trust_domain().to_owned();
    let i = issuer(&c, vec![(my_uid(), KMS)]);
    let (path, server) = serve_n(&d, &i, 2);
    let svc = Svc::new();
    assert_eq!(
        exchange(&path, |_| unreachable!("no nonce outside development")),
        refused("ID_DEVELOPMENT_MODE_FORBIDDEN")
    );
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    let td1 = td();
    let Reply::Issued(chain, _) = exchange(&path, |n| svc.kms(&td1, n)) else {
        panic!("issued in development");
    };
    assert_kms_leaf(&c, &chain, &svc.point());
    server.join().unwrap();

    // a disable between the two requests
    let (root, nonce) = i.nonce().unwrap();
    let ask = svc.kms(&td1, &nonce);
    c.dev.disable(ROOT, "done").unwrap();
    assert_eq!(
        i.issue(KMS, &root, &nonce, &ask),
        Err(Refusal::NotInDevelopment)
    );
    assert_eq!(i.nonce().err(), Some(Refusal::NotInDevelopment));
    // a re-entry between the two requests: a new root
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    let (old_root, old_nonce) = i.nonce().unwrap();
    let ask = svc.kms(&td(), &old_nonce);
    c.dev.disable(ROOT, "done").unwrap();
    c.dev.enable(ROOT, &request(Some("area"))).unwrap();
    assert_ne!(
        old_root.fingerprint_sha256(),
        c.dev.dev_root().unwrap().fingerprint_sha256()
    );
    assert_eq!(
        i.issue(KMS, &old_root, &old_nonce, &ask),
        Err(Refusal::NonceUnknown)
    );
    drop(i);
    drop(c);

    // a damaged root in Development (a restart finds it): refused, the node stays in development
    std::fs::write(dev_identity(&d.0).join("root.der"), b"damaged").unwrap();
    let c = dev_card(&d.0, true);
    assert!(c.dev.dev_root().is_err());
    let i = issuer(&c, vec![(my_uid(), KMS)]);
    assert_eq!(i.nonce().err(), Some(Refusal::RootUnavailable));
    let sub = tmp("svcadmit-faulted-sock");
    let (path, server) = serve_n(&sub, &i, 1);
    assert_eq!(
        exchange(&path, |_| unreachable!("no nonce without a root")),
        refused("ERR_DEPENDENCY_UNAVAILABLE")
    );
    server.join().unwrap();
}

/// DENY on the real socket: an issue request first, an unknown frame kind, a body over the bound (refused from the
/// header, before the body is sent), a non-canonical nonce request (an unknown field), and a key of the wrong length
/// are each `ERR_MALFORMED_MESSAGE` and nothing is issued. PRESERVE: the well-formed exchange (the ALLOW).
#[test]
fn deny_malformed_frames() {
    let (d, c) = card("malformed", true);
    let td = c.dev.dev_root().unwrap().trust_domain().to_owned();
    let (path, server) = serve_n(&d, &issuer(&c, vec![(my_uid(), KMS)]), 5);
    let send_first = |bytes: &[u8]| {
        let mut s = StdUnixStream::connect(&path).unwrap();
        s.write_all(bytes).unwrap();
        let r = read_reply(&mut s);
        assert_closed(&mut s);
        r
    };
    let issue_first = encode_frame(
        Kind::IssueRequest,
        &IssueRequest {
            public_key: vec![4; 65],
            pop: vec![1; 70],
            role: 0,
        },
    )
    .unwrap();
    assert_eq!(send_first(&issue_first), refused("ERR_MALFORMED_MESSAGE"));
    assert_eq!(
        send_first(&[b'N', b'V', b'S', b'A', 1, 0x55, 0, 0]),
        refused("ERR_MALFORMED_MESSAGE")
    );
    let over = (MAX_REQUEST_BODY + 1).to_be_bytes();
    assert_eq!(
        send_first(&[b'N', b'V', b'S', b'A', 1, 0x01, over[0], over[1]]),
        refused("ERR_MALFORMED_MESSAGE")
    );
    // field 1 (bytes) in a message that has none: decodes, but does not re-encode to the same bytes
    assert_eq!(
        send_first(&[b'N', b'V', b'S', b'A', 1, 0x01, 0, 3, 0x0a, 0x01, 0x00]),
        refused("ERR_MALFORMED_MESSAGE")
    );
    let svc = Svc::new();
    assert_eq!(
        exchange(&path, |n| {
            let mut r = svc.ask(&td, &node(), ServiceRole::Kms, n, 0);
            r.public_key.pop();
            r
        }),
        refused("ERR_MALFORMED_MESSAGE")
    );
    server.join().unwrap();
}

/// The owed SEAM-12 row 0x0008 as the binder renders it: a local 0660 socket at `agent/svcadmit.sock` with the given
/// group.
#[test]
fn the_listener_row_is_a_local_0660_socket() {
    let s = spec();
    assert_eq!(s.id, ListenerId(0x0008));
    assert_eq!(s.name, "agent.svcadmit.local");
    assert_eq!(s.plane, NetworkPlane::Local);
    assert_eq!(s.default_socket, Some(SOCKET));
    assert_eq!(s.socket_mode, Some(0o660));
    let d = tmp("svcadmit-row");
    let (run, gid) = runtime_dir(&d);
    let l = bind(&run, gid).unwrap();
    let meta = std::fs::metadata(l.path()).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o660);
    assert_eq!(meta.gid(), gid);
    assert_eq!(l.path(), run.join(SOCKET));
}
