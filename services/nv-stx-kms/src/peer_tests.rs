//! Unit tests of `kms.peer` (S5.7 slice 4b, #3130 review): the receive path's locked memory (SEAM-22 INV-KMS-31), the
//! bind to the configured plane address only (SEAM-12 INV-NET-01), and the floor and feed placeholders, which pass only
//! in a `dev-*` trust domain. Unit evidence only, never HA (SEAM-22 INV-KMS-25).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};

use nv_stx_identity::decision::DecisionMode;
use nv_stx_identity::decision::codec::DecisionError;
use nv_stx_kms_core::consensus::peer::{PeerAdmissionRefusal, check_peer_admission};
use nv_stx_types::topology::ServiceRole;

use super::*;
use crate::client_admission::{PEER_AUDIENCE, PeerVerified, Refused, verify_peer};
use crate::test_fixtures::{AdmissionFixture, random16};

const DEV_DOMAIN: &str = "dev-kmspeer";
const PROD_DOMAIN: &str = "prod";

/// `VmFlags` of the smaps entry containing `addr` (the kernel may merge adjacent mappings with identical flags), as
/// the arena's own memory test reads them.
fn vm_flags(addr: usize) -> Option<String> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").ok()?;
    let mut in_entry = false;
    for line in smaps.lines() {
        if let Some((range, _)) = line.split_once(' ')
            && let Some((a, b)) = range.split_once('-')
            && !a.is_empty()
            && a.chars().all(|c| c.is_ascii_hexdigit())
            && b.chars().all(|c| c.is_ascii_hexdigit())
        {
            in_entry = match (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16)) {
                (Ok(s), Ok(e)) => s <= addr && addr < e,
                _ => false,
            };
            continue;
        }
        if in_entry && let Some(flags) = line.strip_prefix("VmFlags:") {
            return Some(flags.to_owned());
        }
    }
    None
}

fn flag_words(addr: usize) -> Vec<String> {
    vm_flags(addr)
        .unwrap_or_else(|| panic!("HARNESS: {addr:#x} is in no smaps entry"))
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

// ---- the receive path's memory (SEAM-22 INV-KMS-31) -------------------------------------------------------------

/// Type level: the `UNSEAL_TRANSFER` readers yield kms-core's locked [`TransferBody`], never a `Vec` (a change of
/// either signature fails to compile here).
#[test]
fn the_unseal_transfer_readers_return_a_locked_body_type() {
    let _body: fn(&mut Cursor<Vec<u8>>, usize) -> Result<TransferBody, String> = read_transfer_body;
    let _frame: fn(&mut Cursor<Vec<u8>>, &mut PeerSession) -> Result<InboundTransfer, String> =
        read_transfer;
}

/// ALLOW + DENY: the body bytes are read straight into memory the kernel reports locked (`lo`) and excluded from
/// dumps (`dd`), and arrive whole; the control, a heap `Vec` of the same bytes, shows neither flag. A short stream, an
/// empty body and one over the largest transfer are refused, with no body.
#[test]
fn the_unseal_transfer_body_is_read_only_into_locked_non_dumpable_memory() {
    // not a key: a pattern, so the check needs no secret
    let wire: Vec<u8> = (0..UNSEAL_TRANSFER_MAX)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let body = read_transfer_body(&mut Cursor::new(wire.clone()), wire.len()).unwrap();
    assert_eq!(body.len(), wire.len());
    assert_eq!(
        body.expose(|b| b == wire.as_slice()),
        Some(true),
        "the body arrives whole"
    );
    let at = body.expose(|b| b.as_ptr() as usize).unwrap();
    let words = flag_words(at);
    assert!(
        words.iter().any(|w| w == "lo"),
        "the received body is not locked: {words:?}"
    );
    assert!(
        words.iter().any(|w| w == "dd"),
        "the received body is dumpable: {words:?}"
    );
    // control: an ordinary heap buffer is neither locked nor excluded from dumps
    let control = flag_words(wire.as_ptr() as usize);
    assert!(
        !control.iter().any(|w| w == "lo" || w == "dd"),
        "control heap flags: {control:?}"
    );
    // DENY: a stream shorter than the header's length, an empty body, one over the largest transfer
    assert!(read_transfer_body(&mut Cursor::new(vec![0u8; 10]), 11).is_err());
    assert!(read_transfer_body(&mut Cursor::new(Vec::new()), 0).is_err());
    assert!(
        read_transfer_body(
            &mut Cursor::new(vec![0u8; UNSEAL_TRANSFER_MAX + 1]),
            UNSEAL_TRANSFER_MAX + 1
        )
        .is_err()
    );
}

// ---- the bind (SEAM-12 INV-NET-01) ------------------------------------------------------------------------------

/// A port free on 127.0.0.2 and on 127.0.0.1 at the time of the call (bound and released on both).
fn free_port_on_both() -> u16 {
    for _ in 0..64 {
        let l = std::net::TcpListener::bind("127.0.0.2:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("HARNESS: no port free on both loopback addresses");
}

/// ALLOW: `kms.peer` configured on 127.0.0.2 listens there exactly, never on a wildcard; DENY: a connect to
/// 127.0.0.1 on the same port is refused, and a wildcard listen address (IPv4 or IPv6) is refused by the bind plan
/// before any socket exists.
#[test]
fn kms_peer_binds_only_the_configured_plane_address() {
    // bind_peer runs inside the service runtime, as serve calls it
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "nv-stx-kms",
    ))
    .unwrap();
    let _in_runtime = rt.enter();
    let lo = IfName::new("lo").unwrap();
    let port = free_port_on_both();
    let want = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port);
    let l = bind_peer(want, &lo).unwrap();
    let local = l.local_addr().unwrap();
    assert_eq!(
        local, want,
        "the socket's local address is the configured one"
    );
    assert!(!local.ip().is_unspecified());
    // the configured address answers
    drop(TcpStream::connect(want).expect("127.0.0.2 accepts"));
    // DENY: the same port on another loopback address has no listener
    let other = TcpStream::connect(("127.0.0.1", port));
    assert_eq!(
        other.map(|_| ()).map_err(|e| e.kind()),
        Err(io::ErrorKind::ConnectionRefused),
        "127.0.0.1:{port} must be refused"
    );
    drop(l);
    // DENY: SEAM-12 INV-NET-01, no wildcard is ever bound
    for wild in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port),
    ] {
        let e = bind_peer(wild, &lo).unwrap_err();
        assert!(e.contains("WildcardForbidden"), "{wild}: {e}");
    }
}

// ---- the floor and feed placeholders (keys: deny outside dev-*, allow in dev-*) ---------------------------------

/// §3.13 admission of a peer whose every fact is valid, with the floor read the placeholder gives in `domain`.
fn admit_in(domain: &str) -> Result<(), PeerAdmissionRefusal> {
    let trust_domain = TrustDomain::new(domain).unwrap();
    let member = KmsMemberId::from_bytes([0x31; 16]).unwrap();
    let authority = KeyAuthorityId::from_bytes([0x11; 16]).unwrap();
    let (spki, admission_id) = ([0xc1; 32], [0xa1; 16]);
    let hello = PeerHelloView {
        authority_id: authority,
        epoch: 1,
        member_id: member,
        trust_domain: trust_domain.clone(),
        admission_result: vec![1],
    };
    let committed = [PeerMemberView {
        member_id: member,
        kms_cert_spki_sha256: spki,
        hardening_digest: Some([0xd1; 32]),
        admission_id,
    }];
    let facts = PeerAdmissionFacts {
        chain_valid: true,
        peer_spki_sha256: spki,
        admission: Some(PeerAdmissionDecision {
            role_kms: true,
            current: true,
            admission_id,
            subject_spki_sha256: spki,
            floor: placeholder_floor(Some(domain)),
        }),
        tls_profile_verified: true,
        presented_hardening_digest: Some([0xd1; 32]),
        hello: &hello,
        authority_id: authority,
        epoch: 1,
        trust_domain: &trust_domain,
        committed: &committed,
        pending_joins: &[],
        removed: &[],
    };
    check_peer_admission(&facts).map(|_| ())
}

/// DENY: outside `dev-*` (and with no trust domain at all) the floor placeholder never reads `Clear`, so a peer valid
/// in every other fact is refused `AdmissionFeedStale`. ALLOW: in a `dev-*` domain the same peer is admitted.
#[test]
fn the_floor_placeholder_refuses_outside_a_dev_trust_domain() {
    assert_eq!(placeholder_floor(None), AdmissionFloorRead::FeedStale);
    assert_eq!(
        placeholder_floor(Some(PROD_DOMAIN)),
        AdmissionFloorRead::FeedStale
    );
    assert!(matches!(
        admit_in(PROD_DOMAIN),
        Err(PeerAdmissionRefusal::AdmissionFeedStale)
    ));
    assert_eq!(
        placeholder_floor(Some(DEV_DOMAIN)),
        AdmissionFloorRead::Clear
    );
    admit_in(DEV_DOMAIN).expect("the dev-* peer is admitted");
}

/// A signed `kms` decision for `peers` in `domain` (production mode outside `dev-*`, as a production KMS requires),
/// verified as a peer's by a KMS of that domain.
fn verify_in(domain: &str) -> Result<PeerVerified, Refused> {
    let adm = AdmissionFixture::new(domain, random16());
    let spki = [0x5a; 32];
    let mut d = adm.decision(random16(), ServiceRole::Kms, spki);
    d.common.audience = vec![PEER_AUDIENCE.to_owned()];
    if !is_dev_trust_domain(domain) {
        d.common.mode = DecisionMode::Production;
    }
    let signed = adm.sign(&d);
    let admission = Admission::ready_from_keys(domain, adm.cluster_id, vec![adm.member_key()]);
    verify_peer(&admission, &signed, spki, session::feed_clock_ms())
}

/// DENY: outside `dev-*` the feed placeholder refuses a decision valid in every earlier check (signature, domain,
/// audience, expiry, production mode) with the feed's own refusal, `Revoked`. ALLOW: in a `dev-*` domain the same
/// decision verifies, for role `kms`.
#[test]
fn the_feed_placeholder_refuses_outside_a_dev_trust_domain() {
    assert!(
        matches!(
            verify_in(PROD_DOMAIN),
            Err(Refused::Decision(DecisionError::Revoked))
        ),
        "{:?}",
        verify_in(PROD_DOMAIN)
    );
    let v = verify_in(DEV_DOMAIN).expect("the dev-* decision verifies");
    assert!(v.role_kms);
}
