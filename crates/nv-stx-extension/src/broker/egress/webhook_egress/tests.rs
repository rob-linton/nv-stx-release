//! Unit tests of [`super`] that need no TLS: URL and status parsing, the set's bounds, and every refusal the broker
//! makes before it dials. The HTTPS delivery itself (a signed POST reaching a local sink) is CT-level, in
//! `nv-stx-scenarios` (`ct_ext_webhook_egress.rs`), where test certificates may be made.

use super::*;
use crate::broker::egress::Egress;

fn ns(n: u8) -> NamespaceId {
    let mut b = [0u8; 16];
    b[15] = n;
    NamespaceId::from_bytes(b).unwrap()
}

fn binding() -> BindingId {
    let mut b = [0u8; 16];
    b[15] = 1;
    BindingId::from_bytes(b).unwrap()
}

fn key() -> Vec<u8> {
    vec![7u8; 32]
}

/// A deadline no test here reaches.
fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn dest(name: &str, n: u8, url: &str) -> WebhookDestination {
    WebhookDestination::new(name, ns(n), url, key()).unwrap()
}

/// A resolver that must never be asked: every refusal here comes before resolution, or the grant is a literal.
struct NoResolve;

impl Resolve for NoResolve {
    fn resolve(&self, _name: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::Error::other("no resolution in this test"))
    }
}

fn egress(items: Vec<WebhookDestination>, namespace: u8) -> WebhookEgress {
    let set = WebhookDestinations::new(ConfigGeneration::new(1).unwrap(), items).unwrap();
    WebhookEgress::new(
        Arc::new(set),
        binding(),
        ns(namespace),
        EgressNet {
            policy: Arc::new(egress::ProductionPolicy),
            resolver: Arc::new(NoResolve),
            tls: None,
            now_s: Arc::new(|| 1_800_000_000),
            io_timeout: Duration::from_secs(1),
        },
    )
}

#[test]
fn urls_split_into_grant_and_request_forms() {
    let p = parse_url("https://hooks.example.com/in/nv").unwrap();
    assert_eq!(
        p.destination,
        Destination::Host {
            name: "hooks.example.com".to_owned(),
            port: 443
        }
    );
    assert_eq!(
        (p.authority.as_str(), p.path.as_str()),
        ("hooks.example.com", "/in/nv")
    );
    assert_eq!(p.identity, "hooks.example.com");
    let p = parse_url("https://192.0.2.7:8443").unwrap();
    assert_eq!(
        p.destination,
        Destination::Addr("192.0.2.7:8443".parse().unwrap())
    );
    assert_eq!((p.path.as_str(), p.identity.as_str()), ("/", "192.0.2.7"));
    let p = parse_url("https://[2001:db8::1]:9000/x").unwrap();
    assert_eq!(
        p.target,
        Target::Addr("[2001:db8::1]:9000".parse().unwrap())
    );
    // DENY: every other form
    for bad in [
        "http://hooks.example.com/",
        "https://",
        "https://:443/",
        "https://h:0/",
        "https://h:99999/",
        "https://user:pw@h/",
        "https://h/x?token=1",
        "https://h/x#f",
        "https://h/a b",
        "https://h\\x/",
        "https://[2001:db8::1/x",
        "https://2001:db8::1/x",
        "ftp://h/",
    ] {
        assert!(parse_url(bad).is_none(), "{bad}");
    }
    assert!(parse_url(&format!("https://h/{}", "a".repeat(MAX_URL))).is_none());
}

#[test]
fn status_lines_parse_and_others_do_not() {
    assert_eq!(parse_status_line(b"HTTP/1.1 204 No Content\r\n"), Some(204));
    assert_eq!(
        parse_status_line(b"HTTP/1.0 302 Found\r\nLocation: x\r\n"),
        Some(302)
    );
    for bad in [
        &b"HTTP/2 200\r\n"[..],
        b"HTTP/1.1 2x0 OK\r\n",
        b"HTTP/1.1 099 x\r\n",
        b"hello\r\n",
        b"",
    ] {
        assert_eq!(parse_status_line(bad), None);
    }
}

#[test]
fn destinations_and_sets_are_bounded() {
    assert_eq!(
        WebhookDestination::new("Bad", ns(1), "https://h/", key()).unwrap_err(),
        DestinationError::Name
    );
    assert_eq!(
        WebhookDestination::new("ok", ns(1), "http://h/", key()).unwrap_err(),
        DestinationError::Url
    );
    assert_eq!(
        WebhookDestination::new("ok", ns(1), "https://h/", vec![1u8; 23]).unwrap_err(),
        DestinationError::Key
    );
    let g = ConfigGeneration::new(1).unwrap();
    let twice = vec![dest("a", 1, "https://h/"), dest("a", 2, "https://h/")];
    assert_eq!(
        WebhookDestinations::new(g, twice).unwrap_err(),
        DestinationError::Duplicate
    );
    let many = (0..=MAX_DESTINATIONS)
        .map(|i| dest(&format!("d{i}"), 1, "https://h/"))
        .collect();
    assert_eq!(
        WebhookDestinations::new(g, many).unwrap_err(),
        DestinationError::TooMany
    );
    // the key and the URL never reach Debug
    let shown = format!("{:?}", dest("a", 1, "https://secret-host.example/"));
    assert!(
        !shown.contains("secret-host") && !shown.contains("7, 7"),
        "{shown}"
    );
}

/// DENY: the broker refuses before any dial an unknown profile, an unknown destination, a destination of another
/// namespace (the same answer as unknown), an oversized body and a delivery id the signer refuses.
#[test]
fn refusals_come_before_any_dial() {
    let e = egress(
        vec![
            dest("ours", 1, "https://192.0.2.7/"),
            dest("theirs", 2, "https://192.0.2.8/"),
        ],
        1,
    );
    let r = |profile: &str, d: &str, id: &str, body: &[u8]| e.request(profile, d, id, body, soon());
    assert_eq!(
        r("s3-replica-v1", "ours", "ev1", b"{}"),
        Err(ExtError::CapabilityDenied)
    );
    assert_eq!(
        r(PROFILE_HTTPS_WEBHOOK_V1, "nope", "ev1", b"{}"),
        Err(ExtError::CapabilityDenied)
    );
    // SEAM-16 INV-EXT-15: another namespace's destination is refused as if it did not exist
    assert_eq!(
        r(PROFILE_HTTPS_WEBHOOK_V1, "theirs", "ev1", b"{}"),
        Err(ExtError::CapabilityDenied)
    );
    let big = vec![b'x'; MAX_BODY + 1];
    assert_eq!(
        r(PROFILE_HTTPS_WEBHOOK_V1, "ours", "ev1", &big),
        Err(ExtError::WorkerResourceExceeded)
    );
    for id in ["", "a b", "ev/1", &"a".repeat(129)] {
        assert_eq!(
            r(PROFILE_HTTPS_WEBHOOK_V1, "ours", id, b"{}"),
            Err(ExtError::WorkerResourceExceeded),
            "{id:?}"
        );
    }
}

/// Review M1 of piece A (S4.23 piece B), DENY: a peer that trickles a byte every 50 ms never carries the reads past the
/// deadline, though each byte comes well inside the 10 s per-wait timeout; ALLOW: the bytes before it are read.
#[test]
fn a_trickling_peer_ends_at_the_deadline() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        for _ in 0..40 {
            if std::io::Write::write_all(&mut s, b"x").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let start = Instant::now();
    let mut b = Bounded {
        tcp: std::net::TcpStream::connect(addr).unwrap(),
        deadline: start + Duration::from_millis(300),
        io: Duration::from_secs(10),
    };
    let mut got = 0;
    let mut one = [0u8; 1];
    let end = loop {
        match b.read(&mut one) {
            Ok(0) => break None,
            Ok(n) => got += n,
            Err(e) => break Some(e.kind()),
        }
    };
    let took = start.elapsed();
    // past the deadline, or the socket's own timeout armed to what was left (EAGAIN): never a byte late
    assert!(
        matches!(
            end,
            Some(std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
        ),
        "{end:?} after {took:?}"
    );
    assert!(took < Duration::from_millis(800), "{took:?}");
    assert!(got >= 2, "the bytes before the deadline were read: {got}");
    drop(b);
    peer.join().unwrap();
}

/// DENY (SEAM-12 INV-NET-28): under the production policy a destination on loopback, link-local (the metadata
/// address) or the unspecified address is refused at the dial, so nothing is sent: `EXT_DEPENDENCY_UNAVAILABLE`.
#[test]
fn forbidden_addresses_are_never_dialled() {
    for url in [
        "https://127.0.0.1:9/",
        "https://169.254.169.254/",
        "https://[::1]:9/",
        "https://0.0.0.0/",
    ] {
        let e = egress(vec![dest("d", 1, url)], 1);
        assert_eq!(
            e.request(PROFILE_HTTPS_WEBHOOK_V1, "d", "ev1", b"{}", soon()),
            Err(ExtError::DependencyUnavailable),
            "{url}"
        );
    }
}
