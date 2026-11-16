//! `racks fast` (S4.21 slice B): argument parsing and the authority gate, the ticket request, and (with the feature
//! `fast`) the endpoint pin, the ticket-answer and ack parsers, the hello, the close-code texts, the frame renderers and
//! the ticket exchange over the real pinned `mgmt` chain. Every ticket and token here is an obvious fake.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::profile::{self, Invocation};
use crate::remote::racks::tests::{NS, no_env, node_argv};
use crate::remote::{Command, parse_argv};

// ------------------------------------------------------------------------------------------------ parsing

/// ALLOW: `racks fast` parses with a namespace; its bounds default to 90 frames and 30 s and take values inside them.
/// DENY: a missing or malformed namespace, a bound out of range or not a whole number, and a bare `--count` are usage
/// errors.
#[test]
fn the_fast_verb_parses_and_bounds_its_arguments() {
    let parse = |w: &[&str]| parse_argv(&node_argv(w)).map(|r| r.command);
    assert_eq!(
        parse(&["racks", "fast", "--namespace", NS]),
        Ok(Command::RacksFast {
            namespace: NS.to_owned(),
            count: DEFAULT_COUNT,
            duration_s: DEFAULT_DURATION_S,
        })
    );
    assert_eq!((DEFAULT_COUNT, DEFAULT_DURATION_S), (90, 30));
    assert_eq!(
        parse(&[
            "racks",
            "fast",
            "--count",
            "1000",
            "--namespace",
            NS,
            "--duration",
            "300"
        ]),
        Ok(Command::RacksFast {
            namespace: NS.to_owned(),
            count: 1000,
            duration_s: 300,
        })
    );
    let refused: [(&[&str], &str); 8] = [
        (&["racks", "fast"], "needs --namespace"),
        (
            &[
                "racks",
                "fast",
                "--namespace",
                "tn_00000000000000000000000001",
            ],
            "not a namespace ID",
        ),
        (
            &["racks", "fast", "--namespace", NS, "--count", "0"],
            "1..=1000",
        ),
        (
            &["racks", "fast", "--namespace", NS, "--count", "1001"],
            "1..=1000",
        ),
        (
            &["racks", "fast", "--namespace", NS, "--count"],
            "needs a whole number of NVTF frames",
        ),
        (
            &["racks", "fast", "--namespace", NS, "--duration", "0"],
            "1..=300",
        ),
        (
            &["racks", "fast", "--namespace", NS, "--duration", "301"],
            "1..=300",
        ),
        (
            &[
                "racks",
                "fast",
                "--namespace",
                NS,
                "--tenant",
                "tn_00000000000000000000000001",
            ],
            "--tenant and --namespace",
        ),
    ];
    for (w, needle) in refused {
        let e = parse(w).unwrap_err();
        assert!(e.contains(needle), "{w:?}: {e}");
    }
}

/// ALLOW: at `--authority cluster` `racks fast` parses to a remote command. DENY: at node authority it is refused
/// before any connection, as the other racks verbs are.
#[test]
fn the_fast_verb_is_served_only_at_cluster_authority() {
    let mut v = node_argv(&["--authority", "cluster"]);
    v.extend_from_slice(&["racks", "fast", "--namespace", NS, "--count", "3"]);
    assert!(
        matches!(profile::parse(&v, &no_env), Ok(Invocation::Remote(_))),
        "{:?}",
        profile::parse(&v, &no_env).err()
    );
    let e = profile::parse(&node_argv(&["racks", "fast", "--namespace", NS]), &no_env)
        .err()
        .unwrap();
    assert!(e.contains("is a cluster-authority route"), "{e}");
}

/// The ticket request is `POST` of the namespace's sessions path with the exact native body's length, the token in
/// `Authorization` only (never in the request line).
#[test]
fn the_ticket_request_is_the_sessions_post() {
    let client = UploadClient {
        host_header: "h:1",
        bearer: Some("nvx1a_fastfaketoken"),
        user_agent: "t",
    };
    let head = sessions_head(&client, NS).unwrap();
    let line = head.lines().next().unwrap();
    assert_eq!(
        line,
        format!("POST /v1/namespaces/{NS}/observability/racks/sessions HTTP/1.1")
    );
    assert!(!line.contains("nvx1a_fastfaketoken"));
    assert!(head.contains("Authorization: Bearer nvx1a_fastfaketoken\r\n"));
    assert!(head.contains("Content-Length: 24\r\n"), "{head}");
    assert_eq!(SESSIONS_BODY, br#"{"client_kind":"native"}"#);
}

/// Without the feature `fast`, `racks fast` is refused with exit 9 before any connection (the endpoint's port has no
/// listener, so a connection attempt would show as a transport failure instead).
#[cfg(not(feature = "fast"))]
#[test]
fn without_the_feature_the_verb_is_unsupported_before_any_connection() {
    use crate::remote::racks::tests::{tmp, token_file};
    let d = tmp("nofast");
    let (_, ca) = crate::remote::tests::card(&d);
    let tok = token_file(&d);
    let argv = [
        "--authority",
        "cluster",
        "--endpoint",
        "https://127.0.0.1:9",
        "--ca-file",
        ca.to_str().unwrap(),
        "--token-file",
        tok.to_str().unwrap(),
        "racks",
        "fast",
        "--namespace",
        NS,
    ];
    let Ok(Invocation::Remote(r)) = profile::parse(&argv, &no_env) else {
        panic!("did not parse");
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = crate::remote::run_with(&r, &|_| true, &mut out, &mut err);
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, EXIT_UNSUPPORTED, "{err}");
    assert!(err.contains("built without the fast client"), "{err}");
    assert!(out.is_empty());
    let _ = std::fs::remove_dir_all(d);
}

#[cfg(feature = "fast")]
mod client {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::time::Duration;

    use nv_stx_telemetry::live::frames::{
        ClockState, Coverage, NvtfFrame, ProducerBlock, UNCERT_UNQUALIFIED, WALL_UNKNOWN,
        nvtf_flags,
    };
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use serde_json::{Value, json};

    use super::super::*;
    use crate::remote::racks::tests::{NS, TOKEN, json_response, run_racks};

    /// An obvious fake ticket in the `rst1.` shape.
    const TICKET: &str = "rst1.00112233445566778899aabbccddeeff.ffeeddccbbaa99887766554433221100";
    const PUBLISHER: &str = "0102030405060708090a0b0c0d0e0f10";
    const DIGEST: &str = "aa00000000000000000000000000000000000000000000000000000000000000";

    fn answer(url: &str) -> Value {
        json!({
            "ticket": TICKET,
            "expires": "300000000000",
            "not_before": "0",
            "lifetime_s": 300,
            "url": url,
            "endpoint_digest": DIGEST,
            "publisher_id": PUBLISHER,
            "fast_source": "live",
        })
    }

    fn sha256(b: &[u8]) -> [u8; 32] {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b)
            .as_ref()
            .try_into()
            .unwrap()
    }

    fn verify(pin: &EndpointPin, der: &[u8]) -> Result<(), rustls::Error> {
        pin.verify_server_cert(
            &CertificateDer::from(der.to_vec()),
            &[],
            &ServerName::try_from(CERT_DNS_NAME).unwrap(),
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000)),
        )
        .map(|_| ())
    }

    /// DENY: the pin refuses a certificate whose SHA-256 is not the ticket answer's `endpoint_digest` (one bit off, and
    /// another certificate). ALLOW: it accepts the certificate with the pinned digest, and the QUIC configuration
    /// builds on it.
    #[test]
    fn the_endpoint_pin_accepts_only_the_pinned_certificate() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let der = b"0\x82 a stand-in for the endpoint certificate's DER".to_vec();
        let digest = sha256(&der);
        let pin = EndpointPin::new(digest, Arc::clone(&provider));
        verify(&pin, &der).expect("ALLOW: the pinned certificate");
        let mut off = digest;
        off[31] ^= 1;
        let e = verify(&EndpointPin::new(off, Arc::clone(&provider)), &der).unwrap_err();
        assert!(
            e.to_string().contains("not the one the ticket answer pins"),
            "{e}"
        );
        let mut other = der.clone();
        other.push(0);
        assert!(verify(&pin, &other).is_err(), "DENY: another certificate");
        assert!(verify(&pin, b"").is_err(), "DENY: no certificate bytes");
        assert!(quic_config(digest).is_ok());
    }

    /// ALLOW: a ticket answer as the agent writes it parses to its URL, digest and publisher. DENY: each missing or
    /// malformed field is refused, by name, and no refusal (nor the answer's `Debug`) shows the ticket.
    #[test]
    fn the_ticket_answer_parser_refuses_bad_fields_without_echoing_the_ticket() {
        let ok = answer("https://192.0.2.7:7443/v1/telemetry/racks/fast");
        let a = parse_answer(ok.to_string().as_bytes()).unwrap();
        assert_eq!(
            a.url.as_str(),
            "https://192.0.2.7:7443/v1/telemetry/racks/fast"
        );
        assert_eq!(hex(&a.endpoint_digest), DIGEST);
        assert_eq!(hex(&a.publisher_id), PUBLISHER);
        let dbg = format!("{a:?}");
        assert!(!dbg.contains(TICKET) && !dbg.contains("rst1."), "{dbg}");
        let mut bad: Vec<(Value, &str)> = Vec::new();
        for k in ["ticket", "url", "endpoint_digest", "publisher_id"] {
            let mut v = ok.clone();
            v.as_object_mut().unwrap().remove(k);
            bad.push((v, k));
        }
        for (k, val) in [
            ("ticket", json!("rst2.0011")),
            ("ticket", json!("rst1.")),
            ("ticket", json!("rst1.00 11")),
            ("ticket", json!(format!("rst1.{}", "0".repeat(4000)))),
            ("ticket", json!(7)),
            (
                "url",
                json!("http://192.0.2.7:7443/v1/telemetry/racks/fast"),
            ),
            (
                "url",
                json!("https://user:pw@192.0.2.7/v1/telemetry/racks/fast"),
            ),
            ("url", json!("not a url")),
            ("endpoint_digest", json!("AA".repeat(32))),
            ("endpoint_digest", json!("aa")),
            ("publisher_id", json!("zz".repeat(16))),
        ] {
            let mut v = ok.clone();
            v[k] = val;
            bad.push((v, k));
        }
        for (v, k) in bad {
            let e = parse_answer(v.to_string().as_bytes()).unwrap_err();
            assert!(e.contains(&format!("`{k}`")), "{k}: {e}");
            assert!(!e.contains("rst1.") && !e.contains(TICKET), "{k}: {e}");
        }
        assert!(parse_answer(b"not json").is_err());
    }

    /// The hello is exactly `{type, ticket, schemas, require_unreliable}` with the ticket as given (CP-020
    /// `parse_hello`), within the server's hello bound.
    #[test]
    fn the_hello_carries_exactly_its_four_members() {
        let a = parse_answer(answer("https://192.0.2.7:7443/x").to_string().as_bytes()).unwrap();
        let v: Value = serde_json::from_slice(&hello(&a.ticket)).unwrap();
        assert_eq!(
            v,
            json!({"type": "hello", "ticket": TICKET, "schemas": ["nvtf.1"], "require_unreliable": true})
        );
        assert!(hello(&a.ticket).len() < MAX_HELLO);
    }

    /// ALLOW: a hello-ack as CP-020 writes it parses, and its table line names the view, period and source. DENY: a
    /// wrong type, a malformed view, a missing period or an unknown source is refused, by member.
    #[test]
    fn the_ack_parser_reads_cp020s_hello_ack() {
        let raw = json!({"type": "hello-ack", "view_id": "00000000000000ff", "max_datagram": 1100,
                         "period_us": 33333, "publisher_boot": "0011223344556677", "fast_source": "live"});
        let ack = parse_ack(raw.to_string().as_bytes()).unwrap();
        assert_eq!(ack.view_id, 0xff);
        assert_eq!(ack.fast_source, FastSource::Live);
        assert_eq!(ack.raw, raw);
        assert_eq!(
            ack_line(&ack),
            "fast session view 00000000000000ff period 33333 us source live"
        );
        let mut none = raw.clone();
        none["fast_source"] = json!("none");
        assert_eq!(
            parse_ack(none.to_string().as_bytes()).unwrap().fast_source,
            FastSource::None
        );
        for (k, val) in [
            ("type", json!("hello")),
            ("view_id", json!("ff")),
            ("view_id", json!(255)),
            ("max_datagram", json!("1100")),
            ("period_us", Value::Null),
            ("publisher_boot", json!(1)),
            ("fast_source", json!("stale")),
        ] {
            let mut v = raw.clone();
            v[k] = val;
            let e = parse_ack(v.to_string().as_bytes()).unwrap_err();
            assert!(e.contains(&format!("`{k}`")), "{k}: {e}");
        }
    }

    /// Every SEAM-18 §3.22 close code 0x0101..=0x010A has its own name and meaning; the line shows the code in hex.
    #[test]
    fn the_close_codes_are_named() {
        let names: std::collections::BTreeSet<&str> =
            (0x0101..=0x010A).map(|c| close_name(c).0).collect();
        assert_eq!(names.len(), 10);
        assert!(!names.contains("UNKNOWN"));
        assert_eq!(close_name(0x0102).0, "EXPIRED");
        assert_eq!(close_name(0x0200).0, "UNKNOWN");
        assert_eq!(
            close_line(0x0101),
            "nv-stxctl: racks fast: the publisher closed the session: 0x0101 TICKET_INVALID: the ticket was \
             refused (signature, issuer key, format, endpoint digest, publisher start, or no hello in time)"
        );
    }

    fn frame(view_id: u64, publisher_id: [u8; 16]) -> NvtfFrame {
        let block = |p: u8| ProducerBlock {
            producer_id: [p; 16],
            boot_seq: 1,
            boot_nonce: 2,
            sample_seq: 9,
            interval_start_wall_ns: WALL_UNKNOWN,
            interval_end_wall_ns: WALL_UNKNOWN,
            interval_len_us: 33_333,
            clock_uncert_us: UNCERT_UNQUALIFIED,
            coverage: Coverage::Empty,
            clock_state: ClockState::Unqualified,
            flags: 0,
            missed_ticks: 0,
            entries: Vec::new(),
        };
        NvtfFrame {
            flags: nvtf_flags::LAST_SUBSET,
            view_id,
            publisher_id,
            publisher_boot_seq: 0,
            publisher_boot_nonce: 3,
            frame_seq: 42,
            shard_id: [0; 16],
            assignment_generation: 0,
            topology_revision: 0,
            dictionary_revision: 0,
            reporting_rack_ix: 0,
            subset_index: 0,
            subset_count: 1,
            publish_wall_ns: WALL_UNKNOWN,
            publish_clock_uncert_us: UNCERT_UNQUALIFIED,
            pub_rate_chz: 3000,
            blocks: vec![block(0x11), block(0x22)],
        }
    }

    /// ALLOW: an encoded NVTF frame of the ack's view and the ticket's publisher decodes and renders as one table line
    /// and one JSON object. DENY: a frame of another view or publisher, and bytes that are not NVTF, are refused.
    #[test]
    fn frames_decode_and_render_and_foreign_or_malformed_ones_are_refused() {
        let publisher: [u8; 16] = std::array::from_fn(|i| u8::try_from(i + 1).unwrap());
        let ack = parse_ack(
            json!({"type": "hello-ack", "view_id": "00000000000000ff", "max_datagram": 1100,
                   "period_us": 33333, "publisher_boot": "00", "fast_source": "live"})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let bytes = frame(0xff, publisher).encode().unwrap();
        let f = decode_frame(&bytes, &ack, &publisher).unwrap();
        assert_eq!(
            frame_line(&f),
            format!(
                "frame seq=42 subset=0/1 rate_chz=3000 blocks=2 entries=0 producers={},{}",
                "11".repeat(16),
                "22".repeat(16)
            )
        );
        assert_eq!(
            frame_json(&f),
            json!({"frame_seq": "42", "view_id": "00000000000000ff", "publisher_id": PUBLISHER,
                   "flags": 1, "subset_index": 0, "subset_count": 1, "pub_rate_chz": 3000, "blocks": 2,
                   "entries": 0, "producers": ["11".repeat(16), "22".repeat(16)]})
        );
        let other_view = frame(0xfe, publisher).encode().unwrap();
        assert!(
            decode_frame(&other_view, &ack, &publisher)
                .unwrap_err()
                .contains("another view")
        );
        let other_pub = frame(0xff, [9; 16]).encode().unwrap();
        assert!(
            decode_frame(&other_pub, &ack, &publisher)
                .unwrap_err()
                .contains("another publisher")
        );
        assert!(
            decode_frame(b"NVTF garbage", &ack, &publisher)
                .unwrap_err()
                .contains("not an NVTF frame")
        );
        let mut cut = bytes;
        cut.truncate(cut.len() - 1);
        assert!(decode_frame(&cut, &ack, &publisher).is_err());
    }

    const FEATURE_DISABLED: &str = "{\"type\":\"urn:nv-stx:problem:unsupported_feature\",\"title\":\"Unsupported \
feature\",\"status\":501,\"code\":\"unsupported_feature\",\"detail_code\":\"ERR_FEATURE_DISABLED\",\"detail\":\"No \
fast listener.\",\"request_id\":\"rq_00000000000000000000000000\",\"retry\":{\"class\":\"no\"},\"effect\":\"none\"}";

    /// Over the pinned connection the ticket request is the sessions POST with the token in Authorization only. A 501
    /// problem (no fast listener) prints and exits 9, by its kind. A 200 answer missing its URL is refused with exit
    /// 1, and neither stream shows the ticket.
    #[test]
    fn the_ticket_exchange_runs_over_tls_and_never_prints_the_ticket() {
        let words = ["racks", "fast", "--namespace", NS];
        let (code, out, err, head) =
            run_racks(&words, "table", json_response(501, FEATURE_DISABLED));
        assert_eq!(code, 9, "{err}");
        assert!(out.contains("ERR_FEATURE_DISABLED"), "{out}");
        assert!(err.contains("HTTP 501"), "{err}");
        let line = head.lines().next().unwrap();
        assert_eq!(
            line,
            format!("POST /v1/namespaces/{NS}/observability/racks/sessions HTTP/1.1")
        );
        assert!(!line.contains(TOKEN));
        assert!(head.contains(&format!("Authorization: Bearer {TOKEN}\r\n")));
        let mut v = answer("https://127.0.0.1:1/v1/telemetry/racks/fast");
        v.as_object_mut().unwrap().remove("url");
        let (code, out, err, _) = run_racks(&words, "json", json_response(200, &v.to_string()));
        assert_eq!(code, 1, "{err}");
        assert!(out.is_empty(), "{out}");
        assert!(err.contains("`url`"), "{err}");
        assert!(!err.contains("rst1.") && !out.contains("rst1."), "{err}");
    }

    /// A ticket answer whose endpoint never answers QUIC (a bound UDP socket that reads nothing back): stderr says the
    /// fast path is blocked and the 1 Hz view continues, exit 13 after the 5 s handshake bound, and the ticket is never
    /// printed.
    #[test]
    fn a_silent_udp_endpoint_is_a_blocked_fast_path() {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "https://127.0.0.1:{}/v1/telemetry/racks/fast",
            sink.local_addr().unwrap().port()
        );
        let (code, out, err, _) = run_racks(
            &["racks", "fast", "--namespace", NS],
            "table",
            json_response(200, &answer(&url).to_string()),
        );
        assert_eq!(code, 13, "{err}");
        assert!(err.contains("the fast path is blocked"), "{err}");
        assert!(err.contains("`racks watch` view continues"), "{err}");
        assert!(
            !err.contains("rst1.") && !out.contains("rst1."),
            "{out}{err}"
        );
        drop(sink);
    }
}
