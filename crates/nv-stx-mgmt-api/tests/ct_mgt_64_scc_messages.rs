//! CT-MGT-64 (unit part; SEAM-17 §3.21.1, SEAM-19 §3.7 and CT-DEP-54's unit part): the SCC messages of
//! `schemas/rpc/mgmt/v1/service-control.proto`, first slice.
//!
//! - **Golden.** `schemas/rpc/fixtures/mgmt-scc/v1/cases.hex` is laid by `tools/fixture-ref/mgmt_scc.py`, which writes
//!   the protobuf wire format itself. Every `packet`/`ok` case decodes to the value built here and re-encodes byte for
//!   byte; every `packet`/`reject` case is refused by `decode_packet`; every `hello_ack` case is checked against the
//!   reference's expected token (bytes 0x01..0x20) and role kms, `ok` passing and `reject` refused with the named
//!   refusal.
//! - **Launch proof.** Deny: another launch's token, an all-zero token, a wrong role, another major. Allow: the current
//!   launch's token, role and major.
//! - **Packets.** A packet over 64 KiB is refused before decoding, for `KmsAdmin` and `KmsAdminResult` alike, and
//!   never produced; exactly 64 KiB passes. An empty envelope is refused.
//! - **KMS relay.** Only a kms role offering exactly `kms-admin.v1`.
//! - **Redaction.** `Debug` of `HelloAck`, `KmsAdmin` and `KmsAdminResult` prints no token or payload byte.
//! - **Capability pair** (S4.13 slice 1). `CapabilityQuery` and `CapabilityReport` decode and re-encode byte for byte;
//!   every `capability` case is checked with `check_capability_report`, `ok` passing (explicit absent, observed) and
//!   `reject` refused with the named refusal.
//! - **Namespace metrics** (S4.22 slice 1b, ruling R9). Golden query and report packets; `ns_report` cases taken by
//!   `NsMetricsAssembler` as a one-part fetch, an unknown metric name, label key or value tag, a non-canonical
//!   namespace and a left-out count (ruling R22) refused, the recorder's `unrecorded` carried (#2692 M2); a report over 64 KiB refused before decoding; only an lb offering `ns-metrics.v1` is queried.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{
    CAP_DEV_FAULTS_V1, CAP_KMS_ADMIN_V1, CAP_NS_METRICS_V1, CapabilityAnswer, CapabilityQuery,
    CapabilityRefusal, CapabilityReport, DispatchOrigin, FaultResult, FaultState,
    HOST_METHOD_METADATA_DISPATCH, HandlerRole, Hello, HelloAck, HostOrigin, KmsAdmin,
    KmsAdminResult, MAX_PACKET_BYTES, NamespaceFamily, NamespaceMetricsQuery,
    NamespaceMetricsReport, NsMetricsAssembler, NsMetricsRefusal, Origin, OriginFrom,
    ProductDispatch, ProductDispatchResult, ProviderOrigin, Role, ScBody, ScMessage, SccRefusal,
    StorageDiscoveryEntry, StorageDiscoveryQuery, StorageDiscoveryReport, StoragePoolAdopt,
    StoragePoolAdoptResult, check_capability_report, check_hello, check_hello_ack, check_origin,
    decode_packet, encode_packet, may_product_dispatch, may_query_ns_metrics, may_relay_dev_faults,
    may_relay_kms_admin,
};
use nv_stx_telemetry::export::channel::{
    BodyError, FamilyValue, HistogramValue, LabelPair, SampleValue, sample_value,
};
use nv_stx_telemetry::export::prometheus::{ExportScope, Family, Sample, Value};
use nv_stx_telemetry::metric::metrics;
use nv_stx_types::id::NamespaceId;
use prost::Message as _;

struct Case {
    name: String,
    op: String,
    ok: bool,
    bytes: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/rpc/fixtures/mgmt-scc/v1/cases.hex");
    let text = std::fs::read_to_string(path).unwrap();
    let mut out = Vec::new();
    for block in text.split("\n\n").filter(|b| b.contains("# name: ")) {
        let mut f: BTreeMap<&str, String> = BTreeMap::new();
        let mut hex = String::new();
        for line in block.lines() {
            if let Some(rest) = line.strip_prefix("# ") {
                if let Some((k, v)) = rest.split_once(": ") {
                    f.insert(k, v.to_string());
                }
            } else if line != "-" {
                hex.push_str(line.trim());
            }
        }
        let expect = f["expect"].clone();
        assert!(expect == "ok" || expect == "reject", "{expect}");
        out.push(Case {
            name: f["name"].clone(),
            op: f["op"].clone(),
            ok: expect == "ok",
            bytes: (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect(),
        });
    }
    out
}

/// The reference's expected per-launch token: bytes 0x01..=0x20 (an obviously fake fixed pattern).
fn token_bytes() -> Vec<u8> {
    (1u8..=32).collect()
}

fn expected_token() -> InstanceToken {
    InstanceToken::from_wire(&token_bytes()).unwrap()
}

fn ack(role: Role, caps: &[&str]) -> HelloAck {
    HelloAck {
        protocol_major: 1,
        protocol_minor: 0,
        role: i32::from(role),
        pid: 4242,
        instance_token: token_bytes(),
        loaded_artifact_digest: vec![0xd1; 32],
        release_version: "0.1.0".into(),
        capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
    }
}

/// The value each `ok` case must decode to, built here independently of the reference.
fn expected_body(name: &str) -> ScBody {
    match name {
        "hello-v1-0" => ScBody::Hello(Hello {
            protocol_major: 1,
            protocol_minor: 0,
        }),
        "hello-v1-3" => ScBody::Hello(Hello {
            protocol_major: 1,
            protocol_minor: 3,
        }),
        "hello-ack-kms" | "ack-ok" => ScBody::HelloAck(ack(Role::Kms, &["kms-admin.v1"])),
        "hello-ack-lb" => ScBody::HelloAck(HelloAck {
            protocol_minor: 2,
            pid: 7,
            release_version: "1.2.3-dev".into(),
            ..ack(Role::Lb, &["mgmt-handler.v1:s3_adapter", "x.v9"])
        }),
        "ack-ok-minor-9" => ScBody::HelloAck(HelloAck {
            protocol_minor: 9,
            ..ack(Role::Kms, &["kms-admin.v1"])
        }),
        "ack-ok-no-caps" => ScBody::HelloAck(ack(Role::Kms, &[])),
        "kms-admin" => ScBody::KmsAdmin(KmsAdmin {
            request: b"\x0a\x03abc".to_vec(),
        }),
        "kms-admin-empty" => ScBody::KmsAdmin(KmsAdmin { request: vec![] }),
        "kms-admin-result" => ScBody::KmsAdminResult(KmsAdminResult {
            result: vec![0x10, 0x01, 0x18, 0x02],
        }),
        "product-dispatch" => ScBody::ProductDispatch(dispatch(Some(provider_origin()))),
        "product-dispatch-middle" => ScBody::ProductDispatch(ProductDispatch {
            part: 2,
            last: false,
            fragment: b"abc".to_vec(),
            ..dispatch(Some(host_origin()))
        }),
        "product-dispatch-no-origin" => ScBody::ProductDispatch(dispatch(None)),
        "product-dispatch-result" => ScBody::ProductDispatchResult(ProductDispatchResult {
            request_id: rid(),
            part: 1,
            last: true,
            fragment: vec![0x08, 0xc8, 0x01],
        }),
        "ns-metrics-query" => ScBody::NamespaceMetricsQuery(NamespaceMetricsQuery {
            request_id: rid(),
            part: 0,
            snapshot_id: 0,
        }),
        "ns-metrics-query-part-2" => ScBody::NamespaceMetricsQuery(NamespaceMetricsQuery {
            request_id: rid(),
            part: 2,
            snapshot_id: 7,
        }),
        "ns-metrics-report" => ScBody::NamespaceMetricsReport(report(false)),
        "ns-metrics-report-last" => ScBody::NamespaceMetricsReport(NamespaceMetricsReport {
            part: 1,
            series_dropped: 5,
            families: Vec::new(),
            ..report(true)
        }),
        // S1.6 task 5: the storage discovery query and its report (tags 10 and 11)
        "storage-discovery-query" => {
            ScBody::StorageDiscoveryQuery(StorageDiscoveryQuery { request_id: 7 })
        }
        "storage-discovery-report" => ScBody::StorageDiscoveryReport(StorageDiscoveryReport {
            discoveries: vec![StorageDiscoveryEntry {
                mount_ref: "/mnt/kingston1tb".into(),
                fs_uuid: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into(),
                fs_uuid_source: "udev".into(),
                device_id_kind: "nguid".into(),
                device_id: "00112233445566778899aabbccddeeff".into(),
                device_serial: "S6XNNS0T123456".into(),
                attachment: "host-exported".into(),
                transport: "rdma".into(),
                size_bytes: 1_000_204_886_016,
                free_bytes: 999_000_000_000,
                media_class: "nvme".into(),
                descriptor: "ours".into(),
                occupied: true,
                qualification: "development-only".into(),
                excluded: String::new(),
            }],
            truncated: true,
            observed_unix_ms: 1_800_000_000_123,
            request_id: 7,
            error: String::new(),
        }),
        "storage-discovery-error" => ScBody::StorageDiscoveryReport(StorageDiscoveryReport {
            request_id: 7,
            error: "ERR_DEPENDENCY_UNAVAILABLE".into(),
            ..StorageDiscoveryReport::default()
        }),
        // q192 G5 PR2: the storage pool adoption and its answers (tags 16 and 17)
        "storage-pool-adopt" => ScBody::StoragePoolAdopt(StoragePoolAdopt {
            request_id: 9,
            mount: "/mnt/kingston1tb".into(),
            fs_uuid: (0x01..=0x10).collect(),
        }),
        "storage-pool-adopt-result" | "storage-pool-adopt-already" => {
            ScBody::StoragePoolAdoptResult(StoragePoolAdoptResult {
                request_id: 9,
                outcome: if name == "storage-pool-adopt-result" {
                    1
                } else {
                    2
                },
                pool_id: vec![0x13; 16],
                fs_uuid: (0x01..=0x10).collect(),
                error: String::new(),
            })
        }
        "storage-pool-adopt-refused" => ScBody::StoragePoolAdoptResult(StoragePoolAdoptResult {
            request_id: 9,
            outcome: 3,
            error: "PF_ADOPT_NOT_XFS".into(),
            ..StoragePoolAdoptResult::default()
        }),
        "fault-result-armed" => ScBody::FaultResult(fault_result(fid(), FaultState::Armed, 0)),
        "fault-result-disarmed" => {
            ScBody::FaultResult(fault_result(fid(), FaultState::Disarmed, 2))
        }
        "fault-result-not-armed" => {
            ScBody::FaultResult(fault_result(fid(), FaultState::NotArmed, 0))
        }
        "fault-result-refused-unknown" => {
            ScBody::FaultResult(FaultResult::refused(Vec::new(), "ERR_UNSUPPORTED"))
        }
        "fault-result-cleared" => ScBody::FaultResult(FaultResult {
            cleared: 3,
            ..fault_result(Vec::new(), FaultState::Disarmed, 0)
        }),
        #[cfg(feature = "dev-failpoints")]
        "fault-arm" => ScBody::FaultArm(fault_arm("io.w6.before_commit", b"fp-", 3, 60_000)),
        #[cfg(feature = "dev-failpoints")]
        "fault-arm-w7" => ScBody::FaultArm(fault_arm("io.w7.after_ack", b"a/b/", 1, 1)),
        #[cfg(feature = "dev-failpoints")]
        "fault-disarm" => ScBody::FaultDisarm(nv_stx_mgmt_api::scc::FaultDisarm {
            id: fid(),
            all: false,
            request_id: (0x61..=0x70).collect(),
        }),
        #[cfg(feature = "dev-failpoints")]
        "fault-disarm-all" => ScBody::FaultDisarm(nv_stx_mgmt_api::scc::FaultDisarm {
            id: Vec::new(),
            all: true,
            request_id: Vec::new(),
        }),
        "capability-query" => ScBody::CapabilityQuery(CapabilityQuery {}),
        "capability-report-absent" => ScBody::CapabilityReport(CapabilityReport::absent(AT_MS)),
        "capability-report-observed" => ScBody::CapabilityReport(CapabilityReport {
            report_json: REPORT.to_vec(),
            provider_generation: 1,
            reported_at_ms: AT_MS,
        }),
        "hello-ack-storage-capability" => ScBody::HelloAck(ack(
            Role::Storage,
            &["mgmt-handler.v1:metadata", "capability-report.v1"],
        )),
        other => panic!("no expected value for ok case {other}"),
    }
}

/// The opaque report bytes of the capability fixtures (the wire never parses them).
const REPORT: &[u8] = br#"{"schema":"nv-stx.ffi.capability-report/1"}"#;
/// The fixtures' `reported_at_ms`.
const AT_MS: u64 = 1_762_400_000_000;

/// What each `capability` case's `check_capability_report` gives, built here independently of the reference.
fn expected_capability(name: &str) -> Result<CapabilityAnswer, CapabilityRefusal> {
    match name {
        "cap-absent-bare" => Ok(CapabilityAnswer::Absent { reported_at_ms: 0 }),
        "cap-observed-gen-7" => Ok(CapabilityAnswer::Observed {
            report_json: REPORT.to_vec(),
            provider_generation: 7,
            reported_at_ms: AT_MS,
        }),
        "cap-report-gen-zero" => Err(CapabilityRefusal::GenerationZero),
        "cap-gen-without-report" => Err(CapabilityRefusal::ReportWithoutGeneration),
        other => panic!("no expected capability answer for {other}"),
    }
}

/// Namespace 1's canonical text, from the SEAM-02 type (the reference writes the literal).
fn ns_a() -> NamespaceId {
    NamespaceId::from_bytes(1u128.to_be_bytes()).unwrap()
}

/// The reference's histogram buckets: one count at bound 3, two at bound 12, of `latency_v1`'s 19.
fn buckets() -> Vec<u64> {
    let mut b = vec![0; 19];
    b[3] = 1;
    b[12] = 2;
    b
}

/// The reference's report: snapshot 7, part 0, one family of namespace 1 with one `GetObject`/`ok` histogram sample.
fn report(last: bool) -> NamespaceMetricsReport {
    NamespaceMetricsReport {
        request_id: rid(),
        snapshot_id: 7,
        part: 0,
        last,
        total_families: 1,
        epoch: 0x0123_4567_89ab_cdef,
        series_dropped: 0,
        families: vec![NamespaceFamily {
            namespace: ns_a().to_text(),
            family: Some(FamilyValue {
                name: "nvstx_s3_request_duration_seconds".into(),
                samples: vec![SampleValue {
                    labels: vec![
                        LabelPair {
                            key: "op".into(),
                            value: "GetObject".into(),
                        },
                        LabelPair {
                            key: "outcome".into(),
                            value: "ok".into(),
                        },
                    ],
                    value: Some(sample_value::Value::Histogram(HistogramValue {
                        buckets: buckets(),
                        sum: 0.375,
                    })),
                }],
            }),
        }],
        families_left_out: 0,
        samples_left_out: 0,
        unrecorded: 0,
    }
}

/// The refusal each `ns_report`/`reject` case must produce.
fn expected_ns_refusal(name: &str) -> NsMetricsRefusal {
    match name {
        "ns-report-unknown-name" => NsMetricsRefusal::Family(BodyError::UnknownFamily),
        "ns-report-undeclared-key" => NsMetricsRefusal::Family(BodyError::UndeclaredLabel),
        "ns-report-unknown-value-tag" => NsMetricsRefusal::Family(BodyError::WrongValue),
        "ns-report-not-canonical-ns" => NsMetricsRefusal::Namespace,
        // ruling R22: a cut snapshot fails closed
        "ns-report-left-out" => NsMetricsRefusal::Incomplete {
            families: 1,
            samples: 0,
        },
        other => panic!("no expected refusal for ns_report case {other}"),
    }
}

/// A fixture's request ID as the assembler's.
fn rid16() -> [u8; 16] {
    rid().try_into().unwrap()
}

/// The reference's fault id: development session 0x5A.. and console seq 7.
fn fid() -> Vec<u8> {
    let mut v = vec![0x5A; 16];
    v.extend(7u32.to_be_bytes());
    v
}

fn fault_result(id: Vec<u8>, state: FaultState, hits: u64) -> FaultResult {
    FaultResult {
        id,
        state: state as i32,
        hits,
        error_code: String::new(),
        cleared: 0,
    }
}

#[cfg(feature = "dev-failpoints")]
fn fault_arm(
    failpoint: &str,
    prefix: &[u8],
    max_hits: u64,
    expires_ms: u64,
) -> nv_stx_mgmt_api::scc::FaultArm {
    nv_stx_mgmt_api::scc::FaultArm {
        id: fid(),
        failpoint: failpoint.to_owned(),
        selector: Some(nv_stx_mgmt_api::scc::FaultSelector {
            namespace_id: vec![0x4E; 16],
            bucket_id: vec![0x42; 16],
            key_prefix: prefix.to_vec(),
        }),
        max_hits,
        expires_ms,
        request_id: (0x61..=0x70).collect(),
    }
}

/// The reference's request ID: bytes 0x41..=0x50 (an obviously fake fixed pattern).
fn rid() -> Vec<u8> {
    (0x41u8..=0x50).collect()
}

fn provider_origin() -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Provider(ProviderOrigin {
            provider_code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: vec![0xc2; 32],
        })),
    }
}

fn host_origin() -> DispatchOrigin {
    DispatchOrigin {
        from: Some(OriginFrom::Host(HostOrigin {})),
    }
}

/// `ProductDispatch` metadata, part 0, last, carrying a fragment that opens a `DispatchRequest` with the request ID.
fn dispatch(origin: Option<DispatchOrigin>) -> ProductDispatch {
    let mut fragment = vec![0x0a, 0x10];
    fragment.extend(rid());
    ProductDispatch {
        request_id: rid(),
        role: "metadata".into(),
        part: 0,
        last: true,
        fragment,
        origin,
    }
}

/// The refusal each `hello_ack`/`reject` case must produce (`None`: refused by the decoder).
fn expected_refusal(name: &str) -> Option<SccRefusal> {
    Some(match name {
        "ack-wrong-token" => SccRefusal::TokenMismatch,
        "ack-zero-token" | "ack-no-token" | "ack-short-token" | "ack-long-token" => {
            SccRefusal::TokenMalformed
        }
        "ack-wrong-role" => SccRefusal::RoleMismatch,
        "ack-role-unspecified" => SccRefusal::RoleInvalid { got: 0 },
        "ack-role-unknown" => SccRefusal::RoleInvalid { got: 9 },
        "ack-major-2" => SccRefusal::ProtocolMajor { got: 2 },
        "ack-major-0" => SccRefusal::ProtocolMajor { got: 0 },
        "ack-pid-zero" => SccRefusal::PidZero,
        "ack-short-digest" | "ack-zero-digest" => SccRefusal::DigestMalformed,
        "ack-no-release" | "ack-long-release" | "ack-release-control" => {
            SccRefusal::ReleaseVersionMalformed
        }
        "ack-empty-cap" | "ack-long-cap" | "ack-cap-space" | "ack-33-caps" => {
            SccRefusal::CapabilitiesMalformed
        }
        "ack-not-utf8-release" => return None,
        other => panic!("no expected refusal for reject case {other}"),
    })
}

#[test]
fn ct_mgt_64_golden_fixtures() {
    let all = cases();
    let count = |op: &str, ok: bool| all.iter().filter(|c| c.op == op && c.ok == ok).count();
    // Non-vacuity: each decoder and the check see accepted and refused inputs.
    // 27 = 16 + 4 namespace metrics cases (S4.22) + 3 storage discovery cases (S1.6 task 5) + S4.13 slice 1's
    // capability query, two capability reports and the storage HelloAck offering capability-report.v1; 31 with q192 G5
    // PR2's adopt request and its three answers (adopted, already adopted, refused)
    assert_eq!(count("packet", true), 31);
    assert_eq!(count("capability", true), 2);
    assert_eq!(count("capability", false), 2);
    assert_eq!(count("packet", false), 4);
    assert_eq!(count("fault_packet", true), 4);
    assert_eq!(count("hello_ack", true), 3);
    assert_eq!(count("hello_ack", false), 21);
    assert_eq!(count("ns_report", true), 2);
    assert_eq!(count("ns_report", false), 5);
    let expected = expected_token();
    for c in &all {
        match (c.op.as_str(), c.ok) {
            // the ruling's condition 2: with the feature tags 7 and 8 decode and re-encode byte for byte; without it
            // the build has no decoder for them and refuses them as an empty envelope
            #[cfg(feature = "dev-failpoints")]
            ("fault_packet", true) => {
                let body = decode_packet(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_body(&c.name);
                assert_eq!(body, want, "{}", c.name);
                assert_eq!(encode_packet(want).unwrap(), c.bytes, "{}", c.name);
            }
            #[cfg(not(feature = "dev-failpoints"))]
            ("fault_packet", true) => {
                assert_eq!(
                    decode_packet(&c.bytes),
                    Err(SccRefusal::EmptyEnvelope),
                    "{}: a build without dev-failpoints decoded it",
                    c.name
                );
            }
            ("packet", true) => {
                let body = decode_packet(&c.bytes).unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_body(&c.name);
                assert_eq!(body, want, "{}", c.name);
                assert_eq!(encode_packet(want).unwrap(), c.bytes, "{}", c.name);
            }
            ("packet", false) => {
                assert!(decode_packet(&c.bytes).is_err(), "{} decoded", c.name);
            }
            ("capability", ok) => {
                let ScBody::CapabilityReport(r) = decode_packet(&c.bytes).unwrap() else {
                    panic!("{}: not a CapabilityReport", c.name)
                };
                let got = check_capability_report(&r);
                assert_eq!(got.is_ok(), ok, "{}", c.name);
                assert_eq!(got, expected_capability(&c.name), "{}", c.name);
                assert_eq!(
                    encode_packet(ScBody::CapabilityReport(r)).unwrap(),
                    c.bytes,
                    "{}",
                    c.name
                );
            }
            ("hello_ack", true) => {
                let ScBody::HelloAck(a) = decode_packet(&c.bytes).unwrap() else {
                    panic!("{}: not a HelloAck", c.name)
                };
                check_hello_ack(&expected, Role::Kms, &a)
                    .unwrap_or_else(|e| panic!("{}: {e}", c.name));
                let want = expected_body(&c.name);
                assert_eq!(ScBody::HelloAck(a), want, "{}", c.name);
                assert_eq!(encode_packet(want).unwrap(), c.bytes, "{}", c.name);
            }
            ("hello_ack", false) => match expected_refusal(&c.name) {
                None => assert_eq!(
                    decode_packet(&c.bytes),
                    Err(SccRefusal::Malformed),
                    "{}",
                    c.name
                ),
                Some(want) => {
                    let ScBody::HelloAck(a) = decode_packet(&c.bytes).unwrap() else {
                        panic!("{}: not a HelloAck", c.name)
                    };
                    assert_eq!(
                        check_hello_ack(&expected, Role::Kms, &a),
                        Err(want),
                        "{}",
                        c.name
                    );
                }
            },
            ("ns_report", ok) => {
                let ScBody::NamespaceMetricsReport(r) = decode_packet(&c.bytes).unwrap() else {
                    panic!("{}: not a NamespaceMetricsReport", c.name)
                };
                let got = NsMetricsAssembler::new(rid16()).push(r);
                if ok {
                    let s = got
                        .unwrap_or_else(|e| panic!("{}: {e}", c.name))
                        .expect("a last part");
                    let scope = ExportScope::Namespace(ns_a().to_text());
                    let want = vec![Family {
                        desc: &metrics::S3_REQUEST_DURATION_SECONDS,
                        samples: vec![Sample {
                            scope,
                            labels: vec![("op", "GetObject".into()), ("outcome", "ok".into())],
                            value: Value::Histogram {
                                buckets: buckets(),
                                sum: 0.375,
                            },
                        }],
                    }];
                    assert_eq!(
                        (s.snapshot_id, s.epoch, s.namespaces.len()),
                        (7, 0x0123_4567_89ab_cdef, 1),
                        "{}",
                        c.name
                    );
                    assert_eq!(s.namespaces[&ns_a()], want, "{}", c.name);
                    // XO ruling, #2692 M2: the recorder's namespace-limit count crosses as laid
                    let unrecorded = match c.name.as_str() {
                        "ns-report-one-part" => 0,
                        "ns-report-unrecorded" => 2,
                        other => panic!("no expected unrecorded for ns_report case {other}"),
                    };
                    assert_eq!(s.unrecorded, unrecorded, "{}", c.name);
                } else {
                    assert_eq!(got, Err(expected_ns_refusal(&c.name)), "{}", c.name);
                }
            }
            (op, _) => panic!("{}: unknown op {op}", c.name),
        }
    }
}

#[test]
fn ct_mgt_64_hello_ack_allow_current_launch() {
    let a = ack(Role::Kms, &[CAP_KMS_ADMIN_V1]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Kms, &a).map(|c| c.role()),
        Ok(Role::Kms)
    );
    let lb = ack(Role::Lb, &["mgmt-handler.v1:s3_adapter"]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Lb, &lb).map(|c| c.role()),
        Ok(Role::Lb)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_stale_token() {
    // The same role and uid, but a token from another launch (a fresh draw stands in for the current launch).
    let current = InstanceToken::generate().unwrap();
    let stale = ack(Role::Storage, &[]);
    assert_eq!(
        check_hello_ack(&current, Role::Storage, &stale),
        Err(SccRefusal::TokenMismatch)
    );
    // The role echoing the current launch's token is accepted.
    let fresh = HelloAck {
        instance_token: current.wire_bytes().to_vec(),
        ..ack(Role::Storage, &[])
    };
    assert_eq!(
        check_hello_ack(&current, Role::Storage, &fresh).map(|c| c.role()),
        Ok(Role::Storage)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_zero_token() {
    let a = HelloAck {
        instance_token: vec![0; 32],
        ..ack(Role::Kms, &[])
    };
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Kms, &a),
        Err(SccRefusal::TokenMalformed)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_wrong_role() {
    let a = ack(Role::Lb, &[]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Kms, &a),
        Err(SccRefusal::RoleMismatch)
    );
    // An agent that expects "unspecified" manages nothing.
    let k = ack(Role::Kms, &[]);
    assert_eq!(
        check_hello_ack(&expected_token(), Role::Unspecified, &k),
        Err(SccRefusal::RoleMismatch)
    );
}

#[test]
fn ct_mgt_64_hello_ack_deny_other_major() {
    for major in [0, 2, u32::MAX] {
        let a = HelloAck {
            protocol_major: major,
            ..ack(Role::Kms, &[])
        };
        assert_eq!(
            check_hello_ack(&expected_token(), Role::Kms, &a),
            Err(SccRefusal::ProtocolMajor { got: major })
        );
    }
}

#[test]
fn ct_mgt_64_hello_major_check() {
    assert_eq!(check_hello(&Hello::current()), Ok(()));
    assert_eq!(
        check_hello(&Hello {
            protocol_major: 1,
            protocol_minor: 7
        }),
        Ok(())
    );
    assert_eq!(
        check_hello(&Hello {
            protocol_major: 2,
            protocol_minor: 0
        }),
        Err(SccRefusal::ProtocolMajor { got: 2 })
    );
}

#[test]
fn ct_mgt_64_deny_empty_envelope() {
    assert_eq!(decode_packet(&[]), Err(SccRefusal::EmptyEnvelope));
    // An envelope whose only field is a tag this version does not define (18, length-delimited; 7-9 are the S2.13
    // fault messages, 14/15 the capability pair, 16/17 the pool-adopt pair).
    let unknown = [0x92, 0x01, 0x02, 0x08, 0x01];
    assert_eq!(decode_packet(&unknown), Err(SccRefusal::EmptyEnvelope));
    // The ruling's condition 2: a build without dev-failpoints has no decoder for tags 7 and 8 (a FaultArm with only
    // a 20-byte id; a FaultDisarm with only `all`), so they are an empty envelope there.
    #[cfg(not(feature = "dev-failpoints"))]
    for tag in [0x3a_u8, 0x42] {
        let mut p = vec![tag, 0x16, 0x0a, 0x14];
        p.extend([0x5a; 20]);
        assert_eq!(
            decode_packet(&p),
            Err(SccRefusal::EmptyEnvelope),
            "tag byte {tag:#x}"
        );
    }
    assert_eq!(
        decode_packet(&ScMessage { body: None }.encode_to_vec()),
        Err(SccRefusal::EmptyEnvelope)
    );
}

/// A `body` whose envelope encodes to exactly `target` bytes, built by growing the payload `make` carries.
fn sized(target: usize, make: fn(Vec<u8>) -> ScBody) -> (ScBody, Vec<u8>) {
    for n in (target - 16)..=target {
        let body = make(vec![0x5a; n]);
        let raw = ScMessage {
            body: Some(body.clone()),
        }
        .encode_to_vec();
        if raw.len() == target {
            return (body, raw);
        }
    }
    panic!("no payload length gives a {target}-byte packet");
}

fn kms_admin(v: Vec<u8>) -> ScBody {
    ScBody::KmsAdmin(KmsAdmin { request: v })
}

fn kms_admin_result(v: Vec<u8>) -> ScBody {
    ScBody::KmsAdminResult(KmsAdminResult { result: v })
}

#[test]
fn ct_mgt_64_kms_admin_oversize_refused_before_decode() {
    let (body, raw) = sized(MAX_PACKET_BYTES + 1, kms_admin);
    assert_eq!(
        decode_packet(&raw),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        encode_packet(body),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    // Allow: exactly 64 KiB decodes and encodes.
    let (body, raw) = sized(MAX_PACKET_BYTES, kms_admin);
    assert_eq!(decode_packet(&raw).unwrap(), body);
    assert_eq!(encode_packet(body).unwrap(), raw);
}

#[test]
fn ct_mgt_64_kms_admin_result_oversize_refused_before_decode() {
    let (body, raw) = sized(MAX_PACKET_BYTES + 1, kms_admin_result);
    assert_eq!(
        decode_packet(&raw),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        encode_packet(body),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    let (body, raw) = sized(MAX_PACKET_BYTES, kms_admin_result);
    assert_eq!(decode_packet(&raw).unwrap(), body);
    assert_eq!(encode_packet(body).unwrap(), raw);
}

#[test]
fn ct_mgt_64_oversize_refused_without_decoding() {
    // Bytes that are not a valid encoding at all: the bound answers first, so the refusal is Oversize, not Malformed.
    let junk = vec![0xff; MAX_PACKET_BYTES + 1];
    assert_eq!(
        decode_packet(&junk),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        decode_packet(&junk[..MAX_PACKET_BYTES]),
        Err(SccRefusal::Malformed)
    );
}

/// The relay decision over an ack the agent checked against the role it launched there.
fn relay(launched: Role, a: &HelloAck) -> bool {
    may_relay_kms_admin(&check_hello_ack(&expected_token(), launched, a).expect("ack accepted"))
}

#[test]
fn ct_mgt_64_kms_admin_relay_capability() {
    // Allow: kms with exactly "kms-admin.v1", unknown capabilities beside it ignored.
    assert!(relay(Role::Kms, &ack(Role::Kms, &[CAP_KMS_ADMIN_V1])));
    assert!(relay(
        Role::Kms,
        &ack(Role::Kms, &["future.v7", CAP_KMS_ADMIN_V1])
    ));
    // Deny: missing.
    assert!(!relay(Role::Kms, &ack(Role::Kms, &[])));
    // Deny: only other strings (near misses included).
    for other in [
        "kms-admin.v2",
        "KMS-ADMIN.V1",
        "kms-admin",
        "kms-admin.v1x",
        "future.v7",
    ] {
        assert!(!relay(Role::Kms, &ack(Role::Kms, &[other])), "{other}");
    }
    // Deny: not the kms role, even when it offers the capability.
    for role in [Role::Lb, Role::Storage] {
        assert!(!relay(role, &ack(role, &[CAP_KMS_ADMIN_V1])), "{role:?}");
    }
    assert_eq!(CAP_KMS_ADMIN_V1, "kms-admin.v1");
}

#[test]
fn ct_mgt_64_kms_admin_relay_needs_the_launched_role() {
    // Deny: a peer behind an lb or storage socket that claims to be kms and offers the capability never yields a
    // checked ack, so there is nothing `may_relay_kms_admin` could accept (it takes only a `CheckedHelloAck`).
    let forged = ack(Role::Kms, &[CAP_KMS_ADMIN_V1]);
    for launched in [Role::Lb, Role::Storage, Role::Unspecified] {
        assert_eq!(
            check_hello_ack(&expected_token(), launched, &forged),
            Err(SccRefusal::RoleMismatch),
            "{launched:?}"
        );
    }
    // Deny: the right role with a stale token is refused before any relay decision.
    let stale = InstanceToken::generate().unwrap();
    assert_eq!(
        check_hello_ack(&stale, Role::Kms, &forged),
        Err(SccRefusal::TokenMismatch)
    );
    // Allow: the same ack behind the kms socket it was launched on, with the current token.
    assert!(relay(Role::Kms, &forged));
}

#[test]
fn ct_mgt_64_debug_redacts_token_and_payloads() {
    let a = ack(Role::Kms, &[CAP_KMS_ADMIN_V1]);
    for d in [
        format!("{a:?}"),
        format!("{:?}", ScBody::HelloAck(a.clone())),
    ] {
        assert!(d.contains("<redacted 32 bytes>"), "{d}");
        assert!(!d.contains("1, 2, 3, 4"), "{d}");
    }
    let secret = b"\x07SHARE-PLACEHOLDER".to_vec();
    let k = KmsAdmin {
        request: secret.clone(),
    };
    let r = KmsAdminResult { result: secret };
    for d in [
        format!("{k:?}"),
        format!("{r:?}"),
        format!("{:?}", ScBody::KmsAdmin(k.clone())),
    ] {
        assert!(d.contains("<18 bytes>"), "{d}");
        assert!(!d.contains("SHARE") && !d.contains("83, 72"), "{d}");
    }
}

#[test]
fn ct_mgt_64_origin_of_each_fixture() {
    let all = cases();
    let origin_of = |name: &str| {
        let c = all.iter().find(|c| c.name == name).expect(name);
        let ScBody::ProductDispatch(d) = decode_packet(&c.bytes).unwrap() else {
            panic!("{name}: not a ProductDispatch")
        };
        check_origin(d.origin.as_ref())
    };
    // Allow: a forwarded cp-023 REQUEST and the agent's own dispatch.
    assert_eq!(
        origin_of("product-dispatch"),
        Ok(Origin::Provider {
            code: HOST_METHOD_METADATA_DISPATCH,
            provider: "cp-023".into(),
            release_digest: [0xc2; 32],
        })
    );
    assert_eq!(origin_of("product-dispatch-middle"), Ok(Origin::Host));
    // Deny: the wire decodes without an origin, and the check refuses it before any handler runs.
    assert_eq!(
        origin_of("product-dispatch-no-origin"),
        Err(SccRefusal::OriginMissing)
    );
}

#[test]
fn ct_mgt_64_origin_deny_malformed_allow_well_formed() {
    // Deny: an origin with `from` unset is as absent as no origin.
    assert_eq!(
        check_origin(Some(&DispatchOrigin { from: None })),
        Err(SccRefusal::OriginMissing)
    );
    assert_eq!(check_origin(None), Err(SccRefusal::OriginMissing));
    let with = |code: u32, name: &str, digest: Vec<u8>| DispatchOrigin {
        from: Some(OriginFrom::Provider(ProviderOrigin {
            provider_code: code,
            provider: name.into(),
            release_digest: digest,
        })),
    };
    let long = "p".repeat(65);
    for (why, o) in [
        ("code 0", with(0, "cp-023", vec![0xc2; 32])),
        ("empty name", with(0x0101, "", vec![0xc2; 32])),
        ("65-byte name", with(0x0101, &long, vec![0xc2; 32])),
        ("name with a space", with(0x0101, "cp 023", vec![0xc2; 32])),
        ("31-byte digest", with(0x0101, "cp-023", vec![0xc2; 31])),
        ("33-byte digest", with(0x0101, "cp-023", vec![0xc2; 33])),
        ("zero digest", with(0x0101, "cp-023", vec![0; 32])),
    ] {
        assert_eq!(
            check_origin(Some(&o)),
            Err(SccRefusal::OriginMalformed),
            "{why}"
        );
    }
    // Allow: a 64-byte name and any non-zero code are well formed; the handler's allowlist decides what they may name.
    let edge = "p".repeat(64);
    assert!(matches!(
        check_origin(Some(&with(0x0102, &edge, vec![0x01; 32]))),
        Ok(Origin::Provider { code: 0x0102, .. })
    ));
}

#[test]
fn ct_mgt_64_product_dispatch_only_to_an_offering_role() {
    let storage = |caps: &[&str]| {
        check_hello_ack(&expected_token(), Role::Storage, &ack(Role::Storage, caps))
            .expect("ack accepted")
    };
    // Allow: storage offered mgmt-handler.v1:metadata.
    let offered = storage(&["mgmt-handler.v1:metadata"]);
    assert!(may_product_dispatch(&offered, HandlerRole::Metadata));
    // Deny: a role it did not offer, a role another service answers, and no offer at all.
    assert!(!may_product_dispatch(&offered, HandlerRole::Authorization));
    assert!(!may_product_dispatch(&offered, HandlerRole::S3Adapter));
    assert!(!may_product_dispatch(&storage(&[]), HandlerRole::Metadata));
    // Deny: an lb that claims a storage handler; the role's service decides, not the capability string alone.
    let lb = check_hello_ack(
        &expected_token(),
        Role::Lb,
        &ack(
            Role::Lb,
            &["mgmt-handler.v1:metadata", "mgmt-handler.v1:s3_adapter"],
        ),
    )
    .expect("ack accepted");
    assert!(!may_product_dispatch(&lb, HandlerRole::Metadata));
    assert!(may_product_dispatch(&lb, HandlerRole::S3Adapter));
}

/// A report grown through its `request_id` (the decoder does not judge its length; the assembler does).
fn ns_metrics_report(v: Vec<u8>) -> ScBody {
    ScBody::NamespaceMetricsReport(NamespaceMetricsReport {
        request_id: v,
        last: true,
        ..NamespaceMetricsReport::default()
    })
}

/// A namespace metrics report over 64 KiB is refused before decoding and never produced; exactly 64 KiB passes.
#[test]
fn ct_mgt_64_ns_metrics_report_oversize_refused_before_decode() {
    let (body, raw) = sized(MAX_PACKET_BYTES + 1, ns_metrics_report);
    assert_eq!(
        decode_packet(&raw),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    assert_eq!(
        encode_packet(body),
        Err(SccRefusal::Oversize {
            len: MAX_PACKET_BYTES + 1
        })
    );
    let (body, raw) = sized(MAX_PACKET_BYTES, ns_metrics_report);
    assert_eq!(decode_packet(&raw).unwrap(), body);
    assert_eq!(encode_packet(body).unwrap(), raw);
}

/// ALLOW: an lb that offered exactly `ns-metrics.v1`. DENY: no offer, near misses, and another role offering it.
#[test]
fn ct_mgt_64_ns_metrics_only_from_an_offering_lb() {
    let checked = |role: Role, caps: &[&str]| {
        check_hello_ack(&expected_token(), role, &ack(role, caps)).expect("ack accepted")
    };
    assert_eq!(CAP_NS_METRICS_V1, "ns-metrics.v1");
    assert!(may_query_ns_metrics(&checked(
        Role::Lb,
        &["mgmt-handler.v1:s3_adapter", CAP_NS_METRICS_V1]
    )));
    assert!(!may_query_ns_metrics(&checked(Role::Lb, &[])));
    for other in [
        "ns-metrics.v2",
        "NS-METRICS.V1",
        "ns-metrics",
        "ns-metrics.v1x",
    ] {
        assert!(
            !may_query_ns_metrics(&checked(Role::Lb, &[other])),
            "{other}"
        );
    }
    for role in [Role::Storage, Role::Kms] {
        assert!(
            !may_query_ns_metrics(&checked(role, &[CAP_NS_METRICS_V1])),
            "{role:?}"
        );
    }
}

/// S2.13 PR-3 (the SEAM-17/19 owner's ruling, condition 1): fault messages go only to the storage role that offered
/// exactly `dev.faults.v1` in the checked ack, in every build.
#[test]
fn ct_mgt_64_dev_faults_only_to_an_offering_storage_role() {
    let storage = |caps: &[&str]| {
        check_hello_ack(&expected_token(), Role::Storage, &ack(Role::Storage, caps))
            .expect("ack accepted")
    };
    // Allow: storage offered it
    assert!(may_relay_dev_faults(&storage(&[
        "mgmt-handler.v1:metadata",
        CAP_DEV_FAULTS_V1
    ])));
    // Deny: no offer, a near miss, and a kms role that offers it
    assert!(!may_relay_dev_faults(&storage(&[
        "mgmt-handler.v1:metadata"
    ])));
    assert!(!may_relay_dev_faults(&storage(&["dev.faults.v2"])));
    let kms = check_hello_ack(
        &expected_token(),
        Role::Kms,
        &ack(Role::Kms, &[CAP_DEV_FAULTS_V1]),
    )
    .expect("ack accepted");
    assert!(!may_relay_dev_faults(&kms));
}
