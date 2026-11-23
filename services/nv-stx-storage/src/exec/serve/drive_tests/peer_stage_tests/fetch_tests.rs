//! S4.32 slice S2f: the holder's `FetchSource` (PEER 2) through two real `nv_stx_rpc::machine::Session`s (the
//! coordinator the initiator, the holder the acceptor; every frame header encoded, decoded under the receiver's limits
//! and fed to its machine, every EVENT spending and returning control-event credits), over a real CP-014 pool whose
//! records were written by the local write path, with `PeerFetch` (kind 7) tokens from the coordinator kernel's issuer
//! (`authority::peer_fetch`).
//!
//! - ALLOW, one per purpose (Read, Reconstruct, Repair): a 4 MiB record, a second 4 MiB record and a 1,000-byte record
//!   ride `WindowPosted` EVENTs after `FetchAccepted` (11 windows over two grant rounds of the C4 session's 8 credits),
//!   and the bytes are the bytes written (the oracle is the written payload, never the store's read path), each
//!   descriptor's digest theirs; the windowed time of the fetch is logged with `tracing::info!`.
//! - DENY, each beside an ALLOW on the same bed: an lb-role session; a token for another namespace, record or node; a
//!   stale read generation; a wrong purpose; a kind-6 `ReplicaWrite` token and every other kind (kind 1 included)
//!   presented for a fetch; a kind-7 token presented to a stage (`verify_replica_write`); a locator not on this node; a
//!   grant or release off the fetch's own stream; a fetch over the purpose's node budget; a token for another object
//!   generation than the stored records were written under (by the holder's RecordOwner rows), and a record of another
//!   publication or with no owner row inside an otherwise valid fetch.
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use std::time::Instant;

use nv_stx_auth::capability::FetchPurpose;
use nv_stx_auth::error::AuthError;
use nv_stx_encoded_store::store::WriteIo;
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::encode_locator;
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_kernel::authority::peer_fetch::{FetchHolder, PeerFetchIssue, issue_peer_fetch};
use nv_stx_object_io::pipeline::drive_io::OwnedRecord;
use nv_stx_rpc::frame::{END_STREAM, FrameHeader, FrameType};
use nv_stx_rpc::peer::{
    PEER_WINDOW, PEER_WINDOW_CREDITS, StageWindow, purpose, stage_window, validate_fetch_accepted,
};
use nv_stx_rpc::proto::exec as px;
use nv_stx_transport::window::GrantLedger;
use nv_stx_types::context::{BucketEncryptionSummary, EncryptionSummary};
use nv_stx_types::id::StagingLeaseId;
use prost::Message;

use super::window_tests::{Wire, feed, payload_of};
use super::*;
use crate::exec::audit_sealer::run_tests::ctx_for;
use crate::exec::peer_stage::fetch::{FetchStep, NODE_FETCH_READ_BYTES};

/// The records of every ALLOW: two 4 MiB records and one of 1,000 bytes (11 windows).
pub(super) const BIG: usize = 4 << 20;
/// The object generation (`InternalGenerationId` `tid(GEN)`) the bed's records are written under.
const GEN: u8 = 0x6E;

fn generation(n: u8) -> InternalGenerationId {
    tid(n)
}

/// Writes `(n, payload)` records into [`ALLOC`] on the bed's pool through the drive set (a local PUT's write path, its
/// `fdatasync` and receipts) under object generation [`GEN`], and returns each record's kind-1 locator encoding.
pub(super) async fn store(b: &Bed, recs: &[(u8, &[u8])]) -> Vec<Vec<u8>> {
    store_under(b, recs, GEN).await
}

/// [`store`] under object generation `tid(g)`: each record's RecordOwner row names it, as the PUT's intent row does.
async fn store_under(b: &Bed, recs: &[(u8, &[u8])], g: u8) -> Vec<Vec<u8>> {
    let c = ctx();
    for (n, _) in recs {
        b.owners.insert(
            c.scope(),
            RecordId::from_bytes(record_id(*n)).unwrap(),
            generation(g),
        );
    }
    let s = c.scope();
    let scope = StoreScope {
        capability: tid(0x98),
        tenant: s.tenant,
        namespace: s.namespace,
        allocation: AllocationId::from_bytes(ALLOC).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::WRITE,
        writer_epoch: Some(1),
    };
    let p = profile_context();
    let records = recs
        .iter()
        .map(|(n, pl)| OwnedRecord {
            record_id: RecordId::from_bytes(record_id(*n)).unwrap(),
            kind: RecordKind::DataChunk,
            security_domain: SecurityDomainId::from_bytes([0x0F; 16]).unwrap(),
            representation: RAW,
            logical_length: pl.len() as u64,
            payload: pl.to_vec(),
            parts: Vec::new(),
            tlvs: vec![Tlv {
                typ: p.typ as u16,
                flags: p.flags as u16,
                value: p.value.clone(),
            }],
            staging_lease: StagingLeaseId::from_bytes([0x5A; 16]).unwrap(),
        })
        .collect();
    let job = WriteJob {
        scope,
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records,
        stream: None,
        io: WriteIo::Pool,
    };
    let done = DriveIo::write(&*b.set, b.pool, job).await;
    done.receipts
        .unwrap()
        .iter()
        .map(|d| encode_locator(&d.locator).unwrap().to_vec())
        .collect()
}

/// What the coordinator's kernel binds in a `PeerFetch` token.
pub(super) struct FetchGrant {
    /// `None`: the context's own namespace; `Some(n)`: namespace `tid(n)` of the same tenant.
    namespace: Option<u8>,
    node: [u8; 16],
    read_generation: u64,
    /// The object generation `tid(generation)`.
    generation: u8,
    purpose: FetchPurpose,
    records: Vec<u8>,
}

impl FetchGrant {
    pub(super) fn ok(purpose: FetchPurpose, records: &[u8]) -> Self {
        Self {
            namespace: None,
            node: NODE,
            read_generation: 1,
            generation: GEN,
            purpose,
            records: records.to_vec(),
        }
    }
}

/// A token from the coordinator kernel's issuer (`issue_peer_fetch`) for `g`.
fn fetch_token(g: &FetchGrant) -> Vec<u8> {
    fetch_token_under(g, &key())
}

/// [`fetch_token`] under the C4 session key `key`.
pub(super) fn fetch_token_under(g: &FetchGrant, key: &SessionCapKey) -> Vec<u8> {
    let c = match g.namespace {
        None => ctx(),
        Some(n) => ctx_for(
            NamespaceScope {
                tenant: ctx().scope().tenant,
                namespace: tid(n),
            },
            BucketEncryptionSummary {
                id: tid(0x0E),
                mode: EncryptionSummary::None,
                security_domain: tid(0x0F),
            },
        ),
    };
    let service = ServiceInstanceRef {
        node: node(g.node),
        role: ServiceRole::Storage,
    };
    let ids: Vec<RecordId> = g
        .records
        .iter()
        .map(|n| RecordId::from_bytes(record_id(*n)).unwrap())
        .collect();
    issue_peer_fetch(
        &PeerFetchIssue {
            ctx: &c,
            purpose: g.purpose,
            read_generation: pg(g.read_generation),
            generation: generation(g.generation),
            record_ids: &ids,
            holder: FetchHolder {
                instance: instance(),
                service,
                admission: AdmissionRef {
                    service,
                    ..admission()
                },
                device_context_digest: DEVICE,
            },
            issuer: InstanceRef {
                id: tid(0x42),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            issued_at_ms: 0,
            ttl_ms: None,
        },
        tid(0x97),
        key,
    )
    .unwrap()
    .token()
    .to_vec()
}

pub(super) fn fetch_body(
    capability: Vec<u8>,
    purpose_code: u32,
    read_generation: u64,
    recs: &[(u8, &[u8])],
) -> pp::FetchSource {
    pp::FetchSource {
        purpose: purpose_code,
        read_generation,
        capability,
        records: recs
            .iter()
            .map(|(n, loc)| pp::FetchRecordRef {
                record_id: record_id(*n).to_vec(),
                security_domain: vec![0x0F; 16],
                locator: loc.to_vec(),
            })
            .collect(),
        generation: generation(GEN).as_bytes().to_vec(),
    }
}

fn fetch_env_in(body: pp::FetchSource, namespace: [u8; 16]) -> proto::Envelope {
    let mut e = envelope(method::FETCH_SOURCE, Req::FetchSource(body), namespace);
    e.ids.as_mut().unwrap().commit_id.clear();
    e
}

pub(super) fn fetch_env(body: pp::FetchSource) -> proto::Envelope {
    fetch_env_in(body, own_namespace())
}

/// A bed holding the three ALLOW records (1 and 2 of 4 MiB, 3 of 1,000 bytes); their payloads and locators.
async fn stored_bed(tag: &str, pool: [u8; 16]) -> (Bed, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let b = bed(tag, pool);
    let payloads = vec![payload_of(BIG, 1), payload_of(BIG, 2), payload_of(1_000, 3)];
    let recs: Vec<(u8, &[u8])> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| (i as u8 + 1, p.as_slice()))
        .collect();
    let locators = store(&b, &recs).await;
    (b, payloads, locators)
}

pub(super) fn refs(locators: &[Vec<u8>]) -> Vec<(u8, &[u8])> {
    locators
        .iter()
        .enumerate()
        .map(|(i, l)| (i as u8 + 1, l.as_slice()))
        .collect()
}

fn purpose_code(p: FetchPurpose) -> u32 {
    u32::from(p.code())
}

/// The holder's answer to one fetch REQUEST, without driving windows (the DENY tests and their ALLOW neighbours). An
/// accepted fetch is ended at once, freeing the session's fetch and the reservation.
async fn answer_of(b: &Bed, s: &mut PeerSession, env: &proto::Envelope) -> proto::ResponseEnvelope {
    let r = b.target.serve(s, env).await;
    b.target.end_session(s);
    r
}

fn accepted(r: &proto::ResponseEnvelope) -> bool {
    r.status == RpcStatus::Ok.to_wire() && matches!(r.body, Some(Resp::FetchAccepted(_)))
}

/// The coordinator's whole windowed fetch on the wire: the REQUEST, the holder's `FetchAccepted`, then grants of its
/// own `GrantLedger` (8 credits of 1 MiB), the holder's posts (each CRC-checked, posted at the next offset and inside
/// one record), the releases (END_STREAM on the last), and the holder's `StreamEnd` (END_STREAM). Returns the
/// descriptors and each record's bytes as received, and the number of windows.
async fn fetch_on_wire(
    b: &Bed,
    w: &mut Wire,
    s: &mut PeerSession,
    env: &proto::Envelope,
) -> (pp::FetchAccepted, Vec<Vec<u8>>, usize) {
    let (sid, a) = w.request(env, false);
    assert!(a.is_empty(), "{a:?}");
    let r = b.target.serve_on(s, sid, env).await;
    assert!(accepted(&r), "{r:?}");
    let got = w.respond(sid, &r, false);
    let Some(Resp::FetchAccepted(ref acc)) = got.body else {
        panic!("{got:?}")
    };
    let acc = acc.clone();
    let Some(Req::FetchSource(body)) = env.body.as_ref() else {
        panic!("a fetch envelope")
    };
    let asked: Vec<[u8; 16]> = body
        .records
        .iter()
        .map(|r| r.record_id.as_slice().try_into().unwrap())
        .collect();
    let total = validate_fetch_accepted(&acc, &asked).unwrap();
    let mut ends = Vec::new();
    let mut at = 0u64;
    for d in &acc.records {
        at += d.stored_length;
        ends.push(at);
    }
    let mut bufs: Vec<Vec<u8>> = acc
        .records
        .iter()
        .map(|d| Vec::with_capacity(d.stored_length as usize))
        .collect();
    let mut ledger = GrantLedger::new(PEER_WINDOW, PEER_WINDOW_CREDITS).unwrap();
    let mut received = 0u64;
    let mut unposted = 0u64;
    let mut windows = 0usize;
    loop {
        // grant while bytes remain beyond the windows granted (one byte each at least) and a credit is free
        let mut grants = Vec::new();
        while received + unposted < total {
            let Ok(seq) = ledger.grant() else { break };
            unposted += 1;
            grants.push(px::WindowGrantEntry {
                window_seq: seq,
                remote_window: Vec::new(),
            });
        }
        assert!(
            !grants.is_empty(),
            "the coordinator always has a credit to grant here"
        );
        let ev = px::StreamEvent {
            event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
                grants,
            })),
        };
        w.coord_event(sid, &ev, false);
        let FetchStep::Events { events, end } = b.target.on_fetch_event(s, sid, &ev) else {
            panic!("the holder refused a grant")
        };
        assert!(!end && !events.is_empty(), "posts for the grant");
        let n = events.len();
        for (i, e) in events.iter().enumerate() {
            let e = w.target_event(sid, e);
            let StageWindow::Posted {
                seq,
                offset,
                bytes,
                crc32c,
            } = stage_window(&e).unwrap()
            else {
                panic!("a post")
            };
            assert_eq!(nv_stx_format::crc32c::crc32c(bytes), crc32c);
            let len = bytes.len() as u32;
            ledger.posted(seq, offset, len).unwrap();
            // the window lies inside one record's declared range, at that record's next byte
            let rec = ends.iter().position(|e| *e > offset).unwrap();
            let start = ends[rec] - acc.records[rec].stored_length;
            assert!(
                offset + u64::from(len) <= ends[rec],
                "a window never spans two records"
            );
            assert_eq!(bufs[rec].len() as u64, offset - start);
            bufs[rec].extend_from_slice(bytes);
            received += u64::from(len);
            unposted -= 1;
            windows += 1;
            ledger.released(seq).unwrap();
            let last = received == total && i + 1 == n;
            let rel = px::StreamEvent {
                event: Some(px::stream_event::Event::WindowReleased(
                    px::WindowReleased { seq },
                )),
            };
            w.coord_event(sid, &rel, last);
            match b.target.on_fetch_event(s, sid, &rel) {
                FetchStep::Events { events, end: false } => assert!(events.is_empty()),
                FetchStep::Events { events, end: true } => {
                    assert!(last, "the holder ends only after the last release");
                    let [fin] = events.as_slice() else {
                        panic!("one StreamEnd")
                    };
                    let StageWindow::End { total_len } = stage_window(fin).unwrap() else {
                        panic!("a StreamEnd")
                    };
                    assert_eq!(total_len, total);
                    // the holder's END_STREAM EVENT through both machines: the stream is closed on both ends
                    w.t.send_event(sid).unwrap();
                    let body = fin.encode_to_vec();
                    let h = FrameHeader::new(
                        FrameType::Event,
                        END_STREAM,
                        sid,
                        u32::try_from(body.len()).unwrap(),
                        w.t.decode_limits(),
                    )
                    .unwrap();
                    w.t.local_end(sid).unwrap();
                    assert!(feed(&mut w.c, h, &body).is_empty());
                    assert!(!w.c.open_streams().contains(&sid));
                    assert!(!w.t.open_streams().contains(&sid));
                    return (acc, bufs, windows);
                }
                FetchStep::Done(r) => panic!("the holder refused a release: {r:?}"),
            }
        }
    }
}

/// ALLOW, one per purpose: two 4 MiB records and a 1,000-byte record fetched through both session machines; the bytes
/// received are the bytes written, each descriptor's digest and representation theirs, as stored; 11 windows over two
/// grant rounds; the holder's fetch budget is free again after the StreamEnd. The windowed time is logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_allow_a_fetch_returns_the_stored_bytes_through_the_session_machine() {
    // this thread's subscriber only: a global one would break the crate's log-capture harness (`exec::tests::captured`)
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::INFO)
            .finish(),
    );
    let (b, payloads, locators) = stored_bed("f-allow", [0xF1; 16]).await;
    for p in [
        FetchPurpose::Read,
        FetchPurpose::Reconstruct,
        FetchPurpose::Repair,
    ] {
        let mut w = Wire::ready();
        let mut s = session(ServiceRole::Storage, COORD);
        let env = fetch_env(fetch_body(
            fetch_token(&FetchGrant::ok(p, &[1, 2, 3])),
            purpose_code(p),
            1,
            &refs(&locators),
        ));
        let t0 = Instant::now();
        let (acc, got, windows) = fetch_on_wire(&b, &mut w, &mut s, &env).await;
        let elapsed = t0.elapsed();
        assert_eq!(windows, 11, "{p:?}: 5 + 5 + 1 windows");
        for ((d, bytes), want) in acc.records.iter().zip(&got).zip(&payloads) {
            // the oracle is the payload written, never the holder's read: RAW stores the bytes as given
            assert!(
                bytes == want,
                "{p:?}: the fetched bytes are the stored record"
            );
            assert_eq!(d.payload_sha256, sha(want));
            assert_eq!(d.stored_length, want.len() as u64);
            assert_eq!(d.logical_length, want.len() as u64);
            assert_eq!(d.kind, 1);
            assert_eq!(
                d.representation.unwrap().compression_code,
                u32::from(RAW.compression.code)
            );
            assert_eq!(d.tlvs, vec![profile_context()], "the TLVs as stored");
        }
        tracing::info!(
            purpose = ?p,
            bytes = acc.records.iter().map(|d| d.stored_length).sum::<u64>(),
            windows,
            elapsed_us = elapsed.as_micros() as u64,
            "S2f windowed fetch of two 4 MiB records and a 1,000-byte record through machine::Session"
        );
        assert!(s.fetching_is_none(), "{p:?}: the fetch is over");
    }
    // the reservations are free: a fetch of the node's whole Read budget's worth is not declined on account of them
    let mut s = session(ServiceRole::Storage, COORD);
    let env = fetch_env(fetch_body(
        fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1])),
        purpose::READ,
        1,
        &refs(&locators[..1]),
    ));
    assert!(accepted(&answer_of(&b, &mut s, &env).await));
}

/// DENY: an lb-role session's fetch is METHOD_UNSUPPORTED before anything is read, with a valid token. ALLOW: the same
/// fetch on a storage session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_an_lb_role_fetch() {
    let (b, _, locators) = stored_bed("f-lb", [0xF2; 16]).await;
    let env = fetch_env(fetch_body(
        fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])),
        purpose::READ,
        1,
        &refs(&locators),
    ));
    let mut lb = session(ServiceRole::Lb, COORD);
    assert_eq!(
        refusal(&answer_of(&b, &mut lb, &env).await),
        (RpcStatus::MethodUnsupported, code(err::ERR_UNSUPPORTED))
    );
    let mut s = session(ServiceRole::Storage, COORD);
    assert!(accepted(&answer_of(&b, &mut s, &env).await));
}

/// DENY: a token for another namespace (minted under a context of another namespace of the tenant), for records the
/// fetch does not name (record 3 asked of a token for 1 and 2), or for another node is AUZ_CAPABILITY_INVALID; so is a
/// request naming another namespace than its token. ALLOW: the token for this namespace, these records and this node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_a_token_for_another_namespace_record_or_node() {
    let (b, _, locators) = stored_bed("f-scope", [0xF3; 16]).await;
    let invalid = (
        RpcStatus::CapabilityInvalid,
        code(auz::AUZ_CAPABILITY_INVALID),
    );
    let all = refs(&locators);
    let mut s = session(ServiceRole::Storage, COORD);
    let read = |g: &FetchGrant| fetch_body(fetch_token(g), purpose::READ, 1, &all);
    let cases: Vec<(&str, pp::FetchSource)> = vec![
        (
            "another namespace",
            read(&FetchGrant {
                namespace: Some(0xEE),
                ..FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])
            }),
        ),
        (
            "another record",
            read(&FetchGrant::ok(FetchPurpose::Read, &[1, 2])),
        ),
        (
            "another node",
            read(&FetchGrant {
                node: [9; 16],
                ..FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])
            }),
        ),
    ];
    for (what, body) in cases {
        assert_eq!(
            refusal(&answer_of(&b, &mut s, &fetch_env(body)).await),
            invalid,
            "{what}"
        );
    }
    let ok = read(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3]));
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env_in(ok.clone(), [0xEE; 16])).await),
        invalid,
        "a request in another namespace than its token"
    );
    assert!(accepted(&answer_of(&b, &mut s, &fetch_env(ok)).await));
    // ALLOW: a token for more records than the fetch names (a subset fetch)
    let wide = fetch_body(
        fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])),
        purpose::READ,
        1,
        &all[..1],
    );
    assert!(accepted(&answer_of(&b, &mut s, &fetch_env(wide)).await));
}

/// DENY: a stale read generation. The coordinator resolved this holder under generation 1 or 2, the holder is at 3:
/// step 6 refuses it AUZ_STALE_GENERATION; a request naming another generation than its token is invalid. ALLOW: a
/// token and request at the holder's generation 3.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_a_stale_read_generation() {
    let b = bed_with("f-gen", [0xF4; 16], 3, None);
    let payload = payload_of(1_000, 9);
    let locators = store(&b, &[(1, &payload)]).await;
    let all = refs(&locators);
    let mut s = session(ServiceRole::Storage, COORD);
    let at = |g: u64| FetchGrant {
        read_generation: g,
        ..FetchGrant::ok(FetchPurpose::Read, &[1])
    };
    for old in [1u64, 2] {
        let body = fetch_body(fetch_token(&at(old)), purpose::READ, old, &all);
        assert_eq!(
            refusal(&answer_of(&b, &mut s, &fetch_env(body)).await),
            (RpcStatus::StaleGeneration, code(auz::AUZ_STALE_GENERATION)),
            "generation {old} against the holder's 3"
        );
    }
    let body = fetch_body(fetch_token(&at(3)), purpose::READ, 2, &all);
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env(body)).await).0,
        RpcStatus::CapabilityInvalid,
        "the request names another generation than its token"
    );
    let body = fetch_body(fetch_token(&at(3)), purpose::READ, 3, &all);
    assert!(accepted(&answer_of(&b, &mut s, &fetch_env(body)).await));
}

/// DENY (nv-stx7's SEAM-14 ruling of 23 November 2026: the holder checks the object generation): the stored records
/// were written under generation `GEN` (their RecordOwner rows). A token and request both naming another generation
/// pass the capability steps but fetch nothing (SOURCE_MOVED, IO_NOT_FOUND, no fetch held); a request naming another
/// generation than its token is AUZ_CAPABILITY_INVALID; inside a fetch for `GEN`, a record whose owner row names
/// another publication, or a record with no owner row, refuses the whole fetch. ALLOW beside each: the token for `GEN`
/// and the records written under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_a_token_for_another_object_generation() {
    let (b, _, locators) = stored_bed("f-objgen", [0xFA; 16]).await;
    let all = refs(&locators);
    let mut s = session(ServiceRole::Storage, COORD);
    let not_here = (RpcStatus::SourceMoved, code(io::IO_NOT_FOUND));
    let grant = |g: u8, recs: &[u8]| FetchGrant {
        generation: g,
        ..FetchGrant::ok(FetchPurpose::Read, recs)
    };
    let body_at = |g: u8, token_g: u8, recs: &[(u8, &[u8])]| {
        let ids: Vec<u8> = recs.iter().map(|(n, _)| *n).collect();
        let mut body = fetch_body(fetch_token(&grant(token_g, &ids)), purpose::READ, 1, recs);
        body.generation = generation(g).as_bytes().to_vec();
        body
    };
    // ALLOW: the generation the records were written under
    assert!(accepted(
        &answer_of(&b, &mut s, &fetch_env(body_at(GEN, GEN, &all))).await
    ));
    // DENY: token and request agree on another generation; the holder's own rows refuse it
    let r = b
        .target
        .serve(&mut s, &fetch_env(body_at(0x6F, 0x6F, &all)))
        .await;
    assert_eq!(
        refusal(&r),
        not_here,
        "a token for another object generation"
    );
    assert!(s.fetching_is_none(), "nothing is held for a refused fetch");
    b.target.end_session(&mut s);
    // DENY: the request names another generation than its token
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env(body_at(0x6F, GEN, &all))).await).0,
        RpcStatus::CapabilityInvalid,
        "the request names another object generation than its token"
    );
    // DENY: record 2 now belongs to another publication; a GEN fetch naming it refuses whole
    b.owners.insert(
        ctx().scope(),
        RecordId::from_bytes(record_id(2)).unwrap(),
        generation(0x6F),
    );
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env(body_at(GEN, GEN, &all))).await),
        not_here,
        "a record of another publication inside the fetch"
    );
    // ALLOW: the records still written under GEN
    let kept = [all[0], all[2]];
    assert!(accepted(
        &answer_of(&b, &mut s, &fetch_env(body_at(GEN, GEN, &kept))).await
    ));
    // DENY: a record with no owner row (written to the pool, its intent row absent)
    let payload = payload_of(1_000, 4);
    let loc4 = store(&b, &[(4, &payload)]).await;
    b.owners
        .remove(ctx().scope(), RecordId::from_bytes(record_id(4)).unwrap());
    let four = [(4u8, loc4[0].as_slice())];
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env(body_at(GEN, GEN, &four))).await),
        not_here,
        "a record with no owner row"
    );
}

/// DENY: a wrong purpose. Every pair of distinct purposes: a token bound to one, presented for another, is
/// AUZ_CAPABILITY_INVALID (a Read token never serves Repair or Reconstruct, and the reverse). ALLOW: each token for its
/// own purpose.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_a_wrong_purpose() {
    let (b, _, locators) = stored_bed("f-purpose", [0xF5; 16]).await;
    let all = refs(&locators);
    let mut s = session(ServiceRole::Storage, COORD);
    let purposes = [
        FetchPurpose::Read,
        FetchPurpose::Reconstruct,
        FetchPurpose::Repair,
    ];
    for bound in purposes {
        let t = fetch_token(&FetchGrant::ok(bound, &[1, 2, 3]));
        for asked in purposes.into_iter().filter(|p| *p != bound) {
            let body = fetch_body(t.clone(), purpose_code(asked), 1, &all);
            assert_eq!(
                refusal(&answer_of(&b, &mut s, &fetch_env(body)).await),
                (
                    RpcStatus::CapabilityInvalid,
                    code(auz::AUZ_CAPABILITY_INVALID)
                ),
                "a {bound:?} token presented for {asked:?}"
            );
        }
        let body = fetch_body(t, purpose_code(bound), 1, &all);
        assert!(
            accepted(&answer_of(&b, &mut s, &fetch_env(body)).await),
            "{bound:?}"
        );
    }
}

/// DENY (kind confusion, both directions): a real kind-6 `ReplicaWrite` token from its own issuer, and the kernel's
/// kind-7 token with its kind set to every other value (kind 1 `ObjectRead` included) and its MAC recomputed under the
/// session key, presented for a fetch, are AUZ_CAPABILITY_INVALID with nothing read; a kind-7 token presented to a
/// stage (`verify_replica_write`) is AUZ_CAPABILITY_INVALID with nothing written. ALLOW: the unmodified kind-7 token
/// then fetches, and the kind-6 token then stages, on the same session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_another_kind_for_a_fetch_and_kind_7_for_a_stage() {
    let (b, _, locators) = stored_bed("f-kind", [0xF6; 16]).await;
    let all = refs(&locators);
    let invalid = (
        RpcStatus::CapabilityInvalid,
        code(auz::AUZ_CAPABILITY_INVALID),
    );
    let mut s = session(ServiceRole::Storage, COORD);
    let t = fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3]));
    assert_eq!(t[5], 7, "the issuer's token is kind 7");
    assert_eq!(
        rekind(&t, 7),
        t,
        "the re-signing oracle reproduces the kernel's MAC"
    );
    let kind6 = token(&Grant::ok());
    assert_eq!(kind6[5], 6);
    let body = fetch_body(kind6.clone(), purpose::READ, 1, &all);
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env(body)).await),
        invalid,
        "a ReplicaWrite token for a fetch"
    );
    for kind in (0..=u8::MAX).filter(|k| *k != 7) {
        let body = fetch_body(rekind(&t, kind), purpose::READ, 1, &all);
        assert_eq!(
            refusal(&answer_of(&b, &mut s, &fetch_env(body)).await),
            invalid,
            "kind {kind}"
        );
    }
    let before = walk(&b.root.0);
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(t.clone(), ALLOC, 1)))
        .await;
    assert_eq!(refusal(&r), invalid, "a PeerFetch token for a stage");
    assert_eq!(walk(&b.root.0), before, "nothing written");
    let body = fetch_body(t, purpose::READ, 1, &all);
    assert!(accepted(&answer_of(&b, &mut s, &fetch_env(body)).await));
    let r = b
        .target
        .serve(&mut s, &stage_env(stage_body(kind6, ALLOC, 1)))
        .await;
    assert!(matches!(r.body, Some(Resp::StageReceipt(_))), "{r:?}");
}

/// DENY: a locator naming an allocation this node does not hold for the namespace is SOURCE_MOVED (IO_NOT_FOUND), and
/// a locator into this allocation that names no record of the request (record 1's locator asked for record 2's ID) is
/// the store's refusal; nothing is posted in either case. ALLOW: the right locators.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_a_locator_this_node_does_not_hold() {
    let (b, _, locators) = stored_bed("f-loc", [0xF7; 16]).await;
    let mut s = session(ServiceRole::Storage, COORD);
    let t = || fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3]));
    let mut foreign = nv_stx_format::locator::decode_locator(&locators[0]).unwrap();
    foreign.allocation_id = [0xA6; 16];
    let foreign = encode_locator(&foreign).unwrap().to_vec();
    let body = fetch_body(t(), purpose::READ, 1, &[(1, foreign.as_slice())]);
    assert_eq!(
        refusal(&answer_of(&b, &mut s, &fetch_env(body)).await),
        (RpcStatus::SourceMoved, code(io::IO_NOT_FOUND)),
        "an allocation not on this node"
    );
    let body = fetch_body(t(), purpose::READ, 1, &[(2, locators[0].as_slice())]);
    let r = answer_of(&b, &mut s, &fetch_env(body)).await;
    assert_eq!(
        RpcStatus::from_wire(r.status),
        Some(RpcStatus::Failed),
        "another record's locator: {r:?}"
    );
    assert!(r.body.is_none());
    let body = fetch_body(t(), purpose::READ, 1, &refs(&locators));
    assert!(accepted(&answer_of(&b, &mut s, &fetch_env(body)).await));
}

/// DENY: a grant on another stream than the fetch's is refused and touches no fetch; on the fetch's own stream a
/// release of a window never posted ends the fetch (no further byte). ALLOW: the fetch's own grant is answered with
/// posts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_windows_off_the_fetchs_stream() {
    let (b, _, locators) = stored_bed("f-stream", [0xF8; 16]).await;
    let mut s = session(ServiceRole::Storage, COORD);
    let env = fetch_env(fetch_body(
        fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])),
        purpose::READ,
        1,
        &refs(&locators),
    ));
    assert!(accepted(&b.target.serve_on(&mut s, 1, &env).await));
    let grant = |seq: u32| px::StreamEvent {
        event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
            grants: vec![px::WindowGrantEntry {
                window_seq: seq,
                remote_window: Vec::new(),
            }],
        })),
    };
    let FetchStep::Done(r) = b.target.on_fetch_event(&mut s, 3, &grant(0)) else {
        panic!("a grant on another stream")
    };
    assert_eq!(refusal(&r).0, RpcStatus::ProtocolViolation);
    // ALLOW: the fetch on stream 1 is untouched: its grant is answered with one post
    let FetchStep::Events { events, end: false } = b.target.on_fetch_event(&mut s, 1, &grant(0))
    else {
        panic!("the fetch's own grant")
    };
    assert_eq!(events.len(), 1);
    // DENY: a release of a window never posted ends the fetch
    let rel = px::StreamEvent {
        event: Some(px::stream_event::Event::WindowReleased(
            px::WindowReleased { seq: 5 },
        )),
    };
    let FetchStep::Done(r) = b.target.on_fetch_event(&mut s, 1, &rel) else {
        panic!("an unposted release")
    };
    assert_eq!(refusal(&r).0, RpcStatus::ProtocolViolation);
    assert!(s.fetching_is_none(), "the fetch is over");
}

/// DENY: a fetch whose spans exceed the Read class's node budget is DECLINED_OVERLOAD before any read, and a second
/// fetch beside one in flight on the session too; a Repair fetch is never declined on account of Read fetches. ALLOW:
/// once the first fetch ends, the session fetches again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_deny_a_fetch_over_the_node_budget() {
    let (b, _, locators) = stored_bed("f-budget", [0xF9; 16]).await;
    let overload = (
        RpcStatus::DeclinedOverload,
        code(err::ERR_RESERVE_EXHAUSTED),
    );
    let all = refs(&locators);
    // 17 Read fetches of 8 MiB + 1,000 bytes (each reserves its spans, about 8 MiB, rounded up to 1 MiB windows) on 17 sessions
    let mut held = Vec::new();
    let mut declined = 0;
    for i in 0..17u8 {
        let mut s = PeerSession::new(
            ServiceRole::Storage,
            node([0xC2 + i; 16]),
            key(),
            negotiated(),
        );
        let body = fetch_body(
            fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])),
            purpose::READ,
            1,
            &all,
        );
        let r = b.target.serve_on(&mut s, 1, &fetch_env(body)).await;
        if accepted(&r) {
            held.push(s);
        } else {
            assert_eq!(refusal(&r), overload, "fetch {i}");
            declined += 1;
        }
    }
    assert!(
        declined > 0,
        "the Read budget ({NODE_FETCH_READ_BYTES} bytes) declines some fetches"
    );
    // a Repair fetch has its own class
    let mut repair = session(ServiceRole::Storage, COORD);
    let body = fetch_body(
        fetch_token(&FetchGrant::ok(FetchPurpose::Repair, &[1, 2, 3])),
        purpose::REPAIR,
        1,
        &all,
    );
    assert!(accepted(
        &b.target
            .serve_on(&mut repair, 1, &fetch_env(body.clone()))
            .await
    ));
    // a second fetch beside the one in flight on this session
    assert_eq!(
        refusal(
            &b.target
                .serve_on(&mut repair, 3, &fetch_env(body.clone()))
                .await
        ),
        overload
    );
    // ALLOW: ended, the session fetches again, and the held Read fetches' release frees the Read class
    b.target.end_session(&mut repair);
    assert!(accepted(
        &b.target.serve_on(&mut repair, 5, &fetch_env(body)).await
    ));
    for mut s in held {
        b.target.end_session(&mut s);
    }
    let mut s = session(ServiceRole::Storage, COORD);
    let body = fetch_body(
        fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])),
        purpose::READ,
        1,
        &all,
    );
    assert!(accepted(&answer_of(&b, &mut s, &fetch_env(body)).await));
}

/// PIN (nv-stx7's interim ruling R1, an S6e tightening point at `authority::peer_fetch::check`): today a client read
/// context (`AccessClass::Read`) mints a Repair and a Reconstruct token, and the holder serves it. When S6e narrows R1
/// to the re-protector's own context, this test is the one that changes (to a DENY).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s2f_pin_a_read_context_minting_repair_succeeds_today() {
    let (b, _, locators) = stored_bed("f-pin-r1", [0xFB; 16]).await;
    let all = refs(&locators);
    assert_eq!(
        ctx().access(),
        nv_stx_types::context::AccessClass::Read,
        "the bed's context is a client read context"
    );
    for p in [FetchPurpose::Repair, FetchPurpose::Reconstruct] {
        let mut s = session(ServiceRole::Storage, COORD);
        let body = fetch_body(
            fetch_token(&FetchGrant::ok(p, &[1, 2, 3])),
            purpose_code(p),
            1,
            &all,
        );
        assert!(
            accepted(&answer_of(&b, &mut s, &fetch_env(body)).await),
            "{p:?}: a read context mints and the holder serves it today"
        );
    }
}

/// DENY, the coordinator kernel's issuer (`issue_peer_fetch`) mints nothing for: R1 a Read fetch under a write context
/// (a client read is a read), R2 an lb holder or one whose admission names another service, R3 no record or 129, R4 a
/// lifetime of 0 or over 300 s. ALLOW: a Read fetch under the read context, and Repair and Reconstruct under a read
/// or a write context (a rebuild reads members to write a new piece).
#[test]
fn s432_s2f_deny_the_issuers_refusal_rules() {
    let ids: Vec<RecordId> = [1u8, 2]
        .iter()
        .map(|n| RecordId::from_bytes(record_id(*n)).unwrap())
        .collect();
    let many: Vec<RecordId> = (1..=129u16)
        .map(|n| {
            let mut b = [0x7E; 16];
            b[14..].copy_from_slice(&n.to_be_bytes());
            RecordId::from_bytes(b).unwrap()
        })
        .collect();
    let read = ctx();
    let write = write_ctx();
    let issue = |c: &nv_stx_types::context::RequestContext,
                 p: FetchPurpose,
                 holder: FetchHolder,
                 ids: &[RecordId],
                 ttl_ms: Option<u32>| {
        issue_peer_fetch(
            &PeerFetchIssue {
                ctx: c,
                purpose: p,
                read_generation: pg(1),
                generation: generation(GEN),
                record_ids: ids,
                holder,
                issuer: InstanceRef {
                    id: tid(0x42),
                    generation: InstanceGeneration::new(1).unwrap(),
                },
                issued_at_ms: 0,
                ttl_ms,
            },
            tid(0x97),
            &key(),
        )
        .map(|_| ())
    };
    let ok_holder = FetchHolder {
        instance: instance(),
        service: me(),
        admission: admission(),
        device_context_digest: DEVICE,
    };
    let lb = ServiceInstanceRef {
        node: node(NODE),
        role: ServiceRole::Lb,
    };
    let lb_holder = FetchHolder {
        service: lb,
        admission: AdmissionRef {
            service: lb,
            ..admission()
        },
        ..ok_holder
    };
    let foreign = FetchHolder {
        service: ServiceInstanceRef {
            node: node([9; 16]),
            role: ServiceRole::Storage,
        },
        ..ok_holder
    };
    let refused = Err(AuthError::CapabilityInvalid);
    assert_eq!(
        issue(&write, FetchPurpose::Read, ok_holder, &ids, None),
        refused,
        "R1"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, lb_holder, &ids, None),
        refused,
        "R2 lb"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, foreign, &ids, None),
        refused,
        "R2 admission"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, ok_holder, &[], None),
        refused,
        "R3 none"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, ok_holder, &many, None),
        refused,
        "R3 129"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, ok_holder, &ids, Some(0)),
        refused,
        "R4 0"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, ok_holder, &ids, Some(300_001)),
        refused,
        "R4 over"
    );
    assert_eq!(
        issue(&read, FetchPurpose::Read, ok_holder, &ids, None),
        Ok(())
    );
    for p in [FetchPurpose::Reconstruct, FetchPurpose::Repair] {
        assert_eq!(issue(&read, p, ok_holder, &ids, None), Ok(()), "{p:?} read");
        assert_eq!(
            issue(&write, p, ok_holder, &ids, None),
            Ok(()),
            "{p:?} write"
        );
    }
}

/// S4.32 S5 (#3910 M2, SEAM-09 INV-TR-15): a fetch takes the S2b stall bound and the same CANCEL, half-close and
/// session-end release as a windowed stage, and (#3900 L3) never outlives its REQUEST's 5 s `budget_ms`.
/// - DENY stall: no grant or release for `PEER_STAGE_STALL_MS` releases the fetch, answered `DEADLINE_EXCEEDED` on its
///   own stream; PRESERVE: a grant inside the bound re-arms it.
/// - DENY CANCEL and half-close on the fetch's stream release it (half-close answered as a short stream); PRESERVE: the
///   same on another stream releases nothing.
/// - DENY lifetime: progress inside the stall bound does not keep a fetch past its 5 s budget.
/// - ALLOW: after each release the session fetches again (a second fetch beside one in flight is declined, so the
///   acceptance proves the first was released).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s432_s5_a_fetch_is_released_by_stall_cancel_half_close_and_lifetime() {
    use crate::exec::peer_stage::PEER_STAGE_STALL_MS;
    let bound = u64::from(PEER_STAGE_STALL_MS);
    let (b, _, locators) = stored_bed("f-release", [0xFC; 16]).await;
    let mut s = session(ServiceRole::Storage, COORD);
    let stall = s.stall();
    let env = || {
        fetch_env(fetch_body(
            fetch_token(&FetchGrant::ok(FetchPurpose::Read, &[1, 2, 3])),
            purpose::READ,
            1,
            &refs(&locators),
        ))
    };
    let grant = |seq: u32| px::StreamEvent {
        event: Some(px::stream_event::Event::WindowGrant(px::WindowGrant {
            grants: vec![px::WindowGrantEntry {
                window_seq: seq,
                remote_window: Vec::new(),
            }],
        })),
    };
    let deadline = (
        RpcStatus::DeadlineExceeded,
        code(err::ERR_DEADLINE_EXCEEDED),
    );

    // stall: PRESERVE inside the bound, then DENY past it
    assert!(accepted(&b.target.serve_on(&mut s, 1, &env()).await));
    stall.advance(bound / 2);
    assert!(
        b.target.expire_stalled(&mut s).is_none(),
        "PRESERVE inside the bound"
    );
    let FetchStep::Events { end: false, .. } = b.target.on_fetch_event(&mut s, 1, &grant(0)) else {
        panic!("the fetch's own grant is progress")
    };
    stall.advance(bound / 2 + 1);
    assert!(
        b.target.expire_stalled(&mut s).is_none(),
        "PRESERVE: the bound counts from the last grant"
    );
    stall.advance(bound / 2);
    let (sid, r) = b
        .target
        .expire_stalled(&mut s)
        .expect("DENY: the stalled fetch is released");
    assert_eq!((sid, refusal(&r)), (1, deadline));
    assert!(s.fetching_is_none());
    assert!(b.target.expire_stalled(&mut s).is_none(), "released once");

    // CANCEL: PRESERVE another stream, DENY its own
    assert!(
        accepted(&b.target.serve_on(&mut s, 3, &env()).await),
        "ALLOW: fetches again"
    );
    assert!(
        !b.target.on_cancel(&mut s, 5),
        "PRESERVE: another stream's CANCEL"
    );
    assert!(!s.fetching_is_none());
    assert!(b.target.on_cancel(&mut s, 3), "DENY: its own CANCEL");
    assert!(s.fetching_is_none());

    // half-close: PRESERVE another stream, DENY its own (a short stream)
    assert!(
        accepted(&b.target.serve_on(&mut s, 5, &env()).await),
        "ALLOW: fetches again"
    );
    assert!(b.target.on_half_close(&mut s, 7).is_none(), "PRESERVE");
    let r = b
        .target
        .on_half_close(&mut s, 5)
        .expect("DENY: the half-closed fetch is answered");
    assert_eq!(
        refusal(&r),
        (RpcStatus::PayloadInvalid, code(io::IO_INTEGRITY_FAILURE))
    );
    assert!(s.fetching_is_none());

    // lifetime: grants inside the stall bound, but past the REQUEST's 5 s budget
    assert!(
        accepted(&b.target.serve_on(&mut s, 7, &env()).await),
        "ALLOW: fetches again"
    );
    stall.advance(bound - 1_000);
    let FetchStep::Events { end: false, .. } = b.target.on_fetch_event(&mut s, 7, &grant(0)) else {
        panic!("progress")
    };
    stall.advance(5_000 - (bound - 1_000) + 1);
    let (sid, r) = b
        .target
        .expire_stalled(&mut s)
        .expect("DENY: past its lifetime, whatever the stall clock says");
    assert_eq!((sid, refusal(&r)), (7, deadline));
    assert!(s.fetching_is_none());

    // session end
    assert!(
        accepted(&b.target.serve_on(&mut s, 9, &env()).await),
        "ALLOW: fetches again"
    );
    b.target.end_session(&mut s);
    assert!(s.fetching_is_none());
    assert!(b.target.expire_stalled(&mut s).is_none());
}
