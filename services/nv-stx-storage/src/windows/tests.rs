//! D36 D9-2a plan §4 item 5: windows to leases, both halves. Contexts are minted by the real kernel over the sealed
//! `AuthenticatedNamespaceAuthority::for_test` (the dev edge D9-1 already uses); windows are real v1 frames written by
//! `nv_stx_transport::local_ipc::channel::Writer`. The counting allocator is this unit-test binary's global allocator
//! (the CT-WS-56 pattern, as in the kernel's `buffers/tests.rs`); it counts only inside `count`, on this thread.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

use std::time::{Duration, Instant};

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_errors::Deadline;
use nv_stx_kernel::authority::{
    AuthenticatedNamespaceAuthority, LocalService, OwnedBucket, RequestParts, mint_request_context,
};
use nv_stx_transport::local_ipc::channel::Writer;
use nv_stx_types::context::{
    AccessClass, AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary,
    EndpointBinding, ObjectTarget, OperationCode, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, CredentialGeneration, EndpointGeneration,
    NamespaceEpoch, PipelineGeneration, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::handle::ByteRange;
use nv_stx_types::id::{IdKind, TypedId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::scope::{BucketScope, NamespaceScope};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
use nv_stx_types::version::PublicVersionSelector;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

const A: u8 = 0x02;
const B: u8 = 0x03;
const BUCKET: u8 = 0x14;
const KEY: &[u8] = b"same-key";
const EXEC_GEN: u64 = 7;
/// SEAM-02 payload class Raw.
const CLASS_RAW: u16 = 0x0401;
const W: u32 = MIN_WINDOW;

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(n),
    }
}

/// The kernel-minted context of a PUT of `KEY` in namespace `n`.
fn ctx(n: u8) -> Arc<RequestContext> {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    let service = LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    };
    let authority = AuthenticatedNamespaceAuthority::for_test(
        ns(n),
        Some(EndpointBinding {
            endpoint: tid(0x0C),
            generation: EndpointGeneration::new(1).unwrap(),
        }),
        PrincipalContext {
            principal: tid(0x08),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(tid(0x01)),
            credential: CredentialRef {
                id: tid(0x07),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(tid(0x12)),
        },
        NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    );
    let parts = RequestParts {
        request_id: tid(0x0B),
        target_scope: ns(n),
        // the D9-1 tests' proven operation and access; the lease scope takes only tenant, namespace and request
        operation: OperationCode(21),
        access: AccessClass::Read,
        bucket: Some(OwnedBucket {
            scope: BucketScope {
                ns: ns(n),
                bucket: tid(BUCKET),
            },
            context: BucketContext {
                bucket: tid(BUCKET),
                bucket_generation: BucketGeneration::new(1).unwrap(),
                pipeline_generation: PipelineGeneration::new(1).unwrap(),
                deduplication: Selection::None,
                compression: Selection::None,
                encryption: BucketEncryptionSummary {
                    id: tid(0x0E),
                    mode: EncryptionSummary::None,
                    security_domain: tid(0x0F),
                },
            },
        }),
        object: Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            selector: PublicVersionSelector::Current,
        }),
        authorized_range: ByteRange::new(0, 1 << 30),
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    mint_request_context(&authority, &service, parts).unwrap()
}

fn exec_gen() -> ExecutionGeneration {
    ExecutionGeneration::new(EXEC_GEN).unwrap()
}

fn binding(stream_id: u64) -> StreamBinding {
    StreamBinding {
        stream_id,
        execution_gen: EXEC_GEN,
        class: CLASS_RAW,
        window: W,
    }
}

fn pools(depth: u32) -> LeasePools {
    let b = WindowBudget { window: W, depth };
    LeasePools::new(b, b).unwrap()
}

/// `body` framed as v1 windows of `W` bytes on stream `stream_id`, the last one flagged.
fn frames(stream_id: u64, body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new(Vec::new(), binding(stream_id), None);
    let chunks: Vec<&[u8]> = body.chunks(W as usize).collect();
    for (i, c) in chunks.iter().enumerate() {
        w.send(c, i + 1 == chunks.len()).unwrap();
    }
    w.into_inner()
}

fn body(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// A sink that keeps what it receives (its buffer is reserved up front).
struct Collect(Vec<u8>);

impl WindowSink for Collect {
    fn write(&mut self, window: &[u8]) -> Result<(), NvStxError> {
        self.0.extend_from_slice(window);
        Ok(())
    }
}

/// A sink that allocates nothing: a running length and checksum.
#[derive(Default)]
struct Sum {
    len: u64,
    acc: u64,
}

impl WindowSink for Sum {
    fn write(&mut self, window: &[u8]) -> Result<(), NvStxError> {
        self.len += window.len() as u64;
        for b in window {
            self.acc = self.acc.wrapping_mul(1_000_003).wrapping_add(u64::from(*b));
        }
        Ok(())
    }
}

/// The counter's positive control: a 4096-byte `Vec` must count.
fn counter_live() -> bool {
    let (v, s) = count(|| vec![0u8; 4096]);
    std::hint::black_box(&v);
    s.allocs >= 1 && s.bytes >= 4096
}

/// PRESERVE: a 5-window body (the last one short) lands in leases and reaches the sink byte for byte, with every credit
/// kept granted and at most the credits in flight. The last window releases the leases parked behind the grants it did
/// not use at once, while the stream object still exists, and later grants are refused.
#[test]
fn d92_ingress_windows_land_in_leases_and_reach_the_sink() {
    let p = pools(4);
    let data = body(4 * W as usize + 1_000, 1);
    let wire = frames(1, &data);
    let mut src: &[u8] = &wire;
    let mut ing = Ingress::new(&p, ctx(A), exec_gen(), binding(1), 4).unwrap();
    let mut reader = ing.reader(&mut src, None);
    let mut sink = Collect(Vec::with_capacity(data.len()));
    let total = 5u32;
    for i in 0..4u32 {
        assert_eq!(ing.grant_window().unwrap(), i);
    }
    for i in 0..total {
        let got = ing.recv_window(&mut reader, &mut sink).unwrap();
        assert_eq!(got.window_seq, i);
        assert_eq!(got.end_of_stream, i + 1 == total);
        assert!(ing.outstanding() <= 4);
        if !got.end_of_stream {
            // keep every credit granted: after the last window, three grants are still parked
            ing.grant_window().unwrap();
        }
    }
    assert_eq!(sink.0, data, "the sink saw exactly the body");
    assert_eq!(
        p.ingress.available(),
        4,
        "the end of the stream released the unused grants' leases"
    );
    assert_eq!(p.ingress.stats().in_use, 0);
    assert!(matches!(
        ing.grant_window(),
        Err(WindowError::Transport(TransportError::StreamTerminated))
    ));
}

/// DENY: with every slot leased, a grant is refused with `TR_BACKPRESSURE`, allocates nothing, grants no credit and
/// reads nothing from the channel. PRESERVE (paired): once one slot is free, the same grant succeeds and the waiting
/// window is received intact.
#[test]
fn d92_a_full_pool_refuses_with_backpressure_and_allocates_nothing() {
    let p = pools(2);
    let data = body(W as usize, 2);
    let wire = frames(2, &data);
    let mut src: &[u8] = &wire;
    let unread = src.len();
    let c = ctx(A);
    // another holder has every slot
    let hold1 = p.ingress.grant(&c, exec_gen()).unwrap();
    let hold2 = p.ingress.grant(&c, exec_gen()).unwrap();
    let mut ing = Ingress::new(&p, Arc::clone(&c), exec_gen(), binding(2), 2).unwrap();
    let refusals = p.ingress.stats().refusals;

    assert!(counter_live(), "NO DATA: the counter is not live (before)");
    let (r, stats) = count(|| ing.grant_window());
    assert!(counter_live(), "NO DATA: the counter is not live (after)");
    let e = r.unwrap_err();
    assert!(
        matches!(e, WindowError::Transport(TransportError::Backpressure)),
        "{e:?}"
    );
    if let WindowError::Transport(t) = e {
        assert_eq!(t.code(), "TR_BACKPRESSURE");
    }
    assert_eq!(
        (stats.allocs, stats.reallocs, stats.bytes),
        (0, 0, 0),
        "a full pool allocates nothing to escape"
    );
    assert_eq!(p.ingress.stats().refusals, refusals + 1);
    assert_eq!(ing.outstanding(), 0, "no credit was granted");
    assert_eq!(src.len(), unread, "nothing was read from the channel");

    // PRESERVE: a slot frees, the grant succeeds and the window arrives intact
    drop(hold1);
    assert_eq!(ing.grant_window().unwrap(), 0);
    let mut reader = ing.reader(&mut src, None);
    let mut sink = Collect(Vec::with_capacity(data.len()));
    let got = ing.recv_window(&mut reader, &mut sink).unwrap();
    assert!(got.end_of_stream);
    assert_eq!(sink.0, data);
    drop(hold2);
}

/// DENY (SEAM-09 INV-TR-15): a posted window with no lease parked for it aborts the stream with `NotGranted`; no lease
/// is taken and nothing is read. The paired PRESERVE is the 5-window test above.
#[test]
fn d92_a_window_without_a_grant_aborts_unread() {
    let p = pools(2);
    let wire = frames(3, &body(1_000, 3));
    let mut src: &[u8] = &wire;
    let unread = src.len();
    let grants = p.ingress.stats().grants;
    let mut ing = Ingress::new(&p, ctx(A), exec_gen(), binding(3), 2).unwrap();
    {
        let mut reader = ing.reader(&mut src, None);
        let mut sink = Collect(Vec::new());
        let e = ing.recv_window(&mut reader, &mut sink).unwrap_err();
        assert!(
            matches!(e, WindowError::Credit(CreditError::NotGranted { seq: 0 })),
            "{e:?}"
        );
        assert!(sink.0.is_empty());
    }
    assert_eq!(src.len(), unread, "nothing was read");
    assert_eq!(p.ingress.stats().grants, grants, "no lease was taken");
    // the stream is aborted: later calls refuse
    assert!(matches!(
        ing.grant_window(),
        Err(WindowError::Transport(TransportError::StreamTerminated))
    ));
}

/// One steady-state run with `credits` credits on a `depth`-slot pool: after a warm-up of two rounds, 256 windows with
/// every credit outstanding are counted. Returns the allocation counts and the most slots leased at once; checks the
/// bytes that reached the sink.
fn steady_state(depth: u32, credits: u16) -> (nv_stx_alloc_count::AllocStats, u64) {
    const STEPS: u32 = 256;
    let c = u32::from(credits);
    let n = STEPS + 3 * c;
    let p = pools(depth);
    let data = body(n as usize * W as usize, 4);
    let wire = frames(4, &data);
    let mut src: &[u8] = &wire;
    let mut ing = Ingress::new(&p, ctx(A), exec_gen(), binding(4), credits).unwrap();
    let mut reader = ing.reader(&mut src, None);
    let mut sink = Sum::default();
    for _ in 0..c {
        ing.grant_window().unwrap();
    }
    // warm-up: two rounds of `credits` windows
    for _ in 0..2 * c {
        ing.recv_window(&mut reader, &mut sink).unwrap();
        ing.grant_window().unwrap();
    }
    let (max_in_use, stats) = count(|| {
        let mut max_in_use = 0u64;
        for _ in 0..STEPS {
            ing.recv_window(&mut reader, &mut sink).unwrap();
            ing.grant_window().unwrap();
            max_in_use = max_in_use.max(p.ingress.stats().in_use);
        }
        max_in_use
    });
    // drain the rest and check the bytes
    for _ in 0..c {
        ing.recv_window(&mut reader, &mut sink).unwrap();
    }
    let mut expect = Sum::default();
    expect.write(&data).unwrap();
    assert_eq!(
        (sink.len, sink.acc),
        (expect.len, expect.acc),
        "credits {credits}"
    );
    (stats, max_in_use)
}

/// The CT-WS-56 pattern, for **every** credit count `Ingress::new` accepts on the default-depth pool (1..=16; #591
/// review B1: a count of 12 once allocated per window): after warm-up, 256 windows with every credit outstanding
/// allocate nothing on this thread, and at most `credits` slots are leased at once. Every failing count is collected
/// and named. The counter's positive controls run before and after the sweep.
#[test]
fn d92_steady_state_allocates_nothing_per_window() {
    const DEPTH: u32 = DEFAULT_DEPTH;
    assert!(counter_live(), "NO DATA: the counter is not live (before)");
    let mut failed = Vec::new();
    for credits in 1..=u16::try_from(DEPTH).unwrap() {
        let (stats, max_in_use) = steady_state(DEPTH, credits);
        if (stats.allocs, stats.reallocs, stats.bytes) != (0, 0, 0) {
            failed.push((credits, stats.allocs, stats.reallocs, stats.bytes));
        }
        assert!(
            max_in_use <= u64::from(credits),
            "credits {credits}: leased slots exceeded the credits: {max_in_use}"
        );
    }
    assert!(counter_live(), "NO DATA: the counter is not live (after)");
    assert!(
        failed.is_empty(),
        "steady state allocated per window at (credits, allocs, reallocs, bytes): {failed:?}"
    );
}

/// DENY (#591 review A3): with every credit outstanding, a grant is refused with `NoCredit` and takes no lease: the
/// pool's grant counter and free slots do not move. PRESERVE (paired): after a window is released, the next grant takes
/// exactly one lease.
#[test]
fn d92_a_refused_credit_takes_no_lease() {
    let p = pools(4);
    let data = body(3 * W as usize, 6);
    let wire = frames(6, &data);
    let mut src: &[u8] = &wire;
    let mut ing = Ingress::new(&p, ctx(A), exec_gen(), binding(6), 2).unwrap();
    assert_eq!(ing.grant_window().unwrap(), 0);
    assert_eq!(ing.grant_window().unwrap(), 1);
    let grants = p.ingress.stats().grants;
    let free = p.ingress.available();
    let e = ing.grant_window().unwrap_err();
    assert!(
        matches!(e, WindowError::Credit(CreditError::NoCredit)),
        "{e:?}"
    );
    assert_eq!(
        p.ingress.stats().grants,
        grants,
        "a refused credit took a lease"
    );
    assert_eq!(p.ingress.available(), free);
    // PRESERVE: release one window, the next grant takes exactly one lease
    let mut reader = ing.reader(&mut src, None);
    let mut sink = Collect(Vec::with_capacity(data.len()));
    ing.recv_window(&mut reader, &mut sink).unwrap();
    assert_eq!(ing.grant_window().unwrap(), 2);
    assert_eq!(p.ingress.stats().grants, grants + 1);
}

/// Isolation (SEAM-02 INV-DM-18): two namespaces PUT the same key at once from the same pool. Each parked lease carries
/// its own admitted context's tenant, namespace and request, and each sink receives only its own stream's bytes. The
/// slot namespace A's window used is then leased under namespace B (the same slot index, asserted) and holds no byte of
/// A's (the kernel's clear duty).
#[test]
fn d92_leases_carry_the_admitted_scope() {
    let p = pools(2);
    let (ca, cb) = (ctx(A), ctx(B));
    let da = body(1_000, 5);
    let db = body(1_000, 6);
    let (wa, wb) = (frames(5, &da), frames(6, &db));
    let mut ia = Ingress::new(&p, Arc::clone(&ca), exec_gen(), binding(5), 1).unwrap();
    let mut ib = Ingress::new(&p, Arc::clone(&cb), exec_gen(), binding(6), 1).unwrap();
    ia.grant_window().unwrap();
    ib.grant_window().unwrap();
    let (sa, sb) = (ia.parked_scope(0).unwrap(), ib.parked_scope(0).unwrap());
    assert_eq!(
        (sa.tenant, sa.namespace, sa.request),
        (ca.scope().tenant, ca.scope().namespace, ca.request_id())
    );
    assert_eq!(
        (sb.tenant, sb.namespace, sb.request),
        (cb.scope().tenant, cb.scope().namespace, cb.request_id())
    );
    assert_ne!(sa.namespace, sb.namespace);
    let a_slot = ia.parked_slot(0).unwrap();
    assert_ne!(Some(a_slot), ib.parked_slot(0));

    let (mut src_a, mut src_b): (&[u8], &[u8]) = (&wa, &wb);
    let mut ra = ia.reader(&mut src_a, None);
    let mut rb = ib.reader(&mut src_b, None);
    let (mut ka, mut kb) = (Collect(Vec::new()), Collect(Vec::new()));
    ia.recv_window(&mut ra, &mut ka).unwrap();
    assert_eq!(ka.0, da);

    // A's slot (released and zeroed when A's window was done) is the one now leased under B; it holds no byte of A's
    let mut fresh = p.ingress.grant(&cb, exec_gen()).unwrap();
    assert_eq!(fresh.index(), a_slot, "B is handed the slot A used");
    assert_eq!(fresh.buf().scope().namespace, cb.scope().namespace);
    let spare = fresh.spare(u64::from(W)).unwrap();
    assert!(
        spare.iter().all(|b| *b == 0),
        "a slot reused across namespaces is zeroed"
    );
    drop(fresh);

    ib.recv_window(&mut rb, &mut kb).unwrap();
    assert_eq!(kb.0, db);
}

/// DENY (SEAM-09 INV-TR-28): a reader made by another stream's ingress cannot fill this stream's scoped leases; the
/// refusal reads nothing and aborts the stream. PRESERVE: each ingress with its own reader receives its own window.
#[test]
fn d92_a_reader_for_another_stream_is_refused() {
    let p = pools(2);
    let wb = frames(11, &body(1_000, 11));
    let mut ia = Ingress::new(&p, ctx(A), exec_gen(), binding(10), 1).unwrap();
    let mut ib = Ingress::new(&p, ctx(B), exec_gen(), binding(11), 1).unwrap();
    ia.grant_window().unwrap();
    ib.grant_window().unwrap();
    let mut src_b: &[u8] = &wb;
    let unread = src_b.len();
    {
        let mut rb = ib.reader(&mut src_b, None);
        let mut sink = Collect(Vec::new());
        let e = ia.recv_window(&mut rb, &mut sink).unwrap_err();
        assert!(
            matches!(e, WindowError::Config(ConfigError::ReaderMismatch)),
            "{e:?}"
        );
        assert!(sink.0.is_empty());
    }
    assert_eq!(src_b.len(), unread, "nothing was read");
    assert!(matches!(
        ia.grant_window(),
        Err(WindowError::Transport(TransportError::StreamTerminated))
    ));
    // PRESERVE: B with its own reader
    let mut rb = ib.reader(&mut src_b, None);
    let mut kb = Collect(Vec::new());
    assert!(ib.recv_window(&mut rb, &mut kb).unwrap().end_of_stream);
    assert_eq!(kb.0, body(1_000, 11));
}

/// DENY: a window the channel refuses (here another stream's) aborts the stream, and every lease parked behind its
/// outstanding grants is released at once, while the stream object still exists; PRESERVE: before the abort, both
/// grants held a slot each.
#[test]
fn d92_an_abort_releases_every_parked_lease() {
    let p = pools(3);
    let foreign = frames(9, &body(1_000, 9));
    let mut src: &[u8] = &foreign;
    let mut ing = Ingress::new(&p, ctx(A), exec_gen(), binding(8), 2).unwrap();
    ing.grant_window().unwrap();
    ing.grant_window().unwrap();
    assert_eq!(p.ingress.available(), 1, "each grant holds a slot");
    let mut reader = ing.reader(&mut src, None);
    let mut sink = Collect(Vec::new());
    let e = ing.recv_window(&mut reader, &mut sink).unwrap_err();
    assert!(
        matches!(
            e,
            WindowError::Channel(ChannelError::WrongStream { got: 9 })
        ),
        "{e:?}"
    );
    assert!(
        sink.0.is_empty(),
        "nothing of another stream reached the sink"
    );
    assert_eq!(
        p.ingress.available(),
        3,
        "the abort released every parked lease"
    );
    assert!(matches!(
        ing.grant_window(),
        Err(WindowError::Transport(TransportError::StreamTerminated))
    ));
}

/// The binding must name the leases' execution and fit a slot; budgets outside the window range or with no slot are
/// refused.
#[test]
fn d92_config_is_refused_out_of_range() {
    let lo = WindowBudget {
        window: MIN_WINDOW - 1,
        depth: 1,
    };
    let hi = WindowBudget {
        window: MAX_WINDOW + 1,
        depth: 1,
    };
    let zero = WindowBudget {
        window: MIN_WINDOW,
        depth: 0,
    };
    let ok = WindowBudget {
        window: MIN_WINDOW,
        depth: 1,
    };
    assert_eq!(
        LeasePools::new(lo, ok).unwrap_err(),
        ConfigError::WindowOutOfRange {
            window: MIN_WINDOW - 1
        }
    );
    assert_eq!(
        LeasePools::new(ok, hi).unwrap_err(),
        ConfigError::WindowOutOfRange {
            window: MAX_WINDOW + 1
        }
    );
    assert_eq!(
        LeasePools::new(zero, ok).unwrap_err(),
        ConfigError::ZeroDepth
    );
    assert!(LeasePools::new(ok, ok).is_ok());

    let p = pools(1);
    let mut other = binding(7);
    other.execution_gen = EXEC_GEN + 1;
    assert!(matches!(
        Ingress::new(&p, ctx(A), exec_gen(), other, 1),
        Err(WindowError::Config(ConfigError::ExecutionMismatch { .. }))
    ));
    let mut wide = binding(7);
    wide.window = W * 2;
    assert!(matches!(
        Ingress::new(&p, ctx(A), exec_gen(), wide, 1),
        Err(WindowError::Config(ConfigError::WindowOverSlot { .. }))
    ));
    assert!(matches!(
        Ingress::new(&p, ctx(A), exec_gen(), binding(7), 0),
        Err(WindowError::Credit(CreditError::BadConfig))
    ));
    // more credits than the pool has slots could never be backed by leases
    assert!(matches!(
        Ingress::new(&p, ctx(A), exec_gen(), binding(7), 2),
        Err(WindowError::Config(ConfigError::CreditsOverDepth {
            credits: 2,
            depth: 1
        }))
    ));
    assert!(Ingress::new(&p, ctx(A), exec_gen(), binding(7), 1).is_ok());
}
