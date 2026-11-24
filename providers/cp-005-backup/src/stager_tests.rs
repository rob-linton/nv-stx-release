//! The restore stager against a scripted `nv-stx.recovery.v1` host (the [`RecoveryCalls`] seam, as the export builder's
//! tests script it; the real socket path is storage's stage end-to-end test over CP-005's `serve_one`). The scripted host
//! keeps a restore's cursor as storage's stage methods and CP-019 do: one batch at the cursor at a time, the chain folded
//! per batch, a completion only with the record's own count.
//! - ALLOW (CT-BAK-20): a two-part restore (two batches, then one) from an empty cursor: BeginStage, three batches,
//!   BeginStage again for the kernel's chain, CompleteStage; the report is the tally and the host's cursor.
//! - ALLOW: a resumed start (ruling Q-4) stages from the cursor's batch, never a batch before it; a restore already fully
//!   staged goes straight to CompleteStage.
//! - DENY: a ticket naming another restore or generation, or listing parts other than its checkpoint's, is
//!   `ERR_MALFORMED_MESSAGE` and nothing is staged; a refused batch answers its code and no CompleteStage is sent; a
//!   non-`StageRestore` method is not the stager's.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::cell::RefCell;

use nv_stx_backup::recovery_family::EXPORT;
use nv_stx_backup::restore_stage::{CHAIN_ZERO, next_chain};
use nv_stx_backup::wire::StagePart;
use nv_stx_provider_sdk::nvpv::{Reply, RequestError};

use super::*;

const RD: [u8; 16] = [0x7D; 16];
const CK: [u8; 16] = [0xC4; 16];
const SEQ: u64 = 3;
const G: u64 = 2;
const STAGED: u32 = 0x0D;
const HANDLE_INVALID: &str = "BAK_RESTORE_HANDLE_INVALID";

/// A scripted host: a restore at generation [`G`] whose parts hold `per_part` batches of `rows` rows each.
struct Host {
    per_part: Vec<u32>,
    rows: u32,
    ticket_restore: [u8; 16],
    ticket_generation: u64,
    bad_key: bool,
    batches: RefCell<u32>,
    chain: RefCell<[u8; 32]>,
    last: RefCell<[u8; 32]>,
    fault: Option<(u16, usize, &'static str)>,
    calls: RefCell<Vec<(u16, Vec<u8>)>>,
}

impl Host {
    fn new(per_part: &[u32]) -> Self {
        Self {
            per_part: per_part.to_vec(),
            rows: 100,
            ticket_restore: RD,
            ticket_generation: G,
            bad_key: false,
            batches: RefCell::new(0),
            chain: RefCell::new(CHAIN_ZERO),
            last: RefCell::new([0; 32]),
            fault: None,
            calls: RefCell::default(),
        }
    }
    /// The host with `n` batches already staged (an earlier generation's work).
    fn staged(self, n: u32) -> Self {
        for _ in 0..n {
            self.advance();
        }
        self
    }
    fn total(&self) -> u32 {
        self.per_part.iter().sum()
    }
    /// The part holding cursor index `b` (`parts` past the last).
    fn part_of(&self, b: u32) -> u32 {
        let mut base = 0;
        for (i, n) in self.per_part.iter().enumerate() {
            if b < base + n {
                return u32::try_from(i).unwrap();
            }
            base += n;
        }
        u32::try_from(self.per_part.len()).unwrap()
    }
    fn advance(&self) {
        let b = *self.batches.borrow();
        let digest = [u8::try_from(b).unwrap() ^ 0x5A; 32];
        let c = next_chain(&self.chain.borrow(), &digest);
        *self.chain.borrow_mut() = c;
        *self.last.borrow_mut() = digest;
        *self.batches.borrow_mut() = b + 1;
    }
    fn cursor(&self) -> StageProgress {
        let b = *self.batches.borrow();
        StageProgress {
            batches: b,
            rows: u64::from(b) * u64::from(self.rows),
            chain: self.chain.borrow().to_vec(),
            last_digest: self.last.borrow().to_vec(),
        }
    }
    fn methods(&self) -> Vec<u16> {
        self.calls.borrow().iter().map(|(m, _)| *m).collect()
    }
    fn batches_sent(&self) -> Vec<(u32, u32)> {
        self.calls
            .borrow()
            .iter()
            .filter(|(m, _)| *m == STAGE_METADATA)
            .map(|(_, b)| {
                let r = StageMetadataRequest::decode(b.as_slice()).unwrap();
                (r.batch_index, r.part)
            })
            .collect()
    }
    fn ticket(&self) -> StageTicket {
        let ck = CheckpointId::from_bytes(CK).unwrap();
        let n = u32::try_from(self.per_part.len()).unwrap();
        StageTicket {
            handle: vec![0x4B; RESTORE_HANDLE_LEN],
            restore_id: self.ticket_restore.to_vec(),
            stage_generation: self.ticket_generation,
            tenant: vec![0x7E; 16],
            namespace: vec![0x5E; 16],
            seq: SEQ,
            checkpoint_id: CK.to_vec(),
            plan_digest: vec![0x9D; 32],
            expires_at_ms: 1_800_000_300_000,
            cursor: Some(self.cursor()),
            parts: (0..n)
                .map(|i| StagePart {
                    index: i,
                    key: if self.bad_key && i == 1 {
                        snapshot_part_key(SEQ + 1, &ck, i)
                    } else {
                        snapshot_part_key(SEQ, &ck, i)
                    },
                    size: 4096,
                    sha256: vec![0x11; 32],
                })
                .collect(),
            resume_part: self.part_of(*self.batches.borrow()),
        }
    }
    fn answer(&self, method: u16, body: &[u8]) -> Reply {
        let ok = |b: Vec<u8>| Reply {
            status: String::new(),
            body: b,
        };
        match method {
            BEGIN_STAGE => {
                let r = BeginStageRequest::decode(body).unwrap();
                assert_eq!(
                    (r.restore_id.as_slice(), r.stage_generation),
                    (RD.as_slice(), G)
                );
                ok(self.ticket().encode_to_vec())
            }
            STAGE_METADATA => {
                let r = StageMetadataRequest::decode(body).unwrap();
                let b = *self.batches.borrow();
                // the kernel's own checks: the cursor's batch, held by the named part
                assert_eq!(r.batch_index, b, "a batch other than the cursor's");
                assert_eq!(r.part, self.part_of(b));
                self.advance();
                let next_part = self.part_of(b + 1);
                ok(StageAck {
                    batch_index: b,
                    rows: self.rows,
                    replayed: false,
                    next_part,
                    next_batch_index: b + 1,
                    done: next_part == u32::try_from(self.per_part.len()).unwrap(),
                }
                .encode_to_vec())
            }
            COMPLETE_STAGE => {
                let r = CompleteStageRequest::decode(body).unwrap();
                assert_eq!(r.handle.len(), RESTORE_HANDLE_LEN);
                if r.report != Some(self.cursor()) {
                    return Reply {
                        status: "BAK_REPOSITORY_INTEGRITY".into(),
                        body: Vec::new(),
                    };
                }
                ok(StageCompleted {
                    state: STAGED,
                    stage_generation: G,
                }
                .encode_to_vec())
            }
            m => panic!("an unexpected host method {m:#06x}"),
        }
    }
}

impl RecoveryCalls for Host {
    fn call(&self, method: u16, body: &[u8]) -> Result<Reply, RequestError> {
        let nth = self.methods().iter().filter(|m| **m == method).count();
        self.calls.borrow_mut().push((method, body.to_vec()));
        if let Some((m, n, status)) = self.fault
            && m == method
            && n == nth
        {
            return Ok(Reply {
                status: status.into(),
                body: Vec::new(),
            });
        }
        Ok(self.answer(method, body))
    }
}

fn request(restore: [u8; 16], g: u64) -> Vec<u8> {
    StageRestoreRequest {
        restore_id: restore.to_vec(),
        stage_generation: g,
    }
    .encode_to_vec()
}

fn run(host: &Host) -> HandlerResult {
    dispatch_stage(STAGE_RESTORE, &request(RD, G), host).expect("the stager's method")
}

fn report(r: &[u8]) -> StageRestoreReport {
    StageRestoreReport::decode(r).unwrap()
}

#[test]
fn ct_bak_20_t43d2_only_stage_restore_is_the_stagers() {
    let host = Host::new(&[1]);
    for m in [STAGE_RESTORE + 0x40, EXPORT, BEGIN_STAGE, COMPLETE_STAGE] {
        assert!(
            dispatch_stage(m, &request(RD, G), &host).is_none(),
            "{m:#06x}"
        );
    }
    assert!(host.methods().is_empty());
}

#[test]
fn ct_bak_20_t43d2_allow_stages_every_part_and_reports_the_tally() {
    let host = Host::new(&[2, 1]);
    let r = report(&run(&host).unwrap());
    assert_eq!(
        host.methods(),
        vec![
            BEGIN_STAGE,
            STAGE_METADATA,
            STAGE_METADATA,
            STAGE_METADATA,
            BEGIN_STAGE,
            COMPLETE_STAGE
        ]
    );
    assert_eq!(host.batches_sent(), vec![(0, 0), (1, 0), (2, 1)]);
    assert_eq!(
        (r.restore_id.as_slice(), r.stage_generation),
        (RD.as_slice(), G)
    );
    // the report is CP-005's tally (3 batches, 300 rows) with the kernel's chain, which is the host's cursor
    let p = r.progress.unwrap();
    assert_eq!((p.batches, p.rows), (3, 300));
    assert_eq!(p, host.cursor());
    assert_eq!(host.total(), 3);
}

#[test]
fn ct_bak_20_t43d2_allow_a_resume_starts_at_the_cursor_batch() {
    // generation 1 staged batch 0 of part 0; this start resumes at batch 1, still part 0
    let host = Host::new(&[2, 1]).staged(1);
    let r = report(&run(&host).unwrap());
    assert_eq!(host.batches_sent(), vec![(1, 0), (2, 1)]);
    let p = r.progress.unwrap();
    assert_eq!((p.batches, p.rows), (3, 300));
    assert_eq!(p, host.cursor());
    // every batch staged before: straight to CompleteStage with the ticket's cursor
    let host = Host::new(&[2, 1]).staged(3);
    let r = report(&run(&host).unwrap());
    assert_eq!(host.methods(), vec![BEGIN_STAGE, COMPLETE_STAGE]);
    assert_eq!(r.progress.unwrap(), host.cursor());
}

#[test]
fn ct_bak_20_t43d2_deny_a_ticket_of_another_restore_or_generation_stages_nothing() {
    for (restore, g) in [([0x7C; 16], G), (RD, G + 1), (RD, G - 1)] {
        let mut host = Host::new(&[2, 1]);
        host.ticket_restore = restore;
        host.ticket_generation = g;
        assert_eq!(run(&host).unwrap_err(), MALFORMED);
        assert_eq!(host.methods(), vec![BEGIN_STAGE], "nothing staged");
        assert_eq!(*host.batches.borrow(), 0);
    }
    // a part key of another seq than the ticket's checkpoint
    let mut host = Host::new(&[2, 1]);
    host.bad_key = true;
    assert_eq!(run(&host).unwrap_err(), MALFORMED);
    assert_eq!(host.methods(), vec![BEGIN_STAGE]);
    // a malformed dispatch sends nothing
    let host = Host::new(&[1]);
    for body in [request([0; 16], G), request(RD, 0), vec![0xFF]] {
        assert_eq!(
            dispatch_stage(STAGE_RESTORE, &body, &host)
                .unwrap()
                .unwrap_err(),
            MALFORMED
        );
    }
    assert!(host.methods().is_empty());
}

#[test]
fn ct_bak_20_t43d2_deny_a_refused_batch_sends_no_complete() {
    let mut host = Host::new(&[2, 1]);
    host.fault = Some((STAGE_METADATA, 1, HANDLE_INVALID));
    assert_eq!(run(&host).unwrap_err(), HANDLE_INVALID);
    assert_eq!(
        host.methods(),
        vec![BEGIN_STAGE, STAGE_METADATA, STAGE_METADATA],
        "nothing after the refused batch"
    );
    // a refused BeginStage stages nothing
    let mut host = Host::new(&[2, 1]);
    host.fault = Some((BEGIN_STAGE, 0, "LK_TIME_UNQUALIFIED"));
    assert_eq!(run(&host).unwrap_err(), "LK_TIME_UNQUALIFIED");
    assert_eq!(host.methods(), vec![BEGIN_STAGE]);
    // a refused completion answers its code
    let mut host = Host::new(&[1]);
    host.fault = Some((COMPLETE_STAGE, 0, "BAK_RESTORE_STATE_CONFLICT"));
    assert_eq!(run(&host).unwrap_err(), "BAK_RESTORE_STATE_CONFLICT");
}
