//! S4.32 S4e PRESERVE (the XO's inertness order): the node-local PUT paths are byte-identical to main.
//!
//! Each path below writes one PUT onto six real CP-014 pools whose segment IDs come from this module's own
//! deterministic source (never the process-wide draw other tests share), publishes it into a fresh metadata double, and
//! digests three things: the session's receipts (data, parity and copy receipts, as `Debug` prints them), every row and
//! outbox event the publication committed (key and body bytes), and every file under every pool root (name and bytes).
//! The pinned digests were produced by main's code (the tree S4e branched from, `origin/main` 2e30578f0c), with this
//! module added and nothing else changed: the independent oracle is main itself, not the code under test. Each test
//! first writes the same PUT on two fresh beds and asserts they agree, so a pinned digest is a property of the code,
//! not of one run.

use std::sync::atomic::{AtomicU64, Ordering};

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_cp_014_xfs_store::store::SegmentIdSource;

use super::*;

// S4.32 S4f PRESERVE: the GET side of the same node-local paths, byte-compared against main
#[cfg(test)]
mod s4f_get;

/// Segment IDs `[pool, 0x5F × 7] ++ n` for `n = 1, 2, …`, one counter per pool: no process-wide draw, and no race
/// between two pools' writer threads for one counter.
struct GoldenSegIds(u8, AtomicU64);

impl SegmentIdSource for GoldenSegIds {
    fn segment_id(&self) -> Result<[u8; 16], PfError> {
        let n = self.1.fetch_add(1, Ordering::Relaxed) + 1;
        let mut id = [0x5F; 16];
        id[0] = self.0;
        id[8..].copy_from_slice(&n.to_le_bytes());
        Ok(id)
    }
}

/// Six real pools (pool `i` = `[0x90 + i; 16]`, allocation `[0xA0 + i; 16]`) as [`bed`] builds them, each on its own
/// deterministic segment source.
fn golden_bed(tag: &str) -> Bed {
    let mut roots = Vec::new();
    let mut stores = Vec::new();
    let mut pools = Vec::new();
    for i in 0..6u8 {
        let (p, a) = ([0x90 + i; 16], [0xA0 + i; 16]);
        let (root, store) = super::super::real_pool_ids(
            &format!("s4e-golden-{tag}-{i}"),
            p,
            a,
            Arc::new(GoldenSegIds(i, AtomicU64::new(0))),
            1 << 26,
            [8; 16],
        );
        roots.push(root);
        stores.push(store);
        pools.push(PoolData {
            id: p,
            allocations: vec![allocation(a)],
            placement: None,
        });
    }
    let set = Arc::new(DriveSet::new(stores, DriveConfig::GENERIC).unwrap());
    for p in &pools {
        for a in &p.allocations {
            set.bind_allocation(a.id, p.id).unwrap();
        }
    }
    Bed { roots, set, pools }
}

/// The node-local path a golden PUT takes.
#[derive(Clone, Copy, Debug)]
enum Path {
    /// No `ec_layout`: the default single-copy path (records on the home pool).
    Plain,
    /// Rob q125: `m + 1 = 3` full copies on pools 0, 1 and 2 (`exec::ec::copy_plan`).
    Copies,
    /// `ec_layout = "4+2"` on this node's six pools (`exec::ec::plan`, every member local).
    LocalEc,
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha_hex(parts: &[&[u8]]) -> String {
    let mut c = Context::new(&SHA256);
    for p in parts {
        c.update(&(p.len() as u64).to_le_bytes());
        c.update(p);
    }
    hex(c.finish().as_ref())
}

/// Every file under `dir`, sorted by its path relative to `dir`: (relative path, bytes).
fn files(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    fn walk(base: &std::path::Path, d: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
                out.push((rel, std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// The body: [`body`]'s generator, `len` bytes.
fn body_of(len: usize) -> Vec<u8> {
    let mut b = body();
    b.truncate(len);
    b
}

/// One PUT of `path` on a fresh golden bed: the digests of its receipts, its committed rows and events, and its pools'
/// files; and the body read back through the GET engine equals what was written.
async fn digests(tag: &str, path: Path) -> [String; 3] {
    let g = golden_put(tag, path).await;
    let (got, e) = read_back(&g.bed, g.md, b"s4e/golden", g.body.len() as u64, &[]).await;
    assert!(e.is_none(), "{path:?}: {e:?}");
    assert!(got == g.body, "{path:?}: the body reads back exact");
    g.digests
}

/// S4.32 S4f: one golden PUT, kept for the GET side's byte compare ([`s4f_get`]).
struct Golden {
    bed: Bed,
    md: Mem,
    body: Vec<u8>,
    req: PutRequest,
    /// The receipts', committed rows' and pool files' digests ([`digests`]).
    digests: [String; 3],
}

/// The PUT of [`digests`], without its read back.
async fn golden_put(tag: &str, path: Path) -> Golden {
    let bed = golden_bed(tag);
    let ctx = ctx();
    let scopes = write_scopes(&bed.pools, &ctx, CAP).unwrap();
    assert_eq!(scopes.len(), 6);
    let (body, limits) = match path {
        Path::Plain => (body(), EngineLimits::DEFAULT),
        Path::Copies => (
            body_of((5 << 19) + 777),
            EngineLimits {
                record_size: 1 << 20,
                ..EngineLimits::DEFAULT
            },
        ),
        Path::LocalEc => (
            body(),
            ec_limits(LEN as u64, 4, &EngineLimits::DEFAULT).unwrap(),
        ),
    };
    let req = put_req(body.len() as u64, b"s4e/golden");
    let mut s = PutSession::begin(
        &ctx,
        &*bed.set,
        scopes[0].1.clone(),
        &req,
        &limits,
        StagingLeaseId::from_bytes([0x41; 16]).unwrap(),
    )
    .unwrap();
    match path {
        Path::Plain => {}
        Path::Copies => {
            let plan = crate::exec::ec::copy_plan(2, &*bed.set, &scopes, 0).unwrap();
            assert!(s.set_copies(&ctx, plan).unwrap());
        }
        Path::LocalEc => {
            let layout = crate::ec::parse_layout("4+2", true, bed.pools.len()).unwrap();
            let setup = crate::ec::setup(Some(layout), Some(crate::ec::tests::test_coder()))
                .unwrap()
                .unwrap();
            let plan = crate::exec::ec::plan(&setup, &*bed.set, &scopes, 0, 1).unwrap();
            // S4.32 S4e: the node-local plan never holds the peer coordinator, and every member is local
            assert!(plan.peers.is_none());
            assert!(
                plan.members
                    .iter()
                    .all(|m| matches!(m, nv_stx_object_io::pipeline::ec::EcMember::Local { .. }))
            );
            assert!(s.set_ec(&ctx, plan).unwrap());
        }
    }
    let mut rids = EcIds(Ids(0xD0, 0));
    for w in body.chunks(1 << 20) {
        s.write(w, &mut rids).await.unwrap();
    }
    let ready = s.finish().unwrap();
    let receipts = format!(
        "{:?}|{:?}|{:?}",
        ready.receipts(),
        ready.ec(),
        // the copy receipts in object order (CopyRows' ID index is a HashMap, whose Debug order is not stable)
        ready.copies().map(|c| c.extra())
    );
    let md = publish_ready(&ctx, &req, &ready).await;
    let rows = {
        let rows = md.rows.lock().unwrap();
        let outbox = md.outbox.lock().unwrap();
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for (k, (rev, b)) in rows.iter() {
            parts.push(k.clone());
            parts.push(rev.to_le_bytes().to_vec());
            parts.push(b.clone());
        }
        parts.push(format!("{:?}", *outbox).into_bytes());
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        sha_hex(&refs)
    };
    let pools = {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        for r in &bed.roots {
            for (name, bytes) in files(&r.0) {
                parts.push(name.into_bytes());
                parts.push(bytes);
            }
        }
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        sha_hex(&refs)
    };
    Golden {
        bed,
        md,
        body,
        req,
        digests: [sha_hex(&[receipts.as_bytes()]), rows, pools],
    }
}

/// The digests of `path` on two fresh beds, asserted equal (determinism), then compared with `pinned` (main's).
async fn golden(path: Path, pinned: [&str; 3]) {
    let a = digests(&format!("{path:?}-a"), path).await;
    let b = digests(&format!("{path:?}-b"), path).await;
    assert_eq!(a, b, "{path:?}: one PUT on two fresh beds digests the same");
    assert_eq!(
        a.each_ref().map(String::as_str),
        pinned,
        "{path:?}: receipts, committed rows and pool files are byte-identical to main"
    );
}

/// PRESERVE, the default single-copy path (no `ec_layout`; the 1-member `local-dev` write path): byte-identical to
/// main.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4e_preserve_plain_single_copy_is_byte_identical_to_main() {
    golden(
        Path::Plain,
        [
            "f434939b33d2983b058475c5126de385ca221cf9a5866626ded41820671851f2",
            "a911d4b3921def11252a02b75c24bf8769ccd41061f5e648b084f0096abfaf5f",
            "2fb74b95a96a5e49da107263fa27971181a4f92df8eb7998fbb96c60e9e02825",
        ],
    )
    .await;
}

/// PRESERVE, Rob q125's node-local copies (`ec_layout` set, a body not coded): byte-identical to main.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4e_preserve_node_local_copies_are_byte_identical_to_main() {
    golden(
        Path::Copies,
        [
            "2d5492b34eb6946234250344a0b74b06a2facc3ad128cd35a0735115b332a9d8",
            "a5fd7ced81091b26ebf8fa5d8526376a9dcc4bf40e94ffea370e3ec152679adc",
            "52da540693e5778c49f3a3f2a43efb6bc7f73bce13170a552082b4dd6bd9a035",
        ],
    )
    .await;
}

/// PRESERVE, S4.12's node-local stripe (`ec_layout = "4+2"`, every member on this node; S4e changes its plan's member
/// type only): byte-identical to main.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4e_preserve_node_local_stripe_is_byte_identical_to_main() {
    golden(
        Path::LocalEc,
        [
            "d8ed8c14eade0221a108f523c0bffbe4b699acf22527032094d71304ef416054",
            "28fe349efe59c2bec70a7e5375f0102dc6466483924a5740cb327ea261a502b0",
            "e6abd272664c833a598ee682c6e5d95deff8335d24da8e9a29ab74b1a1b6d548",
        ],
    )
    .await;
}
