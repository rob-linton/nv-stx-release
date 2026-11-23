//! S4.32 S4f PRESERVE (the EC gate is closed, so S4f changes nothing on the plain-copy and node-local paths): the GET
//! side of S4e's golden PUTs, byte-compared against main.
//!
//! Each path's golden PUT (S4e's, [`golden_put`]) is read back through the GET engine in a fixed set of reads (the whole
//! object, ranges across record boundaries and, where the path has redundancy, with pools lost so the read fails over
//! to a copy or rebuilds from the stripe), and every read is digested: the GET's resolved metadata and head, each
//! handed-out lease (its length and bytes, in order), the error that ended it if any, and the payload check it proved.
//! The pinned digests were produced by the GET code of the tree S4f branched from (`26301baf10`, whose `get.rs` and
//! `get_ec.rs` are main's: neither S4e nor S2f touched them), with only this module and S4e's `golden_put` split added:
//! the independent oracle is main's GET, not the code under test. Each test first digests two fresh beds and asserts
//! they agree, so a pinned digest is a property of the code, not of one run.

use super::*;

/// One read of a golden object: its label, the range (`None`: whole) and the pools left out of the GET (lost).
type Read = (&'static str, Option<(usize, usize)>, &'static [usize]);

/// The reads of `path`'s golden object (`len` bytes).
fn reads_of(path: Path, len: usize) -> Vec<Read> {
    match path {
        Path::Plain => vec![
            ("whole", None, &[]),
            ("range-0|1", Some((RS - 3000, RS + 5000)), &[]),
            ("range-2|3-end", Some((3 * RS - 777, len)), &[]),
        ],
        Path::Copies => vec![
            ("whole", None, &[]),
            ("range-0|1", Some(((1 << 20) - 3000, (1 << 20) + 5000)), &[]),
            // the first copy's pool lost: read from the next copy (Rob q125)
            ("whole-copy0-lost", None, &[0]),
        ],
        Path::LocalEc => vec![
            ("whole", None, &[]),
            ("range-0|1", Some((RS - 3000, RS + 5000)), &[]),
            // a data member and a parity member lost: the data member rebuilt from the stripe
            ("whole-1-4-lost", None, &[1, 4]),
            ("range-2|3-end-0-5-lost", Some((3 * RS - 777, len)), &[0, 5]),
        ],
    }
}

/// The rows of `md` in a fresh [`Mem`] (one GET engine per read, each over its own copy).
fn copy_of(md: &Mem) -> Mem {
    let m = Mem::default();
    *m.rows.lock().unwrap() = md.rows.lock().unwrap().clone();
    m
}

/// The digest of every read of `path`'s golden PUT on a fresh bed; each read's bytes are also checked against the body.
async fn get_digest(tag: &str, path: Path) -> String {
    let g = golden_put(tag, path).await;
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for (label, range, lost) in reads_of(path, g.body.len()) {
        let engine = engine(&g.bed, copy_of(&g.md));
        let get = GetRequest {
            bucket: g.req.bucket,
            key: g.req.key.clone(),
            version: VersionSelector::Current,
            range: range
                .map(|(a, b)| ByteRange::new(a as u64, b as u64).unwrap())
                .into(),
        };
        parts.push(label.as_bytes().to_vec());
        let exec = ExecutionGeneration::new(1).unwrap();
        let mut got = Vec::new();
        match engine
            .get(ctx(), &get, scopes_without(&g.bed.pools, lost), exec)
            .await
        {
            Err(e) => parts.push(format!("open: {e:?}").into_bytes()),
            Ok(mut s) => {
                parts.push(format!("{:?}|{:?}", s.meta(), s.head()).into_bytes());
                while let Some(item) = s.next().await {
                    match item {
                        Ok(lease) => {
                            got.extend_from_slice(lease.view());
                            parts.push(lease.view().to_vec());
                        }
                        Err(e) => {
                            parts.push(format!("err: {e:?}").into_bytes());
                            break;
                        }
                    }
                }
                parts.push(format!("{:?}", s.payload_check()).into_bytes());
            }
        }
        let want = range.map_or(g.body.as_slice(), |(a, b)| &g.body[a..b]);
        assert!(
            got == want,
            "{path:?} {label}: the bytes read are the PUT's"
        );
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    sha_hex(&refs)
}

/// The GET digest of `path` on two fresh beds, asserted equal (determinism), then compared with `pinned` (main's).
async fn golden_get(path: Path, pinned: &str) {
    let a = get_digest(&format!("get-{path:?}-a"), path).await;
    let b = get_digest(&format!("get-{path:?}-b"), path).await;
    assert_eq!(
        a, b,
        "{path:?}: the same reads on two fresh beds digest the same"
    );
    assert_eq!(
        a, pinned,
        "{path:?}: every GET's metadata, leases and payload check are byte-identical to main"
    );
}

/// PRESERVE, the default single-copy GET (no `ec_layout`; the 1-member `local-dev` read path): byte-identical to main.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4f_preserve_plain_single_copy_get_is_byte_identical_to_main() {
    golden_get(
        Path::Plain,
        "eb11036a68a0434ac9714dd37523e756aa93f0c7cfc741c7ecf5e41c53703add",
    )
    .await;
}

/// PRESERVE, Rob q125's node-local copies GET, with a lost copy read from the next: byte-identical to main.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4f_preserve_node_local_copies_get_is_byte_identical_to_main() {
    golden_get(
        Path::Copies,
        "dc0b6cdea86519e16e5e57bac18c6cd5d5464a36b2c2f2ed5d7296e9def24287",
    )
    .await;
}

/// PRESERVE, S4.12's node-local stripe GET (`bind_stripes` with every member on this node), healthy and with two
/// members lost and rebuilt: byte-identical to main.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s432_s4f_preserve_node_local_stripe_get_is_byte_identical_to_main() {
    golden_get(
        Path::LocalEc,
        "388e972aa0014b173de810494b3e20d36a2cffce6d82923805a8fe9e0ab381c3",
    )
    .await;
}
