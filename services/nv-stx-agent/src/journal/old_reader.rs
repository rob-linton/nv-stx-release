//! Test-only: the 0.43 reader as an oracle for every compaction crash state (SEAM-19 0.44; plan §8.12 condition 4,
//! §8.17 N-3, §8.19.4).
//!
//! The codec is the frozen 0.43 one, byte-exact at 12bfd9671 (`src/oracle043/`, crate-root test modules `frame`,
//! `crc32c`, `header`, `recover`; pinned below by git blob id, so it never compiles against 0.44 code). The 0.43 store's
//! open rules (12bfd9671 `services/nv-stx-agent/src/journal/store.rs` L544-665) are a hand-written model, [`open043`]:
//! only `log-` files are listed, a `log-*.nvj.tmp` is ignored (0.43 deletes it), a bad `log-` name is read-only, the
//! scan decides, and a directory with no `log-` left is a fresh empty journal. The model is cross-checked against the
//! real 0.43 `Store::open` run in a detached 12bfd9671 worktree over the same directories (manifest; `golden` rows).
//!
//! [`assert_old_safe`] is the old reader's safety predicate (§8.19.4): read-only, or writable with frames that equal the
//! pre-compaction frames through the last committed seq. A fresh journal, or any other frame list, is a silent reset.

use std::fs;
use std::path::Path;

use nv_stx_journal::frame::Frame;

use crate::frame::{Decoded as OldDecoded, decode as old_decode};
use crate::recover::{State as OldState, scan as old_scan};

/// What the 0.43 store's `open` makes of a journal directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Old {
    /// Writable, with these committed frames as `(flags, seq, type, version, payload)`.
    Writable(Vec<(u16, u64, u16, u16, Vec<u8>)>),
    /// Read-only (a bad name or a read-only scan).
    ReadOnly,
    /// No `log-` file: 0.43 creates a fresh empty journal (a reset, if anything was compacted).
    Fresh,
}

fn seq_of(name: &str) -> Option<u64> {
    let hex = name.strip_prefix("log-")?.strip_suffix(".nvj")?;
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

/// The model of 12bfd9671's `Store::open_scan` over `dir`, read-only (it never writes).
pub(crate) fn open043(dir: &Path) -> Old {
    let mut names: Vec<(u64, String)> = Vec::new();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with("log-") || name.ends_with(".nvj.tmp") {
            continue;
        }
        match seq_of(&name) {
            Some(s) => names.push((s, name)),
            None => return Old::ReadOnly,
        }
    }
    names.sort_unstable();
    let bytes: Vec<Vec<u8>> = names
        .iter()
        .map(|(_, n)| fs::read(dir.join(n)).unwrap_or_default())
        .collect();
    let refs: Vec<&[u8]> = bytes.iter().map(Vec::as_slice).collect();
    let r = old_scan(&refs);
    if let OldState::ReadOnly(_) = r.state {
        return Old::ReadOnly;
    }
    // a torn header of the last segment removes it; with no segment left, 0.43 writes a fresh one at seq 1
    let removed_last = matches!(r.truncate, Some((_, 0)));
    if names.is_empty() || (removed_last && names.len() == 1) {
        return Old::Fresh;
    }
    Old::Writable(
        r.frames
            .into_iter()
            .map(|f| (f.flags, f.seq, f.record_type, f.payload_version, f.payload))
            .collect(),
    )
}

/// The old reader's safety predicate (§8.19.4) for a crash state of a journal whose committed frames before the
/// compaction were `pre`: 0.43 opens it read-only, or writable with exactly `pre`'s frames. Returns the outcome.
pub(crate) fn assert_old_safe(dir: &Path, pre: &[Frame], what: &str) -> Old {
    let old = open043(dir);
    match &old {
        Old::ReadOnly => {}
        Old::Writable(frames) => {
            let want: Vec<(u16, u64, u16, u16, Vec<u8>)> = pre
                .iter()
                .map(|f| {
                    (
                        f.flags,
                        f.seq,
                        f.record_type,
                        f.payload_version,
                        f.payload.clone(),
                    )
                })
                .collect();
            assert!(
                *frames == want,
                "{what}: the 0.43 reader opens writable with other frames than the uncompacted chain"
            );
        }
        Old::Fresh => {
            panic!("{what}: the 0.43 reader would open an empty journal (a silent reset)")
        }
    }
    old
}

/// Whether the 0.43 codec decodes `bytes` as one frame (the oracle's own frame reader, for fixture checks).
pub(crate) fn old_decodes(bytes: &[u8]) -> bool {
    matches!(old_decode(bytes), OldDecoded::Ok(..))
}

/// SHA-1 (FIPS 180-4), for git blob ids only (a pin of test fixtures, never a security use).
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// The git blob id of `content` (`sha1("blob <len>\0" ++ content)`), in hex.
pub(crate) fn blob_id(content: &[u8]) -> String {
    let mut b = format!("blob {}\0", content.len()).into_bytes();
    b.extend_from_slice(content);
    sha1(&b).iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pins: each vendored file's git blob id at 12bfd9671 (`git rev-parse 12bfd9671:crates/nv-stx-journal/src/
    /// <file>`; identical at 483a78546).
    const PINS: [(&str, &[u8], &str); 4] = [
        (
            "frame.rs",
            include_bytes!("../oracle043/frame.rs"),
            "c6f682b8df9139ec538fcc99ac51ee31a13ca30c",
        ),
        (
            "crc32c.rs",
            include_bytes!("../oracle043/crc32c.rs"),
            "eb5afeac5cc1315ba6898f092f50a7936ad6aef9",
        ),
        (
            "header.rs",
            include_bytes!("../oracle043/header.rs"),
            "86826a3c5296538329c53ed4ddf64f960a24e8a2",
        ),
        (
            "recover.rs",
            include_bytes!("../oracle043/recover.rs"),
            "ed239fbd3ae7081cc4249b518bd3527a55d1abc2",
        ),
    ];

    /// The SHA-1 against FIPS 180-4's examples and git's empty blob id, then each vendored file against its pin: the
    /// oracle is the 0.43 code, unchanged.
    #[test]
    fn the_0_43_oracle_is_byte_exact_at_12bfd9671() {
        let hex = |d: [u8; 20]| d.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(blob_id(b""), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
        for (name, bytes, pin) in PINS {
            assert_eq!(blob_id(bytes), pin, "{name} is not 12bfd9671's");
        }
    }

    /// The model's unknown-critical rule fires on a 0x8002 frame: 0.43 does not know the type (its KNOWN_TYPES ends at
    /// 0x0100 without 0x8002).
    #[test]
    fn the_0_43_scan_refuses_the_0x8002_type() {
        use crate::frame::{Frame as OldFrame, JOURNAL_HEADER};
        let f = |seq: u64, record_type: u16| OldFrame {
            flags: 0,
            seq,
            record_type,
            payload_version: 1,
            payload: vec![1, 2, 3],
        };
        let seg: Vec<u8> = [f(1, JOURNAL_HEADER), f(2, 0x8002)]
            .iter()
            .flat_map(|x| x.encode().unwrap_or_default())
            .collect();
        assert!(old_decodes(&seg));
        assert!(matches!(
            old_scan(&[&seg]).state,
            OldState::ReadOnly(crate::recover::ReadOnly::UnknownCritical {
                record_type: 0x8002
            })
        ));
    }
}
