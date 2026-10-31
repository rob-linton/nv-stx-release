//! CT-TEL-23: NVTB/NVTC/NVTA/NVTF golden fixtures and mutation testing (SEAM-18 §10).
//!
//! The fixtures under `schemas/telemetry/fixtures/` come from the independent reference
//! `tools/fixture-ref/telemetry/nvt_ref.py`, which shares no code with this crate (M0 rule F24). Each golden must
//! decode here to exactly the reference's flattened field list and re-encode to identical bytes; each negative
//! fixture must be rejected with the reference's reason; one corruption per field class must be rejected; and no
//! truncation or random mutation may panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use nv_stx_telemetry::live::FrameError;
use nv_stx_telemetry::live::frames::{
    Entry, Frame, NvtaFrame, NvtbFrame, NvtcFrame, NvtfFrame, ProducerBlock, Section,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schemas/telemetry/fixtures")
}

fn read_hex(name: &str) -> Vec<u8> {
    let text = fs::read_to_string(fixtures().join(name)).unwrap();
    let digits: String = text
        .lines()
        .map(|l| l.split('#').next().unwrap())
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
        .collect()
}

fn expect_lines(name: &str) -> Vec<String> {
    fs::read_to_string(fixtures().join(name))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn hex(b: &[u8; 16]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

// ---- flattening in the reference's order and naming (nvt_ref.py `flatten`)
struct Flat(Vec<String>);

impl Flat {
    fn put(&mut self, path: &str, v: impl std::fmt::Display) {
        self.0.push(format!("{path}={v}"));
    }
}

fn flat_entry(f: &mut Flat, p: &str, e: &Entry) {
    f.put(&format!("{p}.key.src_ix"), e.key.src_ix);
    f.put(&format!("{p}.key.dst_ix"), e.key.dst_ix);
    f.put(&format!("{p}.key.class"), e.key.class as u8);
    f.put(&format!("{p}.key.purpose"), e.key.purpose as u8);
    f.put(&format!("{p}.key.transport"), e.key.transport);
    f.put(&format!("{p}.key.basis"), e.key.basis as u8);
    f.put(&format!("{p}.key.level"), e.key.level as u8);
    f.put(&format!("{p}.kind"), e.kind as u8);
    f.put(&format!("{p}.unit"), e.unit as u8);
    f.put(&format!("{p}.aux"), e.aux);
    f.put(&format!("{p}.v1"), e.v1);
    f.put(&format!("{p}.v2"), e.v2);
}

fn flat_block(f: &mut Flat, p: &str, b: &ProducerBlock) {
    f.put(&format!("{p}.producer_id"), hex(&b.producer_id));
    f.put(&format!("{p}.boot_seq"), b.boot_seq);
    f.put(&format!("{p}.boot_nonce"), b.boot_nonce);
    f.put(&format!("{p}.sample_seq"), b.sample_seq);
    f.put(
        &format!("{p}.interval_start_wall_ns"),
        b.interval_start_wall_ns,
    );
    f.put(&format!("{p}.interval_end_wall_ns"), b.interval_end_wall_ns);
    f.put(&format!("{p}.interval_len_us"), b.interval_len_us);
    f.put(&format!("{p}.clock_uncert_us"), b.clock_uncert_us);
    f.put(&format!("{p}.coverage"), b.coverage as u8);
    f.put(&format!("{p}.clock_state"), b.clock_state as u8);
    f.put(&format!("{p}.flags"), b.flags);
    f.put(&format!("{p}.missed_ticks"), b.missed_ticks);
    f.put(&format!("{p}.entries.len"), b.entries.len());
    for (i, e) in b.entries.iter().enumerate() {
        flat_entry(f, &format!("{p}.entries[{i}]"), e);
    }
}

fn flat_sections(f: &mut Flat, sections: &[Section]) {
    f.put("sections.len", sections.len());
    for (i, s) in sections.iter().enumerate() {
        let p = format!("sections[{i}]");
        f.put(&format!("{p}.tenant_id"), hex(&s.tenant_id));
        f.put(&format!("{p}.namespace_id"), hex(&s.namespace_id));
        f.put(&format!("{p}.blocks.len"), s.blocks.len());
        for (j, b) in s.blocks.iter().enumerate() {
            flat_block(f, &format!("{p}.blocks[{j}]"), b);
        }
    }
}

fn flatten(frame: &Frame) -> Vec<String> {
    let mut f = Flat(Vec::new());
    match frame {
        Frame::Nvtb(x) => {
            f.put("magic", "NVTB");
            f.put("version", 1);
            f.put("flags", x.flags);
            f.put("collector_id", hex(&x.collector_id));
            f.put("boot_seq", x.boot_seq);
            f.put("boot_nonce", x.boot_nonce);
            f.put("batch_seq", x.batch_seq);
            f.put("shard_id", hex(&x.shard_id));
            f.put("assignment_generation", x.assignment_generation);
            f.put("topology_revision", x.topology_revision);
            f.put("tick_wall_ns", x.tick_wall_ns);
            f.put("subset_index", x.subset_index);
            f.put("subset_count", x.subset_count);
            flat_sections(&mut f, &x.sections);
        }
        Frame::Nvtc(x) => {
            f.put("magic", "NVTC");
            f.put("version", 1);
            f.put("flags", x.flags);
            f.put("collector_id", hex(&x.collector_id));
            f.put("boot_seq", x.boot_seq);
            f.put("boot_nonce", x.boot_nonce);
            f.put("checkpoint_seq", x.checkpoint_seq);
            f.put("topology_revision", x.topology_revision);
            f.put("interval_start_wall_ns", x.interval_start_wall_ns);
            f.put("interval_end_wall_ns", x.interval_end_wall_ns);
            f.put("interval_len_us", x.interval_len_us);
            f.put("clock_uncert_us", x.clock_uncert_us);
            f.put("tick_wall_ns", x.tick_wall_ns);
            f.put("subset_index", x.subset_index);
            f.put("subset_count", x.subset_count);
            flat_sections(&mut f, &x.sections);
        }
        Frame::Nvta(x) => {
            f.put("magic", "NVTA");
            f.put("version", 1);
            f.put("flags", 0);
            f.put("collector_id", hex(&x.collector_id));
            f.put("boot_seq", x.boot_seq);
            f.put("boot_nonce", x.boot_nonce);
            f.put("acked_checkpoint_seq", x.acked_checkpoint_seq);
        }
        Frame::Nvtf(x) => {
            f.put("magic", "NVTF");
            f.put("version", 1);
            f.put("flags", x.flags);
            f.put("view_id", x.view_id);
            f.put("publisher_id", hex(&x.publisher_id));
            f.put("publisher_boot_seq", x.publisher_boot_seq);
            f.put("publisher_boot_nonce", x.publisher_boot_nonce);
            f.put("frame_seq", x.frame_seq);
            f.put("shard_id", hex(&x.shard_id));
            f.put("assignment_generation", x.assignment_generation);
            f.put("topology_revision", x.topology_revision);
            f.put("dictionary_revision", x.dictionary_revision);
            f.put("reporting_rack_ix", x.reporting_rack_ix);
            f.put("subset_index", x.subset_index);
            f.put("subset_count", x.subset_count);
            f.put("publish_wall_ns", x.publish_wall_ns);
            f.put("publish_clock_uncert_us", x.publish_clock_uncert_us);
            f.put("pub_rate_chz", x.pub_rate_chz);
            f.put("blocks.len", x.blocks.len());
            for (i, b) in x.blocks.iter().enumerate() {
                flat_block(&mut f, &format!("blocks[{i}]"), b);
            }
        }
        other => panic!("unexpected frame kind {other:?}"),
    }
    f.0
}

fn reencode(frame: &Frame) -> Vec<u8> {
    match frame {
        Frame::Nvtb(x) => x.encode().unwrap(),
        Frame::Nvtc(x) => x.encode().unwrap(),
        Frame::Nvta(x) => x.encode(),
        Frame::Nvtf(x) => x.encode().unwrap(),
        other => panic!("unexpected frame kind {other:?}"),
    }
}

const GOLDEN: [&str; 4] = ["nvtb-basic", "nvtc-basic", "nvta-basic", "nvtf-basic"];
const NEGATIVE: [&str; 4] = [
    "nvtb-unknown-version",
    "nvtf-unknown-version",
    "nvtc-sparse-coverage",
    "nvtb-bad-entry-kind",
];

#[test]
fn ct_tel_23_golden_fixtures_decode_like_the_reference_and_reencode_identically() {
    for name in GOLDEN {
        let bytes = read_hex(&format!("{name}.hex"));
        let frame = Frame::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            flatten(&frame),
            expect_lines(&format!("{name}.expect.txt")),
            "{name}: decoded fields differ from the reference"
        );
        assert_eq!(reencode(&frame), bytes, "{name}: re-encoding changed bytes");
    }
}

#[test]
fn ct_tel_23_negative_fixtures_are_rejected_with_the_reference_reason() {
    for name in NEGATIVE {
        let bytes = read_hex(&format!("{name}.hex"));
        let err = Frame::decode(&bytes).expect_err(name);
        let want = expect_lines(&format!("{name}.expect.txt"));
        assert_eq!(vec![format!("reject={}", err.reason())], want, "{name}");
    }
}

/// One corruption per field class must be rejected; the untouched golden (paired positive) must decode.
#[test]
fn ct_tel_23_each_field_class_corruption_is_rejected() {
    // (fixture, header_len, reserved byte offset, count byte offset)
    let cases: [(&str, usize, Option<usize>, Option<usize>); 4] = [
        ("nvtb-basic", 88, Some(86), Some(85)),
        ("nvtc-basic", 88, Some(86), Some(85)),
        ("nvta-basic", 40, None, None),
        ("nvtf-basic", 120, Some(112), Some(109)),
    ];
    for (name, hlen, reserved, count) in cases {
        let good = read_hex(&format!("{name}.hex"));
        assert!(Frame::decode(&good).is_ok(), "{name}: positive half");
        let mut flips: Vec<(usize, u8, &str)> = vec![
            (0, 0x00, "BadMagic"),
            (4, 0x02, "UnknownVersion"),
            (7, u8::try_from((hlen + 1) & 0xFF).unwrap(), "BadHeaderLen"),
        ];
        if let Some(r) = reserved {
            flips.push((r, 0x01, "ReservedNonZero"));
        }
        if let Some(c) = count {
            flips.push((c, good[c] + 1, "Truncated"));
        }
        for (off, val, reason) in flips {
            let mut bad = good.clone();
            bad[off] = val;
            let err = Frame::decode(&bad).expect_err(name);
            // A magic flip on NVTB/NVTC/NVTF reaches `Frame::decode`'s dispatch first.
            assert_eq!(err.reason(), reason, "{name} @{off}");
        }
    }
}

#[test]
fn ct_tel_23_every_truncation_is_rejected_without_panic() {
    for name in GOLDEN {
        let good = read_hex(&format!("{name}.hex"));
        for n in 0..good.len() {
            assert!(
                Frame::decode(&good[..n]).is_err(),
                "{name}: truncation to {n} accepted"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(
            Frame::decode(&long).unwrap_err(),
            FrameError::TrailingBytes,
            "{name}"
        );
    }
}

/// In-tree stand-in for a cargo-fuzz target (no nightly toolchain on this builder; follow-up): seeded random
/// mutations of every golden never panic, and anything accepted re-encodes to the same bytes.
#[test]
fn ct_tel_23_seeded_mutations_never_panic_and_accepted_frames_roundtrip() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut accepted = 0u32;
    for name in GOLDEN {
        let good = read_hex(&format!("{name}.hex"));
        for _ in 0..5_000 {
            let mut m = good.clone();
            let flips = 1 + (next() % 4) as usize;
            for _ in 0..flips {
                let i = (next() % m.len() as u64) as usize;
                m[i] = (next() & 0xFF) as u8;
            }
            if next() % 8 == 0 {
                m.truncate((next() % (m.len() as u64 + 1)) as usize);
            }
            if let Ok(frame) = Frame::decode(&m) {
                accepted += 1;
                assert_eq!(
                    reencode(&frame),
                    m,
                    "{name}: accepted mutation does not roundtrip"
                );
            }
        }
    }
    // Some mutations only touch free-valued fields (IDs, counters) and must still decode.
    assert!(
        accepted > 0,
        "no mutation was accepted: the oracle cannot tell"
    );
}

#[test]
fn ct_tel_23_nvtf_size_limit_and_flag_checks() {
    let good = read_hex("nvtf-basic.hex");
    let Frame::Nvtf(mut f) = Frame::decode(&good).unwrap() else {
        panic!("not NVTF")
    };
    // Positive: fits the 1,100-byte default.
    assert_eq!(f.encode().unwrap(), good);
    // A frame above the negotiated limit is refused, never split or fragmented.
    assert_eq!(
        f.encode_with_limit(good.len() - 1).unwrap_err().reason(),
        "TooLarge"
    );
    // 120-byte header + n * (64-byte block header + one 32-byte entry): ten blocks = 1,080 bytes fit the
    // 1,100-byte default, eleven = 1,176 bytes do not.
    let block = f.blocks[0].clone();
    f.blocks = vec![block.clone(); 10];
    assert_eq!(f.encode().unwrap().len(), 1_080, "ten blocks fit");
    f.blocks = vec![block; 11];
    assert_eq!(
        f.encode().unwrap_err().reason(),
        "TooLarge",
        "eleven blocks exceed 1,100 bytes"
    );
    assert!(f.encode_with_limit(4_096).is_ok());
    // Undefined flag bits are refused on encode as well as decode.
    f.flags = 0x80;
    assert_eq!(
        f.encode_with_limit(4_096).unwrap_err().reason(),
        "ReservedNonZero"
    );
}

#[test]
fn ct_tel_23_frame_kinds_roundtrip_through_their_own_decoders() {
    let b = NvtbFrame::decode(&read_hex("nvtb-basic.hex")).unwrap();
    assert_eq!(b.encode().unwrap(), read_hex("nvtb-basic.hex"));
    assert!(b.sections[0].blocks[1].entries.is_empty());
    assert!(!b.sections[0].is_system_scope());
    let c = NvtcFrame::decode(&read_hex("nvtc-basic.hex")).unwrap();
    assert!(c.sections[0].is_system_scope());
    let a = NvtaFrame::decode(&read_hex("nvta-basic.hex")).unwrap();
    assert_eq!(a.acked_checkpoint_seq, 61);
    let f = NvtfFrame::decode(&read_hex("nvtf-basic.hex")).unwrap();
    assert_eq!(f.pub_rate_chz, 2998);
    // A decoder for one kind refuses another kind's magic.
    assert_eq!(
        NvtbFrame::decode(&read_hex("nvtc-basic.hex")).unwrap_err(),
        FrameError::BadMagic
    );
}
