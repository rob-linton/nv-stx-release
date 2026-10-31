//! cargo-fuzz target `nvidia-completion` (WP-M0-09 task 1 part B3b, plan R7; SEAM-10 INV-FFI-07/-09/-10): completion
//! decoding and the in-flight table over arbitrary completion fields and task sequences. Never panics; success only
//! with status 0, QUIESCED and the expected bytes; only a QUIESCED completion releases; one completion per task.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nv_stx_nvidia::lifecycle::{
    CF_QUIESCED, InFlight, InFlightTable, Outcome, ReapAction, classify, reap_action,
};

fuzz_target!(|ops: Vec<(u8, i32, u32, u64, u64)>| {
    let mut table: InFlightTable<u64> = InFlightTable::default();
    let mut live = std::collections::HashSet::new();
    for (i, (sel, status, flags, bytes_out, expected)) in ops.into_iter().enumerate() {
        let task = u64::from(sel % 8);
        // Classification oracle (INV-FFI-07, -09).
        let o = classify(status, flags, bytes_out, expected);
        let quiesced = flags & CF_QUIESCED != 0;
        match o {
            Outcome::Success { bytes_out: b } => {
                assert!(
                    status == 0 && quiesced && b == expected,
                    "success without all three conditions"
                );
            }
            Outcome::Failed { quiesced: q, .. } => {
                assert_eq!(q, quiesced);
                assert!(
                    !(status == 0 && quiesced && bytes_out == expected),
                    "the three conditions held"
                );
            }
        }
        assert_eq!(reap_action(o) == ReapAction::Release, quiesced);
        // Table oracle (INV-FFI-10): insert on even selectors, complete on odd ones.
        if sel & 0x10 == 0 {
            let r = table.insert(
                task,
                InFlight {
                    holders: i as u64,
                    expected,
                    correlation: task,
                },
            );
            assert_eq!(r.is_ok(), live.insert(task));
        } else {
            let r = table.complete(task, status, flags, bytes_out);
            assert_eq!(r.is_ok(), live.remove(&task));
        }
        assert_eq!(table.len(), live.len());
    }
});
