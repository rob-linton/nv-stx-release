//! `OwnedBuffer` starts on a page of the running kernel (WP-M0-09 task 2: a registration pins whole pages, so a
//! buffer aligned below the page size pins one page more than its length implies). The page size comes from
//! `getconf PAGESIZE`, a source independent of the crate's own `sysconf` read.

#![allow(clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_nvidia::{OwnedBuffer, RegistrableMemory};

#[test]
fn owned_buffer_starts_on_a_system_page() {
    let out = std::process::Command::new("getconf")
        .arg("PAGESIZE")
        .output()
        .expect("getconf");
    let page: usize = String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .parse()
        .expect("page size");
    assert!(page.is_power_of_two() && page >= 4096, "page {page}");
    for len in [0, 1, 4096, page + 1, 3 * page] {
        let b = OwnedBuffer::new(len).expect("alloc");
        assert_eq!(b.as_ptr().as_ptr() as usize % page, 0, "len {len}");
        assert_eq!(b.len(), len.max(1));
    }
}
