//! One `malloc_trim(0)` (glibc only): the free memory of every malloc arena, at the top of each heap and in the free
//! pages inside it, is returned to the kernel; no live allocation moves or changes.
//!
//! The one `unsafe` block is the FFI call into the C library (allowlist row `nv-stx-malloc-trim` / `trim`). On a target
//! without glibc's allocator nothing is called.

/// Asks glibc to return its arenas' free memory to the kernel, once.
///
/// `Some(true)` when memory was released, `Some(false)` when there was none to release, and `None` on a build that is
/// not Linux with glibc (another C library has no `malloc_trim`), where nothing is called.
#[must_use]
pub fn trim() -> Option<bool> {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // SAFETY: ownership: no Rust value is passed; the call works only on glibc's own allocator state and returns an
        // integer. bounds: `pad` 0 is a valid argument (keep no extra slack at the top of the main heap). aliasing:
        // glibc takes each arena's lock while it trims it, so allocations and frees on other threads are serialised
        // with it (the function is MT-Safe in the glibc manual). lifetime: it releases only free chunks, never a live
        // allocation, and keeps no pointer after it returns.
        let released = unsafe { libc::malloc_trim(0) };
        Some(released != 0)
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A glibc build calls `malloc_trim` and reports its outcome, released or not.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn a_glibc_build_trims_and_reports_the_outcome() {
        // some freed memory, so the call has arenas to walk (whether any page comes back is glibc's)
        let blocks: Vec<Vec<u8>> = (0..256).map(|_| vec![7u8; 64 << 10]).collect();
        drop(blocks);
        assert!(
            trim().is_some(),
            "malloc_trim must be called on Linux with glibc"
        );
        // a second call is as safe, with nothing left to release or not
        assert!(trim().is_some());
    }

    /// Concurrent allocation and frees on other threads while trimming: glibc serialises them per arena.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn trimming_beside_allocating_threads_is_safe() {
        let workers: Vec<_> = (0..4)
            .map(|t| {
                std::thread::spawn(move || {
                    let mut sum = 0usize;
                    for i in 0..2_000usize {
                        let v = vec![1u8; 1 + (i * 37 + t) % (96 << 10)];
                        sum = sum.wrapping_add(v.len());
                    }
                    sum
                })
            })
            .collect();
        for _ in 0..50 {
            assert!(trim().is_some());
        }
        for w in workers {
            assert!(w.join().expect("the worker finishes") > 0);
        }
    }

    /// Any other target calls nothing and says so.
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    #[test]
    fn another_target_calls_nothing() {
        assert_eq!(trim(), None);
    }
}
