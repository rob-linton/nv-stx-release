//! nv6 wake probe (scratch, never shipped; XO D36 64 KiB GET c1 gap, 9 November 2026). With
//! `NVSTX_WAKE_PROBE_FILE` set, each stamp point appends one line `<tag> <wall_us> [<k>=<v> ...]` to that file (one
//! `write` per line, O_APPEND, so lb and storage can share a file and lines never interleave). Unset: one load per
//! call, no clock read, nothing written.

use std::io::Write as _;
use std::sync::{LazyLock, Mutex};

static FILE: LazyLock<Option<Mutex<std::fs::File>>> = LazyLock::new(|| {
    let p = std::env::var_os("NVSTX_WAKE_PROBE_FILE")?;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
        .ok()
        .map(Mutex::new)
});

/// Whether the probe is on.
#[inline]
pub(crate) fn on() -> bool {
    FILE.is_some()
}

/// Wall-clock microseconds (the same clock warp's CSV stamps use).
pub(crate) fn now_us() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

/// Appends `<tag> <now_us> <extra>` when on.
pub(crate) fn stamp(tag: &str, extra: std::fmt::Arguments<'_>) {
    if let Some(f) = FILE.as_ref() {
        let line = format!("{tag} {} {extra}\n", now_us());
        if let Ok(mut f) = f.lock() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}
