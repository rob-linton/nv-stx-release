//! The process's registration budget (WP-M0-09 task 2, MASTER_PLAN S0.9: "registered pools under the ≈ 4 GB memlock
//! limit"; M0 plan WP-M0-20 task 5): how many more bytes this process may pin for device registration before the
//! kernel refuses, read from `/proc/self` without `unsafe`.
//!
//! Model (Linux RDMA memory accounting; qualify in M0 for the DOCA mmap path, which the `doca-kat --pool-bytes` probe
//! measures on the card): a registration pins its pages against `RLIMIT_MEMLOCK` through the process's pinned counter
//! (`VmPin`), page by page, unless the process holds `CAP_IPC_LOCK`. `mlock`ed memory (`VmLck`, such as the SEAM-15
//! secret arena) is a separate counter against the same limit: it is reported, not charged to a pool. A value that
//! cannot be read is an error, never a 0 (a missing counter must not read as free headroom).

use serde::Serialize;

/// `CAP_IPC_LOCK` (capability number 14): the kernel skips the memlock check for a process holding it.
const CAP_IPC_LOCK_BIT: u32 = 14;
/// `AT_PAGESZ` in the auxiliary vector.
const AT_PAGESZ: usize = 6;

/// One reading of the registration budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RegistrationBudget {
    /// The soft `RLIMIT_MEMLOCK` in bytes (the limit the kernel checks); `None` = unlimited.
    pub memlock_soft: Option<u64>,
    /// Bytes locked with `mlock` (`VmLck`).
    pub locked_bytes: u64,
    /// Bytes pinned for device access (`VmPin`): earlier registrations.
    pub pinned_bytes: u64,
    /// The process holds `CAP_IPC_LOCK` in its effective set: no memlock limit applies to pinning.
    pub cap_ipc_lock: bool,
    /// The page size pinning counts in.
    pub page_size: u64,
}

/// A pool the budget does not admit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PoolUnfit {
    /// Pinned bytes after the pool: what is already pinned plus the pool's page-rounded bytes.
    pub need_bytes: u64,
    /// The memlock limit, rounded down to whole pages (the kernel compares page counts).
    pub limit_bytes: u64,
}

impl RegistrationBudget {
    /// Read the budget of the calling process from `/proc/self/limits`, `/proc/self/status` and `/proc/self/auxv`.
    pub fn read() -> Result<Self, String> {
        let r = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
        let limits = String::from_utf8(r("/proc/self/limits")?).map_err(|e| e.to_string())?;
        let status = String::from_utf8(r("/proc/self/status")?).map_err(|e| e.to_string())?;
        Self::parse(&limits, &status, &r("/proc/self/auxv")?)
    }

    /// The budget from the texts of `/proc/<pid>/limits` and `/proc/<pid>/status` and the bytes of `auxv`.
    pub fn parse(limits: &str, status: &str, auxv: &[u8]) -> Result<Self, String> {
        let line = limits
            .lines()
            .find_map(|l| l.strip_prefix("Max locked memory"))
            .ok_or("no \"Max locked memory\" line in limits")?;
        let f: Vec<&str> = line.split_whitespace().collect();
        let memlock_soft = match f.as_slice() {
            ["unlimited", _, "bytes"] => None,
            [soft, _, "bytes"] => Some(
                soft.parse::<u64>()
                    .map_err(|e| format!("memlock soft limit {soft:?}: {e}"))?,
            ),
            _ => return Err(format!("unexpected memlock line {line:?}")),
        };
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .ok_or(format!("no {name} line in status"))
        };
        let kib = |name: &str| -> Result<u64, String> {
            let v = field(name)?;
            v.strip_suffix(" kB")
                .and_then(|n| n.trim().parse::<u64>().ok())
                .and_then(|n| n.checked_mul(1024))
                .ok_or(format!("{name} {v:?} is not a kB count"))
        };
        let cap = field("CapEff:")?;
        let cap = u64::from_str_radix(cap, 16).map_err(|e| format!("CapEff {cap:?}: {e}"))?;
        Ok(Self {
            memlock_soft,
            locked_bytes: kib("VmLck:")?,
            pinned_bytes: kib("VmPin:")?,
            cap_ipc_lock: cap & (1 << CAP_IPC_LOCK_BIT) != 0,
            page_size: page_size(auxv)?,
        })
    }

    /// The bytes a registration of `len` bytes pins: whole pages from a page-aligned start (saturating).
    pub fn pinned_len(&self, len: u64) -> u64 {
        len.div_ceil(self.page_size).saturating_mul(self.page_size)
    }

    /// Whether a pool of `pool_bytes` more pinned bytes (page-rounded, see [`Self::pinned_len`]) fits beside what is
    /// already pinned. Always fits without a limit (`unlimited` or `CAP_IPC_LOCK`).
    pub fn admits(&self, pool_bytes: u64) -> Result<(), PoolUnfit> {
        let Some(limit) = self.memlock_soft.filter(|_| !self.cap_ipc_lock) else {
            return Ok(());
        };
        let limit_bytes = limit - limit % self.page_size;
        let need_bytes = self.pinned_bytes.saturating_add(pool_bytes);
        if need_bytes <= limit_bytes {
            Ok(())
        } else {
            Err(PoolUnfit {
                need_bytes,
                limit_bytes,
            })
        }
    }
}

/// `AT_PAGESZ` from native-endian `auxv` bytes (pairs of machine words, ended by `AT_NULL`).
fn page_size(auxv: &[u8]) -> Result<u64, String> {
    const W: usize = std::mem::size_of::<usize>();
    let word = |c: &[u8]| {
        let mut b = [0u8; W];
        b.copy_from_slice(c);
        usize::from_ne_bytes(b)
    };
    for pair in auxv.as_chunks::<{ 2 * W }>().0 {
        let (k, v) = pair.split_at(W);
        let (key, val) = (word(k), word(v));
        if key == 0 {
            break;
        }
        if key == AT_PAGESZ {
            let v = val as u64;
            return if v.is_power_of_two() {
                Ok(v)
            } else {
                Err(format!("AT_PAGESZ {v} is not a power of two"))
            };
        }
    }
    Err("no AT_PAGESZ in auxv".to_owned())
}

#[cfg(test)]
#[allow(clippy::expect_used)] // unit tests; SEAM-01 §3.11 allows these in tests
mod tests {
    use super::*;

    const LIMITS: &str = "Limit                     Soft Limit           Hard Limit           Units     \n\
        Max processes             63360                63360                processes \n\
        Max locked memory         4294967296           8589934592           bytes     \n";

    fn status(lck: u64, pin: u64, cap: &str) -> String {
        format!("Name:\tdoca-kat\nVmLck:\t{lck:>8} kB\nVmPin:\t{pin:>8} kB\nCapEff:\t{cap}\n")
    }

    fn auxv(page: usize) -> Vec<u8> {
        [33usize, 7, AT_PAGESZ, page, 0, 0]
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .collect()
    }

    fn budget(pinned_kib: u64, cap: &str) -> RegistrationBudget {
        RegistrationBudget::parse(LIMITS, &status(64, pinned_kib, cap), &auxv(4096)).expect("parse")
    }

    #[test]
    fn parses_the_proc_texts() {
        let b = budget(1024, "00000000a80425fb");
        assert_eq!(
            b.memlock_soft,
            Some(4 << 30),
            "the soft column, not the hard one"
        );
        assert_eq!((b.locked_bytes, b.pinned_bytes), (64 << 10, 1 << 20));
        assert!(!b.cap_ipc_lock, "bit 14 is clear in a80425fb");
        assert!(budget(0, "0000000000004000").cap_ipc_lock);
        assert_eq!(b.page_size, 4096);
        let unlimited = LIMITS.replace("4294967296  ", "unlimited   ");
        let b =
            RegistrationBudget::parse(&unlimited, &status(0, 0, "0"), &auxv(65536)).expect("parse");
        assert_eq!((b.memlock_soft, b.page_size), (None, 65536));
    }

    /// A counter that cannot be read is an error, never free headroom.
    #[test]
    fn unreadable_values_are_errors() {
        let s = status(0, 0, "0");
        assert!(RegistrationBudget::parse("Max open files 1 1 files\n", &s, &auxv(4096)).is_err());
        let no_pin = s.replace("VmPin:", "VmXxx:");
        assert!(RegistrationBudget::parse(LIMITS, &no_pin, &auxv(4096)).is_err());
        let not_kb = s.replace("       0 kB\nCapEff", "       0 MB\nCapEff");
        assert!(RegistrationBudget::parse(LIMITS, &not_kb, &auxv(4096)).is_err());
        assert!(RegistrationBudget::parse(LIMITS, &s, &auxv(4096)[..16]).is_err());
        assert!(RegistrationBudget::parse(LIMITS, &s, &auxv(3000)).is_err());
    }

    /// ALLOW: a pool that fits beside what is pinned, up to the page-rounded limit; no limit with CAP_IPC_LOCK.
    /// DENY: one page more; a pool that would fit alone but not beside earlier registrations.
    #[test]
    fn admits_against_pinned_and_the_limit() {
        let b = budget(0, "0");
        assert_eq!(b.admits(4 << 30), Ok(()));
        assert_eq!(
            b.admits((4 << 30) + 4096),
            Err(PoolUnfit {
                need_bytes: (4 << 30) + 4096,
                limit_bytes: 4 << 30
            })
        );
        let b = budget(1 << 20, "0"); // 1 GiB already pinned
        assert_eq!(b.admits(3 << 30), Ok(()));
        assert!(b.admits((3 << 30) + 4096).is_err());
        assert_eq!(budget(1 << 20, "4000").admits(u64::MAX), Ok(()));
        assert_eq!(b.pinned_len(1), 4096);
        assert_eq!(b.pinned_len(8192), 8192);
        assert_eq!(b.pinned_len(0), 0);
    }
}
