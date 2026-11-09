//! Loopback ports for a test that hands a port number to a child process (an lb, a console) which binds it later.
//!
//! A pick-then-bind helper races everything else on the host between the pick and the child's bind. A `:0` probe
//! hands out an ephemeral port that the kernel gives to the next `:0` bind or outbound connect once the probe closes.
//! A random pick below the ephemeral range collides with another helper's random pick. Either way the child refuses
//! to start (the lb exits 78, "lb.s3 cannot be bound"). The two train flakes of 7 and 9 November 2026 were this class.
//!
//! [`claim_port`] closes both. It takes a port outside the kernel's ephemeral range, which the kernel never hands out
//! on its own, so no `:0` bind or connect can take it. It also holds an exclusive `flock` on
//! `/tmp/nvstx-t1-port-claims-<euid>/<port>`, so no cooperating claimant takes it either. That directory and the
//! default band (24000-31899) are `t1_bed.py`'s `claim_port`, so these tests and the T1 bed exclude each other. The
//! claim lasts until its [`PortClaim`] drops, or until the process exits after [`PortClaim::keep`].

use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

/// `t1_bed.py` `PORT_BAND`: the band every claimant in the shared directory draws from.
pub const BAND: (u16, u16) = (24_000, 31_899);

const EPHEMERAL: &str = "/proc/sys/net/ipv4/ip_local_port_range";

/// One claimed loopback port. The `flock` on its claim file is the claim, and dropping this releases it.
#[derive(Debug)]
pub struct PortClaim {
    port: u16,
    lock: OwnedFd,
}

impl PortClaim {
    /// The claimed port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Holds the claim until this process exits, and returns the port. Use it when the port goes to a child that may
    /// outlive the caller's scope: a test binary is short-lived, and the band holds thousands of ports.
    #[must_use]
    pub fn keep(self) -> u16 {
        use std::os::fd::IntoRawFd as _;
        // the descriptor is left open (never closed), so its flock lasts until the process exits
        let _held = self.lock.into_raw_fd();
        self.port
    }
}

/// Claims a loopback TCP port in [`BAND`] outside the kernel's ephemeral range, through the shared claim directory.
///
/// # Errors
/// The ephemeral range cannot be read, the claim directory is unsafe (a symlink, not ours, open to others), or no port
/// in the band is claimable. It never falls back to `:0`.
pub fn claim_port() -> Result<PortClaim, String> {
    let ephemeral = std::fs::read_to_string(EPHEMERAL)
        .map_err(|e| format!("cannot read {EPHEMERAL}: {e}"))
        .and_then(|t| parse_ephemeral(&t))?;
    let dir = claim_dir(Path::new("/tmp"))?;
    claim_in(BAND, ephemeral, &dir)
}

/// The kernel's ephemeral port range from the text of `ip_local_port_range` ("lo<ws>hi").
fn parse_ephemeral(text: &str) -> Result<(u16, u16), String> {
    let v: Vec<u16> = text
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("the ephemeral port range {text:?} is not two ports: {e}"))?;
    match v[..] {
        [lo, hi] if lo <= hi => Ok((lo, hi)),
        _ => Err(format!("the ephemeral port range {text:?} is not lo hi")),
    }
}

/// Creates (0700) or checks `<base>/nvstx-t1-port-claims-<euid>`: ours, a real directory, closed to other users.
fn claim_dir(base: &Path) -> Result<PathBuf, String> {
    let euid = rustix::process::geteuid().as_raw();
    let d = base.join(format!("nvstx-t1-port-claims-{euid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&d) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create {}: {e}", d.display())),
    }
    let m =
        std::fs::symlink_metadata(&d).map_err(|e| format!("cannot lstat {}: {e}", d.display()))?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(format!("{} is not a directory (remove it)", d.display()));
    }
    if m.uid() != euid {
        return Err(format!(
            "{} belongs to uid {}, not {euid}",
            d.display(),
            m.uid()
        ));
    }
    if m.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is open to other users (mode {:o})",
            d.display(),
            m.mode() & 0o7777
        ));
    }
    Ok(d)
}

/// Claims one port in `band` outside `ephemeral`, through `dir`. For each candidate, in random order, it takes an
/// exclusive non-blocking `flock` on `<dir>/<port>` (skipping the port when another claimant holds it), then binds
/// the port (skipping it when anything listens there). The probe's listener closes before return; the claim stays.
fn claim_in(band: (u16, u16), ephemeral: (u16, u16), dir: &Path) -> Result<PortClaim, String> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    use std::hash::BuildHasher as _;
    let mut candidates: Vec<u16> = (band.0..=band.1)
        .filter(|p| !(ephemeral.0..=ephemeral.1).contains(p))
        .collect();
    if candidates.is_empty() {
        return Err(format!(
            "the port band {}-{} lies inside the kernel's ephemeral range {}-{}",
            band.0, band.1, ephemeral.0, ephemeral.1
        ));
    }
    // Fisher-Yates keyed per call by RandomState (OS-seeded), so concurrent claimants rarely contend for one port
    let seed = std::collections::hash_map::RandomState::new();
    for i in (1..candidates.len()).rev() {
        let span = u64::try_from(i).map_or(u64::MAX, |n| n.saturating_add(1));
        let j = usize::try_from(seed.hash_one(i) % span).unwrap_or(0);
        candidates.swap(i, j);
    }
    for port in candidates {
        let path = dir.join(port.to_string());
        // CLOEXEC: the child the port is for must not inherit (and so extend) the claim
        let lock = rustix::fs::open(
            &path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| format!("cannot open the port claim file {}: {e}", path.display()))?;
        // flock, never lockf: per open file, so two claims in one process exclude each other too
        match rustix::fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => continue,
            Err(e) => return Err(format!("cannot flock {}: {e}", path.display())),
        }
        // no SO_REUSEADDR: anything holding the port refuses it
        if std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err() {
            continue;
        }
        return Ok(PortClaim { port, lock });
    }
    Err(format!(
        "no claimable port in {}-{} through {}",
        band.0,
        band.1,
        dir.display()
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// A fresh claim directory of this test's own, under the system temp dir.
    fn scratch(tag: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("nvstx-port-claim-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        claim_dir(&base).unwrap()
    }

    /// The two halves, robust to other processes on a shared host using ports in the band: concurrent claims never
    /// share a port and never take a port this test's listener holds; a held claim is refused (DENY) and claimable again
    /// once dropped (PRESERVE); a port something listens on is refused (DENY).
    #[test]
    fn claims_are_distinct_held_and_skip_a_listener() {
        let dir = scratch("band");
        // a band well below Linux's default ephemeral range (32768-60999), outside every real claimant's band
        let band = (19_900, 19_907);
        let eph = (32_768, 60_999);
        // a listener nothing claimed holds the band's last port, when it is free
        let occupant = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, band.1));
        // more claimants than ports: whatever each gets, no two get the same one
        let claims: Vec<PortClaim> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..9)
                .map(|_| s.spawn(|| claim_in(band, eph, &dir)))
                .collect();
            hs.into_iter()
                .filter_map(|h| h.join().unwrap().ok())
                .collect()
        });
        let mut ports: Vec<u16> = claims.iter().map(PortClaim::port).collect();
        let n = ports.len();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), n, "two claims share a port: {ports:?}");
        assert!(n < 9, "nine claims on an eight-port band");
        if occupant.is_ok() {
            assert!(!ports.contains(&band.1), "the listener's port was claimed");
        }
        drop(claims);
        drop(occupant);
        // one port, held: refused while held, claimable once dropped
        let held = claim_in((19_910, 19_999), eph, &dir).unwrap();
        let p = held.port();
        assert!(
            claim_in((p, p), eph, &dir).is_err(),
            "a held port was claimed again"
        );
        drop(held);
        assert_eq!(claim_in((p, p), eph, &dir).unwrap().port(), p);
        // one port, listened on (by this test, outside any claim): refused
        let q = claim_in((19_910, 19_999), eph, &dir).unwrap().port();
        if let Ok(_l) = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, q)) {
            assert!(
                claim_in((q, q), eph, &dir).is_err(),
                "a listened port was claimed"
            );
        }
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// DENY: a band wholly inside the ephemeral range, and a claim directory open to other users, are refused.
    #[test]
    fn an_ephemeral_band_or_an_open_directory_is_refused() {
        let dir = scratch("refuse");
        assert!(claim_in((40_000, 40_010), (32_768, 60_999), &dir).is_err());
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(claim_dir(dir.parent().unwrap()).is_err());
        assert_eq!(parse_ephemeral("32768\t60999\n").unwrap(), (32_768, 60_999));
        assert!(parse_ephemeral("60999 32768").is_err());
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }
}
