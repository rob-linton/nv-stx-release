//! `install_unit`: the preset drop-in half of SEAM-19 §3.6 `InstallUnit` (S1.4 (a); §3.5 "rendered limits come from a
//! drop-in, never from edits to the unit"; §3.8 "Render outputs" (1)).
//!
//! After `drain-queue`'s shared steps and the persisted-epoch check (`DEP_MODE_EPOCH_STALE`, as for `install_release`):
//! 1. the unit must be the `.service` of a row of the compiled provider-unit table
//!    `nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS`, the units `UnitControl` controls, or (OQ-D0-17 (B) slice 3,
//!    review L4) a metadata member's role unit (`META_ROLE_UNITS`: `nv-stx-tikv.service`, `nv-stx-pd.service`), whose
//!    start and restart `UnitControl` refuses until this drop-in is rendered, or (S4.27 PR-2) a role unit of the
//!    compiled `ROLE_UNITS` table (`nv-stx-kms.service`, `nv-stx-storage.service`, `nv-stx-lb.service`), whose limits
//!    the agent renders from the admitted preset's row before it asks for the role's start or restart; any other unit
//!    is refused;
//! 2. the values must pass [`PresetDropIn::check`] (the parser already ran it; the authority re-checks), and an
//!    `allowed_cpus` list must lie within the node's online CPUs (`/sys/devices/system/cpu/online`, read beneath the
//!    root; unreadable is refused, never a pass);
//! 3. the helper renders the text itself ([`PresetDropIn::render`], the one renderer) and writes
//!    `/usr/local/lib/systemd/system/<row's service>.d/50-nv-stx-preset.conf` with `UnitControl`'s writer (root 0644,
//!    temporary name, `fsync`, rename, directory `fsync`, every directory root-owned and not group- or
//!    other-writable): the path is built from the compiled row and [`PRESET_DROPIN`], never from the request;
//! 4. `systemctl daemon-reload`. A running service is not restarted: the limits bind at its next start, which the agent
//!    asks for after this request.

use nv_stx_config::bootstrap::{INTERIM_PROVIDER_UNITS, InterimProviderUnit};
use nv_stx_config::helper::UnitName;
use nv_stx_config::placement::parse_cpu_list;
use nv_stx_config::preset::{META_ROLE_UNITS, PRESET_DROPIN, PresetDropIn};

use crate::fsview::{self, Kind};
use crate::queue::{Refusal, errno};
use crate::unit_control::{Call, Host, ROLE_UNITS, RoleUnit, Systemctl, ran, write_dropin_named};

/// The node's online CPUs, relative to `/`.
const ONLINE_CPUS_REL: &str = "sys/devices/system/cpu/online";

/// The most bytes read from it.
const MAX_ONLINE_BYTES: u64 = 4096;

/// The compiled service `unit` names: a provider-unit row's service, (OQ-D0-17 (B) slice 3, review L4) a metadata
/// member's role unit ([`META_ROLE_UNITS`]), or (S4.27 PR-2) a role unit of [`ROLE_UNITS`]; else the refusal naming
/// it.
fn row_of(unit: &UnitName) -> Result<&'static str, Refusal> {
    // SEAM-19 INV-DEP-34: only a unit of a compiled table, never a unit the request invents
    INTERIM_PROVIDER_UNITS
        .iter()
        .map(|r: &'static InterimProviderUnit| r.service)
        .chain(META_ROLE_UNITS.iter().copied())
        // SEAM-19 INV-DEP-27: a role's limits come from its preset row's drop-in, so a role unit takes one too
        .chain(ROLE_UNITS.iter().map(|r: &'static RoleUnit| r.unit))
        .find(|s| *s == unit.as_str())
        .ok_or_else(|| {
            Refusal::refused(format!(
                "unit {} is not the service of a compiled provider-unit row, a role unit or a metadata member's unit, so it is not a unit the helper writes a preset drop-in for",
                unit.as_str()
            ))
        })
}

/// The node's online CPUs, read beneath the root.
fn online_cpus(h: &Host) -> Result<Vec<usize>, Refusal> {
    let shown = format!("/{ONLINE_CPUS_REL}");
    let fd = fsview::open_file(&h.root, ONLINE_CPUS_REL).map_err(|e| errno(&shown, e))?;
    let m = fsview::meta(&fd).map_err(|e| errno(&shown, e))?;
    if m.kind != Kind::Regular || m.uid != h.root_uid {
        return Err(Refusal::refused(format!(
            "{shown} is not a root-owned regular file"
        )));
    }
    let b = fsview::read_bounded(fd, MAX_ONLINE_BYTES).map_err(|e| errno(&shown, e))?;
    let t =
        std::str::from_utf8(&b).map_err(|_| Refusal::refused(format!("{shown} is not text")))?;
    parse_cpu_list(t.strip_suffix('\n').unwrap_or(t))
        .map_err(|_| Refusal::refused(format!("{shown} is not a CPU list")))
}

/// Writes `unit`'s preset drop-in and reloads systemd (module doc).
pub(crate) fn install_unit(
    h: &Host,
    unit: &UnitName,
    dropin: &PresetDropIn,
    sys: &mut dyn Systemctl,
) -> Result<String, Refusal> {
    let row = row_of(unit)?;
    dropin
        .check()
        .map_err(|rule| Refusal::refused(format!("the drop-in values break a rule: {rule}")))?;
    if let Some(cpus) = &dropin.allowed_cpus {
        let online = online_cpus(h)?;
        // SEAM-19 INV-DEP-27: a unit is never pinned to a CPU the node does not have
        if let Some(c) = cpus.cpus().iter().find(|c| !online.contains(c)) {
            return Err(Refusal::refused(format!(
                "allowed_cpus names CPU {c}, which is not online on this node"
            )));
        }
    }
    write_dropin_named(h, row, PRESET_DROPIN, &dropin.render())?;
    ran(sys.run(Call::DaemonReload), Call::DaemonReload)?;
    Ok(format!(
        "{}.d/{PRESET_DROPIN} written for preset {}; systemd reloaded",
        row, dropin.preset
    ))
}
