//! The `50-nv-stx-preset.conf` drop-in of one admitted unit (SEAM-19 §3.5 role unit, §3.8 "Render outputs" (1)).
//!
//! [`PresetDropIn`] is the systemd half of a [`UnitBudget`] plus the id of the preset it came from: the typed values
//! the agent sends in the helper's `install_unit` request (`crate::helper`), never file text or a path. The helper
//! renders the file itself with [`PresetDropIn::render`], the one renderer, and writes it to
//! `/usr/local/lib/systemd/system/<unit>.d/50-nv-stx-preset.conf`.
//!
//! The first line stamps the preset `<name>@<revision>`; the revision is the preset's generation. The sketch's
//! `generation=` and `digest=` of the effective configuration (§3.10) have no producer yet and are not rendered.
//! `hugepages_2m`, `disk_budget_bytes` and the other budget members are not systemd keys and are not rendered.

use std::fmt::Write as _;

use super::model::{CpuSet, MAX_SAFE_INTEGER, MAX_WEIGHT, ResourcePreset, UnitBudget, cpu_list};

/// The drop-in's file name (§3.5, §3.9).
pub const PRESET_DROPIN: &str = "50-nv-stx-preset.conf";

/// The metadata members' units (OQ-D0-17 (B) slice 3, review L4): role units the helper writes a preset drop-in for
/// beside the provider units, and starts only once it is rendered.
pub const META_ROLE_UNITS: &[&str] = &["nv-stx-tikv.service", "nv-stx-pd.service"];

/// The preset id of [`meta_role_default`]'s budgets.
pub const META_DEFAULT_PRESET: &str = "seam19-dev-start@1";

const GIB: u64 = 1 << 30;
const TIKV_MEMORY: u64 = 6 << 30;

/// The budget of a metadata member's unit when the admitted preset names none (OQ-D0-17 (B) slice 3, review L4):
/// §3.8's starting preset for the single fsp01 card. `nv-stx-tikv`: 4 cores (`CPUQuota=400%`), `MemoryMax` 6 GiB,
/// memlock 0; `nv-stx-pd`: 1 core, 1 GiB, memlock 0. §3.8 names CPU sets (2-5 and 6) that a node with other CPUs may not
/// have, so the quota stands in for them; it gives no `MemoryHigh`, `TasksMax` or `LimitNOFILE`, so `MemoryHigh` is
/// the cap itself, and `LimitNOFILE` is TiKV's own start-up demand rounded up (13,288 at `max-open-files` 4096,
/// `tests/benchmarks/m0/tikv-pd-METHOD.md` §3.1 item 8). `None` for any other unit.
#[must_use]
pub fn meta_role_default(unit: &str) -> Option<PresetDropIn> {
    // the quota in thousandths of a core
    let (quota_milli, memory, tasks, nofile) = match unit {
        "nv-stx-tikv.service" => (4000, TIKV_MEMORY, 4096, 16_384),
        "nv-stx-pd.service" => (1000, GIB, 1024, 8192),
        _ => return None,
    };
    Some(PresetDropIn {
        preset: META_DEFAULT_PRESET.to_owned(),
        allowed_cpus: None,
        cpu_weight: 100,
        cpu_quota_milli: Some(quota_milli),
        memory_high_bytes: memory,
        memory_max_bytes: memory,
        memlock_bytes: 0,
        tasks_max: tasks,
        nofile_max: nofile,
        io_weight: 100,
    })
}

/// The rendered limits of one unit (§3.5): exactly the keys a [`UnitBudget`] sets for systemd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetDropIn {
    /// The preset's `<name>@<revision>`.
    pub preset: String,
    /// `AllowedCPUs=`; absent renders no key.
    pub allowed_cpus: Option<CpuSet>,
    /// `CPUWeight=`, 1-10000.
    pub cpu_weight: u16,
    /// `CPUQuota=`, thousandths of one core; absent renders no key.
    pub cpu_quota_milli: Option<u32>,
    /// `MemoryHigh=`, bytes.
    pub memory_high_bytes: u64,
    /// `MemoryMax=`, bytes, at least 1.
    pub memory_max_bytes: u64,
    /// `LimitMEMLOCK=`, bytes.
    pub memlock_bytes: u64,
    /// `TasksMax=`, at least 1.
    pub tasks_max: u32,
    /// `LimitNOFILE=`, at least 1.
    pub nofile_max: u32,
    /// `IOWeight=`, 1-10000.
    pub io_weight: u16,
}

impl PresetDropIn {
    /// The drop-in of `unit`, a unit of `preset_id`'s budget.
    #[must_use]
    pub fn of(preset_id: &str, unit: &UnitBudget) -> Self {
        Self {
            preset: preset_id.to_owned(),
            allowed_cpus: unit.allowed_cpus.clone(),
            cpu_weight: unit.cpu_weight,
            cpu_quota_milli: unit.cpu_quota_milli,
            memory_high_bytes: unit.memory_high_bytes,
            memory_max_bytes: unit.memory_max_bytes,
            memlock_bytes: unit.memlock_bytes,
            tasks_max: unit.tasks_max,
            nofile_max: unit.nofile_max,
            io_weight: unit.io_weight,
        }
    }

    /// The rules a preset's unit budget obeys (`ResourcePreset::from_json`), checked again on a request's values.
    ///
    /// # Errors
    /// The rule broken; the text names no value.
    pub fn check(&self) -> Result<(), &'static str> {
        if !super::model::is_preset_id(&self.preset) {
            return Err("preset is not a <name>@<revision> preset id");
        }
        if !(1..=MAX_WEIGHT).contains(&self.cpu_weight)
            || !(1..=MAX_WEIGHT).contains(&self.io_weight)
        {
            return Err("cpu_weight and io_weight are 1-10000");
        }
        if self.memory_max_bytes == 0 {
            return Err("memory_max_bytes must be at least 1");
        }
        if self.memory_high_bytes > self.memory_max_bytes {
            return Err("memory_high_bytes exceeds memory_max_bytes");
        }
        if [
            self.memory_high_bytes,
            self.memory_max_bytes,
            self.memlock_bytes,
        ]
        .iter()
        .any(|b| *b > MAX_SAFE_INTEGER)
        {
            return Err("a byte value is above 2^53 - 1");
        }
        if self.tasks_max == 0 || self.nofile_max == 0 {
            return Err("tasks_max and nofile_max must be at least 1");
        }
        if self.cpu_quota_milli == Some(0) {
            return Err("cpu_quota_milli must be at least 1");
        }
        Ok(())
    }

    /// The file's exact text: the stamp line, `[Service]`, then one line per key the budget sets, in a fixed order.
    /// Byte values are rendered in bytes (no unit suffix, so nothing is rounded); `CPUQuota=` is a percentage with at
    /// most one decimal (1000 thousandths of a core are `100%`).
    #[must_use]
    pub fn render(&self) -> String {
        let mut s = format!("# nv-stx preset={}\n[Service]\n", self.preset);
        // writing to a String cannot fail
        if let Some(c) = &self.allowed_cpus {
            let _ = writeln!(s, "AllowedCPUs={}", cpu_list(c.cpus()));
        }
        let _ = writeln!(s, "CPUWeight={}", self.cpu_weight);
        if let Some(q) = self.cpu_quota_milli {
            let (whole, tenth) = (q / 10, q % 10);
            if tenth == 0 {
                let _ = writeln!(s, "CPUQuota={whole}%");
            } else {
                let _ = writeln!(s, "CPUQuota={whole}.{tenth}%");
            }
        }
        let _ = writeln!(s, "MemoryHigh={}", self.memory_high_bytes);
        let _ = writeln!(s, "MemoryMax={}", self.memory_max_bytes);
        let _ = writeln!(s, "LimitMEMLOCK={}", self.memlock_bytes);
        let _ = writeln!(s, "TasksMax={}", self.tasks_max);
        let _ = writeln!(s, "LimitNOFILE={}", self.nofile_max);
        let _ = writeln!(s, "IOWeight={}", self.io_weight);
        s
    }
}

impl ResourcePreset {
    /// The drop-in of every `.service` unit the budget names, keyed by unit, in name order; empty for an unbudgeted
    /// preset. A slice budget is not a service and gets none here.
    #[must_use]
    pub fn dropins(&self) -> std::collections::BTreeMap<String, PresetDropIn> {
        self.budget
            .iter()
            .flat_map(super::model::Budget::units)
            .filter(|u| u.unit.ends_with(".service"))
            .map(|u| (u.unit.clone(), PresetDropIn::of(&self.id, u)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )] // test module; SEAM-01 §3.11
    use super::*;

    /// The shipped development preset, read from `packaging/` (the file the agent loads on fsp01).
    fn shipped(name: &str) -> ResourcePreset {
        let p = format!(
            "{}/../../packaging/core/share/presets/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("harness: {p} is not readable (NO DATA): {e}"));
        ResourcePreset::from_json(&text).unwrap()
    }

    /// CT-DEP-26 (drop-in rendering, unit half): the shipped `dev-combined-bf3-b3220@2` preset renders, for each of
    /// its services, exactly these files. The oracle is the text below, written from the preset's JSON by hand.
    #[test]
    fn ct_dep_26_the_shipped_dev_combined_preset_renders_these_drop_ins() {
        let d = shipped("dev-combined-bf3-b3220@2").dropins();
        let names: Vec<&str> = d.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "nv-stx-agent.service",
                "nv-stx-lb.service",
                "nv-stx-pd.service",
                "nv-stx-provider@cp-020.service",
                "nv-stx-provider@cp-023.service",
                "nv-stx-storage.service",
                "nv-stx-tikv.service",
            ],
            "the slice budget nvstx-dev.slice is not a service"
        );
        assert_eq!(
            d["nv-stx-storage.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@2\n[Service]\nAllowedCPUs=5-6\nCPUWeight=100\nCPUQuota=150%\n\
             MemoryHigh=3221225472\nMemoryMax=4294967296\nLimitMEMLOCK=335544320\nTasksMax=512\nLimitNOFILE=65536\n\
             IOWeight=100\n"
        );
        assert_eq!(
            d["nv-stx-provider@cp-023.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@2\n[Service]\nCPUWeight=10\nMemoryHigh=469762048\n\
             MemoryMax=536870912\nLimitMEMLOCK=0\nTasksMax=128\nLimitNOFILE=4096\nIOWeight=50\n",
            "no AllowedCPUs= and no CPUQuota= when the budget sets neither"
        );
        assert_eq!(
            d["nv-stx-provider@cp-020.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@2\n[Service]\nAllowedCPUs=7\nCPUWeight=100\nCPUQuota=50%\n\
             MemoryHigh=234881024\nMemoryMax=268435456\nLimitMEMLOCK=0\nTasksMax=128\nLimitNOFILE=4096\n\
             IOWeight=100\n"
        );
        // every rendered drop-in passes the request's check
        for (unit, x) in &d {
            assert_eq!(x.check(), Ok(()), "{unit}");
        }
    }

    /// S5.6-3a-R1 (XO ruling): `dev-combined-bf3-b3220@3` renders `@2`'s drop-ins but for its own name and storage's
    /// `LimitNOFILE`, raised from 65,536 to 69,632 (storage's derived fd budget, 66,688, with a margin). The oracle is
    /// the `@2` rendering above, by hand.
    #[test]
    fn ct_dep_26_the_dev_combined_at3_preset_raises_only_the_storage_fd_cap() {
        let (at2, at3) = (
            shipped("dev-combined-bf3-b3220@2").dropins(),
            shipped("dev-combined-bf3-b3220@3").dropins(),
        );
        assert_eq!(
            at3.keys().collect::<Vec<_>>(),
            at2.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            at3["nv-stx-storage.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@3\n[Service]\nAllowedCPUs=5-6\nCPUWeight=100\nCPUQuota=150%\n\
             MemoryHigh=3221225472\nMemoryMax=4294967296\nLimitMEMLOCK=335544320\nTasksMax=512\nLimitNOFILE=69632\n\
             IOWeight=100\n"
        );
        for (unit, x) in &at3 {
            assert_eq!(x.check(), Ok(()), "{unit}");
            if unit != "nv-stx-storage.service" {
                assert_eq!(
                    x.render(),
                    at2[unit].render().replace(
                        "preset=dev-combined-bf3-b3220@2",
                        "preset=dev-combined-bf3-b3220@3"
                    ),
                    "{unit}"
                );
            }
        }
    }

    /// S4.27 PR-1: `dev-combined-bf3-b3220@4` renders `@3`'s drop-ins unchanged but for its own name, plus two:
    /// `nv-stx-kms.service` with `LimitMEMLOCK=67108864` (SEAM-19 §3.8's 64 MiB development KMS row) and
    /// `nv-stx-provider@cp-006.service`. The oracle is the `@3` rendering above and the expected text, by hand.
    #[test]
    fn s427_the_dev_combined_at4_kms_dropin_renders_limitmemlock_64_mib() {
        let (at3, at4) = (
            shipped("dev-combined-bf3-b3220@3").dropins(),
            shipped("dev-combined-bf3-b3220@4").dropins(),
        );
        let mut want: Vec<&str> = at3.keys().map(String::as_str).collect();
        want.extend(["nv-stx-kms.service", "nv-stx-provider@cp-006.service"]);
        want.sort_unstable();
        assert_eq!(at4.keys().map(String::as_str).collect::<Vec<_>>(), want);
        // SEAM-19 INV-DEP-27: the KMS's locked key memory is the preset's, rendered into its drop-in
        assert_eq!(
            at4["nv-stx-kms.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@4\n[Service]\nAllowedCPUs=7\nCPUWeight=100\n\
             MemoryHigh=536870912\nMemoryMax=536870912\nLimitMEMLOCK=67108864\nTasksMax=128\nLimitNOFILE=4096\n\
             IOWeight=100\n"
        );
        assert!(
            at4["nv-stx-kms.service"]
                .render()
                .contains("\nLimitMEMLOCK=67108864\n")
        );
        assert_eq!(
            at4["nv-stx-provider@cp-006.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@4\n[Service]\nCPUWeight=10\nMemoryHigh=234881024\n\
             MemoryMax=268435456\nLimitMEMLOCK=0\nTasksMax=128\nLimitNOFILE=4096\nIOWeight=50\n"
        );
        for (unit, x) in &at4 {
            assert_eq!(x.check(), Ok(()), "{unit}");
            if let Some(old) = at3.get(unit) {
                assert_eq!(
                    x.render(),
                    old.render().replace(
                        "preset=dev-combined-bf3-b3220@3",
                        "preset=dev-combined-bf3-b3220@4"
                    ),
                    "{unit}"
                );
            }
        }
    }

    /// XO ruling (23 November 2026): `dev-combined-bf3-b3220@5` renders `@4`'s drop-ins unchanged but for its own name
    /// and nv-stx-lb's `LimitMEMLOCK`, 192 MiB (`201326592`, was 196 MiB), so lb + storage lock at most the SEAM-09 §8
    /// 512 MiB hard cap. The oracle is the `@4` rendering and the expected text, by hand.
    #[test]
    fn the_dev_combined_at5_lb_dropin_renders_limitmemlock_192_mib() {
        let (at4, at5) = (
            shipped("dev-combined-bf3-b3220@4").dropins(),
            shipped("dev-combined-bf3-b3220@5").dropins(),
        );
        assert_eq!(
            at5.keys().collect::<Vec<_>>(),
            at4.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            at5["nv-stx-lb.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@5\n[Service]\nAllowedCPUs=6-7\nCPUWeight=100\nCPUQuota=100%\n\
             MemoryHigh=1610612736\nMemoryMax=2147483648\nLimitMEMLOCK=201326592\nTasksMax=512\nLimitNOFILE=65536\n\
             IOWeight=100\n"
        );
        assert_eq!(
            at5["nv-stx-storage.service"].render(),
            "# nv-stx preset=dev-combined-bf3-b3220@5\n[Service]\nAllowedCPUs=5-6\nCPUWeight=100\nCPUQuota=150%\n\
             MemoryHigh=3221225472\nMemoryMax=4294967296\nLimitMEMLOCK=335544320\nTasksMax=512\nLimitNOFILE=69632\n\
             IOWeight=100\n"
        );
        for (unit, x) in &at5 {
            assert_eq!(x.check(), Ok(()), "{unit}");
            if unit != "nv-stx-lb.service" {
                assert_eq!(
                    x.render(),
                    at4[unit].render().replace(
                        "preset=dev-combined-bf3-b3220@4",
                        "preset=dev-combined-bf3-b3220@5"
                    ),
                    "{unit}"
                );
            }
        }
    }

    /// The shipped `empty-core` presets carry no budget, so they render no drop-in at all.
    #[test]
    fn an_unbudgeted_preset_renders_nothing() {
        for name in ["empty-core@1", "empty-core@2"] {
            assert!(shipped(name).dropins().is_empty(), "{name}");
        }
    }

    fn sample() -> PresetDropIn {
        PresetDropIn {
            preset: "p@1".into(),
            allowed_cpus: Some(CpuSet::try_from("2-3,6".to_owned()).unwrap()),
            cpu_weight: 1,
            cpu_quota_milli: Some(1),
            memory_high_bytes: 1,
            memory_max_bytes: 1,
            memlock_bytes: 0,
            tasks_max: 1,
            nofile_max: 1,
            io_weight: 10_000,
        }
    }

    /// Deterministic text; a fractional quota keeps its tenth; the CPU list is the canonical `a-b,c` form.
    #[test]
    fn the_text_is_fixed_and_a_quota_keeps_its_tenth() {
        let x = sample();
        let want = "# nv-stx preset=p@1\n[Service]\nAllowedCPUs=2-3,6\nCPUWeight=1\nCPUQuota=0.1%\nMemoryHigh=1\n\
                    MemoryMax=1\nLimitMEMLOCK=0\nTasksMax=1\nLimitNOFILE=1\nIOWeight=10000\n";
        assert_eq!(x.render(), want);
        assert_eq!(x.render(), x.clone().render());
        for (q, line) in [
            (1234, "CPUQuota=123.4%"),
            (1000, "CPUQuota=100%"),
            (10, "CPUQuota=1%"),
            (2005, "CPUQuota=200.5%"),
        ] {
            let y = PresetDropIn {
                cpu_quota_milli: Some(q),
                ..sample()
            };
            assert!(y.render().contains(&format!("\n{line}\n")), "{q}");
        }
    }

    /// DENY: each rule a preset's unit obeys refuses a request's values; ALLOW: the sample passes.
    #[test]
    fn check_refuses_what_a_preset_refuses() {
        assert_eq!(sample().check(), Ok(()));
        let bad: [fn(&mut PresetDropIn); 11] = [
            |x| x.preset = "p".into(),
            |x| x.preset = "P@1".into(),
            |x| x.preset = "p@0".into(),
            |x| x.cpu_weight = 0,
            |x| x.io_weight = 10_001,
            |x| x.memory_max_bytes = 0,
            |x| x.memory_high_bytes = 2,
            |x| x.tasks_max = 0,
            |x| x.nofile_max = 0,
            |x| x.cpu_quota_milli = Some(0),
            |x| {
                x.memory_max_bytes = MAX_SAFE_INTEGER + 1;
                x.memory_high_bytes = 1;
            },
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut x = sample();
            f(&mut x);
            assert!(x.check().is_err(), "case {i} passed");
        }
    }
}
