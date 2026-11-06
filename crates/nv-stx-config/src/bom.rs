//! The platform BOM preflight (SEAM-19 §3.27, CT-DEP-43): the agent compares the node's observed facts with the BOM
//! bound to the selected preset, before any role starts.
//!
//! [`BomExpectation::from_json`] reads the preflight dimensions of a `nv-stx.platform-bom.v1` record (card, mode,
//! firmware, BSP, DOCA, kernel, glibc, systemd, cgroup mode). [`preflight`] compares them with [`NodeFacts`] and
//! reports every mismatch, never only the first. A mismatch is the §6 `DEP_PLATFORM_UNSUPPORTED` case: the agent
//! exits 69, starts no role and leaves platform services untouched. The BOM's `limits` are never read here: they are
//! information only and never a start condition (INV-DEP-54, CT-DEP-64). Pure: no file, probe or clock.

use std::fmt;

use serde_json::Value;

/// The BOM record's schema tag.
pub const SCHEMA: &str = "nv-stx.platform-bom.v1";

/// A preflight dimension, in the §3.27 rule's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dimension {
    /// Card part number.
    CardPart,
    /// Card PSID.
    CardPsid,
    /// Card generation (`bf3`, `bf4`).
    CardGeneration,
    /// Card operating/execution mode (`dpu`, ...).
    Mode,
    /// NIC/DPU firmware.
    Firmware,
    /// BSP release.
    Bsp,
    /// DOCA release, or none.
    Doca,
    /// Kernel release.
    Kernel,
    /// glibc version.
    Glibc,
    /// systemd version.
    Systemd,
    /// cgroup mode (OD-DEP-23).
    CgroupMode,
    /// Generic host class (`generic-x86_64-nvme`, `generic-aarch64-nvme`); none on a card.
    HostClass,
    /// EC2 instance type (`c7i.16xlarge`), or none.
    InstanceType,
    /// CPU model name, or none.
    CpuModel,
}

impl Dimension {
    /// The BOM record path of this dimension.
    pub const fn bom_path(self) -> &'static str {
        match self {
            Self::CardPart => "card.part_number",
            Self::CardPsid => "card.psid",
            Self::CardGeneration => "card.generation",
            Self::Mode => "card.execution_mode",
            Self::Firmware => "firmware",
            Self::Bsp => "os.bsp",
            Self::Doca => "doca.release",
            Self::Kernel => "os.kernel",
            Self::Glibc => "os.glibc",
            Self::Systemd => "os.systemd",
            Self::CgroupMode => "os.cgroup_mode",
            Self::HostClass => "host.host_class",
            Self::InstanceType => "host.instance_type",
            Self::CpuModel => "host.cpu_model",
        }
    }
}

/// The values of every dimension: what a BOM expects, or what the node reports.
///
/// The preflight compares these, not `nv_stx_package::PlatformFacts`: that is the §3.15 step-5 artifact-verification
/// input and stays free of preflight-only fields (nv-stx's SEAM-19 ruling, 3 November 2026).
///
/// **Obligation on the agent wiring** (same ruling): the agent builds `NodeFacts` and `PlatformFacts` from ONE probe
/// snapshot with ONE constructor, so the fields they share (card, kernel, glibc, BSP, DOCA) always take the same
/// value. A test must pin that equality. Two independent probes could let the preflight pass on one value while
/// artifact verification checks another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeFacts {
    /// Card part number.
    pub part_number: String,
    /// Card PSID.
    pub psid: String,
    /// Card generation.
    pub generation: String,
    /// Card operating/execution mode.
    pub execution_mode: String,
    /// NIC/DPU firmware version.
    pub firmware: String,
    /// BSP release.
    pub bsp: String,
    /// DOCA release; `None` when no DOCA is installed.
    pub doca: Option<String>,
    /// Kernel release.
    pub kernel: String,
    /// glibc version.
    pub glibc: String,
    /// systemd version.
    pub systemd: String,
    /// cgroup mode.
    pub cgroup_mode: String,
    /// The generic host class; `None` on a card.
    pub host_class: Option<String>,
    /// The EC2 instance type; `None` on a card and on a host that is not an EC2 instance.
    pub instance_type: Option<String>,
    /// The CPU model name; `None` on a card and where the CPU reports none.
    pub cpu_model: Option<String>,
}

impl NodeFacts {
    /// The value of `d`, `None` meaning "this node has none". The card dimensions and BSP are empty on a generic
    /// host (no card, no BSP; `PlatformFacts.card` is empty there too, SEAM-19 §3.28.2) and read as `None`, so a
    /// card BOM never matches a generic host and a host BOM never matches a card.
    fn get(&self, d: Dimension) -> Option<&str> {
        fn card(s: &str) -> Option<&str> {
            (!s.is_empty()).then_some(s)
        }
        match d {
            Dimension::CardPart => card(&self.part_number),
            Dimension::CardPsid => card(&self.psid),
            Dimension::CardGeneration => card(&self.generation),
            Dimension::Mode => card(&self.execution_mode),
            Dimension::Firmware => card(&self.firmware),
            Dimension::Bsp => card(&self.bsp),
            Dimension::Doca => self.doca.as_deref(),
            Dimension::Kernel => Some(&self.kernel),
            Dimension::Glibc => Some(&self.glibc),
            Dimension::Systemd => Some(&self.systemd),
            Dimension::CgroupMode => Some(&self.cgroup_mode),
            Dimension::HostClass => self.host_class.as_deref(),
            Dimension::InstanceType => self.instance_type.as_deref(),
            Dimension::CpuModel => self.cpu_model.as_deref(),
        }
    }
}

/// What a BOM requires of the node (the same dimensions as [`NodeFacts`]), and the card slug it binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BomExpectation {
    /// The compared dimensions.
    pub facts: NodeFacts,
    /// The manifest card slug (`target.cards`, e.g. `bf3-b3220`) this BOM binds to the card's part number, PSID and
    /// generation. It is not compared: the probes never yield a slug. After the preflight passes, the agent takes
    /// `PlatformFacts.card` from here (nv-stx's SEAM-19 ruling, 3 November 2026), never from a probe. Empty for a
    /// `generic-host` BOM (OD-DEP-32 (a)), whose node has no card.
    pub card_slug: String,
}

/// The BOM record path of the card slug.
pub const CARD_SLUG_PATH: &str = "card.slug";

/// Every dimension, in the §3.27 order.
pub const DIMENSIONS: [Dimension; 11] = [
    Dimension::CardPart,
    Dimension::CardPsid,
    Dimension::CardGeneration,
    Dimension::Mode,
    Dimension::Firmware,
    Dimension::Bsp,
    Dimension::Doca,
    Dimension::Kernel,
    Dimension::Glibc,
    Dimension::Systemd,
    Dimension::CgroupMode,
];

/// The host dimensions of a `generic-host` BOM (OD-DEP-32 (a)), compared after [`DIMENSIONS`]. A card BOM requires
/// "none" in each, a host BOM requires "none" in each card dimension, BSP, firmware and DOCA.
pub const HOST_DIMENSIONS: [Dimension; 3] = [
    Dimension::HostClass,
    Dimension::InstanceType,
    Dimension::CpuModel,
];

/// The BOM record member that holds a generic host's facts (OD-DEP-32 (a)), in place of `card`.
pub const HOST: &str = "host";

/// Why a BOM record could not be read for preflight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BomError {
    /// Not JSON.
    Syntax,
    /// `schema` is absent or names another schema.
    UnsupportedSchema {
        /// The value found, if it was a string.
        found: Option<String>,
    },
    /// A required dimension is absent.
    Missing {
        /// Its record path.
        path: &'static str,
    },
    /// A dimension is not a non-empty string.
    Invalid {
        /// Its record path.
        path: &'static str,
    },
}

impl fmt::Display for BomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax => f.write_str("the platform BOM is not JSON"),
            Self::UnsupportedSchema { found: Some(s) } => {
                write!(f, "platform BOM schema {s:?} is not {SCHEMA:?}")
            }
            Self::UnsupportedSchema { found: None } => {
                write!(f, "platform BOM must name schema = {SCHEMA:?}")
            }
            Self::Missing { path } => write!(f, "platform BOM: `{path}` is missing"),
            Self::Invalid { path } => {
                write!(f, "platform BOM: `{path}` must be a non-empty string")
            }
        }
    }
}

impl std::error::Error for BomError {}

impl BomExpectation {
    /// Reads the preflight dimensions and the card slug of a `nv-stx.platform-bom.v1` record. Only these fields are
    /// judged here (the full record is the BOM schema's); `doca` may be `null` or absent (no DOCA); `card.slug` is
    /// required; `limits` is never read.
    ///
    /// # Errors
    /// [`BomError`]: not JSON, another schema, or a dimension or `card.slug` missing or not a non-empty string.
    pub fn from_json(text: &str) -> Result<Self, BomError> {
        let v: Value = serde_json::from_str(text).map_err(|_| BomError::Syntax)?;
        Self::from_value(&v)
    }

    /// [`Self::from_json`] over an already parsed record (the bound path, [`load_bound`], parses strictly first).
    fn from_value(v: &Value) -> Result<Self, BomError> {
        match v.get("schema") {
            Some(Value::String(s)) if s == SCHEMA => {}
            Some(Value::String(s)) => {
                return Err(BomError::UnsupportedSchema {
                    found: Some(s.clone()),
                });
            }
            _ => return Err(BomError::UnsupportedSchema { found: None }),
        }
        let at = |path: &'static str| -> Option<&Value> {
            path.split('.').try_fold(v, |cur, seg| cur.get(seg))
        };
        let req = |d: Dimension| -> Result<String, BomError> {
            let path = d.bom_path();
            match at(path) {
                None | Some(Value::Null) => Err(BomError::Missing { path }),
                Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
                Some(_) => Err(BomError::Invalid { path }),
            }
        };
        // SEAM-19 OD-DEP-32: default (a), a `host` object in place of `card`, so both profiles share one record shape
        // and one preflight; a record with both, or a non-object `host`, is malformed
        match v.get(HOST) {
            None => {}
            Some(Value::Object(_)) => return Self::host_from_value(v, &req),
            Some(_) => return Err(BomError::Invalid { path: HOST }),
        }
        // DOCA is optional, but only explicitly: `doca` absent, `doca: null` or `doca.release: null` means no DOCA. A
        // `doca` object without a `release` key (`{}`, a misspelt key) is a malformed BOM, never read as "no DOCA"
        // (a missing value is not a none; nv-stx's review of #527)
        let doca = match v.get("doca") {
            None | Some(Value::Null) => None,
            Some(Value::Object(o)) => match o.get("release") {
                None => {
                    return Err(BomError::Missing {
                        path: Dimension::Doca.bom_path(),
                    });
                }
                Some(Value::Null) => None,
                Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
                Some(_) => {
                    return Err(BomError::Invalid {
                        path: Dimension::Doca.bom_path(),
                    });
                }
            },
            Some(_) => return Err(BomError::Invalid { path: "doca" }),
        };
        let facts = NodeFacts {
            part_number: req(Dimension::CardPart)?,
            psid: req(Dimension::CardPsid)?,
            generation: req(Dimension::CardGeneration)?,
            execution_mode: req(Dimension::Mode)?,
            firmware: req(Dimension::Firmware)?,
            bsp: req(Dimension::Bsp)?,
            doca,
            kernel: req(Dimension::Kernel)?,
            glibc: req(Dimension::Glibc)?,
            systemd: req(Dimension::Systemd)?,
            cgroup_mode: req(Dimension::CgroupMode)?,
            host_class: None,
            instance_type: None,
            cpu_model: None,
        };
        // the card slug binding is required (nv-stx's SEAM-19 ruling): absent or null is Missing, never "no slug"
        let card_slug = match at(CARD_SLUG_PATH) {
            None | Some(Value::Null) => {
                return Err(BomError::Missing {
                    path: CARD_SLUG_PATH,
                });
            }
            Some(Value::String(s)) if !s.is_empty() => s.clone(),
            Some(_) => {
                return Err(BomError::Invalid {
                    path: CARD_SLUG_PATH,
                });
            }
        };
        Ok(Self { facts, card_slug })
    }

    /// A `generic-host` BOM (OD-DEP-32 (a)): `host.host_class` required; `host.instance_type` and `host.cpu_model`
    /// present as a non-empty string or `null` ("none", explicitly: an absent key is Missing, never none); the OS
    /// dimensions as for a card; no `card`, `firmware`, `os.bsp` or DOCA release (a generic host has none, SEAM-19
    /// §3.28.1). The card slug is empty, as `PlatformFacts.card` is on a generic host (§3.28.2).
    fn host_from_value(
        v: &Value,
        req: &dyn Fn(Dimension) -> Result<String, BomError>,
    ) -> Result<Self, BomError> {
        let at = |path: &'static str| -> Option<&Value> {
            path.split('.').try_fold(v, |cur, seg| cur.get(seg))
        };
        // what a generic host never has: present and non-null is a malformed host BOM
        for path in ["card", "firmware", "os.bsp", "doca.release"] {
            if !matches!(at(path), None | Some(Value::Null)) {
                return Err(BomError::Invalid { path });
            }
        }
        if !matches!(
            v.get("doca"),
            None | Some(Value::Null) | Some(Value::Object(_))
        ) {
            return Err(BomError::Invalid { path: "doca" });
        }
        let opt = |d: Dimension| -> Result<Option<String>, BomError> {
            let path = d.bom_path();
            match at(path) {
                None => Err(BomError::Missing { path }),
                Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
                Some(_) => Err(BomError::Invalid { path }),
            }
        };
        let facts = NodeFacts {
            part_number: String::new(),
            psid: String::new(),
            generation: String::new(),
            execution_mode: String::new(),
            firmware: String::new(),
            bsp: String::new(),
            doca: None,
            kernel: req(Dimension::Kernel)?,
            glibc: req(Dimension::Glibc)?,
            systemd: req(Dimension::Systemd)?,
            cgroup_mode: req(Dimension::CgroupMode)?,
            host_class: Some(req(Dimension::HostClass)?),
            instance_type: opt(Dimension::InstanceType)?,
            cpu_model: opt(Dimension::CpuModel)?,
        };
        Ok(Self {
            facts,
            card_slug: String::new(),
        })
    }
}

/// The BOM record member that holds its own digest (§3.27).
pub const BOM_DIGEST: &str = "bom_digest";

/// The largest integer magnitude RFC 8785 writes exactly (ECMAScript numbers); `bom-digest.py` refuses beyond it.
const MAX_JCS_INTEGER: u64 = 1 << 53;

/// Why a BOM could not be accepted as the one a preset binds (SEAM-19 §3.27, 0.29). Every variant is exit 78.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundBomError {
    /// Not JSON, or a duplicate key (refused, never "last one wins").
    Syntax(String),
    /// Not an object, or a value outside the canonical subset (a float, an integer beyond 2^53, a string outside
    /// printable ASCII): refused, never normalised.
    NotCanonicalSubset(String),
    /// The record has no `bom_digest` of 64 lowercase hex digits.
    NoRecordedDigest,
    /// The recomputed digest is not the record's own `bom_digest`.
    DigestMismatch {
        /// Over the canonical JSON without `bom_digest`.
        recomputed: String,
        /// The record's value.
        recorded: String,
    },
    /// The record's digest is not the one the preset names.
    ReferenceMismatch {
        /// The preset's `bom`.
        reference: String,
        /// The record's (recomputed and recorded, equal) digest.
        digest: String,
    },
    /// The record is not a readable `nv-stx.platform-bom.v1` for preflight.
    Record(BomError),
}

impl fmt::Display for BoundBomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(m) => write!(f, "the platform BOM is not strict JSON: {m}"),
            Self::NotCanonicalSubset(m) => {
                write!(
                    f,
                    "the platform BOM is outside the canonical JSON subset: {m}"
                )
            }
            Self::NoRecordedDigest => {
                write!(
                    f,
                    "the platform BOM has no `{BOM_DIGEST}` of 64 lowercase hex digits"
                )
            }
            Self::DigestMismatch {
                recomputed,
                recorded,
            } => write!(
                f,
                "the platform BOM's `{BOM_DIGEST}` {recorded} is not its digest {recomputed}"
            ),
            Self::ReferenceMismatch { reference, digest } => write!(
                f,
                "the platform BOM's digest {digest} is not the preset's reference {reference}"
            ),
            Self::Record(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for BoundBomError {}

/// Every integer of `v` within ±2^53 (the canonical form's exact range).
fn integers_in_jcs_range(v: &Value) -> bool {
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().map(i64::unsigned_abs))
            .is_none_or(|m| m <= MAX_JCS_INTEGER),
        Value::Array(a) => a.iter().all(integers_in_jcs_range),
        Value::Object(o) => o.values().all(integers_in_jcs_range),
        Value::Null | Value::Bool(_) | Value::String(_) => true,
    }
}

/// The `bom_digest` of a platform BOM record (SEAM-19 §3.27): SHA-256, lowercase hex, over the RFC 8785 canonical
/// JSON of the record without its `bom_digest` member. Never the SHA-256 of the file's bytes. The record must be an
/// object inside the canonical subset (integers within ±2^53, printable-ASCII strings, no floats); anything else is
/// refused, never normalised. The independent oracle is `tests/benchmarks/m0/bom/bom-digest.py`.
///
/// # Errors
/// [`BoundBomError::NotCanonicalSubset`].
pub fn digest_of(record: &Value) -> Result<String, BoundBomError> {
    let Value::Object(map) = record else {
        return Err(BoundBomError::NotCanonicalSubset(
            "the record is not an object".into(),
        ));
    };
    if !integers_in_jcs_range(record) {
        return Err(BoundBomError::NotCanonicalSubset(
            "an integer beyond 2^53".into(),
        ));
    }
    crate::effective::digest_without(map, BOM_DIGEST)
        .map_err(|e| BoundBomError::NotCanonicalSubset(e.to_string()))
}

/// Reads the BOM a preset binds by `reference` (its `bom`, 64 lowercase hex): strict JSON, then the digest
/// recomputed over the record ([`digest_of`]) must equal the record's own `bom_digest` and `reference`; only then are
/// the preflight dimensions read. The caller found the file as `bom/<reference>.json`, so the file-name stem is the
/// fourth equal value by construction (SEAM-19 §3.27, 0.29).
///
/// # Errors
/// [`BoundBomError`] for every gap.
pub fn load_bound(text: &str, reference: &str) -> Result<BomExpectation, BoundBomError> {
    let v = crate::strict_json::parse(text).map_err(|e| BoundBomError::Syntax(e.to_string()))?;
    let recomputed = digest_of(&v)?;
    let recorded = match v.get(BOM_DIGEST) {
        Some(Value::String(s)) if is_lower_hex_64(s) => s.clone(),
        _ => return Err(BoundBomError::NoRecordedDigest),
    };
    if recomputed != recorded {
        return Err(BoundBomError::DigestMismatch {
            recomputed,
            recorded,
        });
    }
    if recomputed != reference {
        return Err(BoundBomError::ReferenceMismatch {
            reference: reference.to_owned(),
            digest: recomputed,
        });
    }
    BomExpectation::from_value(&v).map_err(BoundBomError::Record)
}

/// 64 lowercase hex digits.
pub(crate) fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One dimension the node does not match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The dimension.
    pub dimension: Dimension,
    /// What the BOM requires (`None`: no DOCA).
    pub expected: Option<String>,
    /// What the node reports (`None`: no DOCA).
    pub found: Option<String>,
}

/// The node is not the platform the BOM qualifies (§6 `DEP_PLATFORM_UNSUPPORTED`: exit 69, no role starts). Every
/// mismatching dimension is listed, in the §3.27 order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformUnsupported {
    /// The mismatches (never empty).
    pub mismatches: Vec<Mismatch>,
}

impl fmt::Display for PlatformUnsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("platform not in the qualified BOM:")?;
        for m in &self.mismatches {
            write!(
                f,
                " {} expected {} found {};",
                m.dimension.bom_path(),
                m.expected.as_deref().unwrap_or("none"),
                m.found.as_deref().unwrap_or("none")
            )?;
        }
        Ok(())
    }
}

impl PlatformUnsupported {
    /// The registered SEAM-20 code: `DEP_PLATFORM_UNSUPPORTED` (DEP 25, `unsupported_feature`, retry `no`).
    pub const fn code(&self) -> nv_stx_errors::ErrorCode {
        // SEAM-20 INV-ERR-02: the registered code, from the generated registry (SEAM-19 §3.27, §6)
        nv_stx_errors::dep::DEP_PLATFORM_UNSUPPORTED
    }
}

impl std::error::Error for PlatformUnsupported {}

/// Compares the node's facts with the BOM: exact equality on every dimension.
///
/// # Errors
/// [`PlatformUnsupported`] listing every mismatching dimension.
pub fn preflight(bom: &BomExpectation, node: &NodeFacts) -> Result<(), PlatformUnsupported> {
    let mismatches: Vec<Mismatch> = DIMENSIONS
        .iter()
        .chain(HOST_DIMENSIONS.iter())
        .filter_map(|&d| {
            let (want, got) = (bom.facts.get(d), node.get(d));
            (want != got).then(|| Mismatch {
                dimension: d,
                expected: want.map(str::to_owned),
                found: got.map(str::to_owned),
            })
        })
        .collect();
    if mismatches.is_empty() {
        Ok(())
    } else {
        Err(PlatformUnsupported { mismatches })
    }
}
