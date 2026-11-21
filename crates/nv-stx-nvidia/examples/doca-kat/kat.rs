//! The known-answer core of `doca-kat` (WP-M0-09 task 2, MASTER_PLAN S0.9; SEAM-10 §9 M0): test tooling, not product
//! code. Shared by `main.rs` and, through `#[path]`, by `tests/live_doca_kat.rs` (the null-backend positive control),
//! so the card run and its off-card control execute the same source.
//!
//! - EC: every `cauchy-*` case of `schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt` (CP-012's independent
//!   reference). The shim's matrix id 1 (`EC_MATRIX_CAUCHY_GF256`) is the same construction, P[i][j] = 1 / ((k + i)
//!   XOR j) over GF(2^8)/0x11D (`native/nvidia-shim/src/codec_ec.cpp`), and each case's coefficient rows are checked
//!   against it before the case is used; any other case (`non-mds-*`, the QR annex) is listed as skipped, never run.
//!   Encode must reproduce `parity` byte for byte; recover rebuilds the first min(k, m) data fragments from the
//!   others plus parity.
//! - LZ4: every `vector` of `schemas/records/fixtures/ext/cp-010/lz4-records.v1.txt` (block, frame-plain,
//!   frame-checked; liblz4 1.10.0 `reference` and CP-010 `software`), plus one negative: each frame vector with its
//!   end mark cut short. One `Codec::Lz4` task each; the outcome is recorded per vector (SEAM-10 OD-FFI-15: which forms
//!   the DOCA decompression path accepts is the question, so a refusal is a fact, not a failure).
//! - DEFLATE: every `vector` of `deflate-vectors.v1.txt` beside this file (raw RFC 1951 from Python zlib at levels
//!   0, 1, 6 and 9 over the CP-010 plaintexts; `tools/fixture-ref/deflate_kat_ref.py`), plus one negative each: the
//!   stream cut 2 bytes short, which must never decode to the plaintext. One `Codec::Deflate` task each.
//!
//! SEAM-26 / WP-M0-09 task 2 (F44): an engine is opened only on a device a recorded delegation names
//! ([`Delegation::admits`]); the gate runs before the shim is loaded.
#![allow(
    dead_code,
    reason = "compiled into two units (the example and its live test), each using a different subset"
)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use nv_stx_nvidia::{
    Access, Codec, Completion, Device, EC_MATRIX_CAUCHY_GF256, Engine, EngineConfig, EngineKind,
    NativeContext, NativeError, Op, OwnedBuffer, OwnerTag, Region, RegistrableMemory, Support,
};
use serde::Deserialize;

/// The owner tag of every KAT region and op (one tenant: the probe).
pub(crate) const OWNER: OwnerTag = OwnerTag(0x6b61_7400);

/// The probe's delegation (`--delegation FILE`): the one function WP-M0-04 delegated to the probe, with the
/// registry record and the operator's approval. The off-card control uses the null backend's `nvstx_null0`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Delegation {
    pub(crate) schema: String,
    pub(crate) device: String,
    pub(crate) resource: String,
    pub(crate) record: String,
    pub(crate) approved_by: String,
}

pub(crate) const DELEGATION_SCHEMA: &str = "nv-stx.m0.probe-delegation.v0";

impl Delegation {
    /// SEAM-26 INV-NVP-02 (F44): engine open, registration and task submission only on the delegated function.
    /// Refuses a wrong schema, another device, an empty record or approval, and a resource that is not a function
    /// selector: a subfunction (the NVMe-oF SF, registry R3) is never a probe target (WP-M0-04 design note, R3 row).
    /// Runs before the shim is loaded; `binds` completes the check once discovery has run.
    pub(crate) fn admits(&self, device: &str) -> Result<(), String> {
        if self.schema != DELEGATION_SCHEMA {
            return Err(format!(
                "delegation schema {:?} is not {DELEGATION_SCHEMA}",
                self.schema
            ));
        }
        if self.device != device {
            return Err(format!(
                "delegation names {:?}, not {device:?}: no engine is opened",
                self.device
            ));
        }
        if self.record.trim().is_empty() || self.approved_by.trim().is_empty() {
            return Err("delegation without a registry record or an approval".to_owned());
        }
        if self.bdf().is_empty() {
            return Err(format!(
                "delegated resource {:?} is not a fn/<bdf> selector",
                self.resource
            ));
        }
        Ok(())
    }

    /// The BDF of the delegated `fn/<bdf>` resource; empty for any other selector.
    fn bdf(&self) -> &str {
        self.resource.strip_prefix("fn/").unwrap_or_default()
    }

    /// SEAM-26 INV-NVP-02 (F44): the device discovery found under `--device` is the delegated function: its PCI address
    /// equals the record's BDF (ASCII case-insensitive). A device that reports no address is refused, except a
    /// SIMULATED one (the null backend, whose engines the runtime reports `Simulated`; a DOCA device never does).
    /// The DOCA address alone cannot tell a subfunction from its parent PF (an SF has no PCI function of its own), so
    /// the device's sysfs function must equal the BDF too: an SF resolves to `mlx5_core.sf.N` and is refused.
    pub(crate) fn binds(&self, seen: &Observed) -> Result<(), String> {
        if seen.pci_bdf.is_empty() && seen.sysfs_function.is_empty() {
            return if seen.simulated {
                Ok(())
            } else {
                Err("the device reports no PCI address: it cannot be bound".to_owned())
            };
        }
        if !seen.pci_bdf.eq_ignore_ascii_case(self.bdf()) {
            return Err(format!(
                "the device is at {:?}, the delegation names {:?}: no engine is opened",
                seen.pci_bdf, self.resource
            ));
        }
        if !seen.sysfs_function.eq_ignore_ascii_case(self.bdf()) {
            return Err(format!(
                "the device's sysfs function is {:?}, not {:?} (a subfunction?): no engine is opened",
                seen.sysfs_function, self.resource
            ));
        }
        Ok(())
    }
}

/// The resolved basename of `<root>/class/infiniband/<device>/device`: the PCI function for a PF device,
/// `mlx5_core.sf.N` for a subfunction; empty when absent or when `device` is not a plain device name.
pub(crate) fn sysfs_function(root: &Path, device: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
    if device.is_empty() || !device.chars().all(plain) {
        return String::new();
    }
    std::fs::canonicalize(root.join("class/infiniband").join(device).join("device"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default()
}

/// What discovery reports for the probed device (a capability read: no engine is opened).
#[derive(Debug, Clone, Default)]
pub(crate) struct Observed {
    pub(crate) pci_bdf: String,
    /// `sysfs_function` of the device: a second source for the function, which a subfunction cannot share with its
    /// parent PF.
    pub(crate) sysfs_function: String,
    /// Some engine reports `Support::Simulated` and none `Present` (the null backend leaves AES-GCM
    /// `NotImplemented`; SEAM-10 INV-FFI-28: a runtime observation, not the device name).
    pub(crate) simulated: bool,
    /// The EC engine's `block_size_multiple`; 0 when the device reports no EC engine (`Engine::open` then refuses).
    pub(crate) ec_granularity: u32,
}

/// Discovery of `device` alone. Runs before `open_device`: discovery opens and closes the device itself.
pub(crate) fn observe(ctx: &NativeContext, device: &str) -> Result<Observed, String> {
    let seen = ctx.discover(&[device]).map_err(e("discover"))?;
    let d = seen
        .iter()
        .find(|d| d.name == device)
        .ok_or_else(|| format!("discovery does not report {device:?}"))?;
    Ok(Observed {
        pci_bdf: d.pci_bdf.clone(),
        sysfs_function: sysfs_function(Path::new("/sys"), device),
        simulated: d.engines.iter().any(|x| x.support == Support::Simulated)
            && !d.engines.iter().any(|x| x.support == Support::Present),
        ec_granularity: d
            .engines
            .iter()
            .find(|x| x.engine_kind == EngineKind::Ec as u32)
            .map_or(0, |x| x.block_size_multiple),
    })
}

/// `key = value` blocks: a block starts at its first key (`case` or `vector`) and runs to the next blank line.
fn blocks(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut out = Vec::new();
    let mut cur = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            cur.insert(k.trim().to_owned(), v.trim().to_owned());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(crate) fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length {}", s.len()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("hex: {e}")))
        .collect()
}

fn frags(s: &str) -> Result<Vec<Vec<u8>>, String> {
    s.split(',').map(unhex).collect()
}

#[derive(Debug, Clone)]
pub(crate) struct EcCase {
    pub(crate) name: String,
    pub(crate) k: u16,
    pub(crate) m: u16,
    pub(crate) coefficients: Vec<Vec<u8>>,
    pub(crate) data: Vec<Vec<u8>>,
    pub(crate) parity: Vec<Vec<u8>>,
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d; // x^8 + x^4 + x^3 + x^2 + 1 (0x11D), reduced
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    // a^254 = a^-1 in GF(2^8); a != 0 for every Cauchy entry (k + i != j)
    let mut r = 1u8;
    let mut base = a;
    let mut e = 254u32;
    while e != 0 {
        if e & 1 != 0 {
            r = gf_mul(r, base);
        }
        base = gf_mul(base, base);
        e >>= 1;
    }
    r
}

/// The coefficient rows of the shim's matrix id 1 for (k, m): P[i][j] = 1 / ((k + i) XOR j).
pub(crate) fn shim_matrix_1(k: u16, m: u16) -> Vec<Vec<u8>> {
    (0..m)
        .map(|i| (0..k).map(|j| gf_inv(((k + i) ^ j) as u8)).collect())
        .collect()
}

/// The usable cases, and the skipped ones as (name, reason).
pub(crate) type EcParse = (Vec<EcCase>, Vec<(String, String)>);

/// Parses the CP-012 file; returns the usable cases and the skipped ones with the reason.
pub(crate) fn ec_cases(text: &str) -> Result<EcParse, String> {
    let mut use_ = Vec::new();
    let mut skip = Vec::new();
    for b in blocks(text) {
        let Some(name) = b.get("case").cloned() else {
            continue;
        };
        let get = |k: &str| b.get(k).ok_or_else(|| format!("{name}: no {k}"));
        if get("field")? != "gf256-0x11d" {
            skip.push((name, "another field".to_owned()));
            continue;
        }
        let k: u16 = get("k")?.parse().map_err(|e| format!("{name}: k: {e}"))?;
        let m: u16 = get("m")?.parse().map_err(|e| format!("{name}: m: {e}"))?;
        let coefficients = frags(get("coefficients")?)?;
        if coefficients != shim_matrix_1(k, m) {
            skip.push((
                name,
                "coefficients are not the shim's matrix id 1".to_owned(),
            ));
            continue;
        }
        let c = EcCase {
            coefficients,
            data: frags(get("data")?)?,
            parity: frags(get("parity")?)?,
            name: name.clone(),
            k,
            m,
        };
        let len = c.data.first().map_or(0, Vec::len);
        if c.data.len() != k as usize
            || c.parity.len() != m as usize
            || c.data.iter().chain(&c.parity).any(|f| f.len() != len)
            || len == 0
        {
            return Err(format!(
                "{name}: fragment count or size does not match k, m"
            ));
        }
        use_.push(c);
    }
    Ok((use_, skip))
}

#[derive(Debug, Clone)]
pub(crate) struct Lz4Vector {
    /// `<form>/<case>/<producer>`, for example `frame-plain/text-4k/reference`.
    pub(crate) name: String,
    pub(crate) form: String,
    pub(crate) blob: Vec<u8>,
    pub(crate) plaintext: Vec<u8>,
    /// The truncated-end-mark negative: must never decode to the plaintext.
    pub(crate) negative: bool,
}

/// Parses the CP-010 file into one vector per (form, case, producer), plus each frame `reference` with its 4-byte
/// end mark cut to 2 bytes (the negative case; lz4_flex accepts it, so the question is whether DOCA's stream path
/// is strict).
pub(crate) fn lz4_vectors(text: &str) -> Result<Vec<Lz4Vector>, String> {
    let bs = blocks(text);
    let mut plain = BTreeMap::new();
    for b in &bs {
        if let (Some(c), Some(p)) = (b.get("case"), b.get("plaintext")) {
            plain.insert(c.clone(), unhex(p)?);
        }
    }
    let mut out = Vec::new();
    for b in &bs {
        let Some(v) = b.get("vector") else { continue };
        let (form, case) = v
            .split_once('/')
            .ok_or_else(|| format!("vector {v:?} is not form/case"))?;
        let p = plain
            .get(case)
            .ok_or_else(|| format!("vector {v}: no plaintext for {case}"))?;
        for producer in ["reference", "software"] {
            let Some(h) = b.get(producer) else { continue };
            if h == "incompressible" {
                continue;
            }
            let blob = unhex(h)?;
            if producer == "reference" && form.starts_with("frame") {
                // The end mark is the last 4 bytes (0x00000000), or the 4 bytes before a 4-byte content checksum
                // (frame-checked). Either way the stream stops 2 bytes into the end mark.
                let tail = if form == "frame-checked" { 6 } else { 2 };
                let mut t = blob.clone();
                t.truncate(blob.len().saturating_sub(tail));
                out.push(Lz4Vector {
                    name: format!("{form}/{case}/truncated-end-mark"),
                    form: form.to_owned(),
                    blob: t,
                    plaintext: p.clone(),
                    negative: true,
                });
            }
            out.push(Lz4Vector {
                name: format!("{form}/{case}/{producer}"),
                form: form.to_owned(),
                blob,
                plaintext: p.clone(),
                negative: false,
            });
        }
    }
    Ok(out)
}

/// Parses the DEFLATE file into one vector per `level-N/case` (`reference`), plus each with its stream cut 2 bytes
/// short (the negative: an inflater must report the stream incomplete, never the plaintext).
pub(crate) fn deflate_vectors(text: &str) -> Result<Vec<Lz4Vector>, String> {
    let bs = blocks(text);
    let mut plain = BTreeMap::new();
    for b in &bs {
        if let (Some(c), Some(p)) = (b.get("case"), b.get("plaintext")) {
            plain.insert(c.clone(), unhex(p)?);
        }
    }
    let mut out = Vec::new();
    for b in &bs {
        let Some(v) = b.get("vector") else { continue };
        let (form, case) = v
            .split_once('/')
            .ok_or_else(|| format!("vector {v:?} is not form/case"))?;
        let p = plain
            .get(case)
            .ok_or_else(|| format!("vector {v}: no plaintext for {case}"))?;
        let blob = unhex(
            b.get("reference")
                .ok_or_else(|| format!("vector {v}: no reference"))?,
        )?;
        if blob.len() > 2 {
            out.push(Lz4Vector {
                name: format!("{form}/{case}/truncated-stream"),
                form: form.to_owned(),
                blob: blob[..blob.len() - 2].to_vec(),
                plaintext: p.clone(),
                negative: true,
            });
        }
        out.push(Lz4Vector {
            name: format!("{form}/{case}/reference"),
            form: form.to_owned(),
            blob,
            plaintext: p.clone(),
            negative: false,
        });
    }
    Ok(out)
}

/// One KAT outcome line (`kind` ec-encode, ec-recover, lz4 or deflate).
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct Outcome {
    pub(crate) kind: &'static str,
    pub(crate) case: String,
    /// The task completed `Ok` with the expected `bytes_out` (QUIESCED).
    pub(crate) accepted: bool,
    /// The output equals the known answer (only meaningful when accepted).
    pub(crate) matches: bool,
    /// The shim status of a refused or failed task, in its Debug spelling.
    pub(crate) status: Option<String>,
    /// For a failed completion: whether the memory was quiesced (false = quarantined).
    pub(crate) quiesced: Option<bool>,
    /// No completion for this task within the poll bound: NO DATA, never a refusal or a pass.
    pub(crate) no_data: bool,
    /// EC encode accepted with a wrong parity: the device's parity fragments as hex, padding included (`:` between
    /// fragments, each cut to [`GOT_HEX_CAP`] bytes), so the record shows which matrix layout the device applied (SEAM-10 S25).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) got_hex: Option<String>,
}

/// The most bytes of each parity fragment [`Outcome::got_hex`] carries (the CP-012 cases are at most a page).
pub(crate) const GOT_HEX_CAP: usize = 4096;

fn buf(len: usize) -> Result<Arc<dyn RegistrableMemory>, String> {
    OwnedBuffer::new(len.max(1))
        .map(|b| Arc::new(b) as Arc<dyn RegistrableMemory>)
        .ok_or_else(|| format!("no {len}-byte buffer"))
}

fn e(op: &str) -> impl Fn(NativeError) -> String + '_ {
    move |x| format!("{op}: {x:?}")
}

fn correlation(c: &Completion) -> u64 {
    match c {
        Completion::Ok { correlation, .. } | Completion::Failed { correlation, .. } => *correlation,
    }
}

/// Takes the completion for `want` out of `polled` and drops the rest, counting them in `late`: a completion for
/// another correlation belongs to an earlier task that timed out (its outcome is already NO DATA), never to this one.
pub(crate) fn pick(polled: &mut Vec<Completion>, want: u64, late: &mut u32) -> Option<Completion> {
    let mut found = None;
    for c in polled.drain(..) {
        if found.is_none() && correlation(&c) == want {
            found = Some(c);
        } else {
            *late += 1;
        }
    }
    found
}

/// Polls for the task submitted with `want` (bounded: the shim never times out a task, so the deadline lives here).
fn wait(
    eng: &mut Engine,
    want: u64,
    rounds: u32,
    late: &mut u32,
) -> Result<Option<Completion>, String> {
    let mut out = Vec::new();
    for _ in 0..rounds {
        eng.poll(&mut out, 8).map_err(e("poll"))?;
        if let Some(c) = pick(&mut out, want, late) {
            return Ok(Some(c));
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    Ok(None)
}

fn outcome(
    kind: &'static str,
    case: &str,
    c: Option<Completion>,
    expect: u64,
    check: impl FnOnce() -> Result<bool, String>,
) -> Result<Outcome, String> {
    let o = |accepted, matches, status, quiesced| Outcome {
        kind,
        case: case.to_owned(),
        accepted,
        matches,
        status,
        quiesced,
        no_data: false,
        got_hex: None,
    };
    Ok(match c {
        Some(Completion::Ok { bytes_out, .. }) if bytes_out == expect => {
            o(true, check()?, None, None)
        }
        Some(Completion::Ok { bytes_out, .. }) => o(
            false,
            false,
            Some(format!("bytes_out {bytes_out} != {expect}")),
            Some(true),
        ),
        Some(Completion::Failed {
            status, quiesced, ..
        }) => o(false, false, Some(format!("{status:?}")), Some(quiesced)),
        None => Outcome {
            no_data: true,
            ..o(
                false,
                false,
                Some("no completion in the poll bound (NO DATA; stays pinned)".to_owned()),
                None,
            )
        },
    })
}

fn refused(kind: &'static str, case: &str, x: NativeError) -> Outcome {
    let status = match &x {
        NativeError::Call { error, .. } => format!("{:?}", error.status),
        other => format!("{other:?}"),
    };
    Outcome {
        kind,
        case: case.to_owned(),
        accepted: false,
        matches: false,
        status: Some(status),
        quiesced: None,
        no_data: false,
        got_hex: None,
    }
}

/// A vector that never ran because its fresh context could not be made: NO DATA, never a refusal or a pass.
pub(crate) fn unrun(kind: &'static str, case: &str, why: &str) -> Outcome {
    Outcome {
        kind,
        case: case.to_owned(),
        accepted: false,
        matches: false,
        status: Some(format!("not run: {why}")),
        quiesced: None,
        no_data: true,
        got_hex: None,
    }
}

/// EC encode and recover for every usable case. `granularity` is the engine's `block_size_multiple`: a fragment
/// shorter than a multiple of it is zero-padded to one. GF(2^8) Reed-Solomon is byte-wise, so the padded parity is the
/// known parity followed by zeros, and both halves are checked.
pub(crate) fn run_ec(
    dev: &Arc<Device>,
    cases: &[EcCase],
    granularity: u32,
    rounds: u32,
    late: &mut u32,
) -> Result<Vec<Outcome>, String> {
    let mut eng =
        Engine::open(dev, EngineKind::Ec, EngineConfig::default()).map_err(e("engine_open ec"))?;
    let g = granularity.max(1) as usize;
    let mut res = Vec::new();
    for (n, c) in cases.iter().enumerate() {
        let (k, m) = (c.k as usize, c.m as usize);
        let len = c.data[0].len();
        let bs = len.div_ceil(g) * g;
        // the known answer in the first `len` bytes, zeros in the padding
        let known =
            |got: &[u8], want: &[u8]| got[..len] == *want && got[len..].iter().all(|&b| b == 0);
        let er = k.min(m); // data fragments 0..er are erased and rebuilt
        // layout: data k, parity m, rebuilt er
        let mut r = Region::register(dev, buf((k + m + er) * bs)?, Access::LOCAL_RW, OWNER)
            .map_err(e("region"))?;
        for (i, d) in c.data.iter().enumerate() {
            r.write((i * bs) as u64, d).map_err(e("write"))?;
        }
        let at = |i: usize| r.range((i * bs) as u64, bs as u64);
        let data = (0..k)
            .map(at)
            .collect::<Result<Vec<_>, _>>()
            .map_err(e("range"))?;
        let parity = (k..k + m)
            .map(at)
            .collect::<Result<Vec<_>, _>>()
            .map_err(e("range"))?;
        let sub = eng.submit(
            OWNER,
            2 * n as u64,
            Op::EcEncode {
                k: c.k,
                m: c.m,
                block_size: bs as u32,
                matrix: EC_MATRIX_CAUCHY_GF256,
                data,
                parity,
            },
        );
        let mut enc = match sub {
            Err(x) => refused("ec-encode", &c.name, x),
            Ok(_) => {
                let done = wait(&mut eng, 2 * n as u64, rounds, late)?;
                outcome("ec-encode", &c.name, done, (m * bs) as u64, || {
                    let mut got = vec![0u8; bs];
                    for (i, p) in c.parity.iter().enumerate() {
                        r.read(((k + i) * bs) as u64, &mut got).map_err(e("read"))?;
                        if !known(&got, p) {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                })?
            }
        };
        if enc.accepted && !enc.matches {
            // the device's parity, for an off-card oracle to test against candidate matrix layouts
            let mut got = vec![0u8; bs];
            let mut frags = Vec::with_capacity(m);
            for i in 0..m {
                r.read(((k + i) * bs) as u64, &mut got).map_err(e("read"))?;
                frags.push(
                    got[..bs.min(GOT_HEX_CAP)]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>(),
                );
            }
            enc.got_hex = Some(frags.join(":"));
        }
        let encoded = enc.accepted && enc.matches;
        res.push(enc);
        if !encoded {
            continue; // recover needs the known parity in place
        }
        // present: data er..k and parity 0..er (exactly k fragments); target: data 0..er
        let present: u64 = (er..k).chain(k..k + er).fold(0, |b, i| b | (1 << i));
        let target: u64 = (0..er).fold(0, |b, i| b | (1 << i));
        let at = |i: usize| r.range((i * bs) as u64, bs as u64);
        let available = (er..k)
            .chain(k..k + er)
            .map(at)
            .collect::<Result<Vec<_>, _>>()
            .map_err(e("range"))?;
        let out = (k + m..k + m + er)
            .map(at)
            .collect::<Result<Vec<_>, _>>()
            .map_err(e("range"))?;
        let sub = eng.submit(
            OWNER,
            2 * n as u64 + 1,
            Op::EcDecode {
                k: c.k,
                m: c.m,
                block_size: bs as u32,
                matrix: EC_MATRIX_CAUCHY_GF256,
                present,
                target,
                available,
                out,
            },
        );
        res.push(match sub {
            Err(x) => refused("ec-recover", &c.name, x),
            Ok(_) => {
                let done = wait(&mut eng, 2 * n as u64 + 1, rounds, late)?;
                outcome("ec-recover", &c.name, done, (er * bs) as u64, || {
                    let mut got = vec![0u8; bs];
                    for (i, d) in c.data.iter().take(er).enumerate() {
                        r.read(((k + m + i) * bs) as u64, &mut got)
                            .map_err(e("read"))?;
                        if !known(&got, d) {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                })?
            }
        });
    }
    Ok(res)
}

/// The run order of decompress vectors: every positive first, in file order, then the negatives, in file order,
/// each of which `main` runs in a child process of its own (one context per process; a quarantined context is never
/// destroyed). Row 50s09 (21 Nov 2026): on the card the first truncated
/// negative completed `DeviceError`, the `Latch` fail-stop policy latched the whole context, and every later vector
/// (65: 25 LZ4 frame and all 40 DEFLATE, those on a new engine) was refused `FailStopped` without running.
pub(crate) fn decompress_plan(vectors: &[Lz4Vector]) -> (Vec<Lz4Vector>, Vec<Lz4Vector>) {
    vectors.iter().cloned().partition(|v| !v.negative)
}

/// One LZ4 decompress task per vector.
pub(crate) fn run_lz4(
    dev: &Arc<Device>,
    vectors: &[Lz4Vector],
    rounds: u32,
    late: &mut u32,
) -> Result<Vec<Outcome>, String> {
    run_decompress(dev, vectors, Codec::Lz4, "lz4", rounds, late)
}

/// One raw DEFLATE decompress task per vector.
pub(crate) fn run_deflate(
    dev: &Arc<Device>,
    vectors: &[Lz4Vector],
    rounds: u32,
    late: &mut u32,
) -> Result<Vec<Outcome>, String> {
    run_decompress(dev, vectors, Codec::Deflate, "deflate", rounds, late)
}

fn run_decompress(
    dev: &Arc<Device>,
    vectors: &[Lz4Vector],
    codec: Codec,
    kind: &'static str,
    rounds: u32,
    late: &mut u32,
) -> Result<Vec<Outcome>, String> {
    let mut eng = Engine::open(dev, EngineKind::Decompress, EngineConfig::default())
        .map_err(e("engine_open decompress"))?;
    let mut res = Vec::new();
    for (n, v) in vectors.iter().enumerate() {
        let (sl, pl) = (v.blob.len(), v.plaintext.len());
        let mut r =
            Region::register(dev, buf(sl + pl)?, Access::LOCAL_RW, OWNER).map_err(e("region"))?;
        r.write(0, &v.blob).map_err(e("write"))?;
        let src = r.range(0, sl as u64).map_err(e("range"))?;
        let dst = r.range(sl as u64, pl as u64).map_err(e("range"))?;
        let sub = eng.submit(
            OWNER,
            n as u64,
            Op::Decompress {
                codec,
                src,
                dst,
                expected_out: pl as u64,
            },
        );
        res.push(match sub {
            Err(x) => refused(kind, &v.name, x),
            Ok(_) => {
                let done = wait(&mut eng, n as u64, rounds, late)?;
                outcome(kind, &v.name, done, pl as u64, || {
                    let mut got = vec![0u8; pl];
                    r.read(sl as u64, &mut got).map_err(e("read"))?;
                    Ok(got == v.plaintext)
                })?
            }
        });
    }
    Ok(res)
}

/// The run's verdict over every outcome.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Score {
    /// EC tasks that completed but were refused, failed or gave a wrong answer.
    pub(crate) ec_failed: usize,
    /// Accepted LZ4 tasks whose output is wrong: a positive that does not match, or a negative that decodes.
    pub(crate) lz4_wrong_output: usize,
    /// The same for DEFLATE.
    pub(crate) deflate_wrong_output: usize,
    /// Tasks with no completion within the poll bound.
    pub(crate) no_data: usize,
    /// 0 pass, 1 a failure or quarantined memory, 2 NO DATA (no failure, but a task never completed).
    pub(crate) exit: u8,
}

pub(crate) fn is_negative(o: &Outcome) -> bool {
    o.case.ends_with("/truncated-end-mark") || o.case.ends_with("/truncated-stream")
}

/// A decompress outcome (LZ4 or DEFLATE), as opposed to an EC one.
pub(crate) fn is_decompress(o: &Outcome) -> bool {
    o.kind == "lz4" || o.kind == "deflate"
}

pub(crate) fn score(all: &[Outcome], quarantined_bytes: u64) -> Score {
    let ec_failed = all
        .iter()
        .filter(|o| !is_decompress(o) && !o.no_data && !(o.accepted && o.matches))
        .count();
    let wrong = |kind: &str| {
        all.iter()
            .filter(|o| o.kind == kind && o.accepted && (o.matches == is_negative(o)))
            .count()
    };
    let (lz4_wrong_output, deflate_wrong_output) = (wrong("lz4"), wrong("deflate"));
    let no_data = all.iter().filter(|o| o.no_data).count();
    let exit = if ec_failed > 0
        || lz4_wrong_output > 0
        || deflate_wrong_output > 0
        || quarantined_bytes > 0
    {
        1
    } else if no_data > 0 {
        2
    } else {
        0
    };
    Score {
        ec_failed,
        lz4_wrong_output,
        deflate_wrong_output,
        no_data,
        exit,
    }
}
