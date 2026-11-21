//! The known-answer core of `doca-kat` (WP-M0-09 task 2, MASTER_PLAN S0.9; SEAM-10 §9 M0): test tooling, not product
//! code. Shared by `main.rs` and, through `#[path]`, by `tests/live_doca_kat.rs` (the null-backend positive control),
//! so the card run and its off-card control execute the same source.
//!
//! - EC: every `cauchy-*` case of `schemas/records/fixtures/ext/cp-012/gf256-rs-records.v1.txt` (CP-012's independent
//!   reference). The shim's matrix id 1 (`EC_MATRIX_CAUCHY_GF256`) is the same construction, P[i][j] = 1 / ((k + i)
//!   XOR j) over GF(2^8)/0x11D (`native/nvidia-shim/src/codec_ec.cpp`), and each case's coefficient rows are checked
//!   against it before the case is used; any other case (`non-mds-*`, the QR annex) is listed as skipped, never run.
//!   Encode must reproduce `parity` byte for byte. Recover runs independently of encode (row 50s09-r3): the fixture's
//!   own parity is written into the parity blocks, and each erasure pattern of [`recover_patterns`] (with m >= 2: two
//!   patterns of min(k, m) erased data blocks, and one single erasure that leaves the later parity blocks unused) is
//!   rebuilt from the k blocks left.
//! - Every destination (EC parity, rebuilt blocks, decompressed output, padding included) is poisoned before submit
//!   ([`poison`]: every byte differs from its known answer), so a byte the device never wrote can never compare
//!   equal (row 50s09-r2: a zero-filled destination "matched" an all-zero vector with 2 bytes never delivered).
//!   Each outcome is classed ([`Outcome::class`]): `equal` (Completion::Ok, `bytes_out` the expected length, and every
//!   destination byte equal), `wrong` (the device reported success, but a byte differs or was never written, or the
//!   length is wrong), `refused`, or `no_data`.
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

/// [`Outcome::class`]: Completion::Ok, `bytes_out` equal to the expected length, and every byte of the poisoned
/// destination equal to the known answer.
pub(crate) const EQUAL: &str = "equal";
/// The device reported success (Completion::Ok), but a destination byte differs from the known answer (or was never
/// written: it still holds its poison), or `bytes_out` is not the expected length.
pub(crate) const WRONG: &str = "wrong";
/// Refused at submit, or a failed completion.
pub(crate) const REFUSED: &str = "refused";
/// No completion within the poll bound, or never run.
pub(crate) const NO_DATA: &str = "no_data";

/// One KAT outcome line (`kind` ec-encode, ec-recover, lz4 or deflate).
#[derive(Debug, Clone, Default, serde::Serialize)]
pub(crate) struct Outcome {
    pub(crate) kind: &'static str,
    pub(crate) case: String,
    /// The task completed `Ok` with the expected `bytes_out` (QUIESCED).
    pub(crate) accepted: bool,
    /// Accepted, and every byte of the poisoned destination equals the known answer (class `equal`).
    pub(crate) matches: bool,
    /// [`EQUAL`], [`WRONG`], [`REFUSED`] or [`NO_DATA`].
    pub(crate) class: &'static str,
    /// Every destination byte was poisoned ([`poison`]) before submit: only then does `matches` prove delivery.
    pub(crate) poisoned: bool,
    /// The `bytes_out` of an `Ok` completion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bytes_out: Option<u64>,
    /// After an `Ok` completion: destination bytes that differ from the known answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) differing: Option<u64>,
    /// After an `Ok` completion: destination bytes that still hold their poison (never written by the device).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) untouched: Option<u64>,
    /// After an `Ok` completion: SHA-256 of the whole destination (padding included), for an off-card oracle.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) got_sha256: Option<String>,
    /// `ec-recover`: the erased (rebuilt) data block indexes, comma-separated, in the order of `got_hex`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) erased: Option<String>,
    /// The shim status of a refused or failed task, in its Debug spelling.
    pub(crate) status: Option<String>,
    /// For a failed completion: whether the memory was quiesced (false = quarantined).
    pub(crate) quiesced: Option<bool>,
    /// No completion for this task within the poll bound: NO DATA, never a refusal or a pass.
    pub(crate) no_data: bool,
    /// Every EC task that completed `Ok` (row 50s09-r3; before, only a mismatching encode): the device's output blocks
    /// as hex, padding included (`:` between blocks, each cut to [`GOT_HEX_CAP`] bytes): the parity of an encode (so
    /// the record shows which matrix layout the device applied, SEAM-10 S25), the rebuilt data blocks of a recover, in
    /// [`Outcome::erased`] order. An off-card oracle judges these bytes, never `matches` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) got_hex: Option<String>,
}

/// The most bytes of each parity fragment [`Outcome::got_hex`] carries (the CP-012 cases are at most a page).
pub(crate) const GOT_HEX_CAP: usize = 4096;

/// The poison of a destination that must receive `expected`: `b ^ 0xFF`, so every byte differs from its known answer
/// and a byte the device never wrote can never read back as the answer, whatever the plaintext (all-zero included).
pub(crate) fn poison(expected: &[u8]) -> Vec<u8> {
    expected.iter().map(|b| b ^ 0xFF).collect()
}

/// The lower-case hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What a destination holds after an `Ok` completion, judged against its known answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Delivered {
    /// Same length as the known answer and every byte equal.
    pub(crate) equal: bool,
    /// Bytes that differ from the known answer (a length difference counts in full).
    pub(crate) differing: u64,
    /// Bytes that still hold their [`poison`]: never written by the device.
    pub(crate) untouched: u64,
    pub(crate) sha256: String,
    /// The EC blocks as hex ([`Outcome::got_hex`]); none for decompress.
    pub(crate) hex: Option<String>,
}

/// Judges `got`, read back from a destination poisoned with [`poison`] of `expected`.
pub(crate) fn judge(expected: &[u8], got: &[u8]) -> Delivered {
    let pairs = || expected.iter().zip(got);
    let differing = pairs().filter(|(e, g)| e != g).count() + expected.len().abs_diff(got.len());
    Delivered {
        equal: differing == 0,
        differing: differing as u64,
        untouched: pairs().filter(|(e, g)| **g == **e ^ 0xFF).count() as u64,
        sha256: sha256_hex(got),
        hex: None,
    }
}

/// `known` zero-padded to `bs` bytes: what an EC block must hold (GF(2^8) Reed-Solomon is byte-wise, so the parity
/// and the rebuilt data of zero padding are zero).
fn padded(known: &[u8], bs: usize) -> Vec<u8> {
    let mut b = known.to_vec();
    b.resize(bs, 0);
    b
}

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

/// The outcome of one task whose destination was poisoned before submit. `read` runs on any `Ok` completion and reads
/// the destination back: `equal` needs Completion::Ok, `bytes_out == expect` and every byte equal; any other `Ok` is
/// `wrong` (the device reported success with wrong, undelivered or short output).
pub(crate) fn outcome(
    kind: &'static str,
    case: &str,
    c: Option<Completion>,
    expect: u64,
    read: impl FnOnce() -> Result<Delivered, String>,
) -> Result<Outcome, String> {
    let base = Outcome {
        kind,
        case: case.to_owned(),
        poisoned: true,
        ..Outcome::default()
    };
    Ok(match c {
        Some(Completion::Ok { bytes_out, .. }) => {
            let d = read()?;
            let accepted = bytes_out == expect;
            let equal = accepted && d.equal;
            Outcome {
                accepted,
                matches: equal,
                class: if equal { EQUAL } else { WRONG },
                status: (!accepted).then(|| format!("bytes_out {bytes_out} != {expect}")),
                quiesced: (!accepted).then_some(true),
                bytes_out: Some(bytes_out),
                differing: Some(d.differing),
                untouched: Some(d.untouched),
                got_sha256: Some(d.sha256),
                got_hex: d.hex,
                ..base
            }
        }
        Some(Completion::Failed {
            status, quiesced, ..
        }) => Outcome {
            class: REFUSED,
            status: Some(format!("{status:?}")),
            quiesced: Some(quiesced),
            ..base
        },
        None => Outcome {
            class: NO_DATA,
            no_data: true,
            status: Some("no completion in the poll bound (NO DATA; stays pinned)".to_owned()),
            ..base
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
        class: REFUSED,
        poisoned: true,
        status: Some(status),
        ..Outcome::default()
    }
}

/// A vector that never ran (its child process could not be made or printed no outcome): NO DATA, never a refusal or
/// a pass.
pub(crate) fn unrun(kind: &'static str, case: &str, why: &str) -> Outcome {
    Outcome {
        kind,
        case: case.to_owned(),
        class: NO_DATA,
        status: Some(format!("not run: {why}")),
        no_data: true,
        ..Outcome::default()
    }
}

/// The erasure patterns each EC case is recovered under: sets of erased data block indexes, ascending, none twice.
/// The DOCA backend rebuilds j erased data blocks from parity blocks 0..j exactly (`doca_ec_plan.cpp`
/// `recover_plan`), so a pattern names data blocks only: min(k, m) leading blocks, min(k, m) trailing blocks and,
/// with m >= 2, the single middle block (parity 1..m then unused). Row 50s09-r2 recovered only at m = 1.
pub(crate) fn recover_patterns(k: usize, m: usize) -> Vec<Vec<usize>> {
    let er = k.min(m);
    let mut cand = vec![(0..er).collect::<Vec<_>>(), (k - er..k).collect()];
    if m >= 2 {
        cand.push(vec![k / 2]);
    }
    let mut out: Vec<Vec<usize>> = Vec::new();
    for p in cand {
        if !p.is_empty() && !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Reads `n` consecutive `bs`-byte blocks from `first` and judges them against `want` (each padded to `bs`); the
/// hex of each block (cut to [`GOT_HEX_CAP`]) goes to [`Delivered::hex`].
fn read_blocks(
    r: &mut Region,
    first: usize,
    bs: usize,
    want: &[&[u8]],
) -> Result<Delivered, String> {
    let mut got = vec![0u8; bs * want.len()];
    r.read((first * bs) as u64, &mut got).map_err(e("read"))?;
    let expected: Vec<u8> = want.iter().flat_map(|w| padded(w, bs)).collect();
    let mut d = judge(&expected, &got);
    d.hex = Some(
        got.chunks(bs)
            .map(|b| {
                b[..bs.min(GOT_HEX_CAP)]
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(":"),
    );
    Ok(d)
}

/// EC encode and recover for every usable case. `granularity` is the engine's `block_size_multiple`: a fragment
/// shorter than a multiple of it is zero-padded to one. GF(2^8) Reed-Solomon is byte-wise, so the padded parity is the
/// known parity followed by zeros, and both halves are checked. Every output block is poisoned before submit, and
/// every recover reads the fixture's parity, never the device's encode, so encode and recover are judged apart.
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
        let poisoned = |known: &[u8]| poison(&padded(known, bs));
        // encode, layout: data k, parity m (poisoned)
        let mut r = Region::register(dev, buf((k + m) * bs)?, Access::LOCAL_RW, OWNER)
            .map_err(e("region"))?;
        for (i, d) in c.data.iter().enumerate() {
            r.write((i * bs) as u64, d).map_err(e("write"))?;
        }
        for (i, p) in c.parity.iter().enumerate() {
            r.write(((k + i) * bs) as u64, &poisoned(p))
                .map_err(e("write"))?;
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
        let corr = 4 * n as u64;
        let sub = eng.submit(
            OWNER,
            corr,
            Op::EcEncode {
                k: c.k,
                m: c.m,
                block_size: bs as u32,
                matrix: EC_MATRIX_CAUCHY_GF256,
                data,
                parity,
            },
        );
        res.push(match sub {
            Err(x) => refused("ec-encode", &c.name, x),
            Ok(_) => {
                let done = wait(&mut eng, corr, rounds, late)?;
                let want: Vec<&[u8]> = c.parity.iter().map(Vec::as_slice).collect();
                outcome("ec-encode", &c.name, done, (m * bs) as u64, || {
                    read_blocks(&mut r, k, bs, &want)
                })?
            }
        });
        drop(r);
        // recover, layout: data k (erased ones poisoned), parity m (the fixture's 0..j, the rest poisoned), out j
        for (pi, erased) in recover_patterns(k, m).iter().enumerate() {
            let j = erased.len();
            let mut r = Region::register(dev, buf((k + m + j) * bs)?, Access::LOCAL_RW, OWNER)
                .map_err(e("region"))?;
            for (i, d) in c.data.iter().enumerate() {
                let b = if erased.contains(&i) {
                    poisoned(d)
                } else {
                    d.clone()
                };
                r.write((i * bs) as u64, &b).map_err(e("write"))?;
            }
            for (i, p) in c.parity.iter().enumerate() {
                let b = if i < j { p.clone() } else { poisoned(p) };
                r.write(((k + i) * bs) as u64, &b).map_err(e("write"))?;
            }
            for (t, &i) in erased.iter().enumerate() {
                r.write(((k + m + t) * bs) as u64, &poisoned(&c.data[i]))
                    .map_err(e("write"))?;
            }
            let kept: Vec<usize> = (0..k)
                .filter(|i| !erased.contains(i))
                .chain(k..k + j)
                .collect();
            let present: u64 = kept.iter().fold(0, |b, &i| b | (1 << i));
            let target: u64 = erased.iter().fold(0, |b, &i| b | (1 << i));
            let at = |i: usize| r.range((i * bs) as u64, bs as u64);
            let available = kept
                .iter()
                .map(|&i| at(i))
                .collect::<Result<Vec<_>, _>>()
                .map_err(e("range"))?;
            let out = (k + m..k + m + j)
                .map(at)
                .collect::<Result<Vec<_>, _>>()
                .map_err(e("range"))?;
            let corr = 4 * n as u64 + 1 + pi as u64;
            let sub = eng.submit(
                OWNER,
                corr,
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
            let mut o = match sub {
                Err(x) => refused("ec-recover", &c.name, x),
                Ok(_) => {
                    let done = wait(&mut eng, corr, rounds, late)?;
                    let want: Vec<&[u8]> = erased.iter().map(|&i| c.data[i].as_slice()).collect();
                    outcome("ec-recover", &c.name, done, (j * bs) as u64, || {
                        read_blocks(&mut r, k + m, bs, &want)
                    })?
                }
            };
            o.erased = Some(
                erased
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
            res.push(o);
        }
    }
    Ok(res)
}

/// The run order of decompress vectors: every positive first, in file order, then the negatives, in file order.
/// Since row 50s09-r3 `main` runs every one of them in a child process of its own (one context per process; a
/// quarantined context is never destroyed). Row 50s09 (21 Nov 2026): on the card the first truncated negative
/// completed `DeviceError`, the `Latch` fail-stop policy latched the whole context, and every later vector (65: 25 LZ4
/// frame and all 40 DEFLATE, those on a new engine) was refused `FailStopped` without running; row 50s09-r2: the first
/// LZ4 frame positive did the same to the 35 positives after it.
pub(crate) fn decompress_plan(vectors: &[Lz4Vector]) -> (Vec<Lz4Vector>, Vec<Lz4Vector>) {
    vectors.iter().cloned().partition(|v| !v.negative)
}

/// The LZ4 vectors of one `--lz4-form`: `block`, or `frame` (frame-plain and frame-checked); every vector without one.
pub(crate) fn lz4_form_filter(
    vectors: Vec<Lz4Vector>,
    form: Option<&str>,
) -> Result<Vec<Lz4Vector>, String> {
    let keep: fn(&str) -> bool = match form {
        None => |_| true,
        Some("block") => |f| f == "block",
        Some("frame") => |f| f.starts_with("frame"),
        Some(x) => return Err(format!("--lz4-form {x:?} is block or frame")),
    };
    Ok(vectors.into_iter().filter(|v| keep(&v.form)).collect())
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
        // the destination poisoned: every byte differs from the plaintext's (row 50s09-r2's all-zero blind spot)
        r.write(sl as u64, &poison(&v.plaintext))
            .map_err(e("write"))?;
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
                    Ok(judge(&v.plaintext, &got))
                })?
            }
        });
    }
    Ok(res)
}

/// The run's verdict over every outcome.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Score {
    /// EC tasks that completed but were refused, failed or gave a wrong answer (any class but `equal`).
    pub(crate) ec_failed: usize,
    /// LZ4 tasks with wrong output: a positive of class `wrong`, or a negative of class `equal` (its plaintext came
    /// out of a truncated input). A negative of class `wrong` (success reported on a truncated input) is counted in
    /// [`class_counts`], not here: it is the OD-FFI-15 device finding, not a harness failure.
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

/// The outcomes of `kind`, positives (`negative == false`) or negatives, counted by [`Outcome::class`].
pub(crate) fn class_counts(
    all: &[Outcome],
    kind: &str,
    negative: bool,
) -> BTreeMap<&'static str, usize> {
    let mut c: BTreeMap<&'static str, usize> = [EQUAL, WRONG, REFUSED, NO_DATA]
        .into_iter()
        .map(|k| (k, 0))
        .collect();
    for o in all
        .iter()
        .filter(|o| o.kind == kind && is_negative(o) == negative)
    {
        *c.entry(o.class).or_default() += 1;
    }
    c
}

pub(crate) fn score(all: &[Outcome], quarantined_bytes: u64) -> Score {
    let ec_failed = all
        .iter()
        .filter(|o| !is_decompress(o) && !o.no_data && o.class != EQUAL)
        .count();
    let wrong = |kind: &str| {
        all.iter()
            .filter(|o| o.kind == kind && o.class == if is_negative(o) { EQUAL } else { WRONG })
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
