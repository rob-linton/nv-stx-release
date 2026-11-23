//! `pool-negatives` (WP-M0-12 task 3, S0.12): the loop-image negative cases of `tests/benchmarks/m0/xfs-METHOD.md` §3
//! row 3 against CP-014's real `PoolLifecycle::open` and store, one case per invocation. Test tooling (SEAM-01
//! INV-WS-50): `dist --example` builds it as `artifact_kind = "example"`, and it is never packaged.
//!
//! - `open` runs what a restart or adoption runs for one registered pool once its class check has passed:
//!   `XfsLifecycle::open` over the real host roots (mountinfo, `statfs`, `openat2` beneath the mount, udev's fs UUID,
//!   `POOL.desc`, `LOCK`), then one record written to the fixture's allocation and read back. It stops at the first
//!   refusal and prints one JSON line naming the stage, the check that refused and the file count under the mount
//!   before and after.
//!   - Discovery is not run: a loop device is a software block device, never a discovery candidate (SEAM-04 §3.2), so
//!     no loop pool passes the storage open pass at all. The registration carries the `unknown` attachment, which
//!     opens only a development-only pool (INV-PF-42).
//! - `discover` prints every discovery record and, for one `--mount`, the class check of a declared class: the
//!   host-exported classification case, on the real data disk.
//! - `init` writes a fixture pool tree (`nv-stx/`, `POOL.desc`, one allocation with its `ALLOC.desc`) on a mounted
//!   filesystem, development-only with flush profile 99, and prints the fixture report the other modes read. It is a
//!   fixture writer, not adoption (OD-PF-06): `bed-pool-init` runs discovery first and so refuses a loop mount.
//!
//! The tool never formats, mounts, unmounts or edits anything outside the fixture tree it is told to write: the root
//! driver `tests/benchmarks/m0/runs/s012-t3-loop-negatives.sh` builds and mutates the loop images, and runs this as
//! the unprivileged account. Results are development storage evidence only (D24).
//!
//! Exit codes: 0 the observed outcome is the expected one, 1 it is not (a product finding), 2 usage, 3 harness (a
//! fixture that cannot be read or written, a failed discovery in `discover` mode, a bounded walk overrun): NO DATA.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a command-line tool reports on its own streams

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_014_xfs_store::discovery::{HostRoots, discover_host};
use nv_stx_cp_014_xfs_store::lane::allocation_dir;
use nv_stx_cp_014_xfs_store::lifecycle::{XfsLifecycle, XfsLifecycleConfig, check_attachment};
use nv_stx_cp_014_xfs_store::pool_identity::IdentityMismatch;
use nv_stx_cp_014_xfs_store::probe::POOL_ROOT;
use nv_stx_cp_014_xfs_store::store::{BaselineRepr, SegmentIdSource};
use nv_stx_encoded_store::pool::{
    Attachment, AttachmentClass, MediaClass, PoolLifecycle, PoolRegistration, Qualification,
};
use nv_stx_encoded_store::store::{
    EncodedStore, ReadRequest, RecordWrite, Representation, StoreOps, StoreScope, WriteBatch,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::desc::{
    AllocationDescriptorV1, AllocationState, ClonePolicy, FlushProfile, PoolDescriptorV1,
    encode_allocation_descriptor, encode_pool_descriptor,
};
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, RecordKind, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv,
};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{
    AllocationId, ClusterId, NamespaceId, NodeId, PoolId, RecordId, ScopedCapabilityId,
    SecurityDomainId, StagingLeaseId, TenantId,
};
use nv_stx_types::repr::{self, ReprTag};

const USAGE: &str = "usage:\n  pool-negatives init --mount <abs path> --cluster <cl_> --node <nd_> --pool <pl_> \
--fs-uuid <superblock uuid> --tenant <tn_> --namespace <ns_> --allocation <al_> --generation <n>\n  \
pool-negatives open --case <id> --report <fixture report file> --expect <adopted|refused-open|refused-write|\
refused-read>[:<check>|<check>...] [--fs-uuid-of <another report file>]\n  pool-negatives discover --cluster <cl_> \
[--mount <abs path> --declared <dpu-pcie|dpu-hba|host-exported> --expect-class <class> --expect <ok|refused:<kind>>]";

/// The most entries the before/after walk of a mount visits; more is a harness failure, never a partial count.
const WALK_MAX: u64 = 100_000;
/// The record each adopted case writes and reads back.
const PAYLOAD_LEN: usize = 65_536;
/// The fixture pool's geometry (bed-pool-init's).
const RECORD_ALIGNMENT: u32 = 4096;
const CHECK_BLOCK_SIZE: u32 = 65536;
const RESERVED_TO: u64 = 64 * 1024;

fn main() -> ExitCode {
    let argv: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let Ok(argv) = argv else {
        eprintln!("pool-negatives: an argument is not UTF-8\n{USAGE}");
        return ExitCode::from(2);
    };
    let (mode, flags) = match parse(&argv) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("pool-negatives: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let r = match mode.as_str() {
        "init" => init_case(&flags),
        "open" => open_case(&flags),
        "discover" => discover_case(&flags),
        _ => Err(Fail::Usage(format!("unknown mode {mode:?}"))),
    };
    match r {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(Fail::Usage(e)) => {
            eprintln!("pool-negatives: {e}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Harness(e)) => {
            println!(
                "{}",
                serde_json::json!({ "harness": "unhealthy", "reason": e })
            );
            ExitCode::from(3)
        }
    }
}

/// Why no verdict was reached.
#[derive(Debug, PartialEq, Eq)]
enum Fail {
    Usage(String),
    Harness(String),
}

type Flags = BTreeMap<String, String>;

/// `<mode> --flag value ...`: every flag takes one value; a repeated or valueless flag is a usage error.
fn parse(argv: &[String]) -> Result<(String, Flags), String> {
    let (mode, rest) = argv.split_first().ok_or("no mode")?;
    let mut flags = Flags::new();
    let mut it = rest.iter();
    while let Some(f) = it.next() {
        let name = f
            .strip_prefix("--")
            .ok_or_else(|| format!("{f:?} is not a flag"))?;
        let v = it.next().ok_or_else(|| format!("--{name} has no value"))?;
        if flags.insert(name.to_owned(), v.clone()).is_some() {
            return Err(format!("--{name} given twice"));
        }
    }
    Ok((mode.clone(), flags))
}

fn need<'a>(f: &'a Flags, name: &str) -> Result<&'a str, Fail> {
    f.get(name)
        .map(String::as_str)
        .ok_or_else(|| Fail::Usage(format!("--{name} is required")))
}

fn only(f: &Flags, allowed: &[&str]) -> Result<(), Fail> {
    match f.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(extra) => Err(Fail::Usage(format!("unknown flag --{extra}"))),
        None => Ok(()),
    }
}

fn typed<T: std::str::FromStr>(f: &Flags, name: &str) -> Result<T, Fail> {
    need(f, name)?
        .parse()
        .map_err(|_| Fail::Usage(format!("--{name}: not a canonical ID of its kind")))
}

fn class(s: &str) -> Result<AttachmentClass, Fail> {
    match s {
        "dpu-pcie" => Ok(AttachmentClass::DpuPcie),
        "dpu-hba" => Ok(AttachmentClass::DpuHba),
        "host-exported" => Ok(AttachmentClass::HostExported),
        _ => Err(Fail::Usage(format!("unknown attachment class {s:?}"))),
    }
}

fn class_text(c: AttachmentClass) -> &'static str {
    match c {
        AttachmentClass::DpuPcie => "dpu-pcie",
        AttachmentClass::DpuHba => "dpu-hba",
        AttachmentClass::HostExported => "host-exported",
        AttachmentClass::Unknown => "unknown",
    }
}

/// The expected outcome: `adopted`, or a refusal at one stage, optionally by one of the named checks.
#[derive(Debug, PartialEq, Eq)]
struct Expect {
    stage: &'static str,
    checks: Vec<String>,
}

fn expect(s: &str) -> Result<Expect, Fail> {
    let (head, checks) = match s.split_once(':') {
        Some((h, c)) => (h, c.split('|').map(str::to_owned).collect::<Vec<_>>()),
        None => (s, Vec::new()),
    };
    let stage = match head {
        "adopted" => "adopted",
        "refused-open" => "open",
        "refused-write" => "write",
        "refused-read" => "read",
        _ => return Err(Fail::Usage(format!("unknown --expect {s:?}"))),
    };
    if stage == "adopted" && !checks.is_empty() || checks.iter().any(String::is_empty) {
        return Err(Fail::Usage(format!("malformed --expect {s:?}")));
    }
    Ok(Expect { stage, checks })
}

/// What one case observed.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    /// `open`, `write` or `read` for a refusal there; `adopted` when every step passed.
    stage: &'static str,
    /// The refusing check: an `IdentityMismatch` name, or an error code name.
    check: Option<String>,
}

/// The verdict: the stage matches and, when checks are named, the refusing check is one of them. A refusal before
/// the write must also leave the mount's file count unchanged (nothing written, INV-PF-10).
fn verdict(want: &Expect, got: &Observed, files_before: u64, files_after: u64) -> bool {
    if want.stage != got.stage {
        return false;
    }
    if matches!(got.stage, "open" | "write") && files_after != files_before {
        return false;
    }
    want.checks.is_empty() || got.check.as_ref().is_some_and(|c| want.checks.contains(c))
}

/// The refusing check of an error: its `IdentityMismatch` source when there is one, else its code's name.
fn check_of(e: &NvStxError) -> String {
    std::error::Error::source(e)
        .and_then(|s| s.downcast_ref::<IdentityMismatch>())
        .map_or_else(
            || e.code().name().unwrap_or("unnamed").to_owned(),
            |m| format!("{m:?}"),
        )
}

/// Entries (of any type, never followed) beneath `p`, `p` itself excluded. A path that does not exist counts 0.
fn walk(p: &Path) -> Result<u64, Fail> {
    let mut n: u64 = 0;
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match std::fs::read_dir(&d) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Fail::Harness(format!("walk: {e}"))),
        };
        for ent in rd {
            let ent = ent.map_err(|e| Fail::Harness(format!("walk: {e}")))?;
            n = n.saturating_add(1);
            if n > WALK_MAX {
                return Err(Fail::Harness("walk: more than 100000 entries".into()));
            }
            let ft = ent
                .file_type()
                .map_err(|e| Fail::Harness(format!("walk: {e}")))?;
            if ft.is_dir() {
                stack.push(ent.path());
            }
        }
    }
    Ok(n)
}

/// One fixture report: the registration and its allocation.
struct Fixture {
    mount: String,
    cluster: [u8; 16],
    node: [u8; 16],
    pool: [u8; 16],
    fs_uuid: [u8; 16],
    tenant: TenantId,
    namespace: NamespaceId,
    allocation: AllocationId,
    generation: u64,
}

/// 32 hex digits, or a dashed UUID (`8-4-4-4-12`); any other spelling is refused.
fn uuid16(s: &str) -> Option<[u8; 16]> {
    let dashed = s.len() == 36
        && s.char_indices()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) == (c == '-'));
    let hex: String = if dashed {
        s.chars().filter(|c| *c != '-').collect()
    } else {
        s.to_owned()
    };
    if hex.len() != 32 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fixture(path: &str) -> Result<Fixture, Fail> {
    let bad = |what: &str| Fail::Harness(format!("fixture {path}: {what}"));
    let text = std::fs::read_to_string(path).map_err(|e| bad(&e.to_string()))?;
    let v: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|_| bad("not one JSON object"))?;
    let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str);
    let a = v
        .get("allocations")
        .and_then(|a| a.get(0))
        .ok_or_else(|| bad("no allocation"))?;
    let as_ = |k: &str| a.get(k).and_then(serde_json::Value::as_str);
    Ok(Fixture {
        mount: s("mount").ok_or_else(|| bad("mount"))?.to_owned(),
        cluster: *s("cluster")
            .and_then(|t| t.parse::<ClusterId>().ok())
            .ok_or_else(|| bad("cluster"))?
            .as_bytes(),
        node: *s("node")
            .and_then(|t| t.parse::<NodeId>().ok())
            .ok_or_else(|| bad("node"))?
            .as_bytes(),
        pool: *s("pool")
            .and_then(|t| t.parse::<PoolId>().ok())
            .ok_or_else(|| bad("pool"))?
            .as_bytes(),
        fs_uuid: s("fs_uuid")
            .and_then(uuid16)
            .ok_or_else(|| bad("fs_uuid"))?,
        tenant: as_("tenant")
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| bad("tenant"))?,
        namespace: as_("namespace")
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| bad("namespace"))?,
        allocation: as_("allocation")
            .and_then(|t| t.parse().ok())
            .ok_or_else(|| bad("allocation"))?,
        generation: a
            .get("generation")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| bad("generation"))?,
    })
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// Segment IDs from the OS random source; an unavailable source yields no ID, never zeros.
struct RandomSegments(SystemRandom);

impl SegmentIdSource for RandomSegments {
    fn segment_id(&self) -> Result<[u8; 16], NvStxError> {
        random16(&self.0).ok_or_else(|| NvStxError::builder(err::ERR_INTERNAL).build())
    }
}

fn random16(rng: &SystemRandom) -> Option<[u8; 16]> {
    let mut b = [0u8; 16];
    rng.fill(&mut b).ok()?;
    (b != [0; 16]).then_some(b)
}

fn lifecycle() -> XfsLifecycle {
    // the lifecycle config nv-stx-storage builds, over the real host roots
    XfsLifecycle::new(XfsLifecycleConfig {
        host: HostRoots::card(),
        ids: Arc::new(RandomSegments(SystemRandom::new())),
        repr: Arc::new(BaselineRepr),
        provider_digest: ArtifactDigest([0xAD; 32]),
        target_size_bytes: 1 << 30,
        first_segment_generation: 1,
    })
}

fn profile_context() -> Tlv {
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(&[0xC7; 16]);
    v[16..24].copy_from_slice(&1u64.to_le_bytes());
    v[24..26].copy_from_slice(&1u16.to_le_bytes());
    Tlv {
        typ: TLV_PROFILE_CONTEXT,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: v,
    }
}

fn raw_rep() -> Representation {
    let tag = |code| ReprTag { code, version: 1 };
    Representation {
        representation_version: 1,
        chunking: tag(repr::CHUNKING_RAW_FRAMING),
        checksum_code: CHECKSUM_CRC32C_BLOCKED,
        compression: tag(repr::COMPRESSION_NONE),
        encryption: tag(repr::ENCRYPTION_NONE),
    }
}

/// `open`, one write and its read-back; the first refusal ends the case.
fn run_open(fx: &Fixture, reg_fs_uuid: [u8; 16]) -> Result<Observed, Fail> {
    let refused = |stage, check| Observed {
        stage,
        check: Some(check),
    };
    let reg = PoolRegistration {
        cluster_id: fx.cluster,
        node_id: fx.node,
        pool_id: fx.pool,
        fs_uuid: reg_fs_uuid,
        // SEAM-04 INV-PF-42: the class discovery gives what it cannot classify; it opens a development-only pool only
        attachment: Attachment::Unknown,
        pool_generation: None,
    };
    let pool = match block_on(lifecycle().open(Path::new(&fx.mount), &reg)) {
        Ok(p) => p,
        Err(e) => return Ok(refused("open", check_of(&e))),
    };
    let rng = SystemRandom::new();
    let id = || random16(&rng).ok_or_else(|| Fail::Harness("random source".into()));
    let harness_id = |_| Fail::Harness("id".into());
    let scope = |ops| -> Result<StoreScope, Fail> {
        Ok(StoreScope {
            capability: ScopedCapabilityId::from_bytes(id()?).map_err(harness_id)?,
            tenant: fx.tenant,
            namespace: fx.namespace,
            allocation: fx.allocation,
            allocation_generation: fx.generation,
            ops,
            writer_epoch: Some(1),
        })
    };
    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
    let tlvs = [profile_context()];
    let rec = RecordWrite {
        record_id: RecordId::from_bytes(id()?).map_err(harness_id)?,
        kind: RecordKind::DataChunk,
        security_domain: SecurityDomainId::from_bytes(id()?).map_err(harness_id)?,
        representation: raw_rep(),
        logical_length: payload.len() as u64,
        payload: &payload,
        tlvs: &tlvs,
        staging_lease: StagingLeaseId::from_bytes(id()?).map_err(harness_id)?,
    };
    let batch = WriteBatch {
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records: &[rec],
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
    };
    let receipt = match block_on(pool.write_records(&scope(StoreOps::WRITE)?, batch)) {
        Ok(mut r) if r.len() == 1 => r.remove(0),
        Ok(_) => return Ok(refused("write", "receipt-count".into())),
        Err(e) => return Ok(refused("write", check_of(&e))),
    };
    let mut buf = vec![0u8; usize::try_from(receipt.stored_length).unwrap_or(usize::MAX)];
    let req = ReadRequest {
        record_id: receipt.record_id,
        security_domain: receipt.security_domain,
        locator: receipt.locator,
        range: None,
    };
    match block_on(pool.read_record(&scope(StoreOps::READ)?, req, &mut buf)) {
        Ok(got) if got.payload[..] == payload[..] => Ok(Observed {
            stage: "adopted",
            check: None,
        }),
        Ok(_) => Ok(refused("read", "payload-differs".into())),
        Err(e) => Ok(refused("read", check_of(&e))),
    }
}

fn open_case(f: &Flags) -> Result<bool, Fail> {
    only(f, &["case", "expect", "report", "fs-uuid-of"])?;
    let case = need(f, "case")?;
    let want_text = need(f, "expect")?;
    let want = expect(want_text)?;
    let fx = fixture(need(f, "report")?)?;
    let reg_fs_uuid = match f.get("fs-uuid-of") {
        Some(p) => fixture(p)?.fs_uuid,
        None => fx.fs_uuid,
    };
    let mount = Path::new(&fx.mount);
    let before = walk(mount)?;
    let got = run_open(&fx, reg_fs_uuid)?;
    let after = walk(mount)?;
    let pass = verdict(&want, &got, before, after);
    println!(
        "{}",
        serde_json::json!({
            "case": case,
            "expect": want_text,
            "stage": got.stage,
            "check": got.check,
            "files_before": before,
            "files_after": after,
            "verdict": if pass { "pass" } else { "fail" },
            "label": "development-only loop image (D24)",
        })
    );
    Ok(pass)
}

/// The fixture pool tree, development-only, then its report on stdout. Refuses an existing `nv-stx`.
fn init_case(f: &Flags) -> Result<bool, Fail> {
    only(
        f,
        &[
            "mount",
            "cluster",
            "node",
            "pool",
            "fs-uuid",
            "tenant",
            "namespace",
            "allocation",
            "generation",
        ],
    )?;
    let mount = need(f, "mount")?;
    if !mount.starts_with('/') {
        return Err(Fail::Usage("--mount: not an absolute path".into()));
    }
    let cluster: ClusterId = typed(f, "cluster")?;
    let node: NodeId = typed(f, "node")?;
    let pool_id: PoolId = typed(f, "pool")?;
    let tenant: TenantId = typed(f, "tenant")?;
    let namespace: NamespaceId = typed(f, "namespace")?;
    let allocation: AllocationId = typed(f, "allocation")?;
    let generation: u64 = need(f, "generation")?
        .parse()
        .map_err(|_| Fail::Usage("--generation: not a number".into()))?;
    let fs_uuid =
        uuid16(need(f, "fs-uuid")?).ok_or_else(|| Fail::Usage("--fs-uuid: not a UUID".into()))?;
    let rng = SystemRandom::new();
    let rand = || random16(&rng).ok_or_else(|| Fail::Harness("random source".into()));
    let pool = PoolDescriptorV1 {
        optional_features: 0,
        cluster_id: *cluster.as_bytes(),
        node_id: *node.as_bytes(),
        pool_id: *pool_id.as_bytes(),
        fs_uuid,
        media_class: MediaClass::Nvme,
        // SEAM-04 INV-PF-42: a fixture on host-exported storage is development-only with flush profile 99
        qualification: Qualification::DevelopmentOnly,
        record_alignment: RECORD_ALIGNMENT,
        check_block_size: CHECK_BLOCK_SIZE,
        flush_profile: FlushProfile::DevelopmentUnqualified,
        clone_policy: ClonePolicy::ReflinkBannedInCode,
        pool_generation: 1,
        device_identity_kind: 0,
        device_identity: Vec::new(),
        provisioning_policy_id: rand()?,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    };
    let alloc = AllocationDescriptorV1 {
        optional_features: 0,
        xfs_project_id: 0,
        allocation_id: *allocation.as_bytes(),
        pool_id: pool.pool_id,
        tenant_id: *tenant.as_bytes(),
        namespace_id: *namespace.as_bytes(),
        allocation_generation: generation,
        segment_generation_reserved_to: RESERVED_TO,
        state: AllocationState::Active,
        granted_by_capability: rand()?,
        descriptor_seq: 1,
        tlvs: Vec::new(),
    };
    let io = |what: &str, e: std::io::Error| Fail::Harness(format!("init: {what}: {e}"));
    let root = Path::new(mount).join(POOL_ROOT);
    // never over an existing tree: a fixture is written once, on a fresh filesystem
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .map_err(|e| io(POOL_ROOT, e))?;
    let pool_bytes = encode_pool_descriptor(&pool)
        .map_err(|_| Fail::Harness("init: POOL.desc does not encode".into()))?;
    let alloc_bytes = encode_allocation_descriptor(&alloc)
        .map_err(|_| Fail::Harness("init: ALLOC.desc does not encode".into()))?;
    let adir = root.join(allocation_dir(allocation.as_bytes()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&adir)
        .map_err(|e| io("allocation directory", e))?;
    std::fs::write(adir.join("ALLOC.desc"), alloc_bytes).map_err(|e| io("ALLOC.desc", e))?;
    // POOL.desc last, as adoption writes it (§3.4): a tree without it is not a pool
    std::fs::write(root.join("POOL.desc"), pool_bytes).map_err(|e| io("POOL.desc", e))?;
    println!(
        "{}",
        serde_json::json!({
            "mount": mount,
            "cluster": cluster.to_string(),
            "node": node.to_string(),
            "pool": pool_id.to_string(),
            "fs_uuid": hex(&fs_uuid),
            "allocations": [{
                "tenant": tenant.to_string(),
                "namespace": namespace.to_string(),
                "generation": generation,
                "allocation": allocation.to_string(),
            }],
            "label": "s012-t3 fixture, development-only",
        })
    );
    Ok(true)
}

fn discover_case(f: &Flags) -> Result<bool, Fail> {
    only(
        f,
        &["cluster", "mount", "declared", "expect-class", "expect"],
    )?;
    let cluster: ClusterId = typed(f, "cluster")?;
    let records = discover_host(&HostRoots::card(), *cluster.as_bytes())
        .map_err(|e| Fail::Harness(format!("discovery failed: {}", check_of(&e))))?;
    for r in &records {
        println!(
            "{}",
            serde_json::json!({
                "mount": r.mount_ref,
                "class": class_text(r.attachment.class()),
                "attachment": format!("{:?}", r.attachment),
                "qualification": format!("{:?}", r.qualification),
                "excluded": r.excluded.is_some(),
            })
        );
    }
    let Some(m) = f.get("mount") else {
        return Ok(true);
    };
    let declared = class(need(f, "declared")?)?;
    let want_class = need(f, "expect-class")?;
    let want = need(f, "expect")?;
    let observed = records
        .iter()
        .find(|r| r.mount_ref == *m)
        .map(|r| class_text(r.attachment.class()));
    let result = match check_attachment(declared, Path::new(m), &records) {
        Ok(_) => "ok".to_owned(),
        Err(r) => format!("refused:{}", r.as_str()),
    };
    let pass = observed == Some(want_class) && result == want;
    println!(
        "{}",
        serde_json::json!({
            "case": "classification",
            "mount": m,
            "declared": class_text(declared),
            "observed_class": observed,
            "result": result,
            "verdict": if pass { "pass" } else { "fail" },
        })
    );
    Ok(pass)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("pool-negatives-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn flags_take_one_value_each_and_never_repeat() {
        let (m, f) = parse(&argv("open --case p0 --expect adopted")).unwrap();
        assert_eq!((m.as_str(), f.len()), ("open", 2));
        assert!(parse(&argv("open --case a --case b")).is_err());
        assert!(parse(&argv("open --case")).is_err());
        assert!(parse(&argv("open case")).is_err());
        assert!(parse(&[]).is_err());
        assert!(only(&f, &["case"]).is_err(), "an unknown flag is refused");
    }

    #[test]
    fn expect_names_a_stage_and_optional_checks() {
        assert_eq!(
            expect("refused-open:MountMismatch|PoolRootUnusable").unwrap(),
            Expect {
                stage: "open",
                checks: vec!["MountMismatch".into(), "PoolRootUnusable".into()]
            }
        );
        assert_eq!(expect("adopted").unwrap().stage, "adopted");
        for bad in [
            "adopted:X",
            "refused-open:",
            "refused-open:A|",
            "refused",
            "open",
        ] {
            assert!(expect(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_verdict_needs_the_stage_the_check_and_no_write_on_a_refusal() {
        let at = |stage, c: &str| Observed {
            stage,
            check: Some(c.into()),
        };
        let want = expect("refused-open:FsUuid").unwrap();
        assert!(verdict(&want, &at("open", "FsUuid"), 3, 3));
        assert!(!verdict(&want, &at("open", "Pool"), 3, 3), "another check");
        assert!(
            !verdict(&want, &at("open", "FsUuid"), 3, 4),
            "a refusal that wrote"
        );
        let adopted = Observed {
            stage: "adopted",
            check: None,
        };
        assert!(
            !verdict(&want, &adopted, 3, 9),
            "a negative that adopted fails"
        );
        assert!(verdict(&expect("adopted").unwrap(), &adopted, 3, 9));
        let w = expect("refused-write:PF_OWNERSHIP_MISMATCH").unwrap();
        assert!(verdict(&w, &at("write", "PF_OWNERSHIP_MISMATCH"), 2, 2));
        assert!(!verdict(&w, &at("write", "PF_OWNERSHIP_MISMATCH"), 2, 5));
        assert!(!verdict(&w, &at("open", "PF_OWNERSHIP_MISMATCH"), 2, 2));
    }

    #[test]
    fn uuids_take_the_dashed_or_the_hex_form_only() {
        // the bad forms are built from the listed synthetic UUID, so no unlisted identifier-shaped literal appears
        // (test_redact.py, CP-014 synthetic list)
        let hex = "3f1c2d4e5a6b4c7d8e9fa0b1c2d3e4f5";
        let dashed = "3f1c2d4e-5a6b-4c7d-8e9f-a0b1c2d3e4f5";
        let want = uuid16(hex).unwrap();
        assert_eq!(uuid16(dashed), Some(want));
        let short = hex.strip_suffix('5').unwrap();
        let bad_dashes = format!("{}-", dashed.replacen("-5a6b-", "-5a6b", 1));
        let non_hex = format!("{}z", dashed.strip_suffix('5').unwrap());
        for bad in [bad_dashes.as_str(), short, non_hex.as_str(), ""] {
            assert_eq!(uuid16(bad), None, "{bad}");
        }
    }

    /// `init` writes the tree CP-014 reads (`nv-stx/POOL.desc`, the allocation's `ALLOC.desc`), its report is what
    /// `open` reads back, and a second `init` refuses the existing tree.
    #[test]
    fn init_writes_a_fixture_open_can_read_and_never_over_an_existing_tree() {
        let d = tmp("init");
        let id = |pfx: &str| format!("{pfx}_0123456789abcdefghjkmnpqrs");
        let line = format!(
            "init --mount {} --cluster {} --node {} --pool {} --fs-uuid 3f1c2d4e-5a6b-4c7d-8e9f-a0b1c2d3e4f5 \
--tenant {} --namespace {} --allocation {} --generation 1",
            d.display(),
            id("cl"),
            id("nd"),
            id("pl"),
            id("tn"),
            id("ns"),
            id("al")
        );
        let (_, f) = parse(&argv(&line)).unwrap();
        assert!(init_case(&f).unwrap());
        let root = d.join(POOL_ROOT);
        let al: AllocationId = id("al").parse().unwrap();
        assert!(root.join("POOL.desc").is_file());
        assert!(
            root.join(allocation_dir(al.as_bytes()))
                .join("ALLOC.desc")
                .is_file()
        );
        let pd = nv_stx_format::desc::decode_pool_descriptor(
            &std::fs::read(root.join("POOL.desc")).unwrap(),
            nv_stx_format::record::DecodeOptions::default(),
        )
        .unwrap();
        assert_eq!(pd.qualification, Qualification::DevelopmentOnly);
        assert_eq!(hex(&pd.fs_uuid), "3f1c2d4e5a6b4c7d8e9fa0b1c2d3e4f5");
        assert!(
            matches!(init_case(&f), Err(Fail::Harness(_))),
            "an existing tree"
        );
        // the report shape `fixture` reads
        let r = d.join("r.json");
        let report = serde_json::json!({
            "mount": d.to_str().unwrap(), "cluster": id("cl"), "node": id("nd"), "pool": id("pl"),
            "fs_uuid": "3f1c2d4e5a6b4c7d8e9fa0b1c2d3e4f5",
            "allocations": [{ "tenant": id("tn"), "namespace": id("ns"), "generation": 1, "allocation": id("al") }],
        });
        std::fs::write(&r, format!("{report}\n")).unwrap();
        let fx = fixture(r.to_str().unwrap()).unwrap();
        assert_eq!((fx.fs_uuid, fx.generation), (pd.fs_uuid, 1));
        std::fs::write(&r, "{}").unwrap();
        assert!(matches!(
            fixture(r.to_str().unwrap()),
            Err(Fail::Harness(_))
        ));
        // a plain directory is not a mount: the real open refuses it with nothing written
        let before = walk(&d).unwrap();
        let got = run_open(&fx, fx.fs_uuid).unwrap();
        assert_eq!(got.stage, "open", "{got:?}");
        assert_eq!(walk(&d).unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The root driver's fixed fixture IDs are canonical IDs of their kinds (`init` would refuse them on the card).
    #[test]
    fn the_driver_ids_parse() {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/benchmarks/m0/runs/s012-t3-loop-negatives.sh");
        let text = std::fs::read_to_string(script).unwrap();
        let val = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .unwrap_or_else(|| panic!("{k} missing"))
                .to_owned()
        };
        assert!(val("CL").parse::<ClusterId>().is_ok());
        assert!(val("ND").parse::<NodeId>().is_ok());
        for k in ["PL_A", "PL_B"] {
            assert!(val(k).parse::<PoolId>().is_ok(), "{k}");
        }
        for k in ["AL_A", "AL_B"] {
            assert!(val(k).parse::<AllocationId>().is_ok(), "{k}");
        }
        assert_ne!(val("PL_A"), val("PL_B"));
        assert_ne!(val("AL_A"), val("AL_B"));
        assert!(val("TN").parse::<TenantId>().is_ok());
        assert!(val("NS").parse::<NamespaceId>().is_ok());
    }

    #[test]
    fn the_walk_counts_every_entry_and_a_missing_path_is_zero() {
        let d = tmp("walk");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        std::fs::write(d.join("a/b/f"), b"x").unwrap();
        assert_eq!(walk(&d).unwrap(), 3);
        assert_eq!(walk(&d.join("absent")).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
