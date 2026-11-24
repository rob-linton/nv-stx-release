//! The bed's command line over CP-014's library adoption (`nv_stx_cp_014_xfs_store::adopt`, q192 G5 PR1): draw the
//! bed stand-in IDs, build the request from the flags, call `adopt`, report. Every check, write and refusal is the
//! library's (SEAM-04 §3.4-§3.6); this file adds only what is bed-specific: the IDs drawn here, the one-line JSON
//! report and the exit codes.

use std::collections::BTreeSet;

use nv_stx_cp_014_xfs_store::adopt::{
    self, AdoptOutcome, AdoptRequest, AllocationRequest, HostView, Refusal, RefusalKind, hex16,
};
use nv_stx_types::id::AllocationId;

use crate::args::{self, Args};

/// The three bed-drawn identity kinds (plan §7a): one provisioning-policy stand-in, and per allocation its ID and a
/// `granted_by_capability` stand-in that names no capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DrawnIds {
    pub(crate) provisioning_policy: [u8; 16],
    /// `(allocation_id, granted_by_capability)` per requested allocation, in order.
    pub(crate) allocations: Vec<([u8; 16], [u8; 16])>,
}

fn refuse(kind: RefusalKind, detail: &str) -> Refusal {
    Refusal {
        kind,
        detail: detail.to_string(),
    }
}

/// At most this many draws per ID. A healthy source returns all zeros with probability 2^-128 per draw, so reaching
/// the cap means the source is broken, and that refuses.
pub(crate) const MAX_DRAWS: usize = 8;

/// 16 random bytes, drawn again while all zero (SEAM-02 INV-DM-24: an all-zero ID is invalid), at most `MAX_DRAWS`
/// times.
pub(crate) fn draw16(
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> Result<[u8; 16], Refusal> {
    for _ in 0..MAX_DRAWS {
        let mut b = [0u8; 16];
        fill(&mut b)
            .map_err(|()| refuse(RefusalKind::RandomFailed, "the OS random source failed"))?;
        if b != [0u8; 16] {
            return Ok(b);
        }
    }
    Err(refuse(
        RefusalKind::RandomFailed,
        "the OS random source returned only zeros",
    ))
}

/// Draws every ID before any write (plan §7a condition 2: OS random bytes only, never derived from a name, the time
/// or a counter). A duplicate among them refuses.
pub(crate) fn draw(
    n: usize,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> Result<DrawnIds, Refusal> {
    let provisioning_policy = draw16(fill)?;
    let mut allocations = Vec::with_capacity(n);
    for _ in 0..n {
        allocations.push((draw16(fill)?, draw16(fill)?));
    }
    let mut seen = BTreeSet::from([provisioning_policy]);
    for (a, c) in &allocations {
        if !seen.insert(*a) || !seen.insert(*c) {
            return Err(refuse(RefusalKind::RandomFailed, "two drawn IDs are equal"));
        }
    }
    Ok(DrawnIds {
        provisioning_policy,
        allocations,
    })
}

/// The library request: every field has one source, the flags or the drawn IDs. No device identity kind is
/// registered (§3.10), so none is invented (plan §7 Q4).
pub(crate) fn request(args: &Args, ids: &DrawnIds) -> Result<AdoptRequest, Refusal> {
    if ids.allocations.len() != args.allocations.len() {
        return Err(refuse(
            RefusalKind::RandomFailed,
            "drawn IDs do not match the allocations",
        ));
    }
    let allocations = args
        .allocations
        .iter()
        .zip(&ids.allocations)
        .map(|(a, (id, cap))| {
            Ok(AllocationRequest {
                allocation: AllocationId::from_bytes(*id).map_err(|_| {
                    refuse(RefusalKind::RandomFailed, "a drawn allocation ID is zero")
                })?,
                tenant: a.tenant,
                namespace: a.namespace,
                generation: a.generation,
                // a bed stand-in for the §3.6 audit link: no capability stands behind it and nothing reads it as
                // authority
                granted_by_capability: *cap,
            })
        })
        .collect::<Result<_, Refusal>>()?;
    Ok(AdoptRequest {
        mount: args.mount.clone(),
        cluster: args.cluster,
        node: args.node,
        pool: args.pool,
        fs_uuid: args.fs_uuid,
        attachment: args.attachment,
        device_identity_kind: 0,
        device_identity: Vec::new(),
        provisioning_policy_id: ids.provisioning_policy,
        allocations,
    })
}

/// `adopt`, or (PILOT, `--plain-dir yes`, a bed-plain-dir build only) the bed's plain-directory adoption.
pub(crate) fn adopt_for(
    args: &Args,
    req: &AdoptRequest,
    host: &HostView,
) -> Result<AdoptOutcome, Refusal> {
    #[cfg(feature = "bed-plain-dir")]
    if args.plain_dir {
        return adopt::adopt_bed_plain_dir(req, host);
    }
    // the parser accepts --plain-dir only in a bed-plain-dir build
    #[cfg(not(feature = "bed-plain-dir"))]
    let _ = args.plain_dir;
    adopt::adopt(req, host)
}

/// The one-line JSON report: IDs only, the mount escaped, and the bed labels (plan §7a condition 3).
pub(crate) fn report_json(args: &Args, ids: &DrawnIds, rep: &AdoptOutcome) -> String {
    let allocations: Vec<serde_json::Value> = args
        .allocations
        .iter()
        .zip(&ids.allocations)
        .map(|(a, (id, cap))| {
            serde_json::json!({
                "tenant": a.tenant.to_string(),
                "namespace": a.namespace.to_string(),
                "generation": a.generation,
                "allocation": AllocationId::from_bytes(*id).map(|x| x.to_string()).unwrap_or_default(),
                "granted_by_capability": hex16(cap),
            })
        })
        .collect();
    serde_json::json!({
        "mount": args.mount,
        "cluster": args.cluster.to_string(),
        "node": args.node.to_string(),
        "pool": args.pool.to_string(),
        "fs_uuid": hex16(&args.fs_uuid),
        "media_class": format!("{:?}", rep.media),
        "attachment_observed": format!("{:?}", rep.attachment),
        "warnings": rep.warnings,
        "provisioning_policy_id": hex16(&ids.provisioning_policy),
        "allocations": allocations,
        "ids_drawn_by": "bed-pool-init (bed stand-in; not the SEAM-02 issuers; granted_by_capability and \
provisioning_policy_id name no capability or policy)",
        "label": "bed-only development-only",
    })
    .to_string()
}

/// What `main` prints and returns: the exit code (0 written, 1 refused, 2 usage), stdout and stderr (each one line
/// or empty).
pub(crate) struct CliOutput {
    pub(crate) code: u8,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

fn refused(r: &Refusal) -> CliOutput {
    CliOutput {
        code: 1,
        stdout: String::new(),
        stderr: format!("bed-pool-init: refused ({}): {}", r.kind.as_str(), r.detail),
    }
}

/// The whole command after argument decoding: parse, draw every ID before any write, adopt, report.
pub(crate) fn cli(
    argv: &[String],
    host: &HostView,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), ()>,
) -> CliOutput {
    let args = match args::parse(argv) {
        Ok(a) => a,
        Err(e) => {
            return CliOutput {
                code: 2,
                stdout: String::new(),
                stderr: format!("bed-pool-init: {e}\n{}", args::USAGE),
            };
        }
    };
    // every ID is drawn before any write; a random-source failure refuses with nothing written
    let ids = match draw(args.allocations.len(), fill) {
        Ok(ids) => ids,
        Err(r) => return refused(&r),
    };
    let outcome = request(&args, &ids).and_then(|req| adopt_for(&args, &req, host));
    match outcome {
        Ok(rep) => CliOutput {
            code: 0,
            stdout: report_json(&args, &ids, &rep),
            stderr: String::new(),
        },
        Err(r) => refused(&r),
    }
}

#[cfg(test)]
#[path = "init_tests.rs"]
mod tests;
