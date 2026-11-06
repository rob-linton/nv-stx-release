//! The command line (pure). Every flag takes exactly one value. A repeated flag (other than `--allocation`), an
//! unknown flag, a missing value or a missing flag is a usage error. Every form is defined and tested here on its own
//! (p10, d10). They match the bed file's pool row (SEAM-03 0.28, CP-019 `bed_source.rs` `bed_mount`,
//! `bed_fs_uuid`, `bed_attachment`), so the operator can copy one into the other; where the two could differ, this
//! tool's rule is the stricter one (the mount: no control characters).

use std::collections::BTreeSet;

use nv_stx_encoded_store::pool::AttachmentClass;
use nv_stx_types::id::{ClusterId, NamespaceId, NodeId, PoolId, TenantId};

/// At most this many allocations per run, one per (tenant, namespace) (plan §7 Q7).
pub(crate) const MAX_ALLOCATIONS: usize = 16;
/// The longest accepted mount path, in bytes (`PATH_MAX - 1`, as the bed row).
pub(crate) const MAX_MOUNT_LEN: usize = 4095;

pub(crate) const USAGE: &str = "usage: bed-pool-init --mount <abs path> --cluster <cl_...> --node <nd_...> --pool <pl_...> \
--fs-uuid <lowercase uuid> --attachment <dpu-pcie|dpu-hba|host-exported> --qualification development-only \
--allocation tenant=<tn_...>,namespace=<ns_...>,generation=<n> [--allocation ...] \
[--plain-dir yes (a bed-plain-dir build only)]";

/// One requested allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AllocSpec {
    pub(crate) tenant: TenantId,
    pub(crate) namespace: NamespaceId,
    pub(crate) generation: u64,
}

/// The parsed command line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Args {
    pub(crate) mount: String,
    pub(crate) cluster: ClusterId,
    pub(crate) node: NodeId,
    pub(crate) pool: PoolId,
    pub(crate) fs_uuid: [u8; 16],
    pub(crate) attachment: AttachmentClass,
    pub(crate) allocations: Vec<AllocSpec>,
    /// PILOT (feature `bed-plain-dir`, `--plain-dir yes`): the mount is a plain directory (no XFS device on the bed);
    /// `gather` skips discovery and the mountinfo, XFS and udev checks. Always false without the feature.
    pub(crate) plain_dir: bool,
}

/// An absolute, normalized path: no `.`, `..` or empty segment (so no `//` and no trailing `/`), at most 4,095 bytes,
/// and (stricter than the bed row) no control character.
pub(crate) fn mount(s: &str) -> Result<String, String> {
    let rest = s.strip_prefix('/').ok_or("--mount: not an absolute path")?;
    if s.len() > MAX_MOUNT_LEN {
        return Err("--mount: longer than 4095 bytes".into());
    }
    if s.chars().any(char::is_control) {
        return Err("--mount: contains a control character".into());
    }
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err("--mount: not normalized (an empty, '.' or '..' segment)".into());
    }
    Ok(s.to_string())
}

/// Lowercase canonical `8-4-4-4-12`, not all zero. CP-014's `probe::parse_uuid` also takes uppercase; the bed row
/// does not, so this is the tool's own check.
pub(crate) fn fs_uuid(s: &str) -> Result<[u8; 16], String> {
    let bad = || "--fs-uuid: not a lowercase 8-4-4-4-12 UUID".to_string();
    let lens: Vec<usize> = s.split('-').map(str::len).collect();
    if lens != [8, 4, 4, 4, 12] {
        return Err(bad());
    }
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if !hex
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(bad());
    }
    let mut out = [0u8; 16];
    for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let txt = std::str::from_utf8(pair).map_err(|_| bad())?;
        *o = u8::from_str_radix(txt, 16).map_err(|_| bad())?;
    }
    if out == [0u8; 16] {
        return Err("--fs-uuid: the nil UUID".into());
    }
    Ok(out)
}

/// `dpu-pcie | dpu-hba | host-exported`; never `unknown` (the bed row's rule).
pub(crate) fn attachment(s: &str) -> Result<AttachmentClass, String> {
    match s {
        "dpu-pcie" => Ok(AttachmentClass::DpuPcie),
        "dpu-hba" => Ok(AttachmentClass::DpuHba),
        "host-exported" => Ok(AttachmentClass::HostExported),
        _ => Err("--attachment: not dpu-pcie, dpu-hba or host-exported".into()),
    }
}

fn generation(s: &str) -> Result<u64, String> {
    let bad = || {
        "--allocation: generation is not a decimal integer >= 1 without a sign or leading zero"
            .to_string()
    };
    // u64::from_str would take a leading '+'; only plain digits, no leading zero
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0') {
        return Err(bad());
    }
    s.parse::<u64>().map_err(|_| bad())
}

/// `tenant=tn_...,namespace=ns_...,generation=<n>`, in that order, no spaces.
pub(crate) fn allocation(s: &str) -> Result<AllocSpec, String> {
    let mut it = s.split(',');
    let mut field = |key: &str| {
        it.next()
            .and_then(|kv| kv.strip_prefix(key))
            .and_then(|kv| kv.strip_prefix('='))
            .ok_or(format!(
                "--allocation: expected {key}=... in order tenant, namespace, generation"
            ))
    };
    let tenant = field("tenant")?;
    let namespace = field("namespace")?;
    let gen_text = field("generation")?;
    if it.next().is_some() {
        return Err("--allocation: more than three fields".into());
    }
    Ok(AllocSpec {
        tenant: tenant
            .parse()
            .map_err(|_| "--allocation: tenant is not a canonical tn_ ID".to_string())?,
        namespace: namespace
            .parse()
            .map_err(|_| "--allocation: namespace is not a canonical ns_ ID".to_string())?,
        generation: generation(gen_text)?,
    })
}

/// Parses the arguments after the program name.
pub(crate) fn parse(argv: &[String]) -> Result<Args, String> {
    const SINGLE: [&str; 7] = [
        "--mount",
        "--cluster",
        "--node",
        "--pool",
        "--fs-uuid",
        "--attachment",
        "--qualification",
    ];
    let mut single: Vec<(&str, &str)> = Vec::new();
    let mut allocs: Vec<&str> = Vec::new();
    let mut plain_dir = false;
    let mut it = argv.iter();
    while let Some(flag) = it.next() {
        let flag = flag.as_str();
        let value = it
            .next()
            .map(String::as_str)
            .ok_or(format!("{flag}: missing value"))?;
        if flag == "--allocation" {
            allocs.push(value);
        } else if flag == "--plain-dir" && cfg!(feature = "bed-plain-dir") {
            // PILOT (XO, 6 Nov 2026): a bed-only plain-directory pool; a build without the feature refuses the flag
            if value != "yes" || plain_dir {
                return Err("--plain-dir: once, with the value yes".into());
            }
            plain_dir = true;
        } else if SINGLE.contains(&flag) {
            if single.iter().any(|(f, _)| *f == flag) {
                return Err(format!("{flag}: given more than once"));
            }
            single.push((flag, value));
        } else {
            return Err(format!("unknown flag {flag:?}"));
        }
    }
    let get = |flag: &str| {
        single
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| *v)
            .ok_or(format!("{flag}: missing"))
    };
    // SEAM-04 INV-PF-42: a bed pool is development-only, never production; no other qualification is accepted
    if get("--qualification")? != "development-only" {
        return Err("--qualification: only development-only is accepted".into());
    }
    if allocs.is_empty() || allocs.len() > MAX_ALLOCATIONS {
        return Err(format!(
            "--allocation: between 1 and {MAX_ALLOCATIONS} required"
        ));
    }
    let mut allocations = Vec::new();
    let mut seen = BTreeSet::new();
    for a in allocs {
        let spec = allocation(a)?;
        if !seen.insert((*spec.tenant.as_bytes(), *spec.namespace.as_bytes())) {
            return Err("--allocation: the same (tenant, namespace) twice".into());
        }
        allocations.push(spec);
    }
    Ok(Args {
        mount: mount(get("--mount")?)?,
        cluster: get("--cluster")?
            .parse()
            .map_err(|_| "--cluster: not a canonical cl_ ID".to_string())?,
        node: get("--node")?
            .parse()
            .map_err(|_| "--node: not a canonical nd_ ID".to_string())?,
        pool: get("--pool")?
            .parse()
            .map_err(|_| "--pool: not a canonical pl_ ID".to_string())?,
        fs_uuid: fs_uuid(get("--fs-uuid")?)?,
        attachment: attachment(get("--attachment")?)?,
        allocations,
        plain_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Literal oracle forms, written out by hand (not produced by this parser): IDs are `<prefix>_` + 26 Crockford
    // base32 characters whose first is 0-7 (the top two bits of the 130-bit value are zero).
    const CL: &str = "cl_01jc8k3m4n5p6q7r8s9t0v1w2x";
    const ND: &str = "nd_01jc8k3m4n5p6q7r8s9t0v1w2y";
    const PL: &str = "pl_01jc8k3m4n5p6q7r8s9t0v1w2z";
    const TN: &str = "tn_01jc8k3m4n5p6q7r8s9t0v1w30";
    const NS: &str = "ns_01jc8k3m4n5p6q7r8s9t0v1w31";
    const NS2: &str = "ns_01jc8k3m4n5p6q7r8s9t0v1w32";
    // A listed synthetic value (test_redact.py CP014_SYNTHETIC), never a real fs UUID.
    const UUID: &str = "01020304-0506-0708-090a-0b0c0d0e0f10";

    fn base() -> Vec<String> {
        [
            "--mount",
            "/mnt/kingston1tb",
            "--cluster",
            CL,
            "--node",
            ND,
            "--pool",
            PL,
            "--fs-uuid",
            UUID,
            "--attachment",
            "host-exported",
            "--qualification",
            "development-only",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
    }

    fn with_alloc(mut v: Vec<String>, spec: &str) -> Vec<String> {
        v.push("--allocation".into());
        v.push(spec.into());
        v
    }

    fn good() -> Vec<String> {
        with_alloc(base(), &format!("tenant={TN},namespace={NS},generation=1"))
    }

    fn replace(flag: &str, value: &str) -> Vec<String> {
        let mut v = good();
        let i = v.iter().position(|a| a == flag).unwrap();
        v[i + 1] = value.into();
        v
    }

    #[test]
    fn p10_the_bed_row_forms_parse() {
        let a = parse(&good()).unwrap();
        assert_eq!(a.mount, "/mnt/kingston1tb");
        assert_eq!(a.cluster.to_string(), CL);
        assert_eq!(a.node.to_string(), ND);
        assert_eq!(a.pool.to_string(), PL);
        // UUID's bytes are 1..=16 in order
        let want: [u8; 16] = std::array::from_fn(|i| u8::try_from(i + 1).unwrap());
        assert_eq!(a.fs_uuid, want);
        assert_eq!(a.attachment, AttachmentClass::HostExported);
        assert_eq!(a.allocations.len(), 1);
        assert_eq!(a.allocations[0].tenant.to_string(), TN);
        assert_eq!(a.allocations[0].namespace.to_string(), NS);
        assert_eq!(a.allocations[0].generation, 1);
        for att in ["dpu-pcie", "dpu-hba"] {
            assert!(parse(&replace("--attachment", att)).is_ok(), "{att}");
        }
        let two = with_alloc(
            good(),
            &format!("tenant={TN},namespace={NS2},generation={}", u64::MAX),
        );
        assert_eq!(parse(&two).unwrap().allocations[1].generation, u64::MAX);
    }

    #[test]
    fn d10_every_malformed_input_is_a_usage_error() {
        let cases: Vec<(&str, Vec<String>)> = vec![
            (
                "uppercase uuid",
                replace("--fs-uuid", "01020304-0506-0708-090A-0B0C0D0E0F10"),
            ),
            (
                "nil uuid",
                replace("--fs-uuid", "00000000-0000-0000-0000-000000000000"),
            ),
            (
                "short uuid",
                replace("--fs-uuid", "1020304-0506-0708-090a-0b0c0d0e0f10"),
            ),
            ("unknown attachment", replace("--attachment", "unknown")),
            ("host-pcie attachment", replace("--attachment", "host-pcie")),
            ("production", replace("--qualification", "production")),
            ("unqualified", replace("--qualification", "unqualified")),
            ("nd_ as pool", replace("--pool", ND)),
            ("pl_ as node", replace("--node", PL)),
            ("relative mount", replace("--mount", "mnt/x")),
            ("root mount", replace("--mount", "/")),
            ("double slash", replace("--mount", "/mnt//x")),
            ("dot segment", replace("--mount", "/mnt/./x")),
            ("dotdot segment", replace("--mount", "/mnt/../x")),
            ("trailing slash", replace("--mount", "/mnt/x/")),
            ("control char", replace("--mount", "/mnt/x\ny")),
            (
                "too long",
                replace("--mount", &format!("/{}", "a".repeat(MAX_MOUNT_LEN))),
            ),
            (
                "generation 0",
                with_alloc(base(), &format!("tenant={TN},namespace={NS},generation=0")),
            ),
            (
                "generation +1",
                with_alloc(base(), &format!("tenant={TN},namespace={NS},generation=+1")),
            ),
            (
                "generation 01",
                with_alloc(base(), &format!("tenant={TN},namespace={NS},generation=01")),
            ),
            (
                "wrong order",
                with_alloc(base(), &format!("namespace={NS},tenant={TN},generation=1")),
            ),
            (
                "space",
                with_alloc(base(), &format!("tenant={TN}, namespace={NS},generation=1")),
            ),
            (
                "extra field",
                with_alloc(
                    base(),
                    &format!("tenant={TN},namespace={NS},generation=1,x=2"),
                ),
            ),
            (
                "ns as tenant",
                with_alloc(base(), &format!("tenant={NS},namespace={NS},generation=1")),
            ),
            (
                "duplicate pair",
                with_alloc(good(), &format!("tenant={TN},namespace={NS},generation=2")),
            ),
            ("no allocation", base()),
            ("unknown flag", {
                let mut v = good();
                v.extend(["--force".into(), "1".into()]);
                v
            }),
            ("repeated flag", {
                let mut v = good();
                v.extend(["--pool".into(), PL.into()]);
                v
            }),
            ("missing value", {
                let mut v = good();
                v.push("--node".into());
                v
            }),
            ("missing flag", good()[2..].to_vec()),
        ];
        for (what, argv) in cases {
            assert!(parse(&argv).is_err(), "{what} was accepted");
        }
        let mut seventeen = base();
        for i in 0..17u8 {
            let ns = format!("ns_01jc8k3m4n5p6q7r8s9t0v1w{:02}", 40 + i);
            seventeen = with_alloc(
                seventeen,
                &format!("tenant={TN},namespace={ns},generation=1"),
            );
        }
        assert!(parse(&seventeen).unwrap_err().contains("between 1 and 16"));
        // the paired positive: 16 distinct allocations are accepted
        let sixteen: Vec<String> = seventeen[..seventeen.len() - 2].to_vec();
        assert_eq!(parse(&sixteen).unwrap().allocations.len(), 16);
    }
}
