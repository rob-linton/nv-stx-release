//! The quorum gate of a third-party-runtime (TiKV or PD) member roll (OQ-D0-17 (B) slice 1; SEAM-19 §3.19 step (2);
//! design note `PLANS/implementation/notes/OQ-D0-17-B-third-party-runtime-rolling-upgrade.md` §2 step 2).
//!
//! - **Target** ([`roll_target`]). The staged release's kept manifest (the bytes the verifier admitted, re-hashed
//!   against the digest) must list exactly one of [`PD_UNIT`] and [`TIKV_UNIT`] in `units[]`, the shape of
//!   `service_upgrades::data_role`. Neither or both is a validation refusal, never a guess.
//! - **View.** PD's view of the metadata cluster comes from the CP-019 broker in nv-stx-storage, over the agent's
//!   existing client of `storage.broker.local` (the search's, `super::super::search::BrokerClient`): the scope-free
//!   meta-health read (`nv_stx_metadata::broker::BrokerCall::MetaHealth`), which CP-019 answers from PD with its own
//!   meta-plane credential. The agent holds no meta-plane identity and never dials PD or TiKV (SEAM-13 INV-ID-25: only
//!   the broker, TiKV and PD hold one). No socket, a refused connection, a timeout ([`super::super::search::CALL_TIMEOUT`]
//!   per read and write, above storage's 1 s call bound), a malformed answer, an answer of another kind or a refusal
//!   is no view, and so `Unknown`. A node with no storage process, or a storage with no META host (no socket), is the
//!   same case.
//! - **Local identity.** The member to restart is this node's own. It is found by matching the advertised host of each
//!   PD member's client URLs, and of each store's address, against this node's own interface addresses
//!   ([`local_addrs`]: the IPv4 `LOCAL` host routes of `/proc/net/fib_trie` and the IPv6 addresses of
//!   `/proc/net/if_inet6`), loopback included (so a one-host bed matches). Only IP literals match: a DNS name is never
//!   resolved, so a member advertised by name matches nothing. The verdict needs exactly one local PD member (for a PD
//!   target) or one local store (for a TiKV target); none or several is `Unknown`. On one host running several members
//!   of the same kind (a multi-member test bed) every member matches, so such a roll is always refused.
//! - **Verdict.** SEAM-11's pure member-roll verdict (`nv_stx_topology::meta_quorum`): `Safe`, `Unsafe(reason)` or
//!   `Unknown(reason)`; the caller treats `Unknown` as unsafe.
//!
//! This module only reads and judges: `service_upgrades::plan` refuses `DEP_ROLL_QUORUM_UNSAFE` on `Unsafe` or
//! `Unknown` and journals the plan on `Safe`; the roll itself (slice 3) is `super::meta_roll`, which reads the gate
//! again before its drain. Nothing here restarts, drains or writes anything.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use nv_stx_metadata::broker::{self, BrokerAnswer, MetaHealth, MetaHealthRequest, RollMember};
use nv_stx_topology::meta_quorum::{
    MemberHealth, MetaQuorumView, MetaRollTarget, StoreHealth, Verdict, meta_roll_verdict,
};
use nv_stx_types::ArtifactDigest;

use super::PackageHost;
use crate::mgmt::search::{BrokerClient, CALL_TIMEOUT};

/// The PD member's unit, which a PD release's manifest lists (SEAM-19 §3.2).
pub(crate) const PD_UNIT: &str = "nv-stx-pd.service";
/// The TiKV store's unit, which a TiKV release's manifest lists (SEAM-19 §3.2).
pub(crate) const TIKV_UNIT: &str = "nv-stx-tikv.service";

/// The IPv4 routing table, whose `LOCAL` host routes are this node's IPv4 addresses.
const FIB_TRIE: &str = "/proc/net/fib_trie";
/// This node's IPv6 addresses.
const IF_INET6: &str = "/proc/net/if_inet6";
/// The most bytes read of either file.
const MAX_PROC_BYTES: u64 = 4 << 20;

/// The target a release's `units[]` names: exactly one of [`PD_UNIT`] and [`TIKV_UNIT`].
///
/// # Errors
/// Neither or both (the text names which).
pub(crate) fn target_of_units(units: &[String]) -> Result<MetaRollTarget, String> {
    let pd = units.iter().any(|u| u == PD_UNIT);
    let tikv = units.iter().any(|u| u == TIKV_UNIT);
    match (pd, tikv) {
        (true, false) => Ok(MetaRollTarget::Pd),
        (false, true) => Ok(MetaRollTarget::Tikv),
        (true, true) => Err(format!(
            "the release lists both {PD_UNIT} and {TIKV_UNIT}: its member is ambiguous"
        )),
        (false, false) => Err(format!(
            "the release lists neither {PD_UNIT} nor {TIKV_UNIT}: it is no third-party-runtime member's release"
        )),
    }
}

/// The target of the staged release `digest`, read from its kept manifest (`PackageHost::kept_units`).
///
/// # Errors
/// The manifest is missing or does not hash to its digest, or [`target_of_units`] refuses it.
pub(crate) fn roll_target(
    p: &PackageHost,
    digest: &ArtifactDigest,
) -> Result<MetaRollTarget, String> {
    let Some(units) = p.kept_units(digest) else {
        return Err("the release's kept manifest is missing or does not hash to its digest".into());
    };
    target_of_units(&units)
}

/// The IP literal a PD client URL (`scheme://host:port[/path]`) or a store address (`host:port`) advertises; `None`
/// for a DNS name or anything else (never resolved).
pub(crate) fn host_ip(url_or_addr: &str) -> Option<IpAddr> {
    let rest = url_or_addr
        .split_once("://")
        .map_or(url_or_addr, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Ok(sa) = authority.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    // a host without a port
    authority
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .ok()
}

/// The IPv4 addresses of `/proc/net/fib_trie`'s text: each address whose next line is a `/32 host LOCAL` route.
pub(crate) fn parse_fib_trie(text: &str) -> BTreeSet<IpAddr> {
    let mut out = BTreeSet::new();
    let mut last: Option<IpAddr> = None;
    for line in text.lines() {
        let l = line.trim();
        if let Some(a) = l.strip_prefix("|-- ") {
            last = a.trim().parse::<IpAddr>().ok();
        } else if l.starts_with("/32 host LOCAL")
            && let Some(ip) = last
        {
            out.insert(ip);
        }
    }
    out
}

/// The IPv6 addresses of `/proc/net/if_inet6`'s text: the first field of each line, 32 hex digits.
pub(crate) fn parse_if_inet6(text: &str) -> BTreeSet<IpAddr> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|h| h.len() == 32)
        .filter_map(|h| u128::from_str_radix(h, 16).ok())
        .map(|v| IpAddr::V6(Ipv6Addr::from(v)))
        .collect()
}

fn read_proc(path: &str) -> Result<String, String> {
    use std::io::Read as _;
    let mut s = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PROC_BYTES).read_to_string(&mut s))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(s)
}

/// This node's own interface addresses (module docs, "Local identity"); loopback is matched by [`is_local`] itself.
///
/// # Errors
/// Neither file could be read.
pub(crate) fn local_addrs() -> Result<BTreeSet<IpAddr>, String> {
    let v4 = read_proc(FIB_TRIE).map(|t| parse_fib_trie(&t));
    let v6 = read_proc(IF_INET6).map(|t| parse_if_inet6(&t));
    match (v4, v6) {
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        (a, b) => Ok(a
            .unwrap_or_default()
            .into_iter()
            .chain(b.unwrap_or_default())
            .collect()),
    }
}

/// Whether `ip` is this node's: a loopback address, or one of `addrs`.
pub(crate) fn is_local(ip: IpAddr, addrs: &BTreeSet<IpAddr>) -> bool {
    ip.is_loopback() || addrs.contains(&ip)
}

/// The verdict's input from the broker's view, each member and store marked local by `local`.
pub(crate) fn view_of(h: &MetaHealth, local: impl Fn(IpAddr) -> bool) -> MetaQuorumView {
    let is = |s: &str| host_ip(s).is_some_and(&local);
    MetaQuorumView {
        members: h
            .members
            .iter()
            .map(|m| MemberHealth {
                local: m.client_urls.iter().any(|u| is(u)),
                healthy: m.healthy,
            })
            .collect(),
        stores: h
            .stores
            .iter()
            .map(|s| StoreHealth {
                local: is(&s.address),
                up: s.up,
            })
            .collect(),
        max_replicas: h.max_replicas,
        down_peer_regions: h.down_peer_regions,
        miss_peer_regions: h.miss_peer_regions,
        // the meta-health read carries no roll evidence; the roll's own gate adds its MetaRoll hold's count
        other_rolls: 0,
    }
}

/// The verdict on restarting this node's `target` member: PD's view through `broker` (none attached is `Unknown`),
/// judged with this node's addresses `addrs` (unreadable is `Unknown`). Blocking: it waits for the broker.
pub(crate) fn assess(
    broker_client: Option<&Arc<dyn BrokerClient>>,
    target: MetaRollTarget,
    addrs: impl FnOnce() -> Result<BTreeSet<IpAddr>, String>,
) -> Verdict {
    let Some(client) = broker_client else {
        return Verdict::Unknown("no CP-019 broker client is attached".into());
    };
    let view = match read_health(client.as_ref()) {
        Ok(v) => v,
        Err(why) => return Verdict::Unknown(why),
    };
    let addrs = match addrs() {
        Ok(a) => a,
        Err(why) => return Verdict::Unknown(format!("this node's addresses: {why}")),
    };
    meta_roll_verdict(target, &view_of(&view, |ip| is_local(ip, &addrs)))
}

/// PD's view through the broker's meta-health read (module docs, "View"). Blocking.
///
/// # Errors
/// No answer, a refusal, or an answer that does not decode (the text names which).
pub(crate) fn read_health(client: &dyn BrokerClient) -> Result<MetaHealth, String> {
    let request = broker::encode_meta_health_request(&MetaHealthRequest::default());
    let Ok(bytes) = client.call_within(&request, CALL_TIMEOUT) else {
        return Err(
            "the CP-019 broker (storage.broker.local) did not answer: no storage, no META host, or a timeout"
                .into(),
        );
    };
    match broker::decode_health_answer(&bytes) {
        Ok(BrokerAnswer::Health(h)) => Ok(h),
        Ok(BrokerAnswer::Refused(code)) => Err(format!(
            "the CP-019 broker refused the meta-health read ({code})"
        )),
        Ok(_) | Err(_) => Err("the CP-019 broker's meta-health answer did not decode".into()),
    }
}

/// This node's `target` member as PD names it (OQ-D0-17 (B) slice 3): the one store (TiKV) or PD member whose
/// advertised host `local` accepts, by store ID or member name.
///
/// # Errors
/// None or several match (the text names how many).
pub(crate) fn local_member(
    h: &MetaHealth,
    target: MetaRollTarget,
    local: impl Fn(IpAddr) -> bool,
) -> Result<RollMember, String> {
    let is = |s: &str| host_ip(s).is_some_and(&local);
    let found: Vec<RollMember> = match target {
        MetaRollTarget::Tikv => h
            .stores
            .iter()
            .filter(|s| is(&s.address))
            .map(|s| RollMember::Store(s.id))
            .collect(),
        MetaRollTarget::Pd => h
            .members
            .iter()
            .filter(|m| m.client_urls.iter().any(|u| is(u)))
            .map(|m| RollMember::Pd(m.name.clone()))
            .collect(),
    };
    match <[RollMember; 1]>::try_from(found) {
        Ok([m]) => Ok(m),
        Err(v) => Err(format!(
            "{} local {target:?} members in PD's view, not one",
            v.len()
        )),
    }
}

#[cfg(test)]
mod tests;
