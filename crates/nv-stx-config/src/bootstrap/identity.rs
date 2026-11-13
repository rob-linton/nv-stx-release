//! `[identity]` of `node.toml` (S4.17, WP-D3-17; XO ruling and the SEAM-19 owner's conditions of 13 November 2026):
//! the SEAM-13 trust inputs of a KMS card's `KmsAdmin` relay on `agent.mgmt`. The key names are storage's
//! (`identity.store.root_spki_sha256`, `identity.store.trust_bundle`, `identity.feed.*`, `identity.max_clock_skew_s`).
//!
//! **Never fatal (owner's rule 1).** Unlike every other table of this file, nothing under `[identity]` fails the parse:
//! a wrong type, a bad value, a missing required key or an unknown key (storage's `metadata_trust_bundle` included) is
//! held as [`IdentityInput::Refused`] with its dotted path, and the agent starts with the relay closed. An error
//! directly under `[identity]` refuses both inputs.

use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use nv_stx_types::id::NodeId;
use toml::{Table, Value};

use super::{BootstrapError, invalid, join, missing};

/// The closed key sets under `[identity]` (table path, keys); `identity.feed.voters` is each voter entry's.
pub const IDENTITY_KEYS: &[(&str, &[&str])] = &[
    ("identity", &["store", "feed", "max_clock_skew_s"]),
    ("identity.store", &["root_spki_sha256", "trust_bundle"]),
    (
        "identity.feed",
        &["voters", "cluster_id", "max_staleness_s"],
    ),
    ("identity.feed.voters", &["member_id", "node", "addr"]),
];

/// SEAM-13 §3.25 `identity.feed.max_staleness_s` default (storage's).
pub const DEFAULT_FEED_MAX_STALENESS_S: u64 = 120;
/// SEAM-13 §3.25 `identity.max_clock_skew_s` default (storage's).
pub const DEFAULT_MAX_CLOCK_SKEW_S: u64 = 300;
/// The most verifier members a feed names (SEAM-13 `revocation::MAX_MEMBER_KEYS`).
pub const MAX_FEED_VOTERS: usize = 16;

/// One input under `[identity]`: absent, set, or refused (never fatal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityInput<T> {
    /// The table is not in the file.
    Absent,
    /// The table parsed.
    Set(T),
    /// The table was refused; the relay it feeds stays closed.
    Refused(BootstrapError),
}

/// `[identity.store]`: the signed SEAM-13 §3.4 trust bundle and its pinned root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityStore {
    /// `root_spki_sha256` (64 hex digits): SHA-256 of the cluster identity root's DER SubjectPublicKeyInfo.
    pub root_spki_sha256: [u8; 32],
    /// `trust_bundle`: a normalized absolute path.
    pub trust_bundle: PathBuf,
}

/// One `[[identity.feed.voters]]` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedVoter {
    /// `member_id` (32 hex digits): the verifier member; its feed key comes from the verified trust bundle.
    pub member_id: [u8; 16],
    /// `node`: the node the member's `verifier` leaf names.
    pub node: NodeId,
    /// `addr`: the member's `verifier.api` address (SEAM-12 0x0040), an IP:port literal.
    pub addr: SocketAddr,
}

/// `[identity.feed]` with `identity.max_clock_skew_s`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityFeed {
    /// `voters`: 1 to [`MAX_FEED_VOTERS`] members, each named once.
    pub voters: Vec<FeedVoter>,
    /// `cluster_id` (32 hex digits): the feed's cluster.
    pub cluster_id: [u8; 16],
    /// `max_staleness_s` (1-3600, default 120).
    pub max_staleness_s: u64,
    /// `identity.max_clock_skew_s` (0-3600, default 300).
    pub max_clock_skew_s: u64,
}

/// `[identity]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// `[identity.store]`.
    pub store: IdentityInput<IdentityStore>,
    /// `[identity.feed]`.
    pub feed: IdentityInput<IdentityFeed>,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            store: IdentityInput::Absent,
            feed: IdentityInput::Absent,
        }
    }
}

/// `[identity]` of `root`, never an error (module docs).
pub(super) fn parse(root: &Table) -> Identity {
    let refused_both = |e: BootstrapError| Identity {
        store: IdentityInput::Refused(e.clone()),
        feed: IdentityInput::Refused(e),
    };
    let t = match root.get("identity") {
        None => return Identity::default(),
        Some(Value::Table(t)) => t,
        Some(_) => return refused_both(invalid("identity", "must be a table")),
    };
    if let Err(e) = closed(t, "identity") {
        return refused_both(e);
    }
    let store = match t.get("store") {
        None => IdentityInput::Absent,
        Some(v) => input(store(v)),
    };
    let feed = match t.get("feed") {
        None => IdentityInput::Absent,
        Some(v) => input(skew(t).and_then(|s| feed(v, s))),
    };
    Identity { store, feed }
}

fn input<T>(r: Result<T, BootstrapError>) -> IdentityInput<T> {
    r.map_or_else(IdentityInput::Refused, IdentityInput::Set)
}

/// `path`'s keys are all in [`IDENTITY_KEYS`]; the first unknown one (in key order) is named.
fn closed(t: &Table, path: &str) -> Result<(), BootstrapError> {
    let keys = IDENTITY_KEYS
        .iter()
        .find(|(p, _)| *p == path)
        .map_or(&[][..], |(_, k)| *k);
    match t.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(BootstrapError::UnknownKey {
            path: join(path, k),
        }),
        None => Ok(()),
    }
}

fn as_table<'a>(v: &'a Value, path: &str) -> Result<&'a Table, BootstrapError> {
    match v {
        Value::Table(t) => Ok(t),
        _ => Err(invalid(path, "must be a table")),
    }
}

fn req_str<'a>(t: &'a Table, parent: &str, key: &str) -> Result<&'a str, BootstrapError> {
    let path = join(parent, key);
    match t.get(key) {
        None => Err(missing(&path)),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(invalid(&path, "must be a string")),
    }
}

/// An integer in `range`, else `default` when absent.
fn int_in(
    t: &Table,
    parent: &str,
    key: &str,
    range: core::ops::RangeInclusive<u64>,
    default: u64,
) -> Result<u64, BootstrapError> {
    let path = join(parent, key);
    match t.get(key) {
        None => Ok(default),
        Some(Value::Integer(i)) => u64::try_from(*i)
            .ok()
            .filter(|n| range.contains(n))
            .ok_or_else(|| invalid(&path, "is out of range")),
        Some(_) => Err(invalid(&path, "must be an integer")),
    }
}

/// Exactly `N` bytes as `2N` hex digits.
fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if N.checked_mul(2) != Some(b.len()) {
        return None;
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A normalized absolute path: `/` first, no `.` or `..` component, no repeated or trailing `/`.
fn normalized_absolute(s: &str, path: &str) -> Result<PathBuf, BootstrapError> {
    let p = Path::new(s);
    let plain = s.len() > 1
        && p.is_absolute()
        && !s.ends_with('/')
        && !s.contains("//")
        && !s.contains('\0')
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && !s.split('/').any(|seg| seg == ".");
    if plain {
        Ok(p.to_path_buf())
    } else {
        Err(invalid(path, "must be a normalized absolute path"))
    }
}

fn store(v: &Value) -> Result<IdentityStore, BootstrapError> {
    const P: &str = "identity.store";
    let t = as_table(v, P)?;
    // owner's condition 1: only the two keys; storage's other keys are refused here by name
    closed(t, P)?;
    let root_spki_sha256 = hex::<32>(req_str(t, P, "root_spki_sha256")?)
        .ok_or_else(|| invalid("identity.store.root_spki_sha256", "must be 64 hex digits"))?;
    let trust_bundle = normalized_absolute(
        req_str(t, P, "trust_bundle")?,
        "identity.store.trust_bundle",
    )?;
    Ok(IdentityStore {
        root_spki_sha256,
        trust_bundle,
    })
}

fn skew(identity: &Table) -> Result<u64, BootstrapError> {
    int_in(
        identity,
        "identity",
        "max_clock_skew_s",
        0..=3600,
        DEFAULT_MAX_CLOCK_SKEW_S,
    )
}

fn feed(v: &Value, max_clock_skew_s: u64) -> Result<IdentityFeed, BootstrapError> {
    const P: &str = "identity.feed";
    const V: &str = "identity.feed.voters";
    let t = as_table(v, P)?;
    closed(t, P)?;
    let items = match t.get("voters") {
        None => return Err(missing(V)),
        Some(Value::Array(a)) => a,
        Some(_) => return Err(invalid(V, "must be an array of tables")),
    };
    if items.is_empty() || items.len() > MAX_FEED_VOTERS {
        return Err(invalid(V, "must name 1 to 16 verifier members"));
    }
    let mut voters: Vec<FeedVoter> = Vec::with_capacity(items.len());
    for item in items {
        let e = as_table(item, V)?;
        closed(e, V)?;
        let member_id = hex::<16>(req_str(e, V, "member_id")?)
            .ok_or_else(|| invalid("identity.feed.voters.member_id", "must be 32 hex digits"))?;
        let node = NodeId::parse_text(req_str(e, V, "node")?)
            .map_err(|_| invalid("identity.feed.voters.node", "must be a NodeId"))?;
        let addr: SocketAddr = req_str(e, V, "addr")?
            .parse()
            .map_err(|_| invalid("identity.feed.voters.addr", "must be an IP:port literal"))?;
        // SEAM-12 INV-NET-01: a named destination only
        if addr.ip().is_unspecified() || addr.ip().is_multicast() || addr.port() == 0 {
            return Err(invalid(
                "identity.feed.voters.addr",
                "must name a unicast address and a port 1-65535",
            ));
        }
        if voters.iter().any(|w| w.member_id == member_id) {
            return Err(invalid(V, "names a member twice"));
        }
        voters.push(FeedVoter {
            member_id,
            node,
            addr,
        });
    }
    let cluster_id = hex::<16>(req_str(t, P, "cluster_id")?)
        .ok_or_else(|| invalid("identity.feed.cluster_id", "must be 32 hex digits"))?;
    let max_staleness_s = int_in(
        t,
        P,
        "max_staleness_s",
        1..=3600,
        DEFAULT_FEED_MAX_STALENESS_S,
    )?;
    Ok(IdentityFeed {
        voters,
        cluster_id,
        max_staleness_s,
        max_clock_skew_s,
    })
}
