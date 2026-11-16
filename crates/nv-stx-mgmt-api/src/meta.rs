//! The resource envelope every management resource carries (SEAM-17 §3.4, 0.8 member types).
//!
//! WP-D0-06 slice 1. Each newtype validates on construction and on read, so a value that exists is valid:
//! - `ResourceKind`, `Rfc3339Millis`, `Link` and `Revision` refuse anything outside their §3.4 grammar.
//! - `AuthorityScopeWire` refuses any value other than `node`, `cluster` or `console`.
//! - `ResourceMeta` ignores unknown members on read (SEAM-17 §5 "Response schemas") and emits exactly the §3.4 set.
//!
//! No clock is read here: `Rfc3339Millis::from_unix_millis` is a pure civil-date conversion, and the caller supplies
//! the authority's time (SEAM-17 §3.4 timestamp rule; SEAM-06).

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

/// Why a §3.4 value was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaError {
    /// `kind` does not match `^[a-z][a-z0-9_]{0,63}$`.
    Kind,
    /// Not exactly `YYYY-MM-DDTHH:MM:SS.sssZ` with a real date and in-range time.
    Timestamp,
    /// `rel` does not match `^[a-z][a-z0-9-]{0,31}$`.
    LinkRel,
    /// `href` is not an absolute path on the serving authority.
    LinkHref,
    /// Not a decimal string of a `u64` of at least 1, without sign or leading zeros.
    Revision,
}

impl MetaError {
    /// Short description, used as the deserialization error text.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Kind => "resource kind must match ^[a-z][a-z0-9_]{0,63}$",
            Self::Timestamp => {
                "timestamp must be YYYY-MM-DDTHH:MM:SS.sssZ (UTC, millisecond precision)"
            }
            Self::LinkRel => "link rel must match ^[a-z][a-z0-9-]{0,31}$",
            Self::LinkHref => "link href must be an absolute path on the serving authority",
            Self::Revision => {
                "revision must be a decimal string of an integer >= 1, no sign or leading zeros"
            }
        }
    }
}

impl fmt::Display for MetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.describe())
    }
}

impl std::error::Error for MetaError {}

/// `true` when `s` is a lowercase letter followed by at most `max_rest` bytes from `rest`.
fn grammar(s: &str, max_rest: usize, rest: impl Fn(u8) -> bool) -> bool {
    match s.as_bytes().split_first() {
        Some((first, tail)) => {
            first.is_ascii_lowercase() && tail.len() <= max_rest && tail.iter().all(|b| rest(*b))
        }
        None => false,
    }
}

/// The kind of a resource (`plugin_installation`, `upload_session`, `core_upgrade`, ...).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourceKind(String);

impl ResourceKind {
    /// Validates `^[a-z][a-z0-9_]{0,63}$`.
    pub fn new(s: impl Into<String>) -> Result<Self, MetaError> {
        let s = s.into();
        if grammar(&s, 63, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
        }) {
            Ok(Self(s))
        } else {
            Err(MetaError::Kind)
        }
    }

    /// The kind as written on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ResourceKind {
    type Error = MetaError;
    fn try_from(s: String) -> Result<Self, MetaError> {
        Self::new(s)
    }
}

impl From<ResourceKind> for String {
    fn from(k: ResourceKind) -> String {
        k.0
    }
}

/// One parent in the chain, outermost first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentRef {
    /// The parent's kind.
    pub kind: ResourceKind,
    /// The parent's SEAM-02 text form.
    pub id: String,
}

/// The JSON form of SEAM-02 `AuthorityScope`. Any other value is refused on read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityScopeWire {
    /// A node authority (`agent.mgmt`).
    Node,
    /// The cluster authority (`agent.mgmt.cluster`).
    Cluster,
    /// A console authority.
    Console,
}

/// Latest Unix millisecond `from_unix_millis` accepts: `9999-12-31T23:59:59.999Z`.
pub const MAX_UNIX_MILLIS: u64 = 253_402_300_799_999;

const MILLIS_PER_DAY: u64 = 86_400_000;

/// An RFC 3339 UTC timestamp with exactly millisecond precision: `YYYY-MM-DDTHH:MM:SS.sssZ`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Rfc3339Millis(String);

const fn is_leap(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Reads `n` ASCII digits starting at `at`.
fn digits(b: &[u8], at: usize, n: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(n)?)?;
    s.iter().try_fold(0u32, |acc, d| {
        if d.is_ascii_digit() {
            acc.checked_mul(10)?
                .checked_add(u32::from(d.checked_sub(b'0')?))
        } else {
            None
        }
    })
}

impl Rfc3339Millis {
    /// Validates the exact §3.4 form.
    pub fn parse(s: impl Into<String>) -> Result<Self, MetaError> {
        let s = s.into();
        let b = s.as_bytes();
        let seps = [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'.'),
            (23, b'Z'),
        ];
        if b.len() != 24 || seps.iter().any(|(i, c)| b.get(*i) != Some(c)) {
            return Err(MetaError::Timestamp);
        }
        let field = |at, n| digits(b, at, n).ok_or(MetaError::Timestamp);
        let (year, month, day) = (field(0, 4)?, field(5, 2)?, field(8, 2)?);
        let (hour, minute, second) = (field(11, 2)?, field(14, 2)?, field(17, 2)?);
        field(20, 3)?;
        let date_ok = (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month);
        if date_ok && hour < 24 && minute < 60 && second < 60 {
            Ok(Self(s))
        } else {
            Err(MetaError::Timestamp)
        }
    }

    /// Converts Unix milliseconds (UTC, no leap seconds) to the §3.4 form. `None` above [`MAX_UNIX_MILLIS`].
    // Every intermediate is bounded by MAX_UNIX_MILLIS / MILLIS_PER_DAY + 719_468 < 3.7 million days, far inside
    // u64; the divisors are non-zero constants. So no operation below can overflow, underflow or divide by zero.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn from_unix_millis(ms: u64) -> Option<Self> {
        if ms > MAX_UNIX_MILLIS {
            return None;
        }
        let days = ms / MILLIS_PER_DAY;
        let in_day = ms % MILLIS_PER_DAY;
        // Civil-from-days for day counts from 1970-01-01 (H. Hinnant's algorithm, unsigned form; eras of 400 years).
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + u64::from(month <= 2);
        let (h, rem) = (in_day / 3_600_000, in_day % 3_600_000);
        let (m, rem) = (rem / 60_000, rem % 60_000);
        let (s, milli) = (rem / 1_000, rem % 1_000);
        Some(Self(format!(
            "{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{milli:03}Z"
        )))
    }

    /// The timestamp as written on the wire.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The timestamp as Unix milliseconds (UTC, no leap seconds), the inverse of [`Rfc3339Millis::from_unix_millis`];
    /// `None` before 1970-01-01T00:00:00.000Z. S2.12's evidence import reads `original_time` with it.
    // A parsed value has year <= 9999, month 1..=12 and day 1..=31, so every intermediate is bounded by
    // MAX_UNIX_MILLIS + 719_468 days; the divisors are non-zero constants and each subtraction is checked.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn to_unix_millis(&self) -> Option<u64> {
        let b = self.0.as_bytes();
        let f = |at, n| digits(b, at, n).map(u64::from);
        let (year, month, day) = (f(0, 4)?, f(5, 2)?, f(8, 2)?);
        let (h, m, s, ms) = (f(11, 2)?, f(14, 2)?, f(17, 2)?, f(20, 3)?);
        // Days-from-civil (H. Hinnant's algorithm, unsigned form; eras of 400 years from 0000-03-01).
        let y = if month <= 2 {
            year.checked_sub(1)?
        } else {
            year
        };
        let era = y / 400;
        let yoe = y % 400;
        let mp = if month > 2 { month - 3 } else { month + 9 };
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = (era * 146_097 + doe).checked_sub(719_468)?;
        Some(days * MILLIS_PER_DAY + h * 3_600_000 + m * 60_000 + s * 1_000 + ms)
    }
}

impl TryFrom<String> for Rfc3339Millis {
    type Error = MetaError;
    fn try_from(s: String) -> Result<Self, MetaError> {
        Self::parse(s)
    }
}

impl From<Rfc3339Millis> for String {
    fn from(t: Rfc3339Millis) -> String {
        t.0
    }
}

/// Longest `href`, in bytes.
pub const MAX_HREF_BYTES: usize = 2_048;

/// A link to a related resource on the same authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Link {
    rel: String,
    href: String,
}

/// Unvalidated wire form of [`Link`].
#[derive(Deserialize)]
struct LinkWire {
    rel: String,
    href: String,
}

impl Link {
    /// Validates `rel` (`^[a-z][a-z0-9-]{0,31}$`) and `href` (an absolute path on the serving authority).
    pub fn new(rel: impl Into<String>, href: impl Into<String>) -> Result<Self, MetaError> {
        let (rel, href) = (rel.into(), href.into());
        if !grammar(&rel, 31, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
        }) {
            return Err(MetaError::LinkRel);
        }
        if !Self::href_ok(&href) {
            return Err(MetaError::LinkHref);
        }
        Ok(Self { rel, href })
    }

    // SEAM-17 INV-MGT-03: a link never points at another authority, so `href` is a path on this one: one leading
    // `/` (no scheme, no `//` host), no dot segments, no `\`, `?`, `#` or control character, bounded length.
    fn href_ok(href: &str) -> bool {
        href.len() <= MAX_HREF_BYTES
            && href.starts_with('/')
            && !href.contains("//")
            && !href
                .chars()
                .any(|c| c == '\\' || c == '?' || c == '#' || c.is_control())
            && href.split('/').all(|seg| !Self::is_dot_segment(seg))
    }

    /// `.` or `..`, also when percent-encoded (`%2e`, `.%2E`, ...), which RFC 3986 normalization decodes.
    fn is_dot_segment(seg: &str) -> bool {
        let lower = seg.to_ascii_lowercase();
        let decoded = lower.replace("%2e", ".");
        decoded == "." || decoded == ".."
    }

    /// The relation (`self`, `parent`, `operations`, `status`, `config-schema`, `events`).
    pub fn rel(&self) -> &str {
        &self.rel
    }

    /// The absolute path.
    pub fn href(&self) -> &str {
        &self.href
    }
}

impl<'de> Deserialize<'de> for Link {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = LinkWire::deserialize(deserializer)?;
        Link::new(w.rel, w.href).map_err(serde::de::Error::custom)
    }
}

/// A resource revision: at least 1, strictly increasing per resource; on the wire a decimal string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Revision(NonZeroU64);

impl Revision {
    /// Wraps a revision.
    pub const fn new(r: NonZeroU64) -> Self {
        Self(r)
    }

    /// The numeric value.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The `ETag` header value, quotes included: `"r<revision>"` (SEAM-17 §3.3).
    pub fn etag(self) -> String {
        format!("\"r{}\"", self.0)
    }

    /// Parses SEAM-02's generation text form: decimal digits, no sign, no leading zeros, at least 1.
    pub fn parse(s: &str) -> Result<Self, MetaError> {
        let ok = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0');
        let n = if ok { s.parse::<u64>().ok() } else { None };
        n.and_then(NonZeroU64::new)
            .map(Self)
            .ok_or(MetaError::Revision)
    }
}

impl TryFrom<String> for Revision {
    type Error = MetaError;
    fn try_from(s: String) -> Result<Self, MetaError> {
        Self::parse(&s)
    }
}

impl From<Revision> for String {
    fn from(r: Revision) -> String {
        r.0.to_string()
    }
}

/// The SEAM-17 §3.4 resource envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceMeta {
    /// SEAM-02 text form; immutable.
    pub id: String,
    /// The resource's kind.
    pub kind: ResourceKind,
    /// The full parent chain, outermost first; empty for a root resource.
    pub parents: Vec<ParentRef>,
    /// The authority that owns the resource.
    pub authority_scope: AuthorityScopeWire,
    /// `node_id`, `cluster_id` or `console_id`.
    pub authority_id: String,
    /// Strictly increasing per resource.
    pub revision: Revision,
    /// Resource-specific state, documented per schema.
    pub lifecycle_state: String,
    /// When the resource was created.
    pub created_at: Rfc3339Millis,
    /// When the resource last changed.
    pub updated_at: Rfc3339Millis,
    /// Alias only; never used for authorization (INV-MGT-08). Omitted when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `self`, `operations`, `config-schema`, `status`, ...
    pub links: Vec<Link>,
    /// Caller-specific and informational; re-checked on use.
    pub permitted_actions: Vec<String>,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn sample() -> Value {
        json!({
            "id": "op_01jbx7q8m2a0n5v3k9t4c6h1pz",
            "kind": "core_upgrade",
            "parents": [{"kind": "node", "id": "nd_0d6x3k9qv1n4h8t2r7m5w0yb6c"}],
            "authority_scope": "node",
            "authority_id": "nd_0d6x3k9qv1n4h8t2r7m5w0yb6c",
            "revision": "17",
            "lifecycle_state": "planned",
            "created_at": "2026-11-02T10:00:00.123Z",
            "updated_at": "2026-11-02T10:00:05.000Z",
            "display_name": "nightly",
            "links": [{"rel": "self", "href": "/v1/system/upgrades/op_01jbx7q8m2a0n5v3k9t4c6h1pz"}],
            "permitted_actions": ["mgmt:system.upgrades.cancel"]
        })
    }

    fn with(member: &str, v: Value) -> Value {
        let mut s = sample();
        s[member] = v;
        s
    }

    fn reads(v: Value) -> bool {
        serde_json::from_value::<ResourceMeta>(v).is_ok()
    }

    #[test]
    fn resource_meta_round_trips() {
        let m: ResourceMeta = serde_json::from_value(sample()).unwrap();
        assert_eq!(m.revision.get(), 17);
        assert_eq!(m.revision.etag(), "\"r17\"");
        assert_eq!(m.authority_scope, AuthorityScopeWire::Node);
        assert_eq!(m.links[0].rel(), "self");
        assert_eq!(serde_json::to_value(&m).unwrap(), sample());
    }

    #[test]
    fn unknown_members_are_ignored_and_never_emitted() {
        let v = with("added_in_a_later_minor", json!({"x": 1}));
        let m: ResourceMeta = serde_json::from_value(v).unwrap();
        assert_eq!(serde_json::to_value(&m).unwrap(), sample());
    }

    #[test]
    fn emitted_member_set_is_exactly_section_3_4() {
        let mut m: ResourceMeta = serde_json::from_value(sample()).unwrap();
        let keys = |m: &ResourceMeta| {
            let v = serde_json::to_value(m).unwrap();
            let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        let mut expected = vec![
            "id",
            "kind",
            "parents",
            "authority_scope",
            "authority_id",
            "revision",
            "lifecycle_state",
            "created_at",
            "updated_at",
            "display_name",
            "links",
            "permitted_actions",
        ];
        expected.sort_unstable();
        assert_eq!(keys(&m), expected);
        m.display_name = None;
        expected.retain(|k| *k != "display_name");
        assert_eq!(keys(&m), expected);
        // A root resource has an empty parents list, still emitted.
        m.parents.clear();
        assert_eq!(serde_json::to_value(&m).unwrap()["parents"], json!([]));
    }

    #[test]
    fn kind_grammar() {
        for ok in [
            "core_upgrade",
            "a",
            "plugin_installation",
            &format!("a{}", "b".repeat(63)),
        ] {
            assert!(ResourceKind::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Core-Upgrade",
            "core-upgrade",
            "1x",
            "_x",
            "x y",
            &format!("a{}", "b".repeat(64)),
        ] {
            assert_eq!(ResourceKind::new(bad), Err(MetaError::Kind), "{bad}");
        }
        assert!(!reads(with("kind", json!("Core-Upgrade"))));
        let mut v = sample();
        v["parents"][0]["kind"] = json!("NODE");
        assert!(!reads(v));
    }

    #[test]
    fn authority_scope_is_closed() {
        for ok in ["node", "cluster", "console"] {
            assert!(reads(with("authority_scope", json!(ok))), "{ok}");
        }
        for bad in ["tenant", "Node", "", "3"] {
            assert!(!reads(with("authority_scope", json!(bad))), "{bad}");
        }
    }

    #[test]
    fn timestamps_accept_only_the_exact_form() {
        for ok in [
            "2026-11-02T10:00:00.123Z",
            "2000-02-29T23:59:59.999Z",
            "2024-02-29T00:00:00.000Z",
        ] {
            assert!(Rfc3339Millis::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "2026-11-02T10:00:00Z",          // no millis
            "2026-11-02T10:00:00.123+00:00", // offset
            "2026-11-02T10:00:00.123456Z",   // six fraction digits
            "2026-11-02t10:00:00.123Z",      // lowercase t
            "2026-11-02T10:00:00.123z",      // lowercase z
            "2026-13-02T10:00:00.123Z",      // month 13
            "2026-11-32T10:00:00.123Z",      // day 32
            "2026-04-31T10:00:00.123Z",      // April 31
            "2026-02-29T10:00:00.123Z",      // not a leap year
            "2100-02-29T10:00:00.123Z",      // century, not a leap year
            "2026-11-02T24:00:00.123Z",      // hour 24
            "2026-11-02T23:60:00.123Z",      // minute 60
            "2026-12-31T23:59:60.123Z",      // leap second
            "2026-11-0xT10:00:00.123Z",      // non-digit
            "+026-11-02T10:00:00.123Z",      // sign in year
            "",
        ] {
            assert_eq!(
                Rfc3339Millis::parse(bad),
                Err(MetaError::Timestamp),
                "{bad}"
            );
        }
        assert!(!reads(with("created_at", json!("2026-11-02T10:00:00Z"))));
    }

    /// Expected strings computed independently with Python's `datetime` (UTC), not with this code.
    #[test]
    fn from_unix_millis_matches_independent_vectors() {
        for (ms, want) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
            (1_793_664_000_123, "2026-11-03T00:00:00.123Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (MAX_UNIX_MILLIS, "9999-12-31T23:59:59.999Z"),
        ] {
            let t = Rfc3339Millis::from_unix_millis(ms).unwrap();
            assert_eq!(t.as_str(), want, "{ms}");
            assert_eq!(Rfc3339Millis::parse(want).unwrap(), t);
        }
        assert_eq!(Rfc3339Millis::from_unix_millis(MAX_UNIX_MILLIS + 1), None);
    }

    /// S2.12: `to_unix_millis` reads the same independent (Python `datetime`) vectors back, inverts
    /// `from_unix_millis` at every day boundary and a spread of times of day over 1970-2500, and refuses a time
    /// before the epoch.
    #[test]
    fn to_unix_millis_inverts_the_independent_vectors() {
        for (ms, text) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (1_709_164_800_000, "2024-02-29T00:00:00.000Z"),
            (1_793_664_000_123, "2026-11-03T00:00:00.123Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
            (MAX_UNIX_MILLIS, "9999-12-31T23:59:59.999Z"),
        ] {
            assert_eq!(
                Rfc3339Millis::parse(text).unwrap().to_unix_millis(),
                Some(ms),
                "{text}"
            );
        }
        for day in 0..(530 * 366) {
            let ms = day * MILLIS_PER_DAY + (day * 7_919_993) % MILLIS_PER_DAY;
            let t = Rfc3339Millis::from_unix_millis(ms).unwrap();
            assert_eq!(t.to_unix_millis(), Some(ms), "{}", t.as_str());
        }
        assert_eq!(
            Rfc3339Millis::parse("1969-12-31T23:59:59.999Z")
                .unwrap()
                .to_unix_millis(),
            None
        );
        assert_eq!(
            Rfc3339Millis::parse("0000-01-01T00:00:00.000Z")
                .unwrap()
                .to_unix_millis(),
            None
        );
    }

    /// Every day boundary over 1970-2500 converts to a string the strict parser accepts and the dates are
    /// consecutive (catches a leap-year or month-length slip anywhere in the range).
    #[test]
    fn from_unix_millis_is_consecutive_over_five_centuries() {
        let mut prev = Rfc3339Millis::from_unix_millis(0).unwrap();
        for day in 1..(530 * 366) {
            let t = Rfc3339Millis::from_unix_millis(day * MILLIS_PER_DAY).unwrap();
            assert!(Rfc3339Millis::parse(t.as_str()).is_ok(), "{}", t.as_str());
            assert!(t > prev, "{} after {}", t.as_str(), prev.as_str());
            prev = t;
        }
    }

    #[test]
    fn link_href_is_a_same_authority_path() {
        assert!(Link::new("self", "/v1/system/upgrades/op_x").is_ok());
        assert!(Link::new("config-schema", "/").is_ok());
        // Dots inside a segment are not dot segments.
        assert!(Link::new("self", "/v1/files/a.b/...x/%2e.txt").is_ok());
        let long_ok = format!("/{}", "a".repeat(MAX_HREF_BYTES - 1));
        assert!(Link::new("self", long_ok).is_ok());
        for bad in [
            "https://x/",
            "//x/v1",
            "v1/system",
            "/v1//system",
            "/v1/../x",
            "/v1/./x",
            "/v1/..",
            "/v1/%2e%2e/x",
            "/v1/.%2E/x",
            "/v1/%2E",
            "/a\\b",
            "/a?b=1",
            "/a#f",
            "/a\nb",
            "",
            &format!("/{}", "a".repeat(MAX_HREF_BYTES)),
        ] {
            assert_eq!(Link::new("self", bad), Err(MetaError::LinkHref), "{bad:?}");
        }
        for bad in ["Self", "", "1x", "a_b", &format!("a{}", "b".repeat(32))] {
            assert_eq!(Link::new(bad, "/v1"), Err(MetaError::LinkRel), "{bad}");
        }
        let mut v = sample();
        v["links"][0]["href"] = json!("https://evil.example/v1");
        assert!(!reads(v));
    }

    /// The shape nv-stx4's `UpgradeView` needs: a view embedding `ResourceMeta` (flattened) and an optional
    /// `Problem`, through this crate's re-export.
    #[test]
    fn view_embedding_meta_and_problem_round_trips() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct View {
            #[serde(flatten)]
            meta: ResourceMeta,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            failure: Option<crate::Problem>,
        }
        let mut v = sample();
        v["failure"] = json!({
            "type": "urn:nv-stx:problem:outcome_unknown", "title": "Outcome unknown", "status": 500,
            "code": "outcome_unknown", "detail": "The upgrade outcome is being reconciled.",
            "request_id": "rq_01jbx7q8m2a0n5v3k9t4c6h1pz", "retry": {"class": "reconcile"}, "effect": "unknown",
            "reconcile": {"kind": "operation", "id": "op_01jbx7q8m2a0n5v3k9t4c6h1pz"}
        });
        let view: View = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(
            view.failure.as_ref().unwrap().effect,
            nv_stx_errors::Effect::Unknown
        );
        assert_eq!(serde_json::to_value(&view).unwrap(), v);
    }

    #[test]
    fn revision_is_a_decimal_string() {
        assert_eq!(Revision::parse("1").unwrap().get(), 1);
        assert_eq!(
            Revision::parse("18446744073709551615").unwrap().get(),
            u64::MAX
        );
        for bad in [
            "0",
            "-1",
            "+1",
            "017",
            "",
            " 1",
            "1.0",
            "1e3",
            "18446744073709551616",
        ] {
            assert_eq!(Revision::parse(bad), Err(MetaError::Revision), "{bad}");
        }
        assert!(reads(with("revision", json!("17"))));
        assert!(
            !reads(with("revision", json!(17))),
            "a JSON number is refused"
        );
        assert!(!reads(with("revision", json!("0"))));
        let r = Revision::new(NonZeroU64::new(42).unwrap());
        assert_eq!(serde_json::to_value(r).unwrap(), json!("42"));
    }
}
