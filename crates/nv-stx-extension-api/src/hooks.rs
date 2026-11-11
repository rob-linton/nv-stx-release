//! Hook catalogue, gate outcomes and failure policies (SEAM-16 §3.9, §3.10.4, §3.12.5).
//!
//! Codes and names are [PROPOSED] in SEAM-16 0.2 and are interim until the Gate B2 freeze. Default and maximum
//! deadlines are not coded here: they are [PROPOSED] defaults owned by OD-EXT-14 and measured by WP-M0-15 task 5.

use crate::capability::{BodyClass, CapabilitySet, body_class};

/// How a hook is dispatched (SEAM-16 §3.9 "Mode" column, grouped).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchMode {
    /// Synchronous and bounded; the caller waits for the outcome.
    Sync,
    /// Bounded windows streamed to the worker.
    Streaming,
    /// After the fact (outbox or job); never vetoes an acknowledged operation (INV-EXT-24).
    Async,
    /// Synchronous or asynchronous as the package declares.
    Declared,
    /// Run only by the kernel; never subscribable.
    CoreOnly,
}

/// What object bytes a hook may reach (SEAM-16 §3.9 "Byte access" column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteAccess {
    /// No body bytes; metadata only.
    None,
    /// Granted logical windows of the stream.
    GrantedWindows,
    /// Windows of one staged multipart part.
    PartWindows,
    /// The exact complete candidate.
    FullCandidate,
    /// Through `source.read` on a committed version.
    SourceRead,
    /// As the job's capabilities allow.
    PerCapability,
}

impl ByteAccess {
    /// Whether this hook class may ever hold a body capability.
    pub fn may_read_bytes(self) -> bool {
        !matches!(self, ByteAccess::None)
    }
}

/// A catalogued hook: its stable code and canonical name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HookId(u16);

impl HookId {
    /// The `u16` code (SEAM-16 §3.9).
    pub fn code(self) -> u16 {
        self.0
    }

    /// The descriptor of this hook.
    pub fn descriptor(self) -> &'static HookDescriptor {
        // Every HookId is constructed from the catalogue, so the lookup always succeeds; the fallback keeps the
        // function total without a panic path and is a non-subscribable sentinel, never a real gate.
        CATALOGUE
            .iter()
            .find(|d| d.id == self)
            .unwrap_or(&UNKNOWN_HOOK)
    }

    /// The canonical hook name, for example `put.admit`.
    pub fn name(self) -> &'static str {
        self.descriptor().name
    }

    /// Looks up a hook by code; `None` for an unknown code.
    pub fn from_code(code: u16) -> Option<HookId> {
        CATALOGUE.iter().find(|d| d.id.0 == code).map(|d| d.id)
    }

    /// Looks up a hook by canonical name; `None` for an unknown name (hooks dispatch only to declared
    /// subscriptions, so an unknown name never matches anything, SEAM-16 §3.9).
    pub fn from_name(name: &str) -> Option<HookId> {
        CATALOGUE.iter().find(|d| d.name == name).map(|d| d.id)
    }
}

/// One row of the hook catalogue.
#[derive(Debug, PartialEq, Eq)]
pub struct HookDescriptor {
    /// Stable code.
    pub id: HookId,
    /// Canonical name.
    pub name: &'static str,
    /// Dispatch mode.
    pub mode: DispatchMode,
    /// Byte access the hook class permits.
    pub byte_access: ByteAccess,
    /// Whether a package may subscribe to it (`object.commit-check` is core only).
    pub subscribable: bool,
}

impl HookDescriptor {
    /// The capability mask of this hook (§3.14.2 `HookDescriptor::of(hook).capability_mask()`), applied to the
    /// requested capabilities: a metadata hook never receives a body capability.
    pub fn mask(&self, requested: &CapabilitySet) -> CapabilitySet {
        if self.byte_access.may_read_bytes() {
            return requested.clone();
        }
        // SEAM-16 INV-EXT-32: a metadata hook receives no body handle, even if the same worker reads bytes for
        // another hook. The mask is an allow list ([DESIGN] from the §3.9 byte-access column): only names the
        // registry classifies as non-body survive, so an unclassified or future body capability fails closed.
        requested.filter(|c| body_class(c.as_str()) == Some(BodyClass::NonBody))
    }
}

/// Descriptor returned for a code outside the catalogue: not subscribable and without byte access, so nothing can
/// inherit a gate's descriptor through it.
static UNKNOWN_HOOK: HookDescriptor = HookDescriptor {
    id: HookId(0),
    name: "unknown",
    mode: DispatchMode::CoreOnly,
    byte_access: ByteAccess::None,
    subscribable: false,
};

const fn row(
    code: u16,
    name: &'static str,
    mode: DispatchMode,
    byte_access: ByteAccess,
) -> HookDescriptor {
    HookDescriptor {
        id: HookId(code),
        name,
        mode,
        byte_access,
        subscribable: !matches!(mode, DispatchMode::CoreOnly),
    }
}

use ByteAccess as B;
use DispatchMode as M;

/// The SEAM-16 §3.9 hook catalogue, codes 0x0001-0x001B in code order.
pub static CATALOGUE: [HookDescriptor; 27] = [
    row(0x0001, "put.admit", M::Sync, B::None),
    row(0x0002, "put.inspect", M::Streaming, B::GrantedWindows),
    row(0x0003, "multipart.initiated", M::Declared, B::None),
    row(0x0004, "multipart.part-ready", M::Declared, B::PartWindows),
    row(0x0005, "object.validate", M::Declared, B::FullCandidate),
    row(0x0006, "object.pre-publish", M::Sync, B::None),
    row(0x0007, "object.commit-check", M::CoreOnly, B::None),
    row(0x0008, "object.committed", M::Async, B::SourceRead),
    row(0x0009, "get.admit", M::Sync, B::None),
    row(0x000A, "get.prepare", M::Sync, B::None),
    row(0x000B, "get.represent", M::Declared, B::SourceRead),
    row(0x000C, "get.inspect", M::Streaming, B::GrantedWindows),
    row(0x000D, "get.completed", M::Async, B::None),
    row(0x000E, "object.metadata-changed", M::Async, B::None),
    row(0x000F, "object.acl-changed", M::Async, B::None),
    row(0x0010, "object.deleted", M::Async, B::None),
    row(0x0011, "object.retention-changed", M::Async, B::None),
    row(0x0012, "mutation.admit", M::Sync, B::None),
    row(0x0013, "upload.aborted", M::Declared, B::None),
    row(0x0014, "request.failed", M::Async, B::None),
    row(0x0015, "job.cancelled", M::Async, B::None),
    row(0x0016, "job.requested", M::Async, B::PerCapability),
    row(0x0017, "schedule.tick", M::Async, B::PerCapability),
    row(0x0018, "head.admit", M::Sync, B::None),
    row(0x0019, "list.admit", M::Sync, B::None),
    row(0x001A, "head.completed", M::Async, B::None),
    row(0x001B, "list.completed", M::Async, B::None),
];

/// Failure policy of a subscription (SEAM-16 §3.10.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Request fails; nothing published (default for required synchronous gates).
    Deny,
    /// Version committed with release `Pending`; job retries (`store-then-quarantine`, M2).
    Queue,
    /// Skip on timeout; optional observers only; grants no permission.
    SkipOnTimeout,
    /// Retry with the `ext.job` backoff profile, then dead letter (async hooks and jobs).
    RetryThenDeadLetter,
    /// Dropped after bounded attempts (`request.failed`, `get.completed`).
    BestEffort,
}

impl FailurePolicy {
    /// Whether a required gate may use this policy.
    pub fn permitted_for_required_gate(self) -> bool {
        // SEAM-16 INV-EXT-18: a required gate never fails open; only deny or queue may follow its failure.
        matches!(self, FailurePolicy::Deny | FailurePolicy::Queue)
    }
}

/// Upper bound of a gate's reason text in bytes (SEAM-16 §3.12.5).
pub const MAX_REASON_BYTES: usize = 256;

/// A bounded, content-free reason (≤ 256 bytes, cut on a character boundary).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedReason(String);

impl BoundedReason {
    /// Builds a reason, truncating to [`MAX_REASON_BYTES`] on a character boundary.
    pub fn new(text: &str) -> BoundedReason {
        let mut end = text.len().min(MAX_REASON_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        BoundedReason(text[..end].to_owned())
    }

    /// The reason text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The longest package-declared error code in bytes (SEAM-16 §3.4.2 `errors[]`).
pub const MAX_PLUGIN_CODE_BYTES: usize = 64;

/// The registered name a [`DenyCode::Undeclared`] renders as (SEAM-20 §3.6 `ERR` ordinal 37).
pub const PLUGIN_CODE_UNDECLARED: &str = "ERR_PLUGIN_CODE_UNDECLARED";

/// A package-local error code with V12's syntax, `^[a-z][a-z0-9_.-]{1,63}$` (SEAM-16 §3.4.2 `errors[]`): 2 to 64
/// bytes, a lowercase ASCII letter first. The rule is a copy of `nv_stx_package::extension`'s V12 check (this crate
/// links no package crate), held to the same vectors (`schemas/records/fixtures/ext/plugin-code-syntax.v1.txt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginCode(String);

impl PluginCode {
    /// The code, or `None` when `code` does not have V12's syntax.
    pub fn new(code: &str) -> Option<PluginCode> {
        plugin_code_syntax_ok(code).then(|| PluginCode(code.to_owned()))
    }

    /// The code text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// V12's code syntax, `^[a-z][a-z0-9_.-]{1,63}$`.
pub fn plugin_code_syntax_ok(code: &str) -> bool {
    let mut bytes = code.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && (2..=MAX_PLUGIN_CODE_BYTES).contains(&code.len())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// The code a plugin's `Deny` carries (WP-D2-02 slice 6). It stays in own-scope results: an S3 client still sees
/// `EXT_HOOK_DENIED` (SEAM-20 OD-ERR-14), whatever the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyCode {
    /// A code the package declares in its manifest `errors[]`.
    Declared(PluginCode),
    /// The plugin sent a code its package does not declare, or one without V12's syntax: reported as
    /// [`PLUGIN_CODE_UNDECLARED`], and the plugin's string is dropped (SEAM-20 INV-ERR-46). The decision stays `Deny`.
    Undeclared,
}

impl DenyCode {
    /// Resolves the code on the wire against the package's declared codes: empty is no code, a declared code with
    /// V12's syntax is [`DenyCode::Declared`], anything else [`DenyCode::Undeclared`].
    pub fn resolve(wire: &str, declared: &[String]) -> Option<DenyCode> {
        if wire.is_empty() {
            return None;
        }
        // SEAM-20 INV-ERR-46: only a declared code is carried as the plugin wrote it
        Some(match PluginCode::new(wire) {
            Some(c) if declared.iter().any(|d| d == wire) => DenyCode::Declared(c),
            _ => DenyCode::Undeclared,
        })
    }

    /// The text shown for the code: the declared code, or [`PLUGIN_CODE_UNDECLARED`].
    pub fn as_str(&self) -> &str {
        match self {
            DenyCode::Declared(c) => c.as_str(),
            DenyCode::Undeclared => PLUGIN_CODE_UNDECLARED,
        }
    }
}

/// Outcome of a metadata gate (SEAM-16 §3.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateOutcome {
    /// "No additional plugin veto"; never a permission grant (INV-EXT-16).
    Continue,
    /// Veto with a bounded reason.
    Deny {
        /// Why.
        reason: BoundedReason,
        /// The plugin's error code, if it sent one (WP-D2-02 slice 6).
        code: Option<DenyCode>,
    },
    /// Narrows the operation only.
    Restrict {
        /// The narrowing, as a bounded description until the typed restriction set is frozen (Gate B2).
        restriction: BoundedReason,
    },
    /// Requires a processing profile.
    RequireProfile {
        /// The profile name.
        profile: BoundedReason,
    },
    /// The gate could not decide.
    Indeterminate {
        /// Why.
        reason: BoundedReason,
    },
}

impl GateOutcome {
    /// Whether a required gate with this outcome lets the operation continue. Only `Continue` (and a
    /// narrowing `Restrict`) does; it adds no permission (INV-EXT-16).
    pub fn lets_required_gate_pass(&self) -> bool {
        matches!(self, GateOutcome::Continue | GateOutcome::Restrict { .. })
    }
}

/// Configuration callback codes (SEAM-16 §3.9 row 0x0100-0x01FF, §3.22.5; WP-D2-02 task 3). Callbacks are declared in
/// `callbacks[]`, not as hooks, and are not in the catalogue, so they have no [`HookId`]; the broker puts the code in
/// `InvocationContext.hook` of the callback's `INVOKE`. Management plane only, side-effect free (INV-EXT-47).
pub mod callbacks {
    /// `config.validate`: semantic validation of a candidate configuration, answered with an explicit verdict.
    pub const CONFIG_VALIDATE: u16 = 0x0100;
    /// `config.options`: one page of scoped dynamic choices for one field.
    pub const CONFIG_OPTIONS: u16 = 0x0101;
    /// Every callback name with its code.
    pub const ALL: [(&str, u16); 2] = [
        ("config.validate", CONFIG_VALIDATE),
        ("config.options", CONFIG_OPTIONS),
    ];

    /// Whether `code` lies in the callback range 0x0100-0x01FF.
    pub fn is_callback_code(code: u16) -> bool {
        (0x0100..=0x01FF).contains(&code)
    }

    /// The code of the callback named `name`, if it is one.
    pub fn from_name(name: &str) -> Option<u16> {
        ALL.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn callback_codes_sit_in_their_range_outside_the_catalogue() {
        for (name, code) in callbacks::ALL {
            assert!(callbacks::is_callback_code(code), "{name}");
            assert_eq!(callbacks::from_name(name), Some(code));
            // callbacks are not hooks (SEAM-16 §3.9.1), so no catalogued hook has a callback code or name
            assert_eq!(HookId::from_code(code), None, "{name}");
            assert_eq!(HookId::from_name(name), None, "{name}");
        }
        assert!(!callbacks::is_callback_code(0x00FF) && !callbacks::is_callback_code(0x0200));
        assert_eq!(callbacks::from_name("config.option"), None);
    }

    #[test]
    fn catalogue_codes_contiguous_names_unique() {
        for (i, d) in CATALOGUE.iter().enumerate() {
            assert_eq!(usize::from(d.id.code()), i + 1, "{}", d.name);
            assert_eq!(HookId::from_code(d.id.code()), Some(d.id));
            assert_eq!(HookId::from_name(d.name), Some(d.id));
            assert_eq!(d.id.name(), d.name);
        }
        let names: BTreeSet<_> = CATALOGUE.iter().map(|d| d.name).collect();
        assert_eq!(names.len(), CATALOGUE.len());
        assert_eq!(HookId::from_code(0x001C), None);
        assert_eq!(HookId::from_code(0), None);
        assert_eq!(HookId::from_name("put.admit.extra"), None);
    }

    #[test]
    fn commit_check_never_subscribable() {
        let cc = HookId::from_name("object.commit-check").map(HookId::descriptor);
        assert!(cc.is_some_and(|d| !d.subscribable));
        assert!(CATALOGUE.iter().filter(|d| !d.subscribable).count() == 1);
    }

    #[test]
    fn unknown_code_gets_a_non_subscribable_sentinel() {
        let d = HookId(0).descriptor();
        assert!(!d.subscribable);
        assert_eq!(d.byte_access, ByteAccess::None);
        assert_ne!(d.name, "put.admit");
        // positive pair: a catalogued id returns its own row
        let admit = HookId::from_name("put.admit").map(HookId::descriptor);
        assert!(admit.is_some_and(|d| d.subscribable && d.name == "put.admit"));
    }

    #[test]
    fn metadata_hook_mask_is_an_allow_list() {
        let names = [
            "metadata.read",
            "source.peek",
            "native.op:x",
            "native.map-window",
            "egress:hook-v1",
        ];
        let req = CapabilitySet::from_names(
            names
                .iter()
                .filter_map(|n| crate::capability::CapabilityName::new(n).ok()),
        );
        assert_eq!(req.len(), names.len());
        let admit = HookId::from_name("put.admit").map(|h| h.descriptor().mask(&req));
        let kept: Vec<String> = admit
            .iter()
            .flat_map(|s| s.iter().map(|c| c.as_str().to_owned()))
            .collect();
        // an unregistered name and every body capability are dropped; non-body names survive
        assert_eq!(kept, vec!["egress:hook-v1", "metadata.read"]);
        // positive pair: a byte-reading hook keeps the request unchanged
        let inspect = HookId::from_name("put.inspect").map(|h| h.descriptor().mask(&req));
        assert_eq!(inspect, Some(req));
    }

    #[test]
    fn required_gate_failure_policy_is_fail_closed() {
        assert!(FailurePolicy::Deny.permitted_for_required_gate());
        assert!(FailurePolicy::Queue.permitted_for_required_gate());
        for p in [
            FailurePolicy::SkipOnTimeout,
            FailurePolicy::RetryThenDeadLetter,
            FailurePolicy::BestEffort,
        ] {
            assert!(!p.permitted_for_required_gate(), "{p:?}");
        }
    }

    #[test]
    fn bounded_reason_cuts_on_char_boundary() {
        let short = BoundedReason::new("dataset-id metadata is required");
        assert_eq!(short.as_str(), "dataset-id metadata is required");
        let long = "é".repeat(200); // 400 bytes, 2 bytes per char
        let r = BoundedReason::new(&long);
        assert!(r.as_str().len() <= MAX_REASON_BYTES);
        assert_eq!(r.as_str().len(), 256);
        let odd = format!("a{}", "é".repeat(200)); // boundary at 256 falls inside a char
        let r = BoundedReason::new(&odd);
        assert_eq!(r.as_str().len(), 255);
    }

    #[test]
    fn only_continue_or_restrict_pass_a_required_gate() {
        let why = BoundedReason::new("x");
        assert!(GateOutcome::Continue.lets_required_gate_pass());
        assert!(
            GateOutcome::Restrict {
                restriction: why.clone()
            }
            .lets_required_gate_pass()
        );
        // a Deny never passes, with or without a code (WP-D2-02 slice 6)
        let declared = DenyCode::resolve("missing-dataset-id", &["missing-dataset-id".to_owned()]);
        for code in [None, declared, Some(DenyCode::Undeclared)] {
            assert!(
                !GateOutcome::Deny {
                    reason: why.clone(),
                    code: code.clone()
                }
                .lets_required_gate_pass(),
                "{code:?}"
            );
        }
        assert!(
            !GateOutcome::Indeterminate {
                reason: why.clone()
            }
            .lets_required_gate_pass()
        );
        assert!(!GateOutcome::RequireProfile { profile: why }.lets_required_gate_pass());
    }

    /// WP-D2-02 slice 6. ALLOW: a declared code with V12's syntax is carried as written. DENY: a code the package does
    /// not declare, and a declared string without V12's syntax, are the undeclared marker, never the plugin's string;
    /// empty is no code. The marker's name is the registered SEAM-20 code (an independent source: the registry).
    #[test]
    fn deny_codes_resolve_against_the_declared_set() {
        let declared = ["missing-dataset-id".to_owned(), "Bad Code".to_owned()];
        assert_eq!(
            DenyCode::resolve("missing-dataset-id", &declared)
                .as_ref()
                .map(DenyCode::as_str),
            Some("missing-dataset-id")
        );
        assert!(matches!(
            DenyCode::resolve("missing-dataset-id", &declared),
            Some(DenyCode::Declared(_))
        ));
        assert_eq!(DenyCode::resolve("", &declared), None);
        for undeclared in ["other-code", "Bad Code", "missing-dataset-id2", "x"] {
            assert_eq!(
                DenyCode::resolve(undeclared, &declared),
                Some(DenyCode::Undeclared),
                "{undeclared:?}"
            );
        }
        assert_eq!(
            DenyCode::resolve("missing-dataset-id", &[]),
            Some(DenyCode::Undeclared)
        );
        assert_eq!(
            DenyCode::Undeclared.as_str(),
            nv_stx_errors::err::ERR_PLUGIN_CODE_UNDECLARED
                .name()
                .unwrap_or("not registered")
        );
        assert_eq!(PLUGIN_CODE_UNDECLARED, "ERR_PLUGIN_CODE_UNDECLARED");
    }
}
