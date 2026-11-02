//! `NvStxError`, the error value that crosses every crate boundary (SEAM-20 §3.7).

use crate::code::ErrorCode;
use crate::effect::Effect;
use crate::err;
use crate::generated::kinds::ErrorKind;
use crate::reconcile::ReconcileRef;
use crate::registry::{self, CodeEntry};
use crate::retry::RetryClass;
use core::fmt;
use core::num::NonZeroU32;

/// Code, retry class and effect fixed at compile time; obtained only from the registry
/// ([`CodeEntry::static_error`]), so its retry class is the registry default and its effect needs no
/// `ReconcileRef`.
#[derive(Debug, PartialEq, Eq)]
pub struct StaticError {
    code: ErrorCode,
    retry: RetryClass,
    effect: Effect,
}

impl StaticError {
    pub(crate) const fn new(code: ErrorCode, retry: RetryClass, effect: Effect) -> Self {
        Self {
            code,
            retry,
            effect,
        }
    }
    /// The code.
    pub const fn code(&self) -> ErrorCode {
        self.code
    }
    /// The retry class.
    pub const fn retry(&self) -> RetryClass {
        self.retry
    }
    /// The effect.
    pub const fn effect(&self) -> Effect {
        self.effect
    }
}

/// Identifies the guard that rejected a request, `<seam-code-lower>.<guard>` (for example `io.g4`), at most
/// 64 bytes (SEAM-20 §3.7, INV-ERR-35).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuardId(&'static str);

/// The `GuardId` grammar `^[a-z0-9]{2,4}\.[a-z0-9_.]{1,58}$`, shared by [`GuardId::new`] and the wire decoder
/// (`map::rpc`), which receives guards as owned strings.
pub(crate) const fn is_guard_name(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() && b[i] != b'.' {
        if !(b[i].is_ascii_lowercase() || b[i].is_ascii_digit()) {
            return false;
        }
        i += 1;
    }
    let rest = b.len().saturating_sub(i + 1);
    if i < 2 || i > 4 || i == b.len() || rest < 1 || rest > 58 {
        return false;
    }
    i += 1;
    while i < b.len() {
        if !(b[i].is_ascii_lowercase() || b[i].is_ascii_digit() || b[i] == b'_' || b[i] == b'.') {
            return false;
        }
        i += 1;
    }
    true
}

impl GuardId {
    /// Validates `^[a-z0-9]{2,4}\.[a-z0-9_.]{1,58}$`; `None` otherwise.
    pub const fn new(s: &'static str) -> Option<Self> {
        if is_guard_name(s.as_bytes()) {
            Some(Self(s))
        } else {
            None
        }
    }
    /// The guard name.
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// A server retry hint in milliseconds, `1..=3_600_000` (SEAM-20 §3.7); rendered as `Retry-After` seconds,
/// rounded up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RetryAfter(NonZeroU32);

impl RetryAfter {
    /// Largest hint: one hour.
    pub const MAX_MS: u32 = 3_600_000;

    /// `None` for 0 or more than [`RetryAfter::MAX_MS`].
    pub const fn from_millis(ms: u32) -> Option<Self> {
        if ms > Self::MAX_MS {
            return None;
        }
        match NonZeroU32::new(ms) {
            Some(n) => Some(Self(n)),
            None => None,
        }
    }
    /// The hint in milliseconds.
    pub const fn as_millis(self) -> u32 {
        self.0.get()
    }
    /// The hint in whole seconds, rounded up (at least 1).
    pub const fn as_secs_ceil(self) -> u32 {
        self.0.get().div_ceil(1000)
    }
}

type Source = Box<dyn std::error::Error + Send + Sync + 'static>;

struct Inner {
    code: ErrorCode,
    retry: RetryClass,
    effect: Effect,
    guard: Option<GuardId>,
    retry_after: Option<RetryAfter>,
    reconcile: Option<ReconcileRef>,
    origin: Option<&'static str>,
    source: Option<Source>,
}

enum Repr {
    /// Registry defaults; no allocation (hot-path errors, §8).
    Static(&'static StaticError),
    Boxed(Box<Inner>),
}

/// The error value (SEAM-20 §3.7). Two words: a static reference for registry-default errors (no allocation,
/// so an overload storm cannot turn error construction into memory pressure, MVP §18 L1237) or a box.
/// The kind always comes from the registry entry of the code, never from the raise site.
#[must_use]
pub struct NvStxError(Repr);

impl NvStxError {
    /// Starts an error with the registry defaults of `code` applied.
    pub fn builder(code: ErrorCode) -> Builder {
        let entry = registry::lookup(code);
        Builder {
            code,
            entry,
            retry: entry.map_or(RetryClass::No, CodeEntry::retry),
            effect: entry.map_or(Effect::None, CodeEntry::effect),
            guard: None,
            retry_after: None,
            reconcile: None,
            origin: None,
            source: None,
        }
    }

    /// Wraps a registry-default static error without allocating.
    pub const fn from_static(e: &'static StaticError) -> Self {
        Self(Repr::Static(e))
    }

    fn parts(&self) -> (ErrorCode, RetryClass, Effect) {
        match &self.0 {
            Repr::Static(s) => (s.code, s.retry, s.effect),
            Repr::Boxed(b) => (b.code, b.retry, b.effect),
        }
    }

    fn inner(&self) -> Option<&Inner> {
        match &self.0 {
            Repr::Static(_) => None,
            Repr::Boxed(b) => Some(b),
        }
    }

    /// The code.
    pub fn code(&self) -> ErrorCode {
        self.parts().0
    }
    /// The registry entry of the code, if this build knows it.
    pub fn entry(&self) -> Option<&'static CodeEntry> {
        registry::lookup(self.code())
    }
    /// The kind, from the registry; a code this build does not know is `internal` (ERR_UNKNOWN_CODE semantics).
    pub fn kind(&self) -> ErrorKind {
        self.entry().map_or(ErrorKind::Internal, CodeEntry::kind)
    }
    /// The retry class (always within the entry's `retry_allowed`).
    pub fn retry(&self) -> RetryClass {
        self.parts().1
    }
    /// The effect.
    pub fn effect(&self) -> Effect {
        self.parts().2
    }
    /// The rejecting guard.
    pub fn guard(&self) -> Option<GuardId> {
        self.inner().and_then(|i| i.guard)
    }
    /// The server retry hint.
    pub fn retry_after(&self) -> Option<RetryAfter> {
        self.inner().and_then(|i| i.retry_after)
    }
    /// The reconcile reference; always present when the effect is `Unknown` for a registered code other than
    /// `ERR_INTERNAL` (see [`Builder::build`]).
    pub fn reconcile(&self) -> Option<&ReconcileRef> {
        self.inner().and_then(|i| i.reconcile.as_ref())
    }
    /// The static origin component; operator audience only (§3.9).
    pub fn origin(&self) -> Option<&'static str> {
        self.inner().and_then(|i| i.origin)
    }
    /// Whether this error is the allocation-free static form.
    pub fn is_static(&self) -> bool {
        matches!(self.0, Repr::Static(_))
    }
    /// The English message template of the code; `Internal error.` for an unknown code.
    pub fn message(&self) -> &'static str {
        self.entry().map_or("Internal error.", CodeEntry::message)
    }
}

/// Builds an [`NvStxError`]. The registry bounds every choice: a retry class outside `retry_allowed` or an
/// effect outside the default and `effect_allowed` is a defect (debug assertion) and is clamped to the registry
/// default in release builds (SEAM-20 §3.7).
#[must_use]
pub struct Builder {
    code: ErrorCode,
    entry: Option<&'static CodeEntry>,
    retry: RetryClass,
    effect: Effect,
    guard: Option<GuardId>,
    retry_after: Option<RetryAfter>,
    reconcile: Option<ReconcileRef>,
    origin: Option<&'static str>,
    source: Option<Source>,
}

impl Builder {
    fn default_retry(&self) -> RetryClass {
        self.entry.map_or(RetryClass::No, CodeEntry::retry)
    }
    fn default_effect(&self) -> Effect {
        self.entry.map_or(Effect::None, CodeEntry::effect)
    }

    /// Chooses a retry class from the entry's `retry_allowed`.
    pub fn retry(mut self, r: RetryClass) -> Self {
        let ok = self.entry.is_some_and(|e| e.allows_retry(r));
        debug_assert!(
            ok,
            "{}: retry class {} not in retry_allowed",
            self.code,
            r.name()
        );
        self.retry = if ok { r } else { self.default_retry() };
        self
    }

    /// Sets the effect from how far execution got: the registry default or one of `effect_allowed`.
    /// `Unknown` also needs [`Builder::reconcile`]. `Partial` is refused until `PartialOutcome` exists
    /// (§3.18), because `Partial` requires one (§3.7 field rules).
    pub fn effect(mut self, e: Effect) -> Self {
        let ok = e != Effect::Partial && self.entry.is_some_and(|en| en.allows_effect(e));
        debug_assert!(ok, "{}: effect {} not allowed", self.code, e.name());
        self.effect = if ok { e } else { self.default_effect() };
        self
    }

    /// Records the guard that rejected the request.
    pub fn guard(mut self, g: GuardId) -> Self {
        self.guard = Some(g);
        self
    }

    /// Server retry hint in milliseconds, clamped to `1..=3_600_000`.
    pub fn retry_after(mut self, ms: u32) -> Self {
        self.retry_after = RetryAfter::from_millis(ms.clamp(1, RetryAfter::MAX_MS));
        self
    }

    /// The identity to reconcile by; required when the effect is `Unknown` (INV-ERR-13).
    pub fn reconcile(mut self, r: ReconcileRef) -> Self {
        self.reconcile = Some(r);
        self
    }

    /// Static origin component (`nv-stx-storage/kernel.publication`); operator audience only.
    pub fn origin(mut self, o: &'static str) -> Self {
        self.origin = Some(o);
        self
    }

    /// In-process cause; never serialised and never rendered to callers (INV-ERR-05).
    pub fn source(mut self, e: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(e));
        self
    }

    /// Finishes the error. Registry defaults with no extra field give the allocation-free static form.
    ///
    /// `Effect::Unknown` without a `ReconcileRef` violates INV-ERR-13: it is a debug assertion, and in release
    /// the error becomes `ERR_INTERNAL` with effect `Unknown` and retry `no` (the defect is reported as an
    /// internal error; replay is never suggested, and the uncertain effect is not hidden), keeping guard, origin
    /// and source for diagnosis (SEAM-20 §3.17).
    pub fn build(mut self) -> NvStxError {
        let unreconcilable = self.effect == Effect::Unknown && self.reconcile.is_none();
        debug_assert!(
            !unreconcilable,
            "{}: effect unknown without a ReconcileRef (INV-ERR-13)",
            self.code
        );
        if unreconcilable {
            // SEAM-20 INV-ERR-13: an unknown effect never travels without its reconcile identity.
            self.code = err::ERR_INTERNAL;
            self.entry = registry::lookup(err::ERR_INTERNAL);
            self.retry = RetryClass::No;
            self.retry_after = None;
        }
        let defaults = self.retry == self.default_retry()
            && self.effect == self.default_effect()
            && self.guard.is_none()
            && self.retry_after.is_none()
            && self.reconcile.is_none()
            && self.origin.is_none()
            && self.source.is_none();
        if defaults && let Some(s) = self.entry.and_then(CodeEntry::static_error) {
            return NvStxError(Repr::Static(s));
        }
        NvStxError(Repr::Boxed(Box::new(Inner {
            code: self.code,
            retry: self.retry,
            effect: self.effect,
            guard: self.guard,
            retry_after: self.retry_after,
            reconcile: self.reconcile,
            origin: self.origin,
            source: self.source,
        })))
    }
}

/// `NAME: message`; never the source text, parameters or origin (INV-ERR-05).
impl fmt::Display for NvStxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

/// Diagnostic form for in-process logs: the model fields, and only whether a source exists.
impl fmt::Debug for NvStxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("NvStxError");
        d.field("code", &self.code())
            .field("kind", &self.kind())
            .field("retry", &self.retry())
            .field("effect", &self.effect());
        if let Some(i) = self.inner() {
            d.field("guard", &i.guard)
                .field("retry_after", &i.retry_after)
                .field("reconcile", &i.reconcile)
                .field("origin", &i.origin)
                .field("has_source", &i.source.is_some());
        }
        d.finish()
    }
}

impl std::error::Error for NvStxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            Repr::Boxed(b) => b
                .source
                .as_deref()
                .map(|s| s as &(dyn std::error::Error + 'static)),
            Repr::Static(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct Secret;
    impl fmt::Display for Secret {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("tenant-b bucket payroll-2026")
        }
    }
    impl std::error::Error for Secret {}

    const COMMIT: ReconcileRef = ReconcileRef::Commit { commit_id: 7 };

    #[test]
    fn size_is_two_words_and_option_is_free() {
        assert_eq!(
            core::mem::size_of::<NvStxError>(),
            2 * core::mem::size_of::<usize>()
        );
        assert_eq!(
            core::mem::size_of::<Option<NvStxError>>(),
            core::mem::size_of::<NvStxError>()
        );
    }

    #[test]
    fn registry_defaults_are_static_and_hot_path_codes_do_not_allocate() {
        for c in [
            err::ERR_INTERNAL,
            err::ERR_DEADLINE_EXCEEDED,
            err::ERR_DEADLINE_TOO_SHORT,
            err::ERR_UNSUPPORTED,
            err::ERR_CANCELLED,
            err::ERR_CONCEALED_NOT_FOUND,
        ] {
            let e = NvStxError::builder(c).build();
            assert!(e.is_static(), "{c}");
            assert_eq!(e.code(), c);
        }
        let s = registry::lookup(err::ERR_UNSUPPORTED)
            .and_then(CodeEntry::static_error)
            .expect("static");
        let e = NvStxError::from_static(s);
        assert_eq!(e.kind(), ErrorKind::UnsupportedFeature);
        assert_eq!(e.retry(), RetryClass::No);
        assert_eq!(e.effect(), Effect::None);
    }

    #[test]
    fn kind_comes_from_registry() {
        let e = NvStxError::builder(err::ERR_PROVIDER_UNAVAILABLE).build();
        assert_eq!(e.kind(), ErrorKind::ProviderUnavailable);
        assert_eq!(e.retry(), RetryClass::Backoff);
        let unknown = ErrorCode::from_wire(0x0300_0063).expect("valid layout");
        let e = NvStxError::builder(unknown).build();
        assert_eq!(e.kind(), ErrorKind::Internal);
        assert_eq!(e.retry(), RetryClass::No);
        assert_eq!(e.code(), unknown, "the decoded code is kept");
    }

    #[test]
    fn allowed_choices_are_kept() {
        let e = NvStxError::builder(err::ERR_PROVIDER_UNAVAILABLE)
            .retry(RetryClass::AfterChange)
            .build();
        assert_eq!(e.retry(), RetryClass::AfterChange);
        assert!(!e.is_static());
        let e = NvStxError::builder(err::ERR_CANCELLED)
            .effect(Effect::Committed)
            .build();
        assert_eq!(e.effect(), Effect::Committed);
        let e = NvStxError::builder(err::ERR_TRANSPORT_LOST)
            .effect(Effect::Unknown)
            .reconcile(COMMIT)
            .build();
        assert_eq!(e.effect(), Effect::Unknown);
        assert_eq!(e.reconcile(), Some(&COMMIT));
        assert_eq!(e.code(), err::ERR_TRANSPORT_LOST);
        let e = NvStxError::builder(err::ERR_OUTCOME_UNKNOWN)
            .reconcile(COMMIT)
            .build();
        assert_eq!(
            (e.code(), e.effect()),
            (err::ERR_OUTCOME_UNKNOWN, Effect::Unknown)
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "not in retry_allowed")]
    fn disallowed_retry_is_a_debug_defect() {
        let _ = NvStxError::builder(err::ERR_INTERNAL)
            .retry(RetryClass::Backoff)
            .build();
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "not allowed")]
    fn disallowed_effect_is_a_debug_defect() {
        let _ = NvStxError::builder(err::ERR_UNSUPPORTED)
            .effect(Effect::Committed)
            .build();
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "INV-ERR-13")]
    fn unknown_without_reconcile_is_a_debug_defect() {
        let _ = NvStxError::builder(err::ERR_OUTCOME_UNKNOWN).build();
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn release_clamps_to_registry_defaults() {
        let e = NvStxError::builder(err::ERR_INTERNAL)
            .retry(RetryClass::Backoff)
            .build();
        assert_eq!(e.retry(), RetryClass::No);
        let e = NvStxError::builder(err::ERR_UNSUPPORTED)
            .effect(Effect::Committed)
            .build();
        assert_eq!(e.effect(), Effect::None);
        let e = NvStxError::builder(err::ERR_CANCELLED)
            .effect(Effect::Partial)
            .build();
        assert_eq!(e.effect(), Effect::None, "Partial needs a PartialOutcome");
        // Paired positive: an allowed choice on the same builder path is kept.
        let e = NvStxError::builder(err::ERR_CANCELLED)
            .effect(Effect::Committed)
            .build();
        assert_eq!(e.effect(), Effect::Committed);
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn release_unknown_without_reconcile_becomes_internal() {
        let e = NvStxError::builder(err::ERR_OUTCOME_UNKNOWN)
            .origin("nv-stx-storage/kernel.publication")
            .build();
        assert_eq!(e.code(), err::ERR_INTERNAL);
        assert_eq!(e.kind(), ErrorKind::Internal);
        assert_eq!(
            e.effect(),
            Effect::Unknown,
            "the uncertain effect is not hidden"
        );
        assert_eq!(e.retry(), RetryClass::No, "replay is never suggested");
        assert_eq!(e.origin(), Some("nv-stx-storage/kernel.publication"));
        let e = NvStxError::builder(err::ERR_DEADLINE_EXCEEDED)
            .effect(Effect::Unknown)
            .build();
        assert_eq!(e.code(), err::ERR_INTERNAL);
    }

    #[test]
    fn display_and_debug_never_render_source_text() {
        let e = NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE)
            .source(Secret)
            .origin("nv-stx-agent/mgmt")
            .build();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("payroll"), "{shown}");
        assert!(!shown.contains("tenant-b"), "{shown}");
        assert_eq!(
            e.to_string(),
            "ERR_DEPENDENCY_UNAVAILABLE: A required dependency is unavailable."
        );
        // Paired positive: the in-process cause is still reachable through Error::source.
        let src = std::error::Error::source(&e).expect("source kept in process");
        assert!(src.to_string().contains("payroll"));
    }

    #[test]
    fn guard_and_retry_after() {
        let g = GuardId::new("io.g4").expect("valid guard");
        let e = NvStxError::builder(err::ERR_REVISION_CONFLICT)
            .guard(g)
            .retry_after(0)
            .build();
        assert_eq!(e.guard().map(GuardId::as_str), Some("io.g4"));
        assert_eq!(e.retry_after().map(RetryAfter::as_millis), Some(1));
        let e = NvStxError::builder(err::ERR_REVISION_CONFLICT)
            .retry_after(u32::MAX)
            .build();
        assert_eq!(
            e.retry_after().map(RetryAfter::as_millis),
            Some(RetryAfter::MAX_MS)
        );
        assert_eq!(
            RetryAfter::from_millis(1001).map(RetryAfter::as_secs_ceil),
            Some(2)
        );
        assert_eq!(RetryAfter::from_millis(0), None);
        for bad in [
            "",
            "io",
            "io.",
            "IO.g4",
            "toolong.g",
            "i.g",
            "io.G4",
            "io.g-4",
        ] {
            assert!(GuardId::new(bad).is_none(), "{bad}");
        }
        for good in ["lk.writer_lock", "auz.cap.check2", "md.g1"] {
            assert!(GuardId::new(good).is_some(), "{good}");
        }
    }
}
