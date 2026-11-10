//! Sensitivity markers for telemetry fields (SEAM-18 §3.2).
//!
//! - [`NeverEmit`] marks an S5 type (keys and key material, tokens, session tickets, passwords, API, refresh and
//!   recovery secrets, raw RDMA or lock capabilities): it has no telemetry form at all (INV-TEL-07). The owning seam's
//!   crate implements it on its own type, and that type's `Debug` must name no secret byte, because `Debug` is what a
//!   `tracing` field written as `?value` renders into a log line or span.
//! - [`TelemetryField`] is the typed field gate of the log, audit, metric and trace field APIs: sealed in this crate
//!   and implemented only for plain scalars, so no crate can make an S5 type a telemetry field. There is no
//!   `impl TelemetryField for T where T: NeverEmit` (CT-TEL-03); the compile-fail examples below prove it.
//! - [`MetricLabelValue`] is the metric-label gate: sealed and implemented here only for bounded enums (none yet), so
//!   SEAM-02 ID types, object keys, request IDs and every S5 type can never become a label (INV-TEL-08).
//!
//! ```
//! // The same S5 type, shown with its redacted Debug: everything but the field call compiles.
//! struct Secret([u8; 32]);
//! impl core::fmt::Debug for Secret {
//!     fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
//!         write!(f, "Secret(len={})", self.0.len())
//!     }
//! }
//! impl nv_stx_telemetry::scope::NeverEmit for Secret {}
//! let _ = format!("{:?}", Secret([7; 32]));
//! ```
//!
//! ```compile_fail
//! // CT-TEL-03: a type that is NeverEmit is not a telemetry field.
//! struct Secret([u8; 32]);
//! impl core::fmt::Debug for Secret {
//!     fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
//!         write!(f, "Secret(len={})", self.0.len())
//!     }
//! }
//! impl nv_stx_telemetry::scope::NeverEmit for Secret {}
//! let _ = nv_stx_telemetry::scope::field(&Secret([7; 32]));
//! ```
//!
//! ```compile_fail
//! // CT-TEL-03: TelemetryField is sealed; no crate outside nv-stx-telemetry can implement it.
//! struct Secret([u8; 32]);
//! impl nv_stx_telemetry::scope::TelemetryField for Secret {
//!     fn value(&self) -> nv_stx_telemetry::scope::FieldValue<'_> {
//!         nv_stx_telemetry::scope::FieldValue::U64(0)
//!     }
//! }
//! ```
//!
//! ```compile_fail
//! // CT-TEL-03: no metric label from an S5 type, nor from a plain string.
//! fn label<T: nv_stx_telemetry::scope::MetricLabelValue>(_: &T) {}
//! label(&"tenant-a");
//! ```

use core::fmt;

mod sealed {
    pub trait Sealed {}
}

/// Marker for S5 (`never-emit`) types (SEAM-18 §3.2, INV-TEL-07). Implemented by the owning seam's crate on its own
/// secret-bearing types. A type that implements it never implements [`TelemetryField`] or [`MetricLabelValue`] (both
/// sealed here), and its `Debug` names no secret byte ([`debug_names_none_of`] is the check its tests run).
pub trait NeverEmit: fmt::Debug {}

/// One telemetry field value of the typed field APIs: plain scalars and static text only.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FieldValue<'a> {
    /// A boolean.
    Bool(bool),
    /// An unsigned integer.
    U64(u64),
    /// A signed integer.
    I64(i64),
    /// A float.
    F64(f64),
    /// Static text, such as an enum's name: never runtime data, so never a secret.
    Static(&'a str),
}

/// A value the log, audit, metric and trace field APIs accept (SEAM-18 §3.2). Sealed: implemented only here, for
/// plain scalars and `&'static str`, so an S5 type can never be passed to a field API (CT-TEL-03).
pub trait TelemetryField: sealed::Sealed {
    /// The field value.
    fn value(&self) -> FieldValue<'_>;
}

/// The typed field gate: what a field API calls to take a value (SEAM-18 §3.2).
pub fn field<T: TelemetryField + ?Sized>(v: &T) -> FieldValue<'_> {
    v.value()
}

macro_rules! scalar_fields {
    ($($t:ty => $variant:ident as $cast:ty),* $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl TelemetryField for $t {
            fn value(&self) -> FieldValue<'_> {
                FieldValue::$variant(<$cast>::from(*self))
            }
        }
    )*};
}

scalar_fields!(
    bool => Bool as bool,
    u8 => U64 as u64,
    u16 => U64 as u64,
    u32 => U64 as u64,
    u64 => U64 as u64,
    i8 => I64 as i64,
    i16 => I64 as i64,
    i32 => I64 as i64,
    i64 => I64 as i64,
    f32 => F64 as f64,
    f64 => F64 as f64,
);

impl sealed::Sealed for &'static str {}
impl TelemetryField for &'static str {
    fn value(&self) -> FieldValue<'_> {
        FieldValue::Static(self)
    }
}

/// A metric label value (SEAM-18 §3.2, INV-TEL-08). Sealed and implemented here only for bounded enums and interned
/// dimension types, of which there are none yet: SEAM-02 ID types, `ObjectKey`, `RequestId`, strings and every S5
/// type deliberately do not implement it.
pub trait MetricLabelValue: sealed::Sealed {
    /// The label text.
    fn label(&self) -> &'static str;
}

/// Whether `v`'s `Debug` text names none of `secret`'s bytes, in any of the forms a careless `Debug` would print them:
/// the bytes as text, lower or upper hex, or a byte list (`[1, 2, ...]`). An empty
/// secret is refused (`false`): a check against nothing proves nothing. What every [`NeverEmit`] type's tests run
/// (INV-TEL-07, CT-TEL-03 runtime half).
pub fn debug_names_none_of<T: NeverEmit + ?Sized>(v: &T, secret: &[u8]) -> bool {
    if secret.is_empty() {
        return false;
    }
    let shown = format!("{v:?}");
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let list = format!("{secret:?}");
    let list_inner = list
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let text = String::from_utf8_lossy(secret).into_owned();
    let mut forms = vec![hex.clone(), hex.to_ascii_uppercase(), list_inner];
    if secret.len() >= 4 && !text.contains('\u{fffd}') {
        forms.push(text);
    }
    forms
        .iter()
        .filter(|f| f.len() >= 4)
        .all(|f| !shown.contains(f.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Leaky([u8; 16]);
    impl fmt::Debug for Leaky {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Leaky({:?})", self.0)
        }
    }
    impl NeverEmit for Leaky {}

    struct Hexy([u8; 16]);
    impl fmt::Debug for Hexy {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let h: String = self.0.iter().map(|b| format!("{b:02X}")).collect();
            write!(f, "Hexy({h})")
        }
    }
    impl NeverEmit for Hexy {}

    struct Quiet([u8; 16]);
    impl fmt::Debug for Quiet {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            // holds the secret, shows only its length
            write!(f, "Quiet(len={})", self.0.len())
        }
    }
    impl NeverEmit for Quiet {}

    /// DENY: a `Debug` that prints the bytes as a list or as hex is caught; an empty secret is never a pass. ALLOW: a
    /// redacted `Debug` passes, and the scalar field gate still takes plain values.
    #[test]
    fn the_runtime_check_catches_a_leaky_debug() {
        let s = [
            0x5a, 0x11, 0xc3, 0x07, 0x99, 0x42, 0x10, 0xfe, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        assert!(!debug_names_none_of(&Leaky(s), &s));
        assert!(!debug_names_none_of(&Hexy(s), &s));
        assert!(!debug_names_none_of(&Quiet(s), &[]));
        assert!(debug_names_none_of(&Quiet(s), &s));
        assert_eq!(field(&7u32), FieldValue::U64(7));
        assert_eq!(field(&"put"), FieldValue::Static("put"));
    }
}
