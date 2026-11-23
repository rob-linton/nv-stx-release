//! `nv-stx-plugin-sdk`: author-facing safe plugin SDK (SEAM-16 0.3 §3.1, §3.13): contexts, `Decision`, `#[hook]`
//! and `plugin!`. The wire shims, the worker main and the abort-on-panic hook are in `nv-stx-plugin-sdk-rt`.
//!
//! A plugin worker is a binary crate with `#![forbid(unsafe_code)]`:
//!
//! ```text
//! use nv_stx_plugin_sdk::prelude::*;
//!
//! #[hook("put.admit")]
//! fn require_dataset(ctx: &MetadataContext) -> Decision {
//!     match ctx.user_metadata("dataset-id") {
//!         Some(_) => Decision::Continue,
//!         None => Decision::deny("dataset-id metadata is required"),
//!     }
//! }
//!
//! nv_stx_plugin_sdk::plugin!("dataset-validator", require_dataset);
//! ```
//!
//! [DESIGN] interim (WP-M0-15 slice 2, metadata gates only): handlers take `&MetadataContext` and return `Decision`
//! with constructors (`Decision::deny`) where the SEAM-16 §3.13 sketch shows `MetadataContext<Settings>` by value
//! and `Decision::Deny("…")`; the Gate B2 SDK freeze settles the final shape.
#![forbid(unsafe_code)]

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod context;
pub mod decision;
pub mod digest;
pub mod host;
pub mod options;
pub mod prepublish;
pub mod settings;
pub mod validate;

pub use context::{
    CandidateContext, CommittedEvent, MetadataContext, PartContext, VersionKind, WindowContext,
};
pub use host::{
    BindingKey, CatalogEntry, CatalogSnapshot, HostError, JobHandle, Level, OutputHandle,
    PermittedMetadata, Proposal, ReadChunk, SourceHandle,
};
pub use nv_stx_plugin_sdk_macros::{callback, config, hook};
pub use nv_stx_plugin_sdk_rt::HookEntry;
pub use options::{Choice, OptionsPage, OptionsQuery};
pub use prepublish::PrePublish;
pub use settings::{ConfigError, Decimal};
pub use validate::{Finding, ValidateQuery, ValidateVerdict};

use decision::{Decision, Reason};

/// A plugin's typed bucket-binding settings, declared with `#[config]` on a struct (SEAM-16 §3.13, §3.22.1). The
/// macro implements it; authors never do.
///
/// `nv-stx-plugin pack` writes [`Self::SCHEMA`] as the package's `bucket_binding` scope schema (slice C1). (WP-D1-08
/// task 2, slice C2) A handler reads the binding's values as the struct with a context's `config::<T>()` (or
/// [`Self::from_config_json`] over `config_json`), checked again against the constraints the schema states.
pub trait Config: Sized {
    /// The `bucket_binding` scope's JSON Schema, in the subset the agent admits (SEAM-16 V9), keys sorted.
    const SCHEMA: &'static str;
    /// The marker, length and schema `pack` finds in the built worker; not part of the author API.
    #[doc(hidden)]
    const EMBEDDED: &'static [u8];

    /// Each declared field from `fields`, checked against its `#[config(..)]` constraints; the macro writes it.
    ///
    /// # Errors
    /// The first field that is missing, of the wrong type or outside its constraints.
    #[doc(hidden)]
    fn from_fields(fields: &mut settings::Fields) -> Result<Self, settings::ConfigError>;

    /// The struct read from the binding's settings `json` (canonical JSON, `config_json`): a flat object with exactly
    /// the declared fields (optional ones may be absent), each within its declared constraints.
    ///
    /// # Errors
    /// The field and the constraint it broke (an unknown key is `not a declared setting`); never the value.
    fn from_config_json(json: &str) -> Result<Self, settings::ConfigError> {
        let mut fields = settings::Fields::parse(json)?;
        let value = Self::from_fields(&mut fields)?;
        fields.finish()?;
        Ok(value)
    }
}

/// The signature of a metadata gate.
pub type HookFn = fn(&MetadataContext) -> Decision;

/// The signature of an `object.committed` observer: `Ok(())` acknowledges the event; `Err` is a typed author error
/// with a bounded reason. Neither changes the acknowledged PUT (SEAM-16 INV-EXT-24).
pub type EventFn = fn(&CommittedEvent) -> Result<(), Reason>;

/// The signature of an `object.pre-publish` gate: `Ok` is its answer (publish with a proposal, deny or
/// indeterminate); `Err` is a typed author error with a bounded reason, which the broker never reads as success.
pub type CandidateFn = fn(&CandidateContext) -> Result<PrePublish, Reason>;

/// The signature of a `put.inspect` gate: one window of the PUT's body in, a decision out (WP-D2-03 task 3). A
/// `Decision::Continue` says nothing about bytes the gate was not shown.
pub type InspectFn = fn(&WindowContext<'_>) -> Decision;

/// The signature of a `multipart.part-ready` gate: one UploadPart in, a decision out (WP-D2-03 task 3). A
/// `Decision::Continue` covers this part only, never the assembled object.
pub type PartFn = fn(&PartContext) -> Decision;

/// The signature of a `config.options` callback (WP-D2-02 task 3): `Ok` is one page of choices for the queried
/// field; `Err` is a typed author error, which the broker reports as an unavailable resolver, never as an empty list.
/// The query is all it sees: no host handle, so it cannot cause an effect (SEAM-16 INV-EXT-47).
pub type OptionsFn = fn(&OptionsQuery) -> Result<OptionsPage, Reason>;

/// The signature of a `config.validate` callback (WP-D2-02 task 3): `Ok` is the verdict on the candidate, valid or
/// invalid with field-scoped findings; `Err` is a typed author error, which the broker reports as an unavailable
/// validator, never as valid. The query is all it sees: no host handle, so it cannot cause an effect (SEAM-16
/// INV-EXT-47).
pub type ValidateFn = fn(&ValidateQuery) -> Result<ValidateVerdict, Reason>;

/// Runs a worker with the given hooks; `plugin!` calls it from `main`.
pub fn run(entry: &str, hooks: &[HookEntry]) -> std::process::ExitCode {
    nv_stx_plugin_sdk_rt::main_with(hooks, entry)
}

/// Generates `fn main()` for a worker serving the listed `#[hook]` functions:
/// `plugin!("entry-name", handler_a, handler_b);`. A plugin with settings names its `#[config]` type first:
/// `plugin!("entry-name", config = Settings, handler_a);`, which keeps the schema in the worker's bytes for
/// `nv-stx-plugin pack` (never read at run time).
#[macro_export]
macro_rules! plugin {
    ($entry:literal, config = $cfg:ty, $($handler:ident),+ $(,)?) => {
        fn main() -> ::std::process::ExitCode {
            ::core::hint::black_box(<$cfg as $crate::Config>::EMBEDDED);
            $crate::run($entry, &[$($handler::ENTRY),+])
        }
    };
    ($entry:literal, $($handler:ident),+ $(,)?) => {
        fn main() -> ::std::process::ExitCode {
            $crate::run($entry, &[$($handler::ENTRY),+])
        }
    };
}

/// Used by the code `#[hook]` and `#[callback]` generate; not part of the author API.
#[doc(hidden)]
pub mod __private {
    use crate::{
        CandidateContext, CandidateFn, CommittedEvent, EventFn, HookFn, InspectFn, MetadataContext,
        OptionsFn, OptionsQuery, PartContext, PartFn, ValidateFn, ValidateQuery, WindowContext,
    };
    pub use nv_stx_plugin_sdk_rt::Handler;
    pub use nv_stx_plugin_sdk_rt::proto::hook_result::Result as WireResult;
    pub use nv_stx_plugin_sdk_rt::proto::{
        CandidateInput, CommittedInput, ConfigCallbackRequest, Decision as WireDecision,
        InspectInput, MetadataInput, PartInput, StreamWindow, WorkerError,
    };

    /// Runs the typed `multipart.part-ready` gate `f` on one part and returns the wire decision. The parameter type
    /// pins the handler signature, as for [`dispatch`].
    pub fn dispatch_part(input: &PartInput, f: PartFn) -> WireDecision {
        f(&PartContext::from_input(input)).to_proto()
    }

    /// Runs the typed `put.inspect` gate `f` on one window and returns the wire decision. The parameter type pins
    /// the handler signature, as for [`dispatch`].
    pub fn dispatch_inspect(
        input: &InspectInput,
        window: &StreamWindow,
        bytes: &[u8],
        f: InspectFn,
    ) -> WireDecision {
        f(&WindowContext::from_input(input, window, bytes)).to_proto()
    }

    /// Runs the typed `config.options` callback `f` on the broker's query: `Ok` becomes its checked wire page (a page
    /// outside the SDK bounds becomes a typed error), `Err` a typed author error carrying the reason. The parameter
    /// type pins the callback signature, as for [`dispatch`].
    pub fn dispatch_options(input: &ConfigCallbackRequest, f: OptionsFn) -> WireResult {
        let query = OptionsQuery::from_wire(input);
        match f(&query) {
            Ok(page) => page.to_wire(&query),
            Err(r) => WireResult::Error(WorkerError {
                code: String::new(),
                detail: r.as_str().to_owned(),
            }),
        }
    }

    /// Runs the typed `config.validate` callback `f` on the broker's query: `Ok` becomes its checked wire verdict,
    /// stated explicitly (a verdict outside the SDK bounds becomes a typed error), `Err` a typed author error carrying
    /// the reason. The parameter type pins the callback signature, as for [`dispatch`].
    pub fn dispatch_validate(input: &ConfigCallbackRequest, f: ValidateFn) -> WireResult {
        let query = ValidateQuery::from_wire(input);
        match f(&query) {
            Ok(verdict) => verdict.to_wire(),
            Err(r) => WireResult::Error(WorkerError {
                code: String::new(),
                detail: r.as_str().to_owned(),
            }),
        }
    }

    /// Runs the typed `object.pre-publish` gate `f` on a candidate input: `Ok` becomes its checked wire answer (a
    /// proposal outside the SDK bounds becomes a typed error), `Err` a typed author error carrying the reason. The
    /// parameter type pins the handler signature, as for [`dispatch`].
    pub fn dispatch_candidate(input: &CandidateInput, f: CandidateFn) -> WireResult {
        match f(&CandidateContext::from_input(input)) {
            Ok(answer) => answer.to_wire(),
            Err(r) => WireResult::Error(WorkerError {
                code: String::new(),
                detail: r.as_str().to_owned(),
            }),
        }
    }

    /// Runs the typed handler `f` of `hook` on a wire input and returns the wire decision, or a typed author error
    /// for a decision code without V12's syntax (WP-D2-02 slice 6). The parameter type pins the handler signature: a
    /// `#[hook]` function with another signature does not compile.
    pub fn dispatch(hook: &str, input: &MetadataInput, f: HookFn) -> WireResult {
        f(&MetadataContext::from_input(hook, input)).to_wire()
    }

    /// Runs the typed observer `f` on a committed-object input: `Ok` becomes the wire `Ack`, `Err` a typed author
    /// error carrying the reason. The parameter type pins the observer signature, as for [`dispatch`].
    pub fn dispatch_event(input: &CommittedInput, f: EventFn) -> Result<(), WorkerError> {
        f(&CommittedEvent::from_input(input)).map_err(|r| WorkerError {
            code: String::new(),
            detail: r.as_str().to_owned(),
        })
    }
}

/// What plugin authors import.
pub mod prelude {
    pub use crate::decision::{Code, Decision, Reason};
    pub use crate::{
        BindingKey, CandidateContext, CatalogEntry, CatalogSnapshot, Choice, CommittedEvent,
        Finding, HookEntry, HostError, JobHandle, Level, MetadataContext, OptionsPage,
        OptionsQuery, OutputHandle, PartContext, PermittedMetadata, PrePublish, Proposal,
        ReadChunk, SourceHandle, ValidateQuery, ValidateVerdict, VersionKind, WindowContext,
    };
    pub use crate::{Config, ConfigError, Decimal, callback, config, hook};
}
