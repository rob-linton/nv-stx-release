//! `nv-stx-plugin-sdk-macros`: the `#[hook("…")]`, `#[config]` and
//! `#[callback("config.options" | "config.validate")]` attributes (SEAM-16 0.3 §3.13, §3.22.5; `#[callback]` since
//! WP-D2-02 task 3).
//!
//! Written on the raw `proc_macro` API, with no `syn` or `quote` dependency. `#[hook("put.admit")]` on
//! `fn name(ctx: &MetadataContext) -> Decision` keeps the function unchanged and adds a hidden module `name` with
//! `ENTRY: HookEntry` and a wire adapter. The `fn` and the `mod` live in different namespaces, so they can share the
//! name. `nv_stx_plugin_sdk::plugin!(name, …)` collects the entries. The adapter hands the function to
//! `nv_stx_plugin_sdk::__private::dispatch`, whose parameter type is `fn(&MetadataContext) -> Decision`, so a
//! handler with any other signature fails to compile.
//!
//! Only catalogued hooks are accepted, and of those only the synchronous metadata gates the M0 runtime serves, the
//! `object.committed` observer (`fn(&CommittedEvent) -> Result<(), Reason>`, WP-D1-07 task 5) and the
//! `object.pre-publish` candidate gate (`fn(&CandidateContext) -> Result<PrePublish, Reason>`, WP-D2-02 slice 1). Any
//! other name is a compile error that says which case applies.
#![forbid(unsafe_code)]

use proc_macro::{Delimiter, TokenStream, TokenTree};

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-16-plugin-extension.md`).
// A proc-macro crate may export only macros, so the constant is private here (read by `cargo xtask check-seams`).
#[allow(dead_code)]
const SEAM_VERSION: &str = "1.0";

/// The hooks the worker runtime serves, with their SEAM-16 §3.9 codes.
const SUPPORTED: [(&str, u16); 11] = [
    ("put.admit", 0x0001),
    ("put.inspect", 0x0002),
    ("multipart.part-ready", 0x0004),
    ("object.pre-publish", 0x0006),
    ("object.committed", 0x0008),
    ("get.admit", 0x0009),
    ("get.prepare", 0x000A),
    ("mutation.admit", 0x0012),
    ("head.admit", 0x0018),
    ("list.admit", 0x0019),
    // S3.9 slice 5a: an authorised explicit reprocessing job of one pinned version, observed as object.committed is
    ("job.requested", 0x0016),
];

/// The supported hooks whose handler is an observer (`fn(&CommittedEvent) -> Result<(), Reason>`); every other
/// supported hook is a metadata gate (`fn(&MetadataContext) -> Decision`).
const OBSERVERS: [&str; 2] = ["object.committed", "job.requested"];

/// The supported hooks whose handler is a candidate gate (`fn(&CandidateContext) -> Result<PrePublish, Reason>`,
/// WP-D2-02 slice 1).
const CANDIDATE_GATES: [&str; 1] = ["object.pre-publish"];

/// The supported hooks whose handler is a window gate (`fn(&WindowContext) -> Decision`, WP-D2-03 task 3): a
/// streaming hook served one window per invocation.
const INSPECTORS: [&str; 1] = ["put.inspect"];

/// The supported hooks whose handler is a part gate (`fn(&PartContext) -> Decision`, WP-D2-03 task 3): a sync gate
/// on one UploadPart that, in M1, declares no byte access.
const PART_GATES: [&str; 1] = ["multipart.part-ready"];

/// Every catalogued hook name (SEAM-16 §3.9), for a precise diagnostic.
const CATALOGUED: [&str; 27] = [
    "put.admit",
    "put.inspect",
    "multipart.initiated",
    "multipart.part-ready",
    "object.validate",
    "object.pre-publish",
    "object.commit-check",
    "object.committed",
    "get.admit",
    "get.prepare",
    "get.represent",
    "get.inspect",
    "get.completed",
    "object.metadata-changed",
    "object.acl-changed",
    "object.deleted",
    "object.retention-changed",
    "mutation.admit",
    "upload.aborted",
    "request.failed",
    "job.cancelled",
    "job.requested",
    "schedule.tick",
    "head.admit",
    "list.admit",
    "head.completed",
    "list.completed",
];

/// A configuration callback the worker runtime serves: its name, its SEAM-16 §3.9 callback code (range
/// 0x0100-0x01FF), the `__private` dispatch function whose parameter type pins the author's signature, and the runtime
/// `Handler` variant (WP-D2-02 task 3).
struct CallbackSpec {
    name: &'static str,
    code: u16,
    dispatch: &'static str,
    handler: &'static str,
    signature: &'static str,
}

/// Every configuration callback (SEAM-16 §3.22.5); the runtime serves all of them.
const SUPPORTED_CALLBACKS: [CallbackSpec; 2] = [
    CallbackSpec {
        name: "config.validate",
        code: 0x0100,
        dispatch: "dispatch_validate",
        handler: "Validate",
        signature: "fn name(q: &ValidateQuery) -> Result<ValidateVerdict, Reason>",
    },
    CallbackSpec {
        name: "config.options",
        code: 0x0101,
        dispatch: "dispatch_options",
        handler: "Options",
        signature: "fn name(q: &OptionsQuery) -> Result<OptionsPage, Reason>",
    },
];

mod config;

/// Declares a plugin's typed bucket-binding settings: `#[config] struct Settings { .. }` (module `config`).
#[proc_macro_attribute]
pub fn config(attr: TokenStream, item: TokenStream) -> TokenStream {
    match config::expand(attr, item) {
        Ok(ts) => ts,
        Err(msg) => format!("compile_error!({msg:?});")
            .parse()
            .unwrap_or_default(),
    }
}

/// Registers a function as the handler of one hook: `#[hook("put.admit")]`.
#[proc_macro_attribute]
pub fn hook(attr: TokenStream, item: TokenStream) -> TokenStream {
    match expand(attr, item) {
        Ok(ts) => ts,
        Err(msg) => format!("compile_error!({msg:?});")
            .parse()
            .unwrap_or_default(),
    }
}

/// Registers a function as a configuration callback (WP-D2-02 task 3): `#[callback("config.options")]` on
/// `fn name(q: &OptionsQuery) -> Result<OptionsPage, Reason>`, or `#[callback("config.validate")]` on
/// `fn name(q: &ValidateQuery) -> Result<ValidateVerdict, Reason>`. Like `#[hook]`, it keeps the function and adds a
/// hidden module `name` with `ENTRY`, which `plugin!` takes with the hooks. The adapter hands the function to
/// `nv_stx_plugin_sdk::__private::dispatch_options` or `dispatch_validate`, whose parameter type pins the signature. The
/// callback gets the query alone, no host handle, so it is side-effect free (SEAM-16 INV-EXT-47).
#[proc_macro_attribute]
pub fn callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    match expand_callback(attr, item) {
        Ok(ts) => ts,
        Err(msg) => format!("compile_error!({msg:?});")
            .parse()
            .unwrap_or_default(),
    }
}

/// The callback named `name`, or why it cannot be a callback of this runtime.
fn validate_callback(name: &str) -> Result<&'static CallbackSpec, String> {
    SUPPORTED_CALLBACKS
        .iter()
        .find(|c| c.name == name)
        .ok_or_else(|| {
            format!(
                "#[callback(\"{name}\")]: not a SEAM-16 §3.22.5 callback name (config.validate, config.options)"
            )
        })
}

fn expand_callback(attr: TokenStream, item: TokenStream) -> Result<TokenStream, String> {
    let attr: Vec<TokenTree> = attr.into_iter().collect();
    let usage = "#[callback] takes one string literal, for example #[callback(\"config.options\")]";
    let name = match attr.as_slice() {
        [TokenTree::Literal(l)] => {
            let text = l.to_string();
            let inner = text
                .strip_prefix('"')
                .and_then(|t| t.strip_suffix('"'))
                .ok_or(usage)?;
            if inner.contains(['\\', '"']) {
                return Err("#[callback] callback names contain no escapes".to_owned());
            }
            inner.to_owned()
        }
        _ => return Err(usage.to_owned()),
    };
    let spec = validate_callback(&name)?;
    let fn_name = fn_name(&item).map_err(|_| {
        format!(
            "#[callback(\"{name}\")] applies to a plain `{}` (not async, const, unsafe, extern or generic)",
            spec.signature
        )
    })?;
    let CallbackSpec {
        code,
        dispatch,
        handler,
        ..
    } = spec;
    let entry = format!(
        "#[doc(hidden)] #[allow(non_snake_case)] pub(crate) mod {fn_name} {{ \
         fn adapter(input: &::nv_stx_plugin_sdk::__private::ConfigCallbackRequest) \
             -> ::nv_stx_plugin_sdk::__private::WireResult {{ \
             ::nv_stx_plugin_sdk::__private::{dispatch}(input, super::{fn_name}) }} \
         pub const ENTRY: ::nv_stx_plugin_sdk::HookEntry = ::nv_stx_plugin_sdk::HookEntry {{ \
         hook: {name:?}, code: {code:#06x}, \
         handler: ::nv_stx_plugin_sdk::__private::Handler::{handler}(adapter) }}; }}"
    );
    let entry: TokenStream = entry
        .parse()
        .map_err(|_| "#[callback]: internal expansion error".to_owned())?;
    let mut out = item;
    out.extend(entry);
    Ok(out)
}

/// The hook code for `name`, or why it cannot be a hook of this runtime.
fn validate(name: &str) -> Result<u16, String> {
    if let Some((_, code)) = SUPPORTED.iter().find(|(n, _)| *n == name) {
        return Ok(*code);
    }
    if CATALOGUED.contains(&name) {
        Err(format!(
            "#[hook(\"{name}\")]: catalogued, but this SDK runtime serves only the synchronous metadata gates \
             (put.admit, get.admit, get.prepare, mutation.admit, head.admit, list.admit), the candidate gate \
             object.pre-publish, the window gate put.inspect, the part gate multipart.part-ready and the observers \
             object.committed and job.requested"
        ))
    } else {
        Err(format!("#[hook(\"{name}\")]: not a SEAM-16 §3.9 hook name"))
    }
}

/// The text inside a plain string literal, or an error.
fn string_literal(text: &str) -> Result<&str, String> {
    let inner = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or("#[hook] takes one string literal, for example #[hook(\"put.admit\")]")?;
    if inner.contains(['\\', '"']) {
        return Err("#[hook] hook names contain no escapes".to_owned());
    }
    Ok(inner)
}

fn expand(attr: TokenStream, item: TokenStream) -> Result<TokenStream, String> {
    let attr: Vec<TokenTree> = attr.into_iter().collect();
    let name = match attr.as_slice() {
        [TokenTree::Literal(l)] => string_literal(&l.to_string())?.to_owned(),
        _ => {
            return Err(
                "#[hook] takes one string literal, for example #[hook(\"put.admit\")]".to_owned(),
            );
        }
    };
    let code = validate(&name)?;
    let fn_name = fn_name(&item)?;
    let entry = if OBSERVERS.contains(&name.as_str()) {
        format!(
            "#[doc(hidden)] #[allow(non_snake_case)] pub(crate) mod {fn_name} {{ \
             fn adapter(input: &::nv_stx_plugin_sdk::__private::CommittedInput) \
                 -> ::core::result::Result<(), ::nv_stx_plugin_sdk::__private::WorkerError> {{ \
                 ::nv_stx_plugin_sdk::__private::dispatch_event(input, super::{fn_name}) }} \
             pub const ENTRY: ::nv_stx_plugin_sdk::HookEntry = ::nv_stx_plugin_sdk::HookEntry {{ \
             hook: {name:?}, code: {code:#06x}, \
             handler: ::nv_stx_plugin_sdk::__private::Handler::Event(adapter) }}; }}"
        )
    } else if CANDIDATE_GATES.contains(&name.as_str()) {
        format!(
            "#[doc(hidden)] #[allow(non_snake_case)] pub(crate) mod {fn_name} {{ \
             fn adapter(input: &::nv_stx_plugin_sdk::__private::CandidateInput) \
                 -> ::nv_stx_plugin_sdk::__private::WireResult {{ \
                 ::nv_stx_plugin_sdk::__private::dispatch_candidate(input, super::{fn_name}) }} \
             pub const ENTRY: ::nv_stx_plugin_sdk::HookEntry = ::nv_stx_plugin_sdk::HookEntry {{ \
             hook: {name:?}, code: {code:#06x}, \
             handler: ::nv_stx_plugin_sdk::__private::Handler::Candidate(adapter) }}; }}"
        )
    } else if INSPECTORS.contains(&name.as_str()) {
        format!(
            "#[doc(hidden)] #[allow(non_snake_case)] pub(crate) mod {fn_name} {{ \
             fn adapter(input: &::nv_stx_plugin_sdk::__private::InspectInput, \
                 window: &::nv_stx_plugin_sdk::__private::StreamWindow, bytes: &[u8]) \
                 -> ::nv_stx_plugin_sdk::__private::WireDecision {{ \
                 ::nv_stx_plugin_sdk::__private::dispatch_inspect(input, window, bytes, super::{fn_name}) }} \
             pub const ENTRY: ::nv_stx_plugin_sdk::HookEntry = ::nv_stx_plugin_sdk::HookEntry {{ \
             hook: {name:?}, code: {code:#06x}, \
             handler: ::nv_stx_plugin_sdk::__private::Handler::Inspect(adapter) }}; }}"
        )
    } else if PART_GATES.contains(&name.as_str()) {
        format!(
            "#[doc(hidden)] #[allow(non_snake_case)] pub(crate) mod {fn_name} {{ \
             fn adapter(input: &::nv_stx_plugin_sdk::__private::PartInput) \
                 -> ::nv_stx_plugin_sdk::__private::WireDecision {{ \
                 ::nv_stx_plugin_sdk::__private::dispatch_part(input, super::{fn_name}) }} \
             pub const ENTRY: ::nv_stx_plugin_sdk::HookEntry = ::nv_stx_plugin_sdk::HookEntry {{ \
             hook: {name:?}, code: {code:#06x}, \
             handler: ::nv_stx_plugin_sdk::__private::Handler::Part(adapter) }}; }}"
        )
    } else {
        format!(
            "#[doc(hidden)] #[allow(non_snake_case)] pub(crate) mod {fn_name} {{ \
             fn adapter(input: &::nv_stx_plugin_sdk::__private::MetadataInput) \
                 -> ::nv_stx_plugin_sdk::__private::WireResult {{ \
                 ::nv_stx_plugin_sdk::__private::dispatch({name:?}, input, super::{fn_name}) }} \
             pub const ENTRY: ::nv_stx_plugin_sdk::HookEntry = ::nv_stx_plugin_sdk::HookEntry {{ \
             hook: {name:?}, code: {code:#06x}, \
             handler: ::nv_stx_plugin_sdk::__private::Handler::Gate(adapter) }}; }}"
        )
    };
    let entry: TokenStream = entry
        .parse()
        .map_err(|_| "#[hook]: internal expansion error".to_owned())?;
    let mut out = item;
    out.extend(entry);
    Ok(out)
}

/// The name of a plain `fn` item, skipping outer attributes and visibility.
fn fn_name(item: &TokenStream) -> Result<String, String> {
    let tokens: Vec<TokenTree> = item.clone().into_iter().collect();
    let mut i = 0;
    while let Some(TokenTree::Punct(p)) = tokens.get(i) {
        if p.as_char() != '#' {
            break;
        }
        i += 2; // `#` and its `[...]` group
    }
    if matches!(tokens.get(i), Some(TokenTree::Ident(id)) if id.to_string() == "pub") {
        i += 1;
        if matches!(tokens.get(i), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
        {
            i += 1;
        }
    }
    match (tokens.get(i), tokens.get(i + 1), tokens.get(i + 2)) {
        (Some(TokenTree::Ident(kw)), Some(TokenTree::Ident(name)), next)
            if kw.to_string() == "fn" =>
        {
            if matches!(next, Some(TokenTree::Punct(p)) if p.as_char() == '<') {
                return Err("#[hook] functions take no generic parameters".to_owned());
            }
            Ok(name.to_string())
        }
        _ => Err(
            "#[hook] applies to a plain `fn name(ctx: &MetadataContext) -> Decision` \
             (not async, const, unsafe or extern)"
                .to_owned(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_extension_api::hooks::{CATALOGUE, DispatchMode, HookId};

    #[test]
    fn supported_hooks_are_catalogued_sync_metadata_gates_or_async_observers() {
        for (name, code) in SUPPORTED {
            let d = HookId::from_name(name).map(HookId::descriptor);
            // an observer is an async hook (it never gates); an inspector a streaming hook over granted windows;
            // every other supported hook is a sync gate that reads no bytes
            let observer = OBSERVERS.contains(&name);
            let inspector = INSPECTORS.contains(&name);
            let part = PART_GATES.contains(&name);
            assert!(
                d.is_some_and(|d| d.id.code() == code
                    && d.subscribable
                    && if observer {
                        d.mode == DispatchMode::Async
                    } else if inspector {
                        d.mode == DispatchMode::Streaming && d.byte_access.may_read_bytes()
                    } else if part {
                        // a mode per declaration (sync gate or async, §3.9.1), whose catalogue allows part windows;
                        // the M1 handler is the sync declaration and is shown none
                        d.mode == DispatchMode::Declared
                    } else {
                        d.mode == DispatchMode::Sync && !d.byte_access.may_read_bytes()
                    }),
                "{name} {code:#06x}"
            );
        }
        for name in OBSERVERS
            .iter()
            .chain(CANDIDATE_GATES.iter())
            .chain(INSPECTORS.iter())
            .chain(PART_GATES.iter())
        {
            assert!(SUPPORTED.iter().any(|(n, _)| n == name), "{name}");
        }
    }

    #[test]
    fn catalogued_list_matches_the_catalogue() {
        let names: Vec<&str> = CATALOGUE.iter().map(|d| d.name).collect();
        assert_eq!(names, CATALOGUED.to_vec());
    }

    #[test]
    fn validate_pairs() {
        assert_eq!(validate("put.admit"), Ok(0x0001));
        assert_eq!(validate("list.admit"), Ok(0x0019));
        assert_eq!(validate("object.committed"), Ok(0x0008));
        assert_eq!(validate("job.requested"), Ok(0x0016));
        assert_eq!(validate("object.pre-publish"), Ok(0x0006));
        assert!(validate("get.completed").is_err_and(|e| e.contains("catalogued")));
        assert_eq!(validate("put.inspect"), Ok(0x0002));
        assert_eq!(validate("multipart.part-ready"), Ok(0x0004));
        assert!(validate("multipart.initiated").is_err_and(|e| e.contains("catalogued")));
        assert!(validate("get.inspect").is_err_and(|e| e.contains("catalogued")));
        assert!(validate("put.amdit").is_err_and(|e| e.contains("not a SEAM-16")));
        assert!(validate("").is_err());
    }

    #[test]
    fn callback_names_and_codes() {
        use nv_stx_extension_api::hooks::callbacks;
        // every SEAM-16 callback is served, under the code the broker sends (SEAM-16 §3.9 callback range)
        let served: Vec<(&str, u16)> = SUPPORTED_CALLBACKS
            .iter()
            .map(|c| (c.name, c.code))
            .collect();
        assert_eq!(served, callbacks::ALL.to_vec());
        for c in &SUPPORTED_CALLBACKS {
            assert_eq!(validate_callback(c.name).map(|s| s.code), Ok(c.code));
        }
        // each name dispatches through its own typed adapter
        let route = |n: &str| validate_callback(n).map(|s| (s.dispatch, s.handler));
        assert_eq!(
            route("config.validate"),
            Ok(("dispatch_validate", "Validate"))
        );
        assert_eq!(route("config.options"), Ok(("dispatch_options", "Options")));
        // a hook name or a typo is no callback
        assert!(validate_callback("put.admit").is_err_and(|e| e.contains("not a SEAM-16")));
        assert!(validate_callback("config.valid").is_err_and(|e| e.contains("not a SEAM-16")));
        assert!(validate_callback("config.option").is_err_and(|e| e.contains("not a SEAM-16")));
        assert!(validate_callback("").is_err());
        // and a callback name is no hook
        assert!(validate("config.options").is_err_and(|e| e.contains("not a SEAM-16")));
    }

    #[test]
    fn string_literal_pairs() {
        assert_eq!(string_literal("\"put.admit\""), Ok("put.admit"));
        assert!(string_literal("put.admit").is_err());
        assert!(string_literal("r\"put.admit\"").is_err());
        assert!(string_literal("\"put\\x2eadmit\"").is_err());
    }
}
