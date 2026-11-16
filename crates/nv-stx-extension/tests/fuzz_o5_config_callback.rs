//! SEAM-16 CT-EXT-84 O5 (S0.2 weekly fuzz of 15 November 2026, rev 532d14d33, target `ext-worker-session`): the
//! broker's `ConfigCallbackResponse` walkers (`read_config_options`, `read_config_field_errors`) read an INVOKE_RESULT
//! body as prost does. The run's 15 crashes were bodies prost and `read_invoke_result` read, but the walkers refused
//! as `Malformed`: each carried a top-level `extensions` entry (field 100) with a wire type other than LEN. prost reads
//! a map entry's length whatever the wire type (`btree_map::merge_with_default`), as `read_invoke_result` does; the
//! walkers skipped it by its wire type and misframed the rest of the body.
//!
//! - **The run's inputs** (`tests/fixtures/fuzz-o5/<sha1>.bin`, the fuzz input as written, `[0xFF][t][body]`, `t % 4 == 1`): for
//!   each, the walkers return Ok and walk exactly prost's options and field errors.
//! - **A crafted minimal body:** one option, then a field-100 entry with wire type 1 (I64) and length 0. Both walkers
//!   read it as prost does; the same body with the entry as LEN reads the same.
use std::path::Path;

use nv_stx_extension::rpc::proto::{self as bp, hook_result};
use nv_stx_extension::rpc::recv;
use prost::Message;

type Opt<'a> = (&'a str, &'a str, bool, &'a str);
type Found<'a> = (&'a str, &'a str, &'a str);

/// The walkers against prost on one body that prost reads as a `ConfigCallbackResponse`: `Err` names the first
/// difference.
fn walkers_are_prost(body: &[u8]) -> Result<(), String> {
    let m = bp::InvokeResult::decode(body).map_err(|e| format!("prost refused ({e})"))?;
    let Some(hook_result::Result::ConfigCallback(c)) =
        m.outcome.as_ref().and_then(|o| o.result.as_ref())
    else {
        return Err("prost read no ConfigCallbackResponse".into());
    };
    recv::read_invoke_result(body).map_err(|e| format!("read_invoke_result refused ({e:?})"))?;
    let mut walked: Vec<Opt<'_>> = Vec::new();
    let ok = recv::read_config_options(body, |o| {
        walked.push((o.value, o.label, o.available, o.reason))
    });
    let want: Vec<Opt<'_>> = c
        .options
        .iter()
        .map(|o| {
            (
                o.value.as_str(),
                o.label.as_str(),
                o.available,
                o.reason.as_str(),
            )
        })
        .collect();
    if ok.is_err() || walked != want {
        return Err(format!(
            "read_config_options {ok:?}: walked {walked:?}, prost {want:?}"
        ));
    }
    let mut found: Vec<Found<'_>> = Vec::new();
    let ok = recv::read_config_field_errors(body, |e| found.push((e.field_id, e.code, e.message)));
    let want: Vec<Found<'_>> = c
        .field_errors
        .iter()
        .map(|e| (e.field_id.as_str(), e.code.as_str(), e.message.as_str()))
        .collect();
    if ok.is_err() || found != want {
        return Err(format!(
            "read_config_field_errors {ok:?}: walked {found:?}, prost {want:?}"
        ));
    }
    Ok(())
}

#[test]
fn the_weekly_runs_o5_inputs_walk_as_prost_reads_them() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fuzz-o5");
    let mut inputs: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    inputs.sort();
    assert_eq!(inputs.len(), 15, "the run's 15 crash inputs");
    for p in inputs {
        let data = std::fs::read(&p).unwrap();
        let what = p.file_name().unwrap().to_string_lossy().into_owned();
        // body mode, INVOKE_RESULT (`t % 4 == 1`)
        let [0xFF, t, body @ ..] = data.as_slice() else {
            panic!("{what}: not a body-mode input");
        };
        assert_eq!(t % 4, 1, "{what}: not an INVOKE_RESULT body");
        assert_eq!(walkers_are_prost(body), Ok(()), "{what}");
    }
}

#[test]
fn an_extensions_entry_of_any_wire_type_is_framed_as_prost_frames_it() {
    let one = bp::InvokeResult {
        outcome: Some(bp::HookResult {
            result: Some(hook_result::Result::ConfigCallback(
                bp::ConfigCallbackResponse {
                    options: vec![bp::OptionItem {
                        value: "v".into(),
                        label: "l".into(),
                        available: true,
                        reason: String::new(),
                    }],
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    }
    .encode_to_vec();
    // field 100, wire type 1 (I64): key 801 = varint [0xA1, 0x06]; prost reads the entry's length (0) regardless
    let mut i64_entry = one.clone();
    i64_entry.extend_from_slice(&[0xA1, 0x06, 0x00]);
    assert_eq!(walkers_are_prost(&i64_entry), Ok(()), "field 100 as I64");
    // the same entry as LEN (key 802 = [0xA2, 0x06]) reads the same
    let mut len_entry = one;
    len_entry.extend_from_slice(&[0xA2, 0x06, 0x00]);
    assert_eq!(walkers_are_prost(&len_entry), Ok(()), "field 100 as LEN");
}
