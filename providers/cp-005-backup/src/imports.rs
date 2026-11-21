//! S4.18 T5-2: CP-005's handlers for `POST /v1/namespaces/{namespace_id}/imports` (SEAM-17 registry row
//! `namespaces.imports.create`, audit code 152, API-C11) and `GET /v1/namespaces/{namespace_id}/imports/{import_id}`
//! (`namespaces.imports.get`, a read), both `ProductDispatch(Backup)` at cluster authority (SEAM-24 §3.16, §3.18).
//!
//! CP-005 judges the request's shape; the admission (I1-I5) and its record are the destination storage kernel's. Each
//! route forwards exactly one inner request through the agent (SEAM-16 host method 0x0101), relayed only inside its own
//! route (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`):
//! - **create** → `metadata.import.admit` with the body as checked here: storage checks the owner, reads the export
//!   package's header and manifest through the named Destination of THIS namespace (the repository read path), verifies
//!   them under the operator's anchor and runs the admission in one transaction with its T1 audit row and idempotency
//!   record. Admitted: its `202 ImportView` passes through with its `audit_ref` (the agent adds the `Location`). Refused:
//!   storage's problem document for the refusal's code passes through (the import exists, state `refused`).
//! - **get** → `metadata.import.get` with `{"import_id"}`: storage's owner-checked read; its `200 ImportView` passes
//!   through.
//!
//! Order (each refusal forwards nothing): the admission checks every backups route makes (`backups::admitted`: the
//! chain, the agent's fields, a caller of another tenant concealed); the create's body (unknown members, a `dest_id`
//! that is not 32 lowercase hex digits, an anchor that is not base64 of 4..=2048 characters, a mapping of 0 or more than
//! 64 entries or naming a bucket name that is not valid) is `MGT_FIELD_INVALID`; an `export_id` that is no `ExportId`
//! is concealed (the answer of an unknown export); the get's `import_id` that is no `ImportId` concealed.
//!
//! A create 202 without this namespace's T1 audit reference (INV-MGT-12), or whose body does not name an import, is
//! `ERR_OUTCOME_UNKNOWN`, never a success; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE` (nothing admitted); one
//! with no answer is `ERR_OUTCOME_UNKNOWN` for the create and `ERR_DEPENDENCY_UNAVAILABLE` for the get (a read).

use nv_stx_errors::{err, mgt};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{ExportId, ImportId};
use nv_stx_types::name::BucketName;
use serde::Deserialize;

use crate::backups::{Admitted, admitted, inner, refuse, unknown};
use crate::route::{Forwarded, MetadataForward};

/// The create route's operation.
pub const OPERATION_CREATE: &str = dispatch::OPERATION_IMPORTS_CREATE;
/// The get route's operation.
pub const OPERATION_GET: &str = dispatch::OPERATION_IMPORTS_GET;
/// The most mapping entries one import names (the route's `bucket_mapping.maxItems`).
const MAX_MAPPING: usize = 64;
/// The longest anchor text (the route's `source_anchor_spki.maxLength`).
const MAX_ANCHOR: usize = 2048;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    dest_id: String,
    export_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    source: String,
    destination: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    source: Source,
    source_anchor_spki: String,
    bucket_mapping: Vec<Mapping>,
}

#[derive(Deserialize)]
struct Answered {
    import_id: String,
}

fn hex32(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Standard base64 text of 4..=[`MAX_ANCHOR`] characters (the route's pattern); storage decodes it.
fn base64_text(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    (4..=MAX_ANCHOR).contains(&s.len())
        && s.len() - body.len() <= 2
        && s.len().is_multiple_of(4)
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// The body as storage receives it, or the refusal.
fn checked(body: &[u8], id: &[u8; 16]) -> Result<serde_json::Value, DispatchResponse> {
    let Ok(b) = serde_json::from_slice::<CreateBody>(body) else {
        return Err(refuse(mgt::MGT_FIELD_INVALID, id));
    };
    let mapping_ok = (1..=MAX_MAPPING).contains(&b.bucket_mapping.len())
        && b.bucket_mapping
            .iter()
            .all(|m| BucketName::new(&m.source).is_ok() && BucketName::new(&m.destination).is_ok());
    if !hex32(&b.source.dest_id) || !base64_text(&b.source_anchor_spki) || !mapping_ok {
        return Err(refuse(mgt::MGT_FIELD_INVALID, id));
    }
    let Ok(export) = ExportId::parse_text(&b.source.export_id) else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND, id));
    };
    Ok(serde_json::json!({
        "source": { "dest_id": b.source.dest_id, "export_id": export.to_text() },
        "source_anchor_spki": b.source_anchor_spki,
        "bucket_mapping": b.bucket_mapping.iter().map(|m| serde_json::json!({
            "source": m.source, "destination": m.destination,
        })).collect::<Vec<_>>(),
    }))
}

/// Handles one `POST /v1/namespaces/{namespace_id}/imports` (module docs).
pub fn create(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Admitted {
        id,
        tenant,
        namespace,
    } = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    let body = match checked(&request.body, &id) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let admit = inner(request, dispatch::OPERATION_IMPORT_ADMIT, &body);
    let r = match forward.forward(&admit) {
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => {
            tracing::warn!("cp-005: import admit not forwarded; nothing admitted");
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id);
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-005: import admit forwarded with no answer; outcome unknown");
            return unknown(&id, &fp);
        }
    };
    if r.status != 202 {
        return r;
    }
    // SEAM-17 INV-MGT-12: the admission's T1 audit row, in this namespace, committed with it; anything else is not a
    // success
    if let Err(why) = dispatch::check_route_audit(&r, &tenant, &namespace) {
        tracing::error!(
            ?why,
            "cp-005: storage answered 202 without this namespace's T1 audit reference"
        );
        return unknown(&id, &fp);
    }
    let named = serde_json::from_slice::<Answered>(&r.body)
        .ok()
        .is_some_and(|a| ImportId::parse_text(&a.import_id).is_ok());
    if !named {
        tracing::error!("cp-005: storage answered 202 naming no import");
        return unknown(&id, &fp);
    }
    r
}

/// Handles one `GET /v1/namespaces/{namespace_id}/imports/{import_id}` (module docs).
pub fn get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Admitted { id, .. } = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(text) = request.path_param("import_id") else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    let Ok(import) = ImportId::parse_text(text) else {
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    let read = inner(
        request,
        dispatch::OPERATION_IMPORT_GET,
        &serde_json::json!({ "import_id": import.to_text() }),
    );
    match forward.forward(&read) {
        Forwarded::Answered(r) => r,
        // a read changes nothing, so a lost answer is the read not done
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-005: import get: the read did not complete; refused");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

// the tests run over backups_tests' stand-in forward (`backups_tests.rs`, module `imports`)
