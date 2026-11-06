//! The `NormalizedOperation` wire form v1 (SEAM-07 §3.9.1, 0.3; D36 D5): the bytes `Dispatch.op` carries from
//! nv-stx-lb to the storage exec server (SEAM-08 §3.28).
//!
//! A SEAM-02 §3.16b `nvstx-dcbor-v1` map whose integer keys are the §3.9 tags, at most [`MAX_OPERATION_LEN`] bytes, the
//! limit checked before any parsing. Tag 14 (`deadline`) is never encoded. Decoding fails closed: every key known,
//! required keys present, every value typed and bounded, the arguments and body matching the operation, and no
//! all-zero identifier (SEAM-02 INV-DM-24). An unknown key is refused, never ignored: ignoring it could drop meaning
//! (a future `conditions` tag would turn a conditional write unconditional), so a new tag is sent only after the
//! receiver advertised it (SEAM-08 HELLO feature bits) or behind a required capability (§3.9.1, §5).
//!
//! The encoder applies the same rules, so nv-stx-lb never sends an operation the storage refuses.

use core::num::NonZeroU64;

use nv_stx_dcbor::{DValue, DcborError};
use nv_stx_types::generation::{CredentialGeneration, EndpointGeneration};
use nv_stx_types::id::TypedId;
use nv_stx_types::name::ObjectKey;
use nv_stx_types::{ArtifactDigest, PublicVersionId, PublicVersionSelector};

use crate::op::{
    Addressing, AuthForm, BodyPlan, Conditions, GetArgs, NormalizedOperation, OperationArgs,
    PartArgs, PayloadMode, PutArgs, RangeSpec, S3OperationId, SourceAddr, TransportFacts,
    VerifiedRequestEvidence,
};

/// Largest encoded operation (the SEAM-08 §3.28 `Dispatch.op` bound).
pub const MAX_OPERATION_LEN: usize = 16_384;
/// `schema_version` of this wire form.
pub const NORMALIZED_OP_SCHEMA: u64 = 1;
/// At most this many signed header names.
pub const MAX_SIGNED_HEADERS: usize = 64;
/// At most this many required capabilities.
pub const MAX_REQUIRED_CAPABILITIES: usize = 16;
/// `x-amz-meta-*`: names plus values at most this many bytes (INV-S3-36).
pub const MAX_USER_METADATA: usize = 2_048;

const T_SCHEMA: u64 = 1;
const T_OP: u64 = 2;
const T_REQUEST_ID: u64 = 3;
const T_EVIDENCE: u64 = 4;
const T_BUCKET: u64 = 5;
const T_KEY: u64 = 6;
const T_VERSION: u64 = 7;
const T_ARGS: u64 = 8;
const T_CONDITIONS: u64 = 9;
const T_BODY: u64 = 10;
const T_LOCK: u64 = 11;
const T_EXTENSIONS: u64 = 12;
const T_REQUIRED_CAPS: u64 = 13;
const T_DEADLINE: u64 = 14;

const E_ADAPTER: u64 = 1;
const E_ENDPOINT: u64 = 2;
const E_CREDENTIAL: u64 = 3;
const E_PRINCIPAL: u64 = 4;
const E_AUTH_FORM: u64 = 5;
const E_PAYLOAD: u64 = 6;
const E_SIGNED_HEADERS: u64 = 7;
const E_REQUEST_TIME: u64 = 8;
const E_SNI_HOST: u64 = 9;
const E_AUTHORITY: u64 = 10;
const E_ADDRESSING: u64 = 11;
const E_TRANSPORT: u64 = 12;
const E_SOURCE: u64 = 13;

/// TLS 1.3, the only ingress version (INV-S3-06).
const TLS13: u64 = 1;

/// Why an operation could not be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum S3WireError {
    /// Longer than [`MAX_OPERATION_LEN`].
    TooLarge,
    /// Not a `nvstx-dcbor-v1` item.
    Encoding(DcborError),
    /// Not a map, a required key missing, or a value of the wrong type, length or form; the detail names it.
    Malformed(&'static str),
    /// A key v1 does not define.
    UnknownKey,
    /// `schema_version` is not 1.
    UnsupportedVersion,
    /// A registered operation outside the S2b-2 subset (PutObject, GetObject).
    UnsupportedOperation,
    /// A reserved field v1 does not carry yet (conditions, lock, extensions) or a TLS version other than 1.3.
    UnsupportedField,
    /// The arguments or the body do not match the operation.
    ArgsMismatch,
    /// An all-zero identifier, or a zero generation (SEAM-02 INV-DM-24, INV-DM-22).
    ZeroId,
    /// The key is not a SEAM-02 `ObjectKey` (empty, over 1,024 bytes or not UTF-8).
    BadKey,
    /// The bucket name breaks the S3 rules.
    BadBucket,
    /// Text that is empty, too long, or outside its character set.
    BadText,
}

// ---------------------------------------------------------------- shared rules

fn printable(s: &str, max: usize) -> Result<(), S3WireError> {
    if s.is_empty() || s.len() > max || !s.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(S3WireError::BadText);
    }
    Ok(())
}

/// An RFC 9110 token in lower case (header and metadata names).
fn lower_token(s: &str, max: usize) -> Result<(), S3WireError> {
    let ok =
        |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&b);
    if s.is_empty() || s.len() > max || !s.bytes().all(ok) {
        return Err(S3WireError::BadText);
    }
    Ok(())
}

fn dns_host(s: &str) -> Result<(), S3WireError> {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-';
    if s.is_empty() || s.len() > 253 || !s.bytes().all(ok) {
        return Err(S3WireError::BadText);
    }
    Ok(())
}

/// The S3 bucket-name rules (SEAM-02 has no `BucketName` type yet; §3.9.1).
fn bucket_name(s: &str) -> Result<(), S3WireError> {
    let b = s.as_bytes();
    let inner = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-';
    let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !(3..=63).contains(&b.len())
        || !b.iter().all(|c| inner(*c))
        || !edge(b.first())
        || !edge(b.last())
    {
        return Err(S3WireError::BadBucket);
    }
    Ok(())
}

fn strictly_ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

fn check_range(r: &RangeSpec) -> Result<(), S3WireError> {
    match r {
        RangeSpec::FromTo(first, last) if first > last => Err(S3WireError::Malformed("range")),
        RangeSpec::Suffix(0) => Err(S3WireError::Malformed("range")),
        _ => Ok(()),
    }
}

/// The rules the encoder and the decoder both hold.
fn check(o: &NormalizedOperation) -> Result<(), S3WireError> {
    if !on_wire(o.op) {
        return Err(S3WireError::UnsupportedOperation);
    }
    // the conditions key (9) is reserved in v1: an operation that still carries a precondition is never sent, since a
    // receiver that dropped it would run the request unconditionally
    if o.conditions != Conditions::default() {
        return Err(S3WireError::UnsupportedField);
    }
    // SEAM-07 INV-S3-22: the arguments and the body belong to the operation; nothing is reinterpreted
    if o.args.op() != o.op {
        return Err(S3WireError::ArgsMismatch);
    }
    match (&o.args, o.body) {
        (OperationArgs::PutObject(p), BodyPlan::Relay { declared_length })
            if declared_length == p.content_length => {}
        (OperationArgs::UploadPart(p), BodyPlan::Relay { declared_length })
            if declared_length == p.content_length => {}
        (
            OperationArgs::GetObject(_)
            | OperationArgs::DeleteObject
            | OperationArgs::CreateMultipartUpload
            | OperationArgs::CompleteMultipartUpload
            | OperationArgs::AbortMultipartUpload,
            BodyPlan::None,
        ) => {}
        _ => return Err(S3WireError::ArgsMismatch),
    }
    bucket_name(&o.bucket)?;
    let e = &o.evidence;
    if e.signed_headers.len() > MAX_SIGNED_HEADERS
        || !strictly_ascending(&e.signed_headers)
        || !e.signed_headers.iter().any(|h| h == "host")
    {
        return Err(S3WireError::Malformed("signed_headers"));
    }
    for h in &e.signed_headers {
        lower_token(h, 128)?;
    }
    dns_host(&e.sni_host)?;
    printable(&e.authority, 259)?;
    if e.authority.contains(' ') {
        return Err(S3WireError::BadText);
    }
    match &o.args {
        OperationArgs::PutObject(p) => {
            if let Some(ct) = &p.content_type {
                printable(ct, 256)?;
            }
            let names: Vec<&String> = p.user_metadata.iter().map(|(n, _)| n).collect();
            if !strictly_ascending(&names) {
                return Err(S3WireError::Malformed("user_metadata order"));
            }
            let mut total: usize = 0;
            for (n, v) in &p.user_metadata {
                lower_token(n, 128)?;
                if !v.is_empty() {
                    printable(v, MAX_USER_METADATA)?;
                }
                total = total
                    .checked_add(n.len())
                    .and_then(|t| t.checked_add(v.len()))
                    .ok_or(S3WireError::Malformed("user_metadata size"))?;
            }
            // SEAM-07 INV-S3-36: user metadata at most 2,048 bytes
            if total > MAX_USER_METADATA {
                return Err(S3WireError::Malformed("user_metadata size"));
            }
        }
        // a HeadObject never gets here: the op check above refuses it (no wire form, §3.9.1)
        OperationArgs::GetObject(g) | OperationArgs::HeadObject(g) => {
            if let Some(r) = &g.range {
                check_range(r)?;
            }
        }
        OperationArgs::UploadPart(p) => {
            if !(1..=MAX_PART_NUMBER).contains(&p.part_number) {
                return Err(S3WireError::Malformed("part_number"));
            }
        }
        OperationArgs::DeleteObject
        | OperationArgs::CreateMultipartUpload
        | OperationArgs::CompleteMultipartUpload
        | OperationArgs::AbortMultipartUpload => {}
    }
    if o.required_capabilities.len() > MAX_REQUIRED_CAPABILITIES
        || o.required_capabilities.contains(&0)
        || !strictly_ascending(&o.required_capabilities)
    {
        return Err(S3WireError::Malformed("required_capabilities"));
    }
    Ok(())
}

// ---------------------------------------------------------------- encode

fn u(n: u64) -> DValue {
    DValue::Uint(n)
}
fn b(v: &[u8]) -> DValue {
    DValue::Bytes(v.to_vec())
}
fn t(s: &str) -> DValue {
    DValue::Text(s.to_owned())
}
fn kv(k: u64, v: DValue) -> (DValue, DValue) {
    (DValue::Uint(k), v)
}

fn evidence_value(e: &VerifiedRequestEvidence) -> DValue {
    let auth = match e.auth_form {
        AuthForm::Header => u(1),
        AuthForm::Presigned { expires_at_ms } => DValue::Array(vec![u(2), u(expires_at_ms)]),
    };
    let payload = match e.payload {
        PayloadMode::SignedSha256(h) => DValue::Array(vec![u(1), b(&h)]),
        PayloadMode::Unsigned => u(2),
        PayloadMode::Streaming {
            chunk_signed,
            trailer,
        } => DValue::Array(vec![
            u(3),
            DValue::Bool(chunk_signed),
            DValue::Bool(trailer),
        ]),
    };
    let source = match e.source {
        SourceAddr::V4(a, p) => DValue::Array(vec![b(&a), u(u64::from(p))]),
        SourceAddr::V6(a, p) => DValue::Array(vec![b(&a), u(u64::from(p))]),
    };
    DValue::Map(vec![
        kv(
            E_ADAPTER,
            DValue::Array(vec![
                b(&e.adapter_digest.0),
                u(e.adapter_instance_generation.get()),
            ]),
        ),
        kv(
            E_ENDPOINT,
            DValue::Array(vec![
                b(e.endpoint.as_bytes()),
                u(e.endpoint_generation.get()),
                b(e.tenant.as_bytes()),
                b(e.namespace.as_bytes()),
            ]),
        ),
        kv(
            E_CREDENTIAL,
            DValue::Array(vec![
                b(e.credential.as_bytes()),
                u(e.credential_generation.get()),
            ]),
        ),
        kv(E_PRINCIPAL, b(e.principal.as_bytes())),
        kv(E_AUTH_FORM, auth),
        kv(E_PAYLOAD, payload),
        kv(
            E_SIGNED_HEADERS,
            DValue::Array(e.signed_headers.iter().map(|h| t(h)).collect()),
        ),
        kv(E_REQUEST_TIME, u(e.request_time_ms)),
        kv(E_SNI_HOST, t(&e.sni_host)),
        kv(E_AUTHORITY, t(&e.authority)),
        kv(
            E_ADDRESSING,
            u(match e.addressing {
                Addressing::Path => 1,
                Addressing::Virtual => 2,
            }),
        ),
        kv(
            E_TRANSPORT,
            DValue::Array(vec![u(TLS13), DValue::Bool(e.transport.resumed)]),
        ),
        kv(E_SOURCE, source),
    ])
}

fn args_value(a: &OperationArgs) -> DValue {
    match a {
        OperationArgs::PutObject(p) => {
            let mut m = vec![kv(1, u(p.content_length))];
            if let Some(md5) = &p.content_md5 {
                m.push(kv(2, b(md5)));
            }
            if let Some(ct) = &p.content_type {
                m.push(kv(3, t(ct)));
            }
            if !p.user_metadata.is_empty() {
                m.push(kv(
                    4,
                    DValue::Array(
                        p.user_metadata
                            .iter()
                            .map(|(n, v)| DValue::Array(vec![t(n), t(v)]))
                            .collect(),
                    ),
                ));
            }
            DValue::Array(vec![
                u(u64::from(S3OperationId::PutObject.code())),
                DValue::Map(m),
            ])
        }
        // only after `check`, which refuses a HeadObject
        OperationArgs::GetObject(g) | OperationArgs::HeadObject(g) => {
            let mut m = Vec::new();
            if let Some(r) = g.range {
                let range = match r {
                    RangeSpec::FromTo(first, last) => DValue::Array(vec![u(1), u(first), u(last)]),
                    RangeSpec::From(first) => DValue::Array(vec![u(2), u(first)]),
                    RangeSpec::Suffix(n) => DValue::Array(vec![u(3), u(n)]),
                };
                m.push(kv(1, range));
            }
            DValue::Array(vec![u(u64::from(a.op().code())), DValue::Map(m)])
        }
        OperationArgs::UploadPart(p) => {
            let mut m = vec![
                kv(1, u(u64::from(p.part_number))),
                kv(2, u(p.content_length)),
            ];
            if let Some(md5) = p.content_md5 {
                m.push(kv(3, DValue::Bytes(md5.to_vec())));
            }
            DValue::Array(vec![u(u64::from(a.op().code())), DValue::Map(m)])
        }
        // pilot multipart: what these name travels in the SEAM-08 target, so the arguments are empty
        OperationArgs::DeleteObject
        | OperationArgs::CreateMultipartUpload
        | OperationArgs::CompleteMultipartUpload
        | OperationArgs::AbortMultipartUpload => {
            DValue::Array(vec![u(u64::from(a.op().code())), DValue::Map(Vec::new())])
        }
    }
}

/// The operations with a v1 wire form (§3.9.1).
fn on_wire(op: S3OperationId) -> bool {
    matches!(
        op,
        S3OperationId::PutObject
            | S3OperationId::GetObject
            | S3OperationId::DeleteObject
            | S3OperationId::CreateMultipartUpload
            | S3OperationId::UploadPart
            | S3OperationId::CompleteMultipartUpload
            | S3OperationId::AbortMultipartUpload
    )
}

/// The highest S3 part number.
const MAX_PART_NUMBER: u16 = 10_000;

/// The wire bytes of `o` (§3.9.1).
///
/// # Errors
/// The [`S3WireError`] of the first rule `o` breaks, or `TooLarge` past [`MAX_OPERATION_LEN`].
pub fn encode_operation(o: &NormalizedOperation) -> Result<Vec<u8>, S3WireError> {
    check(o)?;
    let version = match o.version {
        PublicVersionSelector::Current => u(1),
        PublicVersionSelector::Null => u(2),
        PublicVersionSelector::Id(tok) => {
            DValue::Array(vec![u(3), t(&PublicVersionId::Versioned(tok).to_string())])
        }
    };
    let body = match o.body {
        BodyPlan::None => u(0),
        BodyPlan::Relay { declared_length } => DValue::Array(vec![u(1), u(declared_length)]),
    };
    let mut m = vec![
        kv(T_SCHEMA, u(NORMALIZED_OP_SCHEMA)),
        kv(T_OP, u(u64::from(o.op.code()))),
        kv(T_REQUEST_ID, b(o.request_id.as_bytes())),
        kv(T_EVIDENCE, evidence_value(&o.evidence)),
        kv(T_BUCKET, t(&o.bucket)),
        kv(T_KEY, b(o.key.as_bytes())),
        kv(T_VERSION, version),
        kv(T_ARGS, args_value(&o.args)),
        kv(T_BODY, body),
    ];
    if !o.required_capabilities.is_empty() {
        m.push(kv(
            T_REQUIRED_CAPS,
            DValue::Array(
                o.required_capabilities
                    .iter()
                    .map(|c| u(u64::from(*c)))
                    .collect(),
            ),
        ));
    }
    let out = nv_stx_dcbor::encode(&DValue::Map(m)).map_err(S3WireError::Encoding)?;
    if out.len() > MAX_OPERATION_LEN {
        return Err(S3WireError::TooLarge);
    }
    Ok(out)
}

// ---------------------------------------------------------------- decode

struct Fields<'a>(&'a [(DValue, DValue)]);

impl<'a> Fields<'a> {
    fn get(&self, key: u64) -> Option<&'a DValue> {
        self.0.iter().find_map(|(k, v)| match k {
            DValue::Uint(n) if *n == key => Some(v),
            _ => None,
        })
    }
    fn req(&self, key: u64, what: &'static str) -> Result<&'a DValue, S3WireError> {
        self.get(key).ok_or(S3WireError::Malformed(what))
    }
    fn only(&self, known: &[u64]) -> Result<(), S3WireError> {
        for (k, _) in self.0 {
            match k {
                DValue::Uint(n) if known.contains(n) => {}
                _ => return Err(S3WireError::UnknownKey),
            }
        }
        Ok(())
    }
}

fn as_map<'a>(v: &'a DValue, what: &'static str) -> Result<Fields<'a>, S3WireError> {
    match v {
        DValue::Map(m) => Ok(Fields(m)),
        _ => Err(S3WireError::Malformed(what)),
    }
}
fn as_uint(v: &DValue, what: &'static str) -> Result<u64, S3WireError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(S3WireError::Malformed(what)),
    }
}
fn as_bool(v: &DValue, what: &'static str) -> Result<bool, S3WireError> {
    match v {
        DValue::Bool(x) => Ok(*x),
        _ => Err(S3WireError::Malformed(what)),
    }
}
fn as_text(v: &DValue, what: &'static str) -> Result<String, S3WireError> {
    match v {
        DValue::Text(s) => Ok(s.clone()),
        _ => Err(S3WireError::Malformed(what)),
    }
}
fn as_array<'a>(v: &'a DValue, what: &'static str) -> Result<&'a [DValue], S3WireError> {
    match v {
        DValue::Array(a) => Ok(a),
        _ => Err(S3WireError::Malformed(what)),
    }
}
/// §3.9.1: an optional array is absent when empty, so a present one must hold an element (one encoding per operation).
fn non_empty<'a>(a: &'a [DValue], what: &'static str) -> Result<&'a [DValue], S3WireError> {
    if a.is_empty() {
        return Err(S3WireError::Malformed(what));
    }
    Ok(a)
}
fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], S3WireError> {
    match v {
        DValue::Bytes(x) => x
            .as_slice()
            .try_into()
            .map_err(|_| S3WireError::Malformed(what)),
        _ => Err(S3WireError::Malformed(what)),
    }
}
fn id<K: nv_stx_types::id::IdKind>(
    v: &DValue,
    what: &'static str,
) -> Result<TypedId<K>, S3WireError> {
    // SEAM-02 INV-DM-24: TypedId refuses the all-zero value
    TypedId::from_bytes(fixed::<16>(v, what)?).map_err(|_| S3WireError::ZeroId)
}

fn decode_evidence(v: &DValue) -> Result<VerifiedRequestEvidence, S3WireError> {
    let f = as_map(v, "evidence")?;
    f.only(&[
        E_ADAPTER,
        E_ENDPOINT,
        E_CREDENTIAL,
        E_PRINCIPAL,
        E_AUTH_FORM,
        E_PAYLOAD,
        E_SIGNED_HEADERS,
        E_REQUEST_TIME,
        E_SNI_HOST,
        E_AUTHORITY,
        E_ADDRESSING,
        E_TRANSPORT,
        E_SOURCE,
    ])?;
    let [digest, inst] = as_array(f.req(E_ADAPTER, "adapter")?, "adapter")? else {
        return Err(S3WireError::Malformed("adapter"));
    };
    let [ep, ep_gen, tenant, ns] = as_array(f.req(E_ENDPOINT, "endpoint")?, "endpoint")? else {
        return Err(S3WireError::Malformed("endpoint"));
    };
    let [cred, cred_gen] = as_array(f.req(E_CREDENTIAL, "credential")?, "credential")? else {
        return Err(S3WireError::Malformed("credential"));
    };
    let auth_form = match f.req(E_AUTH_FORM, "auth_form")? {
        DValue::Uint(1) => AuthForm::Header,
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(2), DValue::Uint(exp)] => AuthForm::Presigned {
                expires_at_ms: *exp,
            },
            _ => return Err(S3WireError::Malformed("auth_form")),
        },
        _ => return Err(S3WireError::Malformed("auth_form")),
    };
    let payload = match f.req(E_PAYLOAD, "payload")? {
        DValue::Uint(2) => PayloadMode::Unsigned,
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(1), h] => PayloadMode::SignedSha256(fixed::<32>(h, "payload sha256")?),
            [DValue::Uint(3), cs, tr] => PayloadMode::Streaming {
                chunk_signed: as_bool(cs, "payload")?,
                trailer: as_bool(tr, "payload")?,
            },
            _ => return Err(S3WireError::Malformed("payload")),
        },
        _ => return Err(S3WireError::Malformed("payload")),
    };
    let headers = as_array(f.req(E_SIGNED_HEADERS, "signed_headers")?, "signed_headers")?;
    if headers.len() > MAX_SIGNED_HEADERS {
        return Err(S3WireError::Malformed("signed_headers"));
    }
    let signed_headers = headers
        .iter()
        .map(|h| as_text(h, "signed_headers"))
        .collect::<Result<Vec<_>, _>>()?;
    let addressing = match as_uint(f.req(E_ADDRESSING, "addressing")?, "addressing")? {
        1 => Addressing::Path,
        2 => Addressing::Virtual,
        _ => return Err(S3WireError::Malformed("addressing")),
    };
    let transport = match as_array(f.req(E_TRANSPORT, "transport")?, "transport")? {
        [DValue::Uint(TLS13), resumed] => TransportFacts {
            resumed: as_bool(resumed, "transport")?,
        },
        // SEAM-07 INV-S3-06: TLS 1.3 only on the S3 ingress
        [DValue::Uint(_), DValue::Bool(_)] => return Err(S3WireError::UnsupportedField),
        _ => return Err(S3WireError::Malformed("transport")),
    };
    let source = match as_array(f.req(E_SOURCE, "source")?, "source")? {
        [DValue::Bytes(a), DValue::Uint(p)] => {
            let port = u16::try_from(*p).map_err(|_| S3WireError::Malformed("source port"))?;
            match a.len() {
                4 => SourceAddr::V4(fixed::<4>(&DValue::Bytes(a.clone()), "source")?, port),
                16 => SourceAddr::V6(fixed::<16>(&DValue::Bytes(a.clone()), "source")?, port),
                _ => return Err(S3WireError::Malformed("source")),
            }
        }
        _ => return Err(S3WireError::Malformed("source")),
    };
    Ok(VerifiedRequestEvidence {
        adapter_digest: ArtifactDigest(fixed::<32>(digest, "adapter digest")?),
        adapter_instance_generation: NonZeroU64::new(as_uint(inst, "adapter generation")?)
            .ok_or(S3WireError::ZeroId)?,
        endpoint: id(ep, "endpoint id")?,
        endpoint_generation: EndpointGeneration::new(as_uint(ep_gen, "endpoint generation")?)
            .ok_or(S3WireError::ZeroId)?,
        tenant: id(tenant, "tenant")?,
        namespace: id(ns, "namespace")?,
        credential: id(cred, "credential id")?,
        credential_generation: CredentialGeneration::new(as_uint(
            cred_gen,
            "credential generation",
        )?)
        .ok_or(S3WireError::ZeroId)?,
        principal: id(f.req(E_PRINCIPAL, "principal")?, "principal")?,
        auth_form,
        payload,
        signed_headers,
        request_time_ms: as_uint(f.req(E_REQUEST_TIME, "request_time")?, "request_time")?,
        sni_host: as_text(f.req(E_SNI_HOST, "sni_host")?, "sni_host")?,
        authority: as_text(f.req(E_AUTHORITY, "authority")?, "authority")?,
        addressing,
        transport,
        source,
    })
}

fn decode_args(v: &DValue, op: S3OperationId) -> Result<OperationArgs, S3WireError> {
    let [DValue::Uint(code), DValue::Map(m)] = as_array(v, "args")? else {
        return Err(S3WireError::Malformed("args"));
    };
    let f = Fields(m);
    let args_op = S3OperationId::from_code(*code).ok_or(S3WireError::Malformed("args op"))?;
    if args_op != op {
        return Err(S3WireError::ArgsMismatch);
    }
    match args_op {
        S3OperationId::PutObject => {
            f.only(&[1, 2, 3, 4])?;
            let user_metadata = match f.get(4) {
                None => Vec::new(),
                // §3.9.1 one encoding per operation: empty metadata is absent, never an empty array
                Some(v) => non_empty(as_array(v, "user_metadata")?, "user_metadata")?
                    .iter()
                    .map(|pair| match pair {
                        DValue::Array(nv) => match nv.as_slice() {
                            [n, v] => {
                                Ok((as_text(n, "user_metadata")?, as_text(v, "user_metadata")?))
                            }
                            _ => Err(S3WireError::Malformed("user_metadata")),
                        },
                        _ => Err(S3WireError::Malformed("user_metadata")),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            };
            Ok(OperationArgs::PutObject(PutArgs {
                content_length: as_uint(f.req(1, "content_length")?, "content_length")?,
                content_md5: f
                    .get(2)
                    .map(|v| fixed::<16>(v, "content_md5"))
                    .transpose()?,
                content_type: f.get(3).map(|v| as_text(v, "content_type")).transpose()?,
                user_metadata,
            }))
        }
        S3OperationId::GetObject => {
            f.only(&[1])?;
            let range = match f.get(1) {
                None => None,
                Some(r) => Some(match as_array(r, "range")? {
                    [DValue::Uint(1), DValue::Uint(a), DValue::Uint(z)] => {
                        RangeSpec::FromTo(*a, *z)
                    }
                    [DValue::Uint(2), DValue::Uint(a)] => RangeSpec::From(*a),
                    [DValue::Uint(3), DValue::Uint(n)] => RangeSpec::Suffix(*n),
                    _ => return Err(S3WireError::Malformed("range")),
                }),
            };
            Ok(OperationArgs::GetObject(GetArgs { range }))
        }
        S3OperationId::DeleteObject => {
            f.only(&[])?;
            Ok(OperationArgs::DeleteObject)
        }
        S3OperationId::UploadPart => {
            f.only(&[1, 2, 3])?;
            let n = as_uint(f.req(1, "part_number")?, "part_number")?;
            Ok(OperationArgs::UploadPart(PartArgs {
                part_number: u16::try_from(n).map_err(|_| S3WireError::Malformed("part_number"))?,
                content_length: as_uint(f.req(2, "content_length")?, "content_length")?,
                content_md5: f
                    .get(3)
                    .map(|v| fixed::<16>(v, "content_md5"))
                    .transpose()?,
            }))
        }
        S3OperationId::CreateMultipartUpload => {
            f.only(&[])?;
            Ok(OperationArgs::CreateMultipartUpload)
        }
        S3OperationId::CompleteMultipartUpload => {
            f.only(&[])?;
            Ok(OperationArgs::CompleteMultipartUpload)
        }
        S3OperationId::AbortMultipartUpload => {
            f.only(&[])?;
            Ok(OperationArgs::AbortMultipartUpload)
        }
        _ => Err(S3WireError::UnsupportedOperation),
    }
}

/// Decode and check an operation (§3.9.1), failing closed. The limit is checked before any parsing.
///
/// # Errors
/// The [`S3WireError`] of the first rule the input breaks.
pub fn decode_operation(bytes: &[u8]) -> Result<NormalizedOperation, S3WireError> {
    if bytes.len() > MAX_OPERATION_LEN {
        return Err(S3WireError::TooLarge);
    }
    let v = nv_stx_dcbor::decode(bytes, MAX_OPERATION_LEN).map_err(S3WireError::Encoding)?;
    let f = as_map(&v, "not a map")?;
    // tag 14 (deadline) is process-local and never encoded (SEAM-20 OD-ERR-07 (a))
    if f.get(T_DEADLINE).is_some() {
        return Err(S3WireError::Malformed("deadline is never encoded"));
    }
    // reserved, not in v1: refused, never ignored (§3.9.1 forward compatibility)
    if [T_CONDITIONS, T_LOCK, T_EXTENSIONS]
        .iter()
        .any(|k| f.get(*k).is_some())
    {
        return Err(S3WireError::UnsupportedField);
    }
    f.only(&[
        T_SCHEMA,
        T_OP,
        T_REQUEST_ID,
        T_EVIDENCE,
        T_BUCKET,
        T_KEY,
        T_VERSION,
        T_ARGS,
        T_BODY,
        T_REQUIRED_CAPS,
    ])?;
    if as_uint(f.req(T_SCHEMA, "schema_version")?, "schema_version")? != NORMALIZED_OP_SCHEMA {
        return Err(S3WireError::UnsupportedVersion);
    }
    let op = S3OperationId::from_code(as_uint(f.req(T_OP, "op")?, "op")?)
        .ok_or(S3WireError::Malformed("op"))?;
    if !on_wire(op) {
        return Err(S3WireError::UnsupportedOperation);
    }
    let key = match f.req(T_KEY, "key")? {
        // SEAM-08 INV-RPC-20: the key crosses byte-exact; ObjectKey never normalizes it
        DValue::Bytes(k) => ObjectKey::from_wire_bytes(k).map_err(|_| S3WireError::BadKey)?,
        _ => return Err(S3WireError::Malformed("key")),
    };
    let version = match f.req(T_VERSION, "version")? {
        DValue::Uint(1) => PublicVersionSelector::Current,
        DValue::Uint(2) => PublicVersionSelector::Null,
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(3), DValue::Text(s)] => match s.parse::<PublicVersionId>() {
                Ok(PublicVersionId::Versioned(tok)) => PublicVersionSelector::Id(tok),
                _ => return Err(S3WireError::Malformed("version")),
            },
            _ => return Err(S3WireError::Malformed("version")),
        },
        _ => return Err(S3WireError::Malformed("version")),
    };
    let body = match f.req(T_BODY, "body")? {
        DValue::Uint(0) => BodyPlan::None,
        DValue::Array(a) => match a.as_slice() {
            [DValue::Uint(1), DValue::Uint(n)] => BodyPlan::Relay {
                declared_length: *n,
            },
            _ => return Err(S3WireError::Malformed("body")),
        },
        _ => return Err(S3WireError::Malformed("body")),
    };
    let required_capabilities = match f.get(T_REQUIRED_CAPS) {
        None => Vec::new(),
        Some(v) => {
            // §3.9.1 one encoding per operation: no capabilities is absent, never an empty array
            let a = non_empty(
                as_array(v, "required_capabilities")?,
                "required_capabilities",
            )?;
            if a.len() > MAX_REQUIRED_CAPABILITIES {
                return Err(S3WireError::Malformed("required_capabilities"));
            }
            a.iter()
                .map(|c| {
                    u16::try_from(as_uint(c, "required_capabilities")?)
                        .map_err(|_| S3WireError::Malformed("required_capabilities"))
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    let o = NormalizedOperation {
        op,
        request_id: id(f.req(T_REQUEST_ID, "request_id")?, "request_id")?,
        evidence: decode_evidence(f.req(T_EVIDENCE, "evidence")?)?,
        bucket: as_text(f.req(T_BUCKET, "bucket")?, "bucket")?,
        key,
        version,
        args: decode_args(f.req(T_ARGS, "args")?, op)?,
        body,
        required_capabilities,
        // key 9 is refused as UnsupportedField before this point
        conditions: Conditions::default(),
    };
    check(&o)?;
    Ok(o)
}
