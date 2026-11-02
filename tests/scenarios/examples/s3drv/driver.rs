//! The S3 driver: the AWS SDK for Rust over hyper 1 + rustls on aws-lc-rs, the per-process [`Resolver`], one
//! private CA, and a manually built SDK config (no `aws-config`, no environment, profile or IMDS credential chain).

use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use aws_sdk_s3::config::http::HttpResponse;
use aws_sdk_s3::config::interceptors::BeforeDeserializationInterceptorContextRef;
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::config::{
    BehaviorVersion, ConfigBag, Credentials, Intercept, Region, RuntimeComponents,
};
use aws_sdk_s3::error::{BoxError, DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_smithy_http_client::tls::{self, TlsContext, TrustStore};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::guard::{NVSTX_ERROR_HEADER, OpResult, nvstx_code};
use crate::resolver::Resolver;

/// Path-style (`https://alias/bucket/key`, the default) or virtual-host (`https://bucket.alias/key`) addressing. In
/// virtual-host mode every `bucket.alias` name must be in the resolver map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Addressing {
    #[default]
    Path,
    VirtualHost,
}

/// A driver failure that produced no HTTP response (or no usable one): configuration, resolution, connection, TLS,
/// timeout or a body that broke off. Never a refusal: a refusal is an [`OpResult`] with its status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DriverError {
    Config(String),
    Dispatch(String),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "s3drv config: {m}"),
            Self::Dispatch(m) => write!(f, "s3drv dispatch: {m}"),
        }
    }
}

fn cfg_err(m: impl Into<String>) -> DriverError {
    DriverError::Config(m.into())
}

/// The access key pair from a credential file: exactly `access_key_id\nsecret_access_key\n`, a regular file whose
/// mode gives the group and others nothing. File contents never appear in an error.
pub(crate) fn read_credentials(path: &Path) -> Result<Credentials, DriverError> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::metadata(path)
        .map_err(|e| cfg_err(format!("credential file {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(cfg_err(format!(
            "credential file {} is not a regular file",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(cfg_err(format!(
            "credential file {} has mode {mode:03o}; it must give the group and others no access (0600)",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| cfg_err(format!("credential file {}: {e}", path.display())))?;
    let mut lines = text.split('\n');
    let (Some(id), Some(secret), Some(""), None) =
        (lines.next(), lines.next(), lines.next(), lines.next())
    else {
        return Err(cfg_err(format!(
            "credential file {}: expected exactly `access_key_id\\nsecret_access_key\\n`",
            path.display()
        )));
    };
    let token = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_graphic());
    if !token(id) || !token(secret) {
        return Err(cfg_err(format!(
            "credential file {}: a key is empty or holds whitespace or non-ASCII bytes",
            path.display()
        )));
    }
    Ok(Credentials::new(
        id,
        secret,
        None,
        None,
        "nv-stx-s3drv-file",
    ))
}

/// The TLS context: the certificates of `ca_pem` and nothing else. Native (OS) roots are off.
pub(crate) fn tls_context(ca_pem: &[u8]) -> Result<TlsContext, DriverError> {
    // the SDK's TrustStore parses lazily and panics on bad PEM (rustls_provider.rs `expect("valid PEM certificate")`),
    // so the PEM is checked here first
    let certs = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| cfg_err(format!("CA PEM: {e}")))?;
    if certs.is_empty() {
        return Err(cfg_err(
            "CA PEM holds no certificate: the driver never connects without verifying the server",
        ));
    }
    // SEAM-01 INV-WS-53: trust only the given CA. TrustStore::empty() sets enable_native_roots = false
    // (aws-smithy-http-client 1.5.2 src/client/tls.rs L109-L114); TrustStore::default() and TlsContext::default() would
    // load the OS store (L147-L153; banned in check-deps), and with_native_roots is banned in clippy.toml
    let store = TrustStore::empty().with_pem_certificate(ca_pem.to_vec());
    TlsContext::builder()
        .with_trust_store(store)
        .build()
        .map_err(|e| cfg_err(format!("TLS context: {e}")))
}

/// `https://<alias>[:port]`, with nothing after the authority. The alias must be a DNS name: an IP literal would bypass
/// the resolver and put no alias in SNI.
pub(crate) fn endpoint_alias(endpoint: &str) -> Result<String, DriverError> {
    let rest = endpoint
        .strip_prefix("https://")
        .ok_or_else(|| cfg_err(format!("endpoint {endpoint:?} is not https://")))?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '@', '[', ']']) {
        return Err(cfg_err(format!(
            "endpoint {endpoint:?}: only https://<alias>[:port] is accepted"
        )));
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) => {
            port.parse::<u16>()
                .map_err(|_| cfg_err(format!("endpoint {endpoint:?}: bad port")))?;
            h
        }
        None => authority,
    };
    let dns = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && host.bytes().any(|c| c.is_ascii_alphabetic());
    if !dns || host.parse::<std::net::IpAddr>().is_ok() {
        return Err(cfg_err(format!(
            "endpoint {endpoint:?}: the host must be a DNS alias, never an IP literal"
        )));
    }
    Ok(host.to_ascii_lowercase())
}

/// The status, request ID and nv-stx header of the raw response, read before deserialisation (the SDK's success
/// outputs carry no status).
#[derive(Debug, Clone, Default)]
struct Capture(Arc<Mutex<Option<Seen>>>);

#[derive(Debug, Clone, Default)]
struct Seen {
    status: u16,
    request_id: Option<String>,
    nvstx_header: Option<String>,
}

impl Capture {
    fn take(&self) -> Option<Seen> {
        self.0.lock().ok().and_then(|mut g| g.take())
    }
}

impl Intercept for Capture {
    fn name(&self) -> &'static str {
        "nv-stx-s3drv-capture"
    }

    fn read_before_deserialization(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let r = context.response();
        let seen = Seen {
            status: r.status().as_u16(),
            request_id: r.headers().get("x-amz-request-id").map(str::to_owned),
            nvstx_header: r.headers().get(NVSTX_ERROR_HEADER).map(str::to_owned),
        };
        if let Ok(mut g) = self.0.lock() {
            *g = Some(seen);
        }
        Ok(())
    }
}

/// The observation of an S3 error response (a modelled service error). A response the SDK could not parse at all is
/// a dispatch failure instead, so an unreadable 2xx is never reported as accepted.
fn refusal<E>(err: &SdkError<E, HttpResponse>) -> Option<OpResult>
where
    E: ProvideErrorMetadata,
{
    err.as_service_error()?;
    let raw = err.raw_response()?;
    Some(OpResult {
        status: raw.status().as_u16(),
        s3_code: err.code().map(str::to_owned),
        nvstx_code: nvstx_code(raw.headers().get(NVSTX_ERROR_HEADER), raw.body().bytes()),
        request_id: raw.headers().get("x-amz-request-id").map(str::to_owned),
        sha256: None,
    })
}

/// An operation's result: the output and its observation, a refusal, or a dispatch failure.
fn settle<T, E>(
    res: Result<T, SdkError<E, HttpResponse>>,
    cap: &Capture,
) -> Result<(OpResult, Option<T>), DriverError>
where
    E: ProvideErrorMetadata + std::error::Error + Send + Sync + 'static,
{
    match res {
        Ok(out) => {
            let seen = cap.take().ok_or_else(|| {
                DriverError::Dispatch("an output without a captured response".to_owned())
            })?;
            Ok((
                OpResult {
                    status: seen.status,
                    s3_code: None,
                    nvstx_code: nvstx_code(seen.nvstx_header.as_deref(), None),
                    request_id: seen.request_id,
                    sha256: None,
                },
                Some(out),
            ))
        }
        Err(e) => match refusal(&e) {
            Some(r) => Ok((r, None)),
            None => Err(DriverError::Dispatch(format!(
                "{}",
                DisplayErrorContext(&e)
            ))),
        },
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The `x-amz-copy-source` value: `bucket/key`, percent-encoded except the unreserved set and `/`.
fn copy_source(bucket: &str, key: &str) -> String {
    let mut s = String::new();
    for b in format!("{bucket}/{key}").bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            s.push(char::from(b));
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

/// The DEV-0 S3 test driver.
#[derive(Debug, Clone)]
pub(crate) struct Driver {
    client: aws_sdk_s3::Client,
}

impl Driver {
    /// A driver for `endpoint` (`https://<alias>[:port]`), signing for `region` with the key pair in the 0600 file
    /// `credentials`, trusting only `ca_pem`, resolving names only through `resolver`.
    pub(crate) fn new(
        endpoint: &str,
        region: &str,
        credentials: &Path,
        ca_pem: &[u8],
        resolver: Resolver,
        addressing: Addressing,
    ) -> Result<Self, DriverError> {
        endpoint_alias(endpoint)?;
        if region.is_empty() {
            return Err(cfg_err("empty region"));
        }
        let creds = read_credentials(credentials)?;
        // SEAM-01 INV-WS-59: the AWS SDK test driver, rustls on aws-lc-rs with this process's own resolver; the URL host
        // is the alias, so SNI and Host carry it (OQ-D0-11 working default: per-process resolver, AWS SDK test driver;
        // XO ruling 3 November 2026)
        let http = aws_smithy_http_client::Builder::new()
            .tls_provider(tls::Provider::Rustls(
                tls::rustls_provider::CryptoMode::AwsLc,
            ))
            .tls_context(tls_context(ca_pem)?)
            .build_with_resolver(resolver);
        let conf = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(region.to_owned()))
            .endpoint_url(endpoint)
            .credentials_provider(creds)
            .force_path_style(addressing == Addressing::Path)
            // one attempt: the driver records the server's first answer, never a retried one
            .retry_config(RetryConfig::disabled())
            .http_client(http)
            .build();
        Ok(Self {
            client: aws_sdk_s3::Client::from_conf(conf),
        })
    }

    /// CreateBucket (rehearsal setup).
    pub(crate) async fn create_bucket(&self, bucket: &str) -> Result<OpResult, DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .create_bucket()
            .bucket(bucket)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        Ok(settle(res, &cap)?.0)
    }

    /// PutObject of `bytes`.
    pub(crate) async fn put(
        &self,
        bucket: &str,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<OpResult, DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from(bytes))
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        Ok(settle(res, &cap)?.0)
    }

    /// GetObject; `sha256` is the hex SHA-256 of the whole body.
    pub(crate) async fn get(&self, bucket: &str, key: &str) -> Result<OpResult, DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .get_object()
            .bucket(bucket)
            .key(key)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        let (mut r, out) = settle(res, &cap)?;
        if let Some(mut out) = out {
            let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
            while let Some(chunk) = out.body.next().await {
                let chunk = chunk.map_err(|e| {
                    DriverError::Dispatch(format!(
                        "GET body broke off: {}",
                        DisplayErrorContext(&e)
                    ))
                })?;
                ctx.update(&chunk);
            }
            r.sha256 = Some(hex(ctx.finish().as_ref()));
        }
        Ok(r)
    }

    /// HeadObject.
    pub(crate) async fn head(&self, bucket: &str, key: &str) -> Result<OpResult, DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .head_object()
            .bucket(bucket)
            .key(key)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        Ok(settle(res, &cap)?.0)
    }

    /// DeleteObject.
    pub(crate) async fn delete(&self, bucket: &str, key: &str) -> Result<OpResult, DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .delete_object()
            .bucket(bucket)
            .key(key)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        Ok(settle(res, &cap)?.0)
    }

    /// ListObjectsV2 of one page under `prefix`, with the keys it returned.
    pub(crate) async fn list(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<(OpResult, Vec<String>), DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .list_objects_v2()
            .bucket(bucket)
            .prefix(prefix)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        let (r, out) = settle(res, &cap)?;
        let keys = out
            .map(|o| {
                o.contents()
                    .iter()
                    .filter_map(|c| c.key().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Ok((r, keys))
    }

    /// CreateMultipartUpload, with the upload ID.
    pub(crate) async fn create_multipart(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<(OpResult, Option<String>), DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .create_multipart_upload()
            .bucket(bucket)
            .key(key)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        let (r, out) = settle(res, &cap)?;
        Ok((r, out.and_then(|o| o.upload_id().map(str::to_owned))))
    }

    /// UploadPart, with the part's ETag.
    pub(crate) async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        part_number: i32,
        bytes: Vec<u8>,
    ) -> Result<(OpResult, Option<String>), DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .upload_part()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .part_number(part_number)
            .body(ByteStream::from(bytes))
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        let (r, out) = settle(res, &cap)?;
        Ok((r, out.and_then(|o| o.e_tag().map(str::to_owned))))
    }

    /// CompleteMultipartUpload of `parts` (part number, ETag).
    pub(crate) async fn complete_multipart(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        parts: &[(i32, String)],
    ) -> Result<OpResult, DriverError> {
        let done = CompletedMultipartUpload::builder()
            .set_parts(Some(
                parts
                    .iter()
                    .map(|(n, etag)| CompletedPart::builder().part_number(*n).e_tag(etag).build())
                    .collect(),
            ))
            .build();
        let cap = Capture::default();
        let res = self
            .client
            .complete_multipart_upload()
            .bucket(bucket)
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(done)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        Ok(settle(res, &cap)?.0)
    }

    /// CopyObject from `src_bucket/src_key` to `bucket/key`.
    pub(crate) async fn copy(
        &self,
        src_bucket: &str,
        src_key: &str,
        bucket: &str,
        key: &str,
    ) -> Result<OpResult, DriverError> {
        let cap = Capture::default();
        let res = self
            .client
            .copy_object()
            .copy_source(copy_source(src_bucket, src_key))
            .bucket(bucket)
            .key(key)
            .customize()
            .interceptor(cap.clone())
            .send()
            .await;
        Ok(settle(res, &cap)?.0)
    }
}

/// The hex SHA-256 of `bytes` (what [`Driver::get`] reports for the same body).
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes).as_ref())
}
