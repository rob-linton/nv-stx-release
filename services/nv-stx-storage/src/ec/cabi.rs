//! S4.12 slice 2 (the XO's ruling of 12 November 2026 under SEAM-16 OD-EXT-03 interim (b)): the parity coder of a
//! CP-012 library loaded in-process through the SEAM-16 provider C ABI, as the family `nv-stx.ec.v1`.
//!
//! This crate names no loader and no family: it calls `nv_stx_extension::providers::ec::EcModule`, which loads only a
//! library declaring `nv-stx.ec.v1` (CT-EXT-95; check-layers refuses an artifact whose sources name the loader module
//! `providers::cabi` or its `CAbiModule`).
//! The library's bytes are hashed on the opened descriptor and refused unless they equal `[ec_provider] sha256`, before
//! anything is loaded (SEAM-16 INV-EXT-42). Every call lends the PUT's or GET's own buffers (`run_batch_lent`, no
//! staging copy) and every failure is explicit (`EXT_PROVIDER_UNAVAILABLE`; INV-EXT-39): nothing falls back to another
//! coder or to a plain write of a coded PUT.

use std::fs::File;
use std::sync::Arc;

use nv_stx_errors::NvStxError;
use nv_stx_extension::providers::ec::{CAbiError, EcBufs, EcError, EcModule};
use nv_stx_object_io::pipeline::ec::{CoderBufs, ParityCoder};

use super::{EC_PROVIDER_KEY, EcProviderConfig};

/// The most instances of the library one process runs calls on (each its own provider context).
const MAX_INSTANCES: usize = 8;

/// Why a library was not loaded.
#[derive(Debug)]
pub(crate) enum LoadError {
    /// The library could not be opened.
    Open(std::io::Error),
    /// Someone other than root or this process could rewrite it in place (or it is not a regular file); not read.
    Unsafe(String),
    /// The loader refused it (sha256, family, table, init, query); nothing of it runs.
    Refused(CAbiError),
}

/// The parity coder of a loaded `nv-stx.ec.v1` library.
#[derive(Debug)]
pub(crate) struct CabiCoder {
    module: EcModule,
}

/// The load log's `describe` field when the library's text cannot be read (the load never fails on it).
const DESCRIBE_UNAVAILABLE: &str = "unavailable";

impl CabiCoder {
    /// The library's `describe` text for the load log, or [`DESCRIBE_UNAVAILABLE`]. CP-012 ends it with
    /// `; kernel=<name>`, the EC kernel its engine runs (the cp-012 SIMD A/B's attribution, 22 November 2026).
    fn describe(&self) -> String {
        self.module
            .describe()
            .unwrap_or_else(|| DESCRIBE_UNAVAILABLE.to_owned())
    }
}

/// The instances to load: one per available core, at most [`MAX_INSTANCES`].
fn instances() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_INSTANCES)
}

/// Opens and loads the library `provider` names.
///
/// # Errors
/// [`LoadError`].
pub(crate) fn open(provider: &EcProviderConfig) -> Result<CabiCoder, LoadError> {
    let file = File::open(&provider.library).map_err(LoadError::Open)?;
    open_file(&file, &provider.sha256)
}

/// Loads the library open on `file`: the path is never opened a second time, so the bytes hashed are the bytes loaded
/// (the loader dlopens `/proc/self/fd/<n>` of this descriptor and checks the mapped inode after dlsym).
///
/// # Errors
/// [`LoadError`].
pub(crate) fn open_file(file: &File, sha256: &[u8; 32]) -> Result<CabiCoder, LoadError> {
    // SEAM-16 INV-EXT-42: the pin holds only while no one but root or storage itself can rewrite the file in place
    // (same inode, so the mapped-inode check would pass; §3.19.4); checked on the opened descriptor, not the path
    writable_only_by_root_or_me(file)?;
    // SEAM-16 INV-EXT-42: the pinned sha256 on the opened descriptor, and the family nv-stx.ec.v1, before init
    let module = EcModule::load(file, sha256, instances()).map_err(LoadError::Refused)?;
    Ok(CabiCoder { module })
}

/// Refuses a library that is not a regular file, is group- or world-writable, or is owned by anyone but root or this
/// process's effective uid (fstat of the opened descriptor).
fn writable_only_by_root_or_me(file: &File) -> Result<(), LoadError> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().map_err(LoadError::Open)?;
    if !meta.file_type().is_file() {
        return Err(LoadError::Unsafe("not a regular file".into()));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(LoadError::Unsafe(format!(
            "mode {:o} is group- or world-writable",
            meta.mode() & 0o7777
        )));
    }
    let me = rustix::process::geteuid().as_raw();
    if meta.uid() != 0 && meta.uid() != me {
        return Err(LoadError::Unsafe(format!(
            "owned by uid {}, neither root nor this process (uid {me})",
            meta.uid()
        )));
    }
    Ok(())
}

/// [`open`] as the start reports it: the coder, or the refusal's text.
///
/// # Errors
/// The refusal's text, naming the key and the library.
pub(crate) fn load(provider: &EcProviderConfig) -> Result<Arc<dyn ParityCoder>, String> {
    match open(provider) {
        Ok(c) => {
            // the SEAM-19 owner's PR 3 condition 5: the paired library and the digest its bytes were checked against
            let sha256: String = provider.sha256.iter().map(|b| format!("{b:02x}")).collect();
            tracing::info!(
                library = %provider.library.display(),
                sha256 = %sha256,
                scheme = ?c.module.scheme(),
                instances = c.module.instances(),
                describe = %c.describe(),
                "ec: the CP-012 provider is loaded through the provider C ABI (nv-stx.ec.v1)"
            );
            Ok(Arc::new(c))
        }
        Err(LoadError::Open(e)) => Err(format!(
            "`{EC_PROVIDER_KEY}`: cannot open {}: {e}",
            provider.library.display()
        )),
        Err(LoadError::Unsafe(why)) => Err(format!(
            "`{EC_PROVIDER_KEY}`: {} refused (EXT_PROVIDER_UNAVAILABLE): {why}",
            provider.library.display()
        )),
        Err(LoadError::Refused(e)) => Err(format!(
            "`{EC_PROVIDER_KEY}`: {} refused ({}): {e}",
            provider.library.display(),
            e.code_name()
        )),
    }
}

/// A failed call as the PUT or GET fails it (SEAM-16 INV-EXT-39: explicit, never guessed bytes).
fn failed(op: &'static str, e: &EcError) -> NvStxError {
    tracing::warn!(
        op,
        error = %e.error,
        buffers_returned = e.returned.is_some(),
        "ec: the CP-012 provider failed a call; the request fails"
    );
    NvStxError::builder(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE).build()
}

fn back(b: EcBufs) -> CoderBufs {
    CoderBufs {
        inputs: b.inputs,
        outputs: b.outputs,
    }
}

impl ParityCoder for CabiCoder {
    fn scheme(&self) -> (u16, u16) {
        self.module.scheme()
    }

    fn encode(&self, k: u8, m: u8, bufs: CoderBufs) -> Result<CoderBufs, NvStxError> {
        self.module
            .encode(k, m, bufs.inputs, bufs.outputs)
            .map(back)
            .map_err(|e| failed("encode", &e))
    }

    fn reconstruct(
        &self,
        k: u8,
        m: u8,
        present: u64,
        bufs: CoderBufs,
    ) -> Result<CoderBufs, NvStxError> {
        self.module
            .reconstruct(k, m, present, bufs.inputs, bufs.outputs)
            .map(back)
            .map_err(|e| failed("reconstruct", &e))
    }
}

#[cfg(test)]
pub(crate) mod tests;
