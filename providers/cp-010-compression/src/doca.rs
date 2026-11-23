//! The DOCA engine as a [`Lz4BlockDevice`] (feature `doca`; S4.8 task 2).
//!
//! CP-015 opens the device and the `Decompress` engine and lends them here (SEAM-10 OD-FFI-17); this adapter only
//! submits LZ4 block decompressions to it. Each call registers two regions of exactly the record's sizes: the
//! compressed bytes, and a destination of exactly the declared uncompressed length (the exact-range registered buffer
//! of the owner's rule 5). The destination is read back only after a `QUIESCED` completion of that task; on a timeout
//! the regions are dropped while still pinned, so the engine quarantines them and never releases them (SEAM-10
//! INV-FFI-06, INV-FFI-09). What this returns is never served as is: [`crate::VerifiedDeviceDecoder`] checks it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_nvidia::{
    Access, Codec, Completion, Device, Engine, EngineKind, NativeError, Op, OwnedBuffer, OwnerTag,
    Region, TaskId,
};

use crate::verified::{DeviceFault, Lz4BlockDevice};
use crate::{CodecError, DecoderChoice, Lz4Form};

/// The codec a form is submitted to the engine with: [`Codec::Lz4`] for the block form and nothing else. The frame
/// forms have no device codec, and [`Codec::Deflate`] is never submitted by this crate.
pub(crate) fn device_codec(form: Lz4Form) -> Option<Codec> {
    match form {
        Lz4Form::Block => Some(Codec::Lz4),
        Lz4Form::Frame(_) => None,
    }
}

/// A lent DOCA `Decompress` engine and the device it runs on.
pub struct DocaLz4Device {
    dev: Arc<Device>,
    engine: Mutex<Engine>,
    owner: OwnerTag,
    timeout: Duration,
    next: AtomicU64,
}

impl std::fmt::Debug for DocaLz4Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocaLz4Device")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl DocaLz4Device {
    /// Wraps the lent `engine` (kind `Decompress`) on `dev`. `owner` is the SEAM-09 owner tag every region and task
    /// carries; `timeout` bounds each task (deadlines live in Rust, SEAM-10).
    ///
    /// # Errors
    /// [`CodecError::Unavailable`] (`Doca`) for an engine of another kind.
    pub fn new(
        dev: Arc<Device>,
        engine: Engine,
        owner: OwnerTag,
        timeout: Duration,
    ) -> Result<Self, CodecError> {
        if engine.kind() != EngineKind::Decompress {
            return Err(CodecError::Unavailable(DecoderChoice::Doca));
        }
        Ok(Self {
            dev,
            engine: Mutex::new(engine),
            owner,
            timeout,
            next: AtomicU64::new(1),
        })
    }

    fn region(&self, len: usize) -> Result<Region, DeviceFault> {
        let mem = OwnedBuffer::new(len)
            .ok_or_else(|| DeviceFault::Status("buffer allocation failed".into()))?;
        Region::register(&self.dev, Arc::new(mem), Access::LOCAL_RW, self.owner).map_err(fault)
    }
}

fn fault(e: NativeError) -> DeviceFault {
    DeviceFault::Status(format!("{e:?}"))
}

/// The completion of `task` among `done`, if it arrived.
fn ours(done: &mut Vec<Completion>, task: TaskId) -> Option<Result<u64, DeviceFault>> {
    let mut found = None;
    for c in done.drain(..) {
        match c {
            Completion::Ok {
                task: t, bytes_out, ..
            } if t == task => found = Some(Ok(bytes_out)),
            Completion::Failed {
                task: t,
                status,
                quiesced,
                ..
            } if t == task => {
                found = Some(Err(DeviceFault::Status(format!(
                    "{status:?} (quiesced {quiesced})"
                ))));
            }
            // another call's late completion (one that timed out): the engine reaped it, nothing to serve
            _ => {}
        }
    }
    found
}

impl Lz4BlockDevice for DocaLz4Device {
    fn decompress_lz4_block(
        &self,
        compressed: &[u8],
        staging: &mut [u8],
    ) -> Result<u64, DeviceFault> {
        let codec = device_codec(Lz4Form::Block)
            .ok_or_else(|| DeviceFault::Status("no device codec".into()))?;
        let mut src = self.region(compressed.len())?;
        src.write(0, compressed).map_err(fault)?;
        // SEAM-10 INV-FFI-16: the destination registration is exactly the declared length, and so is its range
        let mut dst = self.region(staging.len())?;
        let src_len =
            u64::try_from(compressed.len()).map_err(|_| fault(NativeError::OutOfBounds))?;
        let dst_len = u64::try_from(staging.len()).map_err(|_| fault(NativeError::OutOfBounds))?;
        let correlation = self.next.fetch_add(1, Ordering::Relaxed);
        let mut engine = self
            .engine
            .lock()
            .map_err(|_| DeviceFault::Status("engine lock poisoned".into()))?;
        let task = engine
            .submit(
                self.owner,
                correlation,
                Op::Decompress {
                    codec,
                    src: src.range(0, src_len).map_err(fault)?,
                    dst: dst.range(0, dst_len).map_err(fault)?,
                    expected_out: dst_len,
                },
            )
            .map_err(fault)?;
        let deadline = Instant::now() + self.timeout;
        let mut done = Vec::new();
        let result = loop {
            engine.poll(&mut done, 64).map_err(fault)?;
            if let Some(r) = ours(&mut done, task) {
                break r;
            }
            if Instant::now() >= deadline {
                // SEAM-10 INV-FFI-09: a timeout never releases; the one completion still arrives through a later poll,
                // and `src`/`dst`, still pinned, go to the quarantine when they drop here
                let _ = engine.cancel(task);
                break Err(DeviceFault::TimedOut);
            }
            std::thread::sleep(Duration::from_micros(20));
        };
        drop(engine);
        let bytes_out = result?;
        // reaped QUIESCED: the device is done with `dst`, so the CPU may read it (Region::read refuses otherwise)
        dst.read(0, staging).map_err(fault)?;
        Ok(bytes_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameChecks;

    #[test]
    fn only_the_block_form_has_a_device_codec_and_it_is_lz4_never_deflate() {
        assert_eq!(device_codec(Lz4Form::Block), Some(Codec::Lz4));
        for checks in [FrameChecks::None, FrameChecks::BlockAndContent] {
            assert_eq!(device_codec(Lz4Form::Frame(checks)), None);
        }
        for form in [
            Lz4Form::Block,
            Lz4Form::Frame(FrameChecks::None),
            Lz4Form::Frame(FrameChecks::BlockAndContent),
        ] {
            assert_ne!(device_codec(form), Some(Codec::Deflate), "{form:?}");
        }
    }
}
