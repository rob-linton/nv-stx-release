//! An open device (SEAM-10 §3.14; part B3b, plan R3). Regions and engines hold it; it holds the context.

use std::sync::Arc;

use nv_stx_nvidia_sys::bindings_v1::nvstx_handle_t;

use crate::context::ContextShared;
use crate::ffi;

pub struct Device {
    pub(crate) ctx: Arc<ContextShared>,
    pub(crate) handle: nvstx_handle_t,
}

impl Device {
    pub(crate) fn new(ctx: Arc<ContextShared>, handle: nvstx_handle_t) -> Arc<Self> {
        Arc::new(Self { ctx, handle })
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // Every region and engine holds an Arc<Device>, so this runs only after they are gone.
        if let Err(e) = ffi::dev_close(self.ctx.table(), self.handle) {
            tracing::warn!(status = ?e.status, message_id = e.message_id, "nvidia shim device not closed");
        }
    }
}
