//! Live rack telemetry: pure codecs and rules shared by producers, the CP-020 roles and consumers (SEAM-18
//! §3.15-§3.25). No I/O, sockets, clocks or randomness here: transports and schedulers live in CP-020 and the
//! data services, which call these types.

pub mod frames;
pub mod freshness;
pub mod planner;
pub mod rate;
pub mod traffic;
mod wire;

pub use wire::FrameError;
