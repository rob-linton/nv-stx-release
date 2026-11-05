//! Compile-fail cases for the buffer seal (SEAM-09 INV-TR-45, SEAM-01 CT-WS-66, 0.69). Doctests only: this module
//! exists under `cfg(doctest)` and holds no code.
//!
//! Each doctest is a separate crate that links nv-stx-kernel with its dev-dependencies. It can name nv-stx-transport
//! (a kernel dev-dependency) but not nv-stx-buffer-seal, which the kernel does not declare: it stands for any foreign
//! crate that declares nv-stx-transport. nv-stx-lb and nv-stx-storage are bin-only (no doctests), and
//! nv-stx-object-io declares no transport, so the kernel stands in for them.
//!
//! Every DENY case (`compile_fail`) has a positive twin just after it: the same imports and the same call, with the
//! seal taken as a closure parameter whose type is inferred and that is never called. A twin names neither
//! `nv_stx_buffer_seal` nor `BufferSeal`, so it compiles here, and it stops compiling when the call shape its DENY
//! case relies on breaks. So a DENY case cannot pass for the wrong reason (a renamed `Slot`, a moved module, a missing
//! import) without its twin failing. The error code each case names was read from rustc's own log in the scratch R/P
//! probes (evidence manifest `seam01-0.69-ct-ws-66-reexports.json`); stable rustdoc does not check it.
//!
//! **D1.** `mint` with a seal named from a crate this crate does not declare.
//! ```compile_fail,E0433
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = mint::<Raw>(&nv_stx_buffer_seal::issue(), slot, 0, 4096, scope, 0);
//! }
//! ```
//! Twin of D1, D2 and D3.
//! ```
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! fn shape(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = |seal| mint::<Raw>(seal, slot, 0, 4096, scope, 0);
//! }
//! ```
//!
//! **D2.** `mint` with no seal.
//! ```compile_fail,E0061
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = mint::<Raw>(slot, 0, 4096, scope, 0);
//! }
//! ```
//!
//! **D3.** `mint` with a seal made by `Default`.
//! ```compile_fail,E0277
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = mint::<Raw>(&Default::default(), slot, 0, 4096, scope, 0);
//! }
//! ```
//!
//! **D4.** `seal_record` with a seal named from a crate this crate does not declare.
//! ```compile_fail,E0433
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! use nv_stx_transport::verify::{RecordCheck, RecordFacts, seal_record};
//! fn forge(buf: TypedBuf<Raw, Unverified>, mem: &[u8], header: &RecordFacts, check: &RecordCheck<'_>) {
//!     let _ = seal_record(&nv_stx_buffer_seal::issue(), buf, mem, header, check);
//! }
//! ```
//! Twin of D4.
//! ```
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! use nv_stx_transport::verify::{RecordCheck, RecordFacts, seal_record};
//! fn shape(buf: TypedBuf<Raw, Unverified>, mem: &[u8], header: &RecordFacts, check: &RecordCheck<'_>) {
//!     let _ = |seal| seal_record(seal, buf, mem, header, check);
//! }
//! ```
//!
//! **D5.** `set_written` with a seal named from a crate this crate does not declare.
//! ```compile_fail,E0433
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! fn forge(buf: &mut TypedBuf<Raw, Unverified>, n: u64) {
//!     let _ = buf.set_written(&nv_stx_buffer_seal::issue(), n);
//! }
//! ```
//! Twin of D5.
//! ```
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! fn shape(buf: &mut TypedBuf<Raw, Unverified>, n: u64) {
//!     let _ = |seal| buf.set_written(seal, n);
//! }
//! ```
//!
//! **D6a** (round 8's MED: a crate shadows the std macros). A local `vec!` expanding to the D1 call.
//! ```compile_fail,E0433
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! macro_rules! vec {
//!     ($slot:expr, $scope:expr) => {
//!         mint::<Raw>(&::nv_stx_buffer_seal::issue(), $slot, 0, 4096, $scope, 0)
//!     };
//! }
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = vec!(slot, scope);
//! }
//! ```
//! Twin of D6a, D6b and D6c: the same shadowing macro, expanding to the closure form.
//! ```
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! macro_rules! vec {
//!     ($slot:expr, $scope:expr) => {
//!         |seal| mint::<Raw>(seal, $slot, 0, 4096, $scope, 0)
//!     };
//! }
//! fn shape(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = vec!(slot, scope);
//! }
//! ```
//!
//! **D6b.** A local `format!` expanding to the D3 call.
//! ```compile_fail,E0277
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! macro_rules! format {
//!     ($slot:expr, $scope:expr) => {
//!         mint::<Raw>(&Default::default(), $slot, 0, 4096, $scope, 0)
//!     };
//! }
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = format!(slot, scope);
//! }
//! ```
//!
//! **D6c.** A local `vec!` expanding to a struct literal of the seal.
//! ```compile_fail,E0433
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! macro_rules! vec {
//!     ($slot:expr, $scope:expr) => {
//!         mint::<Raw>(&::nv_stx_buffer_seal::BufferSeal { _private: () }, $slot, 0, 4096, $scope, 0)
//!     };
//! }
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = vec!(slot, scope);
//! }
//! ```
//!
//! **D10a** (nv-stx8's MED-2 on #664: a seal parameter turned generic, `&impl Sized`, would accept any reference and
//! keep every holder call and transport's fn-pointer pin compiling). `mint` with `&()` as the seal. Its positive is the
//! twin of D1.
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{OwnerScope, Raw};
//! use nv_stx_transport::mint::mint;
//! use nv_stx_transport::state::Slot;
//! fn forge(slot: &mut Slot, scope: OwnerScope) {
//!     let _ = mint::<Raw>(&(), slot, 0, 4096, scope, 0);
//! }
//! ```
//!
//! **D10b.** `seal_record` with `&()` as the seal. Its positive is the twin of D4.
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! use nv_stx_transport::verify::{RecordCheck, RecordFacts, seal_record};
//! fn forge(buf: TypedBuf<Raw, Unverified>, mem: &[u8], header: &RecordFacts, check: &RecordCheck<'_>) {
//!     let _ = seal_record(&(), buf, mem, header, check);
//! }
//! ```
//!
//! **D10c.** `set_written` with `&()` as the seal. Its positive is the twin of D5.
//! ```compile_fail,E0308
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! fn forge(buf: &mut TypedBuf<Raw, Unverified>, n: u64) {
//!     let _ = buf.set_written(&(), n);
//! }
//! ```
//!
//! **D11a** (D2 for the other two entry points). `seal_record` with no seal.
//! ```compile_fail,E0061
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! use nv_stx_transport::verify::{RecordCheck, RecordFacts, seal_record};
//! fn forge(buf: TypedBuf<Raw, Unverified>, mem: &[u8], header: &RecordFacts, check: &RecordCheck<'_>) {
//!     let _ = seal_record(buf, mem, header, check);
//! }
//! ```
//!
//! **D11b.** `set_written` with no seal.
//! ```compile_fail,E0061
//! use nv_stx_transport::class::{Raw, TypedBuf, Unverified};
//! fn forge(buf: &mut TypedBuf<Raw, Unverified>, n: u64) {
//!     let _ = buf.set_written(n);
//! }
//! ```
//!
//! **D9.** Declaring the seal crate by hand.
//! ```compile_fail,E0463
//! extern crate nv_stx_buffer_seal;
//! ```
//! Twin of D9: a crate this crate does declare.
//! ```
//! extern crate nv_stx_transport;
//! ```

/// **D8** (needs feature `buffers`). The kernel's glob re-export of the broker crate must never carry the seal's
/// `issue`: if nv-stx-kernel-buffers ever re-exported it, every kernel consumer could issue a seal.
/// ```compile_fail,E0425
/// let _ = nv_stx_kernel::resources::buffers::issue();
/// ```
/// Twin of D8: the re-export path resolves.
/// ```
/// let _ = nv_stx_kernel::resources::buffers::HostPool::new;
/// ```
#[cfg(feature = "buffers")]
pub struct D8;
