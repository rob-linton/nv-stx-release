//! The broker's allocation-free reader for the bodies a worker sends (SEAM-16 0.13 §3.12.1, §3.12.2; INV-EXT-76).
//!
//! `HELLO`, `INVOKE_RESULT`, `PING`/`PONG`, `SESSION_ERROR` and `HOST_CALL` (WP-D2-02 slice 3) bodies, and the
//! `StateGetArgs`/`StateCasArgs` a `HOST_CALL` carries (slice 5) and its `EmitMetricArgs` (slice 7), are read in
//! place: every string and byte field borrows the receive buffer, and the `extensions` map is counted and evaluated
//! without being materialized. A body
//! with more than [`MAX_WORKER_EXTENSIONS`] `extensions` entries on the wire (duplicates counted) is refused as soon as
//! the 17th entry is seen, and the critical flag of each entry (INV-EXT-75) is decided on a fixed table of
//! [`MAX_WORKER_EXTENSIONS`] slots. Reading allocates nothing. Every allocation prost would make for these bodies (a
//! B-tree node per map, a temporary copy per `bytes` field, amortized growth for repeated strings) is gone, so receiving
//! one worker frame stays inside `24 + max_control_body` bytes of allocation (INV-EXT-76).
//!
//! It follows prost 0.14's decoding exactly, so a body is accepted, refused and read here as `prost::Message::decode`
//! of the same `.proto` type would read it, the cap aside:
//! - a varint is at most 10 bytes, and a 10th byte of 0x02 or more is an error;
//! - a key above `u32::MAX`, a wire type above 5 or a field number of 0 is an error;
//! - a known field with the wrong wire type is an error, except a map field: prost reads a map entry's length
//!   whatever the wire type, and so does this reader;
//! - an unknown field is skipped, a group to its matching end; the recursion limit is 100, as in prost;
//! - a length past the end of its message is an error;
//! - strings are UTF-8; `uint32` and enum fields take the low bits of their varint; a bool is any non-zero varint;
//! - for a field that appears twice, the last scalar or string wins; message fields merge; a oneof's second occurrence
//!   merges into the same variant or replaces another; map entries default a missing key to "" and a missing value to
//!   its default, and the last entry for a key wins.
//!
//! The golden fixtures (`schemas/rpc/fixtures/ext-worker/messages.v1/`) and the `ext-worker-session` fuzz target's
//! differential oracle O5 hold this reader to prost.

use std::str;

/// The most `extensions` entries a worker message may carry on the wire (SEAM-16 0.13 §3.12.2).
pub const MAX_WORKER_EXTENSIONS: usize = 16;
/// prost's recursion limit (`prost::RECURSION_LIMIT`).
const RECURSION_LIMIT: u32 = 100;
/// The `extensions` field number of every `nvwk/1` message (INV-EXT-75).
const EXTENSIONS: u32 = 100;

const VARINT: u8 = 0;
const I64: u8 = 1;
const LEN: u8 = 2;
const START_GROUP: u8 = 3;
const END_GROUP: u8 = 4;
const I32: u8 = 5;

/// Why a body was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Not a valid encoding of the message (prost would refuse it too).
    Malformed,
    /// More than [`MAX_WORKER_EXTENSIONS`] `extensions` entries on the wire.
    TooManyExtensions,
}

type R<T> = Result<T, ReadError>;

/// `HELLO`, read in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HelloView<'a> {
    /// Field 1.
    pub sdk_version: &'a str,
    /// Field 2.
    pub rpc_min: u32,
    /// Field 3.
    pub rpc_max: u32,
    /// Field 4.
    pub release_digest: &'a [u8],
    /// Field 5.
    pub entry: &'a str,
    /// Field 6.
    pub features: u64,
    /// Field 7.
    pub features_required: u64,
    /// Field 8.
    pub spawn_nonce: &'a [u8],
    /// Whether, after duplicate keys are resolved, an `extensions` entry is critical. No extension is defined, so every
    /// critical entry is unknown (INV-EXT-75).
    pub unknown_critical: bool,
}

/// A `Decision`, read in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecisionView<'a> {
    /// Field 1, the raw `decision::Kind` value.
    pub kind: i32,
    /// Field 2.
    pub reason: &'a str,
    /// Field 3 (WP-D2-02 slice 6): the plugin's code, unchecked; the session resolves it against the declared codes.
    pub code: &'a str,
}

/// A `WorkerError`, read in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerErrorView<'a> {
    /// Field 1.
    pub code: &'a str,
    /// Field 2.
    pub detail: &'a str,
}

/// How many proposed entries a [`PrePublishView`] keeps in place: the SDK's own bound, so an SDK worker's proposal is
/// always kept whole. The caller refuses a proposal with more entries than it kept.
pub const MAX_KEPT_PROPOSALS: usize = 16;

/// A `PrePublish`, read in place: how many `MetadataProposal` entries it carries, and the first
/// [`MAX_KEPT_PROPOSALS`] of them as `(name, value)`, in wire order. Each entry's `name` and `value` are checked as
/// UTF-8, as prost does. No allocation (INV-EXT-76).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrePublishView<'a> {
    /// Proposed entries on the wire, duplicates included.
    pub entries: usize,
    kept: [(&'a str, &'a str); MAX_KEPT_PROPOSALS],
}

impl<'a> PrePublishView<'a> {
    /// The kept entries: all of them when `entries <= MAX_KEPT_PROPOSALS`.
    pub fn kept(&self) -> &[(&'a str, &'a str)] {
        self.kept
            .get(..self.entries.min(MAX_KEPT_PROPOSALS))
            .unwrap_or(&[])
    }
}

/// The `HookResult.result` oneof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// SEAM-16 INV-EXT-76: the reader allocates nothing, so a proposal's (at most 16) kept entries live inline; one view is
// on the stack per frame read, never stored
#[allow(clippy::large_enum_variant)]
pub enum ResultView<'a> {
    /// Tag 1.
    Decision(DecisionView<'a>),
    /// Tag 3, an `object.pre-publish` proposal (WP-D2-02 slice 1).
    PrePublish(PrePublishView<'a>),
    /// Tag 5, an observer's `Ack` (it has no fields; unknown ones inside it are skipped, as prost does).
    Ack,
    /// Tag 15.
    Error(WorkerErrorView<'a>),
}

/// A `HookResult`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookResultView<'a> {
    /// The oneof, if set.
    pub result: Option<ResultView<'a>>,
}

/// `INVOKE_RESULT`, read in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvokeResultView<'a> {
    /// Field 1.
    pub outcome: Option<HookResultView<'a>>,
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// `PING` / `PONG`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingView {
    /// Field 1.
    pub nonce: u64,
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// `SESSION_ERROR`, read in place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionErrorView<'a> {
    /// Field 1.
    pub status: &'a str,
    /// Field 2.
    pub detail: &'a str,
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// `HOST_CALL`, read in place (WP-D2-02 slice 3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostCallView<'a> {
    /// Field 1.
    pub invocation_id: &'a [u8],
    /// Field 2 (u16 range on the wire contract; the low 32 bits of the varint, as prost reads `uint32`).
    pub method: u32,
    /// Field 3, the method's encoded arguments, borrowed.
    pub args: &'a [u8],
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// Reads a `HOST_CALL` body.
pub fn read_host_call(body: &[u8]) -> R<HostCallView<'_>> {
    let mut v = HostCallView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.invocation_id = c.bytes(wt)?,
            2 => v.method = c.uint32(wt)?,
            3 => v.args = c.bytes(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// The args of host method 0x0006 `state_get` (`StateGetArgs`), read in place from a `HOST_CALL`'s `args` (WP-D2-02
/// slice 5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateGetArgsView<'a> {
    /// Field 1, the binding key, borrowed.
    pub key: &'a [u8],
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// Reads a `StateGetArgs` body.
pub fn read_state_get_args(body: &[u8]) -> R<StateGetArgsView<'_>> {
    let mut v = StateGetArgsView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.key = c.bytes(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// The args of host method 0x0007 `state_compare_exchange` (`StateCasArgs`), read in place (WP-D2-02 slice 5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StateCasArgsView<'a> {
    /// Field 1, the binding key, borrowed.
    pub key: &'a [u8],
    /// Field 2.
    pub has_expected: bool,
    /// Field 3.
    pub expected_version: u64,
    /// Field 4, the value, borrowed.
    pub value: &'a [u8],
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// Reads a `StateCasArgs` body.
pub fn read_state_cas_args(body: &[u8]) -> R<StateCasArgsView<'_>> {
    let mut v = StateCasArgsView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.key = c.bytes(wt)?,
            2 => v.has_expected = c.bool(wt)?,
            3 => v.expected_version = c.uint64(wt)?,
            4 => v.value = c.bytes(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// The args of host method 0x000A `emit_metric` (`EmitMetricArgs`), read in place (WP-D2-02 slice 7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmitMetricArgsView<'a> {
    /// Field 1, the metric name, borrowed (UTF-8, as prost requires).
    pub name: &'a str,
    /// Field 2, `sint64` (zigzag).
    pub value: i64,
    /// Field 3, 1 counter or 2 gauge (any other value is read as sent; the broker refuses it).
    pub kind: u32,
    /// As [`HelloView::unknown_critical`].
    pub unknown_critical: bool,
}

/// Reads an `EmitMetricArgs` body.
pub fn read_emit_metric_args(body: &[u8]) -> R<EmitMetricArgsView<'_>> {
    let mut v = EmitMetricArgsView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.name = c.string(wt)?,
            2 => v.value = c.sint64(wt)?,
            3 => v.kind = c.uint32(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// Reads a `HELLO` body.
pub fn read_hello(body: &[u8]) -> R<HelloView<'_>> {
    let mut v = HelloView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.sdk_version = c.string(wt)?,
            2 => v.rpc_min = c.uint32(wt)?,
            3 => v.rpc_max = c.uint32(wt)?,
            4 => v.release_digest = c.bytes(wt)?,
            5 => v.entry = c.string(wt)?,
            6 => v.features = c.uint64(wt)?,
            7 => v.features_required = c.uint64(wt)?,
            8 => v.spawn_nonce = c.bytes(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// Reads an `INVOKE_RESULT` body.
pub fn read_invoke_result(body: &[u8]) -> R<InvokeResultView<'_>> {
    let mut v = InvokeResultView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => {
                let hr = v.outcome.get_or_insert_with(HookResultView::default);
                c.message(wt, RECURSION_LIMIT, |c, tag, wt, ctx| {
                    hook_result_field(hr, c, tag, wt, ctx)
                })?;
            }
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// Reads a `PING` or `PONG` body.
pub fn read_ping(body: &[u8]) -> R<PingView> {
    let mut v = PingView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.nonce = c.uint64(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// Reads a `SESSION_ERROR` body.
pub fn read_session_error(body: &[u8]) -> R<SessionErrorView<'_>> {
    let mut v = SessionErrorView::default();
    let mut ext = Extensions::default();
    let mut c = Cur::new(body);
    while !c.done() {
        let (tag, wt) = c.key()?;
        match tag {
            1 => v.status = c.string(wt)?,
            2 => v.detail = c.string(wt)?,
            EXTENSIONS => ext.entry(&mut c, RECURSION_LIMIT)?,
            _ => c.skip(wt, tag, RECURSION_LIMIT)?,
        }
    }
    v.unknown_critical = ext.any_critical();
    Ok(v)
}

/// One `HookResult` field: the oneof `result` (tags 1, 3, 5 and 15).
fn hook_result_field<'a>(
    hr: &mut HookResultView<'a>,
    c: &mut Cur<'a>,
    tag: u32,
    wt: u8,
    ctx: u32,
) -> R<()> {
    match tag {
        1 => {
            // a second Decision merges into the first; any other value is replaced once this one reads
            let mut d = match hr.result {
                Some(ResultView::Decision(d)) => d,
                _ => DecisionView::default(),
            };
            c.message(wt, ctx, |c, tag, wt, ctx| match tag {
                1 => {
                    d.kind = c.int32(wt)?;
                    Ok(())
                }
                2 => {
                    d.reason = c.string(wt)?;
                    Ok(())
                }
                3 => {
                    d.code = c.string(wt)?;
                    Ok(())
                }
                _ => c.skip(wt, tag, ctx),
            })?;
            hr.result = Some(ResultView::Decision(d));
        }
        3 => {
            // prost: a second PrePublish merges into the first (its repeated entries append); any other value is
            // replaced once this one reads
            let mut p = match hr.result {
                Some(ResultView::PrePublish(p)) => p,
                _ => PrePublishView::default(),
            };
            c.message(wt, ctx, |c, tag, wt, ctx| match tag {
                1 => {
                    // prost: a string field occurring twice in one entry keeps the last value
                    let (mut name, mut value) = ("", "");
                    c.message(wt, ctx, |c, tag, wt, ctx| match tag {
                        1 => {
                            name = c.string(wt)?;
                            Ok(())
                        }
                        2 => {
                            value = c.string(wt)?;
                            Ok(())
                        }
                        _ => c.skip(wt, tag, ctx),
                    })?;
                    if let Some(slot) = p.kept.get_mut(p.entries) {
                        *slot = (name, value);
                    }
                    p.entries += 1;
                    Ok(())
                }
                _ => c.skip(wt, tag, ctx),
            })?;
            hr.result = Some(ResultView::PrePublish(p));
        }
        5 => {
            c.message(wt, ctx, |c, tag, wt, ctx| c.skip(wt, tag, ctx))?;
            hr.result = Some(ResultView::Ack);
        }
        15 => {
            let mut e = match hr.result {
                Some(ResultView::Error(e)) => e,
                _ => WorkerErrorView::default(),
            };
            c.message(wt, ctx, |c, tag, wt, ctx| match tag {
                1 => {
                    e.code = c.string(wt)?;
                    Ok(())
                }
                2 => {
                    e.detail = c.string(wt)?;
                    Ok(())
                }
                _ => c.skip(wt, tag, ctx),
            })?;
            hr.result = Some(ResultView::Error(e));
        }
        _ => c.skip(wt, tag, ctx)?,
    }
    Ok(())
}

/// The `extensions` entries seen so far: their count on the wire and, per distinct key, the last entry's critical flag.
#[derive(Default)]
struct Extensions<'a> {
    seen: usize,
    keys: [&'a [u8]; MAX_WORKER_EXTENSIONS],
    critical: [bool; MAX_WORKER_EXTENSIONS],
    distinct: usize,
}

impl<'a> Extensions<'a> {
    /// One map entry (prost `btree_map::merge_with_default`: no wire-type check, the length read directly).
    fn entry(&mut self, c: &mut Cur<'a>, ctx: u32) -> R<()> {
        // SEAM-16 INV-EXT-76: the cap is enforced before the entry is read, so a flood is refused at its 17th entry
        self.seen += 1;
        if self.seen > MAX_WORKER_EXTENSIONS {
            return Err(ReadError::TooManyExtensions);
        }
        // prost reads the entry's length first and checks the recursion limit after; this reader checks the limit
        // first. Both refuse the same bodies (an error either way), and the difference is unreachable here: an entry
        // sits at the top level, where ctx is 100 (nv-stx4's review of #444)
        if ctx == 0 {
            return Err(ReadError::Malformed);
        }
        let mut key: &'a [u8] = b"";
        let mut critical = false;
        let mut e = Cur::new(c.len_delimited()?);
        while !e.done() {
            let (tag, wt) = e.key()?;
            match tag {
                1 => key = e.string(wt)?.as_bytes(),
                2 => {
                    // the value is an `Extension` message, merged: its own last `critical` wins
                    e.message(wt, ctx - 1, |v, tag, wt, ctx| match tag {
                        1 => {
                            critical = v.bool(wt)?;
                            Ok(())
                        }
                        2 => v.bytes(wt).map(|_| ()),
                        _ => v.skip(wt, tag, ctx),
                    })?;
                }
                _ => e.skip(wt, tag, ctx - 1)?,
            }
        }
        // the last entry for a key wins, its value as decoded in this entry
        let known = self.keys.iter().take(self.distinct).position(|k| *k == key);
        let slot = match known {
            Some(i) => i,
            None => {
                let i = self.distinct;
                self.distinct += 1;
                i
            }
        };
        let (Some(k), Some(f)) = (self.keys.get_mut(slot), self.critical.get_mut(slot)) else {
            return Err(ReadError::TooManyExtensions);
        };
        *k = key;
        *f = critical;
        Ok(())
    }

    fn any_critical(&self) -> bool {
        self.critical.iter().take(self.distinct).any(|c| *c)
    }
}

/// A read position in a borrowed buffer.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Cur<'a> {
        Cur { b, p: 0 }
    }

    fn done(&self) -> bool {
        self.p >= self.b.len()
    }

    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.p)
    }

    fn byte(&mut self) -> R<u8> {
        let x = *self.b.get(self.p).ok_or(ReadError::Malformed)?;
        self.p += 1;
        Ok(x)
    }

    /// prost `decode_varint`.
    fn varint(&mut self) -> R<u64> {
        let mut v = 0u64;
        for i in 0..10u32 {
            let b = self.byte()?;
            v |= u64::from(b & 0x7F) << (7 * i);
            if b < 0x80 {
                // the 10th byte may carry only the top bit of a u64
                return if i == 9 && b >= 0x02 {
                    Err(ReadError::Malformed)
                } else {
                    Ok(v)
                };
            }
        }
        Err(ReadError::Malformed)
    }

    /// prost `decode_key`: (field number, wire type).
    fn key(&mut self) -> R<(u32, u8)> {
        let k = u32::try_from(self.varint()?).map_err(|_| ReadError::Malformed)?;
        let wt = (k & 0x07) as u8;
        if wt > I32 {
            return Err(ReadError::Malformed);
        }
        let tag = k >> 3;
        if tag == 0 {
            return Err(ReadError::Malformed);
        }
        Ok((tag, wt))
    }

    fn advance(&mut self, n: usize) -> R<&'a [u8]> {
        if n > self.remaining() {
            return Err(ReadError::Malformed);
        }
        let s = self.b.get(self.p..self.p + n).ok_or(ReadError::Malformed)?;
        self.p += n;
        Ok(s)
    }

    /// A length-delimited payload: its length varint, then that many bytes.
    fn len_delimited(&mut self) -> R<&'a [u8]> {
        let n = usize::try_from(self.varint()?).map_err(|_| ReadError::Malformed)?;
        self.advance(n)
    }

    fn uint64(&mut self, wt: u8) -> R<u64> {
        if wt != VARINT {
            return Err(ReadError::Malformed);
        }
        self.varint()
    }

    /// prost's `sint64`: a varint, zigzag-decoded (`(n >> 1) ^ -(n & 1)`).
    #[allow(clippy::cast_possible_wrap)] // zigzag maps every u64 onto one i64; the casts are its definition
    fn sint64(&mut self, wt: u8) -> R<i64> {
        self.uint64(wt)
            .map(|n| ((n >> 1) as i64) ^ -((n & 1) as i64))
    }

    #[allow(clippy::cast_possible_truncation)] // prost's `uint32` keeps the varint's low 32 bits
    fn uint32(&mut self, wt: u8) -> R<u32> {
        self.uint64(wt).map(|v| v as u32)
    }

    #[allow(clippy::cast_possible_truncation)] // prost's `int32` and enums keep the varint's low 32 bits
    fn int32(&mut self, wt: u8) -> R<i32> {
        self.uint64(wt).map(|v| v as i32)
    }

    fn bool(&mut self, wt: u8) -> R<bool> {
        self.uint64(wt).map(|v| v != 0)
    }

    fn bytes(&mut self, wt: u8) -> R<&'a [u8]> {
        if wt != LEN {
            return Err(ReadError::Malformed);
        }
        self.len_delimited()
    }

    fn string(&mut self, wt: u8) -> R<&'a str> {
        str::from_utf8(self.bytes(wt)?).map_err(|_| ReadError::Malformed)
    }

    /// prost `message::merge`: a nested message whose fields are read by `f` at recursion depth `ctx - 1`.
    fn message(
        &mut self,
        wt: u8,
        ctx: u32,
        mut f: impl FnMut(&mut Cur<'a>, u32, u8, u32) -> R<()>,
    ) -> R<()> {
        if wt != LEN || ctx == 0 {
            return Err(ReadError::Malformed);
        }
        let mut m = Cur::new(self.len_delimited()?);
        while !m.done() {
            let (tag, wt) = m.key()?;
            f(&mut m, tag, wt, ctx - 1)?;
        }
        Ok(())
    }

    /// prost `skip_field`.
    fn skip(&mut self, wt: u8, tag: u32, ctx: u32) -> R<()> {
        if ctx == 0 {
            return Err(ReadError::Malformed);
        }
        match wt {
            VARINT => self.varint().map(|_| ()),
            I64 => self.advance(8).map(|_| ()),
            I32 => self.advance(4).map(|_| ()),
            LEN => self.len_delimited().map(|_| ()),
            START_GROUP => loop {
                let (inner, iwt) = self.key()?;
                if iwt == END_GROUP {
                    return if inner == tag {
                        Ok(())
                    } else {
                        Err(ReadError::Malformed)
                    };
                }
                self.skip(iwt, inner, ctx - 1)?;
            },
            _ => Err(ReadError::Malformed), // END_GROUP without a START_GROUP
        }
    }
}
