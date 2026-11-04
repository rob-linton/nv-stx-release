<!--
x-nv-stx-seam: SEAM-09
x-nv-stx-seam-version: 0.12
-->
# PayloadChannelBind v1

Normative byte layout of `PayloadChannelBind`, the first frame on a SEAM-09 local IPC payload channel (§3.13, SEAM-12
listener 0x0022 `storage.payload.local`) and on a compatibility-relay connection (§3.15, listener 0x0023, ALPN
`nvxfer/1`). It is a TR byte format, not an nvrpc/1 message. Golden fixtures:
`fixtures/payload-channel-bind.v1/cases.tsv`, written by the independent reference
`tools/fixture-ref/payload_channel_bind.py` from this table, never from the Rust codec
(`crates/nv-stx-transport/src/local_ipc/bind.rs`, CT-TR-58).

64 bytes, fixed length. Integers are little-endian, as in the window header. `namespace` and `token` are opaque byte
strings, copied verbatim.

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `NVCB` (0x4E 0x56 0x43 0x42) |
| 4 | 2 | `bind_version` | `1` |
| 6 | 2 | `frame_len` | `64` |
| 8 | 4 | `header_versions` | the window-header versions the dialler speaks, in both directions: bit *n* means version *n* + 1. Bit 0 (version 1) is required; bits for versions the receiver does not speak are ignored |
| 12 | 4 | `reserved` | zero |
| 16 | 16 | `namespace` | SEAM-02 `NamespaceId`, its 16 raw ID bytes; never all-zero |
| 32 | 32 | `token` | `PayloadChannelToken.token` that the listening nv-stx-storage issued in SEAM-08 `Accepted.payload_bind` for this (session, namespace); never all-zero |

The receiver reads exactly 64 bytes before anything else on the connection and refuses the frame for the first failing
check, in this order:

1. fewer than 64 bytes (`Short`) or more (`Trailing`): the decoder is given exactly the frame;
2. `magic` is not `NVCB` (`BadMagic`; the probe-local `NVPB` frame of `examples/ipc-probe.rs` is refused too);
3. `bind_version` is not 1 (`UnknownVersion`; the negative fixture with an unknown version, SEAM-01 §3.18);
4. `frame_len` is not 64 (`BadFrameLen`);
5. `reserved` is not zero (`ReservedNonZero`; rejected, never ignored, INV-TR-29);
6. bit 0 of `header_versions` is clear, including `0` (`NoCommonHeaderVersion`);
7. `namespace` is all-zero (`ZeroNamespace`; INV-TR-28);
8. `token` is all-zero (`ZeroToken`).

Then the acceptor's channel ledger (`local_ipc::channels::ChannelSet::bind`, §3.13 "Channel set") checks that the token
was issued for this (session, namespace), is unexpired and unused (single use, 10 s TTL; spent whatever the outcome),
that the namespace is the set's, that the connection's peer is the control session's peer (`SO_PEERCRED` on 0x0022, the
TLS peer identity on 0x0023; OD-TR-05), and that fewer than `payload_channels_max` channels are open.

**No reply.** v1 has no bind acknowledgement. A refused connection is closed before the acceptor writes any byte to
it; the dialler sees end-of-file or a write error, and every stream it started on that channel fails and never moves to
another channel (§3.13). Window-header v1 is the only header version, so the set in `header_versions` is decided; a later
header version needs a negotiated SEAM-08 feature bit, or a bind v2 with a reply.

**Deadline.** The acceptor closes a connection whose 64 bytes have not arrived within 10 s (the token TTL), and bounds the
number of connections awaiting a bind; both refusals are counted.

The frame carries no CRC: the connection is local or TLS-protected, and every field is checked exactly. The token is a
bearer secret: it is never logged, traced or shown by `Debug` (SEAM-18 never-emit).
