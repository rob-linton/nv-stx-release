# nvpv/1 golden fixtures (SEAM-16 0.17 §3.19.5)

Produced by `tools/fixture-ref/nvpv_ref.py`, an independent hand-written protobuf encoder that shares no code with
prost. `nvpv_ref.py --check` re-derives every file, and the Rust test
`nv-stx-extension-api` `provider_channel::fixtures` requires prost to encode the same messages to the same bytes, and
the header codec to accept or refuse each header as named.

| File | Content |
|---|---|
| `messages.v1/hello.hex` | `Hello`: digest 07×32, families `nv-stx.other.v1` 1.0 and `nv-stx.test.echo.v1` 1.2, identity `svc:test-echo`, ABI 1..=1 |
| `messages.v1/hello-ack.hex` | `HelloAck`: accepted [1], max_body 262144, credit_window 4, ABI 1 |
| `messages.v1/dispatch.hex` | `Dispatch`: family 1, method 1, request 1, deadline 5000 ms, zero correlation and trace, body "challenge" |
| `messages.v1/dispatch-result.hex` | `DispatchResult`: success, body "challenge" |
| `messages.v1/config-apply.hex` | `ConfigApply` (S4.22 S2b-2): family 0, generation 3, body "sinks" |
| `messages.v1/request.hex` | the `Dispatch` header as a `REQUEST` (S4.22 S2b-2): family 0, method 1, request 1, deadline 5000 ms, correlation 00…01, zero trace, body "status" |
| `frame-header.v1/config-apply-stream-0.hex` | accepted: `CONFIG_APPLY` on stream 0 carrying `messages.v1/config-apply.hex` (9 bytes) |
| `frame-header.v1/request-stream-2.hex` | accepted: `REQUEST` on the provider-opened stream 2 carrying `messages.v1/request.hex` (69 bytes) |
| `frame-header.v1/dispatch-stream-1.hex` | accepted: `DISPATCH` on stream 1 carrying `messages.v1/dispatch.hex` (74 bytes) |
| `frame-header.v1/bad-magic-nvwk.hex` | refused `BadMagic`: an `nvwk/1` magic on the provider channel |
| `frame-header.v1/hello-over-64k.hex` | refused `BodyTooLarge` against `HELLO_MAX` (65 537 bytes declared) |
| `frame-header.v1/undefined-flag.hex` | refused `UndefinedFlags` (flag 0x0004) |
