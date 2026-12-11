# Examples compile gate — 2026-12-11

A later gate at `e9cb21355` covering 181 specs is recorded in
[head-181/README.md](head-181/README.md); a warm-cache gate at `349c2d2e9`
covering 186 specs is recorded in [head-186/README.md](head-186/README.md).

Base revision: `d4e5c80f4` (the worktree at gate start; the two later
documentation-only commits do not affect compiled sources), Zig 0.16.0,
macOS aarch64.

```sh
zig build examples -j4 --summary failures
```

Result: **rc=0, 0 compilation errors**, 20 minutes 33 seconds, peak 12.5 GiB.

The gate compiled all 164 specs in `build/examples.zig` (112 `run-*`
examples and 52 `bench-*` benchmarks) through the shared `examples` step.
This is a compile gate, not a runtime or performance measurement; every
runnable example is also exercised by its own `run-*` step, and
`zig build verify-examples-index` checks the spec/README index statically.

Coverage at this revision:

- HTTP/1.1: upgrade/continue/pipeline/CONNECT tunnel/forward proxy/
  CONNECT-UDP/CONNECT-IP.
- HTTP/2: h2c prior knowledge and Upgrade, push, GOAWAY, priorities,
  duplex/streaming, serve loops, traditional CONNECT tunnel,
  CONNECT-UDP/CONNECT-IP (including denial and reuse).
- HTTP/3: handshake, push/CANCEL_PUSH, priorities, GOAWAY/client GOAWAY,
  duplex, multipath, 0-RTT accept/TLS reject/425 replay, CONNECT-UDP and
  CONNECT-IP (including shared-endpoint dispatcher and denial), mTLS.
- QUIC: preconfigured keys, real handshake, DATAGRAMs, close, 0-RTT,
  key update, batched sends, multipath aggregation/failover, Retry,
  Version Negotiation.
- WebSocket: H1/H2 h2c/H2 TLS/H3 echo, compression on H1/H2/H3,
  authentication, stream adapter, manual/automatic close and H3 drain.
- WebTransport: H3 handshake streams/DATAGRAMs/endpoints, application
  protocol, key update, H2 capsules/endpoints/reconnecting/key update,
  and H2/H3 CONNECT rejection.
