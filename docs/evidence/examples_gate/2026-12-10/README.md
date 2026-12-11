# Examples compile gate — 2026-12-10

Base revision: `556c7ec06`, Zig 0.16.0, macOS aarch64.

```sh
zig build examples -j1 --summary failures
```

Result: **rc=0, 0 compilation errors** (12 minutes on the shared host).

The gate caught stale per-path field references in the QUIC white-box helper
and benchmark examples after the RFC 10069 per-path refactor:

- `src/quic/one_rtt.zig` (`testing.prepareLossDeadlineBenchmark`):
  `rtt_stats`/`sent` moved under `path0.rtt_stats`/`path0.space.sent`.
- `examples/benchmarks/bench_webtransport_stream_batch.zig`,
  `bench_quic_one_rtt_send.zig`, `bench_quic_datagram.zig`:
  `connection.congestion` moved under `connection.path0.congestion`.

The fixes are in `556c7ec06`; the rerun above is the passing evidence. This is
a compile gate, not a runtime or performance measurement.

## Re-run at `661b6fc8f`

The gate was rerun after the examples and API-documentation pass, including
the new HTTP/2 push, HTTP/3 push, QUIC 0-RTT, QUIC multipath failover,
WebTransport close and WebSocket H3 examples. Result: **rc=0, 0 compilation
errors** (about 29.5 minutes on the shared host; the module doc-comment
changes invalidated the example build cache).

## Re-run at `5483a2dbf`

The gate was rerun after the examples and documentation pass that added the
HTTP/1.1 Upgrade/CONNECT/pipeline/respondAndClose/forward-proxy examples, the
HTTP/2 streaming/duplex/serve/serveUntil/serveConcurrent/concurrent examples,
the HTTP/3 0-RTT/GOAWAY/client-GOAWAY/priority/push-cancel/endpoint
handler+stream examples, QUIC key-update and batched `sendMany` examples,
WebSocket H1/H2/H3 permessage-deflate examples, WebTransport endpoint-layer
examples, and the protocol-grouped example spec index. Result: **rc=0, 0
compilation errors** (25 minutes 17 seconds on the shared host, peak 6.35 GiB).
The examples README learning path was reorganized afterwards without touching
code.
