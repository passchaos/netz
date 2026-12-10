# Examples compile gate — 2026-12-10

Base revision: `ce336aa64`, Zig 0.16.0, macOS aarch64.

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

The fixes are in `ce336aa64`; the rerun above is the passing evidence. This is
a compile gate, not a runtime or performance measurement.

## Re-run at `e6dce1f48`

The gate was rerun after the examples and API-documentation pass, including
the new HTTP/2 push, HTTP/3 push, QUIC 0-RTT, QUIC multipath failover,
WebTransport close and WebSocket H3 examples. Result: **rc=0, 0 compilation
errors** (about 29.5 minutes on the shared host; the module doc-comment
changes invalidated the example build cache).
