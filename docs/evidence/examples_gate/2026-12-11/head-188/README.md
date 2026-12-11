# Examples compile gate — 2026-12-11 (188 specs)

Base revision: `89d932526`, Zig 0.16.0, macOS aarch64.

```sh
zig build examples -j4 --summary failures
```

Result: **rc=0, 0 compilation errors**, 1729.32 seconds real (28 minutes 49
seconds inside the guard), guard peak 11,613 MiB.

The step covers all 188 specs in `build/examples.zig` (136 `run-*` examples
and 52 `bench-*` benchmarks). The build graph gained one spec, so this gate
recompiled the full example set instead of reusing the 187-spec cache.

Additions since the 187-spec gate:

- `run-webtransport-h2-listener` — serves two sequential TLS/h2 connections
  through `h2.EndpointListener`, which owns the listener and a bounded
  per-connection `EndpointServer` table; each Session echoes one DATAGRAM and
  closes independently.

`zig build verify-examples-index` reports 188 specs across 12 README sections
at this revision, and `zig build run-webtransport-h2-listener` prints
`WebTransport H2 listener ok: connections=2 datagrams=2 protocol=echo`.

Cross-platform check: the listener example was rerun on the Linux x86_64 host
at `e8f0991c4` (Zig 0.16.0, remote Ubuntu). It printed the same line and
returned rc=0.
