# Examples compile gate — 2026-12-11 (188 specs)

Base revision: `f428bfb64`, Zig 0.16.0, macOS aarch64.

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
  per-connection `EndpointServer` table; the example uses one connection slot
  and reuses it for both clients, and each Session echoes one DATAGRAM and
  closes independently.

`zig build verify-examples-index` reports 188 specs across 12 README sections
at this revision, and `zig build run-webtransport-h2-listener` prints
`WebTransport H2 listener ok: connections=2 datagrams=2 protocol=echo`.

Cross-platform check: the listener example was rerun on the Linux x86_64 host
at `63a711431` (Zig 0.16.0, remote Ubuntu). It printed the same line and
returned rc=0. After the example switched to a one-slot listener, the Linux
rerun at `30e047a13` again printed
`WebTransport H2 listener ok: connections=2 datagrams=2 protocol=echo` with
rc=0.

The endpoint example was later updated to read the negotiated protocol through
the shared `applicationProtocol()` accessor. The scoped
`zig build run-webtransport-h2-endpoint` rerun returned rc=0 and printed
`WebTransport H2 endpoint ok: sessions=1 datagrams=1 protocol=echo`.

## Re-run at 885fdc0fb

After the shared `applicationProtocol()` accessor landed and the endpoint and
listener examples were updated, the same gate command was rerun at
`885fdc0fb`: **rc=0, 0 compilation errors**, 1606.40 seconds real (26 minutes
47 seconds inside the guard), guard peak 12,000 MiB. The step still covers
all 188 specs; the full example set was rebuilt.

The listener example's client side now reads the negotiated protocol through
`applicationProtocol()` as well. The scoped
`zig build run-webtransport-h2-listener` rerun returned rc=0 and printed
`WebTransport H2 listener ok: connections=2 datagrams=2 protocol=echo`.

The listener example now also starts a connection-wide key update through
`EndpointListener.initiateKeyUpdateWithTimeout` and checks
`localKeyUpdateCount` on each accepted handle. The scoped run remained rc=0;
the same variant also returned rc=0 on the Linux x86_64 host at `e44218913`.

The example now opens one bidirectional virtual stream per Session and echoes
it through the listener as well. The scoped run prints
`WebTransport H2 listener ok: connections=2 datagrams=2 streams=2 protocol=echo`
and returned rc=0; the Linux rerun at `cbd7b7ed1` printed the same line with
rc=0.
