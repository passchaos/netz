# Examples compile gate — 2026-12-11 (187 specs)

Base revision: `e7e91bdf0`, Zig 0.16.0, macOS aarch64.

```sh
zig build examples -j4 --summary failures
```

Result: **rc=0, 0 compilation errors**, 1612.19 seconds real (26 minutes 52
seconds inside the guard), guard peak 10,775 MiB.

The step covers all 187 specs in `build/examples.zig` (135 `run-*` examples
and 52 `bench-*` benchmarks). The build graph gained one spec, so this gate
recompiled the full example set instead of reusing the 186-spec cache.

Additions since the 186-spec gate:

- `run-webtransport-h2-duplex-close` — two duplex Sessions on one TLS/h2
  connection exchange CLOSE metadata in both directions through
  `readDuplexRequestWithDeadline` + `acceptDuplexWithTimeout`; the peer that
  receives CLOSE reads its code/reason and FINs its own send direction, and
  the closing peer observes the FIN-derived code 0 with an empty reason.

`zig build verify-examples-index` reports 187 specs across 12 README sections
at this revision, and `zig build run-webtransport-h2-duplex-close` prints
`WebTransport H2 duplex close: client 7 "client done", server 9 "server done"`.
