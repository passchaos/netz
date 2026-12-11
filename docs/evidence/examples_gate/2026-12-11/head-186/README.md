# Examples compile gate — 2026-12-11 (186 specs)

Base revision: `349c2d2e9`, Zig 0.16.0, macOS aarch64.

```sh
zig build examples -j4 --summary failures
```

Result: **rc=0, 0 compilation errors**, 3 minutes 55 seconds
(235.06 s real; 2 minutes 57 seconds inside the guard), guard peak 227 MiB,
process maximum RSS 181 MB.

This gate ran with a warm cache: the 181-spec gate earlier the same day
populated the shared cache, so only the five examples and one modified example
added since that gate were rebuilt. The `examples` step still covered all 186
specs in `build/examples.zig` (134 `run-*` examples and 52 `bench-*`
benchmarks); the low peak reflects cache reuse, not a reduced gate.

Additions since the 181-spec gate:

- `run-http1-continue-rejected` — early final response to `Expect:
  100-continue`.
- `run-http2-push-cancel` — RST_STREAM(CANCEL) on a promised stream.
- `run-http2-push-disabled` — server skips PUSH_PROMISE when the client
  disables push.
- `run-http2-client-goaway` — client-initiated GOAWAY observed by the server.
- `run-http3-push-disabled` — server falls back when no MAX_PUSH_ID is
  granted.
- `run-webtransport-endpoint-serve` now rejects `/denied` inside the
  `serveUntil` callback before accepting the next session.

`zig build verify-examples-index` reports 186 specs across 12 README sections
at this revision.

## Re-run at 3d9cff9fa

After the HTTP/2 capsule close-flow change in
`examples/webtransport/h2_capsule_echo.zig`, the same command was rerun at
`3d9cff9fa` with a warm cache: **rc=0, 0 compilation errors**, 2 minutes 5
seconds inside the guard (125.16 s real), guard peak 226 MiB, process maximum
RSS 182 MB. The step still covers all 186 specs; only the changed example was
recompiled.
