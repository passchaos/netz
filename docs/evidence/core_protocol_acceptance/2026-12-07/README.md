# Core protocol focused acceptance

Base revision: `fff56c75`, Zig 0.16.0, macOS aarch64, 2026-12-07.
These are the repository's focused protocol roots (`test-http1`, `test-http2`,
`test-http3`, `test-quic`, `test-websocket`, `test-webtransport`) run on the
host. They prove the in-repo feature and lifecycle suites for this revision;
they do not replace the external-peer, browser, cross-platform or benchmark
gates indexed in the per-protocol parity documents.

Skipped tests are platform- or capability-gated (for example Linux-only
`/proc` input and unsupported GRO). Each suite reports them separately from
passes and failures.

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/3 | 1009 passed, 4 skipped, 0 failed | `zig build test-http3 -j1 -Dtest-progress=true --summary failures` |
| QUIC | 1160 passed, 25 skipped, 0 failed | `zig build test-quic -j1 -Dtest-progress=true --summary failures` |
| WebSocket | 574 passed, 1 skipped, 0 failed | `zig build test-websocket -j1 -Dtest-progress=true --summary failures` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport -j1 -Dtest-progress=true --summary failures` |
| HTTP/1.1 | 511 passed, 0 skipped, 0 failed | `zig build test-http1 -j1 -Dtest-progress=true --summary failures` |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed | `zig build test-http2 -j1 -Dtest-progress=true --summary failures` |
| HTTP/3 sink failure regression | 105/105 (includes both new cases) | `zig build test-http -j1 '-Dtest-filter=direct H3 sink failures' -Dtest-progress=true --summary failures` |

The sink regression is in
[`src/http/client_tests/h3_sink_failure.zig`](../../../../src/http/client_tests/h3_sink_failure.zig)
and its full log is [h3-sink-failure.log](h3-sink-failure.log). It fails
`begin`, `data` and `end` independently, then requires
`connection.isReusable()` after each abandoned handle and a final complete
request on the same QUIC connection. It runs on both Threaded and zio.

## Open acceptance work

Passing these suites does not close the six-protocol objective. Still required:

- independent peers for QUIC recovery/Retry/path churn and WebTransport
  browser/draft behavior (this host has no Go toolchain for the checked-in
  quic-go fixture);
- repeatable native platform runs beyond macOS aarch64;
- functional review of public owning APIs not exercised by a focused suite;
- the performance phase, only after functional acceptance.
