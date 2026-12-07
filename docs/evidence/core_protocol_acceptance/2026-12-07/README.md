# Core protocol focused acceptance

Starting revision: `fff56c75` (focused suites), continuing at `50f78a1b`
(sink regression and fuzz replay), Zig 0.16.0, macOS aarch64, 2026-12-07.
These are the repository's focused protocol roots (`test-http1`, `test-http2`,
`test-http3`, `test-quic`, `test-websocket`, `test-webtransport`) run on the
host. They prove the in-repo feature and lifecycle suites for this revision;
they do not replace the external-peer, browser, cross-platform or benchmark
gates indexed in the per-protocol parity documents.

Skipped tests are platform- or capability-gated (for example Linux-only
`/proc` input, unsupported GRO, and unconfigured 127.0.0.0/8 aliases). Each
suite reports them separately from passes and failures.

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/3 | 1009 passed, 4 skipped, 0 failed | `zig build test-http3 -j1 -Dtest-progress=true --summary failures` |
| QUIC | 1160 passed, 25 skipped, 0 failed | `zig build test-quic -j1 -Dtest-progress=true --summary failures` |
| WebSocket | 574 passed, 1 skipped, 0 failed | `zig build test-websocket -j1 -Dtest-progress=true --summary failures` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport -j1 -Dtest-progress=true --summary failures` |
| HTTP/1.1 | 511 passed, 0 skipped, 0 failed | `zig build test-http1 -j1 -Dtest-progress=true --summary failures` |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed | `zig build test-http2 -j1 -Dtest-progress=true --summary failures` |
| HTTP/3 sink failure regression | 105/105 (includes both new cases) | `zig build test-http -j1 '-Dtest-filter=direct H3 sink failures' -Dtest-progress=true --summary failures` |
| Grouped fuzz replay | 8 groups passed; QUIC path family 10 passed, 3 platform skips, 0 failed | `zig build test-fuzz-replay -j1 -Dtest-progress=true --summary failures` |
| Public package surface | 28/28 | `zig build test-package -j1 --summary all` |

The sink regression is in
[`src/http/client_tests/h3_sink_failure.zig`](../../../../src/http/client_tests/h3_sink_failure.zig)
and its full log is [h3-sink-failure.log](h3-sink-failure.log). It fails
`begin`, `data` and `end` independently, then requires
`connection.isReusable()` after each abandoned handle and a final complete
request on the same QUIC connection. It runs on both Threaded and zio.

The grouped fuzz replay initially failed only in `test-fuzz-replay-quic`
because this host does not assign `127.0.0.2`/`127.0.0.3` (a Python bind also
returns `EADDRNOTAVAIL`). The focused QUIC suite already skips those cases on
`AddressUnavailable`; [the path fuzz root](../../../../test/quic_path_fuzz_test.zig)
now applies the same capability guard before its structured, fuzz and mutation
cases. The full log is [fuzz-replay.log](fuzz-replay.log). On Linux CI, where
127.0.0.0/8 is configured, those three cases run rather than skip.

## Open acceptance work

Passing these suites does not close the six-protocol objective. Still required:

- independent peers for QUIC recovery/Retry/path churn and WebTransport
  browser/draft behavior (this host has no Go toolchain for the checked-in
  quic-go fixture);
- repeatable native platform runs beyond macOS aarch64;
- functional review of public owning APIs not exercised by a focused suite;
- the performance phase, only after functional acceptance.
