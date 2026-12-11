# Focused protocol roots — 2026-12-11

Base revision: `c8bbaedbe`, Zig 0.16.0, macOS aarch64.

Recent changes touched only the WebSocket and WebTransport interface surfaces
(`headers()` on every attempt layer, the H3 endpoint rejection inspection, and
example-only edits), so this gate reran the two affected protocol roots instead
of all six. HTTP/1.1, HTTP/2, HTTP/3 and QUIC sources were unchanged since the
2026-12-10 HEAD acceptance.

```sh
zig build test-websocket -j4 --summary failures
zig build test-webtransport -j4 --summary failures
```

Both build steps returned rc=0. Guard peaks were 4,344 MiB (WebSocket) and
4,488 MiB (WebTransport), well under the 25,600 MiB limit.

Because the `test-webtransport` build step printed a `failed command:` line
while still returning rc=0, the cached test binaries were also executed
directly to obtain authoritative counts:

| Root | Direct result |
| --- | --- |
| `test-websocket` | 575 passed; 1 skipped; 0 failed |
| `test-webtransport` | 805 passed; 2 skipped; 0 failed |

The direct runs confirm the `failed command:` line was build-runner noise, not
a test failure. The WebSocket and WebTransport roots pass at this revision.

## Follow-up: HTTP/2 tunnel CLOSE auto-ack regression

The tunnel-session CLOSE contract documented in
`docs/webtransport_http2_capsules.md` (peer CLOSE is auto-acknowledged with code
0 and an empty reason, and the session then becomes terminal) previously had
example-level coverage only. It is now locked by a runtime regression test:

`WebTransport HTTP2 tunnel CLOSE auto-acknowledges with an empty reason`
(`src/webtransport/h2/runtime_tests.zig`), exercising the regular tunnel
acceptance path (`readRequestWithTimeout` + `acceptWithTimeout`).

```sh
zig build test-webtransport -Dtest-filter="tunnel CLOSE auto-acknowledges" -j1
zig build test-webtransport -j4 --summary failures
```

Both returned rc=0; the direct test binary reported
`806 passed; 2 skipped; 0 failed` (one more than the table above).
