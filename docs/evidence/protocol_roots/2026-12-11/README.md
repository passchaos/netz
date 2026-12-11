# Focused protocol roots — 2026-12-11

Base revision: `4bfae6315`, Zig 0.16.0, macOS aarch64.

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

## Follow-up: HTTP/2 CLOSE regression tests

The CLOSE contracts documented in `docs/webtransport_http2_capsules.md` (peer
CLOSE is acknowledged by a tunnel session with code 0 and an empty reason, and
a duplex session surfaces the peer code/reason before FINing its own send
direction) previously had example-level coverage only. Two runtime regression
tests in `src/webtransport/h2/runtime_tests.zig` now lock them:

- `WebTransport HTTP2 tunnel CLOSE auto-acknowledges with an empty reason`
  exercises the regular tunnel acceptance path (`readRequestWithTimeout` +
  `acceptWithTimeout`).
- `WebTransport HTTP2 duplex peer CLOSE carries code and reason in both
  directions` exercises the runtime duplex accept path
  (`readDuplexRequestWithDeadline` + `acceptDuplexWithTimeout`): the peer that
  receives CLOSE reads its code/reason and FINs its own send direction, while
  the closing peer observes a FIN-derived `.closed` with code 0 and an empty
  reason.

```sh
zig build test-webtransport -Dtest-filter="tunnel CLOSE auto-acknowledges" -j1
zig build test-webtransport -Dtest-filter="duplex peer CLOSE carries" -j1
zig build test-webtransport -j4 --summary failures
```

All returned rc=0; the direct test binary reported
`807 passed; 2 skipped; 0 failed` (two more than the table above).

Cross-platform check: the duplex filter was rerun on the Linux x86_64 host at
`06d415980` (Zig 0.16.0, remote Ubuntu):

```sh
~/Temp/zig-x86_64-linux-0.16.0/zig build test-webtransport \
  -Dtest-filter="duplex peer CLOSE carries" -j1
```

It returned rc=0, so the duplex CLOSE metadata contract also holds natively on
Linux.

The endpoint-server and endpoint-client admission regressions now also assert
the peer CLOSE reason (`1`/`a` and `2`/`b`) and the FIN-derived client
`.closed` metadata (code 0, empty reason) on both sessions. The full
WebTransport root still reports `807 passed; 2 skipped; 0 failed`.

The HTTP/2 endpoint `Accepted` types now share the runtime Session's
`applicationProtocol()` accessor. The endpoint-server regression negotiates
`echo` on both Sessions and asserts the accessor on the server `Accepted`
values and the client Sessions; the endpoint-client regression negotiates
`echo` on the reused attempt and asserts it on that `Accepted` value; the
endpoint-listener TLS regression negotiates `echo` and asserts it on both the
listener `Accepted` and the client Session. The full WebTransport root still
reports `807 passed; 2 skipped; 0 failed`.

The listener TLS regression now also drives
`EndpointListener.initiateKeyUpdateWithTimeout` and asserts the local/peer
key-update counters through the handle; the full WebTransport root still
reports `807 passed; 2 skipped; 0 failed`. The listener deadline matrix now
includes `initiateKeyUpdateWithDeadline`, so expired and foreign-clock budgets
are rejected before any key-update I/O. The same regression asserts that
unknown slots and stale generations report zero counters without touching I/O.
This listener regression also passes on the Linux x86_64 host at `18d5cfec4`
(filtered run, rc=0).
