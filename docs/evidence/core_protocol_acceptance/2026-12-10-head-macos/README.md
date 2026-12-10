# Core protocol focused acceptance — 2026-12-10 HEAD (macOS)

Base revision: `5137a977` (the docs-only commits after it do not change the
code tree), Zig 0.16.0, macOS aarch64. The six focused protocol roots were
rebuilt and run from the current tree:

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/1.1 | 512 passed, 0 skipped, 0 failed | `zig build test-http1 -j1 -Dtest-progress=true --summary failures` |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed | `zig build test-http2 -j1 -Dtest-progress=true --summary failures` |
| HTTP/3 | 1013 passed, 4 skipped, 0 failed | `zig build test-http3 -j1 -Dtest-progress=true --summary failures` |
| QUIC | 1206 passed, 26 skipped, 0 failed | `zig build test-quic -j1 -Dtest-progress=true --summary failures` |
| WebSocket | 574 passed, 1 skipped, 0 failed | `zig build test-websocket -j1 -Dtest-progress=true --summary failures` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport -j1 -Dtest-progress=true --summary failures` |

Logs: [http1.log](http1.log), [http2.log](http2.log),
[http3.log](http3.log), [quic.log](quic.log),
[websocket.log](websocket.log), [webtransport.log](webtransport.log).
The per-root exit status is in [driver.log](driver.log). Skipped tests are
platform/capability-gated (for example Linux-only loopback aliases and
unsupported GRO).

This run re-verifies the current HEAD after the RFC 10069 path-CID fix
(`4c0e726d`), the per-path receive routing, the HTTP/1 head/body coalescing
and prefetch defaults, and the HTTP/2 HPACK work. It complements the Linux
x86_64 acceptance in
[`2026-12-10-head-linux`](../2026-12-10-head-linux/README.md); both platforms
pass all six roots at the current HEAD.
