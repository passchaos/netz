# Core protocol focused acceptance — 2026-12-10 HEAD (Linux)

Base revision: `3d1f4f39`, Zig 0.16.0, Linux x86_64 (shared validation host).
The six focused protocol roots were rebuilt and run from the current tree:

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/1.1 | 512 passed, 0 skipped, 0 failed | `zig build test-http1 -j2 -Dtest-progress=true --summary failures` |
| HTTP/2 | 1023 passed, 0 skipped, 0 failed | `zig build test-http2 -j2 -Dtest-progress=true --summary failures` |
| HTTP/3 | 1017 passed, 0 skipped, 0 failed | `zig build test-http3 -j2 -Dtest-progress=true --summary failures` |
| QUIC | 1230 passed, 2 skipped, 0 failed | `zig build test-quic -j2 -Dtest-progress=true --summary failures` |
| WebSocket | 575 passed, 0 skipped, 0 failed | `zig build test-websocket -j2 -Dtest-progress=true --summary failures` |
| WebTransport | 806 passed, 0 skipped, 0 failed | `zig build test-webtransport -j2 -Dtest-progress=true --summary failures` |

Logs: [http1.log](http1.log), [http2.log](http2.log),
[http3.log](http3.log), [quic.log](quic.log),
[websocket.log](websocket.log), [webtransport.log](webtransport.log).
The driver records the per-root exit status in [driver.log](driver.log).

This run re-verifies the current HEAD after the RFC 10069 path-CID fix
(`85fa959b`), the per-path receive routing, the HTTP/1 head/body coalescing
and prefetch defaults, and the HTTP/2 HPACK work. It complements the macOS
aarch64 acceptance in
[`2026-12-08`](../2026-12-08/README.md); the two skipped QUIC tests are
platform/capability-gated. The earlier 2026-12-08 run remains the macOS
reference, and the external-peer, browser, cross-platform and benchmark gates
indexed in the per-protocol parity documents are unchanged.
