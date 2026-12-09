# Core protocol focused acceptance — 2026-12-10

Base revision: `5e4989da`, Zig 0.16.0, macOS aarch64. This recheck follows
the RFC 10069 multipath completeness work (path-0 abandonment, path-ID
ceilings, per-path anti-amplification, path-bound local endpoints, batch
timestamp fixes) and confirms the six focused protocol roots still pass.

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/1.1 | 511 passed, 0 skipped, 0 failed | `zig build test-http1 --summary all` |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed | `zig build test-http2 --summary all` |
| HTTP/3 | 1012 passed, 4 skipped, 0 failed | `zig build test-http3 --summary all` |
| QUIC | 1199 passed, 26 skipped, 0 failed | `zig build test-quic --summary all` |
| WebSocket | 574 passed, 1 skipped, 0 failed | `zig build test-websocket --summary all` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport --summary all` |

Logs: [http1.log](http1.log), [http2.log](http2.log), [http3.log](http3.log),
[quic.log](quic.log), [websocket.log](websocket.log),
[webtransport.log](webtransport.log). Skipped tests are platform- or
capability-gated (Linux-only `/proc`/AF_PACKET/GRO paths and unconfigured
127.0.0.0/8 aliases).

The RFC 10069 multipath gates and cross-platform aggregation evidence are
recorded in
[the multipath acceptance](../rfc10069_multipath/2026-12-10/README.md).
External RFC 10069 interop remains open: no public peer implementing the
published RFC was found; the available multipath forks use non-RFC frame
types. Full-library host-load flakes (gRPC LRS/weighted-target, HTTP/3 batch
receive, HTTP/2 deadline) are unchanged, pass in isolation, and are not part
of these focused roots.
