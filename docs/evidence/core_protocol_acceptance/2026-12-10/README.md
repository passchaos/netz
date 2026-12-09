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
| QUIC | 1201 passed, 26 skipped, 0 failed | `zig build test-quic --summary all` |
| WebSocket | 574 passed, 1 skipped, 0 failed | `zig build test-websocket --summary all` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport --summary all` |

Logs: [http1.log](http1.log), [http2.log](http2.log), [http3.log](http3.log),
[quic.log](quic.log), [websocket.log](websocket.log),
[webtransport.log](webtransport.log). Skipped tests are platform- or
capability-gated (Linux-only `/proc`/AF_PACKET/GRO paths and unconfigured
127.0.0.0/8 aliases).

## Linux x86_64 native recheck

The same revision also passes all six roots natively on the Linux host (kernel
6.8, 32 vCPU, Zig 0.16.0), where the QUIC send path uses UDP GSO and the
loopback-alias gates can run:

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/1.1 | 511 passed, 0 failed | `zig build test-http1 --summary all` |
| HTTP/2 | 1023 passed, 0 failed | `zig build test-http2 --summary all` |
| HTTP/3 | 1016 passed, 0 failed | `zig build test-http3 --summary all` |
| QUIC | 1225 passed, 2 skipped, 0 failed | `zig build test-quic --summary all` |
| WebSocket | 575 passed, 0 failed | `zig build test-websocket --summary all` |
| WebTransport | 806 passed, 0 failed | `zig build test-webtransport --summary all` |

Logs: [linux-http1.log](linux-http1.log), [linux-http2.log](linux-http2.log),
[linux-http3.log](linux-http3.log), [linux-quic.log](linux-quic.log),
[linux-websocket.log](linux-websocket.log),
[linux-webtransport.log](linux-webtransport.log).

The RFC 10069 multipath gates and cross-platform aggregation evidence are
recorded in
[the multipath acceptance](../rfc10069_multipath/2026-12-10/README.md).
External RFC 10069 interop remains open: no public peer implementing the
published RFC was found; the available multipath forks use non-RFC frame
types. Full-library host-load flakes (gRPC LRS/weighted-target, HTTP/3 batch
receive, HTTP/2 deadline) are unchanged, pass in isolation, and are not part
of these focused roots.
