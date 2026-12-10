# Six-root acceptance at `8d3d098d` (2026-12-10)

macOS aarch64, Zig 0.16.0, Debug test binaries (the default `zig build
test-<protocol>` shape). This recheck follows the adopted HTTP/3 response
slices, recovery-queue ACK retirement, buffered response growth and the
download timing fix, so the functional roots are current at the performance
head.

| Root | Command | Result |
| --- | --- | --- |
| HTTP/1.1 | `zig build test-http1 -j1 --summary all` | 511/511 |
| HTTP/2 | `zig build test-http2 -j1 --summary all` | 1014/1014 |
| HTTP/3 | `zig build test-http3 -j1 --summary all` | 1013/1017 (4 skipped) |
| QUIC | `zig build test-quic -j1 --summary all` | 1206/1232 (26 skipped) |
| WebSocket | `zig build test-websocket -j1 --summary all` | 574/575 (1 skipped) |
| WebTransport | `zig build test-webtransport -j1 --summary all` | 804/806 (2 skipped) |

Every root exited 0. The skips are the documented platform gates: the Linux
distinct-loopback-alias tests and AF_PACKET capture tests do not run on
macOS, and the remaining skips match the 2026-12-10 recheck at `5e4989da`.

The independent-peer gates (HTTP/3 quic-go v1/v2, Quinn, wtransport,
Hyper H1/H2, h2spec, WebSocket Hyper H2/H3) were last rerun at `a00bcad7`
and are not re-run here; the recent changes touch the QUIC recovery queue,
the HTTP/3 buffered response reader and the benchmark harness, all covered
by the roots above plus the `interop-http3-quic-go` and
`interop-webtransport-wtransport` gates that ran with the corresponding
binary builds.

Logs: [macos-http1.log](macos-http1.log), [macos-http2.log](macos-http2.log),
[macos-http3.log](macos-http3.log), [macos-quic.log](macos-quic.log),
[macos-websocket.log](macos-websocket.log),
[macos-webtransport.log](macos-webtransport.log).
