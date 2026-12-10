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

The independent-peer gates that cover the changed code were re-run at this
revision: `interop-websocket-h3-quic-go` passed over QUIC v1 and v2 in both
roles (Extended CONNECT, origin, subprotocol, masked fragmented text,
permessage-deflate without context takeover, ping/pong, close 1000/done and
key updates on both peers), and `interop-quic-quinn` passed in both roles
against the published Quinn crate (QUIC v1, DATAGRAM, bidirectional streams,
small datagrams, oversized rejection, sibling streams and peer close). The
`interop-http3-quic-go` and `interop-webtransport-wtransport` gates also
passed with the corresponding binary builds. The Hyper, h2spec and curl
gates predate the QUIC-only changes and remain recorded at `a00bcad7`.

Logs: [macos-http1.log](macos-http1.log), [macos-http2.log](macos-http2.log),
[macos-http3.log](macos-http3.log), [macos-quic.log](macos-quic.log),
[macos-websocket.log](macos-websocket.log),
[macos-webtransport.log](macos-webtransport.log).
