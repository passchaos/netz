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
| QUIC | 1202 passed, 26 skipped, 0 failed | `zig build test-quic --summary all` |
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
| QUIC | 1226 passed, 2 skipped, 0 failed | `zig build test-quic --summary all` |
| WebSocket | 575 passed, 0 failed | `zig build test-websocket --summary all` |
| WebTransport | 806 passed, 0 failed | `zig build test-webtransport --summary all` |

Logs: [linux-http1.log](linux-http1.log), [linux-http2.log](linux-http2.log),
[linux-http3.log](linux-http3.log), [linux-quic.log](linux-quic.log),
[linux-websocket.log](linux-websocket.log),
[linux-webtransport.log](linux-webtransport.log).

## Full library suite at `29479aff`

`zig build test-lib --summary all` passes **7547/7599 (52 skipped, 0 failed)**
on the current tree after the RFC 10069 recovery-migration and path-stats
work. Log: [lib-test.log](lib-test.log).

## Full library suite at `5ee32dc3`

At the adopted sendmmsg pin (zio `4117b94`), `zig build test-lib --summary
all` runs **7549/7603 (52 skipped, 2 failed)**. Both failures are the known
gRPC LRS host-load flake (`automatic LRS peer provenance/sotw/source-a` and
`source-b`, `error=Timeout phase=reports`), which predates these changes and
also reproduced before the QUIC work. A filtered rerun of the same tests
passes **234/234**. Logs:
[lib-test-5ee32dc3.log](lib-test-5ee32dc3.log),
[lib-test-5ee32dc3-lrs-isolated.log](lib-test-5ee32dc3-lrs-isolated.log).

## External peers at `a00bcad7`

The independent-peer gates were rerun on the same tree (macOS aarch64):

| Gate | Result | Command |
| --- | --- | --- |
| HTTP/3 quic-go | both roles, QUIC v1/v2, bodies/trailers, cancellation, redirect, 103/102 | `GO_BIN=<go> zig build interop-http3-quic-go -j1` |
| QUIC Quinn | both roles, DATAGRAM, stream sibling, oversized rejection, fault reorder | `NETZ_QUINN_REGISTRY=1 zig build interop-quic-quinn -j1` |
| WebTransport wtransport | both role pairs, DATAGRAM, bidi/uni, reset/stop, oversized rejection, reuse, drain/close | `zig build interop-webtransport-wtransport -j1` |
| WebSocket Hyper H2 | direct and CONNECT-proxy TLS, fragmented text, ping/pong, bounded close, KeyUpdate | `zig build interop-websocket-hyper-h2 -j1` |
| HTTP/2 h2spec | 147/147 over h2c, TLS 1.3 and TLS 1.2 | `H2SPEC=<h2spec-2.6.0> zig build interop-http2-h2spec -j1 [-- --tls\|--tls12]` |
| HTTP/2 Hyper | both roles over TLS, trailers, KeyUpdate, keep-alive, concurrency, flow-blocked cancellation, GOAWAY drain | `zig build interop-http2-hyper-client -j1` |
| HTTP/2 push + 103 | both roles over h2c/TLS, promise-before-parent with shared dictionary, client push opt-out (RST_STREAM, parent 204), 103/102 informational in both directions | `zig build interop-http2-h2-push -j1` |
| HTTP/1 Hyper | both roles over TLS, bodies, trailers, Expect, Upgrade/CONNECT, KeyUpdate | `zig build interop-http1-hyper -j1` |
| Unified pool Hyper | h2 ALPN selection, seven-request shared batch, cancellation, late sibling, reuse | `zig build interop-http-unified-hyper -j1` |
| curl/nghttp2 (Linux) | both roles, curl HTTP/1.1+h2, libcurl trailers, nghttp h2, netz h2 against nghttpd, cleartext+TLS | `zig build interop-http-external-clients -j1` |

Logs: [external-http3-quic-go.log](external-http3-quic-go.log),
[external-quic-quinn.log](external-quic-quinn.log),
[external-webtransport-wtransport.log](external-webtransport-wtransport.log),
[external-websocket-hyper-h2.log](external-websocket-hyper-h2.log),
[external-http2-hyper.log](external-http2-hyper.log),
[external-http2-h2-push.log](external-http2-h2-push.log),
[external-http1-hyper.log](external-http1-hyper.log),
[external-http-unified-hyper.log](external-http-unified-hyper.log),
[external-h2spec-h2c.log](external-h2spec-h2c.log),
[external-h2spec-tls13.log](external-h2spec-tls13.log),
[external-h2spec-tls12.log](external-h2spec-tls12.log),
[external-http-clients-linux.log](external-http-clients-linux.log).

The HTTP/2 push/informational gate was added after this batch and passed at
`18973a15` in both roles: the netz client accepts h2 server push over h2c and
TLS with the promise arriving before the parent and a shared decoder
dictionary, the netz server honors a client push opt-out with RST_STREAM and a
204 parent response, and 103/102 informational responses flow in both
directions. The curl/nghttp2 gate ran on the Linux host with curl 8.5.0, nghttp 1.59.0
and nghttpd 1.59.0; both endpoint roles, HTTP/1.1 chunked and HTTP/2
multiplexed body/trailer traffic passed over cleartext and certificate-
verified TLS. The Quinn gate used its published-crate fallback because the
pinned checkout is not present on this host. h2spec 2.6.0 was built from its
v2.6.0 tag with the version ldflags the gate expects.

The three QUIC-family external gates were rerun on the Linux host at the
adopted sendmmsg pin (`4cd65f66`, zio `4117b94`): HTTP/3 quic-go passed in
both roles over QUIC v1/v2 with bodies/trailers, cancellation, redirect and
103/102 informational responses; WebTransport wtransport passed both role
pairs with DATAGRAM, bidi/uni, reset/stop, oversized rejection and reuse; and
Quinn passed with DATAGRAM, a stream sibling, boundary bytes and oversized
rejection. These runs exercise the Linux `sendmmsg` batch path against
independent implementations. The HTTP/3 quic-go gate also passed on macOS
aarch64 at the same pin (both roles, v1/v2, informational responses), so the
RFC 10069 handshake-validation changes hold on both native platforms.

The RFC 10069 multipath gates and cross-platform aggregation evidence are
recorded in
[the multipath acceptance](../rfc10069_multipath/2026-12-10/README.md).
External RFC 10069 interop remains open: no public peer implementing the
published RFC was found; the available multipath forks use non-RFC frame
types. Full-library host-load flakes (gRPC LRS/weighted-target, HTTP/3 batch
receive, HTTP/2 deadline) are unchanged, pass in isolation, and are not part
of these focused roots.
