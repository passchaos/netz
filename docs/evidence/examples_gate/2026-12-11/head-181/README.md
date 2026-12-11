# Examples compile gate — 2026-12-11 (181 specs)

Base revision: `a91286835` (the worktree at gate start), Zig 0.16.0,
macOS aarch64.

```sh
zig build examples -j4 --summary failures
```

Result: **rc=0, 0 compilation errors**, 21 minutes 54 seconds
(1314.18 s real), guard peak 11,918 MiB, process maximum RSS 3.63 GiB.

The gate compiled all 181 specs in `build/examples.zig` (129 `run-*`
examples and 52 `bench-*` benchmarks) through the shared `examples` step.
This is a compile gate, not a runtime or performance measurement; every
runnable example is also exercised by its own `run-*` step, and
`zig build verify-examples-index` checks the spec/README index statically
(181 specs across 12 README sections at this revision).

Coverage at this revision:

- HTTP/1.1: upgrade/continue/pipeline/CONNECT tunnel/forward proxy/
  CONNECT-UDP/CONNECT-IP (including denial and reconnect), streaming,
  duplex and upload readers.
- HTTP/2: h2c prior knowledge and Upgrade, push, GOAWAY, priorities,
  duplex/streaming, serve loops, traditional CONNECT tunnel,
  CONNECT-UDP/CONNECT-IP (including denial and reuse), mTLS.
- HTTP/3: handshake, push/CANCEL_PUSH, priorities, GOAWAY/client GOAWAY,
  duplex, multipath, 0-RTT accept/TLS reject/425 replay, CONNECT-UDP and
  CONNECT-IP (including shared-endpoint dispatcher and denial), mTLS.
- HTTP recipes: forms/JSON/auth/cookies, content coding, RFC 9530
  Content-Digest over HTTP/1.1 + h2c + HTTP/3, SOCKS5 with proxy-side DNS,
  downloads, multipart, custom CA, mutual TLS, resolver, proxy, redirects,
  timeouts, Unix sockets and server loops.
- QUIC: preconfigured keys, real handshake, DATAGRAMs, close, 0-RTT
  accept/reject with 1-RTT replay, key update, batched sends, multipath
  aggregation/failover, Retry, Version Negotiation success and failure.
- WebSocket: H1/H2 h2c/H2 TLS/H3 echo, compression on H1/H2/H3,
  opening-handshake Bearer auth, Origin allowlist, WSS/H2-TLS/H3 mTLS,
  stream adapter, manual/automatic close and H3 drain, handshake rejection
  inspection on H1/H2/H3.
- WebTransport: H3 handshake streams/DATAGRAMs/endpoints, application
  protocol, key update, H3/H2 client-certificate mTLS, H2
  capsules/endpoints/reconnecting/key update, H2/H3 CONNECT rejection with
  connection reuse, and H3 endpoint-level rejection through
  `OpenResult.rejected`.
