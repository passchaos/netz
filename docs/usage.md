# netz usage guide

This guide is the practical entry point for applications built on `netz`. It
shows the recommended public APIs for HTTP, WebSocket, WebTransport and QUIC,
with the ownership, deadline and close contracts that matter in real use. The
per-protocol parity documents remain the feature authority; this page is the
"which API do I call" map.

Every snippet below mirrors a runnable example under `examples/`; run
`zig build examples` to compile-check all of them.

## Contents

- [1. Add the dependency](#1-add-the-dependency)
- [2. Initialize the runtime](#2-initialize-the-runtime)
- [3. Choose the entry point](#3-choose-the-entry-point)
- [4. HTTP client quick start](#4-http-client-quick-start)
- [5. HTTP server quick start](#5-http-server-quick-start)
- [6. WebSocket](#6-websocket)
- [7. WebTransport](#7-webtransport)
- [8. QUIC directly](#8-quic-directly)
- [9. Deadline, close and error conventions](#9-deadline-close-and-error-conventions)
- [10. Limits and defaults](#10-limits-and-defaults)
- [11. Where to go next](#11-where-to-go-next)

## 1. Add the dependency

```zig
// build.zig.zon
.dependencies = .{
    .netz = .{ .path = "../netz" },
},
```

```zig
// build.zig
const netz = b.dependency("netz", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("netz", netz.module("netz"));
```

## 2. Initialize the runtime

All protocol APIs take an allocator and a `std.Io` value; there are no hidden
global sockets or event loops.

```zig
var backend = try netz.runtime.Backend.init(allocator);
defer backend.deinit();
const io = backend.io();
```

- `netz.runtime.Backend` selects the execution backend (zio by default).
- Logging uses kron directly. Install one global logger before starting
  workers; see `examples/logging.zig` and [logging.md](logging.md).
- Keep one owner per connection: a QUIC connection, HTTP/2 connection or
  HTTP/3 connection is driven by one task at a time. Handles borrow that
  owner.

## 3. Choose the entry point

| Task | Recommended entry |
| --- | --- |
| One-shot HTTP request with protocol fallback | `netz.http.Client.requestUri*` |
| Reuse connections across requests | `netz.http.Pool.requestUri*`; add `.http3 = .{}` for Alt-Svc HTTP/3 |
| Prefer HTTP/3 with TCP fallback | `netz.http.Client` or `Pool.Options.client` with `.protocol_policy = .prefer_http3` |
| Explicit direct HTTP/3 | `netz.http.Client` with `.http3_only`, or `http3.runtime.HandshakeClient` |
| Incremental request/response bodies | `Client.connectUri` + `Connection.startRequest`, or `Pool.startRequest` |
| HTTP server | `http1.runtime.Server`, `http2.runtime.Server`, `http3.runtime.HandshakeServer` (TLS) or `http3.runtime.Server` (established QUIC); `netz.streaming.http3.Server` aliases the latter; `http3.runtime.EndpointServer` serves several connections with `serveHandlersUntil`/`serveUntil` |
| WebSocket client/server | `websocket.runtime.Client/Server`; custom transports use `websocket.stream_connection` |
| WebTransport | `webtransport.runtime.HandshakeClientSession/HandshakeServer` (QUIC/TLS), `Client/Server` (established connection), `EndpointClient/EndpointServer` (multi-session, dispatcher-owned), or the HTTP/2 capsule adapter; `h2.EndpointListener` serves several H2 connections |
| Raw QUIC | `quic.handshake.*` plus `quic.one_rtt.Connection` |

## 4. HTTP client quick start

```zig
var client = try netz.http.Client.init(allocator, io, .{
    // Cleartext local servers default to HTTP/1. For HTTPS the same policy
    // offers H2/H1 in one TLS handshake.
    .protocol_policy = .http1_only,
});
defer client.deinit();

var response = try client.requestUriWithTimeout(uri, .{
    .method = "GET",
    .headers = &.{.{ .name = "accept", .value = "text/plain" }},
}, .fromSeconds(5));
defer response.deinit();

std.debug.print("{t} {d}: {s}\n", .{
    response.protocol(),
    response.status(),
    response.body(),
});
```

- `response.protocol()` returns `http1`, `http2` or `http3`.
- `response.header(name)` and `response.headers()` expose repeated fields and
  trailers without allocation; they borrow the owned response.
- `body` is the simplest request body. For uploads larger than memory use
  `.body_source = .{ .reader = ... }` (see [http_bodies.md](http_bodies.md)).
- Duplex handles stream one exchange: write the request body and call
  `finishBody()` before `readResponse()`; reading before the body is finished
  returns `error.InvalidWriterState`.
- `Expect: 100-continue`: the native H1 `Client.startRequest` returns a
  `RequestWriter`; call `waitForContinue()` before writing the body. The
  server's `readRequest` auto-answers the expect handshake. See
  `zig build run-http1-continue`. An early final response (for example a 417)
  arrives through the same `waitForContinue` result; see
  `zig build run-http1-continue-rejected`.
- Generic HTTP/1.1 Upgrade: `Client.openUpgrade*` writes the Upgrade request
  and returns a `Tunnel` after validating 101; `Connection.acceptUpgrade`
  sends 101 and hands off the same byte stream. Bytes the parser read ahead
  stay available through `Tunnel.read`, and the `Tunnel` borrows the owning
  client/connection, so keep it alive until the tunnel is done. See
  `zig build run-http1-upgrade`.
- HTTP/1.1 CONNECT tunnel: `Client.openConnectTunnel*` sends an
  authority-form CONNECT and returns a `Tunnel` after a 2xx response;
  `Connection.acceptConnectTunnel` writes 200 Connection Established and
  hands off the transport. The same `Tunnel` read/write rules apply. See
  `zig build run-http1-connect-tunnel`. HTTP/2 traditional CONNECT uses
  `Connection.openConnectTunnel`/`acceptConnectTunnel` with an authority-form
  `host:port`; see `zig build run-http2-connect-tunnel`.
- Absolute-form forward proxy: `Client.requestForwardProxyUri*` sends
  `GET http://origin/... HTTP/1.1` with proxy-only headers appended;
  `startForwardProxyUri*` returns the streaming `RequestWriter` form. The
  target URI must use `http`; HTTPS uses CONNECT plus TLS. See
  `zig build run-http1-forward-proxy`.
- HTTP/3 early request (0-RTT): a `HandshakeClient` configured with
  `.auto_resumption` caches the server ticket from the response pump; after
  `Cache.beginEarlyData` returns a lease, `HandshakeClient.requestWithEarlyData`
  sends one safe request in 0-RTT and reports `disposition`/`retry_reason`,
  replaying once over 1-RTT after TLS rejection or a 425. See
  `zig build run-http3-0rtt`, `zig build run-http3-0rtt-rejected` (server
  rejects early data; the request is replayed once over 1-RTT with
  `retry_reason = .early_data_rejected`), `zig build run-http3-0rtt-too-early`
  (the handler answers 425; the replay reports `retry_reason = .too_early`),
  and the RFC 8470 notes in [coverage.md](coverage.md).
- Redirects: `requestUriFollowingRedirects*`; the chain shares one deadline.
- Trust: platform roots by default. `.tls.server_verifier` pins a key,
  `.tls.system_store` trusts a private CA for H1/H2 and H3, and
  `.tls.client_identity` adds mTLS (raw H3:
  `http3.handshake.handshake.client_identity`; servers require it with
  `handshake.client_auth`). See `run-http-https-client`, `run-http-custom-ca`,
  `run-http-mutual-tls`, `run-http2-mutual-tls` and `run-http3-mutual-tls`.
- Content coding: send `netz.http.content_coding.accept_encoding`, then call
  `response.decodeContentAlloc(allocator, max_output)` or
  `decodeContentInto(out, scratch)` to decode gzip/deflate/br/zstd bodies. See
  `zig build run-http-content-coding`.
- Integrity: `response.verifyContentDigest(.{})` checks every enabled RFC 9530
  Content-Digest value and reports the verified algorithms; generation uses
  `netz.http.digest.compute` + `writeInto`. See `zig build run-http-digest`
  (HTTP/1.1, h2c and HTTP/3) and [http_digest.md](http_digest.md).
- Server push: HTTP/2 clients opt in with `.enable_push = true`, then read a
  promise and its response with `readPushPromise`/`readPushedResponse`; H3
  handshake clients send `sendMaxPushId`, then consume `receivePush()` or
  decline a promised push with `cancelPush(push_id)`. HTTP/2 servers reserve
  a promised stream with `promisePush(parent_stream_id, request_headers)` and
  write its response with `writePushedResponse`; H3 servers use
  `sendResponseWithPush(request_stream_id, response, ServerPush{...})`. H3
  handshake clients can also consume pushes incrementally:
  `receivePushEvent*` returns promised-response events, and
  `readPushData`/`skipPushData` (plus their `*Once` forms) copy or discard
  pushed DATA under the same client owner. See
  `run-http2-push`,
  `run-http2-push-cancel`, `run-http2-push-disabled`,
  `run-http3-push` and `run-http3-push-cancel`; a client that never sends
  MAX_PUSH_ID makes the server fall back with `error.PushIdExceeded`, as
  `run-http3-push-disabled` shows.
- RFC 9218 priorities: HTTP/2 `Connection.sendPriorityUpdate(stream_id,
  priority)` accepts a request stream before it opens; the peer reads the
  retained signal with `peerPriority(stream_id)` and the raw field with
  `peerPriorityFieldValue(stream_id)`. `sendPriorityUpdateRaw` submits a
  caller-encoded field value, and `readPriorityUpdate*` waits for the next
  peer update when no request reader is pumping frames. H3 clients use
  `HandshakeClient.sendPriorityUpdate` before the request stream opens and
  servers read `HandshakeServerSession.peerPriority(stream_id)`. See
  `run-http2-priority` and `run-http3-priority`.
- RFC 9298 CONNECT-UDP: enable `.enable_connect_protocol` and `.h3_datagram`
  in `http3.Settings`, then call `HandshakeClient.openConnectUdp` (or
  `openConnectUdpWithTimeout`/`WithDeadline`, and the `WithTemplate` forms)
  to start the request and return the ready session. The lower-level
  `startConnectUdp` + `pollDetachedResponseHead` + `acceptConnectUdpResponse`
  split remains for interleaving other requests. The returned
  `ConnectUdpClientSession` sends and receives Context ID 0 payloads with
  `send*`/`receive*`. Servers validate the default path with
  `HandshakeServerSession.acceptConnectUdp` (or `acceptConnectUdpForTarget`
  after reverse template matching) and open the typed data plane with
  `connectUdpSession`. Many associations over one shared endpoint belong in
  `http3.runtime.ConnectUdpDispatcherRelay`; see
  `run-http3-connect-udp-dispatcher`. HTTP/1.1 and HTTP/2 keep Context
  ID 0 payloads in RFC 9297 DATAGRAM Capsules instead: `Client.openConnectUdp*`
  returns the same typed session, servers accept with
  `Connection.acceptConnectUdpDefault`/`acceptConnectUdpForTarget`, and
  `http3.connect_udp.relay.run` forwards between a session and a
  caller-owned UDP socket. The HTTP/1.1 mapping is an absolute-form GET plus
  `Upgrade: connect-udp`; its template scheme must be `http` in cleartext and
  `https` behind TLS. H1/H2 also expose `openConnectUdpDefault*`, which expands
  the standards-defined default path from the target and authority. A non-2xx
  response surfaces as `error.InvalidStatus` from the HTTP/2 blocking helper
  and leaves the connection usable; the HTTP/1.1 Upgrade mapping instead
  reports `error.InvalidResponse` and aborts the byte stream, so later
  requests need a new connection. See
  `zig build run-http1-connect-udp`, `zig build run-http1-connect-udp-denied`,
  `zig build run-http2-connect-udp`, `zig build run-http2-connect-udp-denied`,
  `zig build run-http3-connect-udp` and `zig build run-http3-connect-udp-denied`,
  and [connect.md](connect.md) for the full MASQUE guide.
- RFC 9484 CONNECT-IP: `HandshakeClient.openConnectIp(scope, authority,
  storage)` (or the `WithTimeout`/`WithDeadline`/`WithTemplate` forms) opens
  one association that carries reliable configuration Capsules
  (`sendCapsule*`/`receiveCapsule*` for ADDRESS_REQUEST, ADDRESS_ASSIGN and
  ROUTE_ADVERTISEMENT) beside Context ID 0 IP packets (`send*`/`receive*`).
  Servers accept with `HandshakeServerSession.acceptConnectIp` (or
  `acceptConnectIpForScope` after route matching) and open
  `connectIpSession`. Shared endpoints use `tryAcceptConnectIp` with
  `pollReceiveCapsule`/`pollReceiveInto`, `trySendCapsule`/`trySend`,
  `observePeerFinished` and `tryCloseWrite`; see
  `run-http3-connect-ip-dispatcher`. A non-2xx response surfaces as
  `error.InvalidStatus` and leaves the connection usable on HTTP/2 and HTTP/3;
  the HTTP/1.1 Upgrade mapping reports `error.InvalidResponse` and aborts the
  stream, so later requests need a new connection. See
  `run-http1-connect-ip-denied`, `run-http2-connect-ip-denied` and
  `run-http3-connect-ip-denied`. Bind a
  `http3.connect_ip.ConfigurationState` on both sides to validate request IDs
  and apply peer snapshots transactionally; it must outlive the Session. HTTP/1.1 and HTTP/2 require TLS:
  `openConnectIpDefault*` expands the default scope path, `openConnectIp*`
  accepts a deployment template, and `acceptConnectIpDefault` return a capsule
  session whose
  `receiveEvent*` reports `.capsule` and `.payload` in one ordered stream.
  HTTP/1.1 uses the Upgrade mapping and can pin the server key through the
  vail TLS client (`connectVailTlsHost`). See
  `zig build run-http1-connect-ip`, `zig build run-http2-connect-ip` and
  `zig build run-http3-connect-ip`.
- Deadlines: `requestUriWithTimeout` and `requestUriWithDeadline` cover the
  complete exchange (DNS/TCP, TLS, upload and response), not just connect. See
  `zig build run-http-timeouts`.
- Unix sockets: `netz.http1.runtime.Client.connectUnix` and
  `netz.http1.runtime.UnixServer` run the same HTTP/1 parser and writer over a
  local socket, matching `curl --unix-socket`. See
  `zig build run-http-unix-socket`.
- Errors: `error.Timeout` for expired or non-positive budgets, protocol errors
  for malformed peers, `error.ConnectionClosed` after a terminal close.

Protocol policy:

| Policy | Behavior |
| --- | --- |
| `.prefer_http2` (default) | HTTPS offers H2 then H1 in one ALPN handshake; cleartext defaults to H1. |
| `.prefer_http3` | Tries authenticated QUIC/H3 first, then falls back to H2/H1 under `http3.preference_timeout`. |
| `.http3_only` | Requires QUIC/TLS 1.3; no TCP fallback. |
| `.http1_only` / `.http2_only` | Pin the wire version. Cleartext H2 requires prior knowledge. |

HTTP/3 cannot be selected by a TCP TLS handshake: TCP ALPN negotiates `h2` or
`http/1.1`, while H3 requires a QUIC connection whose own TLS handshake offers
the `h3` ALPN. `.prefer_http3` therefore probes QUIC first and only falls back
to the TCP ALPN list after H3 is infeasible or exceeds
`http3.preference_timeout`.

Server authentication is on by default for the unified client: H1/H2 use the
platform roots, and the H3 route installs the same platform-root verifier when
no explicit trust material is configured. Set `.tls.server_verifier` to pin a
key; `http3.handshake.handshake.server_auth` configures H3 directly.

Any explicit H3 peer-trust choice (`server_auth`, `system_store`,
`system_environ`, or a non-default `root_source`) keeps that H3 authentication
policy intact. TCP trust fields are inherited together only when H3 has no
explicit peer policy. Client certificates remain independent:
`client_identity` inherits the TCP identity when H3 leaves it unset.

The pool's Alt-Svc H3 backend follows the same rule: unset
`Pool.Options.http3.handshake.handshake` trust fields inherit
`Pool.Options.client.tls`, then fall back to platform roots. A TCP
`client.tls.ca_bundle` has no QUIC equivalent. When it is the active TCP trust
policy, Alt-Svc H3 requires explicit H3 trust and `Pool.init` returns
`error.UnsupportedH3TrustConfiguration` instead of connecting unverified.
`prefer_http3` on the direct client keeps the request on TCP in the same
situation; `http3_only` fails at `Client.init`.

TCP `.tls.server_verifier` takes precedence over `.tls.ca_bundle`. When both
are configured, H3 inherits the verifier if its own peer policy is unset;
the inactive bundle does not block H3 initialization or selection.

For a private CA that must cover both H1/H2 and H3, load a reusable native
store with `netz.tls.trust.SystemStore.initWithPaths` and assign
`.tls.system_store`; the H3 routes inherit it. `.tls.ca_bundle` only applies to
TCP TLS. In minimal containers, `.tls.root_source = .bundled` selects the
compiled-in Mozilla roots for both transports.

The direct H3 route loads a platform-root store per connection when no
reusable store is configured. For repeated `prefer_http3` connections, create
one `SystemStore` and assign `.tls.system_store`, or use `Pool`, which keeps a
single store for its lifetime. A caller-provided `system_store` is borrowed:
keep it alive for every Client/Pool that inherits it.

Default system-root loading is included in the connection's existing deadline
for TCP TLS, unified H3, H3 WebSocket and WebTransport URI connects. A TLS
`handshake_timeout` also starts before verified-client root loading. Canceling
the operation joins the loader before returning; a bounded load reports
`ConcurrencyUnavailable` when its watcher cannot be admitted. See
[trust startup](architecture/trust-startup.md) for ownership and timing details.

Owning H3 URI clients include connection-ID entropy and root loading in the
configured H3 `connect_timeout`, before DNS and the QUIC handshake. A stricter
caller deadline takes precedence, and later phases receive the original
timestamp. The timeout is not restarted after preparation.

The native H3 pool's default connector also applies its configured
`connect_timeout` to preparation, custom transport callbacks and connection
setup. Redirect, Alt-Svc and 0-RTT fallback use the same original timestamp;
a late successful connection is closed before it can enter the pool.

Admission to a caller-owned `.tls.ca_bundle` shared lock uses the same earlier
handshake/caller deadline. `Timeout` or `Canceled` releases interrupted read
admission; successful admission keeps the bundle protected throughout
certificate verification. Applications can retain their normal writer-lock
protocol when refreshing the bundle.

Proxy routes (mutually exclusive):

| Option | TCP | HTTP/3 | Notes |
| --- | --- | --- | --- |
| `.http_proxy` | HTTP/1.1 CONNECT | ineligible | Cleartext proxy; `http3_only` rejects it. |
| `.socks5_proxy` | CONNECT | UDP ASSOCIATE | Proxy-side destination DNS; `http3_only` accepts it. |

If a SOCKS5 proxy rejects or cannot describe the UDP relay, `prefer_http3`
falls back to TCP through the same proxy instead of failing the request.
`zig build run-http-socks5` runs a local SOCKS5 tunnel where the client sends
the origin host name in CONNECT and the proxy owns target resolution.

Connection reuse:

```zig
var pool = try netz.http.Pool.init(allocator, io, .{
    .client = .{ .protocol_policy = .prefer_http2 },
    .max_connections = 64,
    .max_idle_connections = 32,
    .max_idle_per_origin = 8,
});
defer pool.deinit();

var first = try pool.requestUri(uri, .{ .method = "GET" });
defer first.deinit();
var second = try pool.requestUri(uri, .{ .method = "GET" });
defer second.deinit();
```

The pool negotiates each origin once, retains the selected protocol, and
bounds idle/leased/connecting sockets. `max_idle_per_origin` must not exceed
`max_idle_connections`; the constructor rejects that combination with
`error.InvalidPoolOptions`. An optional `Pool.Options.http3` enables the shared
Alt-Svc dispatcher route; `.http3 = .{}` is valid and uses inherited trust,
generated connection IDs, and the default H3 limits.

Runnable: `zig build run-http-unified-client` (one-shot plus pooled reuse),
`zig build run-http-duplex` (incremental bodies and trailers over HTTP/1),
`zig build run-http2-duplex` (the same handle over h2c), and
`zig build run-http3-duplex` (the same handle over HTTP/3).

Common client recipes, each a runnable local example:

| Task | Example |
| --- | --- |
| Query strings, URL-encoded POST, HEAD | `zig build run-http-client-forms` |
| JSON request and response bodies | `zig build run-http-client-json` |
| Stream a chunked download into a file | `zig build run-http-download` |
| Stream 20 MiB after raising the body cap | `zig build run-http-large-body-stream` |
| Multipart upload (`curl -F`) | `zig build run-http-upload-multipart` |
| Cookie persistence across pooled requests | `zig build run-http-cookie-session` |
| RFC 9530 Content-Digest generation and verification | `zig build run-http-digest` |
| Fetch through a SOCKS5 proxy with remote DNS | `zig build run-http-socks5` |
| Relative redirect chains (`curl -L`) | `zig build run-http-redirects` |
| HTTPS with a pinned server key (`curl --cacert`) | `zig build run-http-https-client` |
| Map a hostname to a local origin (`curl --resolve`) | `zig build run-http-custom-resolver` |
| HTTPS through an HTTP CONNECT proxy (`curl -x`) | `zig build run-http-proxy-client` |
| HTTP/2 over TLS (`curl --http2`) | `zig build run-http-h2-tls` |
| `prefer_http3` selection (`curl --http3`) | `zig build run-http-h3-prefer` |
| HTTP/3 0-RTT early request | `zig build run-http3-0rtt` |
| HTTP/3 0-RTT rejection and replay | `zig build run-http3-0rtt-rejected` |
| HTTP/3 425 Too Early and replay | `zig build run-http3-0rtt-too-early` |
| RFC 9298 CONNECT-UDP relay over HTTP/1.1 Upgrade | `zig build run-http1-connect-udp` |
| RFC 9298 CONNECT-UDP relay over HTTP/2 Capsules | `zig build run-http2-connect-udp` |
| RFC 9298 CONNECT-UDP relay over HTTP/3 DATAGRAMs | `zig build run-http3-connect-udp` |
| RFC 9484 CONNECT-IP tunnel over TLS HTTP/1.1 | `zig build run-http1-connect-ip` |
| RFC 9484 CONNECT-IP tunnel over TLS HTTP/2 | `zig build run-http2-connect-ip` |
| RFC 9484 CONNECT-IP tunnel over HTTP/3 | `zig build run-http3-connect-ip` |
| CONNECT-UDP shared-endpoint dispatcher | `zig build run-http3-connect-udp-dispatcher` |
| CONNECT-IP shared-endpoint dispatcher | `zig build run-http3-connect-ip-dispatcher` |
| CONNECT-UDP denial and connection reuse | `zig build run-http2-connect-udp-denied` / `zig build run-http3-connect-udp-denied` |
| CONNECT-UDP denial and reconnect (H1.1 Upgrade) | `zig build run-http1-connect-udp-denied` |
| CONNECT-IP denial and connection reuse | `zig build run-http2-connect-ip-denied` / `zig build run-http3-connect-ip-denied` |
| CONNECT-IP denial and reconnect (TLS H1.1 Upgrade) | `zig build run-http1-connect-ip-denied` |
| WebTransport CONNECT rejection | `zig build run-webtransport-h2-connect-rejected` / `zig build run-webtransport-connect-rejected` |
| WebSocket handshake rejection (H1) | `zig build run-websocket-connect-rejected` |
| RFC 8441 handshake rejection with parent reuse | `zig build run-websocket-h2-connect-rejected` |
| RFC 9220 handshake rejection | `zig build run-websocket-h3-connect-rejected` |
| Pooled H2 origin upgraded to Alt-Svc H3 | `zig build run-http-pool-alt-svc-h3` |
| Routed server with graceful shutdown | `zig build run-http-server-routes` |
| Managed `serveUntil` loop with shutdown event | `zig build run-http-server-serve-until` |
| Stream an upload from a Reader (`curl -T`) | `zig build run-http-upload-reader` |
| HTTP/1.1 generic Upgrade tunnel | `zig build run-http1-upgrade` |
| HTTP/1.1 CONNECT tunnel | `zig build run-http1-connect-tunnel` |
| HTTP/1.1 pipelined request batch | `zig build run-http1-pipeline` |
| Flush an HTTP/1 response head before the body | `zig build run-http1-flush-head` |
| Answer a failed request read with a 4xx | `zig build run-http1-respond-close` |
| Absolute-form HTTP forward proxy | `zig build run-http1-forward-proxy` |

## 5. HTTP server quick start

The smallest HTTP/1.1 server:

```zig
var server = try netz.http1.runtime.Server.listen(
    allocator,
    io,
    .{ .ip4 = .loopback(0) },
    .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
);
defer server.deinit();

var connection = try server.accept();
defer connection.close();
var request = try connection.readRequest(.{});
defer request.deinit(server.allocator);
try connection.writeResponse(.{
    .headers = &.{.{ .name = "content-type", .value = "text/plain" }},
    .body = "hello",
    .request_method = request.request.method,
});
```

`Server.serveUntil` is the managed production loop: it bounds concurrent
connections and requests per connection, applies accept/connection error
policies, and stops when a `std.Io.Event` is set. The handler returns
`ResponseOptions`; its body must outlive the handler call (use static or
context-owned storage). Buffered H1 requests expose the transport address
through `Request.from` (the peer for accepted server connections); H2
`OwnedRequest` and H3 `OwnedHandshakeRequest` expose the same `from` field.
Use the manual accept/serve loop when a handler needs the connection itself,
such as `Connection.peerAddress()` or TLS metadata. See
`zig build run-http-server-serve-until`.

- HTTP/2 h2c: `zig build run-http2-h2c` (prior knowledge) and
  `zig build run-http2-h2c-upgrade` (`Upgrade: h2c`, 101, original request on
  stream 1). The Upgrade entry points are `Server.acceptUpgrade*` and
  `Client.requestUriUpgrade*`/`connectUpgrade*`.
- HTTP/2 server loop: `Server.serveConnection(context, handler,
  max_requests)` accepts one connection, runs owned-request handlers and sends
  GOAWAY after the bound; `serveConcurrent` accepts a bounded batch of
  connections and serves them on independent tasks; `serveUntil` accepts
  several connections until its shutdown event.
  `Connection.serveConcurrentStreams` runs one handler per stream on a single
  connection. See `run-http2-serve`, `run-http2-serve-until`,
  `run-http2-serve-concurrent` and `run-http2-concurrent`.
- HTTP/3 (real QUIC/TLS handshake): `zig build run-http3-handshake`.
- Multi-connection HTTP/3 server: `http3.runtime.EndpointServer` owns one UDP
  socket and admits several QUIC/TLS connections; `serveHandlersUntil` runs
  bounded workers for complete requests (with `stop_after_responses` or a
  shutdown event), while `serveUntil` keeps direct session access for
  streaming and Extended CONNECT. `serveUntil` callbacks are dispatcher-bound,
  so they must use the nonblocking `tryStartResponse`/`readRequestDataOnce`/
  `trySendResponseBody` session methods instead of the blocking forms. See
  `run-http3-endpoint-handlers` and `run-http3-endpoint-stream`.
- HTTP/1.1 pipelining: `Connection.readRequestBatchInto` parses a fixed
  batch of pipelined requests without per-request allocation and returns the
  consumed byte length; `Connection.writeResponses` validates and flushes the
  matching responses as one transport write, and
  `consumeRequestBatch(consumed_bytes)` releases the borrowed batch. See
  `zig build run-http1-pipeline`.
- Failed request reads: an over-limit head or body leaves the exchange
  unusable, so `writeResponse` refuses. `Connection.respondAndClose(response,
  deadline)` still writes the final status, forces `Connection: close`,
  half-closes, drains pending input and closes, so clients observe 431/414/413
  instead of an RST. See `zig build run-http1-respond-close`.
- One TLS port for H2 and H1: accept with `netz.tls.alpn_server.Server`,
  read `accepted.tls.negotiatedAlpn()`, then transfer the connection to
  `netz.http2.runtime.adoptNegotiatedTlsServer` or
  `netz.http1.runtime.adoptNegotiatedTlsServer`. The H2 adopter requires `h2`;
  the H1 adopter accepts `http/1.1` or a legacy client with no ALPN and fails
  closed on any other protocol. Ownership transfers at entry. An H1 client
  connecting to such a server must offer `.alpn_protocols = &.{"http/1.1"}`;
  the default empty list is only accepted by legacy servers. See
  `zig build run-http-alpn-server`.
- Mutual TLS: set `.client_auth = .{ .verifier = ... }` on the server and
  `.tls.client_identity = .{ .certificate_chain = ..., .signer = ... }` on the
  client; the handler reads the authenticated chain from
  `Connection.peerCertificates()`. See `zig build run-http-mutual-tls`,
  `run-http2-mutual-tls` and `run-http3-mutual-tls`.
- Connection metadata: `Client.connectUri*` returns a `Connection` exposing
  `peerCertificates()`, `negotiatedAlpn()`,
  `negotiatedTlsProtocol()`, `negotiatedCipherSuite()`,
  `negotiatedTranscriptHash()`, `wasTlsSessionResumed()`, `earlyDataStatus()`
  (H3), `exportKeyingMaterial()`, `initiateKeyUpdate()` and
  `keyUpdateCounts()`. See `zig build run-http-https-client`.
- Incremental request and response bodies: `zig build run-http-streaming`.
  HTTP/1 deferred response heads can be flushed before the body with
  `ResponseWriter.flushHead`; see `zig build run-http1-flush-head`.
- Incremental HTTP/2 request bodies: `Connection.readRequestStreaming(context,
  consume)` delivers DATA chunks as they arrive and returns the owned headers
  and trailers; the client pairs `startRequest` with `write`/`finishTrailers`.
  For true duplex, the server uses `acceptDuplexRequest` and the client
  `beginDuplex`, so response chunks flow before the upload finishes. See
  `zig build run-http2-streaming` and `zig build run-http2-duplex-stream`.
- Chunked uploads with trailers: `zig build run-http-chunked`.
- Concurrent handlers and pull bodies: see [http_streaming.md](http_streaming.md).

## 6. WebSocket

Client and server over one TCP connection:

```zig
var server = try netz.websocket.runtime.Server.listen(
    allocator, io, .{ .ip4 = .loopback(0) },
    .{ .max_head_bytes = 4096, .max_frame_bytes = 4096, .max_message_bytes = 4096 },
);
defer server.deinit();
// Server task: accept(), receiveMessage(), sendText(), then receive the Close.
```

```zig
var client = try netz.websocket.runtime.Client.connectUri(
    allocator, io, "ws://127.0.0.1:8080/chat",
    .{ .protocols = &.{"chat.v1"} },
);
defer client.close();

try client.sendText("hello");
var message = try client.receiveMessage();
defer message.deinit(allocator);
try client.sendClose(.normal_closure, "bye");
```

- Version-specific entry points: `runtime.Client`/`Server` are RFC 6455,
  `runtime.H2Client`/`H2Server` are RFC 8441, and `runtime.H3Client`/`H3Server`
  are RFC 9220 (the H3 connection wrappers stay under `runtime.h3`).
  Established connections on all three transports expose `selectedProtocol()`
  and `compressionNegotiated()`.
- After either side starts the closing handshake, only the Close frame may be
  sent; other writes return `error.ConnectionClosed`. `closeSent()` and
  `closeReceived()` expose the handshake state on H1, H2 and H3.
- `closeWithDeadline`/`closeWithTimeout` are resumable: a failed or timed-out
  Close write leaves the connection open for the unbounded `close`. The
  returned `CloseHandshakeEvent` owns the peer Close frame or an in-flight
  application frame; release it with `event.deinit(allocator)`. Release the
  connection itself with `close()` on every transport (the H3 `close()` is an
  alias for `deinit()`). Every transport exposes a send-only `sendClose`;
  H3's `closeWithTimeout` additionally sends once and surfaces in-flight
  application frames, so one call can drain and close.
- Arbitrary-slice single-frame sends avoid payload joins:
  `sendTextSlices`, `sendBinarySlices`, and their timeout/deadline forms.
  Text slices are validated as one UTF-8 message across slice boundaries.
- `receiveFrame` returns control frames to the caller; `receiveFrameAuto*`
  services Ping/Close replies automatically. HTTP/3 always services them, so
  its `receiveFrameAuto*` forms alias the plain forms. `sendPing(payload)` and
  `sendPong(payload)` submit control frames on every transport, with
  timeout/deadline forms.
- `sendText`/`sendBinary` are the typed forms; `sendMessage(opcode, payload)`
  is the opcode-driven equivalent on every transport and on the byte-stream
  adapter. Text payloads are UTF-8 validated before any bytes are written.
- For caller-supplied byte streams use `websocket.stream_connection`; its
  bounded forms require `read_deadline_fn`/`write_deadline_fn` and otherwise
  return `error.DeadlineUnsupported`. See
  `zig build run-websocket-stream-adapter`.
- WSS TLS: `.vail_tls = .{ .server_verifier = ..., .identity = ..., .alpn_protocols = &.{"http/1.1"} }`
  on the client and `TlsListenOptions.alpn_protocols` on the server. A server
  requires client certificates with `TlsListenOptions.client_auth` and exposes
  the chain through `peerCertificates()`; see `run-websocket-mutual-tls`. WSS
  is an
  HTTP/1.1 Upgrade, so a negotiated protocol other than `http/1.1` fails with
  `error.InvalidAlpn`; a missing ALPN remains accepted for legacy peers.
  RFC 8441 over TLS uses `http2.runtime.TlsServer` and
  `Client.connectTlsHost` with ALPN `h2`; client certificates use
  `TlsListenOptions.client_auth` and `TlsConnectOptions.client_identity`. See
  `run-websocket-h2-tls-echo` and `run-websocket-h2-mutual-tls`. RFC 9220
  client certificates use the QUIC handshake's `client_auth`/
  `client_identity`; see `run-websocket-h3-mutual-tls`.
- Close handshake: `sendClose(code, reason)` starts the close; the peer's
  reply arrives through `receiveFrame()`/`receiveMessage()` and
  `closeSent()`/`closeReceived()` report both directions. Parse the wire
  metadata with `netz.websocket.parseClosePayload`. The strict typed
  `receiveCloseFrame*` helpers on H1/H2/H3 return an owned close frame (or
  null for an empty Close payload), reject an intervening non-Close frame with
  `error.InvalidFrame`, and release their allocation with `deinit(allocator)`.
  `sendCloseFrame(null)` sends an empty Close payload; the typed
  `sendClose(code, reason)` validates the close code, UTF-8 reason and the
  123-byte reason bound. H1/H2 `receiveFrameAuto`
  services the reply automatically (`run-websocket-h2-close-auto`);
  `sendClose` alone is the send-only form. H3
  `closeWithTimeout`/`closeWithDeadline` surfaces in-flight application frames
  as `.application` and resumes without resending Close. See
  `run-websocket-close`, `run-websocket-h2-close-auto` and
  `run-websocket-h3-close-drain`.
- Handshake rejection: `Client.connectAttempt*`, `H2Client.openAttempt*` and
  `H3Client.connectAttempt*` preserve the final non-101/non-2xx response so
  the application can inspect `status()`, `headers()`, `responseHeader()`,
  `body()` and
  `trailers()` before `deinit()`. Legacy helpers keep their established
  mapping: `error.InvalidResponse` on HTTP/1.1 and HTTP/3, and
  `error.InvalidStatus` on HTTP/2. The H1 attempt owns and closes its
  transport; an H2 rejection resets only that CONNECT stream and leaves the
  parent connection usable for ordinary requests; the H3 attempt owns the QUIC
  connection until `deinit`. See `zig build run-websocket-connect-rejected`,
  `zig build run-websocket-h2-connect-rejected` and
  `zig build run-websocket-h3-connect-rejected`.
- Opening-handshake authentication: the client sends `.protocols`, `.origin`
  and `.extra_headers` (for example `Authorization`); the server's
  `AcceptOptions` selects `protocols`, optionally requires one with
  `require_subprotocol`, and enforces `allowed_origins` byte-for-byte. The
  pending upgrade exposes the parsed request, `peerAddress()` and TLS metadata
  (`peerCertificates()`, `negotiatedAlpn()`, `negotiatedCipherSuite()`,
  `negotiatedTranscriptHash()`) for HTTP/1 Upgrade, RFC 8441 and RFC 9220, so
  credentials can be checked before `accept()`. Established connections keep
  that surface plus `peerAddress()` and `exportKeyingMaterial()`; H1/H2 add
  `negotiatedTlsProtocol()`, `wasTlsSessionResumed()`, session-ticket access
  and `updateTrafficKeys(request_peer_update)`, while H3 is TLS 1.3-only and
  adds `wasTlsSessionResumed()`, `earlyDataStatus()` for 0-RTT checks,
  `initiateKeyUpdate()` and `keyUpdateCounts()` for the QUIC key phase. A
  cross-origin Upgrade fails with `error.InvalidOrigin` before any response;
  see `run-websocket-origin`. Redirects strip cross-origin
  `extra_headers` and client identities by default. `RedirectOptions.cookies`
  attaches a cookie jar per hop, rejects caller-supplied `Cookie`/`Cookie2`
  extra headers with `error.CookieHeaderConflict`, and marks a crossed origin
  as cross-site when `cross_origin_is_cross_site` is set.
- Compression: enable RFC 7692 with `enable_permessage_deflate`; history
  retention is opt-in through `allow_context_takeover` or the explicit
  `context_takeover` direction policy. `client_max_window_bits` and
  `server_max_window_bits` bound the negotiated windows, and
  `compression_threshold` sets the minimum outbound message size (default 32;
  zero attempts every message, `maxInt` is receive-only). See the
  `run-websocket-*-compression` examples.

Runnable: `zig build run-websocket-echo` (cleartext),
`zig build run-websocket-close` (close code/reason handshake),
`zig build run-websocket-wss-echo` (WSS with a pinned server key),
`zig build run-websocket-mutual-tls` (WSS client certificate),
`zig build run-websocket-h2-mutual-tls` (RFC 8441 over TLS client certificate),
`zig build run-websocket-h3-mutual-tls` (RFC 9220 client certificate),
`zig build run-websocket-h2-echo` (RFC 8441 over cleartext HTTP/2),
`zig build run-websocket-h2-tls-echo` (RFC 8441 over TLS/ALPN `h2`),
`zig build run-websocket-h3-echo` (RFC 9220 over QUIC/TLS),
`zig build run-websocket-auth` (opening-handshake authentication),
`zig build run-websocket-origin` (exact `allowed_origins` admission),
`zig build run-websocket-connect-rejected` (H1 rejection inspection),
`zig build run-websocket-h2-connect-rejected` (RFC 8441 rejection with parent
reuse), `zig build run-websocket-h3-connect-rejected` (RFC 9220 rejection),
`zig build run-websocket-compression` (RFC 7692 permessage-deflate over H1),
`zig build run-websocket-h2-compression` (the same extension over RFC 8441)
and `zig build run-websocket-h3-compression` (over RFC 9220). Established
connections expose `compressionNegotiated()` on H1, H2 and H3.

## 7. WebTransport

HTTP/3 WebTransport owns a CONNECT session; streams and DATAGRAMs borrow it.
The URI form derives SNI, authority and path from one HTTPS URL.
The three client/server layers are: `Client`/`Server` (protected single
session over an established HTTP/3 connection; `ClientSession` is the explicit
alias), `HandshakeClientSession`/`HandshakeServer` (adds the QUIC/TLS
handshake), and `EndpointClient`/`EndpointServer` (multiple sessions over one
endpoint).
`webtransport.runtime.EndpointClient` URI connects verify the server against
the system trust store by default; the lower-level `HandshakeClientSession`
helper below keeps the explicit-trust contract, so configure
`h3.handshake.server_auth`, `system_store`, `system_environ` or `root_source`
before connecting. Connection IDs are caller-generated per connection (8-byte
original DCID, 4-byte local CID):

```zig
var original_dcid: [8]u8 = undefined;
var client_cid: [4]u8 = undefined;
try std.Io.randomSecure(io, &original_dcid);
try std.Io.randomSecure(io, &client_cid);

var client = try netz.webtransport.runtime.HandshakeClientSession.connectUriWithTimeout(
    allocator,
    io,
    .{ .ip4 = .unspecified(0) },
    "https://example.com/wt",
    .{ .h3 = .{ .handshake = .{
        .original_destination_connection_id = &original_dcid,
        .local_connection_id = &client_cid,
        // HandshakeClientSession requires explicit trust here, e.g.
        // .server_auth = ... or .system_environ = ... .
    } } },
    .fromSeconds(10),
);
defer client.deinit();

const stream_id = try client.openBidirectionalStream();
try client.sendStream(stream_id, "hello", true);

var event = try client.receiveStream();
defer event.deinit();
```

Use `connect`/`connectWithTimeout` with explicit `authority`/`path` when the
server address is already resolved (the address-based form shown in
`examples/webtransport/webtransport_handshake_stream.zig`).

- Server: `webtransport.runtime.HandshakeServer.bind` then `accept()`.
- Endpoint layer: `EndpointClient.openSession` multiplexes sessions on one
  QUIC connection; `EndpointServer.receive*` polls events, or `serveUntil`
  owns the loop and delivers `ServeEvent`s until its shutdown event. Accept or
  reject each CONNECT from the `session_request` event. See
  `run-webtransport-endpoint-sessions` and `run-webtransport-endpoint-serve`.
- Reconnecting HTTP/2 endpoint: `webtransport.h2.ReconnectingEndpointClient`
  owns one TLS/h2 transport generation at a time. Existing handles never
  migrate: after a drop they report their terminal event or
  `error.StaleConnection`, and a later `connectWithTimeout` lands on a new
  generation. TLS metadata stays on the non-reconnecting endpoint. See
  `run-webtransport-h2-reconnecting`.
- Application protocol: both transports take an
  `application_protocol.Policy` (`values` offer/support list, `required`
  rejects a session without a common identifier). HTTP/3 configures it as
  `Limits.application_protocols` on the client and server limits; the HTTP/2
  capsule runtime takes `ClientOptions.protocols` and `ServerOptions.protocols`.
  Read the result with `applicationProtocol()` on the client session, the
  server's accepted session, or an HTTP/2 endpoint `Accepted`. See
  `run-webtransport-application-protocol` and
  [webtransport_application_protocol.md](webtransport_application_protocol.md).
- Rejection: `HandshakeClientSession.connectAttempt*` preserves a non-2xx
  Extended CONNECT response for `status()`/`headers()`/`body()`/
  `responseHeader()` inspection instead of failing the transport. On the server,
  `PendingSession.rejectWithBody` consumes the pending session and returns the
  rejected request owner. The HTTP/2 endpoint exposes the same inspection
  through `EndpointClient.connectAttempt*` and `PendingRequest.rejectWithTimeout`;
  a rejection consumes only that CONNECT stream, so the connection accepts the
  next session. On HTTP/3, a complete rejection restores a caller-owned
  `HandshakeClient`, which can then open the next session on the same
  connection; `EndpointClient.openSessionAttempt*` exposes the same inspection
  through `OpenResult.rejected`. The endpoint server's `reject` is header-only
  because it must not block the shared dispatcher; use the handshake
  `PendingSession.rejectWithBody`/`PendingHandshakeSession.rejectWithBody` when
  the rejection needs a body or trailers. See
  `run-webtransport-connect-rejected`, `run-webtransport-h2-connect-rejected`
  and `run-webtransport-endpoint-rejected`.
- Key update: `HandshakeClientSession.initiateKeyUpdate()` starts a TLS 1.3
  key update; `localKeyUpdateCount()` and `peerKeyUpdateCount()` report the
  phase state on clients, servers, endpoints and HTTP/2 `EndpointListener`
  handles; H3 handshake and protected sessions additionally expose
  `keyUpdateAwaitingAck()`. HTTP/2 rotates the shared connection keys. See
  `run-webtransport-key-update` and `run-webtransport-h2-key-update`.
- Origin policy: H3 servers set `Limits.origin_policy`; HTTP/2 capsule servers
  set `ServerOptions.origin`. The default accepts an absent Origin or one
  matching `:scheme`/`:authority`; `.exact` requires an allowlisted
  serialization and `.allow_any` accepts any single valid Origin.
- TLS: `webtransport.runtime.EndpointClient` URI connects install platform
  roots unless `h3.handshake` configures `server_auth`, `system_store`,
  `system_environ` or `root_source`; `HandshakeClientSession` URI and address
  helpers require explicit trust. Client certificates use
  `h3.handshake.client_identity`; a server requires them with
  `handshake.client_auth` and exposes the authenticated chain through
  `peerCertificates()`. See `run-webtransport-mutual-tls` and
  `run-webtransport-h2-mutual-tls`. The HTTP/2 capsule
  variant takes
  `http2.runtime.TlsConnectOptions` (`server_verifier`, `ca_bundle`,
  `system_store`, `client_identity`). HTTP/2 sessions, endpoint clients and
  servers, and pending requests expose `peerCertificates()`,
  `negotiatedAlpn()`, `negotiatedCipherSuite()`,
  `negotiatedTranscriptHash()`, `negotiatedTlsProtocol()` and
  `wasTlsSessionResumed()`; sessions also expose `applicationProtocol()`.
  HTTP/3 handshake sessions and endpoint clients expose the same TLS metadata
  plus `earlyDataStatus()`. Established HTTP/2 and HTTP/3 sessions/endpoints
  expose `remoteAddress()`. TCP address accessors return an optional remote
  transport IP; Unix streams and unavailable native client queries return null.
  [Peer address contracts](peer_addresses.md) describe platform support and
  proxy semantics. Handshake-backed pending admission surfaces expose
  the same metadata plus `sessionId()` and `peerAddress()` before `accept()`,
  so client-certificate, peer-address and transcript policy can reject a
  session before it becomes visible. Cleartext TLS metadata returns null. Endpoint
  accessors read handshake-fixed values directly and must not race with
  endpoint shutdown.
- Streams: `openBidirectionalStream`/`openUnidirectionalStream`,
  `sendStream`/`writeStream`, `receiveStream`, `resetStream`,
  `stopSending`, `finishStream`.
- Slice sends: HTTP/3 sessions (including `webtransport.runtime` endpoint
  sessions) expose `sendStreamSlices`; HTTP/2 sessions and endpoint facades
  expose `sendStreamSlicesWithTimeout/Deadline`. The H2 session writes the
  capsule header plus borrowed payload slices directly, so keep the slices
  valid until the call (including bounded-write retries) completes; the H2
  endpoint facades stage one command buffer.
- DATAGRAMs: `sendDatagram(s)`, `receiveDatagram(s)Into` with deadlines.
- Session termination: a peer CLOSE is reported as a session event; close
  metadata remains valid until deinit. `drain()` sends the advisory
  WT_DRAIN_SESSION capsule, which arrives as a `.draining` event before the
  terminal close. See
  [webtransport_close_metadata.md](webtransport_close_metadata.md).
- HTTP/2 capsule WebTransport is available under `webtransport.h2`; the
  `runtime` helpers drive one Session, `h2.EndpointClient`/`h2.EndpointServer`
  own a negotiated HTTP/2 connection and multiplex Sessions through
  generation-checked handles, and `h2.EndpointListener` owns the listener plus
  a bounded table of those server owners for multi-connection serving. Peer
  CLOSE is delivered as `.closed` with its
  code and reason. The blocking tunnel session acknowledges it with code 0 and
  an empty reason and becomes terminal; a duplex session surfaces the event,
  finishes its own send direction without a CLOSE capsule, and the closing
  peer observes a FIN-derived `.closed` with code 0 and an empty reason. A
  later local close on a terminal session reports `error.SessionClosed`. See
  [webtransport_http2_capsules.md](webtransport_http2_capsules.md) and
  `zig build run-webtransport-h2-endpoint`.

Runnable: `zig build run-webtransport-handshake-stream` (streams plus a
verified DRAIN and CLOSE code/reason), `zig build run-webtransport-datagram-echo`
(unreliable DATAGRAMs), `zig build run-webtransport-endpoint-sessions` (two
sessions multiplexed on one QUIC connection through
`EndpointClient`/`EndpointServer`), `zig build run-webtransport-endpoint-rejected`
(endpoint rejection inspected through `OpenResult.rejected`), `zig build run-webtransport-endpoint-serve`
(the callback-driven `serveUntil` loop with a policy rejection),
`zig build run-webtransport-h2-capsule-echo` (HTTP/2 capsule streams with
slice sends), `zig build run-webtransport-h2-duplex-close` (HTTP/2 duplex
CLOSE metadata in both directions), `zig build run-webtransport-h2-endpoint`
(HTTP/2 capsule sessions through the endpoint layer),
`zig build run-webtransport-h2-listener` (multi-connection HTTP/2 capsule
serving through `h2.EndpointListener`, including a connection-wide key
update plus DATAGRAM and virtual-stream echo),
`zig build run-webtransport-mutual-tls` (H3 client certificate) and
`zig build run-webtransport-h2-mutual-tls` (HTTP/2 capsule client
certificate).

## 8. QUIC directly

Use the handshake helpers for full QUIC/TLS, or `quic.one_rtt.Connection` for
preconfigured-key transports:

```sh
zig build run-quic-echo
zig build run-quic-handshake-echo
zig build run-quic-retry
zig build run-quic-version-negotiation
zig build run-quic-version-negotiation-failed
zig build run-quic-datagram-echo
zig build run-quic-close
zig build run-quic-0rtt
zig build run-quic-0rtt-rejected
zig build run-quic-key-update
zig build run-quic-batch-send
zig build run-quic-multipath
```

`run-quic-handshake-echo` presents the deterministic test certificate and pins
it on the client, so the raw handshake path demonstrates authenticated peers
without external fixtures. `run-quic-retry` configures
`handshake.ServerOptions.retry` with an address-validation secret, a lifetime
and a bounded `SharedReplayFilter`; the client follows the Retry automatically
and both peers report `retry_processed`. `run-quic-version-negotiation` starts
at v1 against a v2-only server; the client follows Version Negotiation and both
peers observe the negotiated v2 connection.
`run-quic-version-negotiation-failed` offers only v1 and verifies the typed
`error.InvalidVersionNegotiation` when no common version exists.

- 0-RTT: `run-quic-0rtt` shows the full flow: the server issues a ticket with
  `issueSessionTicket`, the client caches it with
  `receiveAndCacheSessionTicket`, `Cache.beginEarlyData` returns the one-shot
  lease, and the second `connect` sets `resumption_now_ms`,
  `resumption_server_id` and `early_data` while the server sets
  `auto_resumption` and an `early_data` policy. Both sides report
  `early_data_status`. See `quic.zero_rtt`, the zero-RTT tests and
  [quicz_parity.md](quicz_parity.md). Accepted, rejected and not-offered
  outcomes are readable through `earlyDataStatus()` on HTTP/3 handshake
  clients/servers and on the H3 HTTP, WebSocket and WebTransport facades.
  `run-quic-0rtt-rejected` sets `early_data.accept = false`, verifies
  `.rejected` on both peers, and replays the PING over 1-RTT.
- 1-RTT key update: `EstablishedConnection.initiateKeyUpdate` rotates the send
  keys; receiving a peer update advances the local receive phase and, per
  RFC 9001 section 6.2, the local send phase before acknowledging. Read
  `localKeyUpdateCount()`, `peerKeyUpdateCount()` and
  `keyUpdateAwaitingAck()`. See `zig build run-quic-key-update`.
- Batched submission: `Connection.sendMany(packets)` sends one frame slice per
  QUIC packet and waits out pacing; `sendManyProgress` reports committed packet
  progress for resumable callers. See `zig build run-quic-batch-send`.
- DATAGRAMs: `sendDatagram(data)` submits an RFC 9221 DATAGRAM when the peer
  advertised `max_datagram_frame_size`; `receiveDatagram*` copies one into
  caller storage, and `stats()` reports sent/received/dropped counters plus
  queue depth. See `zig build run-quic-datagram-echo`.
- TLS trust: the low-level `quic.handshake.ClientOptions` leaves certificate
  verification disabled when `server_auth`, `system_store`, `system_environ`
  and a non-default `root_source` are all unset. URI-level facades (unified
  HTTP client/pool, WebSocket over H3, WebTransport) install platform roots
  automatically; raw `quic.handshake` callers and the low-level
  `http3.runtime.HandshakeClient.connectUri*`/`requestUri*` helpers require
  explicit trust, or can call
  `netz.quic.client_trust.applyPlatformRootDefault` before connecting. Use
  `applyPlatformRootDefaultBefore(..., deadline)` to include that setup in the
  same caller-owned deadline.
- One owner drives each connection; ACKs, timers and loss recovery are
  serviced by the receive path.
- RFC 10069 multipath: `Connection.addPath` opens an extra path,
  `sendPathNewConnectionId` binds a CID to it, and `sendOnPath` /
  `sendManyProgressOnPath` send on it. The visitor's
  `ReceivedPacketView.path_id` reports the carrying path; `quic.path.Scheduler`
  is a minimal round-robin/backup cursor. `pathStats(path_id)` snapshots one
  path's validation, local/peer status, wire counters, in-flight bytes,
  congestion window/availability, RTT, PTO backoff and ECN validation.
  `sendPathStatus` advertises a local backup/available hint, `pathStatus`
  reads the peer's requested status, and `nextSchedulablePath` skips
  unvalidated, abandoned and peer-backup paths. `openPath` registers a
  local-initiated path under the peer's MAX_PATH_ID and `acceptPath` registers
  a peer-initiated path under the local ceiling; `sendMaxPathId`,
  `peerMaxPathId` and `localMaxPathId` expose that negotiation.
  `peerPathsBlocked`/`peerPathCidsBlocked` read the peer's informational
  limits, `sendPathsBlocked`/`sendPathCidsBlocked` emit them, and
  `sendPathRetireConnectionId` retires a path-bound CID.
  `run-quic-multipath` splits one
  STREAM across path 0 and path 1; `run-quic-multipath -- --failover` sends the
  first half on path 1, calls `abandonPath`, and finishes on path 0. See
  [rfc10069_multipath_plan.md](rfc10069_multipath_plan.md) for the full
  lifecycle and acceptance evidence.
- Stream accounting: `sendStreamStats(stream_id)` reports bytes sent, the
  highest sent offset, the stream send limit/availability, a blocked marker,
  STOP/RESET state and the final size. `recvStreamStats(stream_id)` reports
  bytes received/read, the highest received offset, buffered availability,
  the receive limit/window, first-arrival time, final size, RESET and sent
  STOP state. Both return null for an unknown or already-retired stream.
- Connection accounting: `Connection.stats()` returns packet/byte counters
  (sent/received/lost), in-flight and congestion state, the effective and
  capped pacing rate, stream creation/active/closed-range counts, DATAGRAM
  counters and queue depth, RTT samples, recovery/PTO state, ECN and
  authentication failures, key-update counters, failed path validations, and
  packet-space/recovery-queue statistics; `lossRate()` derives lost/sent.

## 9. Deadline, close and error conventions

- Every blocking operation has `WithDeadline` (absolute awake-clock) and, for
  public APIs, `WithTimeout` (relative). A non-positive timeout returns
  `error.Timeout` before I/O; a wrong clock or expired deadline is rejected
  before state changes.
- Nested operations keep the earlier deadline instead of renewing it.
- Close semantics: H1/H2 send close-notify/GOAWAY; direct H3 sends
  CONNECTION_CLOSE(NO_ERROR). `closeWithTimeout` bounds shutdown output and
  still releases the transport when the budget expires.
- Graceful GOAWAY: `HandshakeServerSession.sendGoAway(id)` announces a
  shutdown bound (a client-initiated bidirectional stream ID);
  `HandshakeServerSession.serve` runs a bounded request loop and then sends
  the two-phase GOAWAY sequence. A client reads `peerGoAwayId()`, classifies
  unfinished streams with `goAwayRetryDisposition(stream_id)`
  (`safe_to_retry` means the peer guaranteed no processing) and must not
  reuse the connection (`isReusable()` is false). See
  `zig build run-http3-goaway`. A client can announce its own push-ID bound
  with `HandshakeClient.sendGoAway(push_id)`; the server observes it through
  `control.peer_goaway_id`. See `zig build run-http3-client-goaway`. HTTP/2
  exposes the same contract through
  `Connection.sendGoAway(last_stream_id, .no_error, debug_data)`,
  `peerGoAwayLastStreamId()`, `goAwayRetryDisposition(stream_id)` and
  `isReusable()`; see `zig build run-http2-goaway`. The client-side
  counterpart sends `sendGoAway(last_stream_id, error_code, debug_data)`; see
  `zig build run-http2-client-goaway`.
- HTTP/2 liveness: `Connection.ping(data)` sends an 8-byte PING and waits for
  its matching ACK; `pingWithTimeout`/`pingWithDeadline` bind the wait to one
  absolute budget. Control frames are serviced while waiting and application
  frames are retained in wire order up to `Limits.max_pending_ping_frames`.
  `readPing` acknowledges a peer PING and returns its payload;
  `pingProbePending` and `pingEnforcementStats` expose outstanding probes and
  peer PING enforcement counters.
- HTTP/2 stream control: `sendResetStream(stream_id, error_code)` submits
  RST_STREAM and `readResetStream*` returns the next peer reset as an owned
  payload; `sendWindowUpdate(stream_id, increment)` submits a manual
  WINDOW_UPDATE when the application owns credit accounting.
- Errors are module-level unions (for example `netz.http.Error`,
  `netz.websocket.Error`, `netz.webtransport.Error`). Protocol violations are
  distinct from transport unavailability, so fallback policies never treat
  TLS verification or certificate failures as "try another protocol".
- `error.CryptoBufferTooLarge` during a QUIC/H3 handshake means the peer's TLS
  flight exceeded `max_crypto_buffer` (256 KiB default). Raise it through
  `HandshakeClientOptions.nativeHandshake().max_crypto_buffer` or
  `HandshakeServerOptions.nativeHandshake().max_crypto_buffer` (equivalently
  the nested `handshake.handshake` field or the low-level QUIC option);
  storage grows with received data up to that bound.
- Slice sends follow the same deadline and close rules as contiguous sends.
  HTTP/3 reports the committed logical prefix so callers can retry only the
  suffix; the HTTP/2 session retains the pending capsule and resumes it with
  `resumeWriteWithTimeout`/`resumeWriteWithDeadline`.

## 10. Limits and defaults

The cross-protocol resource table lives in
[protocol_api_map.md](protocol_api_map.md). Common defaults:

| Resource | Default |
| --- | --- |
| HTTP body (unified facade) | 16 MiB; applies to buffered and streamed bodies, raise `http1_limits`/`http2_limits.max_body_bytes` or `http3.handshake.session.max_body_bytes` |
| HTTP/3 body override | `http3.handshake.session.max_body_bytes` |
| QUIC CRYPTO reassembly | 256 KiB (`max_crypto_buffer`) |
| QUIC 1-RTT datagram | Starts at 1200 bytes (`one_rtt.Config`); DPLPMTUD default-on for handshake connections (1472 ceiling), preconfigured transports opt in |
| WebSocket frame/message | 16 MiB |
| WebTransport | `Limits` session/stream/DATAGRAM queues; HTTP/2 `EndpointClient` bounds `max_sessions`/`max_queued_commands`, `EndpointServer` adds `max_pending_sessions`/`max_request_waiters`, and `EndpointListener` bounds `max_connections`/`max_pending_requests`/`accept_workers` |

## 11. Where to go next

- [protocol_api_map.md](protocol_api_map.md): ownership, deadlines, errors and
  known asymmetries for every protocol.
- [http-overview.md](http-overview.md): HTTP versions, unified APIs, defaults.
- [connect.md](connect.md): CONNECT-UDP/CONNECT-IP (MASQUE) across HTTP/1.1,
  HTTP/2 and HTTP/3.
- [http_protocol_policy.md](http_protocol_policy.md): H3/H2/H1 selection and
  fallback.
- [http_bodies.md](http_bodies.md), [http_streaming.md](http_streaming.md):
  uploads, duplex handles and streaming bodies.
- [websocket_stream_adapter.md](websocket_stream_adapter.md),
  [webtransport_parity.md](webtransport_parity.md),
  [quicz_parity.md](quicz_parity.md): protocol specifics.
- [webtransport_http2_capsules.md](webtransport_http2_capsules.md),
  [webtransport_application_protocol.md](webtransport_application_protocol.md),
  [webtransport_close_metadata.md](webtransport_close_metadata.md): HTTP/2
  capsule Sessions, application protocols and CLOSE metadata.
- [rfc10069_multipath_plan.md](rfc10069_multipath_plan.md): QUIC multipath
  lifecycle, normative audit and acceptance evidence.
- `examples/README.md`: all runnable examples and benchmark commands.
