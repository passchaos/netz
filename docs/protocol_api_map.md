# QUIC/HTTP/WebSocket/WebTransport API map

This is the entry point for choosing a transport and understanding its
ownership, deadline and limit contracts. Per-protocol parity documents remain
the feature authority; this page records the cross-protocol shape and the known
asymmetries.

## Entry points

| Layer | Client | Server / listener | Incremental I/O |
| --- | --- | --- | --- |
| QUIC | `quic.handshake.connect*` / `connectFrom*` | `quic.handshake.accept*`, `quic.runtime.Endpoint` | `one_rtt.Connection` streams and DATAGRAMs |
| HTTP | `http.Client`, `http.Pool`, `http.Connection` | `http1.runtime.Server`, `http2.runtime.Server`, `http3.runtime.HandshakeServer` | `http.Connection.startRequest`, `http.Pool.startRequest`, `RequestHandle` |
| WebSocket | `websocket.runtime` clients, `websocket.stream_connection` | runtime listeners/servers, caller-supplied byte streams | runtime message APIs, `stream_connection.Connection` |
| WebTransport | `webtransport.runtime.Client` / `EndpointClient` | `webtransport.runtime.Server` / `EndpointServer` | `Session`, stream IDs, DATAGRAMs, slice sends |
| WebTransport over HTTP/2 | `webtransport.h2.runtime.connect*` / `h2.EndpointClient` / `h2.ReconnectingEndpointClient` | `webtransport.h2.runtime.accept*` / `h2.EndpointServer` / `h2.EndpointListener` | capsule virtual streams, DATAGRAMs, slice sends |

`netz.http` is the unified HTTP facade. `netz.streaming.http1/http2/http3` are
aliases for the version-specific streaming owners, not another transport.

WebTransport exposes three client/server layers: `Client`/`Server` are the
protected single-session layer over an already-established HTTP/3 connection
(`ClientSession` is the explicit alias), `HandshakeClientSession`/
`HandshakeServer` add the QUIC/TLS handshake, and `EndpointClient`/
`EndpointServer` own multiple sessions over one endpoint. The HTTP/2 capsule
variant follows the same client/server/endpoint split under `webtransport.h2`.
`HandshakeClientSession.connectAttempt*` preserves a non-2xx Extended CONNECT
response for application inspection (`status()`/`headers()`/`body()`/
`responseHeader()`); `EndpointClient.openSessionAttempt*` returns the same
inspection through `OpenResult.rejected`. On the server,
`PendingSession.rejectWithBody` consumes the pending session and
returns the rejected request owner. The HTTP/2 endpoint mirrors this through
`EndpointClient.connectAttempt*` and `PendingRequest.rejectWithTimeout`. See
`run-webtransport-connect-rejected` and
`run-webtransport-h2-connect-rejected`.

WebSocket mirrors the same admission split: `Client.connectAttempt*` (HTTP/1.1
Upgrade), `H2Client.openAttempt*` (RFC 8441) and `H3Client.connectAttempt*`
(RFC 9220) preserve a final non-101/non-2xx response for `status()`/
`headers()`/`body()`/`trailers()` inspection, while the plain helpers keep their established
mapping (`InvalidResponse` on HTTP/1.1 and HTTP/3, `InvalidStatus` on HTTP/2).
Servers reject through `PendingUpgrade.reject`, `PendingH2Upgrade.rejectWithBody`
and the HTTP/3 `PendingUpgrade.rejectWithBody`; an HTTP/2 rejection resets only
that CONNECT stream and leaves the parent connection usable. See
`run-websocket-connect-rejected`, `run-websocket-h2-connect-rejected` and
`run-websocket-h3-connect-rejected`.

HTTP/3 has the same protected/handshake split: `runtime.Client`/`Server`
speak HTTP/3 over an established QUIC connection, while
`runtime.HandshakeClient`/`HandshakeServer` own the QUIC/TLS handshake. The
unified `netz.http` H3 route uses the handshake layer, and
`netz.streaming.http3.Server` aliases `runtime.Server`.

RFC 9298 CONNECT-UDP is an HTTP/3 (and HTTP/1.1/HTTP/2) extension rather than
a separate transport. `http3.connect_udp` owns the transport-neutral model,
the default MASQUE URI Template and Context ID framing. HTTP/3 entry points
are `HandshakeClient.openConnectUdp*` (blocking, including the template
forms) or the lower-level `startConnectUdp*`/`acceptConnectUdpResponse`, plus
`HandshakeServerSession.acceptConnectUdp*`/`connectUdpSession`; HTTP/1.1 and
HTTP/2 use `Client.openConnectUdp*` (including the `openConnectUdpDefault*`
default-path forms) and `Connection.acceptConnectUdp*`, with
`http3.connect_udp.relay.run` forwarding Context ID 0 DATAGRAM Capsules to a
caller-owned UDP socket. HTTP/1.1 requests use the absolute-form GET/Upgrade
mapping and require an `http` template in cleartext, `https` behind TLS. `http3.runtime.ConnectUdpDispatcherRelay` relays many
associations over one shared HTTP/3 `EndpointServer`; see
`run-http3-connect-udp-dispatcher`. RFC 9484 CONNECT-IP follows the same shape under
`http3.connect_ip`: `HandshakeClient.openConnectIp*` (blocking, including the
template forms) or the lower-level `startConnectIp*`/
`acceptConnectIpResponse`, plus `HandshakeServerSession.acceptConnectIp*`/
`connectIpSession`, keep the CONNECT stream attached for configuration
Capsules while Context ID 0 IP packets use QUIC DATAGRAMs. Shared endpoints
use `tryAcceptConnectIp*` and the poll/try session surface; see
`run-http3-connect-ip-dispatcher`. HTTP/1.1 and HTTP/2
require TLS and expose the same model through `Client.openConnectIp*`
(including the `openConnectIpDefault*` default-scope forms),
`Connection.acceptConnectIp*` and a capsule session whose `receiveEvent*`
returns `.capsule` and `.payload` events in arrival order. HTTP/1.1 uses the
Upgrade mapping; pin trust through the vail client's `server_verifier`. See
[CONNECT-UDP and CONNECT-IP](connect.md) for the full model, relays and
limits.

WebSocket follows the same version split: `Client`/`Server` are RFC 6455,
`H2Client`/`H2Server` are RFC 8441 over HTTP/2 (h2c or TLS/ALPN `h2`), and
`H3Client`/`H3Server` are RFC 9220 over HTTP/3 (the connection wrappers remain
under `websocket.runtime.h3`).

Scatter/gather message sends:

| Layer | Contiguous | Slice form |
| --- | --- | --- |
| WebSocket runtime | `sendText`/`sendBinary` | `sendTextSlices`/`sendBinarySlices` (compression-aware) |
| WebSocket stream adapter | `sendText`/`sendBinary` | `sendTextSlices`/`sendBinarySlices` via `write_slices_fn` |
| WebTransport H3 client/server sessions | `sendStream` | `sendStreamSlices` (borrowed slices) |
| WebTransport H2 session | `sendStreamWith*` | `sendStreamSlicesWith*` (zero-copy header + slices) |
| WebTransport H2 endpoint facades | `sendStreamWith*` | `sendStreamSlicesWith*` (staged command buffer; the reconnecting client and endpoint listener forward the same forms) |

All slice forms have `WithTimeout` and `WithDeadline` counterparts where the
contiguous form does; borrowed slices must outlive the call, including bounded
write retries.

Negotiation and lifecycle observation:

| Layer | Accessor | Meaning |
| --- | --- | --- |
| WebSocket H1/H2/H3 | `compressionNegotiated()` | RFC 7692 permessage-deflate was negotiated |
| HTTP/2 | `Connection.peerPriority(stream_id)`, `peerPriorityFieldValue(stream_id)` | Retained RFC 9218 signal and raw field value |
| HTTP/3 | `HandshakeServerSession.peerPriority(stream_id)` | Retained RFC 9218 signal, including a PRIORITY_UPDATE before HEADERS |
| WebSocket H1/H2/H3 | `selectedProtocol()` | Subprotocol selected by the opening handshake |
| WebSocket H1/H2/H3 | `closeSent()`, `closeReceived()` | Close handshake state |
| HTTP/2 / HTTP/3 | `peerGoAwayLastStreamId()` / `peerGoAwayId()`, `goAwayRetryDisposition(stream_id)` | Graceful shutdown bound and retry classification |

## Ownership

- One task owns a QUIC connection, HTTP/2 connection or HTTP/3 connection at a
  time. Response/body callbacks run on that owner; handlers never read the
  shared socket.
- `http.Client` owns a one-shot connection; `http.Connection` retains it for
  explicit reuse; `http.Pool` adds admission, idle reuse and shared H2/H3
  dispatchers. A `RequestHandle`/`StreamHandle` borrows its connection or pool.
- HTTP/3 direct connections are heap-stable `ConnectionValue.http3` owners.
  `Pool.Options.client` controls primary H1/H2/H3 leases; `Pool.Options.http3`
  controls the optional Alt-Svc dispatcher backend.
- `websocket.stream_connection` never owns the byte stream; the caller supplies
  `read_fn`/`write_fn`/`close_fn`. Runtime connections own their sockets.
  Optional slice callbacks (`write_slices_fn`, `write_slices_deadline_fn`)
  receive the encoded header plus borrowed payload slices.
- WebTransport `Session`, stream and DATAGRAM handles borrow the owning client
  or server connection. Close/terminal events remain owned until deinit.
  Scatter/gather stream sends (H3 `sendStreamSlices*`, H2 session
  `sendStreamSlices*`) borrow the caller's payload slices until the call
  completes, including bounded-write retries; the H2 endpoint command queue
  copies its input.

## Server endpoint composition

The HTTP/3 server, RFC 9220 WebSocket server and WebTransport server each
bind their own QUIC/TLS endpoint in the current public surface; there is no
shared UDP endpoint ALPN dispatcher yet. Run one endpoint per protocol and
share only immutable configuration (TLS identity, limits, resolver). Within
HTTP/2, `websocket.runtime.H2Server.accept` takes the existing
`http2.runtime.Connection`; that connection's frame reader still has one
owner. The unified `netz.http.Client`/`Pool` is the composition surface for
H1/H2/H3 selection, pooling, Alt-Svc and redirects; raw QUIC, WebSocket and
WebTransport keep their native entry points.

## Deadlines and cancellation

- Public `WithDeadline` forms take an absolute awake-clock timestamp;
  `WithTimeout` converts once at the boundary. Nested operations keep the
  earlier deadline rather than renewing it.
- QUIC receive loops use two spellings: `*WithTimeout` takes a relative
  `std.Io.Duration` and rejects a non-positive budget with `error.Timeout`;
  `*Timeout` (no `With`) takes `std.Io.Timeout`, which can also express
  `none` or an absolute deadline for supervisor loops.
- Reader-backed HTTP uploads compose source reads and network writes under one
  deadline. A canceled source read joins before borrowed storage is released.
- Bounded QUIC/H3 submission includes the endpoint send mutex and cooperative
  socket operation. Cancellation joins before borrowed packet storage is
  released. A completed send remains successful when its timer races it;
  progress forms retain a partial prefix before exposing the timeout/error.
  The [streaming guide](http_streaming.md) describes concurrent H3 DATA suffix
  retries and the development-path ownership contract.
- QUIC `trySendWithDeadline` / `trySendWithTimeout` bound one transactional
  submission. `sendManyProgressWithDeadline` / `sendManyProgressWithTimeout`
  report the protected and socket-visible packet prefix through caller-owned
  progress, including an error return. These entry points expose transport
  stalls to the owner; `sendWithDeadline` / `sendWithTimeout` also drive peer
  and timer progress while waiting for flow-control or congestion credit.
- Direct QUIC `sendStreamWithDeadline`, sliced STREAM sends, DATAGRAM sends,
  RESET/STOP and receive-credit output carry their original budget to socket
  submission. Their workers join before caller-owned payload/progress storage
  leaves scope. Stream bytes and payload counts retain a confirmed prefix on
  error; protected unsent packets still consume their packet numbers.
- `trySendDatagramsWithDeadline` and `trySendDatagramsWithTimeout` submit one
  bounded DATAGRAM window and clear `committed_count` before admission. They
  return pacing/congestion stalls to the endpoint owner without reading UDP.
  HTTP/3 CONNECT DATAGRAM waits keep pacing with that same reader, so peer
  CLOSE/STOP and buffered QPACK/stream work can be observed before retrying.
- HTTP/3 handshake selection uses `http3.preference_timeout` for the H3 probe
  under `prefer_http3`; TCP fallback keeps the original request deadline.
- `websocket.stream_connection` exposes deadline and relative-timeout forms
  when its transport supplies `read_deadline_fn`/`write_deadline_fn`;
  otherwise they return `error.DeadlineUnsupported`. Its
  `closeWithDeadline`/`closeWithTimeout` are resumable: a rejected or failed
  Close write leaves the connection open for the unbounded `close`.
  Runtime connections expose deadline forms directly.
- Close paths: H1/H2 send close-notify/GOAWAY; direct H3 `Connection.close()`
  sends CONNECTION_CLOSE(NO_ERROR). `closeWithDeadline`/`closeWithTimeout`
  bound that shutdown output with one awake-clock budget and still release the
  transport when the budget expires. `closeWithoutCloseNotify` retires locally
  without another socket write. Graceful GOAWAY observation is
  cross-protocol: H2 `Connection.peerGoAwayLastStreamId()` and H3
  `HandshakeClient.peerGoAwayId()`, plus `goAwayRetryDisposition(stream_id)`
  on both, classify whether an unfinished request may have been processed;
  `isReusable()` is false after a peer GOAWAY. HTTP/1 failed request reads keep
  a final-error path: `Connection.respondAndClose(response, deadline)` writes
  the status even when the exchange is unusable, forces `Connection: close`,
  drains bounded input and closes; `drainAndClose` assumes the response was
  already written.

## TLS server authentication

Trust configuration uses a different field spelling per transport, but the
precedence is the same: explicit verifier, then CA material, then a reusable
native store, then the selected root source.

| Transport | Field | Default behavior |
| --- | --- | --- |
| Unified HTTP (H1/H2) | `Client.Options.tls.server_verifier` / `ca_bundle` / `environ` / `system_store` / `root_source` | Platform roots verify the server. |
| Unified HTTP (H3, direct) | Same `tls.*` fields, inherited by an unset `http3.handshake.handshake` peer policy; explicit H3 trust is set under `http3.handshake.handshake`. | `tls.server_verifier` is inherited when H3 has no explicit peer policy; with no explicit trust material the client installs a platform-root verifier, matching H1/H2. |
| Unified HTTP Pool (Alt-Svc H3) | `Pool.Options.http3.handshake.handshake`; an unset peer policy inherits `Pool.Options.client.tls` | Same inheritance and platform-root default as the direct H3 route; empty connection IDs are generated per connection, so `.http3 = .{}` enables the backend. An active `Pool.Options.client.tls.ca_bundle` has no QUIC representation, so Alt-Svc H3 reports `error.UnsupportedH3TrustConfiguration` at `Pool.init` unless H3 trust is explicit. |
| WebSocket WSS | `ConnectOptions.vail_tls.server_verifier`, or `connectUriTls(..., TlsClientOptions.ca_bundle)` | Platform roots verify the server unless a verifier/CA bundle is supplied. |
| WebSocket over H3 | `websocket.runtime.h3.UriConnectOptions.h3.handshake.server_auth` / `system_store` / `system_environ` / `root_source` | URI connects install platform roots when no explicit QUIC trust material is set; low-level session connects keep the explicit-configuration contract. |
| WebTransport / direct QUIC | `HandshakeClientOptions.handshake.server_auth` (`pinned_ecdsa_p256_public_key`, `verify_trust`), `system_store`, `system_environ`, `root_source` | The low-level QUIC handshake verifies only when one of these is set. `webtransport.runtime.EndpointClient` URI connects install platform roots by default; the lower-level session and address helpers, and `http3.runtime.HandshakeClient.connectUri*`/`requestUri*`, require explicit configuration. The unified `netz.http.Client` H3 route also installs platform roots automatically. |

Client certificates use `.tls.client_identity` on the unified HTTP client and
`http3.handshake.handshake.client_identity` on raw H3; QUIC servers require
one with `handshake.client_auth` and expose the authenticated chain through
`peerCertificates()`.

A pinned ECDSA P-256 key (`pinned_ecdsa_p256_public_key`) checks possession and
the certificate public key without a CA chain; it does not replace hostname
policy for general WebPKI deployments. `tls.verify_host = false` is a TCP TLS
compatibility opt-out: QUIC native-store verification always checks the
certificate identity, so supply an explicit `server_auth` verifier when a
custom QUIC policy is required.

A TCP `ca_bundle` cannot be converted into the QUIC trust representation. When
it is the active TCP policy without explicit H3 trust, `prefer_http3` keeps the
request on TCP and `http3_only` fails at `Client.init` with
`error.UnsupportedH3TrustConfiguration`; set `http3.handshake.handshake`
(`server_auth`, `system_store`, `system_environ`, or `root_source`) to enable
H3 for private CAs.
TCP `server_verifier` takes precedence over `ca_bundle`; H3 inherits that
verifier when its peer policy is unset even if an inactive bundle is present.

## Bounded resources

| Resource | Default / owner |
| --- | --- |
| QUIC CRYPTO reassembly | 256 KiB per encryption level (`max_crypto_buffer`); storage grows with received data up to that limit |
| QUIC handshake datagram | 1200 bytes (minimum path MTU) |
| QUIC 1-RTT send datagram | Starts at 1200 bytes; DPLPMTUD default-on for handshake connections probes to 1472 (IPv4) or the peer's `max_udp_payload_size`; `setApplicationDatagramSize` caps the probe and raises the socket cap |
| QUIC endpoint datagram | 65,535 bytes generic; H3 facade 4096 (socket/receive cap) |
| HTTP body | 16 MiB per request/response in the unified facade |
| HTTP head | 64 KiB H1; protocol-specific H2/H3 limits |
| WebSocket | `max_frame_bytes`/`max_message_bytes`, 16 MiB defaults |
| WebTransport | Session/stream/DATAGRAM queues and flow-control limits in `Limits`; HTTP/2 endpoint clients, servers and listeners bound sessions, pending requests, queued commands and accept workers independently |

Raising the HTTP body limit for H3 requires
`http3.handshake.session.max_body_bytes`; H1/H2 use
`http1_limits.max_body_bytes`/`http2_limits.max_body_bytes`.

Large certificate chains can exceed the 256 KiB handshake CRYPTO budget and
surface `error.CryptoBufferTooLarge`. Raise `max_crypto_buffer` on the QUIC
handshake client/server options (H3 clients:
`options.nativeHandshake().max_crypto_buffer`); the limit does not grow
automatically.

## Error taxonomy

- `error.Timeout` means an operation deadline or configured phase budget
  expired. `error.Canceled` means the caller canceled the operation.
- `error.RequestBodyReadFailed` is a source failure, distinct from a transport
  failure. HTTP retries/fallback require an explicitly replayable body source.
- `error.WebTransportNotNegotiated` means the peer did not negotiate the
  requested WebTransport capability. `UnsupportedWebTransportOption` means the
  selected adapter cannot honor a caller option at all.
- `error.HandshakeSendFailed` means the client could not submit its final
  protected Handshake flight; the connection is not established.
- TLS verification, certificate and client-identity failures are never treated
  as transport unavailability for protocol fallback.

## Known asymmetries

| Item | Current state |
| --- | --- |
| H3 options nesting | `http3.handshake.handshake` still stores the native QUIC/TLS options, but `nativeHandshake()`/`sessionOptions()` provide flat mutable access on both the unified HTTP and raw H3 option structs. |
| WebSocket byte-stream deadlines | Optional transport callbacks enable bounded receive/send/close and relative-timeout forms; two-slice writes avoid payload copies for unmasked server frames. Runtime connections additionally expose arbitrary-slice `sendTextSlices*`/`sendMessageSlices*` forms. Without deadline callbacks the bounded forms report `DeadlineUnsupported`. |
| WebSocket send-only close | HTTP/1, HTTP/2 and HTTP/3 expose `sendClose` without waiting for the peer; `closeSent()`/`closeReceived()` report both directions and `parseClosePayload` reads the wire code/reason. HTTP/3 additionally completes the handshake through `closeWithTimeout`, which surfaces in-flight application frames as `CloseHandshakeEvent.application` so one call can drain and close; the reply echoes the received code/reason because H3 services Close automatically. See `run-websocket-close` and `run-websocket-h3-close-drain`. |
| WebSocket frame reception | HTTP/1 and HTTP/2 distinguish `receiveFrame` (returns control frames) from `receiveFrameAuto` (services Pong/Close replies); see `run-websocket-close` and `run-websocket-h2-close-auto`. HTTP/3 always services automatic replies; its `receiveFrameAuto*` forms alias the plain forms so generic call sites stay source-compatible. |
| WebTransport H2 key update | HTTP/3 and HTTP/2 WebTransport expose `initiateKeyUpdate` and local/peer key-update counters on sessions, endpoint clients, endpoint servers and `EndpointListener` handles. The HTTP/2 rotation is connection-wide and shared by every multiplexed session; cleartext reports zero counters and `initiateKeyUpdate` returns `error.PostHandshakeTlsUnavailable`. See `run-webtransport-key-update`, `run-webtransport-h2-key-update` and `run-quic-key-update`. |
| WebTransport H2 reconnecting metadata | TLS metadata accessors live on `Session`, `EndpointClient`, `EndpointServer` and pending requests. The reconnecting facade owns generation state and does not expose metadata directly; use the non-reconnecting endpoint when channel binding or certificate inspection is required. |
| WebTransport H2 tunnel vs duplex | The tunnel form pairs client `connectWith*`/`connectAttemptWith*` with server `readRequestWith*` + `acceptWith*` (pending consumed by value); the duplex form pairs client `connectDuplexWith*`/`connectDuplexAttemptWith*` with server `readDuplexRequestWith*` + `acceptDuplexWith*` (pending owner passed by pointer). Both return the same owning `Session`. A peer CLOSE is delivered as `.closed` with its code and reason; the tunnel session acknowledges it with code 0 and an empty reason and becomes terminal, while a duplex session FINs its own send direction without a CLOSE capsule, so the closing peer observes the FIN-derived code 0 and empty reason. See `run-webtransport-h2-capsule-echo`, `run-webtransport-h2-duplex-close` and [HTTP/2 capsules](webtransport_http2_capsules.md). |
| WebTransport H3 per-session metadata | Multiplexed HTTP/3 session methods borrow their owner, so connection metadata is read from the same `EndpointClient` that owns the session; `stableId` and `remoteAddress` are also forwarded with an explicit client argument. HTTP/2 `Session` embeds its connection and exposes metadata directly. |
| HTTP peer address | Buffered server requests expose the accepted peer as `http1.Request.from` and `http2.runtime.OwnedRequest.from`; H1 `RequestHead.from`, pull-body `Head.from` and streaming `Request.from`, plus H2 `StreamingRequestHead`/`StreamingRequest.from`, cover batch and streaming shapes, and HTTP/3 `OwnedHandshakeRequest.from` carries the QUIC source address. `http.Connection.peerAddress()`, `http1.runtime.Client.peerAddress()` and the H1/H2 `Connection.peerAddress()` accessors report the remote transport peer. TCP accessors and request `from` fields are optional: Unix streams and unavailable native client queries return null. [Peer address contracts](peer_addresses.md) cover POSIX/Windows support, proxy tunnels and QUIC migration. |
| HTTP/3 CONNECT DATAGRAM progress | Owned and caller-buffer receives validate owner, budget, stream association and negotiation before protocol callbacks. Batch counts reset before rejection and retain only the completed prefix on later errors. Buffered inspection is nonblocking; maintenance and waits keep one absolute deadline. [DATAGRAM contracts](http3_datagrams.md). |
| WebTransport operation admission | Owning H3 Session operations admit callback and socket ownership before buffered control or lifecycle cleanup. DATAGRAM and stream relative receive forms share their deadline implementation; blocking stream readers validate ownership before buffered delivery or reader-mode claims. Incremental read/poll requires nonempty storage before lifecycle or event consumption. Rejected batches clear per-call progress while preserving caller buffers. [Operation ownership](webtransport_operation_admission.md). |
| WebTransport endpoint rejection | `EndpointServer.reject` submits a header-only final response without blocking the shared endpoint, so it carries no DATA or trailers. Use the handshake-layer `PendingSession.rejectWithBody`/`PendingHandshakeSession.rejectWithBody` when the rejection needs a bounded entity. Clients inspect either shape through `OpenResult.rejected` or the handshake attempt. See `run-webtransport-endpoint-rejected`. |
| WebTransport application protocol | HTTP/2 `applicationProtocol()` returns the decoded selected identifier as `[]const u8` on runtime Sessions and endpoint client/server/listener `Accepted` values; HTTP/3 returns a validated `application_protocol.String` whose `eql` decodes RFC 9651 escapes. Plain identifiers compare identically; escaped identifiers need the transport-specific comparator. Configure H3 with `Limits.application_protocols` and H2 with `ClientOptions.protocols`/`ServerOptions.protocols`; see `run-webtransport-application-protocol`. |
| Pool Alt-Svc fallback | A setup failure can use TCP without rewinding; a started request keeps method/replay gating. |
| Targeted stream events | QUIC blocking `receiveStreamId*` rejects local unidirectional receive targets. WebTransport `readStreamId*` also reports sending-side STOP, including while a whole reader owns the receive data. [Target and event contracts](stream_target_events.md). |
| QUIC anti-amplification | The server plans the largest unacknowledged CRYPTO prefix that fits the allowance and advances the delivered range from client ACKs; client PTO probes run on an independent timer. |

The full QUIC suite includes real-UDP timing tests that can rotate under heavy
host load; each observed failure passes in isolation. Migration-path tests skip
when the host does not configure a `127.0.0.0/8` alias.

## Verification entry points

- Protocol suites: `zig build test-http`, `test-http1`, `test-http2`,
  `test-http3`, `test-quic`, `test-websocket`, `test-webtransport`; the public
  package surface is `test-package`, and `test-compile` compiles both test
  roots without running them. `test-lib` runs the whole library in one binary;
  on a heavily loaded host its real-UDP and tight-timing tests can rotate, so
  triage with the protocol-scoped steps first.
- Bounded fuzz corpus replays: `zig build fuzz-parsers`, `fuzz-stateful`,
  `fuzz-http1-connection`, `fuzz-http1-tls-connection`,
  `fuzz-http2-connection`, `fuzz-http2-tls-connection`,
  `fuzz-http3-connection`, and `fuzz-webtransport-endpoint`. Add `--fuzz=N`
  for coverage-guided runs.
- Performance baselines: `bench-http1-pipeline`, `bench-http1-body`,
  `bench-http2-h2c`, `bench-quic-handshake-stream`,
  `bench-webtransport-stream`, and `bench-webtransport-datagram` (ReleaseFast,
  same-application-shape loopback). Recent numbers and variance notes live in
  `docs/evidence/protocol_review/`.
- The pass-by-pass review ledger and archived logs live in
  `docs/evidence/protocol_review/`.

See [HTTP overview](http-overview.md), [HTTP streaming](http_streaming.md),
[direct H3](http_direct_h3.md), [WebSocket adapter](websocket_stream_adapter.md),
[WebTransport parity](webtransport_parity.md) and
[QUIC parity](quicz_parity.md) for protocol-specific details.
