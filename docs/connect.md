# CONNECT-UDP and CONNECT-IP (MASQUE)

MASQUE turns one HTTP request into a long-lived tunnel for unreliable
payloads. Netz implements both standardized methods:

| Method | RFC | Payload | Typed model |
| --- | --- | --- | --- |
| CONNECT-UDP | RFC 9298 | UDP datagrams | `http3.connect_udp` |
| CONNECT-IP | RFC 9484 | IPv4/IPv6 packets | `http3.connect_ip` |

Both share the same shape: a normal HTTP request establishes the association,
then payloads travel as HTTP Datagrams while reliable control data travels as
Capsules on the request and response streams. The protocol model is
transport-neutral; the version-specific runtimes only differ in negotiation
and framing.

## 1. Mental model

- The request target names what the proxy should reach. The default URI
  Template is `/.well-known/masque/udp/<host>/<port>/` for CONNECT-UDP and
  `/.well-known/masque/ip/<target>/<ipproto>/` for CONNECT-IP.
- Context ID 0 carries the payload: one UDP datagram or one IP packet.
  Unknown Context IDs are skipped; malformed Context Datagrams abort the
  association (`H3_MESSAGE_ERROR` on HTTP/3, stream reset on HTTP/2, connection
  abort on HTTP/1.1).
- CONNECT-UDP enforces the 65,527-byte UDP ceiling. CONNECT-IP accepts
  ordinary IPv4 and non-jumbogram IPv6 packets up to 65,575 bytes.
- A successful response is 2xx with `Capsule-Protocol: ?1` and no
  `Content-Length`. A non-2xx response rejects the association. On HTTP/2 and
  HTTP/3 that surfaces as `error.InvalidStatus` and the connection itself
  remains usable; the HTTP/1.1 Upgrade mapping instead reports
  `error.InvalidResponse` and aborts the byte stream, so the client must
  reconnect for later requests. CONNECT-IP additionally requires an encrypted
  transport. See `run-http1-connect-udp-denied`, `run-http1-connect-ip-denied`,
  `run-http2-connect-udp-denied`, `run-http2-connect-ip-denied`,
  `run-http3-connect-udp-denied` and `run-http3-connect-ip-denied`.

Applications still own target resolution, authorization, and forwarding
policy. The library validates protocol shape and framing; it does not decide
which targets are allowed.

## 2. Protocol model

`http3.connect_udp` provides:

- `Target{host, port}` with strict validation (empty host, port 0, zone IDs
  and malformed IPv6 literals are rejected).
- `UriTemplate.compile("https://proxy/.well-known/masque/udp/{target_host}/{target_port}/")`
  for deployment-specific templates. The RFC 9298 Level-3 subset (simple,
  form-query, continuation) is accepted; reserved, fragment, label,
  path-segment and explode forms fail at compile time.
- `ContextDatagram` parse/encode for generic 62-bit Context IDs.
- `CapsuleSession` and `Session` adapters used by the H1/H2 and H3 runtimes.

`http3.connect_ip` provides:

- `Scope{target, ip_protocol}` for wildcard (`*`), DNS/reg-name, IPv4 prefix,
  IPv6 prefix, and IP protocol number requests.
- `capsules.writeAddressRequestInto`/`parseAddressRequest`,
  `writeAddressAssignInto`/`parseAddressAssign`, and
  `writeRouteAdvertisementInto`/`parseRouteAdvertisement`.
- `ConfigurationState` for the cross-Capsule rules a stateless codec cannot
  enforce: request-ID lifetime uniqueness, bounded assignment/route
  snapshots, empty-list withdrawal, and two-phase local commit across timed
  writes. Bind it on both sides; it must outlive the Session.
- `parseIpPacket`/`IpPacket` for allocation-free IPv4/IPv6 header inspection
  and `Scope.packetDecision` for allow/deny/DNS/reassembly classification.

## 3. Transport mappings

| Transport | Request | Payload plane | Control plane | CONNECT-IP |
| --- | --- | --- | --- | --- |
| HTTP/1.1 | Absolute-form GET + `Upgrade: connect-udp`/`connect-ip`, validated 101 | DATAGRAM Capsules on the upgraded stream | Same stream | TLS required; template scheme `https` |
| HTTP/2 | Extended CONNECT with `:protocol` | DATAGRAM Capsules on the CONNECT stream | Same stream | TLS required; template scheme `https` |
| HTTP/3 | Extended CONNECT with `:protocol` | QUIC DATAGRAM frames | CONNECT stream stays attached | QUIC/TLS always |

HTTP/1.1 cleartext CONNECT-UDP uses an `http` template scheme; behind TLS the
scheme is `https`. HTTP/2 and HTTP/3 always use `https` in the template
because the Extended CONNECT `:scheme` is `https` even when h2c carries the
connection.

Client entry points:

| Transport | CONNECT-UDP | CONNECT-IP |
| --- | --- | --- |
| HTTP/1.1 | `Client.openConnectUdp*` | `Client.openConnectIp*` |
| HTTP/2 | `Connection.openConnectUdp*` | `Connection.openConnectIp*` |
| HTTP/3 | `HandshakeClient.startConnectUdp*` + `acceptConnectUdpResponse` | `HandshakeClient.startConnectIp*` + `acceptConnectIpResponse` |

Server entry points:

| Transport | CONNECT-UDP | CONNECT-IP |
| --- | --- | --- |
| HTTP/1.1 | `Connection.readConnectUdpRequest*`, `acceptConnectUdpDefault`/`ForTarget` | `Connection.readConnectIpRequest*`, `acceptConnectIpDefault`/`ForScope` |
| HTTP/2 | `Connection.readConnectUdpRequest*`, `acceptConnectUdpDefault`/`ForTarget` | `Connection.readConnectIpRequest*`, `acceptConnectIpDefault`/`ForScope` |
| HTTP/3 | `HandshakeServerSession.acceptConnectUdp*` + `connectUdpSession` | `HandshakeServerSession.acceptConnectIp*` + `connectIpSession` |

HTTP/3 servers additionally expose one-attempt `tryAccept*` forms for
dispatcher-bound `EndpointServer` sessions.

## 4. Client flow

HTTP/3 CONNECT-UDP:

1. Set `.enable_connect_protocol = true` and `.h3_datagram = true` in
   `http3.Settings` on both ends.
2. `openConnectUdp(target, authority, storage)` (or the `WithTimeout`,
   `WithDeadline`, `WithTemplate` and `WithTemplateWithTimeout/WithDeadline`
   forms) starts the request, drives the connection until the detached
   response head arrives, validates it and returns the ready session.
3. The returned `ConnectUdpClientSession` exposes `send*`/`receive*` for
   Context ID 0 payloads.
4. To interleave other requests while the response is outstanding, use
   `startConnectUdp*`, poll `pollDetachedResponseHead` while servicing
   connection timers, then adopt the 2xx with `acceptConnectUdpResponse`.

HTTP/3 CONNECT-IP keeps the CONNECT stream attached for configuration
Capsules. `openConnectIp*`/`openConnectIpWithTemplate*` drive the attached
response reader and return the ready session; the lower-level
`startConnectIp*` + `receiveResponseEventWithDeadline` + `acceptConnectIpResponse`
split remains for interleaved work. The returned session exposes both planes:
`sendCapsule*`/`receiveCapsule*` and `send*`/`receive*`.

HTTP/1.1 and HTTP/2 return a capsule session directly from
`openConnectUdp*`/`openConnectIp*`. Their `openConnectUdpDefault*`/
`openConnectIpDefault*` forms expand the standards-defined default path from
the target and authority; the template forms remain for custom deployment
routes. CONNECT-IP sessions report both planes as one ordered event stream:
`receiveEvent*` yields `.capsule` or `.payload`.

The minimal HTTP/3 client exchange:

```zig
var udp = try client.openConnectUdpWithTimeout(
    .{ .host = "192.0.2.53", .port = 53 },
    "proxy.example",
    &path_storage,
    .fromSeconds(5),
);
try udp.sendWithTimeout(payload, .fromSeconds(5));
var echoed = try udp.receiveIntoWithTimeout(
    &response_buffer,
    .fromSeconds(5),
);
```

The HTTP/2 equivalent uses the default-path helper:

```zig
var udp = try connection.openConnectUdpDefaultWithTimeout(
    .{ .host = "192.0.2.53", .port = 53 },
    "proxy.example",
    &path_storage,
    .fromSeconds(5),
);
```

The CONNECT-IP equivalent carries configuration Capsules beside datagrams:

```zig
var ip = try client.openConnectIpWithTimeout(
    .{ .target = "192.0.2.0/24", .ip_protocol = 6 },
    "proxy.example",
    &path_storage,
    .fromSeconds(5),
);
try ip.sendCapsuleWithDeadline(address_request, deadline);
try ip.sendWithDeadline(packet, deadline);
```

For a custom deployment route, compile a template and call the template form
(`openConnectUdpWithTimeout(template, target, variables, ...)`).

## 5. Server flow and relays

HTTP/1.1 and HTTP/2 sessions support the shared, policy-neutral relay:

```zig
const result = try netz.http3.connect_udp.relay.run(
    netz.http2.runtime.ConnectUdpSession,
    io,
    &accepted.session,
    &relay_socket,
    &target_address,
    &session_storage,
    &udp_storage,
    .{ .deadline = deadline, .max_forwarded_datagrams = 4 },
);
```

`relay.run` keeps one owner of the HTTP reader, filters UDP packets whose
source is not the authorized target, preserves empty datagrams, and reports
typed end reasons (`session_closed`, `canceled`, `deadline`, `datagram_limit`)
plus directional/drop counters. The caller owns the UDP socket, the target,
and the Session.

HTTP/3 blocking receives own QUIC endpoint progress, so `relay.run` returns
`error.DispatcherRequired`. Shared-endpoint servers use
`http3.runtime.ConnectUdpDispatcherRelay` instead: register an accepted
association with its socket and target, pump the dispatcher, and finish the
response half after the relay-closed event. It keeps `EndpointServer` as the
only UDP reader and bounds active relays, queued target datagrams, and
per-relay turn budgets. See `run-http3-connect-udp-dispatcher`.

CONNECT-IP shared endpoints use the same one-attempt discipline without a
relay registry: `tryAcceptConnectIp`/`tryAcceptConnectIpForScope` on the
endpoint session, `pollReceiveCapsule`/`pollReceiveInto` for both planes,
`trySendCapsule`/`trySend` for both directions, and `observePeerFinished` +
`tryCloseWrite` for the response half. See
`run-http3-connect-ip-dispatcher`.

## 6. Lifecycle and limits

- CONNECT-UDP: `max_udp_payload_size` is 65,527 bytes; the H3 facade caps a
  datagram at 4,096 bytes by default through its QUIC DATAGRAM receive limit.
- CONNECT-IP: configuration Capsule values are bounded to 256 KiB; the
  `ConfigurationState` limits bound request histories, assigned prefixes, and
  advertised routes.
- `WithDeadline` forms take an absolute awake-clock timestamp; `WithTimeout`
  converts once at the boundary. Nested operations keep the earlier deadline.
- Close the write half with `closeWrite`. Dispatcher-owned H3 sessions use
  the nonblocking forms instead: `trySend` on both session types, plus
  `trySendCapsule`/`tryCloseWrite` on CONNECT-IP.

### Rejection behavior

A denied association is not a transport failure. The blocking helpers return
`error.InvalidStatus`; the connection remains usable unless the upgrade
mapping itself is consumed.

| Transport | Denied response | Client result | Reuse |
| --- | --- | --- | --- |
| HTTP/1.1 Upgrade | non-101 | `error.InvalidResponse` | No: the failed upgrade aborts the byte stream |
| HTTP/2 Extended CONNECT | non-2xx | `error.InvalidStatus` | Yes: only the CONNECT stream is aborted |
| HTTP/3 CONNECT-UDP (detached) | non-2xx | `error.InvalidStatus` | Yes: the request stream is reset |
| HTTP/3 CONNECT-IP (attached) | non-2xx | `error.InvalidStatus` | Yes: the request stream is reset |
| WebTransport H2/H3 | non-2xx | `connectAttempt.status()`/`body()` | Yes: the attempt owns the rejected response |

Servers deny with `HandshakeServerSession.sendResponse` (H3),
`Connection.rejectExtendedConnectWithBody` (H2), or
`PendingSession.rejectWithBody`/`PendingRequest.rejectWithTimeout`
(WebTransport). The pending objects are consumed by a successful rejection.

## 7. Runnable examples

| Scenario | Command |
| --- | --- |
| CONNECT-UDP over HTTP/1.1 Upgrade | `zig build run-http1-connect-udp` |
| CONNECT-UDP over HTTP/2 Capsules | `zig build run-http2-connect-udp` |
| CONNECT-UDP over HTTP/3 DATAGRAMs | `zig build run-http3-connect-udp` |
| CONNECT-IP over TLS HTTP/1.1 | `zig build run-http1-connect-ip` |
| CONNECT-IP over TLS HTTP/2 | `zig build run-http2-connect-ip` |
| CONNECT-IP over HTTP/3 | `zig build run-http3-connect-ip` |
| CONNECT-UDP shared-endpoint dispatcher | `zig build run-http3-connect-udp-dispatcher` |
| CONNECT-IP shared-endpoint dispatcher | `zig build run-http3-connect-ip-dispatcher` |
| CONNECT-UDP denial and reuse | `zig build run-http2-connect-udp-denied` / `zig build run-http3-connect-udp-denied` |
| CONNECT-UDP denial and reconnect (H1.1 Upgrade) | `zig build run-http1-connect-udp-denied` |
| CONNECT-IP denial and reconnect (TLS H1.1 Upgrade) | `zig build run-http1-connect-ip-denied` |
| CONNECT-IP denial and reuse | `zig build run-http2-connect-ip-denied` / `zig build run-http3-connect-ip-denied` |
| WebTransport rejection | `zig build run-webtransport-h2-connect-rejected` / `zig build run-webtransport-connect-rejected` |

Each example is a local client/server pair with a loopback UDP echo target or
an in-process IP packet exchange, so no external network access is required.

## 8. Verification

- Real regressions: `zig build test-http1`, `test-http2`, `test-http3`.
- Independent interop gates (offline-locked): `interop-connect-udp-hyper`
  (HTTP/1.1 and HTTP/2), `interop-connect-udp-h3` and
  `interop-connect-ip-h3` (h3/Quinn).
- Capsule framing contracts: [http3_datagrams.md](http3_datagrams.md).
- Feature ledger: [hyper_parity.md](hyper_parity.md) and
  [quicz_parity.md](quicz_parity.md).
