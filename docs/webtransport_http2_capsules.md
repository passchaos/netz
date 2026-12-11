# HTTP/2 WebTransport Capsule protocol foundation

`webtransport.h2` provides the Capsule wire layer from
[draft-ietf-webtrans-http2-15](https://www.ietf.org/archive/id/draft-ietf-webtrans-http2-15.html).
It adds HTTP/2 virtual-stream STREAM/FIN, RESET_STREAM, STOP_SENDING,
MAX_STREAM_DATA and STREAM_DATA_BLOCKED to the existing DATAGRAM, session
CLOSE/DRAIN and session flow-control capsules. These are separate from native
HTTP/3 WebTransport stream association headers.

```zig
var storage: [128]u8 = undefined;
const capsule = netz.webtransport.h2.Capsule{ .stream = .{
    .id = 4,
    .data = "hello",
    .fin = true,
} };
const wire = try capsule.writeInto(&storage);
const decoded = try netz.webtransport.h2.Capsule.parse(wire);
```

STREAM type `0x190b4d3c` carries data without FIN and `0x190b4d3b` carries FIN.
RESET_STREAM includes a 32-bit application error encoded as a QUIC varint and
the Reliable Size; its relationship to delivered data belongs to the future
virtual-stream state machine. Known payloads enforce field cardinality and
trailing-byte rules. Whole-capsule parsing distinguishes an incomplete envelope
from a malformed complete payload. Writers preflight the complete output and
retain caller storage or an existing list prefix on validation failure and OOM.
PADDING writers emit only zero bytes; readers permit non-zero received padding
as allowed by the draft. Application stream identifiers retain all 62 bits,
and application error codes cannot exceed 32 bits.

`h2.Reader` consumes capsules across arbitrary HTTP/2 DATA fragmentation. Its
caller retains a slice which advances only for successfully consumed bytes:

```zig
var reader = netz.webtransport.h2.Reader.init(allocator, max_payload_bytes);
defer reader.deinit();
var remaining: []const u8 = data_fragment;
while (try reader.next(&remaining)) |capsule| {
    // Payload aliases the Reader until the next call or deinit.
    try process(capsule);
}
```

Unknown capsules and padding are skipped without payload allocation, including
64-bit declared lengths split over multiple DATA fragments. Known capsules
reserve at most the caller's payload quota. An oversized declaration fails
before body allocation; allocation failure preserves the decoded envelope and
leaves the slice at the first unconsumed body byte for retry. A malformed
payload remains a terminal parser failure, while clean CONNECT FIN is accepted
only between complete capsules. CLOSE reason validation retains the existing
UTF-8 and 1024-byte rules.

Validation uses independent fixed wire vectors, every stream-ID/varint
boundary, every byte split in an encoded stream capsule, exact output and OOM
boundaries, unknown/padding skips and terminal parser failure. The existing
cross-protocol parser fuzz target now includes the HTTP/2 wire parser and
fragmented Reader alongside five new structured seeds and deterministic
mutations. Run:

```sh
zig build test-lib -Dtest-filter='WebTransport HTTP2' --summary all
zig build fuzz-parsers --summary all
```

The virtual-stream `h2.State` now enforces direction/initiator ownership,
cumulative implicit opening, session and per-stream data credit, duplicate
FIN/reset/STOP rejection and exact RESET Reliable Size. Output preparation is
separate from commit so a failed Capsule submission cannot advance stream
offsets or grants. Equal MAX values are permitted for this HTTP/2 wire family;
decreasing values fail. Retirement requires terminal directions and consumed
receive data, then folds IDs into compact per-type closed prefixes. A 1024-
stream sequential churn regression leaves no live entries or sparse ranges.

HTTP/2 supports the seven draft-15 SETTINGS codepoints. `Limits.webtransport`
advertises capability and initial credit; capability requires Extended CONNECT
opt-in. `Connection.peerWebTransportSettings()` returns only values whose ACK
was completely sent. `localWebTransportSettings()` returns only locally sent
values acknowledged by the peer. Callers capture those value snapshots at
CONNECT request/acceptance; later updates cannot mutate the copies. Dynamic
updates preserve the old acknowledged value until ACK and reject overlapping
unacknowledged SETTINGS transactions. A blocked submission retires connection
reuse while keeping the old local sent/acknowledged snapshots.

`webtransport.h2.runtime` now establishes an HTTP/2 WebTransport Session over
TLS with negotiated `h2`. The client waits for acknowledged
SETTINGS_ENABLE_CONNECT_PROTOCOL and SETTINGS_WT_ENABLED state before opening
Extended CONNECT. The server validates HTTPS CONNECT metadata and the existing
Origin policy, negotiates WT-Available-Protocols/WT-Protocol, and returns
stream-scoped 400, 403, or 405 rejection where admission fails. Invalid
requests do not retire healthy sibling streams.

`connectAttemptWith{Timeout,Deadline}` preserves a complete non-2xx response
for application policy: status, response headers, bounded DATA and trailers
remain owned until `deinit`. `requireAccepted` transfers an accepted Session
and otherwise returns `SessionRejected` without destroying the inspection
surface. Accepted Sessions retain their response headers after that transfer.
On the server, `PendingSession.rejectWith{Timeout,Deadline}` sends status,
headers, body and trailers under the caller's single original budget; the
connection remains usable for the next CONNECT.

The duplex form has the same admission shape. `readDuplexRequestWith{Timeout,
Deadline}` returns a `PendingDuplexSession`; `acceptDuplexWith{Timeout,
Deadline}` applies the same Origin, WebTransport-Init and application-protocol
policy and transfers the routed stream into the shared `Session`.
`rejectDuplexWith{Timeout,Deadline}` streams a complete rejection entity under
one budget, resets only that CONNECT stream, and leaves sibling Sessions
usable; `PendingDuplexSession.deinit` releases an undecided request.

WebTransport-Init is parsed as an RFC 8941 Dictionary across all field lines.
Known `u`, `bl`, and `br` members require non-negative Integers, unknown valid
members and parameters are ignored, duplicate keys use the final member, and
the result takes the greater of the per-Session field and the correct
acknowledged SETTINGS snapshot. RFC 9651-only Date and Display String values
remain invalid for this RFC 8941 field. `initial_receive_stream_data` provides
a typed client/server option for emitting the header without caller-managed
wire text.

The owning `h2.Session` carries virtual streams, reliable datagrams, DRAIN and
CLOSE, reset/stop signals, credit updates, and per-Session TLS exporter
contexts over the CONNECT DATA stream. Payload events remain valid until the
next public receive call. Flow-control waits retain unrelated events in bounded
queues, while interrupted writes retain their capsule header and payload
progress and resume only the uncommitted suffix before virtual-stream
accounting advances. `sendStreamSlicesWith{Timeout,Deadline}` writes the
encoded capsule header and borrowed payload slices directly (no payload copy);
the caller keeps those slices valid until the write completes. The client and
server endpoint command queues copy those slices directly into one task-owned
buffer because a timed-out job may outlive the caller. They check deadline and
caller cancellation before allocating or copying payload storage. The task
retains its own copy after the caller abandons a queued command; the caller's
slices only need to remain valid for the public call. Empty slices preserve
payload order and FIN. `run-webtransport-h2-capsule-echo` demonstrates the path
end to end. `run-webtransport-h2-duplex-close` covers the duplex close
direction: the peer that receives CLOSE reads its code and reason and FINs its
own send direction, while the closing peer observes the FIN-derived code 0
with an empty reason.
`receive*` delivers the peer CLOSE as `.closed` with its code and reason. The
blocking tunnel session acknowledges it with code 0 and an empty reason and
becomes terminal; a duplex session surfaces the same event, finishes its own
send direction without a CLOSE capsule, and the closing peer observes a
FIN-derived `.closed` with code 0 and an empty reason. A later local `close*`
on a terminal session reports `error.SessionClosed`; read the peer metadata
from the event.
Deadline and relative-timeout forms cover admission, receive, sends, control
updates, drain, close, and retained-write resumption.

The protocol foundation's Debug and ReleaseFast filters pass 141/141, package
checks pass 22/22, and the seeded plus deterministic parser fuzz checks pass.

The subsequent virtual-stream/SETTINGS filters pass 155/155 in Debug and
ReleaseFast. Real TCP tests exchange and update all seven SETTINGS in both
directions and retain pre-update snapshots across PING/ACK barriers; a
saturated-socket regression verifies failed-output ownership. Package checks
pass 22/22 and the HTTP/2 connection state-model target passes all three tests.

The complete Session driver filter passes 157/157 in Debug and ReleaseFast;
package checks pass 24/24 and the parser fuzz gate passes 2/2. Its authenticated
TLS loopback tests exchange both stream directions, datagrams, flow-control
updates, reset, stop, drain, close, application protocols, accepted response
metadata, and explicit WebTransport-Init credit. A second regression preserves
a complete 429 response entity, proves 400 rejections for invalid CONNECT
metadata and Init syntax, and then accepts a succeeding sibling Session.
The later independent Python peer gate described below adds bidirectional
draft-15 transcript evidence. Broader external draft-15 interop remains open;
browsers do not implement WebTransport over HTTP/2, so this path targets proxy
and server-to-server deployments and this local gate does not claim browser
evidence.

The multiplexing transport, Session adapters and background endpoints pass
175/175 focused Debug tests; the combined endpoint ReleaseFast gate passes
137/137. The
production h2c connection fuzz gate
passes 3/3, and the independent bidirectional Hyper matrix passes all 9 build
steps across h2c and TLS while exercising multiplexing, cancellation, flow
control, GOAWAY, pooling, trailers, redirects, and TLS KeyUpdate. Hyper does not
implement draft-15 WebTransport, so this proves the shared HTTP/2 router stayed
interoperable; it is not presented as independent WebTransport evidence.

`webtransport.h2.runtime.connectDuplexWith{Timeout,Deadline}` and the matching
attempt forms now promote those routed HTTP/2 handles into the same owning
`h2.Session` state machine used by blocking tunnels. Accepted response metadata,
WebTransport-Init, application protocols, resumable Capsule writes, virtual
stream flow control, DATAGRAM, CLOSE and exporter contexts remain shared rather
than duplicated. Non-2xx duplex attempts retain the complete bounded response
entity. Multiple Sessions on one connection may be driven serially; each read
routes sibling frames through the connection owner and later delivers them to
the correct Session without a second socket reader.

`webtransport.h2.EndpointClient` now takes ownership of one negotiated HTTP/2
connection and runs that router in a single background task. Fixed-capacity
Session slots expose generation-checked handles, so removing and reusing a slot
cannot revive a stale caller. Commands deep-copy caller input before enqueue,
carry one absolute deadline through queueing and transport work, wake an idle
socket pump, and use an atomic completion race so a timed-out caller never
leaves borrowed memory or an unowned accepted Session behind. Queue and Session
capacity are independently bounded. Accepted attempts own response metadata and
the selected application protocol; dropped attempts automatically remove their
Session. `Session.applicationProtocol()` exposes the decoded selection.
Receive events and TLS exporter bytes are caller-owned values. TLS
sessions, endpoint clients and servers, and pending requests expose
`peerCertificates()`, `negotiatedAlpn()`, `negotiatedCipherSuite()` and
`negotiatedTranscriptHash()`; cleartext endpoints return null.
`remoteAddress()` on sessions and endpoint owners, and `peerAddress()` on
pending requests, expose the optional remote transport IP independently of
TLS. [Peer address contracts](peer_addresses.md) cover Unix streams, proxy
tunnels and native-query availability.

The endpoint surface covers CONNECT attempts, DATAGRAM, virtual-stream open and
send, consume/retire, RESET/STOP, credit grants, DRAIN/CLOSE, key update,
removal and exporters. Its destructor is an explicit abortive shutdown policy:
queued work
is completed with `EndpointClosed`, the worker is canceled and joined, every
live Session is reset, and the owned HTTP/2 connection is closed.

The client endpoint also exposes h2c address/host and TLS address/host
constructors. Their timeout forms convert once at entry; the same absolute
deadline spans TCP/DNS, TLS authentication and ALPN, HTTP/2 SETTINGS, and
background-owner admission. `EndpointServer` has matching h2c/TLS listener
accept constructors that carry one deadline through accept, TLS and HTTP/2
bootstrap before transferring the connection to its worker. Endpoint options
are validated before network I/O, while direct `init` owns and closes its
connection on every later failure path.

`webtransport.h2.EndpointServer` provides the matching server owner. Its
wake-aware HTTP/2 pump returns new CONNECT requests separately from routed
Session input, so admission waits never create a second frame reader or block
commands behind an idle socket read. Pending requests own inspected authority,
path, Origin and headers until explicit accept/reject; dropped requests reset
only their stream. Accepted Sessions use generation-checked handles and the
same complete control/data surface as the client endpoint. Pending, accepted
and queued-command capacities are bounded independently. Optimistic Capsule
input on an undecided CONNECT pauses further socket reads until admission,
preventing the shared connection queue from growing past application policy.

`webtransport.h2.EndpointListener` owns the TLS/h2 listener plus a bounded
table of per-connection `EndpointServer` owners. Concurrent accept workers
keep a slow handshake from blocking new peers, composite handles carry both
connection and Session generations so a reused slot cannot revive an older
Session, and listener shutdown requests every endpoint to stop before joining
its workers. `Options` bounds `max_connections`, `max_pending_requests` and
`accept_workers` independently, sets `connection_timeout` for the TLS/HTTP2
bootstrap, applies `accept_failure_backoff` after accept failures, and carries
the per-connection `endpoint` options. The listener also forwards the
connection-wide `initiateKeyUpdateWith{Timeout,Deadline}` and local/peer
key-update counters for a handle. See `run-webtransport-h2-listener`.

The authenticated endpoint regression covers an application 429 entity, two
accepted Sessions, server-side capacity rejection, virtual streams, DATAGRAM,
independent CLOSE/FIN, handle generation reuse, exporters and shutdown with a
live Session. Both client and server concurrency regressions pass three
consecutive focused reruns.


## Independent draft-15 Python interoperability

`zig build interop-webtransport-h2-python` uses an independent Python Capsule
codec and scripted virtual-stream peer with hyper-h2, hpack and hyperframe
pinned by the runner. Both client/server directions use fresh CA-verified TLS
1.3, h2 ALPN and the production zio-backed Netz APIs. Its transcript covers
asymmetric acknowledged SETTINGS/Init credit, application protocol selection,
DATA-fragmented Capsule integers and bodies, unknown/PADDING skips, both stream
initiators, a write blocked by Session and stream credit, retained unrelated
DATAGRAM, RESET Reliable Size, full 32-bit STOP/RESET, stream-count grants,
DRAIN and Unicode CLOSE/FIN. A wrong Reliable Size must terminate only its
CONNECT; the next accepted Session exchanges DATAGRAM on the same connection.

The Python client additionally sends optimistic DATA on a rejected CONNECT and
checks a complete 429 entity before RST_STREAM(NO_ERROR). That transcript
exposed and guards the old next-admission UnexpectedFrame defect. The HTTP/2
fix preserves late DATA connection credit and late trailer HPACK order while
retiring the request half. Fixed independent byte vectors validate the Python
codec, including the full 16-bit SETTINGS identifiers that hyperframe 6.1.0's
outgoing serializer truncates; the peer encodes its initial extension SETTINGS
frame directly while retaining hyper-h2's state and ACK tracking.

The runner can emit a JSON transcript with exact package versions and
binary/source SHA-256 digests through `--report`. Scope and reproduction are in
`tools/interop/webtransport_h2/README.md`; verified results are in
`docs/evidence/webtransport_h2_python/2026-10-31.json`. This closes the missing
independent scripted HTTP/2 protocol gate. Broader draft conformance and
browser deployment coverage remain separate completion requirements.

The focused Extended CONNECT, HTTP2 WebTransport and RFC 8441 test bundle
passes 201/201 in Debug and ReleaseFast. The independent Python peer gate
passes both directions in both modes.
