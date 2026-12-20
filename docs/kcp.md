# KCP

`netz.kcp.Session` is a native Zig implementation of the official KCP ARQ
protocol. It provides reliable ordered messages, optional stream coalescing,
24-byte little-endian wire headers, fragmentation/reassembly, selective and
cumulative ACKs, fast retransmit, RTT/RTO estimation and backoff, congestion
control, receive-window flow control, zero-window probes, and dead-link state.
Sequence numbers and monotonic millisecond timestamps use wrapping u32 serial
arithmetic. It does not establish connections, encrypt/authenticate payloads,
provide FEC, or multiplex streams; those are application/transport layers.

```zig
var session = try netz.kcp.Session.init(allocator, conversation_id, .{
    .nodelay = 1,
    .interval_ms = 10,
    .fast_resend = 2,
}, .{ .context = udp_context, .send = emitUdp });
defer session.deinit();
try session.send("hello");
try session.update(monotonic_milliseconds);
try session.input(received_udp_payload);
const size = session.peekSize();
if (size != null) _ = try session.recv(output_buffer);
```

The output callback has type
`fn (?*anyopaque, []const u8) anyerror!void`. It must consume or copy the borrowed
UDP payload before returning and must not re-enter the session. An output error
propagates; keep driving `update` after a transient failure so pending data can
retransmit. ACKs remain queued after failed flushes. A session is owned and driven
by one caller; it does not synchronize concurrent access.

Drive `update` before `input` with the current monotonic time. `check(now)` gives
the next update deadline if no intervening send/input occurs. `flush` can force
output with the last update timestamp after an input or send (including immediate
ACKs); calling it before the first update does nothing, like official ikcp.

`inputAt(packet, now_ms)` supplies a fresh clock without flushing unrelated
pending data. `flushAcks()` emits only ACKs, so callers can acknowledge incoming
traffic without advancing data retransmissions or transmitting queued writes.
`inputDeferredAtWithProgress` and `flushDueAcks` let a receive batch coalesce due
ACKs into one authenticated datagram while preserving per-ACK cumulative
progress, RTT, congestion and FEC clean-link accounting.
The optional `ack_flush_threshold` sends ACKs after that many pending segments;
1 provides immediate ACKs. `ack_max_delay_ms` supplies an independent upper
bound from the first pending ACK, reflected in `check` and serviced by `update`.
`ack_on_reorder` promptly acknowledges gaps and duplicates. Defaults preserve
manual/update-driven output. A useful bounded batch policy is a threshold of
16 segments, a maximum delay of 1 ms and prompt gap ACKs. Failed output retains
pending ACKs and their deadline for retry. These options do not change KCP wire
encoding or peer requirements.

`Session.setCongestionStartup` selects the first congestion window and slow-start
threshold before the first update. Runtime `Options.congestion_startup` applies
the policy to every peer. After slow start exits, congestion avoidance uses
delay-aware probing: measurable queue-free paths (minimum RTT at least 5 ms)
grow threefold per round trip while local sub-5 ms paths keep one-segment-per-
ACK growth, backs off and holds while queue delay persists, and keeps legacy
fast/timeout recovery. Standard 1/2 defaults, error boundaries, local/remote
window limits, the RTO cushion and measured tuning costs are described in
[CONGESTION.md](kcp/CONGESTION.md).

The default configuration matches ikcp: MTU 1400, send window 32, receive window
128, interval 100 ms, RTO 200 ms, congestion control enabled. The receive window
must be at least 128. Messages are limited to 127 MSS-sized fragments, matching
ikcp's fragment limit. `Session.setMtu` changes the packing limit while preserving
queued and in-flight fragments; incompatible shrinking returns `MtuBusy`.
`Session.setMtuWithinCapacity` reuses owned packet storage without allocation.
Runtime peers promote their packing limit after authenticated compact receive
capacity negotiation; packet budgets and compatibility are described in
[MTU.md](kcp/MTU.md). `nodelay=1` uses
1.5x segment-RTO backoff, `nodelay=2` adds half the current session RTO, and zero
uses standard backoff. `congestion_control=false` corresponds to ikcp's `nc=1`;
it is an aggressive application choice, not the default.

`max_send_segments` bounds queued plus unacknowledged segments (default 4096).
`send` copies the whole input atomically, or returns `SendQueueFull`,
`MessageTooLarge` or an allocation error without partial enqueue. Stream mode
merges new bytes into the final unsent segment. `max_pending_acks` bounds ACK
storage (default 8192). `input` prevalidates a complete datagram before mutation,
including its conversation ID, command, lengths and trailing bytes. This is
stricter than ikcp's tolerance for short trailing bytes. KCP has no cryptographic
peer validation; the caller must filter/rate-limit untrusted UDP sources.

`recv` preserves the queued message on `BufferTooSmall`, returns `WouldBlock`
when a whole message is unavailable, and can return zero for an empty message.
In stream mode it returns one available segment, so applications perform their
own framing. `pendingSend`, `stats`, and `dead` expose pending work, transmitted
UDP payload bytes/datagrams, retransmissions and dead-link state. Once `dead`
is set, new sends return `DeadLink`; the application decides how to reconnect.

Verification:

```sh
zig build test-kcp -Doptimize=Debug
zig build test-kcp interop-kcp -Doptimize=ReleaseFast
```

`interop-kcp` links the unmodified MIT-licensed official C implementation at
`b1a7a2101dcbb96017681a500d6b82bbe5a88766` only into its test executable. It
verifies both directions in standard/fast and message/stream modes under
loss, reordering, duplicates and clock wrap. Native tests cover sequence wrap,
fragmentation, empty messages, fast retransmit, zero-window recovery (including
a dropped WINS), bounded queues, malformed packets and every allocation failure.
The C build disables undefined-behavior instrumentation because ikcp's
container-of macro computes field offsets through a null-pointer expression.

The [KCP / QUIC real UDP comparison](benchmarks/kcp-quic.md) documents
`zig build bench-kcp-quic`, its configuration, delivery verification and timing scope.

For matching-policy implementation comparisons, run `zig build bench-kcp-ikcp -Doptimize=ReleaseFast`. The [acceptance contract](kcp/ACCEPTANCE.md) tracks the full production transport and performance objective.

`netz.kcp.fec.Codec` supplies systematic Reed-Solomon coding compatible with
kcp-go's default GF(256) Vandermonde matrix. Create it with a positive data and
parity shard count whose sum is at most 256. Supply distinct, equally sized
mutable buffers for all shards. `encode` fills parity without allocating or
changing data shards. `reconstruct` accepts a presence bitmap and caller-owned
missing buffers; it recovers from up to the configured parity count of erasures.
All validation and fallible allocation complete before recovered bytes change.
The codec does not guess corrupted shards; authenticated transport must decide
which shards are present and valid before calling it.

`reconstructData` recovers missing data while preserving absent parity buffers
and their false presence flags. It shares the same validation and allocation
failure guarantees as full reconstruction. Native packet groups use this path
because application delivery consumes data shards. A failed delivery callback
retains recovered data for `Decoder.drain` to retry; successful delivery compacts
the group into its bounded duplicate tombstone. Generic `reconstruct` continues
to restore both data and parity.

The codec includes exact interoperability fixtures from
`github.com/klauspost/reedsolomon v1.14.2`. Packet framing, group expiry and
production UDP integration are tracked separately by the acceptance contract.

Runtime configuration is available through validated setters. `setMtu` permits
increases and safe decreases, and returns `MtuBusy` when an existing outgoing
fragment would exceed the new MSS. Allocation failure leaves the old buffer and
messages intact. `setWindows` preserves buffered/in-flight data and advertises
receive-window changes; the receive window must remain at least 128.
`setTiming` changes nodelay, update interval, fast retransmit and congestion
control without rewriting in-flight segments. `setMinimumRto` overrides the
normal 100 ms / fast 30 ms floor while retaining observed RTT estimation.
`setAckPolicy` updates scheduling without performing I/O and anchors a new
maximum delay to the first pending ACK's arrival. Call `update` at `check`'s
returned deadline. `setStreamMode` requires empty application queues when the
mode changes, avoiding reinterpretation of pending payloads.

Complete input prevalidation also rejects cumulative acknowledgments beyond the
local `send_next` sequence, preventing impossible ACKs from silently discarding
in-flight application data. Old acknowledgments remain acceptable under wrapping
serial arithmetic. This strengthens official ikcp's permissive input behavior
while preserving valid peer interoperability.

Receive queue capacity is reserved from the buffered data that could be
promoted after consuming the current message. Merely configuring a large receive
window does not preallocate the entire window on the first small read. This
keeps sparse large-window sessions within a small allocator budget while still
performing fallible reservation before delivering application bytes.

`netz.kcp.crypto.Context` protects established native UDP packets with reusable
vail AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 contexts. HKDF-SHA256 derives
distinct client/server traffic secrets from a PSK and a fresh authenticated
connection transcript. Routing metadata, packet counters, key epochs and peer
key confirmations are authenticated. An 8192-packet replay window accepts
reordering and rejects duplicate/stale counters only after valid packets mark it.

The sender never wraps packet counters. Conservative packet/byte budgets trigger
key updates; another update waits for authenticated peer confirmation. The
receiver prepares at most one next generation and retains one previous
production key for reordered packets. Failed authentication never advances
replay/epoch state, and authentication attempts have a fixed budget. Context
teardown wipes key material. Complete packet bytes and derived secrets match
independent Go HKDF/AEAD fixtures for all three suites.

This is the established-packet codec. Its transcript inputs must be fresh and
peer-authenticated; the production handshake/connection layer supplies that
contract. It is not a standalone dial/listener API and does not replace the
remaining production transport acceptance gates.

The FEC packet layer adds `fec.Encoder` and `fec.Decoder`. Systematic data is
emitted promptly, and partial groups seal at a configurable deadline. Parity
headers announce how many data positions are real, so the decoder treats unused
positions as known zero shards without sending dummy data. Per-group parameters
support adaptive data/parity profiles. Decoders bound retained bytes and group
count, expire groups, and retain compact completion records to suppress late
in-group duplicates. Output failures consume their group/index, and remaining
parity output can resume. Delivery callbacks borrow data and must not re-enter
the decoder. Input must already be peer-authenticated; KCP handles duplicates
that arrive after FEC cache expiry. Tests compose encrypted FEC and ordered ARQ.

Standalone `fec.Encoder` accepts `min_parity_data_shards` and
`skip_parity_gap_ms` at creation. `setParityPolicy(fec.ParityPolicy)` validates
later changes without allocating or emitting packets; `parityPolicy()` returns
the current controls. Timestamp history remains available when a gap check is
enabled mid-group. Policy/history occupies 16 bytes after the maximum output
frame in its existing allocation; borrowed packet slices exclude these bytes.
Owned MTU/shard/age settings and the encoder's enclosing object layout retain
their original sizes.

`Connection.setFecPolicy(policy)` changes outgoing partial-group sealing age,
the minimum real-data count for parity, an optional gap threshold between the
last two data shards, and local incoming group retention.
`Connection.fecPolicy()` returns these per-instance settings. Defaults retain
5 ms sealing, 100 ms incoming retention, parity for every nonempty group, and
no gap check. Ages must be 1-60000 ms, the minimum count 1 through the negotiated
data-shard count, and the gap 0-60000 ms. Invalid settings leave prior policy
intact; connections without negotiated FEC return `FecDisabled`.

`runtime.Options.fec_policy` supplies the initial policy before any data is
sent on newly connected or accepted FEC sessions. Client and listener settings
are independent; per-connection setters override their inherited copy. Reusing
a removed connection ID starts with the endpoint's initial policy again.
Binding validates all bounds and the configured shard count before allocating
or opening UDP. Nondefault policy with FEC disabled returns `FecDisabled`.
The [authenticated echo example](../examples/kcp/kcp_echo.zig) demonstrates
initial configuration and checks the connected session's inherited policy.

Changing ages immediately reschedules existing group deadlines and wakes the
endpoint poller. The parity decision uses the policy at sealing time. Once
coding has started, remaining parity survives policy changes and output errors
with its original group/index. Skipped groups still emit systematic data and
advance group identity; losses in those groups rely on ordinary ARQ retransmit.
A singleton has no inter-shard gap, including across clock/group wrap.
Longer sealing ages or higher minimum counts reduce partial-group redundancy
while delaying or reducing FEC recovery. Incoming retention stays within the
existing group/byte caps. These local settings preserve negotiated shard counts
and packet encoding; applications can adapt them using their own link policy.

Production FEC sessions enable clean-link adaptive parity. After 32
authenticated cumulative ACK progress events and a fresh receiver report with
zero or one gap, clean full 10-data groups emit zero parity because the
receiver knows the configured data-shard count and compacts the group once all
systematic shards arrive; clean partial groups emit one retention-releasing
parity that announces their real data count. Report queries start after half
that progress window (16 events) so the fresh report is ready when full
qualification completes; adaptation still requires all 32 events. A separate
bounded clean report survives pending refresh queries; retransmission,
multi-gap reports, age or idle expiry restore the configured full parity.
Acknowledged non-clean groups retain one parity, while raw encoders and
unqualified/lossy/stale groups keep full configured parity. This adaptation
preserves FEC packet framing and negotiated profiles; the
[fec-zero-full qualification](../evidence/kcp_leadership/2026-12-20/fec-zero-full/README.md),
[queue-free probing qualification](../evidence/kcp_leadership/2026-12-20/queue-free-probing/README.md)
and
[clean-link FEC qualification](../evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/README.md)
record production, scaling and QUIC matrices and retained rate10 gaps.

`handshake.Client` and `handshake.Server` provide PSK-authenticated ephemeral
X25519 handshake primitives. HMAC-SHA256 binds connection/key IDs, both parameter
sets and public keys; stateless cookies bind the return IP/port and issuance
bucket. Fresh server acceptance entropy and ephemeral keys prevent replayed
finishes from reusing traffic keys. The connection master binds the complete
accepted transcript through HKDF-SHA256. The runtime must generate fresh CSPRNG
seeds/nonces, preserve acceptance idempotency for active connections, bound
admission and pending handshakes, and erase ephemeral secrets after key setup.
Complete handshake packets and masters match an independent Go vector.

`netz.kcp.runtime.Endpoint` binds native UDP and exposes authenticated connect,
accept, poll, data and close operations. It owns per-peer ARQ/FEC/crypto state,
validates return-address cookies before allocating server peers and exposes a
server connection only after encrypted confirmation. Handshake retries and
pending/active/draining admission limits are bounded. Client and server pending
handshakes honor `handshake_timeout_ms`; caller deadlines can shorten that bound. Connections derive fresh
traffic keys from ephemeral X25519 and authenticated acceptance entropy.

`Connection.writeWithDeadline(bytes, &committed, deadline)` preserves the exact
queued prefix on every return path. `sendWithDeadline` returns a queued prefix
when partial progress precedes an error. Stream reads support arbitrary output
sizes; message mode preserves message boundaries and too-small-output behavior.
Close metadata validates before exposing remote EOF; an authenticated abort
returns `ConnectionClosed`. The owner services ARQ/FEC timers, reuses inactive connections without periodic
ARQ updates, and carries authenticated close/EOF metadata. Send deadline tasks
are canceled and joined before their borrowed packet buffers can be reused.

One endpoint supports simultaneous connects, accepts and connection operations
on concurrent std.Io tasks, including multiple executor threads. Reads and
writes on a connection overlap; operations in one direction serialize. State
and crypto/FEC buffers are guarded separately from the wakeable UDP receive.
Admission IDs stay in a bounded queue even if a different connection's read
services the handshake. State progress wakes every waiter so buffered data does
not wait behind an unrelated blocked receive.

Call `Endpoint.run` on an application-owned concurrent task when ARQ/FEC and
handshake timers must progress while application callers are idle. Otherwise,
connect/accept/read/write/close operations cooperatively service those timers.
`shutdown` wakes waiting operations and terminates `run`. Join all operations
before `deinit`; the endpoint must outlive its borrowed handles. Concurrent
destruction without joining is unsupported.

The reliable UDP receive path coalesces due ACKs across a multi-packet receive
batch into one authenticated record while each ACK segment retains its own
arrival-time cumulative progress. ACK-only batched datagrams preserve per-ACK
RTT sampling, fast-ack accounting, congestion growth and FEC clean-link
progress; mixed PUSH/ACK datagrams keep their previous behavior, and
single-packet echoes and the OOB reader-pool path are unchanged. The
[ACK batching qualification](../evidence/kcp_leadership/2026-12-20/ack-batching/README.md)
records production, scaling and QUIC wire/CPU/throughput results and retained
echo/rate10 gaps.

Batched I/O, rate control and expanded
production/performance gates remain open. Current concurrency regressions do
not establish industry leadership.
Run `zig build run-kcp-echo` for a real authenticated UDP + FEC recipe.

### Authenticated unreliable datagrams

Set `Options.parameters.datagrams = true` on both endpoints to negotiate
unreliable messages in the authenticated handshake. `Connection.maxDatagramSize`
is zero when either endpoint did not enable them. A datagram occupies at most
the negotiated UDP MTU minus the authenticated header/tag: 33 bytes for
negotiated compact records, 44 bytes for legacy records. It bypasses ARQ/FEC
and shares the connection's directional keys, packet counters, replay window
and key updates.

`sendDatagramWithDeadline` and `readDatagramWithDeadline` run alongside reliable
stream reads/writes. Empty messages are valid. A short output returns
`BufferTooSmall` while retaining the complete message. `max_queued_datagrams`
(default 32) and `max_queued_datagram_bytes` (default 65536) bound retained
payloads; overflow drops messages and increments `Stats.dropped_oob`. Sent and
accepted messages appear in `sent_oob`/`received_oob`, and `Event.datagram`
notifies a receiver. Close does not guarantee delivery of unreliable messages.

The capability uses bit 1 of the authenticated parameter flags; bit 0 remains
stream mode and reserved bits are rejected. Legacy default packets and the
independent handshake vectors remain unchanged when datagrams are disabled.

A [288-burst comparative qualification](evidence/kcp_leadership/2026-12-19/oob-comparison/README.md)
against pinned stock kcp-go verifies loopback, RTT 20 ms, 1% loss, shared
10 Mbit/s, burst3 loss and reorder5 with payloads 64/1024/1240 bytes. Native
compact OOB uses 33-byte wire overhead with a 1247-byte maximum payload versus
Go's 40-byte overhead and 1240-byte maximum; the benchmark explicitly configures
the native bounded queue to 2048 slots / 4 MiB while production defaults stay
32 slots / 64 KiB. All 48 loopback bursts delivered completely; lossy bursts
record delivery ratios, completion, goodput, CPU, RSS and wire differences
honestly. The same qualification found and fixed active-reader batch eviction
during concurrent stream polling; see the concurrent message reader section.

### Profiled FEC and deadline paths

The runtime prepares one immutable RS generator per endpoint and shares it with
peer encoders and fixed-profile decoders. Runtime input rejects unnegotiated
shard counts before group allocation; standalone decoders can still accept
configurable per-group profiles. Shared generator owners outlive their encoders
and decoders. Single-data erasures recover without allocating an inverse matrix;
AArch64 uses vector GF lookup with scalar fallback on other targets.

FEC protects data-bearing and window-control ARQ output. Pure ACKs retain AEAD
protection; `Options.fec_protect_acks = true` also encodes them with FEC. Closing
flushes cumulative window acknowledgment so a lost terminal ACK can be repaired.
An output failure after closing starts retains closing state and rejects new
writes. Uncontended state admission uses one fresh clock sample after lock
acquisition; contended waits retain the original absolute deadline.

### Native UDP fast path and handshake retry

Linux Zio sockets attempt nonblocking UDP before spawning I/O tasks. When a
wait is needed, or the I/O provider/platform differs, the deadline/cancellation
path uses `std.Io`. A bounded receive budget yields after committing packet
state and releasing the state mutex, so other connections can progress.

Every authenticated connect retry is confirmed, including when the initial
pong was lost after server admission. During provisional connect, a client
periodically renews the handshake if encrypted confirmation remains absent.
A restarted server supplies fresh acceptance entropy and keys; an unchanged
acceptance preserves the existing packet counter. Client lifetimes remain
bounded by the earlier configured/caller deadline.

### Wildcard listeners and connection addresses

Linux endpoints using their own Zio provider enable destination packet info
when bound to `0.0.0.0` or `::`. Handshake replies, authenticated data, FEC
parity and timer output use the actual local destination and interface retained
by each connection. IPv6 link-local addresses retain their scope. Cookies bind
the remote address and actual local address/port, so a cookie obtained through
one local address cannot be replayed through another on the same wildcard socket.
Authenticated input can refresh the interface while preserving local-address
identity. Explicitly bound sockets and other I/O providers retain ordinary UDP
source selection; native destination capture is currently Linux-specific.

`Connection.localAddress()` and `remoteAddress()` return the connection's
addresses under the endpoint state lock and fail after the peer is removed.
The former returns the actual destination for a source-aware wildcard listener,
or the socket's bound address otherwise. Real IPv4 two-address and IPv6 tests
cover authenticated echo/close, FEC timers and cross-address cookie rejection.

### Indexed connection timers

An endpoint reserves a bounded indexed deadline queue at bind time, with at
most one entry per retained peer. Packet/application progress updates the
affected peer; the receive owner services only due peers. ARQ, FEC, pending/idle
timeouts, remote close completion and draining cleanup share that queue.
Idle peers with timeouts disabled and no ARQ/FEC work occupy no timer slot.
Total retained peers are bounded by `max_connections + max_draining + 1`;
creation returns `ConnectionLimit` if retained draining state exhausts capacity.

Already due work remains due when receive/application state changes. Only a
serviced core deadline that cannot flush until its next interval is retried
one millisecond later, avoiding a receive-owner spin. Invalid address or AEAD
input does not update timers. Abort removes the entry before freeing its peer.
`Stats.timer_visits` counts due-peer service, including timeout/drain cleanup.
Absolute caller deadlines and socket cancellation use fresh clock samples;
packet/core/FEC processing shares the monotonic millisecond sample acquired
under the state lock.

Connection operations reenter state admission immediately after a progress
wait. That admission validates the original deadline before inspecting the
connection instance or consuming data. Their internal poll skips a redundant
post-wake clock check; public endpoint polling retains its existing check.
Expiry/cancellation, interrupted receive state, committed write prefixes and
same-direction ownership keep their contracts.

For a shared endpoint or an existing receive owner, nonblocking readiness checks
can transfer their continuously held admission guard into internal polling. The
pump consumes caller ownership once into its local guard, then releases it for
actual waits/I/O; the next entry validates the original deadline and instance.
Uncontended single-peer reads retain their original loop, and write/close paths
retain independent admission after possible I/O. This avoids repeated state
unlock/relock merely to park behind an active receiver. Public polling keeps its
existing validation. Read logic remains in the owning operations module.

Incoming packets advance state generation while the receiver holds state.
The full processed batch publishes one progress notification after output
flush, including error returns, before unlock or yield. Receive-owner handoff
still notifies waiters; other state changes notify immediately. Generation and
progress are wakeup versions rather than packet counts. Wire and queue settings
remain unchanged.

Application reads/writes reschedule after state progress. When ACK input has
already refilled the send window, adding a stream tail avoids a second full
in-flight scan. ACKs, window control and already due retransmissions retain
immediate flush behavior, including a due segment behind a full window.

### Connection instance identity

Obtain `Connection` values from endpoint connect/accept operations. Each value
includes the wire ID and an endpoint-local instance number; copies retain that
identity. Reads, writes, close, address/datagram queries and abort validate both
under the endpoint state lock. After a peer is removed, an old handle returns
`ConnectionClosed` even if another handshake reuses its wire ID. A stale abort
leaves the new peer intact, and `maxDatagramSize` is zero for a stale handle.

Provisional client handshakes track the instance they created. Cancellation and
acceptance renewal remove only that instance. Authenticated incoming HELLO and
FINISH cannot occupy an ID reserved by an outgoing connect. These local instance
numbers do not alter KCP, FEC, AEAD or handshake wire bytes. Endpoint destruction
still follows shutdown and joining all borrowed-handle operations.
The peer reuses its timer node's wire ID, so adding instance identity does not
increase peer size or move the session/crypto fields. The instance allocator
follows the endpoint's hot operation fields.

### Application write rate

`Connection.setWriteRateLimit(.{ .bytes_per_second = rate, .burst_bytes = burst })`
limits application bytes accepted into ARQ. `Connection.writeRateLimit()` returns
the effective configuration. Both fields are `u64`; rate zero disables the
limit, and burst zero selects one second of credit. A nonzero burst with rate
zero returns `InvalidRateLimit`. Setting a nonzero configuration starts with a
full burst, including when replacing an existing limit.

The integer token bucket admits no byte before its credit is available. Stream
writes may queue a prefix; `writeWithDeadline` reports the exact accepted prefix
even if output, timeout or cancellation subsequently fails. Retry only the
remaining suffix. Message writes remain atomic and return `RateBurstTooSmall`
when the whole message exceeds the configured burst. Empty messages use no
application credit. Encryption headers, ACKs, FEC, retransmissions and optional
unreliable datagrams are excluded from this application-byte limit.

Rate waits release endpoint state and continue polling UDP and due connection
timers. Caller deadlines, cancellation, local abort, endpoint shutdown and
authenticated remote close interrupt the wait. Disabling or replacing a limit
wakes waiting operations; other connections retain their own budgets. Limits
follow the connection instance and are removed with it. Endpoints allocate the
limit map only while at least one connection is limited; unrestricted endpoints
use the optional-store fast path without adding per-peer state.

Connection direction admission carries its already held endpoint state guard
into the first read/write/close check. The loop borrows that same guard, and
every re-entry after unlocked polling performs fresh absolute-deadline admission.
Direction cleanup releases an unused guard before clearing ownership. This
removes a redundant first unlock/relock/clock read while preserving concurrent
read/write, cancellation, exact write prefixes and connection instance checks.

### Native UDP batches

`Options.udp_batch_size` defaults to 32 and accepts 1–32. A value of one uses
the existing packet path. Matching own-provider Linux Zio sockets reserve raw
receive slots and an owned ciphertext ring at bind time, and use nonblocking
`recvmmsg`/`sendmmsg`. Other platforms/providers retain ordinary `std.Io` paths.
Every packet retains its own remote address and wildcard local source/interface.

The receive mutex owns staged raw packets through dispatch and joined I/O waits.
Packets completed alongside cancellation are committed before the caller error;
expired admission leaves both kernel and staged packets intact. A datagram batch
dispatches every non-blocked OOB packet into its bounded owned queue in one pass;
only queue-blocked ciphertext remains in the raw pool. An active reader between
calls is therefore not evicted by a concurrent stream poll, and an active
one-slot application queue does not lose messages from batching alone. Fair
yielding follows committed state and releasing the endpoint state mutex.

Nested output scopes copy sealed packets before peer buffers are reused and
flush ARQ/FEC/handshake/close output before returning. Small single-peer writes
retain immediate systematic FEC data output before parity computation. Partial sends consume only
the committed prefix; failure retains the owned suffix for the next operation's
fresh deadline. Sent traffic counters advance on kernel commit. Encryption
counters and pending frames remain immutable while queued.
After a blocking wait returns one packet, the native path drains the available
suffix before dispatch. `Stats.sent_batches`, `received_batches` and
`max_received_batch` expose committed output groups and dispatched input groups;
single direct output counts as one group. These supplement the packet/byte totals.

The [fixed batch qualification](evidence/kcp_leadership/2026-12-16/udp-batch-prompt-bulk-pairs/README.md)
verifies all 64 four-profile 4 MiB transfers. Paired gains are 1.265-1.341,
with every interval above parity. The
[full stock-Go scaling comparison](evidence/kcp_leadership/2026-12-16/udp-batch-prompt-scaling/README.md)
verifies 384 transfers and 29/32 throughput wins with intervals above parity;
N256 FEC and isolated endpoint tail gaps remain. This is a qualified
implementation improvement; full industry-leading acceptance remains open.

FEC buffers initialize only bytes needed by coding. The encoder excludes virtual
columns and pads actual data lengths before parity generation; the receiver pads
physical data and clears virtual coding prefixes only before reconstruction.
[Complete initialization evidence](evidence/kcp_leadership/2026-12-16/fec-lazy-padding-pairs/README.md)
verifies 256 native transfers, with N64/N256 FEC paired gains 1.173-1.202 and
no interval demonstrating a significant regression. All 64 bulk transfers pass,
but their intervals cross parity. The
[current stock-Go comparison](evidence/kcp_leadership/2026-12-16/fec-lazy-padding-scaling/README.md)
retains the N256 shared FEC gap and isolated tail limitations. These changes
preserve wire framing, configured parity, allocation bounds and 5 ms deadlines.

### Concurrent message readers

Datagram-enabled endpoints retain interested ciphertext in an ordered bounded
receive pool, up to 33 slots. A spare receive slot and pressure eviction let
reliable/control traffic progress while message consumers drain their queues.
Application queue count/byte limits remain enforced. Reader state occupies a
header in the queue's allocation, preserving the data-only Peer layout. Held
packets keep copied source metadata and their original connection instance;
replacement sessions still authenticate with fresh keys. Capture groups and
`Stats.dropped_staged_datagrams` distinguish raw staging pressure from
`dropped_oob`, which counts authenticated application-queue rejection.

Stream-side polling dispatches every non-blocked staged OOB packet into its
owned queue in the same pass instead of stopping after the first datagram
event. An active reader that is temporarily between calls (`seen=true`,
`waiters=0`) therefore cannot lose its staged batch to incoming-traffic
eviction; only packets blocked by a full application queue remain raw staged
ciphertext. The real UDP regression
`active datagram reader preserves a batch across stream polling` fails before
this fix and passes after it, and the full 288-burst OOB comparison verifies
all loopback bursts delivered without loss or duplicates.

[Complete concurrency evidence](evidence/kcp_leadership/2026-12-16/reader-boundary/README.md)
includes the original three-packet/two-drop regression and 133 Debug/137
ReleaseFast tests. The final 256 native and 64 bulk comparisons show no
statistically significant regression; most intervals cross parity. The
[current stock-Go matrix](evidence/kcp_leadership/2026-12-16/reader-header-scaling/README.md)
verifies 384 transfers and 30/32 throughput wins with intervals above parity,
while retaining shared N256 FEC and isolated tail limitations. The
[OOB comparison](evidence/kcp_leadership/2026-12-19/oob-comparison/README.md)
adds the active-reader regression and 394 Debug/398 ReleaseFast verification.
Full acceptance remains open.


### Notification policy

`Options.notification_policy` is immutable for an endpoint. `broadcast` is the
 default and preserves the established progress notification for all endpoint
 operations. `per_connection` uses target ID/instance subscriptions after a
 second instance is retained. Its bounded hash index is allocated once; a
 one-instance endpoint keeps its original packet and peer storage. Every wait
 unregisters on success, timeout or cancellation, and instance removal unlinks
 before wake. When reception is free, application progress can hand one waiter
 the socket.

Per-connection notification reduces unrelated wakes and has measured shared
 throughput/CPU benefits, with isolated-endpoint throughput and tail tradeoffs
 in preserved experiments. Select it only against the application's complete
 latency/resource workload. It is an explicit tuning option; default and selected
 paths require separate byte-complete qualification. Original FEC, authentication,
 deadlines and close semantics apply to both. The complete industry-leading
 functionality/performance goal remains open.

```zig
const options = netz.kcp.runtime.Options{
    .psk = provisioned_key,
    .notification_policy = .per_connection,
};
```
