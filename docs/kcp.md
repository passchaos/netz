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
The optional `ack_flush_threshold` sends ACKs after that many pending segments;
1 provides immediate ACKs. `ack_max_delay_ms` supplies an independent upper
bound from the first pending ACK, reflected in `check` and serviced by `update`.
`ack_on_reorder` promptly acknowledges gaps and duplicates. Defaults preserve
manual/update-driven output. A useful bounded batch policy is a threshold of
16 segments, a maximum delay of 1 ms and prompt gap ACKs. Failed output retains
pending ACKs and their deadline for retry. These options do not change KCP wire
encoding or peer requirements.

The default configuration matches ikcp: MTU 1400, send window 32, receive window
128, interval 100 ms, RTO 200 ms, congestion control enabled. The receive window
must be at least 128. Messages are limited to 127 MSS-sized fragments, matching
ikcp's fragment limit. The MTU is fixed at session creation. `nodelay=1` uses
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

The codec includes exact interoperability fixtures from
`github.com/klauspost/reedsolomon v1.14.2`. Packet framing, group expiry and
production UDP integration are tracked separately by the acceptance contract.
