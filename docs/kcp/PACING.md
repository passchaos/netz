# Reliable transport pacing

`runtime.Options.pacing` enables per-connection pacing for reliable data and
FEC records. Standard ACKs, window control, handshake/key-control and
unreliable datagrams remain outside that data budget. The default is disabled.
When `fec_protect_acks` explicitly wraps ACK output in FEC, those FEC records
share the budget; accepted ARQ delivery proof is retained if their output defers.

```zig
var endpoint = try netz.kcp.runtime.Endpoint.bind(allocator, io, address, .{
    .psk = psk,
    .congestion_startup = .{ .initial_window = 10, .slow_start_threshold = 128 },
    .pacing = .{ .enabled = true, .max_bytes_per_second = 1_250_000 },
});
defer endpoint.deinit();
```

Zero maximum rate derives pacing from 1.25*cwnd*MTU/RTT. A nonzero value caps
that derived rate in encrypted data/FEC bytes per second. No RTT sample uses
100ms; a zero-millisecond sample uses a 100us floor. Each peer owns a bounded
plaintext queue and an initial ten-packet burst. The reservation horizon is
the minimum of the configured queue delay and one quarter of the current RTO.

ARQ checks queue capacity before changing a new PUSH packet's transmission
state. Queued data is encrypted with current traffic keys at actual output,
and a separate actual-send budget prevents catch-up bursts after a stalled
receiver thread. Socket/key-confirmation failures keep the accepted plaintext
for retry. The send timestamp uses a conservative lower bound on departure,
while local/remote windows and normal loss recovery retain their bounds.

Queue ownership, fractional credits, stalled-burst behavior, allocation failure,
actual encrypted/FEC delivery across key changes, fixed wire-rate bounds and
peer-local abort/isolation are tested. Failed socket sends retain plaintext and
credits while each encryption retry consumes a fresh nonce. No state-lock sleep
is used. Progress
uses endpoint polling or its autonomous pump, as with other pending ARQ work.
An optional indexed timer queue retains nanosecond output deadlines through
the socket wait, while normal ARQ timers keep millisecond units. A window/RTT
rate decrease applies to new PUSH admission; queued records finish their
already granted rate within the configured byte ceiling. This prevents their
own delayed output from inflating ACK RTT and further reducing the rate.
Enabled pacing allocates a bounded queue per peer, so concurrent-memory costs
scale with the connection count; the disabled default allocates no queue.
Close waits for reliable byte acknowledgment; abort/shutdown release unsent
queued records with their owning peer.

`burst_packets` must cover two maximum FEC groups' output, and `queue_packets`
must cover that burst and stay within 256. Queue delay must be 1..1000ms; the
RTO-based bound may be tighter. Invalid endpoint policies return
`InvalidPacingPolicy`. The fixtures accept `NETZ_KCP_PACING=1` and
`NETZ_KCP_PACING_RATE`; the QUIC matrix accepts `--native-pacing-rate`, with
zero selecting congestion-derived pacing.

Full performance/default qualification and the original requirements remain
in [ACCEPTANCE.md](ACCEPTANCE.md).
