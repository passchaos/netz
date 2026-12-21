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

Zero maximum rate derives pacing from 1.25*cwnd*MTU/RTT. For negotiated FEC,
the effective congestion window is scaled by `ceil((fec_data + fec_parity) /
fec_data)` so the derived budget covers the parity packets charged as FEC wire
bytes instead of throttling FEC data by the parity ratio. A nonzero value caps
that derived rate in encrypted data/FEC bytes per second. An unsampled RTT
uses 100ms; after sampling, a smoothed RTT at or below one millisecond or a
zero-millisecond minimum RTT sample uses a 100us floor, and other paths use
the smoothed millisecond RTT. The derived rate is cached until its raw window,
FEC parity, RTT, ceiling or MTU inputs change; normal inputs use native 64-bit
division with an exact 128-bit fallback. Each peer owns a bounded plaintext
queue with an initial ten-packet burst. The reservation horizon is the minimum
of the configured queue delay and one quarter of the current RTO.

When the derived rate changes, both budgets first credit elapsed time at
their previous rates. The new rate applies from that clock sample onward.
For example, 50 ms at 1,000 bytes/s earns 50 bytes before a rise to 10,000
bytes/s; it does not earn 500 bytes retroactively. Reservation clocks already
in the future keep their accepted deadlines. Mirrored budgets share the same
credited state; independently drained budgets retain their own prior rates.
Admission, enqueue and drain reuse an available clock sample for this update.

When the queued records finish sending, the reservation budget is credited
through the start of the last actual send before the two budgets merge.
The stricter remaining credit is retained. Both clocks then use the post-send
clock, so time spent blocked in output cannot release a catch-up backlog.

ARQ checks queue capacity before changing a new PUSH packet's transmission
state. An empty queue whose reservation and actual-send budgets both admit a
record now seals and sends it immediately without queue storage or a plaintext
copy; a failed send falls back to owning that plaintext for retry. An empty
queue with full reservation credit admits without a clock read or bucket
refill. While no queue has diverged the budgets, immediate output charges the
reservation bucket and mirrors credits/clock into the actual-send budget
without a second bucket peek; a drained queue merges the stricter credits and
later clock from both budgets before resuming mirrored accounting. Queued data
is encrypted with current traffic keys at actual output and charges the
post-output clock, so a stalled socket cannot release a backlog. Socket/key-confirmation failures keep the accepted plaintext for
retry. The send timestamp uses a conservative lower bound on departure, while
local/remote windows and normal loss recovery retain their bounds.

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
Enabled pacing allocates queue entries and compact plaintext storage lazily on
the first queued record, grows them geometrically up to `queue_packets` entries
and `queue_packets * MTU` bytes, compacts on ring wrap, and releases both when
the queue drains; immediate output allocates no queue storage and the disabled
default allocates none. Close waits for reliable byte acknowledgment;
abort/shutdown release unsent queued records with their owning peer.

`burst_packets` must cover two maximum FEC groups' output, and `queue_packets`
must cover that burst and stay within 256. Queue delay must be 1..1000ms; the
RTO-based bound may be tighter. Invalid endpoint policies return
`InvalidPacingPolicy`. The fixtures accept `NETZ_KCP_PACING=1` and
`NETZ_KCP_PACING_RATE`; the QUIC matrix accepts `--native-pacing-rate`, with
zero selecting congestion-derived pacing.

Full performance/default qualification and the original requirements remain
in [ACCEPTANCE.md](ACCEPTANCE.md).
