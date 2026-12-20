# Congestion startup

`CongestionStartup` chooses the first congestion window and the initial
slow-start threshold in segments. The standard values remain one and two.
The core API applies the policy before the first `update`:

```zig
var session = try netz.kcp.Session.init(allocator, id, .{}, output);
defer session.deinit();
try session.setCongestionStartup(.{
    .initial_window = 10,
    .slow_start_threshold = 64,
});
```

Runtime endpoints inherit `Options.congestion_startup` on every connected and
accepted peer, before protocol timers start. An explicit policy is local and
does not alter handshake parameters or the KCP wire format.

```zig
var endpoint = try netz.kcp.runtime.Endpoint.bind(allocator, io, address, .{
    .psk = psk,
    .congestion_startup = .{ .initial_window = 10, .slow_start_threshold = 64 },
});
defer endpoint.deinit();
```

The first window must be 1..send_window and the threshold must be at least two.
Invalid input returns `InvalidCongestionStartup`. Core changes after the first
update return `CongestionStartupBusy`; failed changes preserve queues, buffers
and congestion credit. Applying a valid policy allocates no storage. Local send
and remote receive windows continue to bound transmitted data. Fast loss and
timeout recovery retain the existing reductions, rather than resetting to the
configured startup window. With congestion control disabled, output still uses
flow-control windows.

## Delay-aware congestion probing

After slow start exits (`cwnd >= ssthresh`), congestion avoidance probes while
the smoothed RTT stays within `max(2 ms, minimum_rtt / 3)` of the path minimum.
On local sub-5 ms paths probing adds one segment per ACK. Measurable paths with
a minimum RTT of at least 5 ms that remain queue-free (smoothed RTT within
`max(1 ms, minimum_rtt / 10)` of the minimum) add two additional segments per
ACK, growing threefold per round trip so the standard 1/2 startup still reaches
capacity promptly. When queue delay crosses the delay bound, the first
observation disables probing and resets the additive credit to the current
window. The sender holds that window while delay persists and resumes
conservative additive growth once the path drains. Fast/timeout loss recovery
keeps its existing reductions and additive state. This replaces the legacy
one-segment-per-RTT avoidance growth
that underutilized long-RTT and bandwidth-limited paths; it does not change
slow start, the wire format, handshake parameters or startup defaults.
[Capped-link trace and paired evidence](../evidence/kcp_leadership/2026-12-20/rate10-window-attribution/README.md)

Before slow start reaches its configured threshold, sustained queue delay also
exits slow start into additive avoidance without dropping the current window:
with congestion control enabled, a sampled nonzero minimum RTT and smoothed RTT
above `minimum_rtt + max(4 ms, minimum_rtt)`, the session records
`ssthresh = cwnd`, disables probing and resets the additive increment to
`cwnd * mss`. Large configured slow-start windows therefore stop before
overshooting drop-tail bottlenecks; the standard 1/2 startup still completes
slow start on its first ACK and is unchanged. See the
[slow-start delay-exit evidence](../evidence/kcp_leadership/2026-12-20/slow-start-delay-exit/README.md).

## Timeout recovery

The first retransmission timeout reduces the congestion window to one
segment and sets the slow-start threshold using the window before the cut.
The controller records the exclusive sequence boundary of the transmitted
flight. Later timeouts and fast retries within that flight retain the
threshold and the timeout window. ACKs can retire the original flight
without opening the window for a new burst.

Cumulative progress past the boundary resumes congestion growth. During
slow start, a matching post-timeout ACK with RTT within the slow-start
delay bound can keep recovery open while the smoothed RTT still reflects
the old queue. The slow-start threshold bounds that recovery.
[Trace and validation](../evidence/kcp_leadership/2026-12-20/timeout-flight-recovery/README.md)

A bounded RTO cushion (`smoothed_rtt + 40 ms`) applies only for
congestion-controlled sessions with more than one record in flight, preventing
spurious queueing timeouts during probing without delaying single-record
recovery. Adaptive state lives after the owned `packet_buffer` allocation so
Peer/Session layouts stay unchanged; allocating MTU changes copy the state and
capacity-only changes retain it. See the
[queue-free probing evidence](../evidence/kcp_leadership/2026-12-20/queue-free-probing/README.md)
for the 312-transfer matched-startup QUIC matrix, production/scaling
requalification and retained rate10 gaps, and the
[adaptive congestion evidence](../evidence/kcp_leadership/2026-12-20/adaptive-congestion/README.md)
for the original probing checkpoint.

The benchmark peers read `NETZ_KCP_INITIAL_CWND` and
`NETZ_KCP_INITIAL_SSTHRESH`. Both fields are verified on actual newly connected
peers and reported before the untimed READY exchange. The six-link QUIC runner
accepts `--native-startup 10 64`; records retain policy, exact binaries, all
byte receipts and unsuccessful trials. These settings require measured
qualification before default selection.

The complete KCP functionality/performance objective remains indexed in
[ACCEPTANCE.md](ACCEPTANCE.md).
