# RTT-aware retransmission policy

`Config.early_retransmit` and runtime `Options.early_retransmit` select the
sender's retry policy when the session or endpoint is created. The core default
is `false`; the runtime default is `true`. The choice is local and interoperates
with peers that use either sender policy, including official KCP peers.

To choose the legacy policy for a runtime endpoint, keep the application's
existing PSK and set the option explicitly:

```zig
const options: netz.kcp.runtime.Options = .{
    .psk = application_psk,
    .early_retransmit = false,
};
```

For a core session, enable the policy alongside its ordinary timing controls:

```zig
const config: netz.kcp.Config = .{
    .nodelay = 1,
    .interval_ms = 10,
    .fast_resend = 2,
    .early_retransmit = true,
    .reorder_grace_ms = 0,
};
```

With the policy enabled, `check` and `update` honor ordinary retry deadlines
before the periodic flush, including a direction without an RTT sample.
Validated RTT increases can extend an older in-flight timeout; existing backoff
and the original retry budget are retained. They are never shortened by this
extension.

Gap retries wait for a sampled RTT plus a reorder margin. The margin includes
three RTT variances, configured lower-layer grace, and an additional interval
for measurable jitter or sustained inflation above the validated RTT floor.
The runtime uses 10 ms lower-layer grace for negotiated FEC and 0 without FEC;
core `reorder_grace_ms` accepts 0..5000 ms. A gap deadline is clipped just before
an earlier ordinary timeout.

One valid gap ACK can allow an early retry when a flush admits no new segments.
This includes a full send window with queued application data. Fast and early
retries occur at most once before their RTO; additional duplicate ACKs cannot
repeat that retry. An ordinary timeout clears this suppression. ACK progress
removes the segment and cancels its deadline. `fast_resend = 0` disables gap
retries while the enabled policy still honors exact ordinary RTO deadlines.
The existing `fast_limit` applies to fast and early attempts.

On a sampled queued path, the first timeout of the oldest segment can
space the other first retries in the same transmitted flight. The
probe goes immediately. Later retries without gap evidence use their
ordinary deadline or a spaced deadline within a span of three minimum
RTTs capped at 60 ms, whichever comes later. A matching echo of the
probe's retransmission releases the spacing. The timer checks use the
same deadlines as the send scan.
[Timeout burst evidence](../evidence/kcp_leadership/2026-12-21/rto-probe/README.md)

`Stats.fast_retransmits` includes early retries. The ordinary timeout counter
remains separate. When a later ACK confirms the first timed-out segment's
original send and the old flight retires, the congestion window can reopen
using the reduced threshold. A covering ACK or a new-send timestamp alone
leaves ordinary timeout recovery in place. The disabled policy uses legacy
periodic-flush and fast-threshold rules. [Congestion recovery](CONGESTION.md#timeout-recovery)
The existing window, MTU, timing, minimum-RTO, stream and ACK setters retain
their contracts; the early-policy choice is an initial configuration option.

Use completed throughput, p50/p99, CPU, process RSS and actual wire traffic to
choose the policy for the application. Qualified results and retained costs are
indexed in [ACCEPTANCE.md](ACCEPTANCE.md) and [NEXT.md](NEXT.md); an implementation
gain does not complete the strongest-KCP objective.
