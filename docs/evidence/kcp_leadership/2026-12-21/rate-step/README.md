# Pacing through bandwidth changes and competing flows

The shared UDP relay can now change service rate during a packet and
pair a KCP flow against a fixed KCP or QUIC peer. The first large forward
datagram from each flow arms the 10 → 5 → 15 → 10 Mbit/s schedule, with
changes at 400, 900 and 1,400 ms. The propagation RTT is 20 ms. The
independent queue audit replays capacity integrals, queue admission,
forwarding and all peer checksums. The older fixed-rate receipts still
replay byte for byte. Two matched KCP flows now exchange CPU assignments
and client launch order on even pairs.
[Fixture and commands](../../../../../tools/interop/kcp/contention/README.md)

## Published baseline

Eight pairs per mode use the fixed ReleaseFast KCP peer from
`27e17b5e0e` with automatic pacing and 2 MiB per flow. The QUIC peer is
the same fixed CUBIC+pacing image used for the previous qualification.
The raised-rate column measures the 15 Mbit/s slice of the actual
serialization overlap. Recovery requires two full consecutive 50 ms
bins at or above 90% utilization. The reported time is the start of
that pair of bins relative to the bandwidth change.

| Workload | Plain link utilization at 15 Mbit/s | FEC link utilization at 15 Mbit/s | Primary plain/FEC share over all overlap |
|---|---:|---:|---:|
| KCP solo | 99.2% | 100.0% | 100% / 100% |
| KCP against matching KCP | 98.9% | 99.4% | 51.4% / 47.5% |
| KCP against QUIC | 92.5% | 90.3% | 6.9% / 7.9% |

The 15 Mbit/s mixed-link median recovery times are 150 ms plain and
200 ms FEC. Solo and matched KCP have medians at zero, meaning the first
two measured bins already satisfy the threshold. Wire shares include
transport headers and parity. Goodput uses receiver-verified bytes.
[Published baseline traces and smoke](published-baselines.tar.gz)

## Blended delivery-rate prototype

The sampler uses each newly retired byte once and excludes retransmitted
segments and empty application queues. A sample covers at least one
minimum RTT and four segments. The longer elapsed time between its
send and ACK spans limits compression bias. Payload rate is converted
to a FEC-adjusted wire budget and blended with the existing
window/RTT rate, with an adjustment bounded at ±25%. Explicit rate caps
and endpoints with pacing disabled skip the sampler.

The instrumented Debug run confirms that the feedback reached the real
pacing budget. At 15 Mbit/s it made 133 plain and 102 FEC rate updates
with a delivery sample. Of those, 115 plain and 85 FEC updates used
a budget below the window/RTT model. Their median ratios to the model
were 0.750 plain and 0.859 FEC. The timing probe used separate binaries
from the paired ReleaseFast measurements.
[Trace audit](trace-samples.json) · [Trace instrumentation](trace.patch)

The first 2 MiB mixed plain throughput result is `0.983 [0.882, 0.996]`
of the published peer. In sixteen new pairs it is
`1.006 [0.942, 1.048]`. The corresponding repeat wire-share ratio is
`1.011 [0.985, 1.053]`. Mixed FEC throughput is
`1.072 [0.991, 1.139]` in the first screen. The fixed-rate solo pacing
rows also cross parity.

With 2 MiB matched FEC transfers, the first flow's median share is
49.6% with two published peers and 83.6% with a prototype first peer.
The paired share interval crosses parity. With 4 MiB the respective
medians are 25.3% and 41.3%, and the 4 MiB throughput ratio is
`1.012 [0.878, 1.856]`. With two prototype peers at 2 MiB, median first
flow share is 46.2% plain and 55.2% FEC. Group roles were fixed in these
first prototype matched tests. The later candidate matrix balances
the roles on each even pair.

## Prototype limited to growing queues

The refined candidate uses the delivery-derived budget only when the
smoothed RTT rose by at least `max(1 ms, minimum RTT / 8)` over a sample.
It can reduce the current model by at most 25%, and stops using a sample
as soon as smoothed RTT drops below the RTT recorded at the sample.
The intent is to reduce delay at the drop while retaining the window/RTT
model as the queue drains or when capacity rises.

The traced plain sender used delivery samples in 40 rate updates during
the 15 Mbit/s phase, compared with 133 in the first prototype. The
median budget for those updates was 0.890 of the model. The FEC run
recorded 14 updates with a median ratio of 0.998. Neither traced profile
exceeded its model. [Refined trace](rise-trace-samples.json)

In the first mixed plain screen, KCP's overlap share rises from 6.9% to
16.6%. The paired share ratio is `2.601 [1.016, 5.499]`. The 16-pair
repeat gives `0.913 [0.754, 2.211]` for share and
`1.035 [0.954, 1.101]` for full-transfer throughput. Its down-step
p95 queue wait ratio is `0.998 [0.900, 1.051]`. The up-step utilization
ratio is `0.989 [0.969, 1.007]`.
[Mixed repeat](rise-mixed-repeat-audit.json) · [Phase bootstrap results](phase-pairs.json)

With matching FEC peers at 2 MiB, replacing the first peer raises its
median wire share from 28.3% to 49.0%. The paired first throughput
ratio is `1.072 [1.016, 1.181]`. The fixed competitor's throughput ratio
is `0.742 [0.617, 0.972]`. The common forward serialization span ratio
crosses parity at `0.968 [0.919, 1.004]`. In the balanced 4 MiB repeat,
first-flow throughput is `1.051 [0.935, 1.650]` and the share interval
crosses parity. Neither prototype established a reproducible throughput
or recovery gain against QUIC. Both prototype patches are retained and
the published sender keeps its existing window/RTT pacing.
[Matched audit](rise-matched-audit.json) · [Long-flow repeat](rise-long-audit.json)

The archived evidence covers 701 checksum-verified transfers,
including controls, follow-ups and isolated diagnostic images. The
corrected Debug builds each pass 425 tests and the public authenticated
FEC echo. ReleaseFast passes 429 tests including four official C
interop cases. The initial sampler test compile exposed an untyped
wraparound timestamp and the compiler output is retained.
[Blend receipts](delivery-blend-results.tar.gz) · [Growing-queue receipts](rising-delay-results.tar.gz) · [Build logs](logs/)

Both prototype patches apply to `27e17b5e0e`. The timing probes add the
trace patch and place the trace source at
`src/kcp/runtime/pacing/trace.zig` in the isolated source tree. Replay
each run with the recorded fixed peer binaries using `check.py`.
[Blend patch](delivery-blend.patch) · [Growing-queue patch](rising-delay.patch) · [Trace patch](trace.patch) · [Trace source](delivery-trace.zig)
