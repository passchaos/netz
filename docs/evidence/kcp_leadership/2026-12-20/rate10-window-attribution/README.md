# Sender window and serializer idle time at 10 Mbit/s

Forty bulk transfers use a 20 ms RTT and a shared 10 Mbit/s UDP
serializer with an 80 KiB queue. The 512 KiB and 2 MiB workloads use
32 KiB application writes. Four repetitions per workload run both KCP
profiles with the fixed published ReleaseFast image and an instrumented
Debug image. The fixed QUIC image runs the same workload and relay. Each
pair reverses the execution order of the previous pair. The audit checks peer
exit status, complete application bytes and checksums, binary hashes, and
relay admission counts. [Audit](matrix-audit.json) · [Raw transfers](capped-link-traces.tar.gz)

The relay records the admission timestamp and the scheduled end of
serialization for every admitted datagram in either direction. Idle time
is the time between consecutive serialization intervals within the range
from the first to the last forward datagram of at least 1,000 bytes. The
startup column covers the first 120 ms from the first such arrival. The
protocol trace records the sender state after enqueue, ACK progress and
flush using the same host's monotonic clock with millisecond precision.

| Fixed ReleaseFast peer | 512 KiB startup idle | 512 KiB later idle | 2 MiB startup idle | 2 MiB later idle |
|---|---:|---:|---:|---:|
| KCP plain | 46.2 ms | 69.4 ms | 44.4 ms | 266.2 ms |
| KCP FEC | 43.0 ms | 117.5 ms | 52.0 ms | 430.0 ms |
| QUIC | 24.6 ms | 0.0 ms | 23.8 ms | 0.0 ms |

Values are medians of four repetitions. The QUIC later-idle medians are
zero to the precision of the relay calculation. One 2 MiB QUIC run had
21 forward queue drops. The 32 native runs recorded zero relay queue drops.

For idle intervals of at least 2 ms, the instrumented native sender most
often had queued segments and a full usable window. The usable window is
the minimum of the congestion window and both flow-control windows. Its
occupancy uses the sequence span from UNA to the next send sequence. The
audit checks that the sender also has a congestion window's worth of
buffered segments, which distinguishes a full flight from a selectively
acknowledged flight with a blocked cumulative cursor. For
the 2 MiB FEC workload, median idle time attributed to this state was
32.8 ms in startup and 55.7 ms later. Plain had 32.3 ms and 57.4 ms.
Shorter gaps contribute to the total idle time. Their timing is below the
attribution cutoff. The audit repeats attribution at both ends of the
sender clock's millisecond quantization interval.

## Holding the window when delay ends probing

When smoothed RTT crosses the delay threshold during adaptive probing,
the sender now stops increasing the window and holds its current size.
This removes the one-eighth window reduction that the delay threshold
used to apply before holding. Fast retransmit and timeout still apply
their existing loss recovery. The updated unit test expects a window of
eight across repeated delayed ACKs and sees additive growth resume
when delay clears. It fails against the previous implementation at the
first delay transition, which left a window of seven.

Debug passed 424 tests and the public authenticated FEC echo. The
first optimized run completed the echo and failed the default FEC
service test. The fixture has congestion control disabled. A repeat
with the same seed and a larger CPU affinity set passed all 424 tests
and the echo. Four official C interoperability tests passed separately.
All six audited hot layouts match the baseline. [Build and test logs](logs/)

The 224-transfer ReleaseFast screen runs 14 rows, covering 512 KiB and
2 MiB capped transfers, ordinary RTT20, 1% random loss, three-packet
burst loss, reordering and 4 MiB loopback with FEC off and on. The
512 KiB capped plain row improves to `1.020 [1.008, 1.064]` and ordinary
RTT20 plain falls to `0.980 [0.958, 0.985]`. The other twelve throughput
intervals cross parity in the screen. The 192-transfer repeat uses
sixteen pairs per row at RTT20 and 10 Mbit/s. [Paired receipts](hold-bulk-results.tar.gz)

| Sixteen-pair repeat | Throughput ratio and 95% interval | Pair wins |
|---|---:|---:|
| 10 Mbit/s, 512 KiB plain | 1.011 [0.999, 1.026] | 11/16 |
| 10 Mbit/s, 512 KiB FEC | 1.034 [1.010, 1.055] | 13/16 |
| 10 Mbit/s, 2 MiB plain | 1.019 [0.985, 1.033] | 11/16 |
| 10 Mbit/s, 2 MiB FEC | 1.024 [1.010, 1.055] | 12/16 |
| RTT20, 512 KiB plain | 1.001 [0.982, 1.020] | 9/16 |
| RTT20, 512 KiB FEC | 1.003 [0.976, 1.012] | 8/16 |

Ratios divide candidate throughput by baseline throughput, using the
median of paired ratios and paired bootstrap intervals. Wire and CPU
intervals cross parity in every repeat row. Retransmission medians are
zero in the six rows for both images.

## Reference and scaling comparisons

The same ReleaseFast candidate completed 312 transfers in 26 paired
rows against the fixed QUIC image. Among the 12 bulk rows, nine throughput
intervals favor KCP, ordinary plain burst loss crosses parity, and both
10 Mbit/s rows favor QUIC. The capped 512 KiB plain throughput ratio
is `0.830 [0.818, 0.841]` and FEC is `0.753 [0.738, 0.757]`. Their
wire costs are 1.083 and 1.162 UDP bytes per application byte, compared
with QUIC's 1.056. [QUIC audit](hold-quic-audit.json)

The 128-transfer native scaling comparison has seven throughput
intervals crossing parity and one initial loss at N1 shared FEC.
The repeat uses sixteen pairs at the same workload and gives
`1.098 [0.977, 1.200]` throughput. The first result was
`0.802 [0.788, 0.832]`. The N256 shared FEC median p99 was 7.39 ms
candidate and 7.32 ms baseline in the main comparison.

The 384-transfer stock kcp-go comparison has 30 throughput intervals
favoring native and two crossing parity. With 256 FEC streams and 1024-byte
payloads, shared throughput is `2.086 [1.909, 2.218]` times the Go reference.
The isolated ratio is `1.677 [1.613, 1.712]`.
[Native and reference receipts](hold-reference-results.tar.gz)

## Reproduce the timing audit

Apply `sender-trace.patch` and `relay-trace.patch` in a separate checkout at
`43ad06478d`. Copy `trace.zig` to `src/kcp/congestion/trace.zig` there.
Build `build-kcp-native-peer -Doptimize=Debug` in that checkout. Run the
following from the original repository root with `trace_source` set to
the isolated checkout and `trace_binary` set to its instrumented peer.
The fixed native and QUIC paths and hashes are declared in `run.py`.

```sh
evidence=docs/evidence/kcp_leadership/2026-12-20/rate10-window-attribution
python3 "$evidence/run.py" "$trace_source" "$trace_binary" zig-out/capped-link-replay
python3 "$evidence/check.py" zig-out/capped-link-replay/results.json
```
