# The first paced startup loss

The diagnostic peer uses the previous wire-burst source snapshot
with buffered sender samples. It records each pacing-rate change,
successful direct output and drained record on the same monotonic clock
as the UDP relay. The receiver checks every 32 KiB write in the
2 MiB workload. Rate and dispatch tracing uses Debug. Throughput
qualification uses separate fixed ReleaseFast peers.

Four rounds per layout give 32 verified diagnostic transfers. The
analyzer checks the first large dispatch against relay ingress before
aligning windows and rate changes. Shared and duplex links both have
20 ms base RTT, 10 Mbit/s forward serialization and the same 80 KiB
admission limit. Duplex also has a separate reverse serializer.

## Startup before the first drop

The 10 Mbit/s crossing is the first rate update above the nominal
forward capacity. The maximum is taken within the first 120 ms of
large-datagram ingress. The table shows medians.

| Duplex pacing profile | First rate crossing | Peak planned rate | Peak window / smoothed RTT | First drop |
|---|---:|---:|---:|---:|
| Standard plain | 50.1 ms | 33.7 Mbit/s | 64.5 segments / 24.5 ms | 366.0 ms, 4/4 |
| Two-MTU plain | 56.6 ms | 53.5 Mbit/s | 92 segments / 22.5 ms | 102.7 ms, 4/4 |
| Standard FEC | 48.2 ms | 27.1 Mbit/s | 40.5 segments / 25.5 ms | 1515.5 ms, 1/4 |
| Two-MTU FEC | 53.4 ms | 47.9 Mbit/s | 64 segments / 23.0 ms | 107.9 ms, 4/4 |

At the first forward drop, all four two-MTU plain senders are still
probing at 76–88 segments and 21–22 ms smoothed RTT. Their planned rate
is 46–51 Mbit/s. The physical relay measures median ingress of
31.0 Mbit/s in the preceding 20 ms.
Two-MTU FEC reaches 27.6 Mbit/s ingress over the same measured interval.
The shared path records zero forward drops in this diagnostic.
[Joined trace](trace-report.json) · [Trace source](trace.zig) · [Trace patch](trace.patch)

## FEC reservation at the original ten-MTU burst

The isolated control applies the previous candidate's FEC reservation
path when ten MTUs are explicitly selected. The same ReleaseFast
image runs both arms with a ten-MTU wire burst and the same derived
rate. Only the FEC arm activates the reservation. Plain is a negative
control. Sixteen alternating pairs per profile exercise a real
100 ms forward outage. A separate eight pairs cover both payload
sizes on the steady shared cap. All 128 transfers verify completed
payloads, exact policies and both peer receipts.

| Outage arm | Goodput ratio (95% CI) | CPU ratio (95% CI) | Median retries |
|---|---:|---:|---:|
| Plain control | 1.008 [0.999, 1.022] | 0.979 [0.920, 1.027] | 55.5 → 56 |
| FEC reservation | 0.994 [0.988, 1.010] | 1.069 [1.035, 1.147] | 44.5 → 45 |

Isolated FEC reservation does not reproduce the previous two-MTU
outage gain. On the steady 2 MiB cap its goodput gain is 0.018%
with three other steady intervals crossing parity. FEC reservation
alone was not selected. The first ReleaseFast build's unpaced FEC
service case fails once. The same seed passes the repeated build
and the original result remains in the build logs.
[Outage audit](reservation-outage-audit.json) · [Steady cap audit](reservation-cap-audit.json) · [Reservation control patch](reservation-control.patch.gz)

## One segment of paced probe credit per ACK

The second control keeps the pacing formula and ten-MTU burst. It
changes queue-free probe growth to one segment per advancing ACK while
the pacing hook is active. Unpaced probing uses its existing growth.
The unit test verifies one segment of credit and exit on persistent
delay. A fresh build from the immutable source snapshot passes 428
Debug and 432 ReleaseFast tests including official C interop. The
initial shared-worktree build logs are retained as build-only evidence.
All measured candidate results use the isolated image.

The 160 solo transfers use eight alternating pairs, two lengths,
both link layouts and a fixed QUIC control. Rows show paired median
goodput ratios with bootstrap 95% intervals.

| Payload and layout | Plain | FEC |
|---|---:|---:|
| 512 KiB shared | 0.9642 [0.9504, 0.9775] | 0.9569 [0.9451, 0.9689] |
| 2 MiB shared | 0.9852 [0.9459, 0.9925] | 0.9917 [0.9862, 1.0104] |
| 512 KiB duplex | 0.9912 [0.9743, 1.0277] | 0.9772 [0.9649, 1.0270] |
| 2 MiB duplex | 0.9880 [0.9855, 0.9963] | 0.9971 [0.9826, 1.0220] |

The 2 MiB duplex plain retry median falls from 4.5 to 1. The
shared plain p95 of later compact-ACK queue wait falls from 31.2
to 24.8 ms. Initial 2 MiB forward idle increases in every layout
and profile, with paired increases spanning 15.3–20.1 ms.
The shared short plain and FEC rows both lose throughput. This
experiment was withdrawn. Together with the rate-only experiments
in the preceding checkpoint it motivates queue accounting before
another growth policy.
[Paired summary](growth-summary.json) · [Growth source patch](growth.patch.gz) · [Independent rate bounds](../startup-rate/README.md)

## Replay

The raw archive contains the original relay, peer, trial and build log
bytes for all 320 verified transfers and the initial build rejection.
The manifest retains fixed binary hashes and d773 source provenance.
Replay uses the retained fixed binary paths.

```sh
evidence=docs/evidence/kcp_leadership/2026-12-21/startup-growth
receipts=$(mktemp -d)
tar -xzf "$evidence/raw-results.tar.gz" -C "$receipts"
python3 -B "$evidence/replay.py" "$receipts"
```

To reproduce the builds, check out `d773e83bd2` in an isolated directory.
The trace and reservation builds start by applying the previous
`wire-burst/candidate.patch.gz`. For the trace, copy `trace.zig` to
`src/kcp/runtime/pacing/trace.zig`, apply `trace.patch`, and use
`zig build build-kcp-native-peer -Doptimize=Debug`. For reservation,
apply `reservation-control.patch.gz` and build the same target in
ReleaseFast. The growth image starts from `d773e83bd2` and uses
`growth.patch.gz` directly. The restored receipts record binary paths,
limits, layout, each launch order and CPU placement.
[Raw results](raw-results.tar.gz) · [Provenance](provenance.json)
