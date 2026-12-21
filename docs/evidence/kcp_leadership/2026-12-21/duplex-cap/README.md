# Reverse serialization on the single-flow cap

The comparator runs real UDP and verifies receiver completion for each
32 KiB write workload. Both layouts use a 10 Mbit/s forward serializer,
10 ms propagation each way and an 80 KiB shared admission limit.
The duplex control gives reverse traffic a separate 10 Mbit/s serializer.
This removes forward service from reverse serialization wait and increases
aggregate service capacity. The queue limit still counts data waiting
for forwarding in either direction.

The sole client and server run on CPUs 4 and 5, the relay on CPU 6 and
the controller on CPU 2. Each size uses eight pairs with alternating
layout order. The fixed ReleaseFast native peer matches runtime
`a07465982d`; its manifest includes the patch against `02bd03bfb8`.
The fixed QUIC peer at `a4ab2515dd` retains its CUBIC/pacing policy.
[Native source manifest](../rto-probe/probe-native.manifest.json) · [QUIC source manifest](../../2026-12-20/clean-partial-zero/netz-kcp-partial-zero-quic-bench.manifest.json)

## Effect of separate reverse serialization

The audit verifies 160 transfers. The table uses 2 MiB transfers and
shows medians unless an interval is given. Forward idle counts every
nanosecond without forward serialization, including reverse service on
the shared FIFO. Forward idle and compact-ACK queue wait in the table
cover the period after the first 150 ms of large-data serialization.

| Profile | Duplex/shared goodput ratio (95% CI) | Shared → duplex forward idle | Shared → duplex compact ACK wait p95 | Duplex goodput / QUIC (95% CI) |
|---|---:|---:|---:|---:|
| Plain, default | 1.214 [1.153, 1.246] | 398.6 → 20.3 ms | 44.4 → 0 ms | 0.958 [0.957, 0.964] |
| FEC, default | 1.154 [1.133, 1.216] | 267.5 → 0 ms | 38.1 → 0 ms | 0.947 [0.947, 0.949] |
| Plain, derived pacing | 1.022 [1.013, 1.024] | 52.7 → 21.4 ms | 31.0 → 0 ms | 0.957 [0.951, 0.958] |
| FEC, derived pacing | 1.032 [1.017, 1.035] | 55.3 → 0 ms | 28.0 → 0 ms | 0.948 [0.934, 0.949] |
| Fixed QUIC | 1.032 [1.031, 1.035] | 42.9 → 0 ms | — | — |

In the later interval, the p95 count of large ingress datagrams in a
trailing 1 ms window falls from 33.5 to 4.5 for default plain and from
27.5 to 4 for default FEC. The 512 KiB default goodput ratios also improve,
at `1.152 [1.125, 1.235]` plain and `1.207 [1.184, 1.225]` FEC.
Both 512 KiB paced throughput intervals cross parity. Initial forward
idle on the 2 MiB duplex pair is 38.8 ms default plain, 32.0 ms
default FEC and 13.1 ms QUIC. The short transfers expose the cost of
startup even after reverse queue wait has effectively gone away.

On the 2 MiB duplex control, paced plain records median retransmits
of 11 and median admission drops of 10.5. Both medians are zero on the
original shared fixture, and FEC's paced medians are zero on both
layouts. Fixed QUIC's duplex median admission drops rise to 32.5.
Use the relay drops to assess QUIC loss in this fixture.
[Primary audit](report.json) · [Raw paired traces](paired.tar.gz)

## Explicit 9.6 Mbit/s pace ceiling

An additional 96 transfers pair derived pacing with the same policy
capped at 1,200,000 bytes/s on each layout. This gives the shared
link 4% nominal headroom for feedback. The QUIC control keeps its
original policy in each run. Throughput and CPU are paired median ratios
relative to the same layout with derived pacing and no explicit ceiling.

| Layout / profile | Goodput ratio (95% CI) | CPU time ratio (95% CI) | Median retransmits |
|---|---:|---:|---:|
| Shared plain | 0.990 [0.988, 0.991] | 1.322 [1.187, 1.382] | 0 → 0 |
| Shared FEC | 0.992 [0.991, 0.993] | 1.310 [1.125, 1.423] | 0 → 0 |
| Duplex plain | 0.972 [0.970, 0.973] | 1.326 [1.115, 1.346] | 8 → 0 |
| Duplex FEC | 0.965 [0.963, 0.975] | 1.223 [1.146, 1.291] | 0 → 0 |

The ceiling reduces later compact-ACK wait p95 on the shared path
from 30.8/28.2 ms to 6.8/6.8 ms plain/FEC. The p95 ingress count falls
from 8/8.5 to 2/2. All eight duplex plain capped trials have zero
admission drops and retransmissions. Both shared profiles spend more
time without forward serialization and lose 0.8–1.0% goodput.
The configured ceiling is retained as a control. A sender change needs
to reduce concentrated bursts while preserving rate, startup and CPU.
[Ceiling audit](ceiling-report.json) · [Raw ceiling traces](ceiling.tar.gz)

## Replay

From the repository root, extract each archive into the same directory.
The independent fixture checker validates per-lane serialization, queued
bytes, fixed image hashes, peer policies, completed bytes and checksums
before summarization. The analysis uses bootstrap 95% intervals of paired
ratios or differences.

```sh
probe=docs/evidence/kcp_leadership/2026-12-21/duplex-cap
python3 -B "$probe/analyze.py" "$replay/paired"
python3 -B "$probe/analyze.py" "$replay/ceiling" --sizes 2097152 --cap 1200000
```

`run_pairs.py` recreates both cases with the same options and the frozen
native and QUIC peer paths under `taskset -c 2,4,5,6,7,8`. The rejected
launch attempted to create a results directory already occupied by the
runner's log and stopped before starting any transfer. The corrected
driver writes each launch log alongside its results directory.
[Rejected launch](launch-rejected.tar.gz) · [Duplex smoke and bandwidth-step control](fixture-smoke.tar.gz)
