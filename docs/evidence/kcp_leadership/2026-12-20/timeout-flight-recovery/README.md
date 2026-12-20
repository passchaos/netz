# KCP timeout recovery across one transmitted flight

The capped-link trace recorded a congestion window of 44 before the first
timeout. At 908 ms the timeout set the window to 1 and its slow-start
threshold to 22. The next segment timed out at 909 ms while the same
44 segments were outstanding. It used the collapsed window to set the
threshold to 2. At 930 ms the old flight finished, and the sender still
needed 65 ms to reach a window of 2 while the smoothed RTT drained.
This was a 2 MiB plain transfer over a 20 ms RTT, 10 Mbit/s shared relay.
The relay recorded zero queue drops in this run.
[Raw trace and smoke receipts](window-trace.tar.gz)

The first timeout captures the exclusive transmitted sequence boundary.
Additional timeouts in that flight preserve the initial threshold. Fast
retries inside the same flight retain the timeout window. A cumulative
ACK of fresh data can resume window growth. During slow start, a matching
low-delay RTT sample from that fresh data can override delay left over
from the previous flight. This takes effect only in the congestion-controlled
path and uses the original timeout cut and ACK validation.

The regression sets adjacent timeouts one millisecond apart, checks a
fast retry in that flight, drains the old ACKs, and then checks recovery
using both low-delay and delayed new RTT samples. It runs at the normal
sequence origin and across wrap. The pre-fix run fails with threshold
`2` instead of `8`. Debug passes 419 tests and the authenticated FEC
echo. [Regression and Debug logs](logs/)

## Qualification method

ReleaseFast old/new runs alternate order on the same CPUs. The baseline
images come from the ACK retirement checkpoint and their runtime source
hashes match the current committed tree at `678f0ce640`. The regular
matrix retains rate10 at 512 KiB and 2 MiB, RTT20, 1% loss, three-packet
bursts, reordering and 4 MiB loopback with FEC off and on.

The reverse-path fixture uses the same bandwidth and propagation settings
as rate10. It drops server-to-client datagrams for 120 ms starting at the
320th forward datagram at least 1,000 bytes long. Every measured transfer
must record a reverse-path drop and a sender retransmission. This fixture
exercises recovery after a feedback outage while preserving the verified
application byte count. Its same-image smoke used one pair for each FEC
mode. [Fixture](compare_outage.py)

## Native old/new results

The 64 audited reverse-outage transfers give the following paired
throughput ratios. Ratios are new/old with bootstrap 95% intervals.

| 2 MiB mode | Throughput ratio | Pair wins | Retransmissions old/new |
|---|---:|---:|---:|
| Plain | 1.064 [1.032, 1.116] | 14/16 | 42 / 43 |
| FEC | 1.037 [1.014, 1.066] | 13/16 | 48 / 44 |

CPU and wire intervals cross parity in both outage rows. The regular
224-transfer matrix has two throughput wins and twelve crossing
intervals. The 2 MiB plain rate10 ratio is `1.036 [1.007, 1.054]`.
Both short rate10 profiles and 2 MiB FEC cross parity. The first plain
loss1 and reorder5 medians are `0.954` and `0.922`, both with crossing
intervals. The 16-pair repeats put plain loss1 at
`0.989 [0.920, 1.004]` and plain reorder5 at
`1.029 [0.853, 1.149]`. Their FEC repeats also cross parity. Plain
reorder5 retransmission medians were 99 old and 109.5 new in the repeat.
[Paired logs](native-results.tar.gz)

ReleaseFast passes 423 tests including four official C interoperability
cases, and the authenticated FEC echo completes. DWARF comparison covers
six hot layouts. Recovery state resides in the packet-buffer allocation.
[Build log](logs/release.log) · [Layout comparison](layout-audit.json)

## Reference and scaling results

The matched-startup suite verifies 312 transfers across 26 rows. Bulk
throughput wins ten rows and loses the two 10 Mbit/s rows. Plain is
`0.824 [0.802, 0.866]` and FEC is `0.737 [0.704, 0.755]` on those
rows. The outage gain applies to flows recovering from a timeout.

The 96-transfer paced suite also verifies the explicit 10/128 startup
and derived pacing configuration. On rate10, plain is
`0.985 [0.842, 0.987]` and FEC is `0.925 [0.923, 0.940]` relative
to QUIC. Both paced loss1 bulk rows win.

The 384-trial stock kcp-go scaling matrix has 32 winning throughput
intervals. Native CPU, peak RSS and p50 medians are lower in 32/32 rows,
p99 in 31/32 and UDP bytes in 16/32. N256/1024/FEC new/Go throughput is
`1.945 [1.787, 2.166]` shared and `1.740 [1.587, 1.829]` isolated.
[Reference logs](reference-results.tar.gz)

The 128-transfer native scaling matrix has one throughput win and
seven crossing intervals. The N256 shared plain p99 ratio was
`1.155 [0.950, 1.952]`. The 32-transfer repeat put that p99 ratio at
`0.909 [0.753, 1.134]` and throughput at
`1.095 [1.006, 1.207]`.
[Native scaling logs](native-results.tar.gz)

## Reproduce

Run from the repository root. The result archives contain the raw peer
logs next to `results.json`. Extract them to a separate directory and
pass the extracted result path to the corresponding checker.

```sh
recovery_out=zig-out/kcp-window-recovery
evidence=docs/evidence/kcp_leadership/2026-12-20/timeout-flight-recovery
baseline=zig-out/kcp-ack-retire/release/bin/netz-kcp-native-peer
candidate="$recovery_out/release/bin/netz-kcp-native-peer"
zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
zig build test-kcp interop-kcp run-kcp-echo build-kcp-native-peer build-kcp-scaling-peer -Doptimize=ReleaseFast -j4 --prefix "$recovery_out/release" --summary all
taskset -c 1,7,8,9 python3 "$evidence/compare_outage.py" "$baseline" "$candidate" --pairs 16 --cpus 7 8 9 --output "$recovery_out/outage-replay"
python3 "$evidence/check_bulk.py" "$recovery_out/outage-replay/results.json" --reverse-outage
```

## Publication

Commit `9cce6615f7` was pulled, reverified and pushed to
`kcp-notification-policy`. The post-pull Debug and ReleaseFast runs pass
419 and 423 tests respectively. Both rebuilt peer images match the fixed
qualification hashes. Archive rechecks cover 1,368 ReleaseFast transfers
and 12 diagnostic transfers.
[Publication receipt](publication.json)
