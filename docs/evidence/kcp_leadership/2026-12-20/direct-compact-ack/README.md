# Direct compact ACK receive path

The prior negotiated ACK implementation expanded each compact record
into a temporary buffer before invoking the general KCP parser. The
receiver now checks the compact extent and every cumulative cursor
against the transmitted boundary. It feeds the original sequence,
RTT timestamp and receive window into the common ACK retirement and
congestion path. The record is validated before applying any ACK.

The runtime also tries eligible compact ACK output before the general
FEC classification scan. An explicitly FEC-protected ACK follows its
configured protection path. The direct receiver uses the same pending
ACK scheduling and FEC progress accounting as ordinary input.

The regression compares repeated and wrapped sequence input against the
ordinary parser. It checks progress events, RTT, RTO, congestion window
and the remaining transmit queue. A compact record with one valid ACK
followed by an impossible cursor preserves the pending send and the
unsampled RTT state. Debug passes 424 tests. ReleaseFast passes 428 tests
including four official C interop cases. Both authenticated FEC echo
runs complete. DWARF verifies six hot layouts.

## Counter probe

Eight alternating pairs on CPU 9 use ReleaseFast. Each image retires
the initial flight and then processes 200,000 repeated valid ACK
records. The fixtures call the actual previous decoder and the new
direct receiver from their source snapshots. Ratios are new/old.

| ACKs per record | Retired user instructions | User cycles |
|---|---:|---:|
| 1 | 0.779 | 1.021 |
| 32 | 0.897 | 0.830 |

The repeated-record workload isolates parsing and membership checks
after delivery. [Raw counters](micro-counters.tar.gz) · [Counter receipt](instructions.json)

## Fixed ReleaseFast comparison

The old images at `e2213ad1b3` use the same negotiated ACK wire shape.
The 256-transfer native matrix observed 10,819 old and 10,854 new compact
ACK records on relayed paths. The cap bulk rows cross parity. The first
plain reorder5 throughput interval was `0.919 [0.779, 0.972]`, with CPU
time `1.072 [1.024, 1.133]`. The 64-transfer repeat puts those ratios
at `0.967 [0.853, 1.158]` and `1.057 [0.997, 1.085]`. The first
loopback echo1024 FEC CPU ratio was `1.019 [1.006, 1.031]`. Its
16-pair repeat puts it at `0.990 [0.983, 1.007]`.

The separate 96-transfer cap repeat covers 512 KiB and 2 MiB with
FEC off/on. The four throughput intervals cross parity, with median
ratios from 0.991 to 1.011. All four CPU intervals also cross parity.
[Native transfer receipts](native-results.tar.gz)

The 128-transfer native scaling matrix has seven crossing throughput
intervals and one loss at N1 isolated FEC
(`0.704 [0.598, 0.940]`). Its 16-pair repeat gives
`1.257 [0.865, 1.382]`. The repeat of N256 shared FEC gives throughput
`1.004 [0.921, 1.052]` and p99 `1.071 [0.877, 1.249]`.
[Scaling receipts](native-results.tar.gz)

## Compatibility and references

All 64 mixed builds complete both role orientations on RTT20 and loss1
with FEC off/on. Relays recorded 2,887 compact records in the client-old
orientation and 2,453 in server-old. [Mixed receipts](reference-results.tar.gz)

The stock kcp-go scaling suite audits 384 transfers across 32 rows.
Twenty-nine throughput intervals win and three cross parity. Native
CPU, peak RSS and p50 medians are lower in all 32 rows. Native p99 is
lower in 28 rows and native wire in 16. The 312-transfer QUIC comparison
has nine bulk wins, one crossing interval and two cap losses. Rate10
throughput is `0.814 [0.803, 0.823]` plain and
`0.722 [0.719, 0.730]` FEC relative to QUIC.
[Reference results](reference-results.tar.gz)

## Reproduce

Run from the repository root. Extract the result archives to a separate
directory for checking existing peer logs. For the counter probe, place
`main.zig` at `src/ack_micro.zig` in each source snapshot and copy
the corresponding ingress adapter to `src/ingress.zig`. Build that
entry with ReleaseFast and call it with the ACK count and repeat count.

```sh
ack_out=zig-out/kcp-direct-ack
evidence=docs/evidence/kcp_leadership/2026-12-20/direct-compact-ack
baseline=zig-out/kcp-compact-ack/release/bin/netz-kcp-native-peer
candidate="$ack_out/release/bin/netz-kcp-native-peer"
zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
zig build test-kcp interop-kcp run-kcp-echo build-kcp-native-peer build-kcp-scaling-peer -Doptimize=ReleaseFast -j4 --prefix "$ack_out/release" --summary all
taskset -c 2,4,5,6 python3 "$evidence/compare.py" "$baseline" "$candidate" --pairs 8 --output "$ack_out/paired-replay"
python3 "$evidence/check.py" "$ack_out/paired-replay/results.json"
```

## Publication

Commit `26dac7f397` was pulled, reverified and pushed to
`kcp-notification-policy`. Rebuilt peers have the recorded release
hashes. Post-pull checks cover 424 Debug tests, 428 ReleaseFast tests,
1,528 UDP transfers and 32 counter executions.
[Publication receipt](publication.json)
