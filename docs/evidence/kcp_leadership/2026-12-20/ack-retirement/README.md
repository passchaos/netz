# KCP send queue retirement

A duplicate ACK or a window advertisement with the current UNA used to
visit the entire send buffer in `removePrefix(0)`. The receive path also
refreshed `send_una` twice for an ACK. Prefix removal now returns immediately
for zero removals and uses an overlap-safe memory move for a nonempty suffix.
The receive path samples an ACK against its matched transmission and combines
an adjacent selective ACK with the cumulative prefix. It refreshes
`send_una` when the head changes.

The regression sends five segments across sequence wrap. It exercises both
an adjacent selective ACK and a selective ACK beyond a hole, and checks the
surviving segment order, UNA and RTT sample. Debug passed 418 tests and the
public authenticated FEC echo.

## Duplicate ACK CPU cost

The core fixture leaves 255 transmitted segments outstanding, delivers
200,000 duplicate ACKs and checks that the oldest unacknowledged sequence,
pending count and sampled RTT still match the initial flight. Eight
alternating pairs use ReleaseFast on CPU 9. Median candidate/baseline
retired user instructions were `0.141×`, with median user cycles
`0.077×`. The fixture isolates the duplicate ACK path. [Raw counters](duplicate-ack-counters.tar.gz)

## Rate-limited link investigation

The 20 ms RTT, 10 Mbit/s shared relay trace covers three pairs per profile
at 512 KiB and 2 MiB. It records the configured serializer's unused time
between the first and last large forward datagrams. At 512 KiB the median
was 117 ms for native plain, 143 ms for native FEC and 24 ms for QUIC.
Two plain 2 MiB runs had a single retransmission and a series of roughly
10 ms idle intervals without observed relay queue drops. The trace uses the
published clean-partial-parity build and its fixed QUIC fixture. [Raw timeline](rate10-timeline.tar.gz)

A separate estimator test reproduced a smoothed RTT of 20 ms after 48
samples at 24 ms. Retaining six fractional bits fixed the estimator test
and changed two early-retry deadlines. The 48-transfer Debug screen
showed a 2 MiB capped-link FEC throughput ratio of
`0.925 [0.894, 0.960]` at four pairs. The estimator candidate was
withdrawn. [Paired runs, regression output and source patch](rtt-probe.tar.gz)

## ReleaseFast qualification

The ReleaseFast run passed 422 tests including four official-C interop
cases, and completed the public authenticated FEC echo. The fixed native
and scaling binaries use the same source baseline `7d8b85c089` on both
sides of the paired runs. The candidate manifest includes the ACK
retirement patch. DWARF comparison verifies the six audited hot-state
layouts. [Build log](logs/release.log) · [Layout audit](layout-audit.json)

The native matrix completed 224 bulk transfers in 14 paired rows. The
initial 512 KiB rate10 plain result was `1.017 [1.003, 1.033]`. The first
reorder5 FEC throughput row was `0.935 [0.898, 0.998]`, and 2 MiB rate10
FEC CPU time was `1.103 [1.043, 1.186]`. The 192-transfer, 16-pair
follow-up put both throughput rows across parity
(`0.996 [0.981, 1.005]` and `1.011 [0.943, 1.051]`) and the rate10 FEC
CPU row at `0.949 [0.894, 1.054]`. The primary RTT20 FEC CPU time row of
`1.016 [1.005, 1.079]` was `1.021 [0.985, 1.056]` in a separate
64-transfer RTT20 follow-up. Plain CPU time in that follow-up was
`1.019 [1.008, 1.032]`, compared with `0.980 [0.942, 1.000]` in the
first round. [Primary and follow-up receipts](udp-results.tar.gz)

The 256-transfer shared/isolated scaling matrix showed initial
throughput losses on the shared plain 64-byte rows. The 64-transfer
follow-up put N1 at `0.901 [0.740, 1.644]` and N256 at
`0.982 [0.937, 1.067]`. N256 follow-up p99 medians were 6.19 ms
candidate and 5.43 ms baseline. An additional 64 counted transfers at
N256/1024 bytes put the four user-instruction intervals across parity.
[Scaling and counter receipts](udp-results.tar.gz)

The full default QUIC comparison verified 312 transfers across
26 rows. Bulk throughput won ten rows and lost the two rate10 rows,
where native/QUIC was `0.809 [0.789, 0.838]` for plain and
`0.732 [0.727, 0.756]` for FEC. Echo p50 had seven wins and seven
crossing intervals. Echo p99 had five wins and nine crossing intervals.
CPU time won 16 rows and lost ten, while the wire and peak RSS metrics
were higher for native in each paired row.
[QUIC receipts](reference-results.tar.gz)

The pinned stock kcp-go scaling comparison verified 384 trials in
32 rows. Throughput had 29 winning intervals and three crossing
intervals. CPU, peak RSS and p50 medians were lower for native in
32/32 rows, and p99 was lower in 31/32. Native used fewer UDP bytes in
16/32 rows. N256/1024/FEC throughput was `2.071 [1.532, 2.241]`
shared and `1.587 [1.322, 1.662]` isolated. [Stock Go receipts](reference-results.tar.gz)

## Reproduce

The archives retain the raw peer and counter logs alongside each
`results.json`. Extract them into a separate directory and run their
checkers from the repository root. They use the paths and hashes in the
original result files.

The original ReleaseFast baseline used an isolated sibling snapshot of
`7d8b85c089` with the same relative dependencies. Its snapshot was created
with `git archive 7d8b85c089 build.zig build.zig.zon build src tools examples test benchmarks support_test.zig`.
The baseline and candidate were built with Zig 0.16.0.

```sh
zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
zig build test-kcp interop-kcp run-kcp-echo build-kcp-native-peer build-kcp-scaling-peer -Doptimize=ReleaseFast -j4 --prefix zig-out/kcp-ack-retire/release --summary all
python3 docs/evidence/kcp_leadership/2026-12-20/ack-retirement/check_bulk.py zig-out/kcp-ack-retire/bulk/results.json
python3 tools/interop/kcp/scaling/check_native.py zig-out/kcp-ack-retire/scaling/results.json --qualification
python3 docs/evidence/kcp_leadership/2026-12-20/ack-retirement/check_perf.py zig-out/kcp-ack-retire/perf/results.json
python3 tools/interop/kcp/production/quic/check.py zig-out/kcp-ack-retire/quic/results.json
python3 tools/interop/kcp/scaling/check.py zig-out/kcp-ack-retire/go-scaling/results.json --qualification
```

## Publication

Commit `635e08ee4d` was pulled, reverified and pushed to
`kcp-notification-policy`. Both rebuilt native benchmark images match
their qualified binary hashes. The post-pull audit replays 1,560
completed transfers from the committed archives.
[Publication receipt](publication.json)
