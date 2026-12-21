# Segment queue experiment: withdrawn

The production KCP source stays at `6d0db6f682c0f88a4f6ba60c3bcb788467c08554`.
Reducing prefix retirement cost produces a plain bulk gain, but the full native
scaling matrix retains throughput, tail and memory costs. The four-queue
prototype is withdrawn. The objective remains strongest functionality and
performance against other KCP implementations.

## Fixed sources and protocol behavior

The isolated prototype changes only `state.zig` and the new segment queue
implementation/tests. Removing a prefix advances the contiguous live slice;
storage compacts only after a substantial prefix is reclaimable. Allocation
growth succeeds before old storage is released. Emptying the queue restores
the allocation base. Ordered interior removals still move their suffix.
Tests cover an independent mixed-operation model, allocation-failure ownership,
sliding reuse and clear/insert behavior beside the owning queue module.

Every source and image is frozen before comparison. Manifests retain the Git
base, exact patch, new-file contents, source hashes, compiler version and image hash.
`audit_sources.py` independently reconstructs each tree. Source differences
remain under `source-snapshot/`; the owned worktree is restored after all images
are frozen. No production source, wire format or default policy is changed.

Official ikcp is pinned to `b1a7a2101dcbb96017681a500d6b82bbe5a88766` and stock
kcp-go to `f7d332cad5a5abc5ded9bc02f89f81803ffff866`. Official comparisons use one
UDP driver, MTU 1280, 256-segment windows, matching immediate/batch ACK policies
and timers, and congestion disabled for both engines. Go comparisons retain
stock batching, static-PSK AES-GCM and full-group FEC. Native ephemeral keys,
replay/key epochs, partial/adaptive FEC and ACK-FEC scope remain explicit in
each result. CPU/RSS include setup/drain. Alternating fixed-CPU rounds control
ordering; shared-host load limits absolute-capacity claims.

## Verification and retained failures

The first integration compile fails because the queue omits
`clearRetainingCapacity`; the interface is repaired before the image freeze.
Failed Debug and stopped Release attempts remain in the logs. The first
corrected Debug run passes 433/435: zero-draining reconnect and submillisecond
pacing-clock assertions fail. The exact same source then passes 435/435 and
authenticated FEC echo. Corrected ReleaseFast/official-C passes 439/439.
Original failures are retained without relabeling them as passes.

Restoration passes 430/430 Debug tests, 434/434 ReleaseFast/official-C tests
and authenticated FEC echo. The gates remain in `logs/restored-debug.log` and
`logs/restored-release.log`.
Original build/launch log bytes also remain in `build-and-launch-logs.tar.gz`;
readable copies only normalize trailing space.

## Performance and resource results

All 1,792 retained transport trials complete with valid byte/checksum and
resource receipts. Original matrices use eight alternating pairs; the two
cost repeats use sixteen pairs on alternate fixed CPUs. Raw trials, unfavorable
medians and crossing intervals remain in `raw-results.tar.gz`.

| Matrix | Transfers | Result |
|---|---:|---|
| Published source vs official ikcp | 224 | All 14 intervals cross parity |
| Prototype vs official ikcp | 224 | RTT20/batch bulk 1.042 [1.006, 1.094]; 13 other intervals cross parity |
| Matched native four-profile bulk | 64 | Plain/immediate throughput 1.137 [1.092, 1.331], CPU 0.961 [0.929, 0.993]; other three throughput intervals cross parity |
| Matched native shared/isolated scaling | 384 | 23 throughput intervals cross parity, one below; no proven throughput wins |
| N64/1024/plain isolated repeat | 32 | Throughput 0.985 [0.764, 1.151], p99 1.094 [0.807, 1.240]; both cross parity |
| N256/1024/plain shared repeat | 32 | Throughput 0.987 [0.940, 1.059], CPU 1.013 [0.986, 1.037], p99 1.032 [0.936, 1.247]; RSS 1.024 [1.023, 1.026] |
| Prototype vs stock-Go production | 448 | 11/12 bulk intervals above parity, one crossing, none below; CPU/RSS medians lower in 28/28 rows |
| Prototype vs stock-Go scaling | 384 | 31/32 throughput intervals above parity, one crossing, none below |

Original N256/1024/plain shared throughput loses at 0.952 [0.862, 0.997].
N64/1024/plain isolated p99 costs 1.132 [1.017, 1.710], and N1/1024/FEC
isolated CPU costs 1.017 [1.003, 1.037]. Eight original scaling RSS intervals
exceed parity. Targeted repeats do not establish throughput/tail improvements;
N256 RSS remains higher in all 16 pairs. Original losses and crossing repeats
remain distinct evidence.

The retirement microbenchmark uses 48-byte elements, window 256 and one million
single-segment prefix removals/appends. Sixteen checksum-verified runs give
25.985 paired speedup [22.728, 40.692], 8/8 wins. This measures queue work only.
DWARF sizes show a queue growing from 24 to 32 bytes, Session from 368 to 400
and Peer from 4992 to 5024. Segment stays 48 bytes, Owner 880 and FEC Encoder
184. The RSS increase is an additional measured allocation cost; it is not
explained away by the 32-byte Session layout increase.

The no-congestion bulk gain and microbenchmark do not justify replacing all
four production queues with these scaling/resource costs. Candidate Go wins
do not remove regressions against the current native implementation. Therefore
the published implementation is retained.

[All summaries](final-results.json) · [Scaling resources](native-scaling-summary.json) ·
[N256 repeat](scaling-repeat-summary.json) · [Layout sizes](layout-sizes.json)

## Replay and continuation

Extract `raw-results.tar.gz`, then run from the repository root:

```sh
evidence=docs/evidence/kcp_leadership/2026-12-21/segment-queue
python3 -B "$evidence/replay.py" "$extracted/segment-queue"
```

The replay checks every archived file hash, recomputes byte identities, verifies
original process/policy records and requested coverage, and recomputes paired
summaries. Official checks also use retained fixed images. Benchmark images
remain under `zig-out/segment-queue/`; manifests retain their source provenance.

Next isolate transmitted-segment retirement and measure allocation growth and
remapping before expanding to receive/application queues. Preserve this rejected
prototype as the reference for its costs. Official core leadership, stock-Go
small-message tails/wire, broader bottleneck/service coverage and production
lifecycle/security/resource gates remain open. QUIC is auxiliary.
