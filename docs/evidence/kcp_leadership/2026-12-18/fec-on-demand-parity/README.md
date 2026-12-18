# On-demand FEC parity coding and bounded receive storage

## Mechanism

This change starts at `70ddfd936` on `kcp-notification-policy`. The encoder
retains only its data columns, pads active short columns at sealing, and codes
one selected parity row directly into the borrowed output frame. It initializes
that row with the first GF(256) product rather than clearing and XORing a full
row first. Systematic output, parity indices, configured/adaptive limits,
retention/ACK guards, deferred-tail deadlines, output-failure index consumption
and subsequent retry policy remain intact. A new data PUSH completes any
prepared parity tail before data storage is reused.

The decoder group array grows as groups arrive. Group byte capacity rounds in
256-byte increments instead of 1024; group count, age, distance and conservative
retained-byte limits are unchanged. Complete groups still retain only bounded
deduplication tombstones. This changes allocation and coding, with no change to
packet headers, AEAD, KCP/FEC framing or parity contents. `Peer.pending` remains
allocated because partial stream reads use it.

## Correctness and fixed artifacts

- Debug `test-kcp run-kcp-echo`: 318/318 tests and public authenticated FEC echo
  pass (`logs/debug-tests.log`).
- ReleaseFast `test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer`:
  318 KCP tests and 4 official C interop tests pass (322/322); both peers build
  (`logs/release-tests.log`).
- The new coding test checks all selected rows against complete codec encoding;
  existing independent Go fixtures, poisoned storage, bounded erasures and
  output-failure/deferred-tail tests also pass. The lazy group test verifies
  bounded arrival-driven capacity; allocation-failure sweeps remain passing.
- `layout.json` verifies all 73 original direct offsets. `all-layout-sizes.json`
  verifies Owner 848, Peer 4960, Encoder 176, Node 64, Registry 48 and Context
  3584 in baseline and candidate.
- Candidate production SHA256:
  `c32f1a85c077ab0d058f48cc7194c5053352e87230b446daa7ba76d02496f3d3`.
- Candidate scaling SHA256:
  `f8ae26e08246329bb755a6f716968faaafa1e12dc80577d2f083c71c03f9359e`.
- Frozen baseline is the preceding burst-deferral checkpoint, production
  `77ebecc38b670027a40fa63411129924c0af669b02dbce1c949322d12655d50d`
  and scaling
  `4024dc79408856495e2592d89069efbcee99fd4dd82f02c569980f16bddf2118`.
- Both manifests include source patches, all KCP source hashes, dependency
  revisions and complete workload sources. Benchmark inputs match between
  baseline and candidate. All runs use alternating fixed-CPU pairs, serial
  stages, original workloads and recorded shared-host load.

Post-pull verification at `37cdeb195412960ada91e2718dcde6f57f7b926f` passes
318 Debug and 322 ReleaseFast/official-C tests, the public authenticated echo,
and all direct layout offsets. Runtime/dependency fingerprints match the
qualified manifests, and both rebuilt peer binaries are byte-identical to the
frozen candidates (`postpull-build-receipts.json`, `logs/postpull-*.log`).

## Fixed qualification

All **2,672 transfers** pass independent byte/completion checks: 1,424 primary,
1,216 sixteen-pair followups and 32 focused RSS-confirmation transfers. Every
stage/check/resource exit is zero (`primary-receipts.json`,
`primary-continuation-receipts.json`, `followup-receipts.json`,
`rss-confirmation-receipts.json`). `raw-audit-receipts.json` re-reads the actual
logs for all 16 stages. `commands.json` preserves replayable commands and
`summary.json` retains every unfavorable metric and uncertainty interval.

Cells below are proven wins / losses / intervals crossing parity. Ratios are
candidate/reference throughput and reference/candidate for lower-is-better
metrics. Shared-host load is retained; these matrices do not establish absolute
host capacity. GNU-time RSS in the loopback bulk matrix is preserved but does
not rank executable-specific memory.

| Matrix | Throughput | p50 | p99 | CPU | RSS | Wire |
|---|---|---|---|---|---|---|
| Fixed native scaling | 3/0/29 | 2/2/28 | 0/2/30 | 0/0/32 | 9/5/18 | 0/2/30 |
| Pinned Go scaling | 32/0/0 | 32/0/0 | 22/0/10 | 30/0/2 | 32/0/0 | 16/16/0 |
| Stock-Go service | 2/2/2 | 5/0/2 | 4/0/3 | 13/0/0 | 13/0/0 | 5/2/6 |
| Fixed native 4 MiB bulk | 0/0/4 | - | - | 0/0/4 | 0/0/4 | 0/0/4 |
| Stock-Go impaired bulk followup | 1/1/3 | - | - | 5/0/0 | 5/0/0 | 1/2/2 |
| Fixed native impaired bulk followup | 1/0/4 | - | - | 0/0/5 | 0/3/2 | 0/1/4 |

### Repeated memory gains and native scaling

All four N256/FEC rows prove RSS gains in sixteen paired rounds. The table uses
the sum of both peers' executable-verified VmHWM, including setup/close/drain;
its paired ratio is the median of per-pair ratios, so it may differ slightly
from the ratio of the separately reported medians.

| N256 workload | Baseline KiB | Candidate KiB | Paired RSS ratio | 95% interval |
|---|---:|---:|---:|---|
| p64 isolated | 46,184 | 44,666 | 1.0307 | 1.0235-1.0410 |
| p64 shared | 23,418 | 21,992 | 1.0635 | 1.0600-1.0666 |
| p1024 isolated | 58,588 | 55,976 | 1.0454 | 1.0418-1.0514 |
| p1024 shared | 35,794 | 33,318 | 1.0743 | 1.0711-1.0768 |

The p1024 shared median falls about 6.9% and isolated about 4.5%. Primary N256
p1024 shared is 35,832 to 33,314 KiB (paired 1.0759); isolated 58,626 to
56,020 KiB (1.0481). This narrows the N256/FEC memory cost relative to older
checkpoints without claiming that every smaller row saves RSS.

The sixteen targeted scaling rows (512 transfers) have throughput 0/0/16,
p50 1/0/15, p99 1/0/15, CPU 1/0/15, RSS 9/1/6 and wire 0/1/15. Both primary
p99 losses (N1/FEC/p64 isolated and N256/FEC0/p1024 shared) and both primary
p50 losses (N8/N64 FEC/p1024 isolated) do not repeat as significant losses.
All four N256 throughput/p99/wire followup intervals cross parity. Retained
costs include an 8 KiB N1/FEC0/p1024 shared RSS increase and a tiny N8/FEC/p1024
isolated wire loss. Every primary loss remains in the dataset.

### Echo and RSS confirmation

The primary 192-transfer echo matrix has all 12 p99 intervals crossing,
p50 1/1/10, elapsed 0/2/10, CPU 0/1/11, RSS 2/9/1 and sent bytes 0/2/10.
Sixteen-pair echo followups cover all six original conditions (384 transfers).
All sent-byte intervals cross; p99 has one loss1/p64 win and 11 crossing.
The prior elapsed and p50 losses do not persist as significant losses. The
impaired followup retains burst3/p64 CPU loss 0.9219 [0.8643-0.9546], small
RSS losses in three rows, and unfavorable burst3/rate10 p1024 p99 medians.

Clean followup has all four p99/CPU intervals crossing, loopback/p64 p50 and
RTT20/p64 elapsed wins, and three RSS losses. The first RTT20/p1024 RSS followup
had ratio 0.9207 after baseline RSS abruptly fell from pair 6 while the candidate
stayed steady. The preserved focused sixteen-pair repeat instead has baseline
7,320 vs candidate 7,336 KiB, ratio 0.9978 [0.9967-0.9989]; p50/p99/elapsed/CPU/
sent-byte intervals all cross. The larger RSS effect did not reproduce; the
small 16 KiB cost remains explicit. No cause is asserted from that step alone.

### Production service, bulk and compatibility

Pinned Go scaling has 32/32 throughput, 32/32 p50/RSS and 22/32 p99 wins;
CPU has 30 wins and 2 crossing. All FEC-on wire rows win and the 16 FEC-off
wire losses remain. Stock-Go service retains CPU/RSS 13/13 wins and no p99
losses. Sixteen-pair impaired Go bulk confirms reorder5 throughput win 1.1734
[1.0894-1.2143], RTT20/loss1/rate10 crossing, and burst3 throughput loss 0.8738
[0.8302-0.9234]. Burst3/reorder5 bulk wire losses remain 0.9860/0.9770;
loss1/rate10 wire intervals cross with unfavorable medians.

The fixed-native impaired bulk followup (160 transfers) proves reorder5
throughput gain 1.0546 [1.0053-1.0793]; RTT20, loss1, burst3 and rate10 all
cross. CPU all crosses; three small RSS losses and a tiny loss1 wire loss
remain (`native-condition-followup-resources.json` and its separate calculator
receipt). Fixed-native 4 MiB bulk has all four throughput/CPU/wire intervals
crossing. Actual mixed old/new peers pass all 64 transfers, both assignments
and payloads on loopback and lossy RTT20, with frozen manifests checked.

Exploratory and rejected attempts, including the two-arm Select experiment,
the rejected removal of Peer.pending, preload diagnostics and available raw
logs/tool receipts, remain under `experiments/`. The checksum work in the
inlined benchmark server explains the misleading `Io.concurrent.start` perf
symbol; the two-arm Select code was reverted.

The complete strongest-KCP objective remains active. This checkpoint does not
establish industry leadership or close the remaining service, wire, pacing,
adaptation, official ikcp/QUIC, security, lifecycle and resource requirements in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).
