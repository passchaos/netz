# Shared FEC cost and atomic read publication

Starting commit: `023b85e94e3e81ead65e0656f371ba8bfd37ca8c`. Fixed
production/scaling baselines preserve the authenticated-feedback checkpoint
before the read-path edit. The complete strongest-KCP objective remains active.
This checkpoint does not establish industry leadership or strict improvement
across every resource and service metric.

## Diagnostic finding

The N256/shared/1024 profiles verify 262,144,000 application bytes per direction.
Instrumented FEC-on process CPU is 17.954832 s versus 8.546647 s with FEC off.
AES-CTR accounts for 16–18%, clock work 8–10%, and GHASH 5–6%; scheduling,
futex and copying work also contribute. Parity preparation is only 1.7–2.3%.
These instrumented diagnostics do not qualify an uninstrumented throughput gain.
`profile-commands.json`, `baseline-findings.json`, and both profile directories
retain the commands, raw data, symbols, resource receipts and binary identity.

Source review found that successful consumption published state, then deferred
read-direction release locked the owner again and published a second time.
The real UDP ready-read regression fails on the baseline with expected one,
actual two generation advances; 258/259 tests pass. Its exact source, import
patch, receipt and terminal log are preserved under `baseline-read-*` and
`read-release-baseline.json`. Owner output flushing holds state throughout;
the profiles and source do not support a concurrent-output-reordering repair.

## Implementation and correctness

Successful message, pending-prefix, partial-stream and graceful-EOF reads now
clear read ownership under the guard already protecting consumption, then
publish once. Empty stream chunks retain ownership and continue; error and
cancellation paths retain deferred release. The four nearby UDP tests cover
publication count, partial reads, a non-consuming undersized-message error and
another reader waiting for the same direction. Existing tests additionally
cover empty chunks, deadline expiry, cancellation, shutdown and instance reuse.

The candidate passes 262 Debug tests, 266 ReleaseFast/official-C tests, the
public authenticated FEC echo and both optimized peer builds. Actual Owner,
Peer and Encoder sizes (848/4960/176 bytes) and all 73 original member offsets
match. No field, allocation or policy parameter is added. The fixed manifests
preserve current runtime/new-test sources, unchanged workloads, dependencies
and binary hashes; `fixed-manifest-audit.json` verifies them against disk.

## Completed concurrency qualification

Both initial eight-pair N256/shared/FEC probes independently pass. Throughput
ratios are 0.98597 (95% interval 0.96171–1.07663) for 1024 bytes and 0.98563
(0.94187–1.03072) for 64 bytes. These do not establish a gain. The first
1024-byte probe records baseline/candidate CPU medians 2.02284/2.01016 s and
RSS 32820/32514 KiB; the unfavorable small-message medians remain preserved.

The complete native matrix independently verifies all 512 transfers and
32 paired rows, on the same fixed workload sources and alternating CPUs.

| Metric | Favorable intervals | Crossing parity | Unfavorable intervals |
| --- | ---: | ---: | ---: |
| Completed throughput | 2 | 30 | 0 |
| p50 | 2 | 30 | 0 |
| p99 | 0 | 30 | 2 |
| Process CPU | 4 | 27 | 1 |
| Executable-sampled peak RSS | 0 | 32 | 0 |
| UDP bytes/application byte | 2 | 30 | 0 |

Native N256/shared/FEC throughput ratios remain uncertain: 0.97780
(0.89049–1.05428) for 64 bytes and 0.99196 (0.96284–1.05793) for 1024 bytes.
The original matrix retains unfavorable p99 intervals for N8/shared/1024/FEC
and N64/isolated/64/no-FEC, and a small CPU cost for N64/isolated/64/FEC.
Separate sixteen-pair followups run after the original qualification;
they do not replace those original rows.

The pinned stock-Go scaling matrix independently verifies all 384 transfers.
Thirty throughput intervals favor netz, one crosses parity and one favors Go.
N256/shared/FEC/64 remains slower: 2.01231 versus 2.07871 MiB/s, paired
0.96469 (0.91291–0.99120). Its wire cost is 20.34469 versus 8.19651 UDP bytes
per application byte. N256/shared/FEC/1024 is 23.43442 versus 27.25488 MiB/s,
paired 0.84856 (0.83491–1.00453), with wire cost 7.37218 versus 3.51228.
The latter interval crosses parity; its unfavorable median is not hidden.
N256/isolated/FEC/1024 p99 remains 52.66291 versus Go 14.42218 ms.
Scaling resource intervals show 25/32 unfavorable wire rows despite 32/32
favorable executable-sampled RSS rows. Runtime, authenticated key/replay and
FEC protection differences remain explicit in each reference receipt.

## Final service and followup assessment

All 1552 primary transfers independently pass: 32 initial probes, 512 native
scaling, 384 Go scaling, 192 six-link echo, 208 stock-Go service, 64 native
bulk and 160 targeted followups. Every terminal runner, independent checker
and supplemental resource calculation returns zero. `assessment.json` keeps
the complete counts and all unfavorable resource rows.

The original twelve-row native echo matrix has no proven p50 gain or loss.
Burst/1024 p99 has an unfavorable 0.98774 interval (0.97751–0.99814), and
rate10/64 CPU has 0.95528 (0.87239–0.98045). All four native bulk throughput,
CPU, GNU time RSS and wire intervals cross parity. Stock-Go service has six
favorable primary intervals, six crossing and one unfavorable: pure RTT20 bulk
is 0.96304 (0.95094–0.97970). Resource intervals favor netz CPU in 9/13 and
executable-sampled RSS in 13/13 service rows, while 11/13 wire rows favor Go.

All five original p99/CPU losses receive separate sixteen-pair followups:

| Original unfavorable metric | Followup paired ratio | Followup 95% interval |
| --- | ---: | --- |
| N8/shared/1024/FEC p99 | 1.00901 | 0.94538–1.03638 |
| N64/isolated/64/no-FEC p99 | 0.96856 | 0.92709–1.00092 |
| N64/isolated/64/FEC CPU | 1.00610 | 1.00245–1.01225 |
| RTT20/rate10/64 CPU | 0.96275 | 0.90292–1.03370 |
| RTT20/burst3/1024 p99 | 0.99894 | 0.99576–1.01092 |

Ratios use baseline/candidate for these lower-is-better metrics. The original
losses remain authoritative records of that run; the followups do not replace
them. N64/isolated/FEC followup additionally has a small throughput gain,
1.00728 (1.00214–1.00932). New costs remain explicit: N8/shared/FEC p50 is
0.99069 (0.98197–0.99548), while rate10/64 elapsed time is 0.99817
(0.99650–0.99999), and its sampled RSS rises from 7534 to 7546 KiB with
ratio 0.99841 (0.99735–0.99947). The rate10 CPU median remains unfavorable
despite its crossing interval. These are small tradeoffs, not strict
all-resource non-regression evidence.

The internal change is retained on the experimental `kcp-notification-policy`
branch for eliminating a verified redundant lock/publication with unchanged
ownership and lifecycle contracts. Its principal N256/shared/FEC throughput
gain remains unproven; the complete strongest-KCP objective stays active.
`commands.json`, `qualify.py`, `finish.py`, `link-followups.py`, raw stage logs
and separate receipts preserve the exact serial sequence. The original full
runner is never restarted. Each subsequent runner waits for the exact prior
process and validates its complete terminal receipts before starting work.

All failed, slow, negative and partial attempts are retained. CPU covers
process lifetime including setup/close; scaling and service RSS is sampled
for the actual executable. Ordinary native bulk uses GNU time RSS, whose
different scope is reported separately. Every original current-platform gate
in `docs/kcp/ACCEPTANCE.md` remains required.
