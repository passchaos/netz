# Short RTT and authenticated directional FEC qualification

Starting source is `85a3e9e06dc592ff66268f1d109db7aa02a0b19a`, on the
experimental `kcp-notification-policy` branch. The previous goal turn completed
a verified commit/pull/reverification/push sequence and produced new evidence;
it was progress. The full strongest-KCP objective remains active.

## Diagnostic evidence and rejected hypothesis

Before changing the hot path, `mixed-ack-baseline` production/scaling binaries
were frozen from the verified checkpoint. Their manifests preserve exact
runtime, workload, dependency and binary identity. Two distinct diagnostic
binaries preserve their own patches, counter sources and completed build
receipts. Each executes byte-verified N256/shared/64 and 1024 workloads with
100 iterations, on fixed CPUs. All eight diagnostic peer transfers finish.
The instrumentation and report hook make these diagnostics, not performance
qualifications. No diagnostic binary is overwritten or promoted.

The initial hypothesis was that mixed ACK/PUSH records disabled delivery proof.
Both diagnostics observe zero such records in both directions and payloads.
Almost every data record already has known delivery state, so that hypothesis
is rejected. The original sources and results remain preserved.

The timing diagnostic isolates the actual small-message gate:

| N256/shared/64 | Server | Client |
| --- | ---: | ---: |
| FEC-protected ARQ records | 26368 | 26748 |
| RTT at most the 5 ms group age | 26313 | 26748 |
| Variance above group age | 0 | 0 |
| Records with prior retransmission | 0 | 0 |
| Records with receiver gap at least two | 0 | 0 |
| Link-qualified / feedback-qualified records | 0 / 0 | 0 / 0 |
| Systematic / parity packets | 26368 / 77661 | 26748 / 77666 |

The old condition requires smoothed RTT greater than the group age in delivery
qualification, feedback queries and parity spacing. Low RTT therefore clears
clean progress and prevents a receiver report even when there is no observed
loss. The 1024-byte qualification counts vary substantially across the two
instrumented runs, reinforcing that timing thresholds influence this policy;
these variations do not establish a throughput change.

## Candidate and correctness

The candidate removes only the RTT-greater-than-group-age requirement. It keeps
sampled RTT, variance at most group age, 32 fresh authenticated cumulative
delivery advances, retransmission/output/recovery resets, fresh matched
directional receiver reports, legacy full-parity fallback and the original
retention-bounded delay. Its first wave still recovers every actual data shard
of a partial group. Unknown/control/full groups retain their original behavior.
Delivered groups, unavailable delivery proof and zero RTT/variance do not spend
optional query traffic. No runtime field, allocation, wire format or parameter
is added.

The exact baseline regression runs 262/264 tests successfully and fails two
new real UDP cases: expected two FEC packets but found three, and missing
short-RTT receiver query. Its test sources, import patch and terminal log are
saved. The candidate passes 267 Debug tests and the public authenticated FEC
echo. Nearby tests cover continuously authenticated short-RTT progress,
receiver queries, bounded partial parity, and delivered/zero/unsampled/unknown/
unstable query suppression. The authenticated fixture is extracted into the
owning feedback test directory.

Final verification passes 267 Debug and 271 ReleaseFast/official-C tests, the
public authenticated echo and both optimized peer builds. Direct real UDP
erasure tests drop data and first parity at 20 ms and 2 ms RTT: deferred parity
recovers with zero ARQ retransmissions and zero retained receiver bytes.
Actual 848/4960/176 sizes and all original member offsets match; workload and
dependency identities match the baseline. `short-rtt-qualified` binaries are
frozen only after the final build handle returns zero.

The first 32 critical transfers independently pass. Both throughput intervals
exceed parity in 8/8 rounds:

| N256/shared/FEC | Throughput ratio (95% interval) | CPU cost ratio | Wire cost ratio |
| --- | --- | ---: | ---: |
| 64 bytes | 1.29689 (1.23605–1.30884) | 1.26820 | 1.38721 |
| 1024 bytes | 1.17555 (1.06843–1.19975) | 1.16702 | 1.33042 |

Throughput is candidate/baseline; cost ratios are baseline/candidate. Both CPU
and wire intervals are favorable. p99 and RSS intervals cross parity; the
1024-byte RSS and p99 medians remain unfavorable and are retained. These local
gains do not prove current superiority to Go or complete the original goal.

## V1 rejection and refined query boundary

The complete V1 native matrix independently passes 512 transfers but has
unfavorable throughput intervals for N8/shared/1024/FEC (0.92484,
0.40910–0.99117) and N64/shared/64/FEC (0.97222, 0.92693–0.97889).
The latter also has unfavorable CPU and wire intervals. The favorable N256
critical rows remain preserved and do not override those losses.

V1 is rejected. Its remaining qualification is intentionally terminated after
those native checks; all 544 independently checked native trials, 246 completed
partial Go trials and interrupted raw data remain. The partial Go matrix does
not qualify reference leadership. `v1-rejection-lifecycle.json` records the
decision, exact owned process tree, exit143 and verified terminal state. The
first stop helper failed on a process name containing spaces; the corrected
parser and complete termination are recorded. No source changed until all
owned benchmark processes were confirmed terminal.

Inspection identifies unnecessary receiver queries for groups with at least
as many actual data shards as configured parity: their first recovery wave
already consumes all parity, so no tail can be spaced. A new direct regression
fails on V1 (266/267 pass). V2 restricts queries to groups with a redundant tail,
while keeping the short-RTT repair and every existing protection bound.
Its builds, fixed-source qualification and targeted V1/V2 comparisons are
tracked separately under `bounded-queries/`.

`commands.json` preserves the original full
1392-transfer serial concurrency/Go/echo/service/bulk matrix and every
independent checker/resource command. All positive, negative and partial
results remain required; no industry-leadership or all-resource claim follows.

The final [policy-aware refinement](bounded-queries/README.md) completes 1616
independently checked transfers, 267 Debug/271 ReleaseFast+official-C tests and
current pinned Go 32/32 throughput/p50 wins. Its original negative rows,
sixteen-pair followups and remaining full-goal gaps are recorded separately.
