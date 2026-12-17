# Bulk transmission metadata cost

Starting checkpoint: `ebb01cacb644b6cdc58589668734afb8b4dc2597`.
The previous goal turn was progress: functional `337fad3329de` and its audit
completed commit/pull/reverification/push. The complete strongest-KCP goal stays
active; the prior 1.5-2% bulk throughput costs and all other acceptance gaps
remain required. Fixed pre-repair and receipt peers preserve exact sources,
workloads, dependencies and executable hashes in `initial-state.json`.

## Direct diagnostic evidence

Eight original 512 MiB bulk profiles complete and verify every application byte
at both peers, alternating both versions over two pairs in ordinary congestion
control and FEC-immediate modes. Each peer is pinned to the same original bulk
CPU. Hardware cycles/instructions and 199 Hz user-cycle DWARF samples accompany
exact commands, logs, raw-data hashes and compressed raw perf archives. Profile
timings and wrapper resources are instrumented diagnostics, not benchmark wins.
`profile-receipts.json` embeds the exact original driver; `profile-initial.py`
keeps its source after the later unique-output candidate driver was prepared.

Receipt sender instructions increase 7.1629/7.1666% in ordinary congestion
control and 5.5080/5.5004% in FEC-immediate mode. Receiver instruction changes
are only 0.04-0.44%. Ordinary sender flush samples increase from 15.37/16.20%
to 23.66/21.32%. `profile-findings.json` independently recomputes both peers'
counters. The existing whole-source repair's bulk costs are therefore not
attributed to receiver RTT logic merely from a source guess.

Both original and current flush assembly retains common queue-prefix copies.
Their common samples do not establish a new prefix-copy regression. The current
transmission loop additionally loads data pointer/length, sequence and metadata
before checking whether a segment requires transmission, and writes its optional
attempt tag on the unsent path. The pre-repair loop first checks retry conditions.
Both annotated fixed executables remain available; exact profiled flush and
transmission sources are preserved alongside them.

## Candidate and current verification

The candidate first selects the retry reason through a pointer, inspecting only
initial/timeout/fast conditions. An actual selected send then prepares timestamp,
transmission count, RTO and retry deadline. It carries no payload or complete
segment snapshot. Only after successful packet packing are those fields committed;
fast retry alone resets fast ACKs. Reason precedence, saturation/backoff, wrap,
failed output, counter updates and selected-prefix ACK semantics stay intact.
The existing nearby regressions exercise those contracts rather than a new test
that mirrors the plan structure.

The first fields-only candidate passes 279 Debug and 283 ReleaseFast/official-C
tests, public echo, optimized builds and actual layout checks. All 288 critical
and bulk transfers independently pass. Its FEC/CC primary throughput interval
is unfavorable, 0.97177 (0.93407-0.99533); every row remains in
`fields-only-assessment.json`. Eight additional profiles verify 512 MiB at both
peers and reduce sender instructions about 4.2%/3.25% versus the receipt binary,
but do not erase every original cost. It is an intermediate candidate, not an
adopted or fully qualified improvement. Exact sources, commands and manifests
remain independent. Its actual assembly retains eager selection-result loads.

The refined candidate directly tests whether sending is needed and determines
the retry reason only after selection. The compact successful-packing metadata
contract is preserved. Final 279 Debug and 283 ReleaseFast/official-C tests,
public authenticated FEC echo and both optimized peers pass. Captured source
inputs match the successful build before transmission-due peers are frozen.
Actual Owner/Peer/Encoder sizes remain 848/4960/176 and all 73 original member
offsets match. Workloads, clean dependency commits, Zig version, optimize and
notification policy match both references.

`commands.json` prepares every original 1392-transfer critical/native/Go/echo/
service/bulk gate on the fixed current-receipt baseline and candidate. Additional
64 long-bulk and 128 pre-repair-bulk transfers check the observed cost against
both references without replacing the original cases. Independent CPU/RSS/wire
checks retain their original resource scopes. Refined candidate profiling uses
unique outputs after a successful freeze. The final eight profiles reduce sender
instructions another 2.28%/1.75% relative to fields-only; receiver changes remain
small. All 24 diagnostic profiles verify 512 MiB at both peers. Their clocks and
wrapper resources remain diagnostic; formal performance uses uninstrumented peers.

## Complete fixed qualification

All 1584 final uninstrumented transfers independently pass: 32 critical, 512
native scaling, 384 pinned-Go scaling, 192 six-link echo, 208 Go service, 64
original bulk, 128 pre-repair bulk and 64 long bulk. All 544 justified follow-up
transfers also pass: 160 native, 128 echo and 256 original-reference bulk.
Original and follow-up samples stay separate. All 2440 intermediate/final/
diagnostic transfers, the initial setup failure and every adverse row remain
preserved. raw-audit.json verifies all 2416 uninstrumented transfers against
4832 raw peer logs and all 48 lossless raw perf archives against their SHA256.
Uncompressed working copies remain locally at recorded paths; the scoped ignore
file keeps them out of Git while gzip archives retain every original byte.

Final production/scaling SHA256 values are
`653bfac594995aade1a4b146996f06660df39265883d24f2b8b5321e4e60827e` and
`93d5989c9330ac4208d000104ec27d190fdff6abb8bc054e9641f687835a4272`.
commands.json, receipt-embedded drivers, independent resource scripts and
initial-assessment.json/final-assessment.json preserve reproducible coverage.
No implementation or test build competes with an active performance matrix.

## Measured gains and costs

Ratios above one favor the final candidate. Against the preceding receipt
implementation, ordinary immediate 4 MiB bulk improves throughput 1.02669
(1.02073-1.16372) and CPU 1.01650 (1.00697-1.03028). Its 64 MiB repeat improves
throughput 1.02761 (1.00191-1.06153) and CPU 1.01496 (1.00864-1.02364).
Ordinary congestion-controlled 4 MiB CPU improves 1.01019; FEC-immediate 64 MiB
CPU improves 1.01288. Other bulk throughput intervals cross parity, despite
favorable medians. Every original uncertainty remains recorded.

The sixteen-pair pre-repair comparison has a small adverse ordinary-immediate
throughput interval, 0.99318 (0.96782-0.99981). Its 32-pair repeat crosses parity,
0.99762 (0.99483-1.00149). No throughput or CPU interval in that repeat is adverse;
FEC/congestion throughput improves 1.00499 (1.00303-1.01212). The original
receipt repair's significant 1.5-2% bulk losses do not repeat here. FEC-immediate
repeat throughput/CPU medians remain unfavorable, with intervals crossing parity.

Complete native scaling has zero proven throughput gains, three adverse and 29
crossing intervals. CPU has six favorable, three adverse and 23 crossing rows;
p50/p99 each have three favorable and one adverse row. RSS intervals all cross
parity; wire has one favorable and one adverse row. All affected rows receive
sixteen-pair repeats. Shared N64/N256 original adverse metrics do not repeat.
Isolated N64/1024/no-FEC retains paired throughput 0.97910 (0.90987-0.99989) and
CPU 0.97518 (0.91930-0.99954), both close to parity at the upper boundary.
Its raw medians and every unfavorable paired median remain preserved. Original
echo RSS, burst CPU and capped-link p50/p99 adverse intervals do not repeat.
No strict all-resource improvement follows. GNU-time bulk RSS stays separate
from executable-specific scaling RSS. Shared-host load limits capacity claims.

Pinned Go scaling has 30/32 proven throughput, 29/32 p50, 24/32 p99, 26/32 CPU
and 32/32 RSS wins. Shared/isolated N256/FEC1024 throughput remains uncertain,
ratios 1.06768/1.09205 with crossing intervals. Shared p99 improves, but isolated
p99 remains 56.39032 versus Go 18.61088 ms. Scaling wire loses 28/32 intervals.
Go service retains RTT20 bulk loss 0.97088 and capped RTT20 bulk loss 0.96005;
11/13 service wire rows are adverse. Both live upstream heads match the pins.

## Next whole-goal work

The complete strongest-KCP objective stays active. Preserve the isolated N64
cost rather than inferring its cause from a bulk profile. The largest current
tail gap remains isolated N256; inspect native receive accounting and the public
runtime budget at the existing safe ownership/cancellation boundary. Native
socket yielding is counted per socket at 64 fast packets and resets on fallback,
while public runtime maybeYield spends a shared executor quantum and forces an
I/O poll when its adaptive time slice expires. This is source evidence for the
next bounded experiment, not an implemented or qualified fairness improvement.
Default wire, adaptive FEC/pacing, current official ikcp/QUIC performance and all
remaining service/security/lifecycle/resource requirements in ACCEPTANCE.md remain
required. Functional commit `4781cab51bdc8517d47008383809ffb60138aa9b` completed
commit/pull/reverification/push on kcp-notification-policy. Both post-pull builds
pass and actual binary hashes still match the qualified peers. Exact logs and
postpull-validation.json preserve that sequence; the full-goal gaps remain open.
