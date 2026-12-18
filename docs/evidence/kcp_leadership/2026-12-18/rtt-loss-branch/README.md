# RTT-aware retry selection with an inlined stable path

This candidate retains the complete Linux/aarch64 strongest-KCP goal and starts
at `78b61005b`. It keeps the RTT-aware exact retry policy and per-scan immutable
inputs from the preceding
[snapshot candidate](../rtt-loss-snapshot/README.md). All preliminary variants
and the [bounded-early matrix](../bounded-early-retransmit/README.md) remain
preserved. The snapshot's confirmatory no-congestion bulk throughput losses
(`0.9265` and `0.9666`) prevent default adoption.

Stable RTO estimates now return the existing segment deadline directly. A
validated estimate larger than the segment's budget uses a wrapping extension
on a branch marked unlikely. Timeout, gap selection and transmission preparation
are explicitly inlined, allowing the per-scan snapshot to stay in scalar values
instead of being passed to helpers for every segment. This is the same bounded
retry calculation and adds no persistent state or invalidation rules.

Core `Config.early_retransmit` remains false by default; runtime
`Options.early_retransmit` is true in this candidate. RTT/FEC grace, ordinary
backoff, repeated-gap suppression, initial-output handling, congestion response
and all inline session fields retain their contracts. All 73 original member
offsets and six hot-state sizes are required before timing.

The four official-C tests additionally exercise both policy values and both
zero/near-wrap initial sequences, with explicit clock and sequence wrap
assertions. Unique message-ID prefixes verify complete ordered delivery rather
than allowing identical messages to mask replacement. This produces sixteen
scenarios against the unchanged pinned ikcp source; only the repository-owned
test bridge seeds empty reference peers.

The already-running snapshot matrix finishes before these builds or tests
start. Debug, ReleaseFast/official-C, public authenticated FEC echo, exact layout
and a fixed sixteen-pair four-profile loopback bulk comparison precede the full
native/Go/echo/stock-Go/bulk/mixed matrix. Every failure, slow sample, adverse row,
source/dependency/workload hash and raw receipt is retained.

Current status: prepared source; no default or leadership claim is made.
All remaining current-platform service, functionality, pacing/adaptation,
security, lifecycle, resource and reference gates remain required in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).


Debug 331/331, public authenticated FEC echo, ReleaseFast 335/335 (including
four official-C tests with sixteen policy/sequence scenarios) and both optimized
peers pass. The daemon interruption and recovery are retained; successful tests
were reused and remaining source/dependency validation and freezing finished
without repeating them (`build-verification-v9-finish.json`). All 73 original
member offsets and six original type sizes pass in `layout.json`.

Frozen production SHA256:
`84294120c7a4867b435f6dda53239defd185f1beea4ec2b811b5c44d43a72b92`.
Frozen scaling SHA256:
`ef70c4685cb7487bcc6a02089207fe4656c23efd0be490694501727c4c6a2452`.

The initial sixteen-pair, four-profile 4 MiB loopback bulk comparison uses the
fixed on-demand-parity baseline. Full qualification remains pending.


All 128 preliminary bulk transfers and independent checks pass. Throughput
intervals cross all four profiles: native CC 1.0643 [0.9486,1.1527], FEC CC
0.9846 [0.9650,1.0092], FEC immediate 0.9796 [0.9283,1.0245], native immediate
0.9081 [0.8503,1.0515], retaining the adverse last median. CC CPU intervals cross;
NoCC CPU retains FEC 0.9902 [0.9757,0.9974] and non-FEC 0.9828
[0.9688,0.9941]. The full 1,632-transfer native/Go/echo/stock-Go/bulk/mixed
matrix is running on these same fixed binaries. This preliminary result does
not establish default adoption or complete the goal.


The complete primary matrix finishes with 1,632 verified transfers and zero
failures, including actual old/new compatibility (64). Pinned-Go scaling has
32/32 throughput/p50/CPU/RSS wins, p99 30 wins/2 crossing and wire 16 wins/16
losses. Stock-Go primary has throughput 6/2/4, p50 8/0/6, p99 5/0/9, CPU/RSS
26/26 wins and wire 9/12/5. Echo p99 has 2 wins/1 loss/9 crossing, CPU 1 loss/11
crossing, RSS/wire all crossing; the loopback/64 CPU and loss1/64 p99 losses are
selected for followup. Four-profile bulk throughput all crosses, retaining
native CC median 0.8606 and three small CPU costs. All primary adverse native
rows remain in the original results and resource reports.

The 928 targeted followup/diagnostic transfers preserve all short tests, cover
each primary adverse native shape, repeat the four bulk profiles and two echo
rows, and confirm all five impaired links against native and pinned-Go peers.
A separate 1000-request N1/FEC-on1024 diagnostic examines sparse short-trial
throughput/p99 tails without replacing its original 100-request qualification.
Default selection remains pending complete followup and raw-audit results.


## Completed native FEC followup

All 160 sixteen-pair native FEC transfers and independent checks pass. Ratios
are candidate/baseline completed throughput; intervals crossing one remain
unproven.

| Condition | Paired ratio | 95% interval | Status |
|---|---:|---|---|
| rtt20 | 0.9987 | [0.9943, 1.0007] | crossing |
| rtt20_burst3 | 1.2099 | [1.1114, 1.3504] | win |
| rtt20_loss1 | 1.2152 | [1.1284, 1.2759] | win |
| rtt20_rate10 | 1.0422 | [1.0157, 1.0837] | win |
| rtt20_reorder5 | 1.8737 | [1.7919, 1.9985] | win |

Both selected echo followups pass. Loss1/64 p99 crosses at 1.0004
[0.9930,1.0075], and loopback/64 CPU crosses at 1.0040 [0.9946,1.0132];
loopback/64 p99 wins 1.9254 [1.2758,3.9075]. The original unfavorable primary
rows remain retained. Non-FEC and pinned-Go impaired-link followups remain
in progress; final documentation and raw audits follow their completion.


## Final qualification and retained limits

All 2,688 preliminary, primary, targeted and diagnostic transfers pass independent
checks and complete raw audits across 20 stages. `summary.json` indexes every
adverse row; `raw-audit-receipts.json` rereads the retained actual peer logs.
The preceding v7/v8 matrices (2,432 and 2,560 transfers) and 1,056 preliminary
variant transfers remain preserved. No failed, slow or negative trial is dropped.

Pinned-Go scaling proves 32/32 throughput/p50/CPU/RSS wins, p99 30/0/2, and
wire 16 wins/16 losses. The native primary throughput losses all cross in
targeted followups; short and 1000-request N1/FEC1024 throughput/p99 both cross.
Retained native costs are N8/FEC-off1024 isolated p99 0.9349 and small CPU costs
in N8/FEC-off, N1/FEC-off1024 and the 1000-request diagnostic.

The final sixteen-pair loopback bulk has CC throughput crossing (FEC-off 0.9808,
FEC-on 0.9864); NoCC FEC-off 0.9647 [0.9475,0.9936] and FEC-on 0.9801
[0.9605,0.9941] remain losses. CPU ratios 0.9779-0.9911 retain small costs.
Both preliminary and primary all-crossing throughput matrices remain visible.
These costs keep further local throughput/CPU work in the full goal.

Native FEC impaired bulk proves four throughput and four wire wins, with RTT20
crossing; CPU is 2 wins/3 crossing and RSS all crossing. Non-FEC native throughput
and CPU/RSS cross all five links; burst3/loss1 wire wins, reorder5 wire loses
0.9747 [0.9590,0.9853] with an unfavorable throughput median 0.9749 crossing.

The final Go FEC bulk comparison is:
| Condition | Paired throughput | 95% interval | Status |
|---|---:|---|---|
| rtt20 | 0.9679 | [0.9651, 0.9739] | loss |
| rtt20_burst3 | 1.1105 | [0.9712, 1.2354] | crossing |
| rtt20_loss1 | 1.1473 | [1.0949, 1.2131] | win |
| rtt20_rate10 | 1.1102 | [1.0527, 1.1602] | win |
| rtt20_reorder5 | 2.0911 | [1.9907, 2.2795] | win |

Go FEC bulk CPU/RSS wins all five rows; wire wins RTT20, burst3 and reorder5,
with loss1/rate10 crossing. Reorder5 wire medians are 1.4363 versus Go 1.5949
bytes/application byte, paired advantage 1.1128 [1.0996,1.1268]. Burst3 wire
wins 1.0107 [1.0050,1.0220], but its throughput still crosses; slow samples
remain retained. Stock-Go primary CPU/RSS wins 26/26, throughput 6/2/4,
p50 8/0/6, p99 5/0/9 and wire 9/12/5.

Echo primary p50 is 1/0/11, p99 2/1/9, CPU 0/1/11 and RSS/wire all crossing.
Both selected primary losses do not repeat; loopback/64 followup p99 and elapsed
win, while loss1/64 p99 crosses. All current-platform pacing/adaptation, security,
lifecycle, parser/resource pressure, official-ikcp/QUIC production and remaining
service requirements in ACCEPTANCE.md remain open. This verified functionality
checkpoint does not complete the strongest-KCP objective.

Commit, remote pull, source/dependency verification, complete post-pull tests,
byte-identical rebuilt peer hashes and push follow the working agreement.


## Published functional checkpoint

Functional commit `669c61e44c58bdde73d59efbfffee48a49f5faa9` was committed, pulled
from `origin/kcp-notification-policy`, reverified and pushed successfully. The
pull needed no conflict resolution. Post-pull Debug 331, ReleaseFast/official-C
335, public FEC echo, all 73 member offsets and six hot sizes pass. Both rebuilt
peers exactly match the qualified hashes. `publication.json`, the post-pull
receipt/layout and the retained Git/test logs preserve this sequence. The
complete strongest-KCP objective stays active with all retained limitations.
