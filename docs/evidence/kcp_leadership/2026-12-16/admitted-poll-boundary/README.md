# Transfer admitted state into contention waits

The pushed baseline is 59817a9bb5834f67b6d98e8eefc016f3178d3e64. Fixed
reentry-progress production/scaling binaries match its complete KCP and
workload sources. Every candidate preserves executable hashes, full source
patches/new files, source/build/dependency provenance and all raw trials.

The original connection loop checks unavailable input, unlocks state, and polls
by reacquiring the same state/deadline. A deterministic progress callback on a
real bound endpoint reproduces expected two/found three clock reads. The
admitted path transfers a matching continuously held Guard after state-only
inspection; cancellation/socket waits still unlock, and the next operation
entry rechecks its original deadline and instance. Write/close paths may already
perform I/O and retain separate admission. The pump consumes caller ownership
once into its ordinary local guard; every return leaves that caller inactive.
Debug asserts verify matching mutex, original deadline and consumed ownership.

Read logic is a cohesive operations/read module. The final candidate separately
compiles the original single-peer/uncontended loop and the shared/contended loop.
Only shared endpoints or existing receive ownership use the transfer loop. A
receive-state hint selects the original polling path when the socket is free;
races fall back to the ordinary mutex protocol and fresh deadline admission.
No Peer pointer crosses an unlocked wait. Ready/empty stream segments, atomic
messages, partial buffers, EOF, queue errors and four-byte limited prefixes keep
their contracts. The former batch-generation/notification implementation stays.

All candidates pass 188 Debug and 192 ReleaseFast/official C tests. The final
public authenticated initial-policy echo passes. Existing expiry/cancel/shutdown/
reuse, replacement reader/direction isolation, source/handshake, FEC/OOB,
allocation failures, timers and committed batch/error notifications remain tested.
Hot Owner/Peer/Encoder sizes 848/4960/176 and all 73 field offsets match baseline.
The original-ready path retains one clock admission; contended read/busy/OOB
progress paths use two clocks instead of three. Public poll keeps its check.

## Preserved attempts

| Candidate | Completed primary transfers | Evidence affecting adoption |
|---|---:|---|
| admitted-poll, caller-owned guard pointer | 960 | Default N1/1024/FEC loses, ratio 0.9820, interval 0.9687-0.9849; not adopted |
| admitted-local, local consumed guard | 1552 | Full-policy N1/64/shared loses, ratio 0.9374, interval 0.8034-0.9971; not adopted |
| admitted-direct, direct inline read branches | 576 | Full-policy N1/1024/shared loses, ratio 0.9740, interval 0.9472-0.9831; not adopted |
| admitted-contended, receive-contention selection | 576 | Full-policy N64 isolated loses at 64/1024, ratios 0.9817/0.9811; not adopted |
| admitted-specialized, separate single/shared loops | 1552 | Final native gates have no significant regression; default/full Go and six-link checks pass with visible parity gaps |

Initial and intermediate compile/build logs, clock regression and every slow/
failed/unfavorable sample are preserved. Read readiness was already inlined;
removing the decision representation alone did not solve the measured losses.
No timing gain is attributed to a rejected candidate. Rejected default/full Go
and service records remain independently verified and are not relabeled.

## Final native gates

All 64 bulk and 256 default/256 full-policy native transfers verify byte receipts
and pass independent checkers in eight alternating rounds on fixed CPU sets.
Default bulk4/5/6, default scaling7/8 and full-policy scaling12/13 run separately
from source changes. There are five default scaling gains, one full-policy gain
and no significant regression across their rows. Crossing/unfavorable intervals
remain uncertain; this does not prove a strict no-regression bound.

Default N256/1024/FEC improves 21.290 to 22.045 MiB/s, paired 1.0328
(1.0153-1.0440, 7/8 wins), CPU 2.297 to 2.211 seconds and p99 15.280 to
14.093 ms. No-FEC1024 is uncertain, ratio 1.0087 (0.9333-1.0703). Full-policy
N256/1024 shared is uncertain, ratio 1.0148 (0.8723-1.0476); isolated is
0.9901 (0.9610-1.1892). Their negative paired samples are retained.

Final stock-Go default/full matrices verify 384 trials each, on fixed7/8 and12/13
CPUs. Every process confirms actual inherited policy and completed receipts.
Default has 29/32 throughput intervals above parity, full policy30/32. Default
N256/1024/shared FEC remains22.477 versus Go27.366MiB/s, paired0.8094
(0.7587-0.8533,0/8wins), CPU2.177 versus1.619seconds and wire bytes per client
byte8.772 versus3.512. Isolated28.122 versus27.366 has uncertain1.0326 ratio
(0.9548-1.1109), with p9955.012 versus14.547ms.

Full-policy shared42.707 versus Go26.985MiB/s has paired1.5830
(1.4697-1.7003,8/8wins), p998.473 versus14.551ms and CPU1.186 versus1.638s.
Isolated36.634 versus26.985 has paired1.3802(1.2742-1.5368,8/8wins), while
p99 remains46.540 versus14.551ms. These values use the same pinned Go snapshot
and fixed CPUs within each matrix, under concurrent shared-host load.

Six-condition production verifies208 transfers/13 rows on4/5/6 CPUs: loopback,
RTT20, seeded loss1, shared10Mbit/s cap, burst-three loss and5ms reordering,
with congestion/FEC enabled. Nine intervals exceed parity, RTT20bulk loses,
ratio0.9734(0.9647-0.9871,0/8wins), and three remaining rows cross parity.
Reorder bulk improves1.1215(1.0971-1.2194,8/8wins). Burst/loss echo p99 are
105.904/27.305 versus Go156.976/50.991ms. All cap, slow, failed and uncertain
attempts remain. Completed final primary transfers total1552, with zero failures
and every independent checker passing. All five candidates total5216 primary
transfers, preserved separately without relabeling.

FEC scope, retained age, partial protection, cryptographic handshake/replay/key
lifecycle and wire overhead differences remain explicit. Native excludes pure
ACKs from FEC while retaining AEAD; Go includes all ARQ output. The fixed
500/500/10/500 experiment remains an option, not a promoted default.

Current separate1/2CPU full-policy profiles verify262144000bytes per direction,
exact inherited settings and zero lost samples. Clock user-cycle shares are
11.07/8.10%. Instrumented timings and inherited perf-wrapper RSS do not rank
capacity; raw data is losslessly gzip/SHA256-preserved in
../admitted-specialized-profile/. The public initial-policy echo passes on the
final source. Failed and replaced source/builds retain their exact manifests.

The full Linux/aarch64 objective still includes default N256 FEC bandwidth,
isolated tails, matched protection, adaptation/pacing and every original
service/security/resource/current official ikcp/QUIC gate. No remaining
requirement is considered achieved by this checkpoint. Commit/pull/reverification/
push must succeed before its functional completion.
