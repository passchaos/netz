# RTT-aware retry deadlines with per-scan loss inputs

This candidate starts at `78b61005b` and keeps the complete Linux/aarch64
strongest-KCP objective active. Its reference is the frozen on-demand-parity
implementation. The preceding
[bounded-early candidate](../bounded-early-retransmit/README.md) retains all
seven preliminary variants, its full primary matrix and sixteen-pair followups.
V7's impaired-link gains coexist with a repeated loopback bulk CPU/throughput
cost, so that default is not adopted on the strength of those gains.

The same RTT floor, RTT plus reorder/FEC margin, in-flight RTO extension,
single-gap retry, repeated-gap suppression and precise `check`/`update`
semantics now use one immutable `loss.Snapshot` per flush or timer scan.
The snapshot captures current time, sampled RTO, gap margin and retry limits
outside the send-buffer loop. Ordinary timeout extension uses saturating
subtraction and wrapping addition; it preserves existing backoff. Empty send
buffers skip these calculations in `check`, `update` loss selection and flush.
The original transmission helpers remain available as wrappers.

Core `Config.early_retransmit` remains false by default. Runtime
`Options.early_retransmit` is true in this candidate, with 10 ms explicit grace
for FEC and 0 without FEC. Validation, congestion response, sent-output
commitment, wire formats and all inline session fields remain as in v7.
The change adds no persistent cache or invalidation rules.

Build/test, original hot-layout checks and a fixed sixteen-pair loopback bulk
comparison precede the full native/Go/echo/stock-Go/bulk/mixed matrix.
Source/dependency/workload manifests and exact peer hashes are retained before
any timed stage. Qualifications run serially, preserve every failed/slow or
adverse sample, and require independent checks before any performance claim.
Debug 331/331 and the public authenticated FEC echo pass. ReleaseFast 335/335
(including four official-C interop tests) and both optimized peers pass; all
source/dependency inputs remain unchanged (`build-verification-v8.json`).
`layout.json` verifies all 73 original offsets and Owner 848, Peer 4960,
Encoder 176, Node 64, Registry 48, Context 3584.

Frozen production SHA256:
`c3f89ab3df5bf38b85c8d0d142e004f125d3794727ca91709c759c46551794a2`.
Frozen scaling SHA256:
`a51662582379185821e628288805e74986e690f9e3a4d301855b3a8135ba3cab`.
The initial fixed four-profile 4 MiB loopback bulk comparison uses sixteen
alternating pairs and 128 transfers. All 128 transfers and independent checks pass. All four throughput intervals
cross parity: native CC 0.9994 [0.9700,1.0339], FEC CC 1.0171
[0.9095,1.0858], FEC immediate 0.9741 [0.9390,1.0511], native immediate
0.9574 [0.9150,1.1040]. The repeated v7 native CC throughput loss does not
repeat. CC/FEC-off CPU crosses at 0.9999; retained small CPU losses are
FEC CC 0.9861 [0.9818,0.9974], FEC immediate 0.9875 [0.9802,0.9969],
native immediate 0.9729 [0.9653,0.9861]. These costs remain visible in
`bulk-followup-resources.json`; they are not relabeled as wins.

The complete six-stage 1,632-transfer matrix is now running serially on the
same frozen binaries. Final default selection requires its full service,
resource, compatibility and followup findings; the initial bulk check alone
does not qualify the change or complete the strongest-KCP goal.

Pacing/adaptation, service/resource/security/lifecycle gates, FEC-off wire and
the current official-ikcp/QUIC production comparisons remain required in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).


## Completed v8 matrix and rejected default

All 2,560 preliminary/primary/followup transfers pass independent checks and
raw audits across 17 stages (`summary.json`, `raw-audit-receipts.json`). The
confirmatory sixteen-pair bulk has native CC crossing 0.9785, FEC CC crossing
1.0355, while FEC immediate 0.9666 [0.9201,0.9857] and native immediate
0.9265 [0.8972,0.9721] remain losses. Small CPU losses and all primary adverse
rows remain recorded. The initial all-crossing sixteen-pair bulk is retained.

Native N8/FEC64 and N256/FEC1024 shared p99 primary losses do not persist; the
N64/FEC-off1024 followup retains CPU 0.9883. N1/FEC-off64 isolated followup
has throughput 0.5693 [0.4061,0.9616] and p99 0.5609 [0.1247,0.9545], with
p50 crossing and identical median total sent bytes (37,376). Its median elapsed
is 4.892 versus 1.983 ms. The scaling driver does not record retransmit counts,
so no zero-retransmit claim is inferred from these results.

Echo p99 is 2 wins/0 losses/10 crossing, CPU all crossing, and RSS 12 losses of
roughly 26-40 KiB. The two primary p50 losses cross in sixteen-pair followup;
burst3/1024 followup improves p99 and elapsed while rate10/64 retains a tiny
sent-byte cost. ELF text/data/BSS totals are comparable (`elf-size.json`).

FEC native sixteen-pair impaired bulk proves burst3 1.2227, loss1 1.2358,
rate10 1.1056, reorder5 1.7337, and RTT20 crosses. Non-FEC native throughput
crosses all five links. Go FEC followup proves loss1 1.2124, rate10 1.1101 and
reorder5 2.0409; burst3 1.1154 [0.9761,1.2760] crosses and RTT20 0.9629
[0.9592,0.9672] loses. Go scaling has throughput 29/0/3, p50/CPU/RSS 32/32
wins, p99 17/0/15 and wire 16 wins/16 losses. Stock-Go primary CPU/RSS wins
26/26, throughput 5/2/5, p50 10/0/4, p99 3/0/11 and wire 6/11/9.

This candidate is not adopted with persistent NoCC bulk and small-message
costs. Exact source is retained in the manifests and `v8-final-source.patch`.
The [next branch/inlining candidate](../rtt-loss-branch/README.md) uses a rare
RTO-growth branch and explicitly inlines segment-level loss selection. The
expanded official tests are preserved here and executed with the next build
once all fixed timing has finished; they cover both policies, both initial
sequence ranges, explicit clock/sequence wrap and unique message IDs.
