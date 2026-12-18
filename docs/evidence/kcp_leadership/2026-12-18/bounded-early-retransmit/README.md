# RTT-aware exact retransmission deadlines

This checkpoint starts at `78b61005b` on `kcp-notification-policy` and targets
impaired bulk recovery, wire efficiency and accurate public timer behavior.
The complete strongest-KCP objective retains every current-platform gate.

## Mechanism

Core `Config.early_retransmit` remains false by default; runtime
`Options.early_retransmit` selects the new sender policy and is true in this
candidate. A valid gap ACK can retry when a flush admits no new send segments,
including a full window with queued application data. Fast/early retries wait
for sampled RTT plus three variances, explicit lower-layer grace, and an
interval of extra grace for measurable jitter or sustained inflation above a
validated RTT floor. Runtime grace is 10 ms with FEC and 0 without FEC.
`reorder_grace_ms` is an explicit bounded core setting (0..5000 ms).

The minimum RTT is updated only by matched, valid RTT samples and occupies
existing inline padding. Ordinary timeout selection preserves per-segment
backoff and extends an older smaller timeout when valid ACKs raise the current
RTO. Gap deadlines are clipped before earlier ordinary timeouts. Shared loss
logic drives flush selection, `check` and `update`, so exact RTO/gap deadlines
can run before the periodic flush. Fast/early attempts set the existing
fast-ACK counter to a sentinel; more ACKs cannot repeat that retry before RTO.
A timeout clears the sentinel, and fast/early retries use the current RTO.
Early sends use the existing fast-retransmit counter and congestion response.

Wire/AEAD/KCP/FEC framing, parity profiles, receiver validation and output
commitment rules are unchanged. Both policy values propagate through public
endpoint configuration; raw core default behavior remains available.

## Correctness and frozen inputs

Debug 331/331 tests and the public authenticated FEC echo pass
(`logs/debug-v7.log`). ReleaseFast 331 KCP plus four official-C interoperability
tests pass (335/335); both peers build (`logs/release-tests.log`). Tests cover
full send windows, new-data exclusion, fresh duplicate ACKs, clock wrap,
ACK cancellation, unsampled/future-time ACKs, policy/fast-resend/limit controls,
FEC grace, jitter history, and consistent RTO extension/update scheduling.
`layout-v7.json` checks every original direct member offset and hot type size.

Final frozen production SHA256:
`9d38565b0bdba7bdaf8f288058f7741030446640c3f626d0240e34587161999b`.
Final frozen scaling SHA256:
`92c3c0f19787340ad0007d3b4439a3e4589a82bbcda7ae7835bcd4a09ed457bb`.
Both match the successful v7 probes byte for byte. Manifests preserve the full
source patch, new source files, every KCP source hash, dependency identity and
unchanged benchmark workloads. The preceding on-demand-parity binaries are
the fixed native baseline; pinned Go remains `f7d332cad5a5abc5ded9bc02f89f81803ffff866`.

## Full-matrix findings and rejected default

All six primary stages finish with 1,632 verified transfers and zero failures:
512 native scaling, 384 pinned-Go scaling, 192 reliable echo, 416 stock-Go
service (FEC on/off), 64 four-profile 4 MiB bulk and 64 actual old/new transfers.
The source hashes of the frozen native baseline match all 148 KCP source files
at the preceding committed HEAD (`baseline-head-verification.json`).

The primary pinned-Go scaling matrix has throughput 30 wins/0 losses/2 crossing,
p50/CPU/RSS 32/32 wins, p99 21/0/11 and wire 16 wins/16 losses. Stock-Go service
has CPU/RSS 26/26 wins, p50 10/0/4, p99 5/0/9, throughput 6/2/4 and wire 8/12/6.
Primary echo p99 is 1/0/11; its RTT20/1024 CPU loss is selected for followup.
Every adverse row remains in `primary-summary.json` and original raw files.

The sixteen-pair FEC native link followup proves throughput ratios burst3
1.1589 [1.1099,1.3593], loss1 1.1719 [1.1224,1.2834], rate10 1.0408
[1.0072,1.1371], reorder5 1.8021 [1.6470,1.9726]; RTT20 crosses parity.
All five non-FEC native link throughput intervals cross parity, including
reorder5 1.0120 [0.9266,1.0719]. All five selected native scaling followup rows
cross every metric; primary significant throughput/p99/CPU costs do not repeat.

The loopback 4 MiB bulk followup repeats a meaningful cost. Native CC/FEC-off
throughput is 0.8906 [0.8089,0.9634]; native immediate/FEC-off is 0.8927
[0.7770,1.0221], an adverse crossing median. All four CPU intervals remain
below parity: native CC 0.9670, FEC CC 0.9699, FEC immediate 0.9418 and native
immediate 0.9361. Primary loopback bulk has zero retransmits for both builds and
essentially identical wire, so retry traffic does not explain these costs.

The default is not adopted with this persistent bulk cost. The next
[per-scan loss snapshot candidate](../rtt-loss-snapshot/README.md) shares
immutable RTT/configuration reads outside segment loops and skips empty-buffer
calculations. Exact v7 source remains in the manifests and
`v7-final-source.patch`, with the new files retained in each manifest.
All 800 followup transfers finish with independent checks and zero failures;
all 2,432 primary/followup transfers and their raw receipts pass the independent
audit in `raw-audit-receipts.json`. Final counts and every adverse row remain
in `summary.json`. The sixteen-pair Go FEC bulk followup proves burst3 1.0651
[1.0043,1.2360], loss1 1.1590 [1.1099,1.2270], rate10 1.0871
[1.0700,1.1022]; RTT20 remains a loss 0.9770 [0.9671,0.9847]. Reorder5 is
recorded in the final followup summary. Primary burst3 1.1716 crosses
[0.7786,1.2495], preserving three slow samples and zero relay queue drops.

Seven variants, all negative/slow results, failed test and cross-mode layout
attempts, and 1,056 preliminary transfers remain in [experiments](experiments.md)
and their original probe directories. Those probes informed this candidate
and do not substitute for the full matrix. The original strongest-KCP goal
stays active, including pacing/adaptation, security/lifecycle/resource/service,
FEC-off wire and current official ikcp/QUIC production comparisons in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).
