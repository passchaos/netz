# One-time authenticated capacity promotion

The fixed published baseline is `a8a1dc0d381adbe211bc8e5e1a7a69fc076ebc4c`.
Confirmed capacity was recomputed on ordinary FEC records, overwrote a later
caller-selected smaller packing limit and was marked before a failing packing
upgrade. Two corrected regressions fail on the baseline (342/344) and pass after
this change. Initial incorrect setup and focused-filter rejections remain logged.

The ordinary record path skips already-confirmed capability. Promotion is once
per instance, and transmit capability is set only after successful packing.
Only runtime/mtu.zig, runtime/peer.zig and adjacent mtu_test.zig change among KCP
sources. Wire, nonce, crypto/FEC code and all persistent layouts are unchanged.
Caller-selected packing limits remain intact on repeated authenticated records.

Debug344 and ReleaseFast/officialC348, public authenticated FEC echo, twelve
unchanged Go vectors, all73 original member offsets and six hot sizes pass.
Both recent and genuine pre-compact peers pass128 full-size mixed transfers.
All2544 successful transfers pass independent checks and25 raw-audit stages.
Every slow, failed, corrected or rejected attempt remains retained.

Production SHA256: `89b70a950c23354cd6f516ffe3d0ce7d724f44a20a148ab9e7d7d1fdd4fd9c2d`.
Scaling SHA256: `a29747e8d9f688d16df54187678e34b4aa6e8ffd55c1ef9c52733ee28b80e490`.
Isolated install prefix is `zig-out/once-capacity`. Full matrices retain original
conditions, profiles, byte identities, fixed images and source/dependency hashes.
Scaling uses CPUs4/5, service/compatibility9/12/13, and the separate wire diagnostic6/7.
Shared-host load is retained and limits absolute-capacity conclusions.

| Verified stage | Transfers |
|---|---:|
| bulk_followup | 128 |
| mixed_bulk | 64 |
| precompact_bulk | 64 |
| echo_confirm_loopback | 32 |
| echo_confirm_burst | 32 |
| echo_confirm_rate | 32 |
| echo_confirm_reorder | 32 |
| native_followup_1 | 32 |
| native_followup_2 | 32 |
| native_followup_3 | 32 |
| native_followup_4 | 32 |
| native_followup_5 | 32 |
| native_followup_6 | 32 |
| native_followup_7 | 32 |
| probe_shared_fec | 128 |
| native | 512 |
| go | 384 |
| native_rtt20_fec0 | 32 |
| native_rtt20 | 32 |
| go_rtt20 | 64 |
| echo | 192 |
| stock_go | 416 |
| bulk | 64 |
| mixed | 64 |
| wire_go1000 | 48 |

The initial sixteen-pair shared-FEC probe has all CPU intervals crossing parity,
with N8/p64 throughput/p99 losses retained. Full native32-row primary has
throughput0/3/29, p50 1/2/29, p99 2/3/27, CPU1/1/30, RSS1/0/31 and wire0/1/31
(win/loss/crossing). Its six adverse timing rows plus the probe N8/p64 row select
224 sixteen-pair followups; every followup throughput/p50/p99/CPU/RSS/wire interval
crosses parity. Four-profile bulk primary native_immediate throughput loss0.90996
also crosses in the complete128-transfer sixteen-pair repeat. These observations
do not establish a CPU or throughput improvement for this change.

Native echo primary has p50 0/1/11, p99 0/2/10, CPU0/1/11, elapsed0/0/12 and
wire0/0/12. Four adverse rows select128 sixteen-pair followups. Loopback64 p50,
rate10/1024 p99, reorder5/1024 p99 and burst3/64 CPU primary losses do not persist.
Retained burst3/64 p99 ratio is0.99016 [0.96488,0.99729], with medians55.123 to55.262 ms.
No adverse median or sample is removed from `summary.json`.

Pinned-Go scaling has32 throughput/p50/CPU/RSS wins, p99 28 wins/4 crossing and
wire16 wins/16 losses. Stock-Go service has26 CPU/RSS wins, throughput9/1/2,
p50 9/0/5, p99 4/0/10 and wire6/13/7. RTT20 fixed-native plain/FEC sixteen-pair
ratios0.99878/1.00019 cross; Go plain wins1.00813 [1.00152,1.01368] and FEC
loses0.96799 [0.96532,0.97255]. The full stock-Go RTT20 FEC ratio0.97200 also loses.
FEC-off wire costs and the original full strongest-KCP acceptance remain open.

The48-transfer N1/FEC-off diagnostic compares1000 requests to the complete100-request
matrix. It passes normal source/byte/coverage checks and raw-log audit. The full
qualification checker correctly rejects its limited counts/FEC profile, and that
rejection is retained without claiming complete reference qualification. Both
payloads64/1024 and shared/isolated shapes give20 extra bytes per echo plus1101
fixed excess bytes relative to Go. This is consistent with four records carrying
5 extra crypto-header bytes each; precise fixed setup/control/drain attribution
still needs packet tracing. See `wire-accounting.json` and all individual pairs.

The Go source checkout was restored at exactly `f7d332cad5a5abc5ded9bc02f89f81803ffff866`,
tree `86635137a6c76a39fafaabe758f83bd23f328e72`, after the old temporary source
was absent. Existing pinned binaries were not rebuilt or overwritten. Source
inspection confirms fresh native enqueue clocks and immediate Go flush after
ACK window movement; neither stale-clock nor periodic-only Go scheduling is
supported as the retained FEC RTT20 explanation.

Reproduce executed stages from `commands.json` through `qualify.py`, then run
`audit_all.py` and `summarize.py`. `postpull.py` checks unchanged KCP, crypto and
expanded official inputs, reruns both suites/example and rebuilds the isolated
prefix to require exact qualified hashes. Publication follows commit/pull/
reverification/push. No unrelated QUIC or older untracked log is part of this change.

The complete strongest-KCP objective remains active. Next close FEC RTT20 and
FEC-off wire gaps using packet/window evidence and the measured overhead split,
address retained local/burst3 p99 costs, and continue every original pacing,
adaptation, security, lifecycle, parser/resource, current-platform and official
ikcp/QUIC gate in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). No gate is narrowed.

Functional commit765a0ecd9d and saved verifier56a670427b have completed publication.
The server-recovery verification exports the exact saved commit to an immutable
checkout, excluding separate uncommitted congestion-startup work. Debug344,
ReleaseFast/officialC348, example,12 Go vectors and original layouts pass; every
entrypoint/program header/allocated section/normalized PT_LOAD byte matches the
qualified image. Full ELF hashes differ only in debug/symbol metadata. The
interrupted mixed-source verifier failure and premature push remain recorded;
[recovery verification](recovery-snapshot-verification.json) and
[publication](publication.json) are authoritative for the completed sequence.
