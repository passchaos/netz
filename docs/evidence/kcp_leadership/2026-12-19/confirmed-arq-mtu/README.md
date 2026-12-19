# Confirmed compact receive capacity across legacy generations

This change reserves the full compact ARQ receive capacity and promotes packing
through authenticated peer confirmation. `Session.setMtuWithinCapacity` reuses
owned storage, preserves queued/in-flight fragment boundaries and failure
atomicity, and updates congestion byte credit. At UDP MTU 1280, plain ARQ grows
1236 to 1247 bytes (MSS 1223) and FEC ARQ grows 1225 to 1236 (MSS 1212).

Initial connect confirmation preserves every original legacy routing value.
Only confirmed compact support permits a capacity-bearing legacy reply. New
peers confirm reverse capacity in a spare authenticated bit of ordinary compact
records, keeping 33-byte overhead and the same nonce. The server can initially
pack to the legacy budget and promotes after receiving such a record. No extra
handshake packet or round trip is introduced. Recent compact peers retain their
FEC payload bound; pre-compact peers retain their full u32 epoch interpretation
and original header.

Both earlier candidates remain preserved. The first exposes a full-size recent
FEC decoder timeout. The second passes its recent-peer matrix, but a genuine
pre-compact image at `93cec7dcf170be2a87c389988553bba5240e85a8` reproduces the
new-client/old-server failure caused by premature high seen-epoch metadata.
The corrected image passes128 full-size mixed transfers across both generations,
client/server roles, FEC off/on, loopback and RTT20-loss1. See
[initial candidate](../compact-arq-mtu/README.md) and
[retained premature advertisement](../authenticated-arq-mtu/README.md).

The fixed baseline is published `6fbfc756d676eabf7f35c7f97fb3d690abff8797`.
The final source snapshot is `b114dff3f7cd4949f83278df4ff520274046ac1c` plus the
complete KCP patch/new sources in the manifests. It includes an independent
QUIC commit in its ancestry; no independent QUIC working-tree change is part
of this functional change. KCP sources/dependencies remain unchanged through
final verification. Isolated install prefix `zig-out/confirmed-arq-mtu` protects
the frozen images from separately observed default-prefix builds.

Final production SHA256:
`14798e10163bace0801938aebaa189859df102e97ec5c922b2d2c924f682bdf6`.
Final scaling SHA256:
`63a6c0ad835ed1bfb72b0879612982ccf58643c6b7abaabc77b8845fe3de4542`.

Debug 342, ReleaseFast/official-C 346, authenticated FEC example, twelve independent
Go vectors and all 73 original hot member offsets/six sizes pass. All prior nine
vector packets, including the six published originals, remain byte-identical.
The tests cover initial u32 legacy routing, tampered capacity declarations,
both compact formats across all three suites through replay/key confirmation,
physical packet budgets, no-allocation MTU transitions, and full-MSS bidirectional
UDP with either side initiating data.

All 2240 final-image transfers pass independent checks and 19 raw-audit stages.
Every slow/failed/interrupted earlier attempt remains retained, including the
premature candidate's 115-success/24-timeout interrupted echo and its complete
192-transfer successful rerun. Initial/default-prefix and invalidated test-source
builds remain recorded and were not used for final qualification.

| Verified final stage | Transfers |
|---|---:|
| mixed_bulk | 64 |
| precompact_bulk | 64 |
| native_confirm_n1_fec | 64 |
| native_confirm_n8_fec | 64 |
| native_confirm_n8_plain | 32 |
| native_confirm_n64_fec | 64 |
| native_confirm_n64_plain | 32 |
| native_confirm_n256_fec | 32 |
| native | 512 |
| go | 384 |
| echo_confirm_rate10 | 32 |
| stock_confirm_reorder5 | 32 |
| native_rtt20_fec0 | 32 |
| native_rtt20 | 32 |
| go_rtt20 | 64 |
| echo | 192 |
| stock_go | 416 |
| bulk | 64 |
| mixed | 64 |

Ratios above 1 favour the candidate; intervals crossing 1 are inconclusive.
Native scaling uses fixed CPUs 4/5; service and legacy compatibility use 9/12/13.
Every comparison uses identical CPUs within paired rounds. Shared-host load is
retained and limits absolute-capacity claims.

| Final comparison | Paired ratio | 95% interval | Pairs |
|---|---:|---|---:|
| RTT20 plain bulk vs fixed native |1.04362|1.04134-1.04470|16|
| RTT20 FEC bulk vs fixed native |1.00279|1.00082-1.00535|16|
| RTT20 plain bulk vs pinned Go |1.00715|1.00428-1.00982|16|
| RTT20 FEC bulk vs pinned Go |0.96617|0.96499-0.96893|16|
| N256/FEC64 shared throughput vs native |1.03822|1.00837-1.05787|16|
| N256/FEC64 shared p99 vs native |1.25873|1.08253-1.53480|16|

Go scaling has 32/32 proven throughput, p50, p99, CPU and RSS wins; wire remains
16 wins/16 losses, with every FEC-off row a loss. Stock-Go service has 26/26 CPU
and RSS wins, throughput 7 wins/1 loss/4 crossing, p50 11/0/3 and p99 5/1/8.
Its FEC bulk rows prove loss1 1.15915, rate10 1.05240 and reorder5 2.07006;
RTT20 0.96401 loses and burst3 1.24868 crosses a wide0.80307-1.30898 interval.
All slow burst3 trials remain visible. Stock-Go wire has 8 wins/13 losses/5 crossing.
Fixed-native four-profile bulk has 1 throughput win/3 crossing and 4 wire wins.

The final native 32-row primary has throughput 1/1/30, p50 1/3/28, p99 0/1/31,
CPU 1/5/26, RSS1/6/25 and wire 0/9/23 (win/loss/crossing). Actual adverse timing
rows select 288 sixteen-pair followups. The primary throughput/p99 losses do not
persist; N256/FEC64 shared proves throughput and p99 gains. Retained costs are
N1/FEC64 shared CPU ratio 0.97382 (0.007984 to 0.008160 s medians), N8/FEC1024
shared p50 ratio 0.98164 (0.123442 to 0.125654 ms), small RSS rows and capacity-pong
wire costs. The whole primary/followup metric sets remain in `summary.json`.

Native echo primary p50/CPU rate10-p1024 losses do not persist in 32 final
followups: all six metric intervals cross1. Stock-Go reorder5/FEC-off p64 primary
p99 loss does not persist in 32 followups: p50 wins 1.00937 and p99 wins 1.04205,
with CPU/RSS wins and a retained wire loss 0.91451. These followups do not remove
unfavourable primary medians or any raw sample.

A separate instrumented N256/FEC64 profile verifies 81,920,000 bytes per direction
and zero lost samples (client 2393/server 2371). Clock reads account for 15.48%
client/14.52% server user cycles. It diagnoses work and is not comparative
throughput/latency qualification. Complete raw and compressed perf data remain
at the local paths in `profile-n256-fec64/retained-perf-paths.json`.

Reproduce the fixed stages from `commands.json` through `qualify.py`, then run
`audit_all.py` and `summarize.py`; each stage retains its executed command/check
receipt. Builds, source/dependency hashes, expanded official policy inputs,
crypto fixture/generator hashes, legacy images and all resource counts are
recorded beside the matrices. `postpull.py` requires the exact final KCP,
crypto and official inputs and rebuilds the isolated prefix to verify both
qualified binary hashes before publication.

Functional commit `49211fea43570267a85921b57a00bb19a3f5a5fe` was pulled, reverified and pushed to
`origin/kcp-notification-policy`. The post-pull tests, independent vectors,
layout and exact qualified binary hashes are recorded in
[postpull-build-receipts.json](postpull-build-receipts.json) and
[publication.json](publication.json).

The full strongest-KCP objective stays active. Remaining evidence gaps include
RTT20 FEC throughput versus Go, burst3 slow tails, FEC-off/reference wire costs,
retained local CPU/p50 costs, and every original pacing/adaptation, security,
lifecycle, parser/resource, current-platform and official-ikcp/QUIC requirement
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). No gate is removed or narrowed.
