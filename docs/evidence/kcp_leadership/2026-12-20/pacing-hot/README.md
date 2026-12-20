# Pacing hot-path and rate-cache qualification

Optional pacing now keeps the reservation bucket as the single source of truth
while no queue has diverged it: direct admission and charge mirror credits and
clock into the actual-send budget without a second bucket peek/commit; a
drained queue merges both budgets conservatively (minimum credits, maximum
clock) and resumes mirrored accounting; and `permit` keeps the mirror in sync.
`Bucket` caches its capacity and skips refill arithmetic when the bucket is full
or the clock does not advance. Derived-rate caching keys the raw window, FEC
parity, RTT, limit and MTU inputs, so clean cache hits avoid the FEC parity
division; `computeRate` uses native 64-bit division for normal inputs with the
exact 128-bit fallback for extreme values. Worst-case FEC reservation slots and
bytes are precomputed at peer pacing init, redundant `state.rate` writes are
removed from allow/enqueue/drain, and `consume` advances the actual-send rate
for the next queue head. Default pacing remains disabled, and wire format,
profiles, startup and hot layouts are unchanged.

The shared QUIC workload's OOB collector now compares timeout errors without
requiring `error.Timeout` in transports that never return it (the combined QUIC
benchmark transport returns `Unsupported`), restoring `build-kcp-quic-bench`.

## Functional verification

`logs/debug.log` records Debug `test-kcp` 416/416 (414 prior tests plus two new
pacing state tests for mirrored direct accounting and conservative
stalled-socket merge after a drained queue) and the public authenticated FEC
echo example. `logs/release.log` records ReleaseFast/official-C 420/420
(416 `test-kcp` plus 4 official C `interop-kcp` tests) and all peer builds;
`logs/public-echo-release.log` records the public echo example. The frozen
production image is `81115d587dde5a1373090bd6ab418fda688833b35e611bd26d4df598dfc65cf2`,
the scaling image is `cf2ee67b1f18af5dd6cbd141c9603201d051321afb6b8f073effc0cc5c5b1fcc`,
and the fixed QUIC benchmark image is
`46022b64df52bfc7476d97f2d10a977af1c467a4aa320082699801aa29fb8681`.
`layout.log` and `layout-audit.json` confirm all audited hot types remain
byte-layout identical: Peer 4992, Owner 880, Encoder 184, Context 3584, waiter
Node 64 and Registry 48.

## Performance qualification

All runs used the shared ARM64 host at load 26-37; absolute rates are depressed
by other repositories' activity, so paired ratios and alternating old/new
comparisons carry the conclusions. Every independent checker passed with zero
failures: paired old/new enabled scaling 128 transfers, enabled scaling
512 transfers, QUIC auto pacing 312 transfers/26 rows, and QUIC 1.25 MB/s cap
pacing 312 transfers/26 rows.

### Paired old-versus-new enabled pacing

Both fixed scaling images enabled derived pacing on CPUs 12/13 with 8
alternating pairs (128 transfers, zero failures, load 37):

| Row | Throughput ratio | CPU s old -> new | p99 ms old -> new | RSS KiB old -> new |
|---|---:|---:|---:|---:|
| N1/p1024 plain isolated | 0.817 [0.492, 1.670] | 0.0100 -> 0.0099 | 0.097 -> 0.684 | 7560 -> 7558 |
| N1/p1024 plain shared | 1.125 [0.736, 1.696] | 0.0100 -> 0.0095 | 1.136 -> 0.910 | 7576 -> 7576 |
| N1/p1024 FEC isolated | 0.816 [0.484, 1.156] | 0.0102 -> 0.0102 | 0.499 -> 1.174 | 7612 -> 7626 |
| N1/p1024 FEC shared | 0.954 [0.749, 1.350] | 0.0102 -> 0.0103 | 0.245 -> 0.187 | 7630 -> 7638 |
| N256/p1024 plain isolated | 1.010 [0.945, 1.410] | 1.0602 -> 1.0571 | 10.643 -> 8.533 | 42982 -> 43124 |
| N256/p1024 plain shared | 1.013 [0.942, 1.045] | 0.8627 -> 0.8645 | 7.676 -> 9.220 | 21250 -> 21292 |
| N256/p1024 FEC isolated | 1.004 [0.951, 1.038] | 1.2770 -> 1.2410 | 13.401 -> 13.436 | 56130 -> 56254 |
| N256/p1024 FEC shared | 1.007 [0.945, 1.126] | 1.0228 -> 1.0299 | 13.360 -> 11.451 | 33804 -> 33904 |

Throughput and p50 cross parity on all eight rows; p99 has one proven win and
seven crossings; CPU has seven crossings and one N1 FEC shared loss
(1.020 [1.004, 1.037]); RSS has six crossings and two small losses. The host
noise floor is comparable to the sub-1% expected hot-path delta.

Paired retired user-instruction counts (`perf-instructions`, 64 transfers,
load 34) confirm the same scale: plain pacing drops to 0.9947 [0.9716, 1.0139]
isolated (5/8) and 0.9930 [0.9899, 1.0031] shared (6/8); FEC is 1.0137
[0.9784, 1.0298] isolated and 1.0038 [0.9860, 1.0316] shared. A same-image
disabled-versus-enabled instruction check (`perf-enabled-cost`, 64 transfers)
shows enabled pacing still adds 1.0207 [1.0096, 1.0438] plain isolated, 1.0174
[0.9984, 1.0277] plain shared, 1.0292 [1.0155, 1.0413] FEC isolated and 1.0256
[0.9984, 1.0319] FEC shared user instructions.

### Enabled versus disabled scaling

The 512-transfer same-image matrix (pacing disabled baseline versus enabled
candidate) has throughput 1 win/2 losses/29 crossing (previously 1/5/26), p50
4/2/26 (previously 1/9/22), p99 1/2/29 (previously 1/3/28), CPU 0/6/26
(previously 0/10/22), RSS 0/9/23 (previously 1/9/22) and wire all 32 crossing.
N256/p1024 rows: plain isolated throughput 1.028 [0.989, 1.063], CPU 1.012
[0.991, 1.044], p99 0.961; plain shared throughput 0.968 [0.922, 1.021], CPU
1.023 [1.006, 1.071], p99 0.986; FEC isolated throughput 0.942 [0.910, 0.999]
loss, CPU 1.038 [1.011, 1.058] loss, p99 1.038; FEC shared throughput 0.968
[0.921, 1.026], CPU 1.005 [0.969, 1.024], p99 1.025. Retained costs are the
remaining enabled CPU losses (six rows, including N256 isolated FEC), two
throughput losses and two p99 losses; the pacing hot path is reduced but does
not yet close the enabled CPU/tail gate.

### QUIC auto and 1.25 MB/s cap pacing

Both QUIC stages use explicit startup 10/128 with the new fixed images and
independent checkers (`quic-auto`, `quic-cap1250000`; load 26-28). Automatic
pacing bulk is 8 proven wins, 2 crossings and 2 losses: loopback 3.399x/3.207x
(plain/FEC), RTT20 1.200x/1.231x, burst3 plain 0.934 [0.893, 1.356] crossing
and FEC 1.517x, loss1 plain 1.241 [0.954, 2.098] crossing and FEC 1.375x,
reorder5 3.508x/7.259x, with rate10 0.954 [0.940, 0.956] plain and 0.797
[0.533, 0.834] FEC remaining losses. Auto CPU is 16 wins/10 losses across 26
rows, p50 9/0/5, p99 5/0/9, with all 26 RSS and wire rows unfavorable versus
QUIC (wire 1.068-1.357 versus QUIC 1.057-1.090). The 1.25 MB/s cap remains
opt-in and caps high-capacity links (loopback 0.020, RTT20 0.343/0.334,
burst3 0.545/0.463, loss1 0.535 crossing/0.453 crossing) while reorder5 wins
3.508x/3.237x; cap CPU is 9 wins/14 losses/3 crossing, with all RSS/wire rows
unfavorable.

## Retained costs and next steps

Retained costs: enabled pacing still adds 1.7-2.9% user instructions over
disabled and keeps six CPU loss rows, two throughput losses and two p99 losses
in the 512-transfer scaling matrix; the paired old/new sub-1% CPU delta is
below host noise, and FEC instruction counts cross slightly above baseline;
QUIC rate10 plain/FEC (0.954/0.797 auto) and burst3 plain (0.934 crossing),
echo wire overhead and all QUIC RSS/wire rows remain open; cap pacing retains
its high-capacity throughput/CPU costs. The full strongest-KCP goal remains
active. Next reduce the remaining enabled-pacing per-packet work (especially
the rate-refresh and direct-admission path), revisit ACK piggybacking when
pacing output is immediately admitted, and continue QUIC rate10/echo wire,
broader FEC service/loss, lifecycle/platform/security and current-platform
reference gates in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) and
[PACING.md](../../../../kcp/PACING.md).

Retained attempts: `attempt1-enabled-old-vs-new-invalid-binary` records the
first run that passed production peers to a scaling harness (all 128 failed
with `InvalidArgument`); `attempt2-*` records the pre-64-bit-division run;
`attempt3-partial-quic-*` records the interrupted QUIC run preserved before the
final qualification.

## Publication verification

The OOB build fix commit `b0a70c2e15` and the pacing feature/evidence commit
`175c397236` were pushed after the required sequence. The feature commit was
pulled (already up to date), reverified after pull with Debug 416/416 plus the
public echo (`postpull-verify-debug.log`), ReleaseFast/official-C 420/420
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`) and all four result
checkers (`postpull-old-vs-new-check.log`,
`postpull-enabled-scaling-check.log`, `postpull-quic-auto-check.log`,
`postpull-quic-cap-check.log`), then pushed. The first post-pull ReleaseFast
run hit the existing default-FEC service timing test once; the immediate rerun
passed 420/420. `postpull-receipts.json` and `publication.json` record the
complete receipt; `git-pull.log` and `git-push.log` retain the remote branch
sequence.
