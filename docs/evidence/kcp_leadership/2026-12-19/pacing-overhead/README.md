# Pacing hot-path overhead qualification

Optional pacing removes avoidable work from the immediate reliable-output path
without changing admission semantics. An empty queue whose reservation credits
cover the worst-case FEC group admits without a clock read or bucket refill;
the bounded permit path peeks the reservation bucket in place instead of
copying it. Direct output reads the clock once, charges both budgets and the
actual-send clock at admission, and still queues plaintext for retry after a
failed send; queued drain keeps the post-output clock so a stalled socket
cannot release a backlog. Pacing timer scheduling skips all timer work while
the queue and blocked wake are idle, and peer input/tick/next paths avoid
pacing calls when there is no waiting key, queued work, or active block.

Default pacing remains disabled and the default data path is unchanged. The
disabled path allocates no pacing state and the hot-state layout audit is
unchanged from the previous pacing checkpoint: Peer 4992, Owner 880, Encoder
184, Context 3584, waiter Node 64 and Registry 48 keep every original member
offset.

## Functional verification

`debug.log` records Debug `test-kcp` 372/372 and the public authenticated FEC
echo example. `focused-pacing.log` records 59/59 focused pacing tests,
including the admission fast-path credit/fallback regression, lazy storage
allocation/compaction/release, immediate output without queue storage, failed
send retry and wire-budget bounds. `release.log` records ReleaseFast/official-C
376/376 tests (372 `test-kcp` plus 4 official C `interop-kcp` tests) and the
native, scaling and QUIC benchmark peer builds. The frozen production image is
`5af2fb0fbf2e3b32e695bfb9dbc6147b40c9372af42cefa81115b4cad1dad3f7`, the
scaling image is `006e45638031aae81a0221195631bb2060c89682d47335b9462949275a82c567`,
and the fixed QUIC benchmark image is
`4f8f80be426fffc7bb9f9560993271161800433ef04fb293241c9b3cc713cedd`.
`layout.log` and `layout-audit.json` confirm all audited hot types remain
byte-layout identical to the previous pacing checkpoint.

## Performance qualification

Core qualification completed with zero failures and independent checkers:
`final-quic-auto` 312 transfers, `final-quic-cap1250000` 312,
`final-default-scaling` 512, `final-enabled-scaling` 512 and the paired
old-versus-new enabled comparison 128 transfers. All runs used the shared
ARM64 host at load 20-31; absolute rates are depressed by other repositories'
activity, so paired ratios and the direct old/new comparison carry the
conclusions. The complete retained audit rechecks 15 stages, 4384 transfers
and 8768 original peer receipts with zero failures.

### QUIC comparison

Automatic pacing loopback bulk ratios are 2.596 [2.225, 2.997] plain and
2.294 [1.918, 4.066] FEC versus QUIC. RTT20 plain wins 1.173 [1.103, 1.214],
FEC crosses 1.039 [0.996, 1.102]; loss1 plain crosses 0.883 [0.668, 1.072]
and FEC wins 1.599; burst3 plain loses 0.454 and FEC wins 1.554; reorder5
wins 1.490/2.916; rate10 remains 0.949/0.568 losses. Auto pacing CPU counts
are 8 wins/5 losses for plain and 7 wins/5 losses/1 crossing for FEC, with
all 26 RSS and 26 wire rows unfavorable versus QUIC. The 1.25 MB/s ceiling
remains opt-in and caps high-capacity links (loopback 0.027/0.020, RTT20
0.375/0.288) while helping rate10 and reorder5.

### Enabled and default scaling

The 512-transfer enabled matrix (same image, pacing disabled versus enabled)
has throughput 1 win/5 losses/26 crossing (previously 1/8/23), p50 1/9/22
(previously 0/12/20), p99 1/3/28, CPU 0/10/22 (previously 0/14/18), RSS
1/9/22 and wire all 32 crossing. N256 shared plain/FEC CPU ratios are
0.985/0.983 (previously 0.948/0.970) and throughput 1.013/0.984 (previously
0.946/0.974); RSS remains near default (21174 versus 20986 KiB plain, 33746
versus 33586 KiB FEC). Retained costs include N256 isolated throughput
0.941/0.963, isolated p50 0.966/0.974, small CPU/RSS rows and N8/FEC isolated
p99 0.748.

The 512-transfer default matrix (baseline default image versus final image
with pacing disabled) has throughput 2 wins/1 loss/29 crossing, p50 1/1/30,
p99 1/1/30, CPU 2/3/27, RSS 22 small 1-2% losses and wire 3/0/29. The
significant default rows are 64/64 FEC shared throughput 0.858 and p99 0.757
and 64/1024 FEC shared p50 0.930; these are retained for targeted followup
because the default path does not execute the pacing code.

### Paired old-versus-new enabled pacing

Both fixed images enabled derived pacing on CPUs 12/13 with 8 alternating
pairs (128 transfers, zero failures, load 25-29):

| Row | Throughput ratio | Wins | Old -> new MiB/s | CPU s old -> new | p99 ms old -> new |
|---|---:|---:|---:|---:|---:|
| N1/p1024 plain isolated | 0.993 [0.719, 1.492] | 4/8 | 21.63 -> 24.12 | 0.0100 -> 0.0099 | 0.149 -> 0.112 |
| N1/p1024 plain shared | 1.233 [0.739, 1.502] | 5/8 | 15.84 -> 16.39 | 0.0104 -> 0.0102 | 0.861 -> 0.828 |
| N1/p1024 FEC isolated | 1.097 [0.630, 2.162] | 5/8 | 13.92 -> 16.40 | 0.0107 -> 0.0107 | 0.328 -> 0.118 |
| N1/p1024 FEC shared | 1.096 [0.845, 1.648] | 5/8 | 16.75 -> 17.51 | 0.0106 -> 0.0105 | 0.272 -> 0.352 |
| N256/p1024 plain isolated | 0.997 [0.957, 1.028] | 4/8 | 43.97 -> 43.98 | 1.1160 -> 1.1113 | 8.878 -> 8.487 |
| N256/p1024 plain shared | 1.023 [1.007, 1.076] | 8/8 | 52.67 -> 54.00 | 0.9021 -> 0.8894 | 8.432 -> 8.023 |
| N256/p1024 FEC isolated | 1.000 [0.964, 1.028] | 4/8 | 34.78 -> 34.95 | 1.3503 -> 1.3291 | 12.394 -> 13.464 |
| N256/p1024 FEC shared | 1.006 [0.974, 1.041] | 5/8 | 41.24 -> 41.54 | 1.1579 -> 1.1364 | 10.597 -> 11.484 |

The direct comparison confirms lower CPU on every N256 row (about 0.4-1.6%)
and a proven shared N256 plain throughput gain; the remaining enabled
scaling gaps are smaller than before but not closed.

### Default bulk and followups

`final-default-bulk` completes 64 transfers with bulk throughput 0 wins/1
loss/3 crossing (native_cc 0.866 [0.724, 0.913]); a paired previous-versus-new
production default comparison (`default-bulk-old-vs-new`, 64 transfers) has
all four profiles crossing: native_cc 1.022, native_fec_cc 1.033,
native_fec_immediate 0.987 and native_immediate 0.973. The retained default
scaling followup (`final-default-followup`, 64 transfers) has 64/64 FEC shared
throughput 0.997 [0.885, 1.061] crossing and 64/1024 FEC shared 0.910
[0.851, 0.989] versus the older startup baseline, while the paired previous-
versus-new default comparison (`default-old-vs-new`, 16 transfers) gives
1.017 [0.962, 1.134] crossing; the default path does not execute pacing code
and the cost is retained rather than attributed to this change.

### Pinned stock-Go comparison

Pinned stock Go remains at its standard startup 1/2 and its own FEC,
encryption and scheduling; native uses explicit startup 10/128. These are
configuration comparisons, not matched-startup algorithm claims.
`final-go-default` (416 transfers) wins all 12 bulk throughput rows (loopback
2.032/2.185, RTT20 3.669/3.662, burst3 1.704/4.267, loss1 2.349/4.417,
rate10 1.139/1.241, reorder5 1.378/5.277), CPU/RSS 26/26, p50 11/0/3, p99
5/0/9 and wire 8/14/4. `final-go-auto` (416) has bulk throughput 11/0/1
(rate10 FEC 1.439 [0.826, 1.655] crossing), CPU 24/0/2, RSS 26/26, p50
11/0/3, p99 6/0/8 and wire 8/13/5. `final-go-cap1250000` (416) has bulk
throughput 7/3/2 (loopback 0.011/0.010 and RTT20 FEC 0.794 losses), CPU
16/8/2, RSS 26/26, p50 6/3/5, p99 2/3/9 and wire 7/13/6.

The three stock-Go scaling matrices each complete 384 transfers. Default wins
throughput/p50/CPU/RSS 32/32, p99 23/0/9 and wire 16/16; N256 shared
plain/FEC throughput is 2.051/2.048, p50 2.054/2.173, CPU 1.727/1.751 and
RSS 2.699/2.601. Auto wins throughput 31/0/1, p50/CPU/RSS 32/32, p99 26/0/6
and wire 16/16; N256 shared plain/FEC throughput is 2.004/1.940, p50
1.997/2.080, CPU 1.654/1.707 and RSS 2.679/2.581. Cap wins throughput 22/8/2,
p50 24/8/0, p99 13/7/12, CPU 26/1/5, RSS 32/32 and wire 16/16; N256 shared
plain/FEC throughput is 2.124/1.846, p50 2.116/1.974, CPU 1.774/1.644 and RSS
2.679/2.588.

## Retained costs and next steps

Retained costs: enabled N256 isolated throughput 0.941/0.963 and p50
0.966/0.974; N8/FEC isolated p99 0.748; small CPU/RSS rows and default 64/1024
FEC followup crossing/loss; QUIC auto rate10 0.949/0.568 and burst3 plain
0.454, with QUIC RSS/wire overhead on every row and cap-pacing CPU/RSS/wire
losses; stock-Go cap RTT20 FEC 0.794, wire 8/14/4, 8/13/5, 7/13/6 and all
three scaling profiles' 16/16 wire split. The 1.25 MB/s ceiling remains
opt-in and no default promotion follows.

The full strongest-KCP goal remains active. Next close enabled-pacing CPU/tail
costs, QUIC rate10/burst3 and FEC-off wire gaps, add bottleneck adaptation,
and continue every original security, lifecycle, parser/resource,
matched-startup reference and current-platform requirement in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) and [PACING.md](../../../../kcp/PACING.md).

The functional commit `fbc45621c7f8a8d7e1937e2aecae0f680590dff6` was pulled,
reverified after pull with Debug372/public FEC echo, ReleaseFast/official-C376
and exact qualified images, and pushed; `publication.json` records the
complete receipt.
