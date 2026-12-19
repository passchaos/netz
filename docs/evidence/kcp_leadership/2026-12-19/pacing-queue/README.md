# Pacing queue precision and rate floor qualification

Optional per-connection pacing no longer allocates a full `queue_packets * MTU`
plaintext ring per peer at connection setup. Queue entries and compact
plaintext bytes grow geometrically on the first queued record up to
`queue_packets` entries and `queue_packets * MTU` bytes, compact on ring wrap,
and release both buffers when the queue drains. Immediate reliable records are
checked against both the reservation and actual-send budgets and sealed
directly without copying plaintext or arming a timer; a failed send still
transfers the accepted plaintext into the queue for retry. The derived rate is
cached until its window, RTT, ceiling or MTU inputs change. A smoothed RTT at
or below one millisecond, or a zero-millisecond minimum RTT sample, uses a
100us floor so millisecond-quantized loopback does not throttle the derived
rate. Pacing timer scheduling skips the clock read when no deadline is armed,
`earliest` returns the current timestamp for an empty queue, and queued drain
reuses one rate computation and one post-send clock read per record.

Default pacing remains disabled. Standard ACKs, window control, handshake and
unreliable datagrams bypass the data budget; FEC-protected ACK records still
share it and retain ARQ delivery proof.

## Functional verification

`debug.log` records Debug `test-kcp` 371/371 and the public authenticated FEC
echo example. `focused-pacing.log` records 58/58 focused pacing tests,
including lazy allocation failures at both allocation sites, ring growth,
compaction and release, direct-budget admission, immediate output leaving queue
storage unallocated, failed-send plaintext ownership, and the 100us
sub-millisecond rate floor. `release.log` records ReleaseFast/official-C
375/375 tests (371 `test-kcp` plus 4 `interop-kcp` official C tests) and the
native, scaling and QUIC benchmark peer builds. The frozen production image is
`f72dd76b4b4173caa682a20a41e82e0b79f7d0c82fa30ca52a2c80fc2a83a6fb`, the
scaling image is `9e1adf4cbc4300911f7d70ca405553ddd7f24df4c3adbe51e6b609eaa16e3244`,
and the fixed QUIC benchmark image is
`4f8f80be426fffc7bb9f9560993271161800433ef04fb293241c9b3cc713cedd`.
`freeze.py` and `candidate-qualified-*.json` retain the replayable patch,
owned sources, dependency revisions and exact compile command.

## Layout audit

`layout.log` and `layout-audit.json` compare the frozen production image with
the previous pacing checkpoint: Peer 4992, Owner 880, Encoder 184, Context
3584, waiter Node 64 and Registry 48 keep identical sizes and all original
member offsets. The pacing `State` is a separate heap allocation; its lazy
storage changes do not touch the hot layouts.

## Performance qualification

The core matrix completed with zero failures and independent checkers:
`final-quic-auto` 312 transfers, `final-quic-cap1250000` 312,
`final-default-scaling` 512 and `final-enabled-scaling` 512. The paired
old-versus-new enabled comparison completed 128 transfers with no failures.
All retained stages recheck 4272 transfers, 8544 original peer receipts and
13 stages (including the 32-transfer default followup, 64-transfer default
bulk and six stock-Go production/scaling matrices). All runs were on the
shared ARM64 host at load 15-32; absolute rates are depressed by other
repositories' activity, so paired ratios and the direct old/new comparison
carry the conclusions. Every raw log, failed attempt and adverse interval
remains in the retained stages.

### QUIC comparison

Automatic pacing now reaches loopback bulk throughput ratios 2.437
[1.786, 6.799] plain and 2.721 [1.800, 4.384] FEC versus QUIC (previously
1.793/1.324), because the 100us floor no longer lets a 1 ms quantized RTT
throttle sub-millisecond loopback. RTT20 plain wins 1.069 [1.059, 1.106],
RTT20 FEC crosses 1.000 [0.980, 1.011], FEC loss1/burst3/reorder5 win
1.698/1.637/4.933, and reorder5 plain wins 1.392. Retained auto-pacing
throughput losses are rate10 plain 0.915 and FEC 0.483, burst3 plain 0.435,
and loss1 plain crosses 0.893 [0.812, 1.055]. Auto pacing has 6 CPU wins and
3 losses for plain, 5 wins and 5 losses for FEC, plus 26 RSS and 26 wire
losses versus QUIC per profile. The explicit 1.25 MB/s ceiling still caps
loopback and RTT20 below link capacity (0.014-0.494) while helping rate10
and reorder5; it remains opt-in, not a default.

### Enabled pacing scaling

The 512-transfer enabled matrix compares the same final image with pacing
disabled and enabled. Enabled pacing now has throughput 1 win/8 losses/23
crossing (previously 0/29/3), p50 0/12/20 (previously 0/31/1), p99 1/3/28
(previously 0/16/16), CPU 0/14/18 (previously 0/32/0), RSS 0/8/24 (previously
0/32/0) and wire 1/0/31 (previously 0/9/23). Queue memory is essentially
gone: N256 shared plain 1024 RSS is 21,180 versus 21,038 KiB (ratio 0.994;
previously 63,870 versus 21,086, ratio 0.330), and N256 shared FEC 1024 is
33,812 versus 33,672 KiB (ratio 0.995; previously 76,544 versus 33,634,
ratio 0.440). N1/p1024 throughput intervals now cross parity (plain shared
0.834 [0.482, 1.152], FEC shared 0.784 [0.611, 1.460], FEC isolated 0.704
[0.356, 1.254]; previously 0.642 and 0.459 losses). Retained costs remain:
N256/p1024 plain throughput 0.946 [0.900, 0.977], FEC 0.974 [0.957, 0.998],
CPU 0.948/0.970, and small p50 losses at 12 rows, plus eight small RSS rows.

The 512-transfer default matrix (baseline default image versus final image
with pacing disabled) has throughput 0 wins/3 losses/29 crossing, p50
0/3/29, p99 0/1/31, CPU 1/1/30, RSS 1/24/7 (1-2% state-layout cost) and wire
1/0/31. The significant default throughput loss is N256/p1024 plain shared
0.856 [0.582, 0.923], whose per-pair values include four load-affected
candidate runs (26-30 MiB/s versus 48-57 MiB/s). A 16-pair followup
(`final-default-followup`, 32 transfers, zero failures, load 26-32) gives
0.970 [0.896, 1.294] with 7/16 wins and candidate median 46.97 versus
baseline 43.66 MiB/s, so the loss does not persist as significant; the default
path does not execute the pacing code.

### Paired old-versus-new enabled pacing

Both fixed images enabled derived pacing on CPUs 12/13 with 8 alternating
pairs (load 19-29, 128 transfers, zero failures):

| Row | Throughput ratio | Wins | Old -> new MiB/s | RSS KiB old -> new | CPU s old -> new |
|---|---:|---:|---:|---:|---:|
| N1/p1024 plain isolated | 1.524 [1.268, 1.780] | 7/8 | 19.50 -> 28.29 | 7720 -> 7542 | 0.0104 -> 0.0097 |
| N1/p1024 plain shared | 1.534 [1.009, 1.741] | 6/8 | 17.50 -> 22.86 | 7738 -> 7560 | 0.0104 -> 0.0098 |
| N1/p1024 FEC isolated | 1.371 [0.957, 2.506] | 6/8 | 12.39 -> 15.61 | 7786 -> 7618 | 0.0116 -> 0.0105 |
| N1/p1024 FEC shared | 2.207 [1.188, 2.391] | 7/8 | 13.15 -> 28.96 | 7806 -> 7628 | 0.0112 -> 0.0100 |
| N256/p1024 plain isolated | 1.145 [1.060, 1.275] | 7/8 | 33.37 -> 39.47 | 85828 -> 43166 | 1.1662 -> 1.1100 |
| N256/p1024 plain shared | 1.075 [0.910, 1.366] | 5/8 | 38.85 -> 43.78 | 63862 -> 21166 | 0.9998 -> 0.9375 |
| N256/p1024 FEC isolated | 1.049 [1.034, 1.060] | 8/8 | 37.96 -> 39.83 | 99490 -> 56608 | 1.3364 -> 1.2678 |
| N256/p1024 FEC shared | 1.040 [0.833, 1.054] | 6/8 | 41.78 -> 43.63 | 76426 -> 33776 | 1.2102 -> 1.1566 |

The direct comparison confirms the memory reduction (shared N256 plain/FEC
RSS falls about 3.0x/2.3x), lower CPU on every row, and removal of the
sub-millisecond loopback throughput penalty, while the remaining N256 shared
throughput intervals cross parity under host load.

### Default bulk and pinned stock-Go comparison

`final-default-bulk` completes 64 transfers with all four throughput intervals
crossing, CPU 1 win/0 losses/3 crossing, RSS crossing and wire 1 loss/3
crossing.

Pinned stock Go remains at its standard startup 1/2 and its own FEC,
encryption and scheduling; native uses explicit startup 10/128. These are
configuration comparisons, not matched-startup algorithm claims. The
`final-go-auto` 416-transfer matrix has bulk throughput 11 wins/0 losses/1
crossing (rate10 FEC 0.839 [0.637, 1.439]), CPU 22 wins/0 losses/4 crossing,
RSS 26/26 wins, p50 9/0/5, p99 6/0/8 and wire 8 wins/14 losses/4 crossing.
Loopback bulk ratios are 1.928/2.004, RTT20 3.334/3.028, rate10 plain 1.410
and FEC 0.839, burst3 1.219/3.937, loss1 2.249/3.789 and reorder5
1.478/6.307 (plain/FEC). The `final-go-cap1250000` 416-transfer matrix has
bulk throughput 6 wins/3 losses/3 crossing (loopback 0.012/0.020, RTT20 FEC
0.771 losses; rate10 1.439/1.789 and reorder5 1.240/2.794 wins), CPU 16/9/1,
RSS 26/26 wins, p50 5/3/6, p99 2/2/10 and wire 8/13/5.

`final-go-scaling-auto` completes 384 transfers with 32/32 throughput, p50,
CPU and RSS wins, p99 25 wins/0 losses/7 crossing and wire 16 wins/16 losses.
N256 shared plain/FEC throughput is 1.857/1.751, p50 1.830/1.864, CPU
1.590/1.577 and RSS 2.682/2.581 versus stock Go. `final-go-scaling-cap1250000`
has throughput 22 wins/8 losses/2 crossing, p50 24/7/1, p99 17/8/7, CPU
26/0/6, RSS 32/32 wins and wire 16/16; N256 shared plain/FEC throughput is
1.850/1.963.

The `final-go-default` 416-transfer matrix (standard Go 1/2 startup versus
native 10/128, pacing disabled) has bulk throughput 11 wins/0 losses/1
crossing (rate10 plain 1.159 [0.990, 1.332] crossing), CPU 26/26 wins, RSS
26/26 wins, p50 11/0/3, p99 6/0/8 and wire 9/14/3. Loopback bulk ratios are
2.002/1.966, RTT20 3.671/3.686, burst3 1.716/4.322, loss1 2.342/4.270,
rate10 1.159/1.245 and reorder5 1.318/6.290 (plain/FEC). The
`final-go-scaling-default` 384-transfer matrix has throughput 28 wins/0
losses/4 crossing, p50 31/0/1, p99 26/0/6, CPU and RSS 32/32 wins and wire
16/16; N256 shared plain/FEC throughput is 1.879/1.787, p50 1.886/1.916, CPU
1.607/1.601 and RSS 2.691/2.604.

## Retained costs and next steps

Retained costs: enabled N256/p1024 throughput 0.946 plain and 0.974 FEC with
CPU 0.948/0.970; twelve p50 and eight small RSS rows; QUIC auto rate10
0.915/0.483 and burst3 plain 0.435; QUIC wire/RSS overhead on every row and
cap-pacing CPU/RSS/wire losses; stock-Go wire 8/14/4, 8/13/5 and 9/14/3 for
auto/cap/default production and 16/16 for all three scaling profiles; default
scaling's small 1-2% RSS costs and four crossing Go-scaling throughput rows.
The 1.25 MB/s ceiling remains opt-in and no default promotion follows.

The full strongest-KCP goal remains active. Next close enabled-pacing CPU/tail
costs, QUIC rate10/burst3 and FEC-off wire gaps, add bottleneck adaptation,
and continue every original security, lifecycle, parser/resource,
matched-startup reference and current-platform requirement in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) and [PACING.md](../../../../kcp/PACING.md).

The functional commit `d2873eb96ac2c372295574c8df4ca815c3579256` was pulled,
reverified after pull with Debug371/public FEC echo, ReleaseFast/official-C375
and exact qualified images, and pushed with verification commit
`1712ef7c7a64acc86f6881958a291b35e7ac00de`; `publication.json` records the
complete receipt.
