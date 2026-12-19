# Reliable data and FEC pacing qualification

The runtime adds optional per-connection pacing for reliable PUSH and FEC
records. It defaults to disabled. Ordinary ACK/control output remains prompt;
explicitly FEC-protected ACK records share the FEC budget. Congestion control,
the receive/send windows and authenticated encryption remain enabled in the
QUIC comparison. The production fixture opts into congestion startup 10/128;
the standard startup policy remains 1/2.

Each enabled peer owns a bounded plaintext queue. Admission checks precede ARQ
transmission-state changes. A reservation bucket bounds the queue horizon, and
a separate bucket charges actual encrypted output so a stalled pump cannot
empty an accumulated queue as a catch-up burst. Encryption occurs at output
with current keys and a fresh nonce for each retry. FEC output reserves the
worst-case old-group/new-group records before accepting a PUSH. Accepted ARQ
input still updates the FEC delivery proof when a protected ACK output defers.

The derived rate is 1.25*window*MTU/RTT, with a 100ms unsampled RTT and a 100us
floor for zero-millisecond samples. A nonzero ceiling caps encrypted reliable
data/FEC bytes per second. The queue horizon is at most the configured delay
and one quarter of the current RTO. The initial burst is ten packets and the
default queue holds 64 records. See [PACING.md](../../../../kcp/PACING.md) for
the public API and validation bounds.

`debug-proof.log` and `release-proof.log` identify the final functional checks.
Tests cover delayed PUSH admission, timestamp causality, unpaced ordinary ACKs,
owned FIFO records, allocation failure, stalled actual-output bursts, real
encrypted bulk/FEC across key updates, wire ceilings, peer abort/isolation,
fresh-nonce retries after socket errors, FEC delivery proof under ACK deferral
and expiry of stale idle wakeups. Python policy tests reject inherited settings,
wrong actual connection counts, duplicate receipts and forged numeric types.

The layout audit reads every original direct field from executable DWARF.
Peer grows 4960 to 4992 bytes, Owner 864 to 880 bytes, and the FEC Encoder's
embedded Output grows 176 to 184 bytes. Crypto Context 3584, waiter Node 64
and Registry 48 remain byte-identical in size and direct field offsets.
Enabled pacing additionally allocates queue records and MTU-sized plaintext
slots; disabled pacing allocates no queue. All moved members are recorded in
`layout-audit.json`.

`freeze.py` preserves immutable images, exact source hashes, tracked patches,
owned new files and local dependency revisions/hashes. `matrix.py` runs two
complete six-link, eight-pair KCP/QUIC matrices (derived pacing and a 1,250,000
byte/s ceiling), plus default and enabled eight-pair concurrent matrices at
1/8/64/256 connections, 64/1024-byte messages, FEC off/on and shared/isolated
endpoints. Peers, relays and observers use separate pinned CPUs. This is a
shared ARM64 host, so absolute timing can reflect other repositories' activity.
QUIC uses pre-established AES-128-GCM benchmark keys and excludes TLS; native
KCP uses PSK/X25519 authentication and AES-256-GCM. Transfer setup is untimed,
while CPU/RSS/wire resources include the full process/session lifecycle.

All 1,200 preliminary transfers remain under `v1-*`: 624 KCP/QUIC transfers,
512 default concurrent transfers and 64 default bulk transfers. Those images
precede expired-wakeup cleanup, the protected-ACK delivery-proof fix, the
accepted-reservation rate fix and the nanosecond timer queue; they are retained
evidence with distinct frozen manifests and source snapshots. The subsequent
`qualified-*` proof matrices also remain: both scaling stages pass 512 transfers,
while each QUIC stage retains 311 successful transfers and one 30-second
timeout. Those two failed QUIC matrices are rejected, not relabelled as passing.
`development-notes.json`, the timeout replay and the initial failure logs retain
all discovered regressions and rejected verification attempts.

## Final precision qualification

The authoritative final images are:

- Production: `451e9a6f3f5af7e864d25817264b4322e16cded10a2df764583cf82d2c39ea81`
- Scaling: `4a5c4ed8e468d86c50c1ec1f4234044580e27f0e137cfa82efeacbced77743bb`

Final verification passes Debug 367/367, ReleaseFast/official-C 371/371, the
public authenticated FEC echo, 54 focused pacing tests and Python receipt suites
(4 pacing, 7 scaling, 4 startup, 7 QUIC checker). A same-worktree rebuild from
the frozen sources is byte-identical. The isolated post-pull rebuild has the
same allocated ELF sections, program headers and normalized PT_LOAD bytes; its
full ELF hashes differ only in debug/symbol path metadata, and both the first
strict full-hash rejection and the loaded-image verification are retained in
`precision/postpull-first-receipts.json` and
`precision/postpull-verify-receipts.json`. The layout audit checks every one of
the 73 original Peer/Encoder/Owner members: Peer 4960 to 4992, Owner 864 to
880, Encoder 176 to 184; Crypto Context 3584, waiter Node 64 and Registry 48
retain identical sizes and offsets. Enabled pacing allocates a bounded queue
and plaintext slots per peer; disabled pacing allocates none.

The precision candidate fixes four concrete issues found in the retained
attempts: control-only window probes bypass the data budget; queued records keep
their admitted rate while new PUSH admission follows a lower derived rate;
pacing deadlines retain nanosecond precision through an optional indexed timer
queue; and FEC cumulative delivery proof survives a deferred protected-ACK
output. `precision/final-debug.log`, `precision/final-release.log`,
`precision/layout-audit.json` and `precision/quic-checker-tests.log` are the
functional gate receipts. `precision/candidate-source.json` records the frozen
source identity; `precision/window-control-before.log` and
`precision/submillisecond-before.log` preserve the failing regressions.

All final matrices complete with zero failures and independent checkers:

| Final stage | Transfers | Result |
|---|---:|---|
| `final-quic-auto` | 312 | pass |
| `final-quic-cap1250000` | 312 | pass |
| `final-default-scaling` | 512 | pass |
| `final-enabled-scaling` | 512 | pass |
| `final-default-bulk` | 64 | pass |
| `final-go-default` | 416 | pass |
| `final-go-auto` | 416 | pass |
| `final-go-cap1250000` | 416 | pass |
| `final-go-scaling-default` | 384 | pass |
| `final-go-scaling-auto` | 384 | pass |
| `final-go-scaling-cap1250000` | 384 | pass |

The final stages contain 4,112 successful transfers. `audit.py` rechecks all
retained stages from raw peer logs and recomputes resources: 19 stages, 6,958
transfers, 13,916 original peer receipts, 6,336 passing-stage transfers and 622
successful transfers inside the two rejected proof QUIC matrices. Every
adverse interval remains in `all-adverse-rows.json`; `all-stage-audit.json`
retains every rejection and resource row.

### QUIC comparison

The QUIC matrices use native congestion startup 10/128, AES-256-GCM
PSK/X25519 authentication and FEC 10+3; QUIC uses AES-128-GCM with
pre-established keys, CUBIC/pacing and no TLS. Ratios below are paired native
throughput divided by QUIC; bracketed values are 95% bootstrap intervals.

| Link | Auto plain | Auto FEC | Cap 1.25 MB/s plain | Cap FEC |
|---|---:|---:|---:|---:|
| loopback | 1.793 [1.713,1.815] | 1.324 [1.304,1.331] | 0.013 [0.013,0.013] | 0.010 [0.010,0.010] |
| rtt20 | 1.083 [1.082,1.086] | 0.971 [0.969,0.973] | 0.331 [0.326,0.340] | 0.256 [0.251,0.262] |
| rtt20_loss1 | 0.871 [0.799,0.963] | 1.606 [1.361,3.271] | 0.495 [0.427,0.938] | 0.416 [0.360,0.850] |
| rtt20_rate10 | 0.943 [0.913,0.945] | 0.727 [0.538,0.740] | 0.982 [0.980,0.986] | 0.774 [0.771,0.775] |
| rtt20_burst3 | 0.433 [0.396,0.943] | 1.619 [1.589,1.692] | 0.498 [0.425,0.519] | 0.413 [0.408,0.422] |
| rtt20_reorder5 | 1.241 [1.131,1.401] | 6.901 [5.151,8.060] | 1.365 [1.185,1.631] | 3.078 [2.899,3.481] |

Automatic pacing records throughput 7 wins and 5 losses, p50 9 wins/3 crossing/
2 losses, p99 6 wins/8 crossing, CPU 16 wins/10 losses, and 26 RSS and 26 wire
losses. Its only p50 losses are the two rate10 echo rows at 0.996; p99 has no
loss. The explicit 1.25 MB/s ceiling is not a default: it caps loopback and
RTT20 below link capacity, while helping rate10 and reorder5. The cap matrix
records throughput 2 wins/10 losses, p50 6 wins/6 losses/2 crossing, p99 4 wins/
4 losses/6 crossing, CPU 8 wins/12 losses/6 crossing, and 26 RSS/wire losses.

### Default and enabled native scaling

Default pacing remains disabled. The 64-transfer default bulk matrix has all
four throughput intervals crossing parity (native_cc 1.005 [0.651,1.014],
FEC 1.001 [0.993,1.008], FEC immediate 1.013 [1.000,1.353], immediate 1.007
[0.983,1.082]); CPU and wire intervals cross, GNU-time RSS is identical. The
512-transfer default scaling matrix has 31 crossing/1 losing throughput row
(N8/64 plain isolated 0.995 [0.978,1.000]), p50 31 crossing/1 win, p99 27
crossing/4 losses/1 win, CPU 30 crossing/2 wins, RSS 27 losses/5 crossing
(about 1-2% higher at small N, 0.9% at N256 plain shared) and wire 31 crossing/
1 win. These small RSS costs follow the larger hot-state layout and remain
retained.

Enabling derived pacing on the same binary trades loopback latency/throughput
for the impaired-link gains above. Its 512-transfer scaling matrix has throughput
29 losses/3 crossing, p50 31 losses/1 crossing, p99 16 losses/16 crossing, CPU
32 losses, RSS 32 losses and wire 9 losses/23 crossing. Queue ownership is the
dominant cost: at N256 shared plain 1024, RSS is 63,870 versus 21,086 KiB
(ratio 0.330); at N256 shared FEC 1024 it is 76,544 versus 33,634 KiB. Pacing
therefore remains opt-in and is not promoted to the default.

### Pinned stock-Go comparison

Stock Go remains at its standard startup 1/2 and its own FEC, encryption and
scheduling. Native uses explicit startup 10/128; these are configuration
comparisons, not matched-startup algorithm claims. Paired bulk throughput ratios
against stock Go are:

| Link | Default native plain/FEC | Auto pacing plain/FEC | Cap 1.25 MB/s plain/FEC |
|---|---:|---:|---:|
| loopback | 1.926 / 1.920 | 1.302 / 1.161 | 0.010 / 0.009 |
| rtt20 | 3.627 / 3.656 | 3.238 / 2.913 | 0.988 / 0.770 |
| rtt20_loss1 | 2.352 / 4.659 | 2.255 / 3.744 | 1.260 / 0.984 |
| rtt20_rate10 | 1.068 / 1.033 | 1.385 / 1.311 | 1.442 / 1.391 |
| rtt20_burst3 | 1.708 / 4.167 | 1.226 / 3.906 | 1.435 / 0.936 |
| rtt20_reorder5 | 1.371 / 6.663 | 1.491 / 7.054 | 1.283 / 2.782 |

Default Go production has 11 throughput wins/1 crossing (rate10 FEC), 26/26
CPU and RSS wins, p50 11 wins/3 crossing, p99 6 wins/8 crossing and 14 wire
losses. Auto pacing has 12 throughput wins, 20 CPU wins/4 crossing/2 losses,
26 RSS wins, p50 12 wins/2 crossing, p99 6 wins/8 crossing and 14 wire losses.
Cap pacing has 6 throughput wins/2 crossing/4 losses, 15 CPU wins/2 crossing/
9 losses, 26 RSS wins and 13 wire losses. The rate10 wins under pacing are
real; the loopback/RTT20 losses under the cap and the auto-pacing RTT20 FEC CPU
loss (0.834 [0.820,0.883]) remain retained.

The 384-transfer Go scaling matrices show: default 32/32 throughput, p50, CPU
and RSS wins, p99 29 wins/3 crossing, wire 16 wins/16 losses; auto pacing 28
throughput wins/2 crossing/2 losses (N1/FEC1024 shared 0.896 and isolated
0.787), p50 28 wins/2 crossing/2 losses, p99 25 wins/5 crossing/2 losses, CPU
32 wins, RSS 24 wins/8 losses, wire 16/16; cap pacing 22 throughput wins/2
crossing/8 losses, p50 24 wins/8 losses, p99 22 wins/2 crossing/8 losses, CPU
26 wins/4 crossing/2 losses, RSS 24 wins/8 losses, wire 16/16.

The complete strongest-KCP goal remains active. Optional pacing is not a
default promotion or a claim that every throughput, tail, CPU, memory, wire or
reference gate passes. Remaining gaps include QUIC rate10 FEC (0.727), auto
burst3/loss1 plain throughput, enabled-scaling resource overhead, FEC-off wire
overhead and the original security, lifecycle, parser/resource, pacing/
bottleneck adaptation and current-platform requirements in ACCEPTANCE.md.

The functional commit `6a16a661ee230302ec0072cad37a12a681c796cb` was pulled in
an isolated checkout, reverified with Debug367, ReleaseFast/official-C371 and
the loaded-image check, and pushed. The post-pull audit rechecks all 19 stages,
6,958 transfers and 13,916 original receipts. `precision/publication.json`
records the completed functional sequence, exact image hashes and all
post-pull receipts.
