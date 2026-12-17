# Authenticated directional feedback for KCP parity spacing

This is a verified functional checkpoint on experimental `kcp-notification-policy`,
starting at `b479106e308b7ef5671a56b35d193a319570a21b`. The full strongest-KCP
objective stays active. The change is not proof of industry leadership, uniform
performance superiority, or a strict all-resource no-regression result.

## Behavior and correctness

For a sealed partial PUSH-only group, the first parity wave can recover every
actual data shard. Additional parity may wait only after 32 recent stable
authenticated cumulative advancements and a fresh report from the actual
receiver. The report describes gaps in global authenticated record numbers,
so a sender does not infer outbound loss from reverse-direction reception.
A burst report, invalidated history, retransmission or output failure restores
full selected recovery output. A valid ACK can retire a successful waiting tail.
Failed outputs retain group/index and selected parity limits. New PUSH output
finishes an unacknowledged tail before reusing its coding storage.

Versioned 13-byte queries and 14-byte reports use existing AEAD ping/pong kinds;
packet headers and handshake formats stay unchanged. Queries have three fresh
nonce attempts and a cooldown. Replies must match a sent query, remain valid
for 32 cumulative segments and 1000 ms, and retain the worst gap across duplicate
queries/replies. Legacy empty/unknown-version replies keep full prompt parity.
Optional messages reserve pending parity and the key-confirmation slot and
never initiate a key update. No new per-group allocation or Peer/Owner member
is added. Actual layout keeps 848/4960/176 bytes and all 73 original offsets.
The byte-aligned policy tail is 112 bytes, 72 beyond this round's baseline.

257 Debug tests, 261 ReleaseFast/official-C tests, both optimized peer builds
and public authenticated FEC echo pass. Tests cover erasure of the complete
partial data group, deferred-only recovery, receiver compaction, ACK retirement,
new PUSH progress, control/raw/full groups, output failure, clock/sequence wrap,
policy changes, idle history, feedback freshness and IDs, tamper/replay rejection,
legacy fallback, bounded retries, record budget and retained epoch replies.
Real AEAD reports enable spacing and a later burst report resumes coded parity.

## Complete qualification

All 1728 final transfers independently pass, with zero primary failures:

| Dataset | Transfers | Coverage |
| --- | ---: | --- |
| Critical feedback probes | 80 | Stable/random/burst RTT20 plus both directed burst paths |
| Full native echo | 192 | Six original links, 64/1024 bytes, eight alternating pairs |
| Full native scaling | 512 | N1/8/64/256, 64/1024, FEC off/on, shared/isolated |
| Native 4 MiB bulk | 64 | Four original protocol/congestion profiles |
| Production stock Go | 208 | Six original link conditions, full echo/bulk |
| Periodic reliable echo | 32 | 10 ms intervals, 100 measured plus 10 warmups |
| Longer N1 follow-up | 128 | Sixteen pairs, 1000 iterations, both shapes/FEC states |
| Longer directed follow-ups | 64 | Sixteen pairs in each one-way burst direction |
| Actual mixed old/new peers | 64 | Both role assignments and payloads on loopback/lossy RTT20 |
| Full stock Go scaling | 384 | All four counts, both payloads/FEC states, both native shapes |

The original native application/build/dependency sources match between fixed
baseline and candidate. Executable-specific RSS is sampled for echo/scaling/Go
and mixed peers; ordinary bulk uses GNU time maximum RSS. CPU covers process
lifetime including setup and drain. Raw interval, reliable/capability/policy
records, checksums, resource exits and paired metrics are independently checked.
Mixed peers are launched with actual old/new binaries and verified per role.
The directed relay changes only the original burst predicate and checks all
real direction counters. Exact commands, complete sources and binary hashes
are in commands.json, manifests, SUMMARY.json and each dataset.

## Gains and costs

Stable/random/capped RTT20 echo sends about 20-23% fewer UDP bytes. Selected
process-lifetime CPU intervals improve: random-loss 1024 ratio1.07115
(1.04690-1.09422), capped64 ratio1.13892 (1.03249-1.18066), capped1024
ratio1.12835 (1.02748-1.23189). Every full-echo p50/p99 interval crosses parity.
Burst/reorder keep full prompt protection with small feedback wire/RSS costs.

N256/1024/shared/FEC native throughput improves1.17605 (1.07944-1.20790),
CPU1.16808 (1.07157-1.18164), wire1.34144 (1.10212-1.36829); p99/RSS
intervals cross parity. Most other native scaling intervals cross parity.
Original N1/no-FEC isolated loss0.96014 (0.83272-0.99572) does not repeat
in the longer follow-up1.00083 (0.96841-1.03591). The longer N1/FEC isolated
row retains a small throughput cost0.98576 (0.96688-0.99941), with p50/p99/CPU
intervals crossing parity. No earlier negative row is deleted.

Directed burst traffic drops about10%. The initial direction1 p99 cost0.99080
(0.82528-0.99959) remains recorded; separate sixteen-pair p99 ratios0.97359
(0.95908-1.02113) and1.01864 (0.94129-1.03328) both cross parity.
All four ordinary bulk throughput intervals cross parity, including unfavorable
medians. Periodic wire cost equals the ACK-aware baseline; latency/CPU intervals
cross parity and small RSS costs remain.

Current pinned stock-Go scaling has30/32 throughput intervals above parity.
Shared N256/FEC64 still loses0.96933 (0.84500-0.99978); shared1024 loses
0.86134 (0.83066-0.89758), 23.757 versus27.754 MiB/s. Isolated1024 wins
1.21077 (1.17778-1.30214), but p99 is52.366 versus14.582 ms. Production
loopback bulk/echo win, pure RTT20 bulk loses0.96397 (0.95180-0.97949),
loss/cap/burst bulk intervals cross parity, and reordered bulk wins1.09461
(1.04693-1.18419). Native small-message wire remains about17.75-17.83
versus Go8.91-8.95 on stable/loss/cap links, and22.34-22.38 versus8.96-9.39
on burst/reorder. These are unresolved original-goal gaps.

## Preserved rejected attempts

All160 earlier candidate transfers also complete and remain preserved.
Unconditional spacing reduces wire but doubles burst p99:0.49976
(0.40441-0.61299), about29 versus57 ms. Strict zero-variance qualification
has near-zero median wire benefit. Receive-direction loss inference recovers
wire benefit but fails one-way bursts: server-to-client p990.58005
(0.46053-0.80754), about25 versus44 ms. None is adopted or relabeled.
Original baseline timer failure, cancellation compile failure, the idle-progress
contract failure, exact sources, all manifests and every positive/negative raw
sample remain. README-work-in-progress.md retains the intermediate narrative.

Live checks confirm pinned official KCP b1a7a210 and Go f7d332ca remain upstream
HEADs; current-reference-heads.json and Go scaling tree86635137 records provide
provenance. Complete current official-ikcp/QUIC performance, lifecycle/security/
pressure/resource gates, default notification costs and further adaptive/pacing
work remain part of the full active objective.
