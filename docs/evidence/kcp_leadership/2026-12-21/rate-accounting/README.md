# Pacing credit conservation across rate changes and queue drain

This change settles elapsed credit at the previous rate and preserves credit
earned while an accepted packet waits for its actual send. The post-send clock
still prevents blocked output from releasing a catch-up backlog. The goal is
industry-leading KCP functionality and performance against other KCP
implementations; QUIC parity is not a completion requirement.

## Confirmed defects and final behavior

`before-credit.log` reproduces a rate increase spending the preceding interval
at the new rate. At 1,000 bytes/s, 50 ms earns 50 bytes before switching to
10,000 bytes/s. The former implementation permits more than those 50 bytes.
The new `State.rate(value, now)` refills both budgets at their own original
rates before changing them. A future reservation clock keeps its accepted
deadline, and the actual budget retains the accepted queue head's rate.

`before-drain-credit.log` reproduces loss of valid credit at queue drain.
Three 100-byte records consume a two-record burst and reserve the third at
100 ms. When the third starts at 250 ms, the actual budget has remaining
credit. The former merge takes the still-zero virtual reservation credit
and discards that remainder. `State.consume(cost, started_ns)` settles the
reservation through the actual start before merging. It retains 100 bytes
at 1,000 bytes/s, or 15 bytes if the current reservation rate has fallen to
100 bytes/s. A simulated one-second blocked send earns no new output credit.
The test also checks the next byte's exact nanosecond boundary.

Derived-rate calculation is extracted into `runtime/pacing/rate.zig`.
Clock samples pass by value between refresh and admission/drain, avoiding a
mutable clock alias. Unchanged effective rates and full mirrored budgets
retain their fast paths. No pacing policy value or packet format changes.

## FEC service verification

The old default-FEC test reset its output counter after 60 ms, while an
acknowledged partial group may batch until the retention-safe deadline within
the default 100 ms retention. Its final total of three parity records assumed
one group. Under scheduling delay it could include another group's records.

The service test retains default 10+3 FEC, 5 ms group age and 100 ms retention.
It drains the previous group before measuring restoration, verifies the
original complete ten-segment group with all three configured parity shards,
and additionally splits ten segments into two partial groups. Every unique
ARQ sequence and payload is checked. Partial groups may omit parity only with
recorded authenticated delivery evidence. Sender group retirement and every
emitted parity index are checked independently. Successful verification logs
show one 10-data/3-parity group and two acknowledged 5-data/zero-parity groups.
No production FEC policy was relaxed.

## Source and verification

The fixed source baseline is `8a796b8f6aef280e7dead9f230af8d200caf6404`.
Final baselines and candidates are built in the same isolated source directory
`/nav_env/project-z/netz-rate-accounting-base-20261221`. This also keeps
concurrent working-tree experiments out of the qualification source snapshot.
The final Debug gate passes 430 tests and authenticated FEC echo. The final
ReleaseFast gate passes 434 tests, including four official C interop cases,
and both native/scaling peer builds. `after-drain-credit.log` passes all
20 isolated budget/storage/timer tests.

The primary production reference is clean kcp-go
`f7d332cad5a5abc5ded9bc02f89f81803ffff866`. Both adapters use AES-256-GCM,
256-segment windows, immediate ACKs and the same verified application shape.
The Go adapter retains stock batching, static PSK/random nonce encryption,
and full-group FEC. Native authenticated ephemeral keys, replay/key epochs,
partial/adaptive FEC and ACK-FEC scope differ and remain explicit in receipts.
CPU and RSS include setup/drain. Shared-host load limits absolute claims.

All matrices retain alternating rounds, fixed CPUs, every failure/slow attempt,
binary/source hashes, completed byte/checksum receipts and process resources.
The first rate-only implementation and its 1,360 measured transfers remain
preserved as initial evidence. Its observed FEC throughput and CPU costs led
to the final clock and queue-drain corrections; those initial data do not
qualify the final implementation.

## Final KCP qualification

Every final trial completed with valid receiver bytes/checksum and resource
receipts. There are 1,632 final transfers, plus 1,360 initial transfers retained
with their original source snapshots, intermediate failures and slow attempts.
The final comparison uses fixed CPUs and eight alternating pairs; targeted
cost repeats use sixteen pairs on alternate fixed CPUs.

| Matrix | Transfers | Result |
|---|---:|---|
| Matched native pacing scaling | 512 | 3 throughput intervals above parity, 28 crossing, 1 below; no p99 interval above parity |
| Stock kcp-go scaling | 384 | 31/32 throughput intervals above parity, 1 crossing, 0 below |
| Stock kcp-go production | 448 | 11/12 bulk intervals above parity, 1 crossing, 0 below |
| Paced native vs Go at RTT20/10 Mbit/s | 32 | Plain 1.553 [1.418, 1.647], FEC 1.736 [1.619, 1.884], both 8/8 wins |
| Default native four-profile 4 MiB bulk | 64 | Complete byte/timing/coverage audit passes |
| Matched paced delayed/loss/burst/reorder | 128 | FEC reorder 1.058 [1.005, 1.281]; 7 other throughput intervals cross parity |
| Targeted scaling cost repeats | 64 | Both throughput, CPU and p99 intervals cross parity |

Production CPU/RSS medians are lower than Go in 28/28 rows, echo p99 in
15/16, and UDP byte overhead in 24/28. These are medians, not a claim that
every resource interval proves a win. Production FEC/congestion bulk wins
3.749 [3.548, 3.867] on RTT20 and 4.170 [3.556, 4.645] on 1% loss.
The plain/no-congestion 1% loss bulk row crosses parity at
1.048 [0.982, 1.260]. Full scaling's N256/1024/FEC native/Go throughput
ratios are 1.989 [1.928, 2.089] shared and 1.687 [1.627, 1.743] isolated.
The corresponding native/Go p99 medians are 20.69/34.86 ms shared and
24.28/34.86 ms isolated.

The native N64/64/FEC isolated row initially loses throughput,
0.809 [0.740, 0.996], and increases CPU. Its sixteen-pair repeat is
0.972 [0.853, 1.061], with CPU 1.021 [0.994, 1.044] and p99
1.103 [0.773, 1.627]. The N256/1024/plain shared CPU cost repeats at
1.014 [0.980, 1.056], with throughput 0.988 [0.928, 1.030]. Both initial
costs and all repeat receipts remain retained; crossing intervals do not
establish improvements. The final accounting fix is qualified for its exact
credit invariants and completed transport/resource behavior. It does not
establish uniform performance gains or complete the industry-leading goal.

[All final results](final-results.json) ·
[Paired native resources and tails](final-scaling-summary.json) ·
[Sixteen-pair cost intervals](final-scaling-repeat-summary.json)

## Replay

`raw-results.tar.gz` retains every initial and final trial next to its raw
peer logs. Extract it and run from the repository root:

```sh
evidence=docs/evidence/kcp_leadership/2026-12-21/rate-accounting
python3 -B "$evidence/replay.py" "$extracted/rate-accounting"
```

The replay checks source image hashes, all raw byte/resource/policy receipts,
complete requested coverage, paired summaries and the unchanged original
failure logs. The separate build/launch archive preserves exact original
log bytes; readable log copies normalize trailing whitespace.

## Remaining objective

The complete goal remains open until the current official ikcp, kcp-go,
service, security and resource requirements in `docs/kcp/ACCEPTANCE.md` have
adequate current evidence. A verified budget fix or a winning transport row
does not establish global industry leadership.
