# Deferred partial-group FEC parity and compact receiver storage

## Scope and mechanism

This checkpoint starts at `266660402c2ee88ba93dc59d22b1bbfab9793383` on
`kcp-notification-policy`. It reduces partial-group FEC amplification on stable
runtime links without changing FEC wire framing, negotiated profiles,
authentication, raw FEC encoder defaults or hot-state layouts.

- Runtime partial groups on a stable, clean link defer their `max_group_age_ms`
  deadline. A group with at least two clean link/partial progress advances and
  no receiver gap waits for ACK confirmation or a bounded retention-safe batch
  deadline. The batch age is
  `max_retained_age_ms - (smoothed_rtt + 2*variance) - max_group_age_ms`.
  Data continues to transmit immediately; the group stays open so later data
  can fill the configured group before parity is coded.
- The ACK deadline is
  `last_push_at + smoothed_rtt + 2*variance + max_group_age_ms`. If data is
  acknowledged before it, the group extends to the retention-safe batch
  deadline; otherwise parity is emitted so recovery still precedes KCP RTO.
  New data recomputes the deadline; retransmissions, receiver gap reports, high
  RTT variance and policy changes clear deferral.
- At sealing, a clean deferred partial group with at most one unacknowledged
  record uses the proportional parity limit; groups with multiple unacknowledged
  records retain full configured parity. Acknowledged groups emit one
  retention-releasing parity. Full groups retain immediate configured parity.
- Receiver FEC groups use compact on-demand shard storage instead of allocating
  the full data+parity shard matrix at first data. Buffers are sized in rounded
  1 KiB capacity classes, parity bytes are skipped when all actual data shards
  were already delivered, and recovery builds equal-length views only when
  recovery is needed. `Group.cost` remains the conservative accounting bound.
- `policy.State` grows from 120 to 128 bytes in the existing byte-aligned encoder
  frame tail (+8 allocated bytes per FEC encoder). Owner 848, Peer 4960 and
  Encoder 176 and all 73 original member offsets remain identical.

## Why this target

Pinned Go emits parity only for full groups, while native partial groups at the
5 ms age emitted configured parity for singleton groups. On RTT20 echo this
produced 17.71 UDP bytes per application byte versus Go 8.91, and shared
N256/FEC1024 remained 5.934 versus Go 3.512. Deferring partial sealing on clean
links and coding proportional parity when appropriate reduces both wire and
parity CPU while preserving prompt recovery on cold, unstable and lossy paths.

## Intermediate attempts

- An early safety-margin implementation was stopped before qualification to add
  the retention safety gap; its partial native evidence is preserved under
  `attempts/pre-safety-margin/` (binaries `e03b35f1...` / `ca6f1a09...`).
- The first full qualification candidate with full-size receiver group storage
  produced native FEC RSS regressions (N256/FEC64 shared `0.843`, isolated
  `0.899`, N256/FEC1024 shared `0.852`, isolated `0.911`) and was stopped before
  `echo`/`stock_go`/`bulk`. Its source patch, manifests, binaries
  (`60f1d802...` / `f0488bd0...`) and partial native/go/echo evidence are
  preserved under `attempts/v1-rss-regression/`.
- Compact on-demand receiver storage with delivered-parity skipping removed the
  FEC64 RSS regression and reduced the N256/FEC1024 RSS cost; final
  qualification is recorded below.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  303/303 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 307/307 tests including 4 official C
  interop tests and both optimized peers build (`logs/release-tests.log`).
- New regressions cover stable partial deferral and ACK-deadline fallback,
  delivered group batching to the retention bound, appended data recomputing the
  ACK deadline, multi-record full-parity fallback, retransmission and receiver
  gap clearing deferral, and the low-RTT retention safety bound.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
  original member offsets match the preceding checkpoint.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-deferred-fec-production` SHA256
    `3ff068deaf0ad996103a263fa6b0e2348499e09ab8bb99fabfe9a3cc75852204`
  - `zig-out/bin/netz-kcp-deferred-fec-scaling` SHA256
    `4d473afbf798b9363710defd421bbeb57471c90cd1f8442b978c0d93fcead48a`
- Baseline peers are the shared-subscription binaries
  `adf1dd8bb02fc1f58b37b6ea37c341fffd48df553cf7496c2b0dc45ca5b8c4ee` /
  `c5717b24bfc7f3dafd8e749bbee531482c3edced4077ed28104c87c72fd0afba`.

## Fixed qualification

All 1,360 primary and 576 sixteen-pair followup transfers pass independent
checks. Every stage receipt, checker and resource calculation returned zero.
The host remained under unrelated load (load average about 15-18); alternating
paired order was preserved and every crossing, unfavorable and partial record
remains.

### Native scaling (candidate vs shared-subscription baseline)

- Primary native metric outcomes across 32 rows: throughput 5 wins/1 loss/26
  crossing; p50 5/2/25; p99 6/1/25; CPU 5/0/27; RSS 9/5/18; wire 7 wins/0
  losses/25 crossing.
- N256/FEC64 shared throughput is `1.3093` (`1.1788-1.4288`), p50 `1.2593`,
  p99 `1.3531`, CPU `1.2373`, RSS `1.0123` and wire `1.3152`
  (`1.3096-1.3574`, 11.04 to 8.39 bytes/application byte). Isolated is
  `1.1745` (`1.0911-1.2025`), p50 `1.1568`, p99 `1.2798`, CPU `1.1467`, RSS
  `1.0072` and wire `1.3114` (`1.2839-1.3540`, 11.04 to 8.44).
- N256/FEC1024 shared throughput is `1.5528` (`1.4419-1.5616`), p50 `1.5189`,
  p99 `1.2840`, CPU `1.4889` and wire `1.9541` (`1.9264-1.9651`, 5.94 to 3.04
  bytes/application byte). Isolated is `1.2508` (`1.2244-1.2780`), p50
  `1.2277`, p99 `1.1598`, CPU `1.2204` and wire `1.7526` (`1.7229-1.7761`,
  5.30 to 3.05).
- N256/FEC1024 followup (16 pairs) confirms throughput `1.5521`
  (`1.5220-1.5990`) shared and `1.2705` (`1.2100-1.3130`) isolated, with p50
  `1.545`/`1.281`, p99 `1.386`/`1.391`, CPU `1.488`/`1.248` and wire
  `1.963`/`1.741`. Retained RSS cost is confirmed at `0.894`
  (`0.893-0.906`, 33.2 to 36.7 MiB) shared and `0.944`
  (`0.941-0.954`, 56.3 to 59.6 MiB) isolated.
- N64/FEC1024 shared primary p99 loss `0.527` (`0.361-0.763`) did not repeat:
  followup p99 `1.287` (`1.076-2.254`), throughput `1.060`
  (`1.037-1.120`), p50 `1.064`, CPU `1.053`, RSS `1.016` and wire `1.096`.
  N64/FEC1024 isolated followup crosses throughput `0.992` (`0.980-1.021`),
  p50 `1.033`, p99 `1.005`, RSS `0.995` and wire `1.071`.
- N64/FEC64 followup: isolated throughput `1.0287` (`1.007-1.061`), p50
  `1.006`, p99 `1.212`, RSS `1.061`, wire `1.008` (`1.0021-1.0123`); shared
  throughput `0.999` (`0.976-1.020`), p50 `0.996`, p99 `1.100`, RSS `1.118`,
  but shared wire is a retained loss `0.989` (`0.9861-0.9986`).
- N64/FEC0 isolated primary throughput loss `0.873` (`0.817-0.974`) did not
  repeat: followup throughput `1.041` (`0.998-1.068`), p50 `1.003` crossing.
- Tiny FEC-off RSS costs remain on N1/FEC1024 isolated `0.99837`
  (`0.99782-0.99945`, 7328 to 7338 KiB) and N8/FEC64 isolated `0.99816`
  (`0.99677-0.99954`, 8658 to 8676 KiB); other FEC-off followup intervals
  cross parity.

### Current pinned Go scaling

- All 384 transfers pass independent checks. Throughput wins 28/32 (0 losses,
  4 crossing: N1/FEC64 shared `2.4158` `0.8102-4.3768`, N1/FEC1024 isolated
  `1.5544` `0.8312-1.9658`, N8/FEC0 p1024 shared `1.5410`
  `0.9105-2.0129` and isolated `1.5020` `0.8788-2.5811`), p50 32/32, p99 17
  wins/0 losses/15 crossing, CPU 32/32, RSS 32/32 and wire 8 wins/24 losses.
- N256/FEC64 shared throughput is `2.1634` (`1.885-2.524`), p50 `2.588`,
  p99 `1.726`, CPU `2.082` and RSS `2.757`; wire remains `0.944` (8.688
  versus Go 8.196 bytes/application byte). Isolated is `1.6155`
  (`1.524-2.187`), p50 `1.895`, p99 `1.514`, CPU `1.696`, RSS `1.592` and
  wire `0.955` (8.584 versus Go 8.196).
- N256/FEC1024 shared throughput is `1.9580` (`1.812-1.983`), p50 `2.119`,
  p99 `2.014`, CPU `1.667`, RSS `2.362` and wire is now a win `1.162`
  (candidate lower than Go). Isolated is `1.6233` (`1.582-1.708`), p50
  `1.698`, p99 `1.733`, CPU `1.436`, RSS `1.455` and wire `1.158`.
- The remaining 24 wire losses are the known native overhead/partial-protection
  difference, concentrated in small-packet and FEC0 rows.

### Echo, service, and bulk

- Six-link echo (192 transfers): wire 10 wins/0 losses/2 crossing; CPU 4/0/8;
  p50 1/0/11; p99 0 wins/3 losses/9 crossing; elapsed 0/2/10; RSS 1/3/8.
  RTT20 p64 measured UDP sent bytes drop from 68,109 to 41,072 (`1.6565`,
  `1.6517-1.6620`), and RTT20 p1024 wire improves `1.8305`
  (`1.7902-1.8640`).
- Retained impaired-link tail costs are explicit: burst3 p99 regresses from
  29.9 to 44.9 ms (`0.6181`) at p64 and 30.1 to 45.6 ms (`0.5815`) at p1024;
  loss1 p1024 p99 is `0.8438` (`0.6044-0.9664`); burst3 p1024 elapsed is
  `0.9899` and rate10 p1024 elapsed `0.9984`. The 16-pair followup confirms
  burst3 p99 `0.5577`/`0.5126` (30 to 53.5/57.5 ms), loss1 p64/p1024 p99
  `0.6368`/`0.7505`, burst3 elapsed `0.9846`/`0.9678` and loss1 p1024 elapsed
  `0.9904`, while wire gains remain `1.29-1.41` and CPU improves `1.05-1.19`.
- Stock-Go service (208 transfers): CPU 13 wins/0 losses, RSS 13/13, p50 5/0/2,
  p99 1/0/6, throughput 1 win/0 losses/5 crossing, wire 2 wins/11 losses.
  Loopback bulk throughput is `1.8612` (`1.5406-1.9317`). RTT20 bulk throughput
  is now `0.9915` (`0.9707-1.0124`) crossing; followup `1.0084`
  (`0.9989-1.0216`) crossing, with CPU `1.5716`, RSS `1.6264` and wire
  `0.9804`. RTT20 echo wire is `10.761` versus Go `8.905` (`0.8276`,
  `0.8194-0.8359`), improved from the preceding checkpoint's 17.71. Burst3
  echo p99 remains a large win: 54.81 versus Go 195.16 ms (`3.5958`,
  `1.7023-4.9122`).
- Ordinary native bulk (64 transfers): all four profiles have every throughput,
  CPU, GNU-time RSS and wire interval crossing parity; no significant gain or
  loss is claimed.

## Status

This is a verified wire/CPU refinement with proven native N256/FEC64 and
N256/FEC1024 throughput, latency, CPU and wire gains, 28/32 Go throughput wins
with 32/32 p50/CPU/RSS, and major RTT20 echo wire reductions. It is not industry
leadership: N256/FEC1024 RSS retains a 6-11% cost, burst/loss echo p99 retains a
15-25 ms cost (though still better than Go's 195/50 ms), N64/FEC64 shared
followup wire is `0.989`, tiny FEC-off RSS costs remain, RTT20 echo wire is
10.76 versus Go 8.91, Go wire retains 24/32 losses, and pacing/adaptation,
official ikcp/QUIC comparisons and all remaining security/lifecycle/resource/
service gates in `docs/kcp/ACCEPTANCE.md` remain open.

Post-pull verification: `git pull --rebase origin kcp-notification-policy` was
up to date; Debug 303/303, ReleaseFast 307/307 including official C interop,
public authenticated echo and both optimized peer builds passed again, and the
rebuilt production/scaling peers matched the frozen SHA256 values
`3ff068de...`/`4d473afb...`. See `postpull-build-receipts.json`,
`postpull-binary-audit.json`, `postpull-layout.json` and `logs/postpull-*.log`.
