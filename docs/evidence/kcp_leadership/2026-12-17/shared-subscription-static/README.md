# Shared targeted wait subscriptions for high-fanout broadcast endpoints

## Scope and mechanism

This checkpoint starts at `0be58f02c13a1b7a4ccb98c7d493ba45e1d55fc8` on
`kcp-notification-policy`. It extends the existing shared waiter registry from
explicit per-connection endpoints to high-fanout broadcast endpoints without
changing wire framing, negotiated parameters, authentication, allocation
counts for default endpoints or hot-state layouts.

- `subscription_threshold` is `128` in `owner.zig`. A broadcast endpoint with
  `max_connections > 128` now activates the shared subscription storage at
  `Endpoint.bind` using `initial.activate`, then frees its original plain
  storage and records that active storage is in use. `Endpoint.deinit` selects
  `initial.deinitActive` through `signals.enabled`, matching the bind
  activation. Allocation failure at every bind point releases the correct
  storage.
- Default broadcast endpoints (`max_connections <= 128`) keep the original
  broadcast progress word, original plain storage and original allocation
  layout. No activation header byte is added to packet buffers.
- `signals.enabled` is true for explicit `.per_connection` endpoints after the
  second retained instance (`next_instance > 2`) and for broadcast endpoints
  with `max_connections > 128`. `changed`, `changedPeer`, `receiveReleased`,
  `notify`, `pollConnectionAfter` and `pollAdmitted` now branch on
  `signals.enabled` rather than `notification_policy == .broadcast`, so
  high-fanout broadcast endpoints use targeted per-peer subscriptions and
  receive handoff while default broadcast endpoints retain the original path.

## Why this target

The preceding checkpoint still had shared N256/FEC1024 Go throughput `0.9039`
and CPU `0.8202`. With broadcast notification every waiter was woken on every
peer change, so N256 shared endpoints paid O(N) wake cost per peer update.
Targeted wait subscriptions isolate peer progress wakeups to the relevant
connection and handoff, closing that gap without adding overhead to default
small-fanout endpoints.

## Intermediate attempts

- v1 (`../shared-wait-subscription`, binaries
  `e4c046b20fa4ae7947b5f60695b42b73aed2826acf42585a0e79331725c82a63` /
  `9e1d77502c8391aa33533c4796f198c8a59fce6f4d5e61218d39cb1f3569cab5`)
  activated shared storage dynamically after 64 peers and added an activation
  header byte to every `plain` buffer. Full 1,360-transfer qualification proved
  N256 gains but retained small-N costs: N8/p64/shared/FEC CPU `0.9695`,
  N64/p64/isolated/FEC p50 `0.9564`, CPU `0.9549`, wire `0.9891`,
  N64/p1024/isolated/FEC CPU `0.9490`, tiny RSS costs, three echo p50 losses and
  stock-Go burst3 bulk throughput `0.8746` (`0.8239-0.9138`). All raw attempts
  are preserved.
- v2 (`../shared-subscription-fastpath`, binaries
  `6f677d5f0824212f3b2c81ca5d86fc1bba550e0dca9aa8bb7ee8bf324df31bda` /
  `12ef0432b71cccdfbb3fae89a5a35c42dd7ac0fadf5eb636341afab9aea4ed7f`)
  added a fast path to avoid header reads on small broadcast endpoints, but its
  384-transfer targeted matrix still showed N64/p64/FEC isolated throughput
  `0.9641` (`0.9088-0.9874`) and N64/p1024/FEC0 shared throughput `0.9438`
  (`0.9151-0.9858`). All attempts are preserved.
- Final v3 uses static configuration-based activation at bind with no packet
  header. It keeps default broadcast endpoints on the original storage and
  execution path. Targeted v3 (384 transfers) established the N256 gains and
  restored small paths before the full qualification below.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  296/296 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 300/300 tests including 4 official C
  interop tests, and both optimized peers build (`logs/release-tests.log`).
- New focused regressions verify that a broadcast endpoint with
  `max_connections = threshold + 1` allocates shared subscriptions at bind,
  that `max_connections = threshold` retains the original path, and that every
  allocation failure point during high-fanout bind releases its resources.
- `layout.json` verifies `Owner=848` (27 members), `Peer=4960` (32 members) and
  `Encoder=176` (14 members); all 73 original member offsets are identical to
  the report-refresh baseline.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-shared-subscription-production` SHA256
    `adf1dd8bb02fc1f58b37b6ea37c341fffd48df553cf7496c2b0dc45ca5b8c4ee`
  - `zig-out/bin/netz-kcp-shared-subscription-scaling` SHA256
    `c5717b24bfc7f3dafd8e749bbee531482c3edced4077ed28104c87c72fd0afba`
- Baseline peers are the report-refresh binaries
  `91945757f10a0d38aebf23fd40d396f8d57fab35bd9060151d9c8dcbde791000` /
  `b09f2bcef47c73cb1c667d66a592f331ec13924ddd173f7d3cf1f49f3f7bc9ec`.

## Fixed qualification

All 1,360 primary transfers, 384 targeted v3 transfers and 512 sixteen-pair
followup transfers pass independent checks. Every stage receipt, checker and
resource calculation returned zero. The host remained under unrelated
compilation/test load (load average about 16-18); alternating paired order was
preserved and every crossing, unfavorable and partial record remains.

### Native scaling (candidate vs report-refresh baseline)

- Primary native metric outcomes across 32 rows: throughput 8 wins/3 losses/21
  crossing; p50 6/1/25; p99 5/1/26; CPU 10/2/20; RSS 7/0/25; wire 4/1/27.
- N256/FEC0 shared throughput is `1.3271` (`1.1765-1.4894`), p50 `1.3668`,
  p99 `1.5122` and CPU `1.3460`; the 16-pair followup confirms throughput
  `1.3582` (`1.1713-1.5305`), p50 `1.3382`, p99 `1.4287` and CPU `1.3764`.
  N256/FEC0 shared wire has a tiny retained cost `0.9993` (`0.9989-0.9996`,
  repeated in the followup at `0.9993`, `6.545` to `6.550` bytes/application
  byte).
- N256/FEC64 isolated throughput is `1.2332` (`1.1709-1.8664`), p50 `1.0914`,
  p99 `1.5998`, CPU `1.2520` and wire `1.1447` (`1.1093-1.1810`, 14.19 to
  12.40 bytes/application byte). Shared is `1.3368` (`1.2182-1.5903`), p50
  `1.2080`, p99 `1.5183`, CPU `1.3627` and wire `1.0583` (`1.0393-1.1339`).
- N256/FEC1024 isolated throughput is `1.2298` (`1.1650-1.2562`), p50 `1.2214`,
  p99 `1.2522` crossing, CPU `1.2298` and wire `1.1285` (`1.1151-1.1350`,
  5.958 to 5.256 bytes/application byte). Shared is `1.2161`
  (`1.1361-1.4990`), p50 `1.1854`, p99 `1.2894` and CPU `1.2441`; its wire
  interval crosses parity (`1.0003`, `0.9991-1.0031`).
- N256/FEC0 p1024 isolated throughput is `1.0941` (`1.0014-1.1527`) and shared
  is `1.1996` (`1.1122-1.4279`) with p50 `1.1236`, p99 `1.2830` crossing and
  CPU `1.2078`.
- Primary small-path losses were followed up at 16 pairs. N1/FEC0 isolated
  throughput `0.9652` (`0.9504-0.9945`) and CPU `0.9580` (`0.9305-0.9856`) do
  not repeat significantly: throughput `0.9786` (`0.7940-1.0052`), CPU `0.9870`
  (`0.9692-1.0084`), both retained medians below parity. N8/FEC64 shared
  throughput `0.9843` (`0.6759-0.9981`) and p99 `0.9096` (`0.7835-0.9544`) do
  not repeat: followup throughput `1.0086` (`0.8737-1.2126`) and p99 `1.0350`
  (`0.9091-1.4950`), but followup shared p50 is a retained loss `0.9774`
  (`0.9666-0.9963`, 0.0787 to 0.0804 ms).
- N64/FEC1024 isolated primary throughput loss `0.9812` (`0.9112-0.9899`) and
  targeted p50/p99/CPU costs remain unfavorable: followup throughput `0.9528`
  (`0.9074-1.0111` crossing), p50 `0.9907`, p99 `0.9820`, and a retained CPU
  loss `0.9790` (`0.9443-0.9885`, 0.257 to 0.275 s). N64/FEC0 shared primary
  p50 `0.9844` and CPU `0.9817` losses do not repeat (followup p50 `0.9996`,
  CPU `0.9981`, both crossing).

### Current pinned Go scaling

- All 384 transfers pass independent checks. Throughput wins 31/32 (0 losses,
  1 crossing: N1/1024/no-FEC isolated `1.4628`, `0.6568-2.5970`), p50 32/32,
  p99 26 wins/0 losses/6 crossing, CPU 32/32, RSS 32/32 and wire 6 wins/26
  losses/0 crossing.
- N256/FEC1024 shared throughput is now a proven win: `1.3932`
  (`1.2746-1.5960`, 32.77 versus Go 22.99 MiB/s), with p50 `1.5022`, p99
  `1.5515`, CPU `1.2673` and RSS `2.6349`. Isolated throughput is `1.3639`
  (`1.3379-1.4212`, 31.44 versus Go 22.99 MiB/s), with p50 `1.4041`, p99
  `1.4193`, CPU `1.2064` and RSS `1.5478`. The preceding checkpoint's shared
  throughput `0.9039`/CPU `0.8202` gap is closed.
- N256/FEC64 shared throughput is `1.8630` (`1.7437-2.2274`) and isolated
  `1.7615` (`1.5462-1.9392`); N256/FEC0 p1024 shared is `2.3825`
  (`1.9113-2.4614`) and isolated `1.8117` (`1.7024-1.9358`).
- Retained wire gap: all 26 wire losses are the known native overhead/partial-
  protection difference. Shared N256/FEC1024 remains `5.934` versus Go `3.512`
  bytes/application byte (`0.5919`, `0.5911-0.5929`); isolated is `5.251`
  versus `3.512` (`0.6689`).

### Echo, service, and bulk

- Six-link echo (192 transfers): p50 1 win/2 losses/9 crossing (win
  `rtt20/64` `1.0011`, `1.0002-1.0017`; losses `loopback/64` `0.9931` and
  `loopback/1024` `0.9658`), p99 0/1/11 (loss `rtt20_loss1/64` `0.9476`,
  `0.8588-0.9807`), elapsed 1/0/11, CPU/RSS/wire all crossing.
- Echo followup (96 transfers): `loopback/1024` p50 repeats its loss at
  `0.9864` (`0.9736-0.9951`, 20.74 to 21.04 us); `loopback/64` p50 crosses at
  `0.9883` (`0.9837-1.0000`); `rtt20_loss1/64` p99 crosses at `0.9876`
  (`0.9550-1.0266`). CPU, RSS, elapsed and wire cross parity in both followups.
- Stock-Go service (208 transfers): p50 6 wins/0 losses/1 crossing, p99 2/0/5,
  CPU 12/0/1, RSS 13/13, wire 2 wins/11 losses, throughput 1 win/1 loss/4
  crossing. Loopback bulk throughput is `1.8273` (`1.6408-1.9502`, 168.70
  versus Go 94.29 MiB/s); burst3 echo p99 is `5.6889` (`4.8314-7.7436`).
  RTT20 bulk retains the loss `0.9723` (`0.9592-0.9970`), confirmed by its
  16-pair followup `0.9646` (`0.9560-0.9879`, 1.063 versus Go 1.103 MiB/s),
  with CPU/RSS wins and wire `1.515` versus Go `1.43`. Burst3 bulk crosses
  parity at `1.0321` (`0.8919-1.0893`), so the v1 regression does not remain.
  RTT20 echo wire remains `17.71` versus Go `8.91`.
- Ordinary native bulk (64 transfers): primary `native_cc` throughput was
  `0.8312` (`0.8002-0.9842`) under the shared-host load; the 16-pair followup
  (128 transfers) has every interval crossing parity: `native_cc` `0.9797`
  (`0.9316-1.0199`), `native_fec_cc` `0.9846` (`0.8563-1.0981`),
  `native_fec_immediate` `0.9906` (`0.9583-1.0074`) and `native_immediate`
  `1.0065` (`0.9875-1.0113`). All followup CPU, GNU-time RSS and wire intervals
  also cross parity; the original primary loss and followup unfavorable medians
  are retained.

## Status

This is a verified wait-notification refinement with proven native N256/FEC
and N256/FEC0 throughput/latency/CPU gains, proven Go scaling wins including
shared N256/FEC1024, and 31/32 Go throughput plus 32/32 p50, CPU and RSS wins.
It is not industry leadership: Go wire remains 5.93 versus 3.51 bytes/application
byte on shared N256/FEC1024, pure RTT20 service bulk remains `0.9646`, RTT20
echo wire remains 17.71 versus 8.91, loopback echo p1024 p50 retains `0.9864`,
N8/shared/FEC followup p50 retains `0.9774`, N64/FEC1024 isolated CPU retains
`0.9790` and throughput median `0.9528`, and pacing/adaptation, official
ikcp/QUIC comparisons and all remaining security/lifecycle/resource/service
gates in `docs/kcp/ACCEPTANCE.md` remain open.

Post-pull verification: `git pull --rebase origin kcp-notification-policy` was
up to date; Debug 296/296, ReleaseFast 300/300 including official C interop,
public authenticated echo and both optimized peer builds passed again, and the
rebuilt production/scaling peers matched the frozen SHA256 values
`adf1dd8b...`/`c5717b24...`. See `postpull-build-receipts.json`,
`postpull-binary-audit.json`, `postpull-layout.json` and `logs/postpull-*.log`.
