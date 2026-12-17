# Direct single-task receive wait checkpoint (2026-12-17)

## Scope and mechanism

This checkpoint replaces the native three-arm `std.Io.Select` receive wait on
single-participant endpoints with one timed receive on the receive-owner task.
The task calls the public `std.Io.operateTimeout(.net_receive, ...)` directly,
so socket completion, timeout and cancellation suspend only that task. Endpoint
activity while waiting is delivered by one empty local datagram queued to the
same bound address; the receive path filters that marker before any stage slot
or protocol dispatch. Shared endpoints (`peers + pending > 1`), datagram pools,
source-routed sockets and non-Linux builds keep the original polling/select
path unchanged.

Ownership is unchanged: the receive mutex still owns the socket and stage,
packet bytes are copied into stage buffers before the caller returns, timeouts
and cancellation preserve completed packets, and no global registry or
concurrency threshold is added. `WaitState` is allocated per eligible endpoint
and its pointer lives in the existing receive `Stage`, so actual DWARF layouts
for `Owner=848`, `Peer=4960`, `Encoder=176`, `Node=64` and `Registry=48` and
all recorded member offsets remain byte-for-byte identical to the baseline.
Only the internal `Stage` grew by one optional pointer.

## Why this target

Instrumented baseline runs (fixed source, diagnostic only) showed the isolated
N256/FEC1024 tail was dominated by wait-task churn, not receive dispatch:
select-arm start delay averaged 1.73 ms (max 77.6 ms), receive-return to main
wake averaged 0.93 ms (max 84.4 ms), and cancel/join of the two losing select
arms averaged 3.39 ms (max 118.4 ms). Receive dispatch itself averaged only
4.4 us and never exceeded 0.24 ms. A minimal zio UDP ping-pong reproduced the
mechanism: direct timed receive measured p99 4.16/4.63 ms while one helper task
plus event wait measured 20.87/20.44 ms. Diagnostic scripts, patches, logs and
raw timestamp arrays remain in this directory (`run-*`, `diagnose.py`,
`diagnostic-native.zig`, `zio-udp-bench.zig`, `zio-batch-probe.zig`).

## Verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  281/281 tests and public authenticated FEC echo pass.
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 281 runtime tests plus 4 official
  C interop tests (285/285) and both optimized peers build.
- Focused regressions in `src/kcp/runtime/socket_wait_test.zig` cover batch
  draining, timeout retention, local wake filtering, and activity wake
  interruption without losing the next packet.
- `layout.json` matches the original baseline types exactly.
- Frozen candidate binaries:
  - `zig-out/bin/netz-kcp-direct-wait-production` SHA256
    `69860407a72f68eb369bbb8a9f7841345e7bf7e6da42d874d74c8c69faa37915`
  - `zig-out/bin/netz-kcp-direct-wait-scaling` SHA256
    `56dafafe73d3ad3128b77082bc3adef2972cb40374065595687f29ca5984228c`
  - Baseline peers remain `netz-kcp-transmission-due-{production,scaling}`
    (`653bfac5...` / `93d5989c...`). Intermediate v1 manifests are retained as
    `netz-kcp-direct-wait-v1-*`; the first diagnostic candidates and aborted
    concurrent follow-up attempts remain under `quick-native*` and
    `invalid-concurrent-followups/`.

## Fixed qualification

All 1,552 primary transfers and 1,120 follow-up/intermediate transfers pass
independent checks. `raw-audit.json` verifies all 2,000 completed trials
against 4,000 raw peer logs and every fixed binary hash. All 192 echo and 208
service rows, 64/128/64 bulk rows, 512 native scaling rows and 384 Go scaling
rows were run on fixed CPUs with paired alternating order.

### Native scaling (candidate vs preceding baseline)

- Isolated N256/FEC1024 p99 drops from 51.7 ms to 14.0 ms (primary) and
  52.21 ms to 15.00 ms in the sixteen-pair repeat; FEC64 p99 drops 42.5 to
  12.2 ms (repeat 42.46 to 9.60 ms). Isolated N256/FEC0 p99 drops 44.8 to
  6.46 ms with throughput 1.088 (1.024-1.230), CPU 1.096 and RSS 1.078.
- Isolated N64/FEC0/FEC1 throughput improves 1.17-1.37 with favorable CPU, RSS
  and wire intervals; the original N64/FEC1024 p99 loss (2.25 to 5.10 ms) did
  not repeat in the sixteen-pair repeat (2.56 to 2.20 ms, 16/16 throughput
  wins, 1.2408 [1.1788-1.3393]).
- Retained cost: isolated N256/FEC throughput/CPU/wire regress because fair
  scheduling keeps most round trips above the default 5 ms FEC group age,
  increasing partial-group parity. N256/FEC1024 is 0.825 (0.714-0.859) primary
  and 0.853 (0.814-0.889) in the repeat; N256/FEC64 is 0.886 (0.726-0.926)
  primary and 0.853 (0.787-0.903) repeat; wire is about 1.33x baseline
  (6.15 versus 4.61 bytes/application byte for FEC1024).
- Shared path rows stay on the original select path. The original primary
  N256/FEC0 shared loss (0.912) did not repeat in the sixteen-pair repeat
  (1.037 [0.995-1.055], 10/16 wins); all six shared follow-up throughput
  intervals cross parity.
- Native primary metric outcomes: throughput 7 wins/5 losses/20 crossing;
  p50 12/8/12; p99 4/2/26; CPU 12/4/16; RSS 20/3/9; wire 4/6/22. All losses
  and crossings remain in `native-resources.json` and `final-assessment.json`.

### Current pinned Go scaling

- Throughput wins 29/32 (3 crossing, 0 losses), p50 30/32, p99 28/32, CPU
  29/32 (1 loss, 2 crossing), RSS 32/32, wire 7 wins/25 losses.
- Isolated N256/FEC1024 now has p50 8.53 vs Go 10.44 ms and p99 16.45 vs Go
  17.02 ms, with throughput 1.145 (1.027-1.188, 7/8 wins); shared p99 15.38
  vs 17.02 ms and throughput 1.066 (0.945-1.133). Shared CPU still loses
  (2.023 vs 1.829 s, ratio 0.921 [0.854-0.984]) and FEC wire remains about
  1.7-1.75x Go (6.07-6.15 versus 3.51 bytes/application byte).
- Isolated N256/FEC64 p99 is 11.2 vs Go 12.7 ms; throughput 1.220
  (0.892-1.512, crossing). Wire is 14.7-15.1 versus Go 8.2.

### Echo, service, and bulk

- Six-link echo: loopback p50/p99/elapsed/CPU/RSS all improve (p50 1.10-1.14,
  p99 1.07-1.08). RTT20 conditions keep parity in most rows; tiny losses remain
  for `rtt20_burst3` p64 p99 0.988 (2.94 to 3.01 ms), `rtt20_reorder5` p64 p50
  0.993 (25.22 to 25.44 us), and two `sent_bytes` ratios of 0.998-1.000.
  CPU improves in 8 rows and RSS in 12/12 rows.
- Stock-Go service: loopback bulk 1.948 (8/8), echo 2.105/2.296, all CPU/RSS
  wins. Retained pure `rtt20` bulk loss is 0.979 (0.965-0.997), while
  `rtt20_reorder5` bulk wins 1.038 (1.005-1.178); burst3/loss1/rate10 bulk
  intervals cross parity. Echo p50 wins 6/7 rows, p99 has 2 wins/5 crossings;
  service wire remains unfavorable in 11/13 rows (e.g. RTT20 echo 17.9-22.4
  versus 8.9-9.4 bytes/application byte).
- Ordinary bulk 64 transfers: all four paired throughput intervals cross
  parity; one CPU win. Pre-repair 16-pair bulk retains a small
  `native_immediate` throughput loss 0.989 (0.898-0.999); long-bulk retains a
  small `native_fec_immediate` throughput loss 0.985 (0.950-0.999); all other
  intervals cross parity.

## Status

This is a verified internal scheduling improvement and removes the dominant
isolated tail gap; it is not industry leadership or a strict all-resource
improvement. The original strongest-KCP objective remains active. Next work
should address default FEC partial-group wire/CPU amplification, shared FEC CPU
and wire gaps, pure RTT20 service bulk, pacing/adaptation, official ikcp/QUIC
performance and every remaining security/lifecycle/resource/service gate in
`docs/kcp/ACCEPTANCE.md`.

Post-pull verification: `git pull --rebase origin kcp-notification-policy` was
up to date; Debug 281/281, ReleaseFast 285/285 including official C interop,
public echo and both optimized peer builds passed again, and the rebuilt
production/scaling peers matched the frozen SHA256 values
`69860407...`/`56dafafe...`. See `postpull-build-receipts.json`,
`postpull-binary-audit.json` and `logs/postpull-*.log`.
