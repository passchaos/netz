# Adaptive proportional partial-group FEC parity

## Scope and mechanism

This checkpoint starts at `1a0adc3922d65e59a3f5a6049ab1bafc3170558c` on
`kcp-notification-policy`. It reduces the default partial-group parity
amplification without changing the FEC packet format, negotiated profile,
authentication, receiver retention limits or raw FEC encoder defaults.

The encoder already emits systematic data immediately and seals a partial group
after `max_group_age_ms`. Previously every enabled partial group emitted all
configured parity shards (three for the benchmark 10+3 profile), even when the
group contained one data shard. The new runtime opt-in (`Config.adaptive_partial`)
adds a bounded `PartialState` to the existing policy frame tail:

- 32 authenticated cumulative ARQ progress advances within 1000 ms qualify a
  transmit direction, independent of scheduling RTT variance;
- a fresh, matched authenticated receiver report with `remote_gap == 0`
  confirms that the actual outbound direction has not lost or reordered
  authenticated packets;
- a qualified partial group scales parity to
  `ceil(real_data_shards * parity_shards / data_shards)`, minimum one shard:
  for the default 10+3 profile, 1-3 data shards emit one parity, 4-6 emit two,
  and 7-10 emit all three;
- full groups, acknowledged-delivery groups (one retention-releasing parity),
  raw/control/unknown records, `min_parity_data_shards` and gap-policy skips
  retain their prior behavior;
- retransmissions, receiver gap reports, recovery resets, output failures and
  policy changes clear partial qualification so lossy/bursty links retain full
  configured redundancy.

Because every adaptive partial group still emits at least one standard parity
packet carrying `real_data`, the receiver compacts delivered groups exactly as
before; the rejected V1 receiver-retention failure is not reintroduced. No new
wire message, packet kind, field, allocation or Peer/Owner/Encoder layout
change is added. `PartialState` is stored in the existing byte-aligned frame
tail, which grows by eight allocated bytes per FEC encoder.

## Why this target

Default 10+3 FEC on RTT20 echo sent 17.9-22.4 UDP bytes per application byte
versus pinned Go's 8.9-9.4, dominated by three parity shards per singleton
partial group. After the receive-wait checkpoint, isolated N256/FEC throughput
and CPU also retained roughly 15% costs because fair scheduling pushed round
trips beyond the 5 ms group age and increased partial-group parity. The
adaptive ratio targets both amplification sources while preserving full parity
on unstable, lossy, bursty and reordered links.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  292/292 tests and the public authenticated FEC echo pass.
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 292 KCP tests plus 4 official C
  interop tests (296/296) and both optimized peers build.
- Focused regressions cover partial qualification freshness/wrap/reset,
  proportional limits for every 10+3 partial count, full parity on unqualified,
  short-clean, lossy, stale and raw encoders, acknowledged single parity,
  receiver compaction, zero-gap runtime activation, gap reset and retransmission
  reset.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
  original member offsets match the baseline.
- Frozen candidate binaries:
  - `zig-out/bin/netz-kcp-adaptive-parity-production` SHA256
    `f21ab94db8e1db0b85d7cc5fb9a5bdb21a40ab8058553360b8c53e893a6cf50b`
  - `zig-out/bin/netz-kcp-adaptive-parity-scaling` SHA256
    `f270bb60481f7d53d76dab6655d4a9f896f3d110b9c32a182c6ea33747798eea`
  - Baseline peers remain `netz-kcp-direct-wait-{production,scaling}`
    (`69860407...` / `56dafafe...`).

## Fixed qualification

All 1,360 primary transfers and 800 sixteen-pair followup transfers
independently pass; every stage receipt, checker and resource calculation
returned zero. The host was under substantial unrelated compilation load
(`load_before` around 16-18 in results files) from another workspace;
alternating paired order was preserved and every unfavorable or crossing row
remains recorded. Absolute capacity claims are limited by that shared-host
load.

### Native scaling (candidate vs receive-wait baseline)

- N256/FEC64 throughput improves 1.1090 (1.0449-1.1563, 8/8) shared and 1.0798
  (1.0152-1.1022, 6/8) isolated; CPU improves 1.1030/1.0733 and wire improves
  1.1362/1.1100. A sixteen-pair followup repeats the shared gain at 1.1491
  (1.0347-1.1948, 13/16); isolated is 1.0457 (0.9551-1.1606).
- N8/FEC1024 shared throughput improves 1.0113 (1.0028-1.0399, 7/8). N64/FEC1024
  wire improves 1.0759 (1.0653-1.0992) isolated and 1.0495 (1.0308-1.0891)
  shared. N256/FEC1024 isolated p99 improves 13.92 to 13.48 ms (paired ratio
  1.0514 [1.0080-1.0930]); throughput and CPU intervals cross parity with
  favorable medians.
- Primary native metric outcomes across 32 rows: throughput 3 wins/4 losses/25
  crossing; p50 3/1/28; p99 2/0/30; CPU 2/1/29; RSS 0/4/28; wire 6/1/25. The
  recorded losses include tiny RSS differences (0.9945-0.9989), N8/FEC1024
  isolated throughput 0.9945 (0.9646-0.9966), and the noisy tiny N1/FEC64 shared
  row 0.8412 (0.6562-0.9925).
- Sixteen-pair followups for the small/N8 and N256 FEC losses all cross parity
  or improve: N1/FEC64 shared 1.0628 (0.8142-2.0493), N8/FEC1024 isolated
  0.9847 (0.8726-1.2268), N256/FEC1024 shared 1.0171 (0.9893-1.0457) and
  isolated 1.0041 (0.9935-1.0246). FEC-off losses (unchanged code path) also
  all cross parity in sixteen-pair followups, confirming shared-host noise.
  The N256/FEC followup proves wire gains on all four rows (1.0171-1.1216) and
  shared/FEC64 p50 1.2279 (1.1467-1.2527), throughput 1.1491 (1.0347-1.1948)
  and CPU 1.1348 (1.0408-1.1864). Remaining tiny followup costs are N1/FEC64
  isolated p99 0.9249 (0.4318-0.9872, 0.0336 to 0.0989 ms), N1/FEC1024
  isolated p50 0.9813 (0.9259-0.9990, 0.0278 to 0.0291 ms) and 6-30 KiB RSS
  differences in three small rows.

### Current pinned Go scaling

- All 384 transfers pass independent checks. Throughput wins 30/32 (1 loss,
  1 crossing), p50 30 wins/0 losses/2 crossing, p99 23 wins/0 losses/9
  crossing, CPU 30 wins/2 losses/0 crossing, RSS 32/32 and wire 6 wins/25
  losses/1 crossing.
- Retained reference gaps: shared N256/FEC1024 throughput 0.9253
  (0.8996-0.9446), CPU 0.8203 shared and 0.8837 isolated, and wire remains
  about 5.94 versus Go 3.51 bytes/application byte. The native before/after
  comparison for that row is throughput 1.0108 (0.9760-1.0768) crossing, CPU
  1.0066 (0.9732-1.0797) crossing, wire 1.0089 (1.0020-1.0277) improved, so
  the Go absolute comparison is also affected by host-load/reference variance
  and remains an explicit gap.

### Echo, service, and bulk

- Six-link echo (192 transfers): p50 has 2 wins/0 losses/10 crossing
  (loopback/FEC1024 1.0224 [1.0021-1.0379], reorder5/FEC64 1.0057
  [1.0036-1.0162]); p99 has 1 win/0 losses/11 crossing (reorder5/FEC64 1.0396
  [1.0004-1.1052]). CPU wins rtt20/FEC1024 at 1.0961 (1.0132-1.1552) and loses
  rate10/FEC64 at 0.9640 (0.7774-0.9873). RSS has three tiny losses
  (0.9981-0.9987). Wire has 4 wins/4 losses/4 crossing; burst3/reorder5 have
  tiny 0.2-0.3% query-report costs, while rtt20/FEC64 and FEC1024 improve 1.0071
  and 1.0121.
- Echo followup (96 transfers): the rate10/FEC64 CPU loss does not repeat
  (1.0734 [0.9254-1.2285]) and its wire improves 1.0133 (1.0022-1.0176);
  burst3 p99 1.0096 (0.9900-1.0173) and reorder5 p99 1.0155 (0.9912-1.0625)
  cross parity. Tiny wire costs remain on burst3 0.9987 (0.9973-0.9996) and
  reorder5 0.9973 (0.9963-0.9995), consistent with the optional query/report
  control records on those paths.
- Stock-Go service (208 transfers): p50 has 5 wins/0 losses/2 crossing, p99
  3/0/4, CPU 10/0/3, RSS 13/13 wins, wire 2 wins/11 losses. Loopback bulk
  throughput is 1.9909 (1.9035-2.0219, 8/8) and loopback echo p50 is 2.0744/
  2.2807; pure RTT20 bulk retains the known loss at 0.9566 (0.9431-0.9735).
  Burst3 echo p99 remains 29.78 versus Go 155.41 ms. A sixteen-pair RTT20 bulk
  followup confirms the gap at 0.9704 (0.9606-0.9858, 3/16), 1.065 versus Go
  1.091 MiB/s, while netz keeps CPU 0.0134 versus 0.0206 s and RSS wins; wire
  remains 1.521 versus Go 1.43 bytes/application byte.
- Ordinary native bulk (64 transfers): all four throughput, GNU time RSS and
  wire intervals cross parity; one tiny CPU loss is 0.9993 (0.9818-0.9996) on
  `native_cc`. A sixteen-pair bulk followup proves a `native_fec_cc` throughput
  gain of 1.0294 (1.0027-1.1579, 12/16); all other followup intervals cross
  parity.

## Status

This is a verified internal default-policy improvement with measured native
FEC64/FEC1024 gains, lower wire/CPU on qualified partial groups and preserved
full parity on lossy/bursty paths. It does not close the strongest-KCP
objective: default RTT20 echo wire remains about 17.8 versus Go 8.9-9.4,
shared FEC CPU/wire, pure RTT20 service bulk, pacing/adaptation and all
remaining functionality/security/lifecycle/resource/reference gates in
`docs/kcp/ACCEPTANCE.md` remain open.

Post-pull verification: `git pull --rebase origin kcp-notification-policy` was
up to date; Debug 292/292, ReleaseFast 296/296 including official C interop,
public authenticated echo and both optimized peer builds passed again, and the
rebuilt production/scaling peers matched the frozen SHA256 values
`f21ab94d...`/`f270bb60...`. See `postpull-build-receipts.json`,
`postpull-binary-audit.json`, `postpull-layout.json` and `logs/postpull-*.log`.
