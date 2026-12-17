# Report-refresh and limited FEC parity coding

## Scope and mechanism

This checkpoint starts at `bd3d6cc359666866684246dc53603e958c677ae9` on
`kcp-notification-policy`. It refines the clean-link partial-parity policy from
the preceding checkpoint without changing FEC framing, negotiated profiles,
authentication, wire messages, allocation counts or hot-state layouts.

- Retransmission now invalidates the prior receiver report (`reported=false`,
  `pending=false`, `attempts=0`) instead of erasing the accumulated clean
  progress. Until a fresh matched zero-gap report arrives, adaptive partial
  parity remains disabled and full configured redundancy is used. A fresh
  zero-gap report can resume adaptive parity without waiting for another 32
  progress advances; a gap report still resets partial qualification and
  recovery.
- Adaptive partial parity uses `partialReady`: a fresh zero-gap report remains
  valid for up to 1000 ms and any non-negative progress since its prefix,
  rather than requiring progress below 32. Spacing continues to use the original
  `ready` window (`progress < 32`). This removes repeated query/report traffic
  during long clean transfers while retransmission invalidation still forces
  fresh evidence after loss.
- `Codec.encodePrefixLimited` encodes only the leading parity rows selected by
  the current policy (`parity_limit`), while `encodePrefix` keeps the original
  full-row behavior. Adaptive partial groups that emit one parity row no longer
  compute unused parity rows; full and raw FEC groups are byte-identical.

## Why this target

Targeted native N256/FEC work showed retransmission/timeout resets and repeated
32-advance feedback refreshes limiting adaptive parity duty cycles. The
previous checkpoint's full Go scaling comparison still had shared
N256/FEC1024 throughput 0.9253 and CPU 0.8203, while isolated throughput was
0.9745. This refinement aims to reduce avoidable FEC coding and feedback
control work while preserving full parity whenever loss is observed or a
fresh report is unavailable.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  294/294 tests and the public authenticated FEC echo pass.
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 294 KCP tests plus 4 official C
  interop tests (298/298) and both optimized peers build.
- New focused regressions cover retransmission invalidation followed by fresh
  zero-gap report resumption, partial report freshness beyond the 32-progress
  spacing window with age/gap bounds, and limited prefix encoding matching full
  parity rows while rejecting bounds.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
  original member offsets match the preceding baseline.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-report-refresh-production` SHA256
    `91945757f10a0d38aebf23fd40d396f8d57fab35bd9060151d9c8dcbde791000`
  - `zig-out/bin/netz-kcp-report-refresh-scaling` SHA256
    `b09f2bcef47c73cb1c667d66a592f331ec13924ddd173f7d3cf1f49f3f7bc9ec`
  - Intermediate v1 (retransmission invalidation + limited coding, before
    partial report freshness) is preserved as
    `netz-kcp-report-refresh-v1-{production,scaling}` with hashes
    `a0875221260070020d8bc695d849a98aafce6ce3178f429dc736bb66c3a5b567` /
    `8f7b04923baf38108f057d6720eebff0a558b1935dbc26d5d6ce12658de0f5aa`.
  - Baseline peers are the preceding adaptive-parity binaries
    `f21ab94db8e1...` / `f270bb60481f...`.

## Fixed qualification

All 1,360 primary transfers and 544 sixteen-pair followup transfers pass
independent checks, along with 64 targeted v1 and 64 targeted v2 intermediate
transfers and a 32-transfer burst3 echo repeat. Every stage receipt, checker
and resource calculation returned zero. The host remained under unrelated
compilation/test load (load average about 15-18); alternating paired order was
preserved and every crossing, unfavorable and partial record remains. The
targeted v1 (before partial report freshness) comparison retained a p1024
isolated RSS cost; the final v2 targeted comparison showed p64 shared
throughput 1.0340 (1.0091-1.2780), p1024 isolated throughput 1.0311
(1.0047-1.2481) and lower CPU medians on three rows, with the earlier RSS loss
preserved separately.

### Native scaling (candidate vs adaptive-parity baseline)

- Primary native metric outcomes across 32 rows: throughput 2 wins/1 loss/29
  crossing; p50 4/0/28; p99 2/0/30; CPU 2/0/30; RSS 3/1/28; wire 2/0/30.
- Proven main gains include N64/FEC1024 shared throughput 1.0497
  (1.0186-1.0792, 8/8), p50 1.0240 (1.0144-1.0489), p99 1.1234
  (1.0336-1.5445), CPU 1.0310 (1.0140-1.0635) and wire 1.0202
  (1.0119-1.0362); N64/FEC64 isolated wire 1.0080 (1.0028-1.0109); and
  `n256/p64/fec0/isolated` p99 1.0648 (1.0055-1.1372). The N64/FEC1024 shared
  throughput gain does not repeat in the sixteen-pair followup, 0.9982
  (0.9740-1.0526).
- Recorded primary costs: N1/FEC-off isolated throughput 0.8248
  (0.6188-0.9886) does not repeat in the 16-pair followup 0.9979
  (0.9360-1.0307); N64/FEC1024 shared RSS 0.9947 (0.9926-0.9990, 15112 to
  15232 KiB) is retained. All other primary intervals cross parity.
- N256/FEC sixteen-pair followups show favorable CPU medians in all four rows
  (p64 isolated 1.429 to 1.334 s, shared 1.666 to 1.501 s; p1024 isolated 2.076
  to 1.966 s, shared 2.143 to 2.077 s) with throughput intervals crossing:
  p64 isolated 1.0706 (0.9842-1.1630), p64 shared 1.0005 (0.8189-1.3140),
  p1024 isolated 1.0905 (0.9256-1.1507), p1024 shared 0.9910
  (0.9542-1.1173). Followup resource wins include p1024 isolated p50 1.1264
  (1.0100-1.2064) and p64 isolated wire 1.0175 (1.0002-1.0441); no followup
  resource interval is unfavorable.

### Current pinned Go scaling

- All 384 transfers pass independent checks. Throughput wins 30/32 (1 loss,
  1 crossing), p50 32/32, p99 25 wins/0 losses/7 crossing, CPU 29 wins/1
  loss/2 crossing, RSS 32/32 and wire 6 wins/25 losses/1 crossing.
- N256/FEC1024 isolated throughput is now a proven win: 1.0947
  (1.0821-1.1602), 30.629 versus Go 27.863 MiB/s, with p50 1.3185
  (1.2925-1.3630) and RSS 1.55; the preceding checkpoint had an uncertain
  0.9745 interval for this row.
- Shared N256/FEC1024 retains the explicit gap: throughput 0.9039
  (0.8933-0.9559), CPU 0.8202 (0.8038-0.8753), wire 0.5910 (0.5909-0.5917),
  while p50 1.0250 (1.0065-1.0760) and RSS 2.6558 are favorable. All 25 wire
  losses are the known native overhead/partial-protection difference.

### Echo, service, and bulk

- Six-link echo (192 transfers): p50 all 12 intervals cross parity; p99 has one
  unfavorable interval, `rtt20_burst3/64` 0.9367 (0.7900-0.9720); CPU has two
  unfavorable intervals, `rtt20/1024` 0.9059 (0.8173-0.9771) and
  `loopback/1024` 0.9957 (0.9792-0.9988); all wire intervals cross parity.
- Echo followup (192 transfers): `rtt20/1024` CPU 0.9987 (0.9750-1.0524) and
  `loopback/1024` CPU 0.9961 (0.9862-1.0078) cross parity; loopback/1024 p50
  is 0.9869 (0.9819-1.0013) with unfavorable median. The `rtt20_burst3/64`
  p99 loss repeats at 0.9833 (0.9588-0.9949); a separate sixteen-pair repeat
  crosses parity at 1.0004 (0.9627-1.0226), and both are retained.
- Stock-Go service (208 transfers): p50 5 wins/0 losses/2 crossing, p99
  3/0/4, CPU 8/0/5, RSS 13/13, wire 2/11. Loopback bulk throughput is 1.9507
  (1.6804-2.0383, 8/8); pure RTT20 bulk retains the loss 0.9643
  (0.9434-0.9968), confirmed by sixteen-pair followup 0.9719
  (0.9551-0.9848), with netz CPU/RSS wins and wire 1.513 versus Go 1.43.
  Burst3 echo p99 remains 30.18 versus Go 158.87 ms.
- Ordinary native bulk (64 transfers): every throughput, CPU, GNU-time RSS and
  wire interval crosses parity. The sixteen-pair followup (128 transfers) also
  has every interval crossing: native_cc 1.0030, native_fec_cc 1.0085,
  native_fec_immediate 0.9992 and native_immediate 0.9859.

## Status

This is a verified FEC control/CPU refinement with proven Go isolated
N256/FEC1024 throughput and p50 gains, 32/32 Go p50 wins, improved native CPU
medians on N256/FEC followups and no significant bulk regression. It is not
industry leadership: shared N256/FEC CPU/throughput and wire, pure RTT20 service
bulk, default RTT20 echo wire (17.76 versus Go 8.91), pacing/adaptation and all
remaining security/lifecycle/resource/service/reference gates in
`docs/kcp/ACCEPTANCE.md` remain open.

Post-pull verification: `git pull --rebase origin kcp-notification-policy` was
up to date; Debug 294/294, ReleaseFast 298/298 including official C interop,
public authenticated echo and both optimized peer builds passed again, and the
rebuilt production/scaling peers matched the frozen SHA256 values
`91945757...`/`b09f2bce...`. See `postpull-build-receipts.json`,
`postpull-binary-audit.json`, `postpull-layout.json` and `logs/postpull-*.log`.
