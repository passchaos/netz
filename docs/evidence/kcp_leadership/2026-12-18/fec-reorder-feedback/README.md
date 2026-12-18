# Reorder-aware FEC loss reports and single-gap tolerance

## Scope and mechanism

This checkpoint starts at `17b44e886d40de845aa939b1405260f544d76689` on
`kcp-notification-policy`. It changes only the runtime FEC receiver-feedback
policy and link-stability qualification; packet framing, AEAD, KCP/FEC wire
formats, FEC profiles, `Owner=848`, `Peer=4960`, `Encoder=176` and all 73
original hot-state offsets remain unchanged. The bounded receiver bitmap and
history floor live in the existing `policy.State` frame tail.

- Receiver feedback now keeps a bounded 256-record receive bitmap instead of
  only a running maximum gap. Reordered arrivals fill their holes, and a query
  reports the largest contiguous missing run in tracked history. A run that
  starts inside the recent 8-record guard tolerates one potentially in-flight
  record; a burst run still reports its remaining missing records. Reported
  older history is discarded while recent holes stay tracked so a reordered
  record can still fill them and an actual loss is reported after aging.
- A single-gap report (`gap == 1`) no longer resets partial qualification or
  deferred batching; only a multi-gap report (`gap >= 2`) resets partial
  state, clears deferral and calls `noteRecovery`. Adaptive proportional
  partial parity still emits at least one parity shard per enabled group and
  keeps the at-most-one-unacknowledged guard.
- Stability qualification accepts higher scheduling variance when
  `smoothed_rtt + 2*variance + max_group_age_ms <= max_retained_age_ms`, so
  reorder jitter does not repeatedly clear clean-link history while every
  deferral/spacing deadline remains bounded by receiver retention.
- Feedback wire records are unchanged (`NZFEC` query/report with the same gap
  byte), so old and new peers interoperate; actual mixed old/new transfers
  pass both role assignments on loopback and lossy RTT20.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  315/315 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 315 KCP tests plus 4 official C
  interop tests (319/319) and both optimized peers build
  (`logs/release-tests.log`).
- New regressions cover reordered holes filling, guard tolerance, burst
  reporting across the guard, history retention across queries, single-gap
  partial scaling, single-gap deferral preservation, multi-gap/retransmission
  resets and retention-safe stability.
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and every
  member offset match the compact-header baseline.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-reorder-feedback-production` SHA256
    `88297a40b9a1373f4e9e3f8c47d114a0f4ad49aa3f3a56257401a3f4216757ff`
  - `zig-out/bin/netz-kcp-reorder-feedback-scaling` SHA256
    `14ffdbf9029c401345e2a9924a26260c8d12f3b1b1039245dcacf2da5b7abbac`
- Baseline peers are the compact-header binaries
  `6636d23b9a0073b1777743eb7f26130e40cc444cefe91491b8d04583c3d8a4c3` /
  `0c25f68423b22e7db07806da2c47f5b4d7f18a07b67221bb4f098f8791ab4d05`.
- Development attempts, including rejected intermediate bitmap/guard variants
  and the reverted post-primary single-gap-deferral variant, are recorded in
  `attempts.md` with build hashes and observed outcomes.

## Fixed qualification

All 1,424 primary and 608 followup transfers pass independent checks; every
stage receipt, checker and resource calculation returned zero
(`primary-receipts.json`, `followup-receipts.json`). The host remained under
shared load; alternating paired order was preserved and every crossing,
unfavorable and partial record remains.

### Echo and impaired links

- Echo primary (192 transfers / 12 rows): sent bytes **8 wins/0 losses/4
  crossing** (loopback equal `1.0000`; RTT20 `1.0416`/`1.0593`; burst3
  `1.0419`/`1.2534` crossing; loss1 `1.3349`/`1.5713`; rate10
  `1.0457`/`1.0679`; reorder5 `1.8359`/`2.0942`). p50 0 wins/1 loss/11
  crossing (loss RTT20-loss1 p1024 `0.9997`), p99 0/1/11 (loss RTT20-loss1
  p64 `0.8436` `[0.7305-0.9974]`), elapsed 0/0/12, CPU 2/0/10, RSS 0/1/11
  (loss reorder5 p1024 `0.9979`).
- Echo sixteen-pair followup on burst3/loss1/reorder5 (192 transfers / 6 rows):
  sent bytes **4 wins/0 losses/2 crossing** (loss1 `1.278`/`1.482`; reorder5
  `1.797`/`2.092`; burst3 `1.044`/`1.087` crossing); p50 all 6 crossing; p99
  all 6 crossing (primary RTT20-loss1 p64 loss did not persist as significant:
  `0.839` `[0.680-1.052]`; burst3 `0.867`/`0.852`; reorder5 `1.011`/`1.015`);
  elapsed 0 wins/1 loss/5 crossing (loss1 p64 `0.985` `[0.975-0.998]`); CPU
  3 wins/0 losses/3 crossing; RSS 1/0/5.
- Retained echo costs: RTT20-loss1 p64 p99 remains unfavorable in medians
  (primary `45.4` vs `34.2` ms, followup `45.3` vs `33.4` ms, interval
  crossing) because proportional partial parity recovers isolated loss with
  fewer immediate shards than full parity; RTT20-loss1 p64 elapsed remains
  about 1.5% slower in the followup.

### Native scaling

- Primary 512 transfers / 32 rows: throughput 2 wins/0 losses/30 crossing;
  p50 0/3/29 (losses N8/FEC isolated p64 `0.9629`, N8/FEC shared p1024
  `0.9476`, N64/FEC0 isolated p1024 `0.9624`); p99 3/0/29; CPU 2/2/28 (losses
  N8/FEC isolated p64 `0.9674`, N64/FEC0 isolated p1024 `0.9787`); RSS 1/5/26
  (small losses `0.9826-0.9984`); wire 0/1/31 (loss N8/FEC isolated p64
  `0.9994`, within 0.06%).
- Sixteen-pair N8/FEC followup (128 transfers / 4 rows): N8 p64 isolated p50
  retains a small cost `0.984` `[0.979-0.996]`; N8 p64 shared throughput
  `0.976` `[0.901-1.001]` and isolated throughput `0.993` `[0.980-1.004]`
  cross; all other N8 rows cross or win; wire `1.000`.
- Sixteen-pair N256/FEC1024 isolated followup (32 transfers): primary RSS loss
  `0.9826` does not repeat (`0.999` `[0.985-1.013]`); throughput `0.989`
  crossing, p99 `1.052` crossing, wire `1.003` `[1.001-1.008]` win.

### Current pinned Go scaling

- All 384 primary transfers / 32 rows pass independent checks. Throughput
  30 wins/0 losses/2 crossing; p50 32/32; p99 13 wins/0 losses/19 crossing;
  CPU 32/32; RSS 32/32; wire **16 wins/16 losses** (all FEC-on rows win
  `1.078-1.210`; unchanged FEC-off losses p64 `0.917-0.920`, p1024
  `0.9865-0.987`).

### Stock-Go production service

- Primary 208 transfers / 13 rows: CPU 13/13 wins; RSS 13/13 wins; p50 3
  wins/0 losses/4 crossing; p99 2/0/5; throughput 1 win/2 losses/3 crossing
  (losses RTT20 bulk `0.9694`, burst3 bulk `0.9497`); wire 6 wins/3 losses/4
  crossing.
- Echo wire versus Go: loopback `1.124`/`1.214` wins; RTT20 `8.260` vs Go
  `8.905` (`1.078` win); rate10 `1.077` win; loss1 `8.538` vs Go `8.953`
  (`1.049` `[0.997-1.070]` crossing, previously `0.808` loss); reorder5
  `9.058` vs Go `8.960` (`1.006` `[0.759-1.029]` crossing, previously
  `0.5542` loss); burst3 `13.907` vs Go `9.387` (`0.672` loss, improved from
  `0.6376`). Echo p99 burst3 wins `2.741` (`61.1` vs `157.9` ms), loss1
  `1.134` crossing, reorder5 `0.957` crossing.
- Bulk wire versus Go: loopback `1.005` win, RTT20 `1.001` win, loss1 `0.993`
  crossing, rate10 `0.988` crossing, burst3 `0.967` loss, reorder5 `0.946`
  loss. Followup RTT20 bulk wire `1.001`.
- Sixteen-pair impaired bulk followup (128 transfers / 4 rows): reorder5
  throughput wins `1.096` `[1.055-1.160]`; RTT20 bulk `0.962`
  `[0.952-0.996]` and burst3 bulk `0.834` `[0.747-0.883]` remain below Go;
  loss1 `0.946` `[0.926-1.023]` crosses; CPU/RSS win all rows; wire RTT20
  `1.001`, loss1 `0.989` loss, burst3 `0.961` loss, reorder5 `0.960` loss.
- Direct fixed-native baseline/candidate impaired bulk followup (128 transfers
  / 4 conditions) crosses throughput on every condition: RTT20 `1.0004`,
  loss1 `0.9992`, burst3 `0.9278` (`[0.852-1.016]`, retained unfavorable
  median), reorder5 `1.0276`. The Go bulk gaps are therefore not attributed to
  this change, matching the compact-header conclusion.

### Native bulk and mixed compatibility

- Direct loopback 4 MiB bulk primary (64 transfers / 4 rows): throughput, CPU,
  GNU-time RSS and wire all cross parity.
- Actual mixed old/new peers (64 transfers) pass both role assignments and
  payloads on loopback and lossy RTT20 using the compact-header binary as the
  old peer and this candidate as the new peer, with raw receipts and manifests
  verified.

## Status

This is a verified FEC feedback and reorder/loss-reporting checkpoint. It
flips RTT20 echo wire for loss1 and reorder5 from clear Go losses to
win/crossing parity (`8.538` vs `8.953` and `9.058` vs `8.960`), keeps RTT20
echo wire below Go (`8.260` vs `8.905`), preserves burst3 p99 versus Go while
cutting burst3 echo wire overhead, and keeps all echo sent-byte rows favorable.
It does not complete the strongest-KCP objective: burst3 echo/bulk wire versus
Go remains higher, RTT20/burst3 bulk throughput versus Go remains below Go in
followup, RTT20-loss1 p64 p99 medians remain unfavorable (crossing), the small
N8/FEC p50 cost persists, FEC-off Go wire losses remain, and pacing/adaptation,
official ikcp/QUIC production comparisons and all remaining security/lifecycle/
resource/service gates in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) remain
open.
