# Burst-safe deferred full-parity FEC groups

## Scope and mechanism

This checkpoint starts at `d1513a2e1c395c207575ad763bdee8fb20e43a6d` on
`kcp-notification-policy`. It changes only one runtime deferral gate; packet
framing, AEAD, KCP/FEC wire formats, FEC profiles, `Owner=848`, `Peer=4960`,
`Encoder=176` and all 73 original hot-state offsets remain unchanged.

- Deferred partial-group batching no longer requires `remote_gap < 2`.
  Multi-gap links can batch groups up to the existing ACK/retention-safe
  deadline instead of emitting full configured parity immediately for every
  singleton group. Adaptive partial qualification remains gated by
  `partialEligible` / `cleanDeferredPartial` (`remote_gap < 2`), so multi-gap
  deferred groups still close with the full configured parity count and keep
  burst recovery. Single-gap and clean-link behavior is unchanged.
- The existing retention-safe stability and deadline calculations bound every
  deferred group; retransmissions and multi-gap recovery still reset link and
  partial qualification, and the at-most-one-unacknowledged guard remains.
- Feedback wire records and old/new interoperability are unchanged. The new
  regression `multi-gap links batch deferred groups with full configured
  parity` verifies deferral then full-parity closure on a `remote_gap == 2`
  fixture.

## Correctness and verification

- `zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all`:
  316/316 tests and the public authenticated FEC echo pass
  (`logs/debug-tests.log`).
- `zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer
  -Doptimize=ReleaseFast -j3 --summary all`: 316 KCP tests plus 4 official C
  interop tests (320/320) and both optimized peers build
  (`logs/release-tests.log`).
- `layout.json` verifies `Owner=848`, `Peer=4960`, `Encoder=176` and every
  member offset match the reorder-feedback baseline.
- Frozen final candidate binaries:
  - `zig-out/bin/netz-kcp-burst-deferral-production` SHA256
    `77ebecc38b670027a40fa63411129924c0af669b02dbce1c949322d12655d50d`
  - `zig-out/bin/netz-kcp-burst-deferral-scaling` SHA256
    `4024dc79408856495e2592d89069efbcee99fd4dd82f02c569980f16bddf2118`
- Baseline peers are the reorder-feedback binaries
  `88297a40b9a1373f4e9e3f8c47d114a0f4ad49aa3f3a56257401a3f4216757ff` /
  `14ffdbf9029c401345e2a9924a26260c8d12f3b1b1039245dcacf2da5b7abbac`.
- An exploratory build `a7cb1b7728573dd17475d29908e241c696c5f944d65959d2ea847aaf2edbcecc`
  was used for the first paired burst3 checks before the frozen manifest build
  (the only later source difference was the added regression test and comment).

## Fixed qualification

All 2,224 primary and followup transfers pass independent checks; every stage
receipt, checker and resource calculation returned zero
(`primary-receipts.json`, `followup-receipts.json`,
`followup2-receipts.json`). Alternating paired order was preserved and every
crossing, unfavorable and partial record remains.

### Echo and impaired links

- Echo primary (192 transfers / 12 rows): sent bytes **2 wins/0 losses/10
  crossing**, both burst3 rows winning strongly: p64 `1.406`
  `[1.223-1.466]` (candidate `37,800` vs baseline `53,640` sent bytes), p1024
  `1.521` `[1.295-1.679]` (`224,000` vs `369,500`). Burst3 p99 crosses parity
  (`0.945` `[0.893-1.045]` p64; `1.024` `[0.937-1.424]` p1024), and burst3
  p1024 CPU wins `1.072`. Other links have sent bytes ~`1.000` crossing; p99
  has one sub-millisecond loopback p64 loss `0.647` `[0.301-0.976]`, loopback
  p1024 p50 loss `0.975` `[0.947-0.994]` and tiny RSS losses.
- Echo sixteen-pair followup (192 transfers / 6 rows): burst3 sent bytes
  **wins** p64 `1.226` `[1.203-1.419]` and p1024 `1.295` `[1.189-1.499]`; all
  six p99 intervals cross parity (burst3 `1.006`/`1.016`; loss1 `1.020`/`0.995`;
  reorder5 `0.978`/`0.975`); loss1/reorder5 sent bytes ~`1.000`; reorder5 p64
  elapsed retains a tiny loss `0.995` `[0.990-1.000]` and reorder5 p1024 CPU
  wins `1.079`.
- Echo clean-link sixteen-pair followup (128 transfers / 4 rows): loopback and
  RTT20 p50/p99/elapsed mostly cross parity; retained layout-sensitive costs
  are loopback p64 sub-millisecond p99 `0.400` `[0.103-0.989]`, loopback p64
  CPU `0.981` `[0.961-0.996]` and RTT20 p1024 RSS `0.976` `[0.975-0.977]`
  (loopback p1024 RSS wins `1.076`). Clean links do not enter the changed
  multi-gap deferral path.

### Native scaling

- Primary 512 transfers / 32 rows: throughput 1 win/0 losses/31 crossing; p50
  0/1/31 (loss N256/FEC isolated p1024 `0.9759`); p99 1 win/2 losses/29
  (losses N1/FEC0 shared p1024 `0.6803`, N256/FEC0 shared p1024 `0.9413`);
  CPU 1/0/31; RSS 32/32 crossing; wire 1 win/1 loss/30 (loss N64/FEC isolated
  p64 `0.9991`, 0.09%).
- Sixteen-pair followups: N8/FEC rows all cross parity (previous N8/FEC p50
  cost does not persist); N256/FEC1024 isolated all crossing; FEC0 N1/N256
  p1024 shared p99 losses do not persist (`0.813` and `1.040` both crossing).
  The FEC0 losses are on a code path that does not execute deferred FEC groups.

### Current pinned Go scaling

- All 384 primary transfers / 32 rows pass independent checks. Throughput
  29 wins/0 losses/3 crossing; p50 32/32; p99 **22 wins/0 losses/10 crossing**
  (up from 13/19); CPU 32/32; RSS 32/32; wire **16 wins/16 losses** (all FEC-on
  rows win; unchanged FEC-off losses p64 `0.917-0.920`, p1024 `0.9865-0.987`).

### Stock-Go production service

- Primary 208 transfers / 13 rows: throughput 3 wins/0 losses/3 crossing; p50
  6 wins/0 losses/1 crossing; p99 4 wins/0 losses/3 crossing; CPU 13/13 wins;
  RSS 13/13 wins; wire 5 wins/2 losses/6 crossing.
- Burst3 echo wire versus Go improves from the prior `0.672` loss to `0.964`
  `[0.907-1.010]` crossing (candidate `9.589` vs Go `9.387` bytes/application
  byte), while burst3 echo p99 wins `2.815` (`60.8` vs `157.9` ms) and p50 wins
  `1.004`. Burst3 bulk wire improves to `0.984` `[0.980-1.002]` crossing
  primary and `0.982` `[0.979-0.985]` tiny loss in followup; burst3 bulk
  throughput is `0.889` `[0.841-1.012]` crossing primary and `0.890`
  `[0.785-0.936]` loss in followup.
- Other echo wire rows: loopback `1.123`/`1.214` wins, RTT20 `1.074` win,
  rate10 `1.078` win, loss1 `1.051` crossing, reorder5 `1.018` crossing. Other
  bulk rows: loopback `1.005` win, RTT20 `1.001` crossing, loss1 `0.989` loss,
  rate10 `1.013` crossing, reorder5 `0.981` loss; followup RTT20 `1.001`
  crossing, loss1 `0.989` loss, reorder5 `0.981` loss.
- Sixteen-pair impaired bulk followup (128 transfers / 4 rows): RTT20
  throughput crosses `0.994`; reorder5 throughput wins `1.154`; loss1 crosses
  `0.960`; burst3 remains below Go at `0.890`; CPU/RSS win all rows.
- Direct fixed-native impaired bulk followup (128 transfers / 4 conditions)
  crosses throughput on all four conditions: RTT20 `1.0005`, loss1 `0.9989`,
  burst3 `1.0702` `[0.965-1.143]` (improved from prior `0.9278`), reorder5
  `1.0272`.

### Native bulk and mixed compatibility

- Direct loopback 4 MiB bulk primary (64 transfers / 4 rows): all four
  throughput intervals cross parity; CPU has one win and three crossing; wire
  and GNU-time RSS all cross parity.
- Actual mixed old/new peers (64 transfers) pass both role assignments and
  payloads on loopback and lossy RTT20 using the reorder-feedback binary as the
  old peer and this candidate as the new peer, with raw receipts and manifests
  verified.

## Status

This is a verified burst-FEC wire-efficiency checkpoint. Burst3 echo sent
bytes fall by 23-41% versus the previous checkpoint in primary/followup while
all burst3 echo p99 intervals cross parity and burst3 p99 versus Go wins
`2.815`; burst3 echo wire versus Go improves from `0.672` loss to `0.964`
crossing, burst3 bulk wire/throughput gaps narrow, and Go scaling p99 wins rise
to 22/32. It does not complete the strongest-KCP objective: burst3 bulk
throughput versus Go remains below Go in followup (`0.890`), burst3 bulk wire
remains a tiny `0.982` loss, loss1/reorder5 bulk wire versus Go remain `0.989`
/`0.981` losses, FEC-off Go wire 16 losses and RTT20-loss1 p64 p99 medians
remain, loopback sub-millisecond p99/CPU and RTT20 p1024 RSS retain small
layout-sensitive costs, and pacing/adaptation, official ikcp/QUIC production
comparisons and all remaining security/lifecycle/resource/service gates in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md) remain open.
