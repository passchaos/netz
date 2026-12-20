# Zero clean full-group parity and single partial parity

## Scope and mechanism

This checkpoint extends clean-link adaptive FEC parity: clean-qualified full
10-data groups emit zero parity, and clean-qualified partial groups emit one
retention-releasing parity instead of the configured proportional ratio. It
changes no wire framing, handshake, negotiated profiles, startup defaults,
pacing defaults or FEC configuration.

- A clean full group is self-delimiting because the receiver knows the
  negotiated data-shard count. The decoder compacts the group as soon as all
  systematic data shards are delivered, so no parity is required for storage
  release. A dedicated test verifies 10 data shards complete a group and leave
  zero retained decoder bytes without any parity frame.
- Clean partial groups still emit exactly one parity carrying the real data
  count, which announces the group size and lets the receiver release retained
  storage promptly. This avoids the partial-group retention problem of the
  earlier all-parity-removal experiment while minimizing wire bytes on slow or
  partially filled groups.
- Raw, unqualified, multi-gap, stale, retransmitted and non-adaptive groups
  retain configured full parity. Acknowledged non-clean groups retain one
  retention-releasing parity. `finishLimit` skips parity preparation entirely
  when the planned limit is zero.

## Verification

- `logs/debug.log`: Debug `test-kcp` 412/412 and public authenticated FEC echo
  pass.
- `logs/release.log`: ReleaseFast 416/416 (412 `test-kcp` plus 4 official C
  `interop-kcp` tests) and public echo pass.
- `layout.log` and `layout-audit.json` confirm unchanged audited hot layouts:
  Peer 4992, Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry
  48.
- Independent checkers pass all three matrices:
  - `quic-check.log`: 312 transfers / 26 paired rows
  - `production-check.log`: 448 transfers / 28 paired rows
  - `scaling-check.log`: 384 trials / 32 paired rows
- Fixed binaries:
  - production `zig-out/bin/netz-kcp-fec-zero-production` SHA256
    `303c0e4ccd9721db07ef3ed31431a9eb3062aefb1891bec27c3e17344e3cd631`
  - scaling `zig-out/bin/netz-kcp-fec-zero-scaling` SHA256
    `5df81aedc95474615ae4c81ff129830466192ecc9b2cffb295440503fb338d56`
  - pinned Go reference manifests are beside `results-*`; source patches,
    workload sources, dependency revisions and build inputs are in the two
    `netz-kcp-fec-zero-*.manifest.json` files and `build-inputs.json`.

## Results

All matrices use matched startup `1/2`, eight alternating pairs and fixed
CPUs. Host load was high (QUIC 31.6-35.1, production 32.7-37.4, scaling
31.0-34.4); paired ratios and intervals are the comparison basis.

### Matched-startup QUIC (312 transfers / 26 rows)

Bulk throughput is 10 wins and 2 losses: loopback 3.950x/3.186x, RTT20
1.300x/1.343x, burst3 1.369x/2.042x, loss1 1.311x (7/8)/1.794x and reorder5
3.003x/6.960x (plain/FEC), all other rows 8/8 wins. Rate10 remains 0.821/0.738
losses; FEC rate10 improves from the prior 0.692 to 0.738 and wire drops from
1.269 to 1.176 versus QUIC 1.056. FEC wire improves to loopback 1.182 (prior
1.248), RTT20 1.268 (prior 1.315) and loss1 1.277 (prior 1.312) versus QUIC
1.057-1.070; burst3 stays 1.415 and reorder5 is 1.370 versus QUIC 1.092.
CPU wins all 12 bulk rows.

### Stock-Go production (448 transfers / 28 rows)

Bulk throughput is 11 proven wins, 0 losses and one crossing row
(`rtt20_loss1` plain/no-congestion `1.059 [0.981,1.662]`, 5/8), with 93/96 pair
wins. CPU and RSS medians are lower in 28/28 rows, echo p50 in 15/16, echo p99
in 14/16 and wire in 20/28. FEC wire improves substantially: loopback
1.167-1.175 (prior 1.258-1.296), RTT20/cc 1.268 (prior 1.314), loss1/cc 1.277
(prior 1.313) versus Go 1.428-1.447; FEC/no-congestion rows remain 1.410-1.414
versus Go 1.430-1.447. Retained costs are two echo p99 rows (`rtt20`
plain/cc 25.14 versus 25.07 ms and `rtt20` FEC/no-cc 26.00 versus 25.62 ms),
one echo p50 row (`rtt20_loss1` plain/cc 20.81 versus 20.60 ms), the crossing
bulk row above and eight plain echo wire rows.

### Stock-Go scaling (384 trials / 32 rows)

Throughput is 29 proven wins, 0 losses and three crossing rows, all small-N
plain: `N1/p64/plain/isolated` 3.847 [0.927,6.017] 6/8,
`N1/p1024/plain/shared` 1.255 [0.700,2.041] 4/8 and
`N1/p1024/FEC/isolated` 1.728 [0.963,2.888] 6/8; pair wins are 244/256.
p50, CPU and RSS medians are lower in 32/32 rows, p99 in 31/32 and wire splits
16/32. All 16 FEC wire rows are lower (for example N256/shared/p1024 FEC
2.522 versus Go 3.512); plain rows remain higher. The single p99 cost is
N1/p1024/plain/shared 1.057 versus 0.537 ms.

## Retained gaps

Rate10 plain/FEC remain proven QUIC losses (0.821/0.738) with wire 1.095/1.176
versus 1.056; reorder5 FEC wire rises slightly (1.370 versus prior 1.334) while
remaining far above QUIC wire. Production retains one plain/no-congestion
loss1 crossing row, two p99 and one p50 echo costs, and plain echo wire;
scaling retains three small-N crossing rows and one p99 cost. Enabled-pacing
CPU/tail, broader FEC service/loss matrix, further expanded security/
lifecycle/platform and current-platform reference gates remain open in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Reproduce

```sh
python3 docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/build_peers.py
python3 tools/interop/kcp/production/quic/run.py zig-out/bin/netz-kcp-fec-zero-production zig-out/bin/netz-kcp-pacingfast-qualified-quic-bench --pairs 8 --conditions loopback rtt20 rtt20_loss1 rtt20_rate10 rtt20_burst3 rtt20_reorder5 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/results-quic
python3 tools/interop/kcp/production/quic/check.py docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/results-quic/results.json
python3 tools/interop/kcp/production/run.py zig-out/bin/netz-kcp-fec-zero-production zig-out/bin/kcp-go-adaptive-reference --pairs 8 --conditions loopback rtt20 rtt20_loss1 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/results-production
python3 tools/interop/kcp/production/check.py docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/results-production/results.json --qualification
python3 tools/interop/kcp/scaling/run.py zig-out/bin/netz-kcp-fec-zero-scaling zig-out/bin/kcp-go-scaling-adaptive-reference --output docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/results-scaling --native-startup 1 2
python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/results-scaling/results.json --qualification
python3 docs/evidence/kcp_leadership/2026-12-20/fec-zero-full/layout.py
```

## Publication verification

The checkpoint commit `72961b42a2` was pulled (already up to date), reverified
after pull with Debug 412/412 plus public echo (`postpull-verify-debug.log`),
ReleaseFast/official-C 416/416 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`), and all three
independent checkers (`postpull-quic-check.log`,
`postpull-production-check.log`, `postpull-scaling-check.log`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
