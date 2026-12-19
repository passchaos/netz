# Clean-link adaptive FEC parity

## Scope and mechanism

This checkpoint extends adaptive FEC parity from partial groups to clean
qualified full groups and to partial groups with multiple unacknowledged
records. It builds on the adaptive congestion default from `f148dff938` and
changes no wire framing, handshake, negotiated profiles or default FEC
configuration.

- Clean qualification still requires 32 authenticated cumulative ACK progress
  events and a fresh receiver report with zero or single gap. Receiver reports
  now retain a separate bounded clean timestamp/prefix, so a pending refresh
  query does not discard the prior clean qualification; retransmission,
  multi-gap reports, age expiry and idle expiry still invalidate it.
- While clean-qualified, full 10-data groups send one retention-releasing parity
  instead of three, and partial groups use the nearest configured parity ratio
  regardless of how many records are unacknowledged. Acknowledged groups retain
  one parity; unqualified, raw, stale, multi-gap and non-adaptive groups retain
  the configured full parity.
- Receiver feedback queries are eligible whenever adaptive parity is enabled,
  so full groups and multi-record partial groups can share the same fresh
  clean-link qualification. Loss recovery, FEC decoder recovery and ARQ
  fallback remain unchanged.

## Verification

- `logs/debug.log`: Debug `test-kcp` 400/400 (398 prior tests plus clean
  full-group parity and persistent clean report tests) and public authenticated
  FEC echo pass.
- `logs/release.log`: ReleaseFast 404/404 (400 `test-kcp` plus 4 official C
  `interop-kcp` tests), public echo and optimized production/scaling peer
  builds pass.
- `layout.log` and `layout-audit.json` confirm unchanged audited hot layouts:
  Peer 4992, Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry
  48.
- Independent checkers pass all three matrices:
  - `quic-check.log`: 312 transfers / 26 paired rows
  - `production-check.log`: 448 transfers / 28 paired rows
  - `scaling-check.log`: 384 trials / 32 paired rows
- Fixed binaries:
  - production `zig-out/bin/netz-kcp-fec-clean-production` SHA256
    `767c727b64ca45c62f31835c95e74c81cc08a547f7ec6a63731b596e9955a552`
  - scaling `zig-out/bin/netz-kcp-fec-clean-scaling` SHA256
    `cd41e6db3b157a8c83ecd74b2f8bdf8dc507c2c5b17d3e66b4716fb9ff1e6f47`
  - pinned Go references are the manifests beside `results-*`.

## Results

All matrices use matched startup `1/2`, eight alternating pairs and fixed
CPUs. Host load was high (QUIC 33.7-37.6, production 35.0-41.6, scaling
39.4-43.2); paired ratios and intervals are the comparison basis.

### Stock-Go production (448 transfers / 28 rows)

Bulk throughput is 11 proven wins, 0 losses and one crossing row
(`rtt20_loss1` plain/no-congestion `1.099 [0.951, 1.202]`, 6/8 wins), with
94/96 pair wins. CPU and RSS medians are lower in 28/28 rows, echo p50 in
16/16 and echo p99 medians in 16/16; wire is lower in 13 and higher in 15 rows.
Clean FEC wire reductions are visible against Go (native/Go bytes per
application byte):

| Condition | FEC | Congestion | Wire native/Go | Throughput ratio (CI95), wins |
|---|---:|---:|---|---|
| loopback | on | off | 1.262/1.430 | 1.941 [1.600, 2.060], 8/8 |
| loopback | on | on | 1.260/1.428 | 2.420 [1.580, 2.670], 8/8 |
| rtt20 | on | off | 1.432/1.430 | 1.598 [1.450, 1.740], 8/8 |
| rtt20 | on | on | 1.342/1.430 | 2.816 [2.700, 3.180], 8/8 |
| rtt20_loss1 | on | off | 1.432/1.445 | 1.510 [1.280, 1.730], 8/8 |
| rtt20_loss1 | on | on | 1.341/1.492 | 3.639 [3.170, 4.370], 8/8 |

### Stock-Go scaling (384 trials / 32 rows)

Throughput is 31 proven wins, 0 losses and one crossing row (N1/p64/FEC off
isolated `2.535 [0.994, 3.557]`, 6/8 wins), with 248/256 pair wins and ratios
1.412-4.585. Native medians are lower on p50/CPU/RSS 32/32, p99 28/32 and wire
splits 16/16. N256 shared p1024 FEC throughput is 30.69/17.84 MiB/s
(`1.889 [1.296, 1.921]`) with wire 2.781/3.515; isolated is 27.31/17.84
(`1.566 [1.312, 1.838]`) with wire 2.773/3.515.

### Matched-startup QUIC (312 transfers / 26 rows)

Bulk FEC rows: loopback 4.745x win, RTT20 `0.982` crossing, burst3 `1.521`
win, loss1 `1.569` win, rate10 `0.690` loss and reorder5 `4.748` win. FEC wire
ratios are 1.263-1.437 versus QUIC 1.057-1.094, down from the previous
~1.43-1.49 FEC rows. Plain rows retain the earlier adaptive results: loopback
and reorder5 wins, RTT20 crossing, loss1 crossing, burst3 `0.885` loss and
rate10 `0.773` loss under the high host load.

## Retained gaps

Rate10 FEC remains a proven QUIC loss (`0.690`, wire 1.278 versus 1.059) and
rate10 plain remains `0.773`; clean full-group reduction is not active in
rtt20 FEC/no-congestion (wire 1.432) because its qualification does not hold
under that burst pattern. Production retains the crossing plain/no-congestion
loss1 row and 15/28 wire rows; scaling retains one crossing throughput row,
4/32 p99 median costs and the 16/16 wire split. Expanded FEC default-path/
service qualification, enabled-pacing CPU/tail, FEC-off wire, security,
lifecycle/platform and current-platform reference gates remain open in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Reproduce

```sh
python3 docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/build_peers.py
python3 tools/interop/kcp/production/quic/run.py zig-out/bin/netz-kcp-fec-clean-production zig-out/bin/netz-kcp-pacingfast-qualified-quic-bench --pairs 8 --conditions loopback rtt20 rtt20_loss1 rtt20_rate10 rtt20_burst3 rtt20_reorder5 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/results-quic
python3 tools/interop/kcp/production/quic/check.py docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/results-quic/results.json
python3 tools/interop/kcp/production/run.py zig-out/bin/netz-kcp-fec-clean-production zig-out/bin/kcp-go-adaptive-reference --pairs 8 --conditions loopback rtt20 rtt20_loss1 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/results-production
python3 tools/interop/kcp/production/check.py docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/results-production/results.json --qualification
python3 tools/interop/kcp/scaling/run.py zig-out/bin/netz-kcp-fec-clean-scaling zig-out/bin/kcp-go-scaling-adaptive-reference --output docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/results-scaling --native-startup 1 2
python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/results-scaling/results.json --qualification
```

## Publication verification

The checkpoint commit `2013bc79e4` was pulled (already up to date), reverified
after pull with Debug 400/400 plus public echo (`postpull-verify-debug.log`),
ReleaseFast/official-C 404/404 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`), and all three independent checkers
(`postpull-quic-check.log`, `postpull-production-check.log`,
`postpull-scaling-check.log`), and pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
