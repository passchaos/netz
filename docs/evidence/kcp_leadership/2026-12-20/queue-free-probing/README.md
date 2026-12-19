# Queue-free accelerated probing and feedback prefetch

## Scope and mechanism

This checkpoint extends the adaptive congestion default and clean-link FEC
adaptation. It changes no wire framing, handshake, negotiated profiles, startup
defaults, pacing default or FEC configuration.

- Queue-free congestion probing: after slow start, probing growth remains one
  segment per ACK on local sub-5 ms paths. Measurable paths with a minimum RTT
  of at least 5 ms whose smoothed RTT stays within
  `max(1 ms, minimum_rtt / 10)` of the path minimum now add two additional
  segments per ACK, growing threefold per round trip instead of doubling. The
  configured initial window remains 1 and slow-start threshold remains 2. Once
  queue delay crosses the existing `max(2 ms, minimum_rtt / 3)` threshold the
  first reduction still removes one eighth of the window, holds while delay
  persists and returns to conservative additive growth.
- FEC feedback prefetch: clean receiver-report queries now start after 16
  authenticated cumulative ACK progress events instead of waiting for the full
  32-event qualification window. Adaptation still requires all 32 events plus a
  fresh zero/single-gap report, so qualification is not weakened; the report is
  simply ready when qualification completes instead of costing another round
  trip on short transfers.

## Verification

- `logs/debug.log`: Debug `test-kcp` 402/402 and public authenticated FEC echo
  pass.
- `logs/release.log`: ReleaseFast 406/406 (402 `test-kcp` plus 4 official C
  `interop-kcp` tests) and public echo pass.
- `layout.log` and `layout-audit.json` confirm unchanged audited hot layouts:
  Peer 4992, Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry
  48.
- Independent checkers pass all three matrices:
  - `quic-check.log`: 312 transfers / 26 paired rows
  - `production-check.log`: 448 transfers / 28 paired rows
  - `scaling-check.log`: 384 trials / 32 paired rows
- Fixed binaries:
  - production `zig-out/bin/netz-kcp-queue-free-production` SHA256
    `90a5dd5861d4af522601790ec9706a7e70e9a9dbfbe900dbeba59eaa6e111f35`
  - scaling `zig-out/bin/netz-kcp-queue-free-scaling` SHA256
    `4d436238b5fb6c5241670125ea1d932caaa18a849bf04705cc2d6d30ce83e5b0`
  - pinned Go reference manifests are beside `results-*`; the source patch,
    workload sources, dependency revisions and build inputs are in the two
    `netz-kcp-queue-free-*.manifest.json` files and `build-inputs.json`.

## Results

All matrices use matched startup `1/2`, eight alternating pairs and fixed
CPUs. Host load was high (QUIC 29.8-33.6, production 30.4-33.4, scaling
29.7-33.1); paired ratios and intervals are the comparison basis.

### Matched-startup QUIC (312 transfers / 26 rows)

Bulk throughput is 10 proven wins and 2 losses. Loopback wins 4.415x/3.473x,
RTT20 1.279x/1.339x, burst3 1.373x/1.976x, loss1 1.324x/1.998x and reorder5
3.156x/7.061x (plain/FEC), all 8/8 pair wins. Previously RTT20 crossed at
0.982, burst3 plain lost at 0.885 and loss1 plain crossed at 0.988.

| Condition | Plain ratio (CI95), wins | FEC ratio (CI95), wins | FEC wire native/QUIC |
|---|---|---|---|
| loopback | 4.415 win, 8/8 | 3.473 win, 8/8 | 1.277/1.058 |
| rtt20 | 1.279 win, 8/8 | 1.339 win, 8/8 | 1.337/1.057 |
| rtt20_burst3 | 1.373 win, 8/8 | 1.976 win, 8/8 | 1.437/1.087 |
| rtt20_loss1 | 1.324 win, 8/8 | 1.998 win, 8/8 | 1.321/1.070 |
| rtt20_reorder5 | 3.156 win, 8/8 | 7.061 win, 8/8 | 1.329/1.091 |
| rtt20_rate10 | 0.814 loss, 0/8 | 0.688 loss, 0/8 | 1.269/1.056 |

Rate10 plain is 0.84 versus QUIC 1.02 MiB/s with wire 1.096 versus 1.056;
rate10 FEC is 0.70 versus 1.02 MiB/s with wire 1.269 versus 1.056. Echo p50
and p99 intervals cross parity on the loopback and rate10 rows, while impaired
p99 wins at burst3 (1.615x/6.446x), loss1 (1.462x/1.830x) and RTT20 FEC
(1.058x).

### Stock-Go production (448 transfers / 28 rows)

Bulk throughput is 12 proven wins, 0 losses and 0 crossing rows, with 95/96
pair wins; ratios range 1.229-4.393. CPU and RSS medians are lower in 28/28
rows, echo p50 in 15/16, echo p99 in 14/16 and wire in 13/28 rows. Clean FEC
wire remains reduced on loopback (1.287-1.299 versus Go 1.428-1.430), RTT20
congestion-controlled (1.337 versus 1.430) and loss1 congestion-controlled
(1.333 versus 1.442). Retained costs are one tiny echo p50 row
(`rtt20` FEC/cc 20.491 versus 20.482 ms), two echo p99 rows (`rtt20` FEC
24.07/24.76 versus 23.51/24.51 ms) and 15/28 wire rows that remain higher,
including FEC/no-congestion 1.432 versus 1.430.

### Stock-Go scaling (384 trials / 32 rows)

All 32 throughput rows are proven wins (1.457-3.831, 247/256 pair wins).
p50, CPU and RSS medians are lower in 32/32 rows, p99 in 28/32 and wire splits
16/32. The four retained p99 costs are small N8 rows: p64 plain isolated
2.236 versus 2.206 ms, p1024 plain shared 1.668 versus 1.622 ms and p1024 FEC
shared/isolated 1.579/1.622 versus 1.361 ms.

## Retained gaps

Rate10 remains a proven QUIC loss for both plain and FEC because the shared
bottleneck exposes burstiness and wire overhead: plain wire is 1.096 versus
QUIC 1.056 and FEC wire is 1.269 versus 1.056. FEC/no-congestion rows retain
1.432 wire overhead, and production/scaling retain small echo p99, p50 and
wire costs. Expanded FEC default-path/service qualification, enabled-pacing
CPU/tail, FEC-off wire, bottleneck adaptation beyond rate10, expanded security,
lifecycle/platform and current-platform reference gates remain open in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Reproduce

```sh
python3 docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/build_peers.py
python3 tools/interop/kcp/production/quic/run.py zig-out/bin/netz-kcp-queue-free-production zig-out/bin/netz-kcp-pacingfast-qualified-quic-bench --pairs 8 --conditions loopback rtt20 rtt20_loss1 rtt20_rate10 rtt20_burst3 rtt20_reorder5 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/results-quic
python3 tools/interop/kcp/production/quic/check.py docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/results-quic/results.json
python3 tools/interop/kcp/production/run.py zig-out/bin/netz-kcp-queue-free-production zig-out/bin/kcp-go-adaptive-reference --pairs 8 --conditions loopback rtt20 rtt20_loss1 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/results-production
python3 tools/interop/kcp/production/check.py docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/results-production/results.json --qualification
python3 tools/interop/kcp/scaling/run.py zig-out/bin/netz-kcp-queue-free-scaling zig-out/bin/kcp-go-scaling-adaptive-reference --output docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/results-scaling --native-startup 1 2
python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/results-scaling/results.json --qualification
python3 docs/evidence/kcp_leadership/2026-12-20/queue-free-probing/layout.py
```

## Publication verification

The checkpoint commit `14fbc40bf1` was pulled (already up to date), reverified
after pull with Debug 402/402 plus public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 406/406 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`), and all three
independent checkers (`postpull-quic-check.log`,
`postpull-production-check.log`, `postpull-scaling-check.log`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
