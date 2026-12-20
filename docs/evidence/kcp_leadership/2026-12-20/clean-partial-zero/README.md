# Clean zero-gap partial-group FEC parity qualification

## Scope and mechanism

This checkpoint completes clean-link adaptive FEC parity reduction for partial
groups. Clean-qualified full 10-data groups already emitted zero parity; now a
clean-qualified zero-gap partial group also emits zero parity. A single-gap
clean partial group (`remote_gap == 1`) keeps one retention-releasing parity
for recovery, while multi-gap, unqualified, stale, raw and non-adaptive paths
retain their existing configured parity behavior.

- Adaptive parity planning now returns zero parity for a partial group when
  `partial.clean >= 32` and `feedback.remote_gap == 0`; single-gap partial
  groups still emit one parity, and other adaptive partial groups keep their
  prior one-parity fallback.
- The receiver already delivers systematic data shards immediately. Without a
  parity frame the partial group remains bounded by `max_age_ms` expiry and
  group/byte eviction; a dedicated test verifies immediate delivery and
  `retained_bytes` release after expiry.
- No wire framing, handshake, negotiated profiles, startup/pacing/FEC defaults
  or hot-state layout changes. Default startup 1/2 and disabled pacing are
  unchanged.

## Verification

- `logs/debug.log`: Debug `test-kcp` 417/417 and the public authenticated FEC
  echo example pass.
- `logs/release.log`: ReleaseFast/official-C 421/421 (417 `test-kcp` plus 4
  official C `interop-kcp` tests) and all production/scaling/QUIC peer builds
  pass; `logs/public-echo-release.log` records the ReleaseFast public echo.
- `layout.log` and `layout-audit.json` confirm all audited hot types remain
  byte-layout identical: Peer 4992, Owner 880, Encoder 184, Context 3584,
  waiter Node 64 and Registry 48.
- Independent checkers pass with zero failures:
  - `production-check.log`: 448 completed transfers / 28 paired rows
  - `scaling-check.log`: 384 completed scaling trials / 32 paired rows
  - `quic-check.log`: 312 completed transfers / 26 paired rows
  - `echo-old-vs-new-check.log`: 80 completed echo transfers / 5 paired rows
- Fixed binaries:
  - production `zig-out/bin/netz-kcp-partial-zero-production` SHA256
    `cd12a0693ce93f64b755771f2fdd560ef624ddc19ab9227a92181e0bf5b6d173`
  - scaling `zig-out/bin/netz-kcp-partial-zero-scaling` SHA256
    `d173c6b32bd5d9944c26dae9c347852b1bcc73ed639ed8cdbbbb675008bc8de1`
  - fixed QUIC benchmark image `zig-out/bin/netz-kcp-partial-zero-quic-bench`
    SHA256
    `44c6520632788faf8828b85d95ef1e7315c533bbed2e320b6ed3883f77d4bb53`
    (the QUIC benchmark transport image is unchanged from the previous
    checkpoint; the production image carries the native runtime change)
  - old-versus-new echo baseline is the previous
    `zig-out/bin/netz-kcp-slowstart-production` image SHA256
    `aabcc987ed7fc9666d35d11ceb208af0604cf7b66692ece4e5c734b491b7c4c0`
  - pinned stock-Go reference manifests are beside `results-*`; source
    patches, workload sources, dependency revisions and build inputs are in
    the three `netz-kcp-partial-zero-*.manifest.json` files and
    `build-inputs.json`.

## Performance qualification

All runs used the shared ARM64 host at load 28.4-36.3. Paired ratios and
bootstrap intervals are the comparison basis; absolute rates are depressed by
other repositories' activity. The three default matrices use matched startup
`1/2`, eight alternating pairs and fixed disjoint CPU sets; the echo comparison
uses the same startup and pair count with the previous checkpoint as baseline.

### Stock-Go production (448 transfers / 28 rows)

Bulk throughput is 11 proven wins, 0 losses and one crossing row
(`rtt20_loss1` plain/no-congestion `1.047 [0.890, 1.378]`, 5/8 wins), with
93/96 pair wins. FEC/congestion bulk rows are 8/8 wins: loopback `2.254
[1.991, 3.989]`, RTT20 `3.721 [3.579, 3.788]` and loss1 `3.993
[3.399, 4.496]`. CPU and RSS medians are lower in 28/28 rows, echo p50 in
16/16, echo p99 in 14/16 and wire in 20/28. The two echo p99 costs are small
(`rtt20` echo64 plain/no-congestion 24.94 versus 24.73 ms and FEC/congestion
24.56 versus 24.20 ms).

FEC bulk wire is 1.200-1.229 loopback, 1.269 RTT20/congestion and 1.278
loss1/congestion versus Go 1.428-1.447; the no-congestion RTT20/loss1 FEC
rows remain 1.410-1.411 versus Go 1.430-1.447. FEC echo64 wire drops on
partial-group links: RTT20 7.629 versus Go 8.905 and loss1 7.995/8.083 versus
Go 8.953/8.960, compared with 8.248 and 8.607 in the previous checkpoint run;
loopback echo rows fill full 10-data groups and remain within group-timing
noise.

### Stock-Go scaling (384 trials / 32 rows)

Throughput is 30 proven wins, 0 losses and two crossing rows, both small-N
plain: `N1/p64/plain/shared` `1.320 [0.703, 1.770]` (5/8) and
`N8/p1024/plain/shared` `1.366 [0.991, 1.821]` (6/8); pair wins are 246/256.
p50, CPU and RSS medians are lower in 32/32 rows, p99 in 27/32 and wire in
16/32 with all 16 FEC wire rows lower. `N256/p1024` FEC shared is `1.943
[1.729, 2.027]` with wire 2.489 versus Go 3.512 and p99 11.56 versus 19.71
ms; isolated is `1.702 [1.530, 1.770]` with wire 2.483 versus 3.512 and p99
10.61 versus 19.71 ms.

### Matched-startup QUIC (312 transfers / 26 rows)

Bulk throughput is 10 proven wins and 2 losses: loopback 3.398x/2.557x, RTT20
1.192x/1.204x, burst3 1.344x/1.971x, loss1 1.363x/1.779x and reorder5
3.425x/6.917x (plain/FEC), with rate10 `0.814 [0.782, 0.835]` plain and
`0.731 [0.720, 0.733]` FEC remaining losses. CPU is 16 wins/10 losses, p50 is
7 wins/7 crossing, p99 is 6 wins/8 crossing, and RSS/wire are unfavorable in
all 26 rows. FEC bulk wire is 1.173-1.415 versus QUIC 1.056-1.093.

FEC echo64 wire improves on delayed/lossy links relative to the previous
checkpoint run: RTT20 7.664 (prior 8.319), loss1 8.066 (prior 8.567), rate10
7.669 (prior 8.287) and reorder5 8.233 (prior 8.990); burst3 is 9.791 (prior
9.810), loopback echo64 is 7.660 (prior 7.681) and loopback echo1024 is 3.161
(prior 3.055, within full-group timing noise). Echo FEC wire remains above
QUIC (4.37-4.49 for 64-byte echo, 2.34 for loopback echo1024).

### Paired old-versus-new FEC echo (80 transfers / 5 rows)

The baseline is the previous slow-start production image and the candidate is
the clean-partial-zero image; both use default startup 1/2 and disabled pacing
on CPUs 4/5/6 with eight alternating pairs (load 31.7-36.3). Ratios for p50
and p99 are baseline/candidate (above one means lower candidate latency);
wire ratio is candidate/baseline (below one means lower candidate wire).

| Condition | Payload | Wire old -> new | Wire ratio [CI95], wins | p50 ratio [CI95], wins | p99 ratio [CI95], wins | Retx old -> new |
|---|---:|---:|---|---|---|---|
| loopback | 64 | 7.714 -> 7.934 | 1.018 [0.959, 1.066], 2/8 | 1.020 [1.004, 1.047], 7/8 | 1.502 [0.141, 2.397], 5/8 | 0 -> 0 |
| loopback | 1024 | 3.018 -> 3.140 | 1.011 [1.000, 1.046], 1/8 | 0.997 [0.974, 1.023], 4/8 | 1.608 [1.015, 2.739], 7/8 | 0 -> 0 |
| rtt20 | 64 | 8.265 -> 7.647 | 0.925 [0.921, 0.930], 8/8 | 1.000 [0.998, 1.003], 4/8 | 0.984 [0.939, 1.021], 4/8 | 0 -> 0 |
| rtt20_loss1 | 64 | 8.516 -> 8.098 | 0.959 [0.934, 0.980], 8/8 | 1.002 [0.992, 1.010], 5/8 | 0.909 [0.616, 1.003], 2/8 | 1 -> 1 |
| rtt20_rate10 | 64 | 8.302 -> 7.669 | 0.923 [0.922, 0.925], 8/8 | 1.003 [0.998, 1.013], 5/8 | 0.999 [0.982, 1.069], 4/8 | 0 -> 0 |

Clean zero-gap partial parity cuts FEC echo64 wire by 7.5% on RTT20, 4.1% on
loss1 and 7.7% on rate10 with 8/8 wins and unchanged retransmission medians.
Latency medians cross parity (p50 0.997-1.020, p99 0.909-1.608 crossing). The
loopback rows fill full 10-data groups that were already zero parity, so their
wire ratios cross parity around +1% median timing noise; no proven loopback
wire change is claimed.

## Retained costs and next steps

Retained costs: rate10 plain/FEC remain proven QUIC losses (`0.814`/`0.731`)
with wire still above QUIC (`1.095`/`1.173` versus `1.056`); all 26 QUIC wire
and RSS rows remain unfavorable; plain echo wire remains higher than QUIC;
production retains the `rtt20_loss1` plain/no-congestion crossing row, two
small echo p99 costs and 8 plain echo wire rows; scaling retains two small-N
plain crossing rows, 5/32 p99 median costs and the 16/32 wire split; the
loss1 echo p99 old/new ratio crosses parity (0.909 [0.616, 1.003]) with
unchanged retransmissions, and loopback full-group wire crosses parity.
Enabled-pacing CPU/tail, broader FEC service/loss matrix, lifecycle/platform/
security and current-platform reference gates remain open in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). Next reduce the remaining
header/ACK wire overhead after clean partial parity, close QUIC rate10 and
plain echo wire, and continue enabled-pacing CPU/tail and broader service/
platform gates.

## Reproduce

```sh
/home/passchaos/.local/bin/zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
/home/passchaos/.local/bin/zig build test-kcp interop-kcp build-kcp-native-peer build-kcp-scaling-peer build-kcp-quic-bench -Doptimize=ReleaseFast -j3 --prefix zig-out/partialzero --summary all
/home/passchaos/.local/bin/zig build run-kcp-echo -Doptimize=ReleaseFast -j3 --summary all
python3 docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/build_peers.py
python3 docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/layout.py
python3 docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/qualify.py production scaling quic --workers 3
python3 docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/echo_compare.py zig-out/bin/netz-kcp-slowstart-production zig-out/bin/netz-kcp-partial-zero-production --pairs 8 --cpus 4 5 6 --output docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/echo-old-vs-new
python3 docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/check_echo.py docs/evidence/kcp_leadership/2026-12-20/clean-partial-zero/echo-old-vs-new/results.json
```

## Publication verification

The checkpoint commit `2e5b319874` was pulled (already up to date),
reverified after pull with Debug 417/417 plus the public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 421/421
(`postpull-verify-release.log`), unchanged hot layouts (`postpull-layout.log`,
`postpull-layout-audit.json`) and all four result checkers
(`postpull-production-check.log`, `postpull-scaling-check.log`,
`postpull-quic-check.log`, `postpull-echo-check.log`), then pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
