# Stock-Go requalification with adaptive congestion default

## Scope

The adaptive congestion probing and FEC derived-pacing rate changes from the
`f148dff938` checkpoint are now the default native behavior. This checkpoint
requalifies the complete production and connection-scaling matrices against
pinned stock kcp-go `f7d332cad5a5abc5ded9bc02f89f81803ffff866` at matched
startup `1/2`. It changes no source beyond `958df24e06`; it freezes the
adaptive binaries and records independent checker results.

## Fixed artifacts

- Native production: `zig-out/bin/netz-kcp-adaptive-stockgo-production` SHA256
  `1be3a2c00d4a8666b77443e34d29cbeb79915958c05d0b239a0a26a2a4ff2cfc`
- Native scaling: `zig-out/bin/netz-kcp-adaptive-stockgo-scaling` SHA256
  `e0918e1e613358999d37fce989de3baeca50d6b958f2dbc4f02f1c734a8d218b`
- Pinned production reference: `zig-out/bin/kcp-go-adaptive-reference` SHA256
  `1427813066aa3805f3bc68993d2ed635bff1f385470145ab4a9338c4b3a955ae`
- Pinned scaling reference: `zig-out/bin/kcp-go-scaling-adaptive-reference`
  SHA256 `59b36fc7621fc9108fa9b4e15b1e1cc69e00d481c7ae1fa6573c18c60c03c72c`

Manifests, build logs and checker logs are stored beside the result
directories. Debug398/ReleaseFast-official-C402 tests, public echo and unchanged
hot layouts are recorded in the
[adaptive congestion checkpoint](../adaptive-congestion/README.md).

## Production matrix

`results-production/results.json` contains 448 completed transfers and 28
paired rows (loopback, RTT20 and RTT20-loss1; echo/bulk; FEC off/on;
congestion off/on; eight alternating pairs) with zero failures; independent
`production/check.py --qualification` passes (`production-check.log`). Host load
was 24.5-33.5.

Bulk throughput ratios are native/Go medians with paired bootstrap 95% CIs:

| Condition | FEC | Congestion | Native/Go MiB/s | Paired ratio (CI95), wins |
|---|---:|---:|---|---|
| loopback | off | off | 91.45/55.51 | 1.722 [1.506, 1.984], 8/8 |
| loopback | off | on | 89.13/54.32 | 1.565 [1.300, 2.042], 8/8 |
| loopback | on | off | 81.27/41.02 | 1.913 [1.591, 2.136], 8/8 |
| loopback | on | on | 114.15/47.91 | 2.288 [1.646, 2.819], 8/8 |
| rtt20 | off | off | 10.58/7.18 | 1.518 [1.082, 1.691], 8/8 |
| rtt20 | off | on | 2.88/1.05 | 2.773 [2.693, 2.797], 8/8 |
| rtt20 | on | off | 10.59/7.35 | 1.479 [1.369, 1.566], 8/8 |
| rtt20 | on | on | 2.85/1.05 | 2.734 [2.632, 2.826], 8/8 |
| rtt20_loss1 | off | off | 5.49/5.21 | 1.067 [0.986, 1.302], 5/8 crossing |
| rtt20_loss1 | off | on | 2.05/0.70 | 2.707 [2.607, 2.939], 8/8 |
| rtt20_loss1 | on | off | 10.90/7.00 | 1.462 [1.310, 1.644], 8/8 |
| rtt20_loss1 | on | on | 2.72/0.75 | 3.324 [3.084, 3.814], 8/8 |

Bulk throughput has 11 proven wins, 0 proven losses and one crossing row
(93/96 pair wins). CPU and RSS are lower in all 28 paired rows; echo p50 is
lower in all 16 rows and p99 medians are lower in 14/16. Wire bytes per
application byte are lower in 12 and higher in 16 rows, remaining an explicit
tradeoff rather than a claimed win.

## Scaling matrix

`results-scaling/results.json` contains 384 completed scaling trials and 32
paired rows (counts 1/8/64/256, payloads 64/1024, FEC off/on, shared and
isolated native versions versus stock Go, eight alternating pairs) with zero
failures; independent `scaling/check.py --qualification` passes
(`scaling-check.log`). Host load was 32.1-38.6.

All 32 throughput rows are proven wins (CI95 lower bounds above parity), with
paired speedups 1.324-3.883 and 248/256 pair wins. Native medians are lower on
all 32 rows for p50, CPU and RSS, on 29/32 rows for p99, and wire splits 16/16.
Selected N256 shared rows (native/Go MiB/s, ratio [CI95]):

- p1024/FEC off: 52.66/24.70, 2.104 [1.888, 2.203]
- p1024/FEC on: 38.86/20.08, 1.937 [1.370, 2.305]
- p64/FEC off: 4.25/1.75, 2.541 [2.283, 2.906]
- p64/FEC on: 3.30/1.36, 2.494 [2.215, 2.604]

## Retained gaps and next steps

Production retains one crossing rtt20_loss1 plain/no-congestion bulk row,
wire overhead higher in 16/28 rows, and echo p99 median costs in 2/16 groups.
Scaling retains 3/32 p99 median costs and the 16/16 wire split. The QUIC
rate10/FEC-wire gaps and the broader FEC adaptation/service, enabled-pacing
CPU/tail, FEC-off wire, expanded security, lifecycle/platform and
current-platform reference gates remain open in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). No industry-leadership claim
follows from these matrices; host load was high and paired ratios are the
comparison basis.

## Reproduce

```sh
python3 docs/evidence/kcp_leadership/2026-12-20/stock-go-adaptive/build_peers.py
python3 tools/interop/kcp/production/build_reference.py /tmp/netz-kcp-go-reference --output zig-out/bin/kcp-go-adaptive-reference
python3 tools/interop/kcp/production/build_reference.py /tmp/netz-kcp-go-reference --sources tools/interop/kcp/scaling/reference --output zig-out/bin/kcp-go-scaling-adaptive-reference
python3 tools/interop/kcp/production/run.py zig-out/bin/netz-kcp-adaptive-stockgo-production zig-out/bin/kcp-go-adaptive-reference --pairs 8 --conditions loopback rtt20 rtt20_loss1 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/stock-go-adaptive/results-production
python3 tools/interop/kcp/production/check.py docs/evidence/kcp_leadership/2026-12-20/stock-go-adaptive/results-production/results.json --qualification
python3 tools/interop/kcp/scaling/run.py zig-out/bin/netz-kcp-adaptive-stockgo-scaling zig-out/bin/kcp-go-scaling-adaptive-reference --output docs/evidence/kcp_leadership/2026-12-20/stock-go-adaptive/results-scaling --native-startup 1 2
python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-20/stock-go-adaptive/results-scaling/results.json --qualification
```

## Publication verification

The requalification commit `19db8516fe` was pulled (already up to date),
reverified with the independent production checker 448 transfers / 28 rows and
scaling checker 384 trials / 32 rows, and pushed. `git-pull.log`,
`git-push.log`, `postpull-receipts.json` and `publication.json` record the
complete receipt.
