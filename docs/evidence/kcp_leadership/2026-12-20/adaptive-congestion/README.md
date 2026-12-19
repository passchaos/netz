# Bottleneck-aware congestion probing and FEC pacing rate

## Scope and mechanism

This checkpoint starts from `141d8f5192` and changes the native KCP sender's
congestion avoidance plus optional FEC pacing rate. It keeps standard slow
start, loss recovery, wire framing, negotiated profiles and defaults for
startup, windows, FEC and pacing unchanged; hot layouts remain identical.

- `src/kcp/congestion/adaptive.zig` replaces the one-segment-per-RTT legacy
  congestion avoidance growth with delay-aware probing. After the configured
  slow-start threshold, an unqueued path grows one segment per ACK while the
  smoothed RTT stays within `max(2 ms, minimum_rtt / 3)` of the path minimum.
  When queue delay crosses that bound, the first observation disables probing
  and reduces the window by one eighth; the window is held while delay persists
  and returns to conservative additive probing when the path drains. Loss
  recovery retains the existing fast/timeout reductions and `increment` rules.
- A bounded RTO cushion (`smoothed_rtt + 40 ms`) applies only for
  congestion-controlled sessions with more than one record in flight. This
  avoids spurious queueing timeouts during bandwidth probing without delaying
  single-record recovery, preserving echo tail behavior.
- The adaptive state is stored in bytes appended to the owned `packet_buffer`
  allocation. `Session`, `Peer` and every audited hot-state size and member
  offset stay unchanged; allocating MTU changes copy the state and capacity-only
  MTU changes keep it in place.
- Optional derived pacing now scales its effective window by
  `ceil((fec_data + fec_parity) / fec_data)` for negotiated FEC. Pacing budgets
  actual FEC wire bytes, so the previous formula throttled FEC data by the
  parity ratio. Plain pacing behavior is unchanged; the explicit rate ceiling
  remains opt-in.

## Verification

- `logs/debug.log`: Debug `test-kcp` 398/398 (394 prior tests plus three
  adaptive congestion/RTO/state tests and one FEC derived-pacing test) and the
  public authenticated FEC echo pass.
- `logs/release.log`: ReleaseFast 402/402 (398 `test-kcp` plus 4 official C
  `interop-kcp` tests), public echo and the optimized native peer build pass.
- `layout.log` and `layout-audit.json` confirm unchanged audited hot layouts:
  Peer 4992, Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry
  48.
- `check.log`: independent checker validates 312 transfers / 26 paired rows,
  zero failed attempts, all raw receipts/checksums, FEC/startup policy
  receipts, resources, relay loss and source/binary provenance.
- Fixed candidate binary: `zig-out/bin/netz-kcp-adaptive-production` SHA256
  `1be3a2c00d4a8666b77443e34d29cbeb79915958c05d0b239a0a26a2a4ff2cfc`
  (manifest and source snapshots beside `results/`). QUIC reference binary is
  the fixed `4f8f80be...` image.

## Matched-startup QUIC qualification

All 312 transfers use native startup `1/2` (matching stock kcp-go's standard
startup), pacing disabled, eight alternating pairs and fixed CPUs. The
comparison remains native KCP versus encrypted established QUIC sessions with
their different security/FEC/pacing semantics explicit in the result metadata.
Host load was 28.8-29.9. Bulk throughput ratios are native/QUIC medians with
paired bootstrap 95% intervals; higher is better for native.

| Condition | Protocol | Native/QUIC MiB/s | Paired ratio (CI95), wins | Outcome |
|---|---|---:|---|---|
| loopback | native_cc | 170.92/63.22 | 2.448 [2.002, 3.314], 8/8 | win |
| loopback | native_fec_cc | 147.23/63.22 | 2.154 [1.628, 2.521], 8/8 | win |
| rtt20 | native_cc | 2.81/3.12 | 0.915 [0.886, 0.944], 0/8 | loss |
| rtt20 | native_fec_cc | 2.83/3.12 | 0.905 [0.885, 0.988], 0/8 | loss |
| rtt20_burst3 | native_cc | 1.63/1.88 | 0.851 [0.824, 1.076], 2/8 | crossing |
| rtt20_burst3 | native_fec_cc | 2.88/1.88 | 1.522 [1.474, 1.818], 8/8 | win |
| rtt20_loss1 | native_cc | 1.94/1.96 | 0.988 [0.852, 1.890], 4/8 | crossing |
| rtt20_loss1 | native_fec_cc | 2.76/1.96 | 1.483 [1.161, 3.099], 8/8 | win |
| rtt20_rate10 | native_cc | 0.77/1.03 | 0.760 [0.742, 0.771], 0/8 | loss |
| rtt20_rate10 | native_fec_cc | 0.64/1.03 | 0.622 [0.617, 0.631], 0/8 | loss |
| rtt20_reorder5 | native_cc | 0.54/0.25 | 2.269 [1.862, 2.777], 8/8 | win |
| rtt20_reorder5 | native_fec_cc | 1.33/0.25 | 5.021 [4.826, 5.578], 8/8 | win |

Compared with the previous matched-startup QUIC evidence (`0.343/0.330` RTT20,
`0.365/0.501` burst3, `0.335/0.529` loss1, `0.678/0.574` rate10 and
`1.099/2.116` reorder5), every impaired bulk row improves substantially.
Loopback stays at 8/8 wins. Echo rows retain 20-26 ms RTT service and improved
loss/burst tails: burst3 p99 is `201.8` vs `367.8 ms` plain and `56.0` vs
`367.8 ms` FEC; loss1 p99 is `51.3` vs `72.3 ms` plain and `45.8` vs
`72.3 ms` FEC; reorder5 p99 is a win or crossing and loopback p99 crosses.
No echo p50 or p99 row is a proven loss.

Retained gaps: rate10 remains a proven loss (`0.760` plain, `0.622` FEC);
RTT20 bulk is a small proven loss (`0.915/0.905`) after improved ramp; burst3
plain and loss1 plain bulk cross parity; FEC rate10 is bounded by the configured
10+3 parity wire ratio against QUIC's no-FEC comparison. The comparison does
not promote a tuned startup, change pacing defaults, or establish industry
leadership; stock-Go production/scaling matrices, FEC adaptation/service,
enabled-pacing CPU/tail costs, wire overhead, security, lifecycle and
current-platform reference gates remain to be requalified or closed in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Reproduce

```sh
zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
zig build test-kcp interop-kcp run-kcp-echo build-kcp-native-peer -Doptimize=ReleaseFast -j3 --summary all
python3 docs/evidence/kcp_leadership/2026-12-20/adaptive-congestion/build_peers.py
python3 tools/interop/kcp/production/quic/run.py zig-out/bin/netz-kcp-adaptive-production zig-out/bin/netz-kcp-pacingfast-qualified-quic-bench --pairs 8 --conditions loopback rtt20 rtt20_loss1 rtt20_rate10 rtt20_burst3 rtt20_reorder5 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/adaptive-congestion/results
python3 tools/interop/kcp/production/quic/check.py docs/evidence/kcp_leadership/2026-12-20/adaptive-congestion/results/results.json
```

## Publication verification

The checkpoint commit `f148dff938` was pulled (already up to date), reverified
after pull with Debug 398/398 plus public echo (`postpull-verify-debug.log`),
ReleaseFast/official-C 402/402 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`) and the independent QUIC checker 312 transfers / 26
rows (`postpull-check.log`), and pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
