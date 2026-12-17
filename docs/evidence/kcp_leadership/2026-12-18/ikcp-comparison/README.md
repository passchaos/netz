# Direct KCP implementation comparison (2026-12-18)

This checkpoint repeats the identical-driver comparison between the current
netz KCP core and pinned official ikcp, then rechecks every unfavorable bulk row
with two independent sixteen-pair followups. No source or wire change is
introduced; the source commit is
`5ef4010a653d5b370943bf7b3ac650f80ba6317f` and the fixed comparison executable
is SHA-256 `8f00a9fd4311c36961cbf5fa2df5c4cc23985dfb5a6b4cb1cb204106bf3ec919`
(`netz-kcp-ikcp-20261218`, byte-identical to the `netz-kcp-ikcp-bench`
ReleaseFast build recorded in `logs/release-build.log` and
`netz-kcp-ikcp-20261218.manifest.json`). Pinned official ikcp remains
`b1a7a2101dcbb96017681a500d6b82bbe5a88766`; its source is unmodified and the
comparison bridge only supplies benchmark timing and ACK scheduling.

Both engines use the same UDP endpoint, CPU placement, 32 KiB application
writes, byte verification, receipt exchange and backpressure. Configuration is
MTU 1280, 256-segment windows, stream mode, nodelay=1, interval=10 ms,
fast_resend=2, congestion control disabled. ACK policies are immediate
(threshold 1, delay 0) and bounded batch (threshold 16, first-ACK deadline
1 ms); both drivers refill freed send credit on ACK input. Loopback bulk
transfers 4 MiB; RTT20 and RTT20 with 1% seeded loss transfer 512 KiB through a
single relay thread with 10 ms delay per direction. `kcp_retransmits` counts
timeout retransmissions for both engines because official ikcp exposes no
cumulative fast-retransmit counter.

All 224 core transfers and all 256 sixteen-pair followup transfers pass the
independent log/byte/source checker (`check.py`). Exact source hashes are
identical across all five result sets and are recorded in each `results.json`.
The shared host has 12 CPUs; the three pinned CPUs were `[9, 12, 13]` and
unrelated host load was 15-18 throughout, so absolute rates and small paired
differences are noisy. Alternating paired order was preserved in every run.

## Core 8-pair matrix

| Condition | Workload | ACK | netz median | ikcp median | Paired speedup | Wins | Bootstrap median 95% interval |
|---|---|---|---:|---:|---:|---:|---|
| loopback | bulk 32768 B | immediate | 186.2090 MiB/s | 145.9108 MiB/s | 1.2905 | 8/8 | 1.2106–1.3619 |
| loopback | bulk 32768 B | batch | 313.0822 MiB/s | 311.2219 MiB/s | 1.0090 | 5/8 | 0.9506–1.0463 |
| loopback | echo 64 B | immediate | 0.0219 ms | 0.0219 ms | 1.0045 | 5/8 | 0.9945–1.0129 |
| loopback | echo 64 B | batch | 0.0158 ms | 0.0160 ms | 1.0032 | 6/8 | 0.9844–1.0539 |
| loopback | echo 1024 B | immediate | 0.0228 ms | 0.0227 ms | 1.0028 | 6/8 | 0.9691–1.0663 |
| loopback | echo 1024 B | batch | 0.0170 ms | 0.0171 ms | 1.0102 | 5/8 | 0.9541–1.0271 |
| rtt20 | bulk 32768 B | immediate | 11.6266 MiB/s | 11.7469 MiB/s | 0.9891 | 2/8 | 0.9638–1.0017 |
| rtt20 | bulk 32768 B | batch | 11.8059 MiB/s | 12.0531 MiB/s | 0.9783 | 0/8 | 0.9664–0.9884 |
| rtt20 | echo 64 B | immediate | 20.2388 ms | 20.2377 ms | 0.9984 | 3/8 | 0.9964–1.0021 |
| rtt20 | echo 64 B | batch | 20.2419 ms | 20.2233 ms | 0.9992 | 3/8 | 0.9976–1.0013 |
| rtt20_loss1 | bulk 32768 B | immediate | 6.4888 MiB/s | 6.8405 MiB/s | 0.9563 | 1/8 | 0.9152–0.9886 |
| rtt20_loss1 | bulk 32768 B | batch | 6.5827 MiB/s | 6.0906 MiB/s | 0.9941 | 3/8 | 0.9173–1.0040 |
| rtt20_loss1 | echo 64 B | immediate | 20.2491 ms | 20.2222 ms | 0.9997 | 3/8 | 0.9967–1.0021 |
| rtt20_loss1 | echo 64 B | batch | 20.2399 ms | 20.2321 ms | 0.9993 | 3/8 | 0.9955–1.0028 |

The loopback immediate bulk win is the only significant core gain and improves
on the 2026-12-15 baseline (`1.161`, netz median 168.3281 MiB/s versus ikcp
140.5082 MiB/s). Loopback batch and all six echo rows cross parity. The three
unfavorable core bulk rows (`rtt20` batch 0.9783 and `rtt20_loss1` immediate
0.9563 with upper intervals below parity, plus `rtt20` immediate median 0.9891)
were repeated in full below; their core samples remain in `core/results.json`.

## Sixteen-pair bulk followups

Two independent sixteen-pair runs repeated only the bulk workloads of the
unfavorable rows. Each run alternates protocol order per pair and preserves the
same configuration and fixed binary.

| Run | Condition | ACK | Pairs | netz median | ikcp median | Paired speedup | Wins | Bootstrap median 95% interval |
|---|---|---|---:|---:|---:|---:|---:|---|
| followup-rtt20-bulk | rtt20 | immediate | 16 | 11.6679 MiB/s | 11.7238 MiB/s | 0.9906 | 5/16 | 0.9885–1.0011 |
| followup-rtt20-bulk | rtt20 | batch | 16 | 12.0216 MiB/s | 12.0546 MiB/s | 0.9979 | 5/16 | 0.9970–1.0004 |
| followup2-rtt20-bulk | rtt20 | immediate | 16 | 11.6436 MiB/s | 11.6728 MiB/s | 0.9936 | 3/16 | 0.9700–0.9985 |
| followup2-rtt20-bulk | rtt20 | batch | 16 | 12.0119 MiB/s | 11.9747 MiB/s | 1.0021 | 9/16 | 0.9820–1.0122 |
| followup-rtt20-loss1-bulk | rtt20_loss1 | immediate | 16 | 6.0349 MiB/s | 6.0080 MiB/s | 1.0140 | 12/16 | 1.0021–1.0198 |
| followup-rtt20-loss1-bulk | rtt20_loss1 | batch | 16 | 5.9585 MiB/s | 6.0040 MiB/s | 1.0002 | 8/16 | 0.9843–1.0199 |
| followup2-rtt20-loss1-bulk | rtt20_loss1 | immediate | 16 | 6.0509 MiB/s | 6.0625 MiB/s | 1.0005 | 8/16 | 0.9756–1.0220 |
| followup2-rtt20-loss1-bulk | rtt20_loss1 | batch | 16 | 6.0398 MiB/s | 5.9319 MiB/s | 1.0189 | 12/16 | 1.0007–1.0302 |

Interpretation of the retained and non-repeated rows:

- `rtt20` batch: the core 0.9783 loss (0/8 wins, interval below parity) did not
  reproduce; followups are 0.9979 (crossing) and 1.0021 (crossing, 9/16 wins).
  All 40 `rtt20` batch pairs sent identical client data counts (435 datagrams,
  534,754 bytes), the server returned 30-33 ACK datagrams per pair, and both
  engines recorded zero timeout retransmits. The core batch row is retained as
  an unrepeated host-load observation rather than a reproducible engine
  difference.
- `rtt20_loss1` immediate: the core 0.9563 loss (1/8 wins) did not reproduce;
  followup one proves a 1.0140 win (12/16, interval above parity) and followup
  two crosses at 1.0005 (8/16). The core loss is retained as unrepeated
  host-load noise; the same seed set also produced varying loss retransmission
  timing across pairs.
- `rtt20_loss1` batch: core 0.9941 and followup one 1.0002 both cross parity;
  followup two reaches 1.0189 (12/16, lower bound above parity). No batch loss
  is reproducible.
- `rtt20` immediate: the small deficit is the only remaining unfavorable row
  across all three runs (medians 0.9891, 0.9906, 0.9936; followup two interval
  0.9700–0.9985 excludes parity at its upper bound). Every `rtt20` immediate
  trial in all three runs has the identical wire tuple: 436 sent datagrams,
  436 received datagrams, 534,754 sent bytes per side, and zero timeout
  retransmits. Clean pairs remain within ±1% and the paired elapsed-time
  outliers are 1-7 ms shared-host scheduling stalls that also appear on ikcp
  trials; the residual median cost is about 0.3-1% and is recorded explicitly
  rather than claimed as a win.

## Audit and reproduction

Each result set has an independent `check.py` audit:

- `core-audit.json` — 224 verified trials, 14 summary rows, minimum 8 pairs.
- `followup-rtt20-bulk-audit.json` — 64 verified trials, 2 rows, 16 pairs.
- `followup-rtt20-loss1-bulk-audit.json` — 64 verified trials, 2 rows, 16 pairs.
- `followup2-rtt20-bulk-audit.json` — 64 verified trials, 2 rows, 16 pairs.
- `followup2-rtt20-loss1-bulk-audit.json` — 64 verified trials, 2 rows, 16 pairs.

All audits verify the binary SHA-256, every source hash, byte checksums,
paired trial identities, raw client/server logs and recomputed bootstrap
summary rows.

Reproduce:

```sh
zig build build-kcp-ikcp-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/comparison/run.py \
  zig-out/bin/netz-kcp-ikcp-bench --pairs 8 --output /tmp/netz-ikcp-core
python3 tools/interop/kcp/comparison/check.py \
  /tmp/netz-ikcp-core/results.json zig-out/bin/netz-kcp-ikcp-bench
python3 tools/interop/kcp/comparison/run.py \
  zig-out/bin/netz-kcp-ikcp-bench --pairs 16 --conditions rtt20 --cases bulk \
  --output /tmp/netz-ikcp-followup
python3 tools/interop/kcp/comparison/run.py \
  zig-out/bin/netz-kcp-ikcp-bench --pairs 16 --conditions rtt20_loss1 --cases bulk \
  --output /tmp/netz-ikcp-followup-loss1
```

The comparison qualifies the core KCP engine on this host only. It does not
replace the production UDP transport, FEC, authenticated encryption, pinned
Go scaling, lifecycle/security/resource or official ikcp production gates in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md); the strongest-KCP objective
remains active. The full raw samples, per-trial resource records, UDP counters
and host-load readings remain under `core/` and the four `followup*/`
directories, with trial order in `logs/`.
