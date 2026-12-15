# Direct KCP implementation comparison

The full user objective remains open: core and production UDP transport,
connection management, FEC and authenticated encryption, with demonstrated
cross-implementation functionality and performance leadership.

The first direct baseline uses the same UDP endpoint, CPU placement, 32 KiB
application writes, byte verification, receipt exchange and backpressure for
netz and pinned official ikcp. Both use MTU 1280, 256-segment windows, stream
mode, nodelay=1, interval=10 ms, fast_resend=2, and congestion control disabled.
Two ACK policies are tested: immediate (threshold 1) and bounded batch
(threshold 16, first-ACK deadline 1 ms). Both drivers refill freed send credit
on ACK input. The reference bridge supplies timing/ACK scheduling without
modifying official ikcp sources.

`895f38dba` contains the new native ACK-only and bounded scheduling APIs.
Benchmark files were measured from the working tree and their exact source
hashes are recorded in `core/results.json`. The fixed executable is identified
by SHA-256 in that file. This run contains 224 byte-verified transfers with
eight alternating paired rounds for each scenario and policy.

The previous 30.8 MiB/s result used 10 ms scheduled ACKs and a different
send-pump policy. These new rates demonstrate a better configured driver;
they do not constitute a pure hot-path-code speedup under unchanged workload.

| Condition | Workload | ACK | netz median | ikcp median | Paired speedup | Wins | Bootstrap median 95% interval |
|---|---|---|---:|---:|---:|---:|---|
| loopback | bulk 32768 B | immediate | 168.3281 MiB/s | 140.5082 MiB/s | 1.161 | 7/8 | 1.050–1.333 |
| loopback | bulk 32768 B | batch | 306.7565 MiB/s | 279.5054 MiB/s | 1.030 | 4/8 | 0.786–1.329 |
| loopback | echo 64 B | immediate | 0.0211 ms | 0.0211 ms | 0.997 | 3/8 | 0.973–1.008 |
| loopback | echo 64 B | batch | 0.0147 ms | 0.0146 ms | 0.996 | 2/8 | 0.985–1.024 |
| loopback | echo 1024 B | immediate | 0.0217 ms | 0.0218 ms | 1.007 | 5/8 | 0.991–1.020 |
| loopback | echo 1024 B | batch | 0.0158 ms | 0.0160 ms | 1.011 | 6/8 | 0.995–1.019 |
| rtt20 | bulk 32768 B | immediate | 10.6916 MiB/s | 10.9707 MiB/s | 1.011 | 5/8 | 0.945–1.043 |
| rtt20 | bulk 32768 B | batch | 11.9043 MiB/s | 11.8906 MiB/s | 1.003 | 5/8 | 0.943–1.054 |
| rtt20 | echo 64 B | immediate | 20.2971 ms | 20.2938 ms | 0.999 | 3/8 | 0.995–1.001 |
| rtt20 | echo 64 B | batch | 20.3245 ms | 20.3524 ms | 1.002 | 5/8 | 0.998–1.004 |
| rtt20_loss1 | bulk 32768 B | immediate | 6.9179 MiB/s | 6.8110 MiB/s | 1.001 | 4/8 | 0.984–1.050 |
| rtt20_loss1 | bulk 32768 B | batch | 5.9517 MiB/s | 6.8004 MiB/s | 0.983 | 3/8 | 0.933–1.020 |
| rtt20_loss1 | echo 64 B | immediate | 20.3280 ms | 20.3516 ms | 0.998 | 3/8 | 0.997–1.010 |
| rtt20_loss1 | echo 64 B | batch | 20.3371 ms | 20.3689 ms | 1.000 | 6/8 | 0.999–1.003 |

Only immediate-ACK loopback bulk establishes a gain in this run (median paired
speedup 1.16, seven of eight wins, interval above parity). All other intervals
cross parity; they are not proven wins. The shared host's one-minute load was
22.11 before and 21.19 after. Absolute rates and marginal rankings require
additional controlled runs. kcp-go, full production transport, congestion
modes, bandwidth contention, multi-session and resource-scale gates remain
required by [the acceptance contract](../../../kcp/ACCEPTANCE.md).

Reproduce:

```sh
zig build bench-kcp-ikcp -Doptimize=ReleaseFast -- --pairs=8
zig build build-kcp-ikcp-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/comparison/check.py \
  zig-out/kcp-ikcp-comparison/results.json zig-out/bin/netz-kcp-ikcp-bench
```

[Raw results](core/results.json), [trial order](core.log), and
[independent audit](core-audit.json) retain all samples, CPU/RSS observations,
UDP counters and losses. `kcp_retransmits` in this comparison counts timeout
retransmissions for both engines; official ikcp exposes no cumulative fast
retransmit counter.
