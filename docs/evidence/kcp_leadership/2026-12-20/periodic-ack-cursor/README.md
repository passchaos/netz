# Preserve the cumulative receive cursor of queued ACKs

Three in-order PUSHes produce ACKs with cumulative cursors `1, 2, 3`. The
ACK-only flush sent those values. The periodic flush sent `3, 3, 3` because
it copied the current receive cursor into every ACK. The sender then
retired all three records on the first ACK and counted one cumulative
advance. The other two ACKs could no longer match their retired records
for RTT sampling.

Both flush paths now use the same ACK writer. It copies the arrival-time
cursor with each sequence and timestamp. PUSH and window-control records
advertise the current receive cursor. The test advances the timer to the
periodic flush one millisecond before the delayed ACK deadline. At the first
ACK, the old implementation produced `3` where the test expected `1`.
The updated test also exercises the ACK-only route. [Regression output](logs/periodic-ack-before.log)

## Startup experiments

The previous checkpoint's `0.814×` plain and `0.731×` FEC bulk results
against QUIC on `rtt20_rate10` motivated two independent startup experiments.
All transfers completed 512 KiB with pacing disabled and the normal
authenticated UDP transport on Linux/aarch64.

- **Configuration screen.** One fixed ReleaseFast binary ran five startup
  policies in alternating order across four link conditions, both congestion
  profiles and four seeds. On `rtt20_rate10`, 10/64 incurred 28–42 plain and
  24–40 FEC retransmissions per transfer. Each of those trials recorded zero
  relay queue drops. The 1/2 baseline had zero retransmissions in all eight
  rate-limited trials. [160 trials and original receipts](startup-screen.tar.gz)
- **Small-window probe.** A Debug prototype opened the window by four
  segments per qualifying ACK while the window was at most six and the
  connection had seen zero retransmissions. Both images used 1/2 startup.
  The prototype reduced throughput in the plain capped-link case. The
  released source uses the existing congestion algorithm. [128 alternating trials, 32 preliminary runs and build logs](probe-debug.tar.gz)

The ratios below are candidate throughput divided by baseline throughput
with a paired bootstrap 95% interval. Each row uses eight pairs.

| Condition | Profile | Ratio and 95% interval | Wins |
|---|---|---:|---:|
| RTT20 at 10 Mbit/s | Plain | 0.951 [0.940, 0.991] | 1/8 |
| RTT20 at 10 Mbit/s | FEC | 1.037 [1.001, 1.073] | 6/8 |
| RTT20 | Plain | 1.022 [1.016, 1.062] | 7/8 |
| RTT20 | FEC | 1.013 [0.996, 1.049] | 6/8 |
| RTT20 with 1% loss | Plain | 1.049 [0.948, 1.279] | 5/8 |
| RTT20 with 1% loss | FEC | 1.229 [1.049, 1.294] | 7/8 |
| RTT20 with burst loss | Plain | 1.088 [0.959, 1.127] | 6/8 |
| RTT20 with burst loss | FEC | 1.027 [0.985, 1.040] | 6/8 |

`startup-inputs.json` pins the baseline and records the probe patch and
archive checksums. `check_startup.py` verifies peer receipts, startup
settings, pacing state, transfer checksums and paired coverage. The screen
used the ReleaseFast binary from the
[clean partial parity checkpoint](../clean-partial-zero/README.md).

## Official ikcp comparison

Debug passed 417 tests. ReleaseFast passed 421 tests, including the four
official C interoperability tests. The public authenticated FEC echo
completed in both modes. [Debug log](logs/debug.log) · [ReleaseFast log](logs/release.log)

The same-driver ReleaseFast matrix verified 224 echo and bulk transfers
across 14 rows. Loopback immediate bulk was `1.096 [1.014, 1.247]` with
8/8 wins. RTT20 batch bulk was `0.9856 [0.9206, 0.9998]` with 1/8 wins.
The other 12 intervals included parity. The 16-pair follow-up was
`0.998 [0.967, 1.041]` in batch mode and `1.027 [0.987, 1.071]` in immediate
mode. A separate 16-pair comparison using the recorded previous benchmark
image as baseline found a batch throughput ratio of
`1.000 [0.985, 1.006]` with 8/16 wins. The three experiments used the same
MTU and stream workload, with load averages of 23.6–27.4 at the recorded
endpoints. [Peer receipts and results](ikcp-results.tar.gz)

## Reproduce

```sh
zig build test-kcp run-kcp-echo -Doptimize=Debug -j3 --summary all
zig build test-kcp interop-kcp run-kcp-echo build-kcp-ikcp-bench -Doptimize=ReleaseFast -j3 --prefix zig-out/kcp-periodic-ack/release --summary all
taskset -c 1,2,7,8 python3 tools/interop/kcp/comparison/run.py zig-out/kcp-periodic-ack/release/bin/netz-kcp-ikcp-bench --pairs 8 --output zig-out/kcp-periodic-ack/replay
python3 tools/interop/kcp/comparison/check.py zig-out/kcp-periodic-ack/replay/results.json zig-out/kcp-periodic-ack/release/bin/netz-kcp-ikcp-bench
python3 docs/evidence/kcp_leadership/2026-12-20/periodic-ack-cursor/check_startup.py
```

The `ikcp-results.tar.gz` archive contains `ikcp/`, `ikcp-rtt20/` and
`ack-direct/` with their peer logs and result files. Extract it to a
separate directory to run `comparison/check.py` on either ikcp result.

## Publication

Commit `769cb63495` was pulled, reverified and pushed to
`kcp-notification-policy`. The post-pull checks confirm 417 Debug tests,
421 ReleaseFast tests, two public FEC echo runs and a byte-identical ikcp
benchmark executable. The archives passed checks against 288 startup
trials, 288 official comparison transfers and 32 direct transfers.
[Publication receipt](publication.json)
