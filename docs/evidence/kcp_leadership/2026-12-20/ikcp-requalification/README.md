# Current official ikcp reference requalification (2026-12-20)

This checkpoint requalifies the core KCP engine against pinned official ikcp on
the current tree after the ACK receipt, adaptive congestion, FEC and
receive-batch ACK changes, and repairs the comparison harness so it can build
and finish lossy teardown reliably.

## Harness changes

- `tools/interop/kcp/comparison/transport.zig` now provides the unsupported OOB
  interface methods (`writeReliable`, `readReliable`, `sendOob`,
  `readOobWithTimeout`, `maxOobSize`) required by the shared workload after it
  gained OOB mode. The official ikcp comparison still runs only echo/bulk;
  OOB mode is rejected with `DatagramsUnsupported` because `maxOobSize` is 0.
- The first core run timed out on `rtt20_loss1/echo/netz_batch`: the server
  read the final client `0x7f` teardown marker and exited, while the client's
  teardown ACK was lost in the seeded 1% relay. The failure and its 170
  completed trials are preserved in `attempt1-timeout/` and
  `logs/core-attempt1-timeout.log`. The client `drain` now bounds its
  post-workload wait to 250 ms while still allowing retransmission and ACK
  progress; teardown is outside the measured latency/throughput window and the
  server path is unchanged. The fixed executable completes all four runs with
  zero failures.

## Binary and verification

- Comparison executable: `zig-out/bin/netz-kcp-ikcp-bench`, SHA-256
  `9fe29bd44dacca57512d8b096fb614db6ac031d3259a5c522e0ce3f02b778766`,
  ReleaseFast build log `logs/release-build.log`; manifest
  `netz-kcp-ikcp-20261220.manifest.json`.
- Independent `tools/interop/kcp/comparison/check.py` audits all four result
  sets against raw peer logs, byte checksums, source hashes and the binary
  hash:
  - `core-audit.json`: 224 verified trials, 14 summary rows, 8 pairs
  - `followup-rtt20-bulk-audit.json`: 64 verified trials, 2 rows, 16 pairs
  - `followup-rtt20-loss1-bulk-audit.json`: 64 verified trials, 2 rows, 16 pairs
  - `followup-loopback-echo-audit.json`: 128 verified trials, 4 rows, 16 pairs
- Both engines use identical UDP sockets, CPUs `[9,12,13]`, 32 KiB writes,
  byte verification, receipt exchange and backpressure; MTU 1280, 256-segment
  windows, stream mode, nodelay=1, interval=10 ms, fast_resend=2, congestion
  control disabled, immediate (1/0) and batch (16/1 ms) ACK policies. Host load
  was high (32-38).

## Results

Core 8-pair matrix:

| Condition | Workload | ACK | netz median | ikcp median | Paired ratio | Wins | Bootstrap 95% interval |
|---|---|---|---:|---:|---:|---:|---|
| loopback | bulk 32768 | immediate | 149.0378 MiB/s | 128.7301 MiB/s | 1.0539 | 7/8 | 1.0165–1.3210 |
| loopback | bulk 32768 | batch | 259.4979 MiB/s | 264.6234 MiB/s | 1.1780 | 5/8 | 0.4895–1.4863 |
| loopback | echo 64 | immediate | 0.0213 ms | 0.0211 ms | 0.9940 | 3/8 | 0.9883–1.0076 |
| loopback | echo 64 | batch | 0.0150 ms | 0.0152 ms | 1.0006 | 4/8 | 0.9833–1.0118 |
| loopback | echo 1024 | immediate | 0.0221 ms | 0.0220 ms | 0.9908 | 1/8 | 0.9776–0.9996 |
| loopback | echo 1024 | batch | 0.0163 ms | 0.0164 ms | 1.0096 | 5/8 | 0.9939–1.0218 |
| rtt20 | bulk 32768 | immediate | 10.4811 MiB/s | 10.9691 MiB/s | 0.9643 | 2/8 | 0.9524–1.0204 |
| rtt20 | bulk 32768 | batch | 11.4781 MiB/s | 11.4147 MiB/s | 0.9959 | 4/8 | 0.9420–1.0570 |
| rtt20 | echo 64 | immediate | 20.4274 ms | 20.5500 ms | 1.0058 | 6/8 | 1.0000–1.0139 |
| rtt20 | echo 64 | batch | 20.5866 ms | 20.5639 ms | 0.9998 | 4/8 | 0.9943–1.0036 |
| rtt20_loss1 | bulk 32768 | immediate | 6.4265 MiB/s | 6.5139 MiB/s | 0.9823 | 3/8 | 0.9319–1.0460 |
| rtt20_loss1 | bulk 32768 | batch | 5.9218 MiB/s | 5.9309 MiB/s | 1.0017 | 4/8 | 0.9639–1.1247 |
| rtt20_loss1 | echo 64 | immediate | 20.5374 ms | 20.5089 ms | 1.0013 | 5/8 | 0.9920–1.0106 |
| rtt20_loss1 | echo 64 | batch | 20.4465 ms | 20.4243 ms | 0.9991 | 3/8 | 0.9941–1.0039 |

Followup rows:

- `loopback/echo/1024/immediate` core loss `0.9908 [0.9776,0.9996]` did not
  repeat: 16-pair followup `1.0001 [0.9941,1.0073]`, 8/16 wins. All four
  16-pair loopback echo rows cross parity (0.9986-1.0012).
- `rtt20/bulk/immediate` followup `0.9927 [0.9719,1.0243]`, 7/16; batch
  followup `0.9792 [0.9672,1.0372]`, 7/16. Both intervals cross parity; the
  small residual median cost is retained under the high host load.
- `rtt20_loss1/bulk/immediate` followup `1.0163 [0.9930,1.0379]`, 11/16;
  batch followup `1.0187 [1.0007,1.0455]`, 12/16 proven win. Core immediate
  crossing `0.9823 [0.9319,1.0460]` did not persist.
- Loopback bulk immediate remains a proven core gain (1.0539, 7/8); loopback
  bulk batch has a wide crossing interval under host outliers and is not
  claimed as a gain. `rtt20/echo/64/immediate` is a small proven win
  (1.0058 [1.00003,1.0139], 6/8); other echo rows cross parity.

## Retained gaps

No production source, wire format, profile or default changed; this checkpoint
is reference qualification plus harness repair. Retained gaps are the small
rtt20/rtt20_loss1 bulk immediate/batch median deficits (crossing intervals),
loopback bulk batch host variance and crossing intervals, and the broader
production/QUIC/pacing/security/lifecycle gates in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md). The strongest-KCP objective
remains active.

## Reproduce

```sh
zig build build-kcp-ikcp-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/comparison/run.py zig-out/bin/netz-kcp-ikcp-bench --pairs 8 --output /tmp/netz-ikcp-core
python3 tools/interop/kcp/comparison/check.py /tmp/netz-ikcp-core/results.json zig-out/bin/netz-kcp-ikcp-bench
python3 tools/interop/kcp/comparison/run.py zig-out/bin/netz-kcp-ikcp-bench --pairs 16 --conditions rtt20 --cases bulk --output /tmp/netz-ikcp-rtt20
python3 tools/interop/kcp/comparison/run.py zig-out/bin/netz-kcp-ikcp-bench --pairs 16 --conditions rtt20_loss1 --cases bulk --output /tmp/netz-ikcp-loss1
python3 tools/interop/kcp/comparison/run.py zig-out/bin/netz-kcp-ikcp-bench --pairs 16 --conditions loopback --cases echo --output /tmp/netz-ikcp-echo
```

## Publication verification

The checkpoint commit `8217bdcc44` was pulled (already up to date), rebuilt
after pull to the same binary SHA-256
`9fe29bd44dacca57512d8b096fb614db6ac031d3259a5c522e0ce3f02b778766`, reverified
with Debug 407/407 and ReleaseFast/official-C 411/411 plus public echo, and all
four independent comparison checkers (`postpull-*-audit.json`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
