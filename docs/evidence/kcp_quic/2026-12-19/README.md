# KCP and QUIC: current Linux/aarch64 comparison

The current published KCP transport and repaired QUIC fixture complete 312 verified transfers over six link profiles, with eight alternating rounds on fixed CPUs 1/2/3 and an independent resource observer on CPU 0. The independent checker validates all original peer logs, numbered byte/checksum receipts, complete pairing, FEC settings and actual binary/source identities. See [verification](runtime-current/verification.json) and [full results](runtime-current/results.json).

KCP includes the authenticated compact receive-capacity fix published as `49211fea43570267a85921b57a00bb19a3f5a5fe`. Its frozen production image is `14798e10163bace0801938aebaa189859df102e97ec5c922b2d2c924f682bdf6`. QUIC includes automatic STREAM packet-number growth headroom from `b114dff3f7cd4949f83278df4ff520274046ac1c`; its frozen image is `45b1195298d7c6c6ca8c28ca30093941486ec356a553f97a990890eb0a628f1b`. Recorded base revisions and patches reconstruct the exact native source in `runtime-current/native-source-snapshots/`.

Both profiles enable congestion control and use a 1280-byte UDP limit. KCP uses immediate ACKs, 256-segment windows, RTT-aware recovery and AES-256-GCM with a PSK/X25519 handshake; FEC is off or 10+3 with the default protection policy. QUIC uses AES-128-GCM/header protection, one reliable bidirectional STREAM, CUBIC/pacing and 321536-byte flow-control windows. QUIC uses directional test keys and excludes TLS/certificate setup. These are distinct measured configurations.

## Completed bulk throughput

Values are medians in MiB/s. Loopback transfers are 4 MiB; relay transfers are 512 KiB. Every application write is 32 KiB, and timing ends after the receiver verifies all bytes and returns its checksum receipt.

| Link | KCP, FEC off | KCP, FEC 10+3 | QUIC |
|---|---:|---:|---:|
| Loopback | 226.885 | 183.097 | 85.892 |
| 20 ms RTT | 1.114 | 1.066 | 3.308 |
| 20 ms RTT + 1% loss | 0.680 | 0.999 | 2.005 |
| 20 ms RTT + 10 Mbit/s cap | 0.704 | 0.593 | 1.031 |
| 20 ms RTT + 3-record bursts | 0.705 | 1.051 | 1.973 |
| 20 ms RTT + up to 5 ms reorder | 0.323 | 0.607 | 0.242 |

Paired throughput ratios favor KCP above one. Loopback wins are 2.640 [2.632, 2.800] without FEC and 2.132 [2.110, 2.254] with FEC. Reorder wins are 1.354 [1.287, 1.432] and 2.535 [2.297, 2.610]. Both KCP profiles lose on clean RTT20, capped bandwidth and burst loss. The FEC loss1 median is lower, but its 0.524 [0.363, 1.097] interval crosses parity; that row is uncertain. Other adverse rows remain in the complete results.

## Echo and resource observations

64-byte loopback echo p50 is 17.838 us without FEC and 18.186 us with FEC, versus QUIC 25.297 us. Both paired p50 intervals favor KCP. Without FEC, loopback p99 crosses parity. At RTT20/loss1, echo p99 is 50.004/44.671 ms versus QUIC 67.027 ms, with paired gains 1.347 [1.323, 1.463] and 1.497 [1.227, 1.970]. Relay p99 uses only 60 measured requests per trial and is a coarse tail observation.

CPU, 0.5 ms sampled process high-water RSS and UDP payload bytes cover the full process/session, including setup, warmup, native close and its 500 ms receive drain. QUIC termination only flushes pending ACKs. Application latency/bulk timing excludes setup and drain. These scopes and termination differences are preserved. The shared-host one-minute load changed from 19.06 to 15.50; absolute rates are observations rather than stable capacity estimates.

## Core, baseline and retained attempts

- [Current core comparison](core-refresh-fixed/results.json): 224 completed transfers, 28 summary rows; [independent audit](core-refresh-fixed/verification.json) checks exact three-link/seven-workload coverage, retains 2392 source hashes and verifies production/driver inputs from the experiment snapshot, identifying test-only source additions separately. Core KCP is plaintext and QUIC is encrypted. [Paired uncertainty](core-refresh-fixed/paired-statistics.json) retains all 21 KCP rows.
- [Published RTT-aware native baseline](runtime-published/results.json): 312 verified transfers; its manifest records source `78b61005` plus the exact runtime patch, and its published image is `84294120c7a4867b435f6dda53239defd185f1beea4ec2b811b5c44d43a72b92`. [Audit](runtime-published/verification.json) and reconstructed sources preserve its actual build.
- [Rejected MTU candidate](runtime-six-link-fixed/results.json): 312 internally successful transfers, but [adoption status](runtime-six-link-fixed/adoption-status.json) rejects it for pre-compact FEC incompatibility. Current results use the published confirmed-capacity replacement.
- `core-refresh/` retains 203 completed trials and QUIC loss1 bulk pair 3 failing with `DatagramTooLarge`. `quic-debug-probe/` reproduces the same retransmission failure. The fixed image passes sixteen loss1 bulk recovery probes in `stream-budget/recovery-probe/`.
- `runtime-six-link/` retains the original short-process RSS sampling gap and its 203 completed trials. `runtime-six-link-sampled/` retains the subsequent QUIC failure. Both interrupted attempts include status records; no failed or adverse trial is erased.

## Verification and reproduction

The current KCP publication passes 342 Debug and 346 ReleaseFast/official-C tests, twelve independent crypto vectors, all 73 original hot offsets/six sizes, and 2240 independently audited qualification transfers. The QUIC STREAM regression fails before the fix and passes afterward for two-, three- and four-byte packet numbers. Full QUIC Debug passes 1231 tests with two skips. Seven real-log auditor cases verify complete receipts and reject omitted/duplicate trials, forged checksums, altered logs, fabricated summaries and smoke promotion.

The initial full QUIC ReleaseFast build exposes six missing Vail ARM64 alternate symbols. The consumer build adds those kernels and converts Ed25519 page relocations to ELF. The repaired full ReleaseFast gate passes 1231/1233 tests with two skips in `stream-budget/release-linked.log`. Ed25519/P256 oracle tests pass 2/2 in Debug and ReleaseFast, including changed-message rejection. Post-pull audits verify all 312 current and 224 core trials, and all seven auditor tests pass. `publication-checkpoint.json` identifies the successful publication sequences.

```sh
zig build build-kcp-native-peer build-kcp-quic-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/production/quic/run.py \
  zig-out/bin/netz-kcp-native-peer zig-out/bin/netz-kcp-quic-bench \
  --cpus 1 2 3 --pairs 8 --output zig-out/kcp-runtime-quic
python3 tools/interop/kcp/production/quic/check.py zig-out/kcp-runtime-quic/results.json
python3 tools/interop/kcp/production/quic/check_test.py zig-out/kcp-runtime-quic/results.json
```

The commands reproduce these workload profiles with freshly built images; the recorded manifests and hashes identify the exact measured historical images.

The full strongest-KCP objective remains active under [ACCEPTANCE.md](../../../kcp/ACCEPTANCE.md). Remaining delayed/burst/capped throughput gaps and original pacing/adaptation, security, lifecycle and parser/resource requirements are not completed by these comparisons.
