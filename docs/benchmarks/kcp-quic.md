# KCP and QUIC over real UDP

This comparison measures the native `netz.kcp.Session` against
`netz.quic.one_rtt.Connection` with two independent Linux processes. Both use
zio with one executor, the same UDP endpoint implementation, a 1280-byte UDP
payload MTU, a 321,536-byte receive window, and GSO/GRO disabled. The client,
server and optional relay are pinned to separate CPUs. KCP uses stream mode;
QUIC uses one bidirectional reliable STREAM with CUBIC and pacing enabled.

The application verifies every byte and embeds request numbers / bulk byte
offsets in each payload. Bulk timing starts before the first application write
and ends when the client receives the receiver's verified byte-count/checksum
receipt. A final acknowledgment keeps the receiver alive until that receipt
has arrived. Echo timing includes one request and its verified response.
Warmup requests are excluded. This measures completed delivery, not enqueue
speed or sender-only syscall throughput.

The three KCP configurations use the same 256-segment send/receive windows:

| Label | Update interval | Nodelay | Fast resend | Congestion control |
|---|---:|---:|---:|---|
| `kcp` | 100 ms | 0 | 0 | enabled |
| `kcp_fast` | 10 ms | 1 | 2 | enabled |
| `kcp_turbo` | 10 ms | 1 | 2 | disabled |

Each application write forces KCP output; ordinary ACKs follow the update
timer or piggyback on the next write. KCP queues at most 512 segments and waits
for progress at 256 pending segments. This preserves backpressure and the
protocol's own congestion/window behavior. `kcp_turbo` is the common aggressive
`ikcp_nodelay(..., 1, 10, 2, 1)` configuration; it is not the library default.

QUIC retains AES-128-GCM packet encryption, header protection, ACK/recovery,
flow control, CUBIC and pacing. It uses pre-established, distinct directional
test keys. Session/key setup and the untimed READY exchange are excluded, so
these are established-session results. The fixture does not measure TLS
handshake cost or certificate verification. The fixed keys are exclusive to
this benchmark. KCP carries plaintext and provides no built-in authentication.
Consequently, this compares the actual costs of these protocol configurations
and does not claim equivalent security or network fairness with congestion
control disabled.

`loopback` uses direct UDP. `rtt20` adds 10 ms in each direction through a
Python UDP relay; `rtt20_loss1` adds independent seeded 1% datagram loss in each
direction. The relay imposes no bandwidth cap. Its scheduling, copying and
forwarding costs are included in those two conditions. They are controlled
local experiments, not measurements of an actual WAN. Original packet loss
counts and process CPU/RSS observations are preserved with each trial.

Reproduce the full eight alternating rounds:

```sh
zig build bench-kcp-quic -Doptimize=ReleaseFast -- \
  --pairs=8 --output=zig-out/kcp-quic-results
```

Check the resulting matrix against its original peer logs, source hashes,
binary hash, byte-count/checksum receipts and paired statistics:

```sh
zig build build-kcp-quic-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/check_results.py \
  zig-out/kcp-quic-results/results.json zig-out/bin/netz-kcp-quic-bench
```

The checker rejects altered checksums, missing protocol/round pairs and
incorrect summary values. It requires at least eight pairs by default.

Run the smaller functional check:

```sh
zig build bench-kcp-quic -Doptimize=ReleaseFast -- --quick --pairs=1
```

The full matrix uses 300 measured + 30 warmup echo requests on loopback,
60 measured + 5 warmup echo requests through the relay, 4 MiB loopback bulk
transfers and 512 KiB relay bulk transfers, with 32 KiB application writes.
Each condition/workload runs all four protocols eight times, reversing their
order each round. Summary ratios use the QUIC result from the same round;
latency ratios below 1 and throughput ratios above 1 favor KCP. Echo p99 is
calculated within each trial and the table reports the median of those trial
p99 values. Sixty requests give a coarse tail estimate through the relay.

`sent_bytes`/`received_bytes` and the summary's
`wire_bytes_per_application_byte` count UDP payload bytes, excluding IP/UDP
headers. They cover the entire session (READY, warmup, workload, final
acknowledgment and protocol ACKs). Process CPU/RSS also covers startup and
warmup. The timed application transfer and full-session traffic/resource
observations therefore have different scopes.

The raw logs, source hashes, binary hash, load observations, exact checksums,
per-round results and generated summary are preserved in the linked evidence.
On this shared host, rely on alternating ratios and per-round wins; absolute
rates vary with background load. The matrix below passed the independent raw-log, source/binary-hash,
checksum and pairing audit.

## Measured results on 2026-12-15

[Raw results and verification](../evidence/kcp_quic/2026-12-15/README.md) contain
224 successful transfers and 28 summary rows, with eight rounds per row.
The host was Linux aarch64 (Tegra kernel), with client/server/relay on CPUs
9/10/11. The one-minute load rose from 12.13 to 17.98; these are observations
from a loaded shared host, not stable capacity estimates.

| Workload | `kcp` | `kcp_fast` | `kcp_turbo` | QUIC |
|---|---:|---:|---:|---:|
| Loopback 64 B echo p50 (us) | 15.472 | 15.389 | 15.399 | 26.255 |
| Loopback 1024 B echo p50 (us) | 16.300 | 16.338 | 16.370 | 27.083 |
| 20 ms RTT 64 B echo p50 (ms) | 20.184 | 20.190 | 20.181 | 20.228 |
| 20 ms RTT + 1% loss echo p50 (ms) | 20.312 | 20.246 | 20.214 | 20.285 |
| Loopback 4 MiB transfer (MiB/s) | 0.175 | 2.041 | 30.831 | 84.637 |
| 20 ms RTT 512 KiB transfer (MiB/s) | 0.053 | 0.317 | 10.182 | 2.996 |
| 20 ms RTT + 1% loss 512 KiB transfer (MiB/s) | 0.030 | 0.169 | 4.510 | 1.976 |

| 64 B echo p99, median across eight trials (ms) | `kcp` | `kcp_fast` | `kcp_turbo` | QUIC |
|---|---:|---:|---:|---:|
| 20 ms RTT | 21.297 | 22.675 | 23.091 | 25.484 |
| 20 ms RTT + 1% loss | 185.502 | 56.620 | 55.931 | 67.809 |

- KCP's loopback echo p50 was about 40-42% lower in the paired comparisons;
  all eight rounds favored every KCP configuration. This includes the costs
  of the plaintext KCP and encrypted QUIC implementations used here.
- QUIC's loopback bulk throughput was about 2.74x `kcp_turbo`; every round
  favored QUIC. The 256-segment window and 10 ms ACK cadence explain the
  roughly 30.8 MiB/s ceiling observed for this KCP configuration.
- On the 20 ms relay, `kcp_turbo` beat QUIC bulk throughput in all eight rounds:
  median paired ratios were 3.39x without loss and 2.28x with loss. It bypasses
  congestion control and fills its window immediately, while QUIC retains
  CUBIC/pacing. These short-transfer results do not establish behavior under
  bottleneck contention or over longer WAN transfers.
- With 20 ms RTT, echo p50 differences were below 0.3% and should be treated as
  neutral under this host load. Standard KCP showed a longer tail under loss;
  the fast configurations reduced recovery delay. Relay p99 uses only 60
  requests per trial, so it is a coarse tail observation.

The relay's loss policy was 1%; the completed loss matrix recorded 225 dropped
out of 24,364 observed datagrams (0.924%). The no-loss relay recorded zero drops
out of 23,552 datagrams. KCP's standard/fast congestion-controlled bulk rates
are retained in full rather than omitted from the comparison. The results
show why the traffic shape and KCP tuning must accompany a performance claim.

## Current authenticated runtime comparison (2026-12-19)

[Current results, exact binaries and independent verification](../evidence/kcp_quic/2026-12-19/README.md)
cover 312 completed authenticated-runtime transfers across six links and 224
completed core transfers. Both native profiles retain congestion control; one
uses default 10+3 FEC. The current native image includes confirmed compact
receive capacity (`49211fea43`), and QUIC includes safe STREAM packet-number
width growth (`b114dff3f7`).

| Completed bulk, MiB/s | Native KCP | Native KCP + FEC | QUIC |
|---|---:|---:|---:|
| Loopback, 4 MiB | 226.885 | 183.097 | 85.892 |
| RTT20, 512 KiB | 1.114 | 1.066 | 3.308 |
| RTT20 + 1% loss | 0.680 | 0.999 | 2.005 |
| RTT20 + 10 Mbit/s cap | 0.704 | 0.593 | 1.031 |
| RTT20 + burst3 | 0.705 | 1.051 | 1.973 |
| RTT20 + reorder5 | 0.323 | 0.607 | 0.242 |

The paired intervals establish native throughput wins on loopback and reorder5.
QUIC wins on clean RTT20, capped bandwidth and burst loss. The FEC loss1
interval crosses parity despite a lower native median. Native loopback 64-byte
p50 is 17.838/18.186 us versus QUIC 25.297 us; loss1 p99 is 50.004/44.671 ms
versus QUIC 67.027 ms. No-FEC loopback p99 crosses parity.

Native KCP uses AES-256-GCM with PSK/X25519 setup; QUIC uses AES-128-GCM,
header protection, CUBIC/pacing and pre-established test keys. TLS is excluded.
Application timing excludes setup; CPU/RSS/wire cover full processes, warmup
and native close/drain. The shared-host load and coarse 60-request relay tails
limit absolute-capacity claims. Full paired uncertainty, process RSS sampling,
failed attempts and rejected pre-compact-incompatible candidates remain in the
linked evidence.
