# Concurrent reader fix: complete stock-Go matrix

Pinned stock kcp-go f7d332cad5a5abc5ded9bc02f89f81803ffff866, Go 1.27.3.
AES-256-GCM, MTU 1280, windows 256, interval 10 ms, nodelay 1, fast resend 2,
immediate ACKs and congestion enabled. FEC remains 10+3, native all-parity 5 ms
partial groups versus Go stock 500 ms/full groups; native 44/11-byte framing
versus Go 28/8 remains explicit.

All 384 transfers / 32 rows pass completion/checksum/resource qualification.
Eight alternating rounds, CPUs 7/8, one executor, N1/8/64/256, payload 64/1024,
FEC off/on. All raw logs, exact source/binary manifests, outliers, CPU and verified
process-specific RSS remain in results.json. Native shared clients use one socket;
native isolated and Go clients use one per peer. All servers use a shared socket.
Throughput intervals exceed parity in 30/32 rows, which does not mean all latency,
resource or service gates pass.

| Payload | FEC | Native shape | Native MiB/s | Go MiB/s | Paired ratio | 95% interval | Native p99 ms | Go p99 ms |
|---|---|---|---:|---:|---:|---|---:|---:|
| 64 | False | native_shared | 5.138 | 3.043 | 1.701 | 1.677-1.726 | 3.357 | 7.077 |
| 64 | False | native_isolated | 4.264 | 3.043 | 1.410 | 1.398-1.425 | 43.593 | 7.077 |
| 64 | True | native_shared | 2.143 | 2.416 | 0.884 | 0.865-0.898 | 8.247 | 10.504 |
| 64 | True | native_isolated | 3.135 | 2.416 | 1.296 | 1.263-1.313 | 41.778 | 10.504 |
| 1024 | False | native_shared | 58.486 | 37.655 | 1.558 | 1.492-1.562 | 4.702 | 10.633 |
| 1024 | False | native_isolated | 51.300 | 37.655 | 1.364 | 1.355-1.371 | 47.259 | 10.633 |
| 1024 | True | native_shared | 22.273 | 29.932 | 0.744 | 0.739-0.762 | 12.836 | 13.733 |
| 1024 | True | native_isolated | 30.991 | 29.932 | 1.035 | 1.024-1.054 | 51.176 | 13.733 |

N256 shared FEC remains slower: 64-byte ratio 0.884, CI [0.865, 0.898];
1024-byte ratio 0.744, CI [0.739, 0.762], 22.273 versus 29.932 MiB/s.
The latter CPU is 2.206 versus 1.502 seconds. Isolated 1024/FEC has a proven
throughput gain 1.035, CI [1.024, 1.054], but tail remains 51.176 versus 13.733 ms.
The two shared FEC failures and isolated tail gaps remain part of the full goal.

Independent full native (256) and 4 MiB (64) comparisons demonstrate no
statistically significant regression after retaining all initial slow candidates.
All concurrency/queue/instance/cancel/source tests pass in this checkpoint.
Protection-policy/rate/scheduling/security/resource/platform and every original
industry-leading acceptance gate remain required; the goal stays active.
