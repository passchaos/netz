# Prompt UDP batch: complete stock-Go scaling comparison

Pinned stock kcp-go `f7d332cad5a5abc5ded9bc02f89f81803ffff866`, Go 1.27.3,
AES-256-GCM, MTU 1280, windows 256, interval 10 ms, nodelay 1, fast resend 2,
immediate ACKs, congestion enabled, FEC 10+3. Native framing adds 44/11 bytes
versus Go 28/8. Native partial groups retain the original 5 ms deadline and all
three parity shards. Go retains its stock 500 ms/full-group policy. These
service and framing differences remain explicit, including all unfavorable rows.

All 384 transfers and 32 paired rows pass the independent qualification checker:
eight alternating rounds, N=1/8/64/256, payload 64/1024, FEC off/on, native
shared/isolated endpoints, one executor, CPUs 7/8. All raw logs, fixed hashes,
source patches, checksums, verified completion timing and process-specific RSS
observations remain in results.json. Throughput intervals exceed parity in
29/32 rows. This does not imply winning every latency/resource/service gate.

The N256 rows remain the key limitation:

| Payload | FEC | Native shape | Native MiB/s | Go MiB/s | Paired ratio | 95% interval | Native p99 ms | Go p99 ms |
|---|---|---|---:|---:|---:|---|---:|---:|
| 64 | False | native_shared | 4.948 | 2.772 | 1.758 | 1.661-1.869 | 3.444 | 8.846 |
| 64 | False | native_isolated | 4.112 | 2.772 | 1.485 | 1.462-1.543 | 42.674 | 8.846 |
| 64 | True | native_shared | 1.562 | 2.379 | 0.667 | 0.644-0.710 | 10.649 | 10.507 |
| 64 | True | native_isolated | 2.487 | 2.379 | 1.058 | 1.024-1.127 | 45.301 | 10.507 |
| 1024 | False | native_shared | 58.943 | 37.723 | 1.561 | 1.546-1.573 | 4.609 | 10.407 |
| 1024 | False | native_isolated | 51.739 | 37.723 | 1.367 | 1.352-1.374 | 46.345 | 10.407 |
| 1024 | True | native_shared | 19.017 | 28.448 | 0.657 | 0.639-0.681 | 14.360 | 14.163 |
| 1024 | True | native_isolated | 20.858 | 28.448 | 0.705 | 0.676-0.777 | 58.689 | 14.163 |

N256/1024/FEC shared CPU is 2.602 versus Go 1.564 seconds; peak per-process
RSS sums are 38614 versus 87446 KiB. The shared row loses all eight rounds,
paired 0.657, CI [0.639, 0.681]. Isolated endpoint tail latency is higher,
even in several throughput-winning rows. Isolated and shared client architectures
must remain explicitly separate; the Go reference uses its shared listener.

The internal fixed native matrix and 4 MiB bulk pairs establish the batching
implementation's gains; this full cross-implementation matrix preserves the
remaining FEC/tail gaps. Full protection-policy/rate/lifecycle/security/resource/
platform qualification and industry leadership remain open.
