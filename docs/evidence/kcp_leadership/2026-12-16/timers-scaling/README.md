# Indexed timer stock kcp-go scaling comparison

384 byte-verified transfers, 32 paired rows, zero failures; all original counts/payloads/FEC profiles and eight alternating rounds are retained. Fixed native candidate netz-kcp-timers-final records the complete runtime patch at 1ec23f35b; stock Go f7d332cad5a5abc5ded9bc02f89f81803ffff866 uses reproducible -buildvcs=false. CPUs 7/8, one executor. Native partial FEC age is 5 ms; Go uses its 500 ms/full-group encoding policy. This policy difference is material at high connection counts.

| N | Payload | FEC | Native shared MiB/s | Go MiB/s | Paired ratio | 95% interval | Native p99 ms | Go p99 ms | Native CPU s | Go CPU s |
|---:|---:|:---:|---:|---:|---:|---|---:|---:|---:|---:|
| 1 | 64 | off | 2.832 | 1.707 | 1.648 | 1.634-1.713 | 0.022 | 0.061 | 0.007 | 0.010 |
| 1 | 64 | on | 2.788 | 1.373 | 2.033 | 1.993-2.096 | 0.025 | 0.097 | 0.008 | 0.011 |
| 1 | 1024 | off | 34.153 | 20.913 | 1.624 | 1.577-1.671 | 0.031 | 0.070 | 0.009 | 0.011 |
| 1 | 1024 | on | 32.416 | 17.962 | 1.801 | 1.794-1.823 | 0.039 | 0.108 | 0.009 | 0.012 |
| 8 | 64 | off | 5.558 | 3.710 | 1.497 | 1.473-1.516 | 0.124 | 0.205 | 0.022 | 0.030 |
| 8 | 64 | on | 4.534 | 2.920 | 1.553 | 1.505-1.847 | 0.192 | 0.311 | 0.026 | 0.038 |
| 8 | 1024 | off | 52.946 | 39.269 | 1.409 | 0.998-1.522 | 0.249 | 0.530 | 0.030 | 0.039 |
| 8 | 1024 | on | 53.010 | 37.931 | 1.401 | 1.372-2.029 | 0.271 | 0.368 | 0.034 | 0.046 |
| 64 | 64 | off | 5.929 | 3.484 | 1.703 | 1.672-1.714 | 0.936 | 1.662 | 0.137 | 0.207 |
| 64 | 64 | on | 4.316 | 2.922 | 1.468 | 1.432-1.490 | 1.402 | 2.232 | 0.185 | 0.255 |
| 64 | 1024 | off | 66.793 | 45.029 | 1.488 | 1.470-1.494 | 1.206 | 2.047 | 0.192 | 0.257 |
| 64 | 1024 | on | 46.124 | 36.415 | 1.269 | 1.252-1.294 | 1.975 | 2.785 | 0.274 | 0.326 |
| 256 | 64 | off | 4.181 | 3.035 | 1.379 | 1.350-1.416 | 4.097 | 7.030 | 0.798 | 0.900 |
| 256 | 64 | on | 1.242 | 2.229 | 0.539 | 0.474-0.571 | 15.451 | 10.742 | 2.529 | 1.253 |
| 256 | 1024 | off | 42.234 | 33.251 | 1.267 | 1.224-1.342 | 6.833 | 12.422 | 1.212 | 1.312 |
| 256 | 1024 | on | 15.473 | 27.346 | 0.566 | 0.505-0.582 | 18.125 | 14.515 | 3.219 | 1.641 |

27 of 32 shared/isolated rows have confidence intervals above parity. All shared rows at N1/N8/N64 win; N256 FEC remains clearly slower. The N256/1024/FEC shared endpoint is 15.473 vs 27.346 MiB/s, paired ratio 0.566, CPU 3.219 vs 1.641 s. Preserve these failing gates.

At N256/1024, median aggregate UDP sent bytes divided by bidirectional verified payload is 4.392 native FEC vs 1.756 Go FEC; without FEC it is 1.142 vs 1.105. For 64-byte payloads FEC is 10.264 vs 4.098. Native partial groups retain all three parity shards at the 5 ms deadline. This explains substantial extra packet/byte work; do not silently weaken configured erasure protection or hide the default profile gap.

CPU and per-process VmHWM include startup/close/500 ms drain. Throughput stops after all byte-verified server receipts. Timers, handshake/security, ACK FEC policy and wire overhead differ as recorded in the comparator. Shared and isolated client rows remain separate; original raw logs and every slow sample stay in results.json.

Validation: python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-16/timers-scaling/results.json --qualification. Industry leadership is not achieved.
