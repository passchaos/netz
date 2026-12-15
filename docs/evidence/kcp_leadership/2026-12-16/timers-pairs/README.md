# Fixed native indexed-timer pairs

128 byte-verified transfers, eight rows, no failures. Eight alternating fixed native pairs at CPUs 7/8, counts 64/256, payloads 64/1024, FEC off/on, one executor. Both sides use shared endpoints and identical workload/parameters including the 5 ms partial FEC deadline. Baseline netz-kcp-source-scaling is 0e78db017 plus the recorded scaling adapter; candidate netz-kcp-timers-final records the complete timer patch at 1ec23f35b. vail/vort dependency versions remain clean and unchanged.

| N | Payload | FEC | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Baseline CPU s | Candidate CPU s |
|---:|---:|:---:|---:|---:|---:|---|---:|---:|
| 64 | 64 | off | 4.992 | 5.987 | 1.196 | 1.186-1.210 | 0.163 | 0.136 |
| 64 | 64 | on | 2.698 | 4.253 | 1.590 | 1.534-1.599 | 0.295 | 0.190 |
| 64 | 1024 | off | 58.993 | 67.148 | 1.138 | 1.135-1.147 | 0.218 | 0.191 |
| 64 | 1024 | on | 32.203 | 46.366 | 1.442 | 1.434-1.454 | 0.391 | 0.273 |
| 256 | 64 | off | 2.586 | 4.178 | 1.619 | 1.561-1.648 | 1.263 | 0.802 |
| 256 | 64 | on | 0.657 | 1.302 | 1.980 | 1.941-2.029 | 4.760 | 2.390 |
| 256 | 1024 | off | 33.597 | 49.306 | 1.449 | 1.431-1.516 | 1.524 | 1.055 |
| 256 | 1024 | on | 8.939 | 15.642 | 1.740 | 1.671-1.791 | 5.564 | 3.201 |

All eight intervals exceed parity. Paired gains range 1.138-1.980; N256/1024/FEC improves 1.740 with CPU 5.564 to 3.201 s. This establishes the runtime optimization, while the separate full stock-Go matrix still exposes N256 FEC gaps. Absolute rates vary with shared-host load and message/erasure-group timing. This targeted direct matrix does not replace the full goal gates.

Validation: python3 tools/interop/kcp/scaling/check_native.py docs/evidence/kcp_leadership/2026-12-16/timers-pairs/results.json --qualification. Throughput requires all server receipts; CPU/RSS include startup, close and drain. Source snapshots, raw logs, checksums and process-specific peaks are retained.
