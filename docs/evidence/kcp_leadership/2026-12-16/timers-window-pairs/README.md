# Final fixed native indexed-timer pairs

128 byte-verified transfers, eight paired rows, zero failures. Eight alternating pairs on CPUs 7/8; shared endpoints, counts 64/256, payloads 64/1024 and FEC off/on. Baseline netz-kcp-source-scaling is the source-only runtime at 0e78db017 plus the recorded scaling adapter. Final candidate netz-kcp-timers-window-scaling includes indexed deadlines, state-progress scheduling and avoiding redundant full-window flushes. Both use identical 5 ms partial FEC and all configured parity.

| N | Payload | FEC | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Baseline CPU s | Candidate CPU s |
|---:|---:|:---:|---:|---:|---:|---|---:|---:|
| 64 | 64 | off | 4.974 | 5.953 | 1.213 | 1.112-1.234 | 0.164 | 0.137 |
| 64 | 64 | on | 2.739 | 4.347 | 1.594 | 1.579-1.599 | 0.291 | 0.185 |
| 64 | 1024 | off | 59.364 | 67.192 | 1.139 | 1.127-1.143 | 0.217 | 0.191 |
| 64 | 1024 | on | 32.218 | 46.674 | 1.449 | 1.437-1.460 | 0.390 | 0.271 |
| 256 | 64 | off | 2.622 | 4.271 | 1.630 | 1.612-1.662 | 1.253 | 0.785 |
| 256 | 64 | on | 0.654 | 1.341 | 2.057 | 2.021-2.110 | 4.796 | 2.334 |
| 256 | 1024 | off | 34.463 | 50.550 | 1.474 | 1.456-1.485 | 1.511 | 1.038 |
| 256 | 1024 | on | 9.351 | 17.042 | 1.844 | 1.730-1.913 | 5.334 | 2.932 |

All eight intervals exceed parity. Gains span 1.139-2.057. N256/1024/FEC gains 1.844 with CPU 5.334 to 2.932 s. These direct pairs establish implementation gains but do not override the full stock-Go matrix: default N256 FEC remains a failing leadership gate. Source manifests, runner snapshots, checksums, resources and raw logs retain every attempt.

The measured binary predates the final duplicate-ID admission guard. That guard changes creation only, preserves packet/timer behavior and receives separate functional/build/runtime verification. The measured binary hashes remain fixed and are not relabeled.

Validation: python3 tools/interop/kcp/scaling/check_native.py docs/evidence/kcp_leadership/2026-12-16/timers-window-pairs/results.json --qualification
