# Fixed source-baseline native bulk pairs

64 byte-verified transfers, four rows, zero protocol failures. Eight fixed native alternating pairs, 4 MiB, CPUs 9/12. Baseline is the source-only 1ec23f35b runtime. Candidate records its exact patch and source hashes in results.json.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| native_cc | 91.622 | 91.827 | 0.9981 | 0.9936-1.0057 | 4/8 |
| native_fec_cc | 136.837 | 138.390 | 1.0120 | 1.0063-1.0161 | 8/8 |
| native_fec_immediate | 135.556 | 135.196 | 1.0009 | 0.9989-1.0180 | 4/8 |
| native_immediate | 90.820 | 89.942 | 0.9921 | 0.9482-0.9976 | 1/8 |

This intermediate candidate still has a no-FEC/no-congestion regression. Both binaries show an additional roughly 20 ms wall-time phase in early profiles while CPU and transmitted bytes remain stable; no retransmits are recorded. Shared-host timing is variable. All slower samples remain here; this version is not promoted as final.

Validation: python3 tools/interop/kcp/production/check_native.py docs/evidence/kcp_leadership/2026-12-16/timers-progress-bulk-pairs/results.json
