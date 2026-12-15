# Fixed source-baseline native bulk pairs

64 byte-verified transfers, four rows, zero protocol failures. Eight fixed native alternating pairs, 4 MiB, CPUs 9/12. Baseline is the source-only 1ec23f35b runtime. Candidate records its exact patch and source hashes in results.json.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| native_cc | 168.146 | 179.633 | 1.0698 | 1.0658-1.0760 | 8/8 |
| native_fec_cc | 135.416 | 145.206 | 1.0728 | 1.0656-1.0802 | 8/8 |
| native_fec_immediate | 134.529 | 142.191 | 1.0563 | 1.0508-1.0640 | 8/8 |
| native_immediate | 166.164 | 175.846 | 1.0608 | 1.0474-1.0666 | 8/8 |

All four rows win 8/8, with confidence intervals above parity. Removing no-progress timer recalculations and redundant full-window flushes resolves the earlier regression. Control/due work still flushes immediately, covered by a full-window retransmission regression. Gains are 1.056-1.073. Expanded/final scaling and other goal gates remain required.

Validation: python3 tools/interop/kcp/production/check_native.py docs/evidence/kcp_leadership/2026-12-16/timers-window-bulk-pairs/results.json

Measured frozen binaries precede the final duplicate-ID creation guard; that independent safety guard receives separate verification. Fixed measured hashes remain unchanged.
