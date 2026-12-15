# Initial peer-identity 4 MiB pairs

64 byte-verified transfers, four rows, no failures. Eight alternating fixed native pairs at CPUs 9/12; baseline netz-kcp-timers-guard-production; candidate netz-kcp-generation-production before reusing the timer-node ID to preserve Peer layout.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| native_cc | 182.575 | 182.074 | 1.0001 | 0.9874-1.0077 | 4/8 |
| native_fec_cc | 147.651 | 147.057 | 0.9956 | 0.9942-0.9991 | 1/8 |
| native_fec_immediate | 142.651 | 142.911 | 1.0058 | 0.9926-1.0095 | 6/8 |
| native_immediate | 176.700 | 176.150 | 0.9949 | 0.9355-1.1330 | 3/8 |

Three intervals cross parity. FEC/congestion shows about 0.4% cost with its interval below parity; this result is retained and led to avoiding duplicated ID storage and moving the instance allocator counter after hot Owner fields. No performance win is claimed for this intermediate version.

Validation: python3 tools/interop/kcp/production/check_native.py docs/evidence/kcp_leadership/2026-12-16/peer-identity-bulk-pairs/results.json
