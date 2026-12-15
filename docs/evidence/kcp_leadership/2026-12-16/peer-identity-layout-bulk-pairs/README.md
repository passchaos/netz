# Peer identity with stable data layout: 4 MiB pairs

64 byte-verified transfers, four rows, no failures. Eight alternating fixed native pairs at CPUs 9/12. Baseline netz-kcp-timers-guard-production; candidate netz-kcp-generation-layout-production. Instance validation and handshake ownership protect stale IDs; the wire ID is stored only in the timer node, keeping Peer size/session/crypto offsets stable.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| native_cc | 178.873 | 179.505 | 1.0044 | 1.0017-1.0119 | 7/8 |
| native_fec_cc | 145.532 | 146.062 | 1.0018 | 0.9988-1.0045 | 6/8 |
| native_fec_immediate | 141.570 | 142.977 | 1.0105 | 0.9992-1.0136 | 6/8 |
| native_immediate | 173.693 | 176.243 | 1.0131 | 1.0106-1.0188 | 8/8 |

Both no-FEC intervals exceed parity; FEC intervals cross parity and do not establish wins or regressions. Initial intermediate FEC/congestion cost remains separately preserved. This validation supports the instance safety change, not an industry-leading performance claim. All current N256 FEC and other goal gaps remain open.

Validation: python3 tools/interop/kcp/production/check_native.py docs/evidence/kcp_leadership/2026-12-16/peer-identity-layout-bulk-pairs/results.json
