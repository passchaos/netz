# Initial indexed timer bulk regression

64 verified transfers, four paired rows, no protocol failures. Eight fixed-binary alternating 4 MiB loopback pairs, CPUs 9/12, all FEC/congestion profiles. Baseline: source-only 1ec23f35b. Candidate: netz-kcp-timers-production before eliminating no-progress timer rescans. All failing/slow rows stay visible.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| native_cc | 168.194 | 168.986 | 1.0029 | 0.9973-1.0085 | 5/8 |
| native_fec_cc | 137.199 | 137.969 | 1.0075 | 1.0022-1.0115 | 8/8 |
| native_fec_immediate | 135.515 | 134.462 | 0.9932 | 0.9851-0.9958 | 0/8 |
| native_immediate | 167.392 | 164.112 | 0.9818 | 0.9788-0.9843 | 0/8 |

The source-only baseline isolates timer effects: no-congestion/no-FEC regresses by about 1.8%, and no-congestion/FEC by about 0.7%, with intervals below parity. This candidate is not promoted as the final implementation. It led to removing repeated reschedules from reads/writes that made no state progress. The old native-fast baseline additionally includes source-routing changes, so its ratio is a combined comparison.
