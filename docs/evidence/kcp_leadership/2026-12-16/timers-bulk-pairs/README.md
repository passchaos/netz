# Initial indexed timer bulk regression

64 verified transfers, four paired rows, no protocol failures. Eight fixed-binary alternating 4 MiB loopback pairs, CPUs 9/12, all FEC/congestion profiles. Baseline: native-fast fbac3642c. Candidate: netz-kcp-timers-production before eliminating no-progress timer rescans. All failing/slow rows stay visible.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | 95% interval | Wins |
|---|---:|---:|---:|---|---:|
| native_cc | 166.190 | 166.641 | 1.0024 | 0.9847-1.0238 | 4/8 |
| native_fec_cc | 135.528 | 136.404 | 1.0067 | 1.0014-1.0149 | 7/8 |
| native_fec_immediate | 134.344 | 132.874 | 0.9903 | 0.9816-1.0005 | 2/8 |
| native_immediate | 161.606 | 157.838 | 0.9769 | 0.9442-0.9853 | 1/8 |

The source-only baseline isolates timer effects: no-congestion/no-FEC regresses by about 1.8%, and no-congestion/FEC by about 0.7%, with intervals below parity. This candidate is not promoted as the final implementation. It led to removing repeated reschedules from reads/writes that made no state progress. The old native-fast baseline additionally includes source-routing changes, so its ratio is a combined comparison.
