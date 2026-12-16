# FEC lazy-padding: complete 4 MiB pairs

Eight alternating rounds against pushed UDP batch baseline 60451d062,
CPUs 9/12/13. All 64 transfers / four rows verify receiver-completed identities
and pass independent qualification. Every raw log, outlier, binary/source
manifest and resource observation is retained in results.json.

| Profile | Baseline MiB/s | Candidate MiB/s | Paired ratio | Wins | 95% interval |
|---|---:|---:|---:|---:|---|
| native_cc | 235.598 | 234.739 | 1.009 | 6/8 | 0.996-1.021 |
| native_fec_cc | 172.112 | 177.850 | 1.064 | 6/8 | 0.919-1.197 |
| native_fec_immediate | 184.472 | 179.655 | 0.992 | 4/8 | 0.914-1.085 |
| native_immediate | 209.758 | 231.637 | 0.995 | 3/8 | 0.976-1.111 |

All four intervals cross parity. These results establish neither bulk gains
nor a statistically significant regression. Unrelated shared-host compilation
also affected this qualification period; absolute rates are observations under
that load. Proven small/concurrent FEC gains are recorded separately in the full
native scaling matrix, and do not replace the original remaining acceptance gates.
