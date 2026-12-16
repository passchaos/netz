# Complete FEC lazy-padding native matrix

Fixed pushed UDP batch baseline `60451d062`, eight alternating pairs, one executor,
CPUs 7/8, shared endpoints. All 256 transfers and 16 rows pass independent
completion/checksum/resource qualification. Source patches, binary hashes, all
raw per-peer logs, unfavorable outliers and shared-host observations are retained.
FEC remains 10+3 with all parity and the original 5 ms partial-group deadline.

| N | Payload | FEC | Baseline MiB/s | Candidate MiB/s | Paired ratio | Wins | 95% interval |
|---:|---:|---|---:|---:|---:|---:|---|
| 1 | 64 | False | 2.877 | 2.853 | 0.987 | 3/8 | 0.699-1.014 |
| 1 | 64 | True | 2.804 | 2.922 | 1.046 | 8/8 | 1.033-1.068 |
| 1 | 1024 | False | 34.532 | 34.164 | 0.992 | 2/8 | 0.979-1.027 |
| 1 | 1024 | True | 32.953 | 33.930 | 1.027 | 7/8 | 1.007-1.043 |
| 8 | 64 | False | 6.240 | 6.291 | 1.011 | 7/8 | 1.000-1.036 |
| 8 | 64 | True | 5.058 | 5.473 | 1.077 | 8/8 | 1.063-1.114 |
| 8 | 1024 | False | 65.823 | 64.266 | 0.992 | 3/8 | 0.913-1.213 |
| 8 | 1024 | True | 55.941 | 57.234 | 1.034 | 6/8 | 0.891-1.055 |
| 64 | 64 | False | 6.455 | 6.412 | 0.989 | 4/8 | 0.923-1.143 |
| 64 | 64 | True | 4.671 | 5.642 | 1.202 | 8/8 | 1.122-1.275 |
| 64 | 1024 | False | 67.652 | 68.226 | 1.008 | 5/8 | 0.959-1.044 |
| 64 | 1024 | True | 19.824 | 23.113 | 1.173 | 7/8 | 1.105-1.181 |
| 256 | 64 | False | 1.916 | 1.931 | 0.999 | 4/8 | 0.922-1.011 |
| 256 | 64 | True | 1.317 | 1.591 | 1.196 | 7/8 | 1.114-1.278 |
| 256 | 1024 | False | 47.664 | 45.532 | 0.986 | 3/8 | 0.929-1.023 |
| 256 | 1024 | True | 18.448 | 21.012 | 1.138 | 8/8 | 1.127-1.148 |

Eight intervals exceed parity, none demonstrate a statistically significant
regression. Most no-FEC intervals cross parity and do not prove gains or strict
no-regression bounds. N8/1024/FEC also crosses parity. N256/1024/FEC wins 8/8,
18.448 to 21.012 MiB/s, ratio 1.138, CI [1.127, 1.148], CPU 2.688 to 2.337 s.
N64/N256 FEC ratios are 1.173-1.202 with intervals above parity.

An unrelated /nav_env/project-z/zkv five-job compilation overlapped the latter
half. This task had joined its own compilations first and did not modify or stop
the external job. Absolute throughput varies strongly on this shared host;
paired ratios and their retained uncertainty support these limited findings.
Full industry-leading acceptance remains open.
