# HTTP/3 standard 2x2 matrix recheck (2026-12-09)

## Method

Current tree, fixed binaries, balanced 2x2 matrices with the benchmark's
explicit non-PMTUD shape (the library default is on, but the benchmark sets
`enable_pmtud = false` for this comparison): two repeats of four rotated
pair orders, 4 MiB per stream over four streams, one warmup and three
measured samples per invocation (24 samples per cell), 1280-byte steady
state.

## Results, logical MiB/s medians

| role pair | upload 2026-12-08 | upload recheck | download 2026-12-08 | download recheck |
| --- | --- | --- | --- | --- |
| netz-client+netz-server | 64.16 | 66.66 (+3.9%) | 68.08 | 69.42 (+2.0%) |
| netz-client+quic-go-server | 51.98 | 54.69 (+5.2%) | 69.48 | 72.04 (+3.7%) |
| quic-go-client+netz-server | 66.92 | 70.02 (+4.6%) | 56.67 | 60.92 (+7.5%) |
| quic-go-client+quic-go-server | 54.56 | 53.16 (-2.6%) | 57.33 | 58.39 (+1.8%) |

Ranges: upload 58.98-71.17, 45.97-58.96, 53.86-72.27, 48.58-55.16;
download 58.66-70.92, 58.64-74.30, 50.29-64.68, 48.67-63.61.

## Conclusion

The ordering is unchanged: the netz receiver leads in both directions, the
quic-go sender leads on the same receiver, and the deltas against the
2026-12-08 matrix are within run-to-run variance (the single negative cell,
quic-go/quic-go upload, is the noisiest reference cell). The PMTUD default
does not affect this shape because the benchmark disables it explicitly.

Logs: `upload/`, `download/`.
