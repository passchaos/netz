# HTTP/3 PMTUD 2x2 recheck (2026-12-09)

## Method

Current tree (DPLPMTUD default-on, derived DATA frame cap), fixed binaries,
balanced 2x2 upload matrix with PMTUD enabled on both netz endpoints: two
repeats of four rotated pair orders, 4 MiB per stream over four streams,
one warmup and three measured samples per invocation (24 samples per cell).
The HTTP/3 benchmark sets its session frame cap explicitly, so the derived
default does not change this shape.

## Results, logical MiB/s medians

| role pair | 2026-12-09 recheck (24/cell) | prior 12/cell | delta |
| --- | --- | --- | --- |
| netz-client+netz-server | 81.66 | 78.99 | +3.4% |
| netz-client+quic-go-server | 60.72 | 65.04 | -6.6% |
| quic-go-client+netz-server | 84.80 | 85.17 | -0.4% |
| quic-go-client+quic-go-server | 65.93 | 68.39 | -3.6% |

Ranges: 54.29-83.19, 48.18-67.34, 58.32-86.66 and 54.98-69.45. The
cross-pair deltas are within run-to-run variance; the netz receiver and
quic-go sender ordering is unchanged. The netz-net pair improved.

## Conclusion

No regression from the default-on PMTUD or derived frame cap: the benchmark
sets both explicitly, and the recheck reproduces the prior ordering. The
receiver remains ahead in both directions and the single-connection sender
gap persists (about 4 MiB/s against the same netz server, about 5 MiB/s
against the quic-go server).

Logs: `matrix.log` and the 32 per-invocation logs.
