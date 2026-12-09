# WebSocket-over-H3 matrix refresh attempt (2026-12-09)

## Attempt

The current tree (DPLPMTUD default-on for the netz endpoints; the WS-H3
benchmark does not set `enable_pmtud`) was run through the balanced 2x2
matrix script with the same shape as the 2026-12-08 reference: two repeats
of four rotated pair orders, 20 warmup and 1000 measured 4-KiB binary-echo
roundtrips, 8 samples per cell.

The run aborted during repeat 1 rotation 3: the quic-go-client +
quic-go-server control pair (no netz endpoint) hit the Go client's 30-second
`context deadline exceeded` under the host's high load. The harness waits on
the fixture server and the matrix stopped after 12 of 32 invocations.

## Partial data, logical MiB/s

Three rotations completed for all four pairs (3 samples each):

| role pair | 2026-12-08 median | partial samples |
| --- | --- | --- |
| netz-client+netz-server | 41.96 | 45.13, 43.41, 45.41 |
| netz-client+quic-go-server | 34.87 | 36.63, 38.38, 38.53 |
| quic-go-client+netz-server | 34.43 | 40.01, 38.10, 36.83 |
| quic-go-client+quic-go-server | 31.08 | 33.46, 31.01, 30.37 |

The ordering is unchanged (netz-net first, quic-go/quic-go last), and the
netz-involving pairs are slightly above the reference. The matrix is
unbalanced, so it is not used as the ledger reference.

## Next

Superseded by the [2026-12-09-retry](../2026-12-09-retry/README.md) run,
which completed all 32 invocations with the benchmark explicitly pinning
`enable_pmtud = false` to restore the documented 1280-byte shape. The
2026-12-08 matrix remains the reference. Logs: `r1-rot*.log`, `matrix.log`.
