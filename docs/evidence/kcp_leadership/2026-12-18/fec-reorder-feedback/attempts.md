# Development attempts (preserved observations)

The final mechanism was reached through several intermediate builds. These
builds were exercised with paired echo trials against the frozen compact-header
baseline (`6636d23b...`) before any full qualification; their hashes and
observed unfavorable/crossing behavior are recorded here so the retained
results are not mistaken for first-try success.

| Build SHA256 (prefix) | Change | Observed echo outcome |
|---|---|---|
| `ca14663d9fc3` | 128-record receive bitmap, 16-record guard, clear history on query | Single-pair rtt20/reorder5/loss1/burst3 wires 8.83/9.38/9.28/9.21; burst3 fell to partial protection (`9.21`) because a burst inside the guard was discarded on query, so rejected. |
| `d9236fdb788f` | 256-record bitmap, 8-record guard, retain recent holes across queries | Three-pair medians: reorder5 wire `10.38`, loss1 `8.80`, burst3 `10.18` (asymmetric: one direction kept partial protection after a burst), so rejected. |
| `c2e6f327a06b` | 2-record guard | Three-pair burst3 wire `15.00` (full parity retained), eight-pair medians reorder5 `10.17`, loss1 `9.35`, burst3 `11.93`; reorder5 still paid extra parity from variance resets, so continued. |
| `a88673f07b5b` | retention-safe stability relaxation | Eight-pair medians reorder5 `8.73` (one `12.34` outlier), loss1 `8.52`, burst3 `11.34`; one reorder5 direction still reported a two-record in-flight run as a burst, so continued. |
| `3d4ff26cd9a7` | run-aware guard (8-record guard tolerates one in-flight record per run) | Eight-pair medians reorder5 `8.79` (range `8.63-9.20`), loss1 `8.57`, burst3 `12.54`; sixteen-pair burst3 p99 median `60.39` vs baseline `60.47`. Accepted. |
| `88297a40b9a1` | final frozen build (internal field rename and retention-stability regression test only; behavior identical to `3d4ff2`) | Full qualification recorded in this directory. |

These intermediate builds were not frozen with separate manifests; the table
records the hashes printed by the ReleaseFast build step and the raw paired
trial observations from the working session. All final qualification raw logs,
manifests and check receipts are preserved under this directory.

## Post-primary rejected variant

After the primary qualification completed, a variant (`4c6d092c06f6`) was tested
that kept single-gap partial qualification but cleared deferred batching on a
single-gap report (`deferPartial`/`cleanDeferredPartial` required
`remote_gap == 0`). Sixteen-pair loss1 echo showed worse median wire (`9.536`
versus `8.567` retained) without fixing the loss1 p99 median (`45.35 ms` versus
baseline `33.86 ms`; retained build was also unfavorable on the same metric).
The variant was reverted before any further qualification; the primary and
followup evidence in this directory belongs to the retained `88297a40b9a1`
production / `14ffdbf9029c` scaling binaries.
