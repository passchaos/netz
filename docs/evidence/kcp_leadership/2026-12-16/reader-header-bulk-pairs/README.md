# Queue-storage-header candidate: complete 4 MiB pairs

All 64 fixed alternating transfers / four rows pass completed byte/count/checksum
qualification against the pushed FEC baseline 5fff5f042. Source/binary manifests,
every raw log, unfavorable sample and resource record remain in results.json.

| Profile | Paired ratio | 95% interval |
|---|---:|---|
| native_cc | 0.953612 | 0.753302-1.003509 |
| native_fec_cc | 0.993585 | 0.973639-1.015328 |
| native_fec_immediate | 0.991105 | 0.953634-1.000023 |
| native_immediate | 0.991204 | 0.843493-1.048687 |

All intervals cross parity. These observations prove neither gains nor a
statistically significant regression. Several medians are lower and intervals
are broad; this does not establish a strict no-regression bound. The complete
native/stock-Go matrices and full original gates remain required.
