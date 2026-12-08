# WebTransport matrix: sendmsg_x baseline comparison (2026-12-09)

## Method

Two balanced 2x2 matrices with the same shape (two repeats of four rotated
pair orders, 20 warmup and 5 measured samples per invocation, one 4-MiB
stream, 40 samples per cell, 1200-byte MTU):

- `2026-12-09-baseline/`: current tree with zio `8f4ce3a`.
- `2026-12-09/`: the same tree with the zio `sendmsg_x` candidate
  (`e1232d0`), later reverted.

The 2026-12-08 matrix used older code and is not the baseline for this
comparison.

## Results, logical MiB/s medians

| role pair | baseline | sendmsg_x | delta |
| --- | --- | --- | --- |
| netz-client+netz-server | 64.81 | 67.42 | +4.0% |
| netz-client+wtransport-server | 31.28 | 30.81 | -1.5% |
| wtransport-client+netz-server | 75.73 | 75.56 | -0.2% |
| wtransport-client+wtransport-server | 62.96 | 63.32 | +0.6% |

The baseline NCG cell ranges from 25.25 to 67.32 (bimodal); the sendmsg_x
cell ranges from 27.03 to 33.97 (low mode only). The netz-net gain is real;
the cross pairs are otherwise within noise except for the suppressed NCG
high mode.

## Targeted NCG A/B

Five interleaved rounds, ten measured samples per invocation, fixed
binaries:

| round | baseline | sendmsg_x |
| --- | --- | --- |
| 1 | 28.66 | 29.48 |
| 2 | 28.51 | 29.70 |
| 3 | 29.46 | 29.96 |
| 4 | 28.60 | 29.51 |
| 5 | 66.07 | 29.17 |

The baseline's high mode (66.07; overall max 66.61) disappears in the
candidate (max 34.44). The 64-datagram bursts overwhelm the quinn receive
path.

## Decision

The zio `sendmsg_x` change was reverted (`4099e6f`) and the netz pin
returned to `8f4ce3a`. The NCG bimodality itself is pre-existing and
receiver-side; understanding why quinn occasionally reaches the ~66 MiB/s
high mode is an open item.
