# RFC 10069 multipath batched aggregation at HEAD (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `ba2a00ba`. Measurement refresh after the recovery-queue ACK
retirement and receive batching.

## Method

`zig build quic-multipath-bench -Doptimize=ReleaseFast`, then
`netz-quic-multipath-bench --alias --bytes 8388608 --chunk 2048 --rounds 6
--batch <8|16>`, pinned to CPUs 0-1. The bench alternates single-path
(path 0) and dual-path (path 0 + CID-routed path 1) rounds and prints one
MiB/s value per run.

## Results

Batch 8:

| round | single | dual |
| --- | --- | --- |
| 0 | 263.82 | 290.77 |
| 1 | 291.62 | 295.86 |
| 2 | 299.66 | 335.65 |
| 3 | 296.18 | 331.73 |
| 4 | 283.67 | 344.18 |
| 5 | 270.26 | 335.74 |

Mean single 284.20, dual 322.32 MiB/s (ratio 1.134). One dual round
(290.77) sits below the single maximum (299.66).

Batch 16:

| round | single | dual |
| --- | --- | --- |
| 0 | 258.19 | 289.38 |
| 1 | 254.22 | 308.24 |
| 2 | 267.21 | 330.37 |
| 3 | 260.31 | 337.29 |
| 4 | 265.32 | 323.37 |
| 5 | 272.10 | 320.10 |

Every dual round (289.38-337.29) beats every single round (254.22-272.10):
a strict sweep. Mean single 262.89, dual 318.13 MiB/s (ratio 1.210).

A second run pinned to CPUs 28-29 (lower-capacity cores) measured ratios
1.086 at batch 8 and 1.117 at batch 16 with lower absolute values; the
CPU 0-1 run is the comparable one.

## Context

The `b7cdaafa` record measured 231.37 versus 257.81 MiB/s at batch 8
(1.114) and 265.03 versus 278.76 at batch 16 (1.052), with overlapping
rounds in both shapes. The current revision adds the recovery-queue ACK
retirement and the receive batching, and the batched dual case is now a
strict win at batch 16 and a +13% mean at batch 8. The per-packet dual
result remains about 1.8x on Linux.

## Decision

No scheduler change is indicated by this data: the application-selected
whole-batch round-robin already reaches +13-21% at the batched shapes, and
the per-packet API remains the strong aggregation case.
