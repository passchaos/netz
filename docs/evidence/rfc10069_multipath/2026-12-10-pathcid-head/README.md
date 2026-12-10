# RFC 10069 multipath batch-16 recheck after the path-CID fix (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `d0166086`, which includes `85fa959b` (issue path CIDs on an open
path before validation). The earlier HEAD record is
[`2026-12-10-head`](../2026-12-10-head/README.md) at `ba2a00ba`.

## Method

`zig build quic-multipath-bench -Doptimize=ReleaseFast`, then
`netz-quic-multipath-bench --alias --bytes 8388608 --chunk 2048 --rounds 6
--batch 16`, pinned to CPUs 0-1. The bench alternates single-path (path 0)
and dual-path (path 0 + CID-routed path 1) rounds and prints one MiB/s value
per run. Raw output: [batch16.log](batch16.log).

## Results

| round | single MiB/s | dual MiB/s |
| --- | --- | --- |
| 0 | 235.30 | 257.01 |
| 1 | 245.50 | 298.53 |
| 2 | 231.69 | 291.96 |
| 3 | 251.28 | 295.20 |
| 4 | 244.42 | 307.18 |
| 5 | 244.57 | 289.59 |

Every dual round (257.01-307.18) beats every single round (231.69-251.28):
a strict sweep. Mean single 242.13, dual 289.91 MiB/s (ratio 1.197).

Absolute values are below the `ba2a00ba` record (262.89 versus 318.13) because
the shared host was busier; the strict ordering and the ratio hold. The
per-path stats in the log show the dual rounds split the transfer almost
evenly across path 0 and path 1 (for example 4,542,539 and 4,544,709 bytes
sent), so the gain is real aggregation rather than a path-0-only run.

## Decision

The path-CID fix does not regress the batched aggregation strict win; no
scheduler change is indicated.

## Per-packet recheck

The same HEAD binary with `--batch 1` and 8 rounds measured single
85.48-90.48 versus dual 139.71-148.65 MiB/s; every dual round beats every
single round, means 88.71 versus 144.24 MiB/s (ratio 1.626). The absolute
values are above the `b7cdaafa` record (68.21 versus 123.37) with host state;
the strict ordering and aggregation direction hold. Raw output:
[packet.log](packet.log).
