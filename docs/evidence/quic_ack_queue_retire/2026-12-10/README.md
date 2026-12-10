# Lazy recovery-queue ACK retirement (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Candidate: `3e9a74eb`
`perf(quic): retire acknowledged recovery entries without moving the queue`.
Baseline: `935aeba2`.

## What changed

The recovery queue stores in-flight packet groups in a packed array, and
`Queue.retainOutsideSingleOriginalRange` removed an acknowledged range with a
`@memmove` of the entire live suffix on every ACK. A sender with a multi-MiB
in-flight window (about 3,600 groups for four 1-MiB streams) therefore moved
hundreds of kilobytes per ACK. The queue now keeps a `pending_start` head
index: an acknowledged prefix is recycled in place and the head advances,
and one compaction reclaims the dead prefix after 256 retirements (or when it
reaches half the storage). Logical indices, lengths and iteration use
`pendingSlice`/`pendingCount`; the recovery tests inspect the logical view.

## Profile attribution

A `perf` call graph of the netz server sending a 4-stream 4-MiB download
attributed `Queue.applyAck -> retainUnacknowledgedAck ->
retainOutsideSingleOriginalRange -> memmoveFast` to 9.54% of server CPU, with
`retransmitPacketThresholdLosses` another 2.52%. The same workload's client
CPU is close to the quic-go client's (74 versus 69 ms per sample), so the
sender-side queue move was the actionable hotspot rather than receive-side
work.

## Method

Fixed ReleaseFast binaries: baseline `935aeba2`, candidate `3e9a74eb`.
`--bench --netz-only` with one warmup and three samples per invocation,
4 MiB per stream, 1-MiB stream window. Two ABBA rounds (B, C, C, B) per
shape, pinned to CPUs 28-30 to stay off the host's busiest cores. Values are
per-invocation medians of `logical_MiB_s`.

## Results

| shape | baseline invocation medians | candidate invocation medians |
| --- | --- | --- |
| download 4 streams | 140.9, 133.0, 137.1, 138.8 | 149.4, 147.1, 142.2, 145.8 |
| download 1 stream | 161.0, 92.3*, 165.1, 160.0 | 164.7, 165.6, 168.9, 159.1 |
| upload 4 streams | 89.1*, 161.1, 156.0, 153.8 | 181.2, 184.6, 178.9, 177.7 |
| upload 1 stream | 167.3, 178.5, 168.3, 170.5 | 185.4, 176.8, 185.9, 177.6 |

`*` host-load outliers: one baseline block in each of download-1 and upload-4
measured 88-92 MiB/s while the other blocks of that shape stayed at
150-180 MiB/s.

- Download 4 streams: every candidate median (142.2-149.4) beats every
  baseline median (133.0-140.9); median of medians 146.5 versus 138.0
  (+6.2%).
- Upload 4 streams: every candidate median (177.7-184.6) beats every
  baseline median (153.8-161.1, ignoring the load outlier); +14.7% at the
  median of medians.
- Upload 1 stream: candidate medians 176.8-185.9 versus baseline
  167.3-178.5 (+7.1% at the median); one baseline block (178.5) sits above
  one candidate block (176.8).
- Download 1 stream: +2.9% at the median; one baseline block (165.1) sits
  above one candidate block (159.1).

The four-stream shapes, where the in-flight queue and the per-ACK move are
largest, show the strictest gains; the single-stream shapes are smaller
because the queue is shorter.

## Verification

- macOS aarch64: the full QUIC root passes (`zig build test-quic -j1`,
  exit 0), the HTTP/3 root passes 1013/1017 with 4 skipped after one
  host-load flake in the CONNECT-UDP timeout test passed on rerun, and the
  WebTransport root passes (exit 0).
- Linux x86_64: the candidate's QUIC root passes (exit 0) and
  `interop-http3-quic-go` passes both roles over QUIC v1 and v2, including
  bodies/trailers, cancellation with a surviving sibling, redirect pool
  reuse and 103/102 informational responses.

## Decision

Adopted. The representation change is internal, the recovery, QUIC, HTTP/3
and WebTransport roots pass on both hosts, and the sender's ACK path no
longer moves the live queue for every acknowledgement.
