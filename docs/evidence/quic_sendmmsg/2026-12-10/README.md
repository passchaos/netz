# Linux sendmmsg batching candidate (rejected)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Library revision: `f0c97835`. Candidate: zio `b6c5905`
`perf(io): batch Linux UDP sends with sendmmsg`, reverted in zio `0010dec`.

## What was tried

zio's `netSendImpl` submitted one `sendmsg` per message. The QUIC batch API
(`Connection.sendManyProgress`, used by the HTTP/3 body sender) already hands
zio up to 16 datagrams per call, so the candidate added a Linux
`sendmmsg(MSG_DONTWAIT)` fast path for those batches and kept the existing
per-message async path for the remainder when the socket buffer filled.

A strace count on a 4-MiB single-stream upload confirmed the fast path was
active: the candidate issued 7322 `sendmmsg` calls and zero `sendmsg`; the
baseline issued 8393 `io_uring_enter` calls and zero `sendmsg` (the pinned
zio already submits each message through io_uring).

## Method

Two fixed binary pairs were built from the same netz source: the baseline
against the pinned zio `8f4ce3a`, the candidate against the local zio
`b6c5905`. The harness ran `--bench --netz-only --mode=upload` with one
warmup and three measured samples per invocation, alternating baseline (B)
and candidate (C) in ABBA order. Values are `logical_MiB_s` from the final
`record=result` line.

## Results

4 streams, 64 MiB per stream:

| run | MiB/s |
| --- | --- |
| B1 | 31.231 |
| C1 | 32.510 |
| C2 | 31.059 |
| B2 | 30.085 |
| B3 | 31.277 |
| C3 | 30.542 |
| C4 | 30.521 |
| B4 | 29.336 |

Candidate 30.521-32.510 versus baseline 29.336-31.277; the ranges overlap and
the candidate won 2 of 4 pairs.

16 streams, 4 MiB per stream:

| run | MiB/s |
| --- | --- |
| B1 | 32.035 |
| C1 | 31.581 |
| C2 | 32.928 |
| B2 | 30.360 |
| B3 | 32.229 |
| C3 | 30.698 |
| C4 | 31.351 |
| B4 | 30.625 |

Candidate 30.698-32.928 versus baseline 30.360-32.229; the ranges overlap and
the candidate won 2 of 4 pairs.

4 streams, 4 MiB per stream:

| run | MiB/s |
| --- | --- |
| B1 | 32.522 |
| C1 | 32.418 |
| C2 | 34.006 |
| B2 | 29.685 |
| B3 | 29.749 |
| C3 | 33.844 |
| C4 | 33.266 |
| B4 | 33.214 |

Candidate 32.418-34.006 versus baseline 29.685-33.214; the candidate median is
higher and it won 3 of 4 pairs, but one baseline run (33.214) still beat one
candidate run (32.418).

## Decision

Rejected. The adoption rule requires every candidate run to beat every
baseline run in an interleaved fixed-binary A/B; none of the three shapes met
it. The pinned io_uring backend already batches submissions, and the remaining
send cost is not the per-datagram syscall count on these shapes. zio was
reverted in `0010dec`; the netz dependency pin stays at `8f4ce3a`.
