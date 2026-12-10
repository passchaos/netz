# Download timing fix: shared benchmark payload set (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Change: `09413858`
`fix(interop): reuse the benchmark payload set in timed downloads`.

## What changed

`runBenchmarkDownload` allocated and filled a fresh `PayloadSet` inside the
timed region. For the standard shape that is 4 streams x 4 MiB = 16 MiB of
expected payload built on every sample. The upload path already used the
payload set built once before the round loop; the download path now receives
that shared set, so the timed region contains only the request and response
work. Verification is unchanged: the same payload contents are compared with
`std.mem.eql`.

## Profile evidence

A call-graph profile of the download client attributed 8.6-10.4% of client
CPU to `http3_quic_go_bench.PayloadSet.init`; the cost is a per-sample 16-MiB
allocation, page-fault fill and free.

## A/B (harness-only change, same library)

Fixed ReleaseFast binaries from the same library revision, ABBA x2, pinned to
CPUs 28-30, 4 MiB per stream, one warmup and three samples per invocation.
Values are per-invocation medians of `logical_MiB_s`.

| shape | baseline harness | shared payload set |
| --- | --- | --- |
| download 1 stream | 173.5, 170.6, 172.8, 169.8 | 186.9, 185.3, 190.2, 184.7 |
| download 4 streams | 139.3, 152.5, 143.9, 144.8 | 126.9*, 159.3, 153.3, 159.5 |
| upload 1 stream | 181.2, 180.4, 180.2, 181.1 | 183.2, 182.0, 182.7, 182.3 |
| upload 4 streams | 180.6, 182.3, 183.0, 181.3 | 184.0, 185.2, 183.1, 181.7 |

`*` one fixed-harness download-4 block carried a host-contention sample near
101 MiB/s; its other samples were 158-162.

- Download 1 stream: every fixed sample (183.0-190.9) beats every baseline
  sample (159.8-174.9); +8.4% at the median of invocation medians.
- Download 4 streams: the fixed high mode is 153.3-159.5 versus baseline
  139.3-152.5 (+5-10%).
- Upload controls are unchanged (within 1%), confirming the fix only removes
  the download timing artifact.

## Corrected receiver comparison

With the fixed harness, alternating `--only=netz-client+netz-server` and
`--only=quic-go-client+netz-server` three times each on CPUs 28-30 (download,
4 MiB):

| shape | netz client + netz server | quic-go client + netz server |
| --- | --- | --- |
| 4 streams | 159.1, 159.3, 158.9 | 170.8, 170.6, 169.2 |
| 1 stream | 186.5, 185.8, 186.3 | 179.2, 180.5, 173.8 |

The netz receiver is about 4% ahead on the single-stream download (the
borrowed-slice path) and about 6.6% behind on four streams, where the
buffered aggregate path dominates. The earlier 10-16% receiver gap recorded
in the sendmmsg evidence and `docs/performance_status.md` was inflated by the
per-sample payload allocation inside the timed download region; library A/Bs
were unaffected because both sides used the same harness.

## Verification

The fixed harness passes `interop-http3-quic-go` in both roles over QUIC v1
and v2, including bodies/trailers, cancellation with a surviving sibling,
redirect pool reuse and 103/102 informational responses.

## Decision

Adopted. The timed download region now measures the protocol path, matching
the upload path and the quic-go fixture's on-the-fly verification shape.
