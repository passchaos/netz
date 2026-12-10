# HTTP/3 one-chunk body fast path (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Candidate: `1e3b1a1d`
`perf(http3): route one-chunk body batches through the fragment path`.
Baseline binaries: `2e29fb21` (the HTTP/3 body path is unchanged by the
intervening raw-QUIC stream batching).

## What changed

`HandshakeClient.sendRequestBodyBatchPacedWithDeadline` sent every chunk
through the multi-chunk batch preflight and staging machinery, even when the
caller passed one chunk. A single contribution is the fragment API's shape,
so the one-chunk case now delegates to
`sendRequestBodyFragmentPacedWithDeadline`, which submits one DATA packet per
iteration through the lighter single-frame send path. Multi-chunk calls keep
the existing batch path unchanged.

## Method

The same HTTP/3 quic-go harness shape (`--bench --netz-only --mode=upload`,
one warmup and three measured samples per invocation, 4 MiB per stream,
1-MiB stream window, fresh connection per sample) was run with fixed baseline
and candidate binaries in ABBA order. Values are the final
`record=result` `logical_MiB_s`.

Single stream:

| run | MiB/s |
| --- | --- |
| B1 | 203.756 |
| C1 | 273.905 |
| C2 | 274.215 |
| B2 | 199.117 |
| B3 | 185.251 |
| C3 | 283.703 |
| C4 | 272.302 |
| B4 | 184.934 |

Every candidate run (272.302-283.703) beats every baseline run
(184.934-203.756): a strict sweep, about +42% over the baseline median. The
candidate matches the fragment API's standalone single-stream result
(274.05 MiB/s).

Four streams (the multi-chunk path, which the change does not alter):

| run | MiB/s |
| --- | --- |
| B1 | 196.933 |
| C1 | 229.892 |
| C2 | 211.021 |
| B2 | 207.995 |
| B3 | 231.464 |
| C3 | 229.240 |
| C4 | 228.723 |
| B4 | 232.832 |

The ranges overlap (candidate 211.0-229.9 versus baseline 196.9-232.8) and
the candidate median is higher; the four-chunk code path is byte-identical,
so this is host variance rather than a regression.

## Verification

`zig build test-http3 -j1` passes 1012/1016 (4 skipped) on macOS aarch64 and
1016/1016 on Linux x86_64 at `1f5a9af5` with the fast path. The change only
triggers when `chunks.len == 1`; multi-chunk batches and the fragment API's
own callers are unchanged.

## Rejected: server response fast path

The analogous one-chunk routing was tried for the server's
`sendResponseBodyBatchPacedWithDeadline` (candidate `58a6c1d1`, reverted in
`81561102`). The download direction is receiver-bound, and the fixed-binary
A/B did not produce a strict sweep:

- single-stream download: candidate 196.261-220.282 versus baseline
  197.014-212.151 MiB/s;
- four-stream download: candidate 198.733-217.029 versus baseline
  195.808-206.833 MiB/s.

The ranges overlap and the medians move by only about 1-2%, so the server
send machinery is not the download bottleneck. The change was reverted and
the upload fast path is unaffected.
