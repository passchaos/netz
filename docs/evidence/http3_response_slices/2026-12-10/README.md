# HTTP/3 borrowed response slices (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Candidate: `bd79496c`
`perf(http3): stream single-response bodies through borrowed slices`.
Baseline binaries: `2e29fb21` (same zio pin `4117b94`; the server response
send path and the buffered multi-stream client path are byte-identical
between the two revisions, so the download rows isolate the client slice
path).

## What changed

The HTTP/3 client response reader now exposes a borrow/consume pair:

- `Reader.dataSlice()` returns the currently buffered DATA payload bytes
  without copying and without consuming. The slice points into the QUIC
  stream receive buffer and is valid only until the next read, consume, or
  receive on the stream (or a receive on the connection).
- `Reader.consumeData(len)` revalidates `len` against
  `availableDataBytes()` and consumes the accepted prefix. Consuming can
  compact the receive buffer, so the borrowed slice must not be used
  afterwards.
- `message_data.accessSlice` / `consumeSlice` wire the pair through the same
  failure retention and flow-control credit progress as the copying
  `access` path.
- `HandshakeClient.responseDataSlice(stream_id)` /
  `consumeResponseData(stream_id, len)` expose the pair for response bodies.

The interop benchmark client (`receiveBenchmarkResponses`) streams
single-stream downloads through `receiveResponseEventWithDeadline` plus the
borrow/consume pair and verifies each borrowed payload in place. Multi-stream
shapes keep the buffered aggregate path: a serial per-stream streamed
version stalled the connection window at 70.8 MiB/s, and a round-robin
version (`a1acc91a`) recovered to 211.8 MiB/s but stayed below the buffered
aggregate (~220 MiB/s), so `bd79496c` branches on `config.streams > 1` and
keeps the faster buffered shape for multiple streams.

## Invalidation bug and fix

The first revision made `dataSlice` consume internally and returned the
slice after `receive.consume(count)`. Consuming can compact the receive
buffer (`compactConsumedPrefixNow`, a memmove), which overwrote the returned
bytes; the four-stream download verification then failed with
`InvalidBenchmarkPayload`. `eeb6c298` split the API into borrow (`dataSlice`)
and explicit consume (`consumeData`); borrowed bytes are only inspected
before the consume call, and `consumeData` rejects a length above the
currently available payload with `error.NothingAvailable`.

## Method

Fixed ReleaseFast binaries, Linux, `--bench --netz-only`, 4 MiB per stream,
1-MiB stream window, one warmup and three measured samples per invocation,
alternating baseline (B) and candidate (C) in ABBA order. Values are the
final `record=result` `logical_MiB_s`. Upload rows are controls: upload
responses carry no body (`expect_body = false`), so they never enter the
slice path, and the baseline predates the previously adopted one-chunk
upload fast path.

## Results

Download, one stream (the shape the slice path replaces):

| run | MiB/s |
| --- | --- |
| B1 | 222.711 |
| C1 | 256.058 |
| C2 | 258.593 |
| B2 | 200.733 |

Every candidate run (256.058-258.593) beats every baseline run
(200.733-222.711): a strict sweep, +15.0% from the slowest candidate to the
fastest baseline and +21.5% between the means.

Download, four streams (buffered path, unchanged by this change):

| run | MiB/s |
| --- | --- |
| B1 | 223.970 |
| C1 | 214.260 |
| C2 | 220.081 |
| B2 | 212.292 |

The ranges overlap and the means agree within 0.5% (218.13 versus 217.17), as
expected for an inert code path.

Upload, one stream (control):

| run | MiB/s |
| --- | --- |
| B1 | 209.116 |
| C1 | 283.927 |
| C2 | 278.202 |
| B2 | 208.770 |

The candidate sweeps the baseline, but the gain belongs to the previously
adopted one-chunk upload fast path (`1e3b1a1d`), not to this change.

Upload, four streams (control):

| run | MiB/s |
| --- | --- |
| B1 | 234.097 |
| C1 | 211.533 |
| C2 | 232.652 |
| B2 | 230.582 |
| B3 | 233.576 |
| C3 | 231.624 |
| C4 | 236.680 |
| B4 | 235.005 |
| B5 | 228.173 |
| C5 | 232.883 |

The first block had one low candidate run (211.533); the rerun moved the
candidate to 231.624-236.680 against baseline 228.173-235.005. The ranges
overlap, so this is host variance rather than a systematic regression.

## Verification

The single-stream download benchmark verifies every borrowed byte:
`verifyStreamPayload` recomputes the per-stream rolling checksum on the
borrowed slice, and the finished event requires the exact byte count and the
expected checksum. The A/B runs therefore double as byte-exact correctness
checks for the borrow/consume pair.

A new reader test covers the contract directly: `HTTP/3 response reader
borrows DATA before consuming the accepted prefix` borrows the payload,
checks that borrowing leaves `body_read` unchanged, rejects an oversized
consume with `error.NothingAvailable`, consumes a five-byte prefix, borrows
the remaining six bytes, and finishes the stream.

`zig build test-http3 -j1` passes 1013/1017 (4 skipped) on macOS aarch64 and
1017/1017 on Linux x86_64 with the test at `bd79496c`.

## Decision

Adopted. The single-stream download is a strict fixed-binary sweep, the
multi-stream buffered path is unchanged and neutral, and the library APIs
are additive. The slice path applies where a caller can process or verify
payload in place; multi-stream benchmark aggregation stays on the buffered
path until a streaming shape beats it.
