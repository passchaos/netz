# Multi-packet stream-write batching (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Library revisions: `a7abb3fd` (batching) and `66d38f2f`
(packet-number offset sizing fix).

## What changed

`Connection.sendStreamUntil` used to stage one packet per `sendManyProgress`
call and asserted `sent_count <= 1`. A multi-packet write therefore repeated
the timer/ACK servicing and one socket submission per packet. The function now
stages up to `stream_send_batch_packets` (16) packets within the stream's
flow-control credit, submits them as one batch, and commits only the
socket-visible prefix. FIN, flow-control tails, congestion prefixes and
deadline errors keep their previous semantics; a single-packet write still
submits a one-packet batch.

The first A/B run exposed a real sizing bug: the staged frame sizes were
computed with packet offset 0, so packets crossing the 2-byte to 4-byte packet
number boundary exceeded the datagram and failed with `DatagramTooLarge`.
`streamFrameFitsSendBudget` now takes the staged packet offset
(`66d38f2f`).

## Method

Two fixed binaries were built from the same source tree with
`-Doptimize=ReleaseFast`: the baseline at `e31ae715` and the candidate at
`66d38f2f`. The raw QUIC benchmark's `sendPayloads` normally writes one
datagram-sized frame per call (`application_chunk_effective=1152`), which
never exercises the batching path. For this A/B the benchmark was patched
(temporary harness tooling, not part of the library change) to:

- add `Config.bulk_chunk` and `--bulk-chunk`, with `effectiveChunk`
  returning the requested chunk up to 64 KiB instead of the datagram cap;
- route bulk payloads through `Connection.sendStreamWithDeadline` with the
  full 16-KiB chunk instead of a single `sendWithDeadline` frame;
- exclude the wire-invisible `bulk_chunk` flag from `validateRecord`'s
  config comparison.

Shape: four streams, 4 MiB per stream, 16-KiB write chunks, 1 warmup and 3
measured samples per invocation, alternating baseline (B) and candidate (C)
in ABBA order. Values are the final `record=result` `logical_MiB_s`.

## Results

| run | MiB/s |
| --- | --- |
| B1 | 96.659 |
| C1 | 267.332 |
| C2 | 260.086 |
| B2 | 114.073 |
| B3 | 97.105 |
| C3 | 262.200 |
| C4 | 267.449 |
| B4 | 115.175 |
| B5 | 104.853 |
| C5 | 240.876 |
| C6 | 237.875 |
| B6 | 97.517 |

Every candidate run (237.875-267.449) beats every baseline run
(96.659-115.175): a strict sweep, about 2.6x the baseline median. The
baseline's per-call timer/ACK servicing and one-packet submission dominate
this shape; the candidate's staged batch amortizes both.

## Verification

The batching commits pass the focused roots on macOS aarch64:

| Root | Result |
| --- | --- |
| QUIC | 1206 passed, 26 skipped (1232 total) |
| HTTP/3 | 1012 passed, 4 skipped (1016 total) |
| WebTransport | 804 passed, 2 skipped (806 total) |

The same roots pass on the Linux x86_64 host at `4d3ced9f`, where the send
path also uses zio's `sendmmsg` fast path: QUIC 1230/1232 (2 skipped),
HTTP/3 1016/1016 and WebTransport 806/806.

The QUIC root also asserts that a multi-packet write submits a single
`netSend` batch (`failed.last_message_count > 1`) and that a deadline
interrupt commits exactly the socket-visible prefix while the suffix remains
reusable. The one-packet-per-call raw benchmark shape is unaffected because
it uses `sendWithDeadline` rather than `sendStream`. The zero-copy
`sendStreamSlices` path keeps its own per-packet loop and is a follow-up if
the slices shape needs the same batching.

## Single-stream HTTP/3 API choice

The WebTransport H3 stream send already stages up to 64 packets per batch
(`stream.sendWithProgress`), so it does not need the raw `sendStream`
batching. The HTTP/3 single-stream shapes were measured directly:

| send API | 4-MiB single-stream upload |
| --- | --- |
| `send_api=batch` (one chunk per call) | 183.97 MiB/s |
| `send_api=fragment` (resumable DATA fragments) | 274.05 MiB/s |

The fragment path is already the faster single-stream API; the batch path is
designed for multi-stream batches (the 4-stream matrix reaches 208.67-233.13
MiB/s because each call stages four packets). The earlier idea of batching
the fragment writer is therefore not a candidate: it would add batching to a
path that is already ahead. Single-stream applications should use the
fragment API, and the batch API's one-chunk-per-call shape remains a caller
choice rather than a library gap.
