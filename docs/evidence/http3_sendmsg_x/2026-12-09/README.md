# macOS batched UDP send (`sendmsg_x`) probe

## Finding

The PMTUD 4-stream upload client profile puts 1152 of 1296 main-thread
samples in `io.netSendImpl` -> `waitForIo` -> `kqueue.checkCompletion` ->
`__sendmsg`. The sender submits one `sendmsg` syscall per QUIC packet even
when the HTTP/3 batch API hands it four packets. This probe tests whether
macOS's batched `sendmsg_x` interface lowers the per-packet send cost enough
to raise end-to-end upload throughput.

## Microbenchmark

Two-process UDP loopback, 1400-byte datagrams, 400k messages, nonblocking
sockets:

| mode | sender CPU per message |
| --- | --- |
| `sendmsg` per datagram | 11.0-11.3 us |
| `sendmsg_x` in groups of four | 7.3-7.5 us |

The batched receiver dropped about 40% of the burst in this microbenchmark,
so the batched number is a lower bound on delivery work.

## Prototype

The zio std.Io UDP adapter gained a macOS fast path in `netSendImpl`:

- batches of 2-64 messages without the confirmation flag build an
  `msghdr_x` array (name, iovec, control, `msg_datalen`) and call
  `sendmsg_x` once;
- a partial or failed batch falls back to the portable per-message path for
  the unsent suffix, preserving exact progress and error semantics;
- single messages and confirmation requests keep the existing path.

The patch is stored as `zio-sendmsg-x.patch`. A `sample` run of the candidate
binary confirms the fast path executes: 217 samples in `sendmsg_x` versus 8
in the per-message fallback `__sendmsg`.

## A/B

Fixed binaries from the same netz tree: baseline with zio `8f4ce3a` and
candidate with the patched zio. Shape: HTTP/3 netz-net upload, 4 MiB per
stream over four streams, PMTUD on, one warmup and five measured samples per
invocation, five interleaved baseline/candidate rounds. Logical MiB/s
medians per invocation:

| round | baseline | sendmsg_x |
| --- | --- | --- |
| 1 | 82.05 | 78.52 |
| 2 | 80.64 | 83.34 |
| 3 | 76.23 | 80.69 |
| 4 | 81.31 | 79.48 |
| 5 | 82.56 | 79.26 |

Overall medians: baseline 81.12 (min 69.41, max 82.84), candidate 82.24 (min
71.67, max 85.16). The candidate loses four of five run-level medians
(median of medians 81.31 versus 79.48), so it fails the interleaved
every-run-beats-every-baseline adoption rule.

## Interpretation

Lowering the send syscall cost does not raise end-to-end throughput at this
four-datagram shape. The flow is not syscall-throughput-bound here: the ACK
clock and receive side remain the limit, and the four-datagram bursts may
add receiver drops and retransmissions. The patch was rejected for the
HTTP/3 4-message shape and zio stayed at `8f4ce3a` at that point.

Follow-up: the WebTransport stream sender batches up to 64 packets per call.
The same patch improved netz-net (+4.3%, clean sweep at ten samples) but
suppressed the netz client + wtransport server high mode (baseline reached
66 MiB/s, candidate maximum 34 MiB/s), so it was reverted in zio (`4099e6f`)
and the netz pin returned to `8f4ce3a`. See
`docs/evidence/webtransport_sendmsg_x/2026-12-09/`. The HTTP/3 4-message
result remains neutral.
