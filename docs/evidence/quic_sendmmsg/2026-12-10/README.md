# Linux sendmmsg batching (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Library revision: `95b51322`. zio: `4117b94`
`fix(io): decode sendmmsg errors with the Linux syscall errno` (the candidate
was first committed as `b6c5905`, reverted as `0010dec` after a Debug-mode
A/B, re-applied as `63be7d3` after the ReleaseFast A/B below, and fixed as
`4117b94` when the full zio Linux suite caught the raw-syscall errno
decoding).

## What changed

zio's `netSendImpl` submitted one `sendmsg` per message. The QUIC batch API
(`Connection.sendManyProgress`, used by the HTTP/3 body sender) already hands
zio up to 16 datagrams per call, so the change adds a Linux
`sendmmsg(MSG_DONTWAIT)` fast path for those batches and keeps the existing
per-message async path for the remainder when the socket buffer fills.

A strace count on a 4-MiB single-stream upload confirmed the fast path:
the candidate issued 7322 `sendmmsg` calls and zero `sendmsg`; the pinned
baseline issued 8393 `io_uring_enter` calls and zero `sendmsg` (the pinned
zio already submits each message through io_uring).

## Method

Two fixed binary pairs were built from the same netz source with
`-Doptimize=ReleaseFast`: the baseline against the pinned zio `8f4ce3a`, the
candidate against the local zio `b6c5905`. The harness ran
`--bench --netz-only --mode=upload` with one warmup and three measured samples
per invocation, alternating baseline (B) and candidate (C) in ABBA order.
Values are `logical_MiB_s` from the final `record=result` line.

An earlier A/B used the default Debug binaries built by the interop step and
was discarded: the same shape measured ~30 MiB/s instead of ~200 MiB/s, so
that run could not answer the performance question.

## ReleaseFast results

4 streams, 64 MiB per stream (the known bulk-upload gap):

| run | MiB/s |
| --- | --- |
| B1 | 226.287 |
| C1 | 261.941 |
| C2 | 262.481 |
| B2 | 232.885 |
| B3 | 217.634 |
| C3 | 247.942 |
| C4 | 251.447 |
| B4 | 217.096 |

Every candidate run (247.942-262.481) beats every baseline run
(217.096-232.885): a strict sweep, about +12-14% over the baseline median.

4 streams, 4 MiB per stream (standard matrix shape), two ABBA blocks:

| run | MiB/s |
| --- | --- |
| B1 | 194.713 |
| C1 | 208.681 |
| C2 | 207.405 |
| B2 | 216.148 |
| B3 | 218.273 |
| C3 | 234.086 |
| C4 | 208.692 |
| B4 | 195.772 |
| B5 | 222.076 |
| C5 | 214.414 |
| C6 | 232.912 |
| B6 | 222.056 |
| B7 | 220.986 |
| C7 | 231.412 |
| C8 | 231.282 |
| B8 | 196.855 |
| B9 | 201.876 |
| C9 | 233.270 |
| C10 | 206.301 |
| B10 | 213.373 |

Candidate median 222.9 versus baseline 214.8 MiB/s (+3.8%); the ranges
overlap because the 16-MiB transfer spends proportionally more time in
connection setup and host noise, but the candidate minimum (206.3) stays
above the baseline's low mode (194.7-202.0) and the median improves.

16 streams, 4 MiB per stream:

| run | MiB/s |
| --- | --- |
| B1 | 167.262 |
| C1 | 156.383 |
| C2 | 234.066 |
| B2 | 197.355 |
| B3 | 146.638 |
| C3 | 255.220 |
| C4 | 231.540 |
| B4 | 162.436 |

Candidate median 232.8 versus baseline 164.8 MiB/s (+41%); the three high
candidate runs (231.5-255.2) beat every baseline run, while one candidate run
(156.4) sits inside the baseline's 146.6-197.4 spread.

## Final pinned verification

The final netz pin (`e26ceb94`, zio `4117b94`) was rebuilt with
`-Doptimize=ReleaseFast` and re-ran the bulk shape against the original
baseline:

| run | MiB/s |
| --- | --- |
| B1 | 219.123 |
| C1 | 267.226 |
| C2 | 267.647 |
| B2 | 228.974 |

Every pinned candidate run beats every baseline run (~+17-22%), confirming
the adopted revision retains the gain. The full zio Linux suite passes
769/769, and the Linux netz roots pass: QUIC 1230/1232 (2 skipped), HTTP/3
1016/1016 and WebTransport 806/806.

The same pinned binaries with `--pmtud` (the library default; the benchmark
pins it off for the fixed-shape comparison) measured 283.1 and 286.5 MiB/s
on the bulk shape versus 240.7 and 254.8 with PMTUD off, so the production
default is about 13% above the fixed-shape number.

GSO and GRO were also measured on both endpoints. GSO alone stayed within
2-3% of the fixed shape (265.2/271.8 off versus 272.9/277.9 on), and
GSO+GRO was slower (267.1/252.8 off versus 234.5/245.9 on), so the benchmark's
`gso=false gro=false` shape remains the faster loopback configuration and no
default changed.

## Cross-pair refresh

The balanced upload 2x2 was rerun at the adopted pin with Go 1.24.13
(`http3_quic_go_bench_matrix.sh`, two repeats of four rotations, 24 samples
per cell, 4 streams x 4 MiB):

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 208.67 | 122.02 | 235.17 |
| netz-client+quic-go-server | 233.13 | 202.88 | 255.83 |
| quic-go-client+netz-server | 179.08 | 166.88 | 190.06 |
| quic-go-client+quic-go-server | 167.44 | 156.45 | 174.72 |

The netz client sender leads the quic-go control by 39% (233.13 versus
167.44), and the netz-net pair is 1.25x the control. The netz-net minimum
(122.02) is shared-host variance; the fixed-binary A/B above is the adoption
basis, not this cross-day matrix.

The same matrix in the download direction (netz server sender):

| role pair | median | min | max |
| --- | --- | --- | --- |
| netz-client+netz-server | 204.62 | 183.34 | 224.61 |
| netz-client+quic-go-server | 148.64 | 94.46 | 164.72 |
| quic-go-client+netz-server | 242.51 | 217.17 | 262.38 |
| quic-go-client+quic-go-server | 161.12 | 88.13 | 162.79 |

Against the same quic-go client, the netz server sender is 50% ahead
(242.51 versus 161.12), and the netz-net download median rises from the
2026-12-09 matrix's 174.08 to 204.62. The remaining same-host interaction is
on the receiver: against the same netz server, the netz client receiver
(204.62) is about 16% below the quic-go client receiver (242.51), and the
upload matrix shows the analogous 10% gap on the netz server receiver.

A `perf` profile of the netz server receiver during a 64-MiB upload is 77%
user-space and 22% kernel; the top self symbols are GHASH (about 3%),
`memcpy` (1.9%), short-packet decryption (2.2%), and stream insertion (1.3%).
The quic-go server receiver under the same workload is also 78% user-space
and 22% kernel, with top self symbols in the benchmark's payload verification
(10.4%), AES-GCM decryption (4.4%), `memmove` (2.0%) and Go scheduler locks
(about 5%). The two profiles are structurally similar, so the remaining
10-16% receiver gap is broad per-packet overhead rather than one hotspot;
the next step is call-graph attribution of the receive path before choosing
a candidate.

A separate `perf` profile of the netz download client receiver (4 streams x
4 MiB) is 55% user-space and 44% kernel, twice the upload receiver's kernel
share. Top user symbols are the benchmark's one-time `PayloadSet.init`
(11.9%), `memmove`/`memcpy` (7.6%), short-packet decryption (3.4%), GHASH
(4.0%), HTTP/3 frame parsing (3.6%), and the zio poll/executor paths (about
7%). The download receiver is therefore syscall- and copy-heavy rather than
protocol-hot; the receive/ACK syscall path and the stream-buffer-to-caller
copy are the next candidates, not a single parser or crypto function.

A later call-graph profile at `7a55fa86` refines the receiver picture. The
client's CPU per 4 x 4-MiB sample is close to the quic-go client's (74 ms
versus 69 ms of task-clock), so the throughput gap is not raw receive CPU.
The user-space cost is concentrated in the response routing subtree (about
15% of samples: stream reassembly growth `realloc` copies about 4.4%,
payload insertion about 1.9%, bitmap growth about 1%, routing checks about
4%) and short-packet decrypt/parse (about 7%). The netz client also
sends about three times more feedback datagrams than the quic-go client
(7,012 versus 2,387 per four rounds at the same shape), and the netz sender
is CPU-bound while processing them. ACK-threshold diagnostics at 4 and 8
did not improve the download (8 halved throughput), so the remaining gap is
an ACK/pacing interaction with the sender rather than a single receiver
hotspot. The next candidates are smooth ACK decimation with timers (as
quic-go does) or cheaper sender-side ACK processing, not more receive-side
batching.

## Raw QUIC cross-pair check

`zig build bench-quic-quic-go -Doptimize=ReleaseFast` also passes at the pin
with verified checksums (log:
[raw-quic-cross-pairs.log](raw-quic-cross-pairs.log)). Its netz client
writes one datagram-sized chunk per `sendStream` call
(`application_chunk_effective=1152`), so every `netSend` batch contains one
datagram and the sendmmsg path cannot batch across packets. The cross-pair
numbers are high-variance and the harness has no same-implementation
controls (upload 4-stream medians: netz client 125.11, quic-go client
202.65 MiB/s), so they are not used for attribution. The HTTP/3 body path
batches four streams per call and is the shape that benefits from sendmmsg;
raw single-stream writers remain bound by the synchronous per-call send
path, which is a separate architectural item.

A `perf` profile of the raw netz client sender is 47% user-space and 49.5%
kernel. User time is spread across GHASH/decrypt (about 10%), receive, ACK
and timer servicing (about 12%), and many small functions.
`Connection.sendStreamUntil` stages one packet per `sendManyProgress` call
and asserts `sent_count <= 1`, so a bulk write repeats the timer/ACK
servicing and one socket submission per packet. Batching several staged
packets per call is the next candidate: it requires changing the commit
logic to sum the sent prefix, preserving FIN/flow-control/congestion
semantics, and adding a bulk-write benchmark shape because the current raw
benchmark caps each write to one datagram.

## Rejected: direct recvmmsg receive fast path

The receiver profile above pointed at the receive/ACK syscall path, so a
direct Linux `recvmmsg` fast path was tried in zio's multi-message receive,
mirroring the adopted `sendmmsg` send fast path and carrying per-message
control buffers so ECN reception keeps working. The QUIC endpoint asks for 16
messages with control buffers, which the waiting path serves with one
`io_uring` receive per message: a strace of the 4-stream download client
counted 29,349 `io_uring_enter` calls and zero `recvmmsg` for 16 MiB. With the
candidate fast path the same shape counted 3,264 `recvmmsg`, 685
`io_uring_enter` and 2,143 `sendmmsg`, a 4.9x syscall reduction.

Fixed ReleaseFast binaries were compared in ABBA order (`--bench --netz-only`,
4 MiB per stream, one warmup and three samples per invocation). Values are
`logical_MiB_s` ranges over three baseline and three candidate invocations:

| shape | baseline | candidate |
| --- | --- | --- |
| download 1 stream | 244.6-262.4 | 225.9-264.5 |
| download 4 streams | 197.5-222.7 | 185.9-216.9 |
| upload 1 stream | 252.5-283.3 | 241.2-252.7 |
| upload 4 streams | 205.3-233.4 | 219.0-246.4 |

The single-stream shapes regress because the fast path adds one failed
non-blocking attempt whenever the receive queue is shallow, while the
four-stream upload improves and the four-stream download stays inside the
baseline range. No shape is a strict sweep, so the candidate was rejected and
the local zio tree was restored to `4117b94`; netz keeps that pin.

The syscall reduction did not raise throughput because the download receiver
is not syscall-bound in this harness: the quic-go client spends 47% of its
time in the benchmark's per-byte payload verification yet still receives
faster, so the remaining receiver gap is user-space per-packet work
(decryption, frame routing, stream insertion), not syscall count. Future
receiver work should target that per-packet cost rather than further batching
of the socket boundary.

## Decision

Adopted. The targeted bulk shape is a strict fixed-binary sweep, the standard
and 16-stream shapes improve their medians without a regression, and the
strace evidence confirms the syscall batching is active. zio carries the
change at `4117b94`; netz pins that revision. The macOS `sendmsg_x` candidate
remains rejected for the receiver high-mode suppression recorded in
`docs/performance_status.md`.
