# netz performance status

This page is the cross-protocol status for the long-running goal of bringing
HTTP/1, HTTP/2, HTTP/3, QUIC, WebSocket and WebTransport to the best measured
performance. It is not a completion claim; each row links to the evidence
directory with raw logs, commands and the exact revisions.

Method rules used throughout:

- comparisons are same-application-shape, with both implementations on the
  same host, compiler/build mode and workload;
- protocol matrices use balanced 2x2 controls (netz/netz, both cross pairs,
  peer/peer) in rotated order, so a receiver or sender effect can be attributed
  rather than inferred from cross pairs;
- a performance change is adopted only when every candidate run beats every
  baseline run in an interleaved fixed-binary A/B; rejected candidates and
  their numbers are kept in the evidence directories;
- benchmarks that pin a fixed datagram size disable DPLPMTUD explicitly
  (`OneRttConfig.enable_pmtud = false`), so the library default cannot
  silently replace the measured shape with the probe ceiling.

## HTTP/1 versus Hyper 1.11.0

| workload | netz | Hyper | netz speedup |
| --- | --- | --- | --- |
| 16-deep pipeline | 3342 ns/req | 3346 ns/req | 1.001 |
| 1-MiB fixed body | 1,080,169 ns | 1,154,117 ns | 1.068 |
| 1-MiB chunked body | 1,208,508 ns | 1,521,608 ns | 1.259 |

The pipeline gate runs a blocking client on the calling thread and the server
on a dedicated background executor, matching Hyper's shape; the earlier
cooperative single-executor shape measured 0.72-0.75 and was an embedding
artifact. Evidence: `docs/evidence/http1_hyper_ab/2026-12-08/`.

On the Linux x86_64 host the same gate (Hyper v1.11.0 at the pinned revision,
CPU 0) measured 525 versus 584 ns/request for the 16-deep pipeline (1.112x),
200,512 versus 204,976 ns for the 1-MiB fixed body (1.022x) and 216,059
versus 296,599 ns for the 1-MiB chunked body (1.373x). The Linux pipeline
and chunked-body leads grow over macOS; the fixed-body lead narrows. A HEAD
recheck of the chunked 1-MiB shape on CPU 0 measured netz 242,405-246,454
versus Hyper 329,042-337,834 ns (8/8, about 1.36x), while the same shape on
CPUs 0-1 is parity (4/8), so the chunked lead is single-core-pinned. A
two-CPU pinned control for the pipeline (6 ABBA pairs) measured netz 611-630
ns versus Hyper 676-729 ns, the same 0.90 netz/Hyper ratio as the
single-CPU gate, so the result is not a pinning-width artifact. A HEAD rerun
at `742232d1` with the gate's pinned Hyper `67ace648` (temporary worktree,
shared checkout untouched, 5 ABBA samples, CPU 0) measured 554 versus 624
ns/request for the pipeline (1.126x), 219,901 versus 232,182 ns for the
1-MiB fixed body (1.056x) and 239,656 versus 332,969 ns for the 1-MiB
chunked body (1.389x); every netz sample beat every Hyper sample in all
three workloads. Evidence:
`docs/evidence/http1_hyper_ab/2026-12-09/` and
`docs/evidence/http1_body_hyper_ab/2026-12-10-linux/README.md`.

At `341ae73c`, the body A/B harness on Linux (16-KiB streaming body, CPUs
0-1, eight interleaved pairs) has Hyper ahead at 16 KiB: Hyper 12,245-12,762
ns versus netz 17,071-18,607 ns (Hyper won 8/8, about 1.42x at the median),
while the 1-MiB shape has netz ahead (230,938-242,526 versus
246,952-255,116 ns, netz won 8/8, about 1.06x). `strace` over 2,000 16-KiB
exchanges counts 27,429 netz syscalls (io_uring_enter 10,491, poll 6,301)
versus 16,963 for Hyper (epoll_wait 8,410, writev 4,200), and the profile is
90% kernel, so the small-body gap is syscall-bound and is the next HTTP/1
target. A zio direct-`sendmsg` fast-path experiment cut the same run's
syscalls 7.6% (io_uring_enter 10,491 to 8,392, poll 6,301 to 4,201) but
improved the 16-KiB median only about 3% (7/8 pairs, one 0.2% loss), and the
combined read variant won 6/8, so it was rejected per the strict A/B rule.
A follow-up executor-placement A/B at `0ddb106d` shows both zio sides run
faster on the blocking path: a server-owned runtime loses 8/8 (20,390-20,830
versus 19,566-20,238 ns), and a blocking client beats the io_uring client 8/8
in one order (17,382-18,046 versus 18,195-18,779 ns) and 4/4 with the order
reversed. The fastest netz shape (both sides blocking) still loses 8/8 to
Hyper at 16 KiB: 17,435-18,229 versus 12,657-13,219 ns (about 1.37x), so the
gap is not an executor-placement artifact. netz writes the head and body as
two transport operations while Hyper coalesces a message into one
`writev`/read, and the blocking path polls before every operation; the next
target is coalescing the head with the first body write.

At `d3e72976`, `coalesce_head` defers the serialized head until the first
fixed-length body write or `finish`, so request and response heads travel
with the body in one vectored write (`flushHead()` keeps headers-first
streaming possible; chunked, suppressed, 100-continue and deadline-bounded
starts stay eager). It became the default at `3e2ef023` after the 512-test
HTTP/1 suite passed with the flipped default and the audited non-test
fixed-length caller was found to use chunked framing; `coalesce_head = false`
restores the eager head write. On Linux with both netz sides blocking, 16-KiB
round trips drop 8/8 from 17,275-17,985 to 10,718-11,417 ns (about 37%), and
the default-versus-eager A/B on the flipped-default binary wins 8/8 again
(10,187-10,811 versus 18,189-18,768 ns, about 43%). The
coalesced binary beats Hyper 8/8 in the same session: 11,019-11,621 (mean
11,314) versus 12,783-13,369 ns (mean 13,114), about 14% ahead; a second
same-session A/B on the flipped-default binary, run without any flag,
measured 10,257-10,791 (mean 10,422) versus 12,845-13,418 ns (mean 13,103),
about 20% ahead; with the benchmark's default embedding (client on the main
zio executor, server blocking) it wins 8/8 again at 10,034-10,731 (mean
10,421) versus 12,443-13,117 ns (mean 12,667), about 18% ahead. A kernel
loopback capture of the 16-KiB shape (100,020 exchanges, 1,638,400,000
payload bytes per direction) measured netz 1,647,528,281 / 1,645,933,547
wire bytes versus Hyper 1,648,949,775 / 1,647,370,178: netz moves 0.09%
fewer bytes with identical payload, so the lead is not from moving fewer
bytes. The 1-MiB
control also wins 6/6 (about 3.6% lower), so the
16-KiB deficit is now a
lead. At `fe7fa226` the streaming head read prefetches up to 16 KiB of body
data beyond `max_head_bytes` (the head limit itself is unchanged), so the
coalesced message completes in one read per side. The 16-KiB shape wins 8/8
again, 10,825-11,274 versus 11,863-12,236 ns (about 8% lower); the 64-KiB
control wins 4/4 (about 3%) and the 1-MiB control is neutral (means 232,690
versus 232,794 ns). The final same-session A/B against Hyper wins 8/8:
9,906-10,447 (mean 10,102) versus 12,234-12,811 ns (mean 12,503), about 24%
ahead, with one send, one receive and one poll per side per exchange. The
1-MiB shape with the same binary also wins 6/6, 229,171-234,636 versus
247,350-254,492 ns (about 8% ahead). Evidence:
`docs/evidence/http1_body_hyper_ab/2026-12-10-linux/README.md`.

## HTTP/2 versus Hyper 1.11.0

Single-stream body A/B: 16-KiB round trips 79,474 ns versus 141,743 ns (1.78x),
1-MiB round trips 2,815,119 ns versus 4,170,493 ns (1.49x). Evidence:
`docs/evidence/http2_body_hyper_ab/2026-12-08/`.

On the Linux x86_64 host the same body A/B with the pinned Hyper v1.11.0 and
the benchmark process pinned to two CPUs measured 16-KiB medians 17,112.5
versus 36,464.5 ns (2.13x; netz won 8/8 interleaved pairs) and 1-MiB medians
940,061.5 versus 1,390,112.5 ns (1.48x; netz won 12/12 pairs). Without
pinning, the 1-MiB netz samples were bimodal (~0.95-1.06 ms and ~1.27-1.60
ms) as the process floated across busy host CPUs, so the pinned run is the
primary result and matches the macOS 1.49x reference. Evidence:
`docs/evidence/http2_body_hyper_ab/2026-12-09/`.

A kernel loopback capture at `04fbc34e` (20,020 exchanges, 328,007,680
payload bytes per direction) measured netz 330,915,308 / 330,775,276 wire
bytes versus Hyper 334,000,423 / 332,523,523: netz moves 0.92% / 0.53% fewer
bytes and uses about half the client-to-server packets (39,981 versus
80,027) for the same payload, so the ~2.1x latency lead is not a smaller
transfer. Evidence:
`docs/evidence/http2_body_hyper_ab/2026-12-10-linux/README.md`.

At `ffa5455c`, a HEAD refresh of the pinned Linux A/B again won all 8
interleaved pairs: 16-KiB medians 17,659.5 versus 37,087.5 ns (2.1x) and
1-MiB medians 1,015,854 versus 1,391,351 ns (1.37x). The 1-MiB absolute
values are slightly above the 2026-12-09 run (940,061.5 ns) but the ordering
and margins are unchanged. Evidence:
`docs/evidence/http2_body_hyper_ab/2026-12-10-linux/`.

h2c end-to-end shapes at `cffe06b0` (netz medians versus Hyper criterion
runs): consecutive empty 45.8 versus 53.0 us (1.16x), 10-byte POST 44.2 versus
81.7 us (1.85x), 100-KiB POST 91.5 versus 187.5 us (2.05x), parallel x10 empty
51.9 versus 75.5 us (1.46x), parallel 10-KiB x100 chunks 6.81 versus 12.46 ms
(1.83x), parallel 1-MiB responses 5.30 versus 8.08 ms (1.53x). Evidence:
`docs/evidence/http2_h2c_zio/2026-12-08/`.

## WebSocket

- RFC 8441 over H2 versus Hyper, balanced controls: netz/netz 114.0 us per
  round trip versus Hyper/Hyper 143.4 us; grouped medians put the netz server
  and client ahead. Evidence:
  `docs/evidence/websocket_hyper_h2_bench/2026-12-08-controls.json`.
- RFC 9220 over H3 versus quic-go, balanced 2x2 at `4bc3bc3d`: netz/netz 41.96,
  netz client + quic-go server 34.87, quic-go client + netz server 34.43,
  quic-go/quic-go 31.08 logical MiB/s; the netz client is 3-7 MiB/s ahead and
  the netz server 4-8 MiB/s ahead. Evidence:
  `docs/evidence/websocket_h3_quic_go_matrix/2026-12-08/`.
- A 2026-12-09 refresh at `376e0f74`, with the benchmark explicitly pinning
  `enable_pmtud = false` (the library default is on), completed 32/32
  invocations: netz/netz 43.12, 37.85, 39.08 and 33.99 logical MiB/s. The
  ordering is unchanged; the netz client is 3.9-4.0 MiB/s ahead and the netz
  server 5.1-5.3 MiB/s ahead. The 2026-12-08 matrix remains the reference.
  Evidence: `docs/evidence/websocket_h3_quic_go_matrix/2026-12-09-retry/`.
- A Linux x86_64 2x2 of the same WS-H3 shape (8 samples per cell) measured
  177.91 (netz/netz), 129.15, 137.14 and 68.49 logical MiB/s; the macOS
  reference is 43.12, 37.85, 39.08 and 33.99. The Linux platform raises every
  cell, and the netz-net lead over quic-go/quic-go grows from 1.27x on macOS
  to 2.6x. Cross-platform observation, not a same-host A/B. Evidence:
  `docs/evidence/linux_verify/2026-12-09/README.md`.
- At `111facb7`, a 4-sample-per-cell recheck on the same Linux host measured
  medians 169.00 (netz/netz), 126.97 (netz client + quic-go server), 133.88
  (quic-go client + netz server) and 65.59 (quic-go/quic-go) logical MiB/s:
  netz-net is 2.58x quic-go/quic-go and every netz-net sample beats every
  quic-go/quic-go sample, so the later HTTP/3 adoptions did not regress
  WS-H3. Evidence:
  `docs/evidence/websocket_h3_quic_go_matrix/2026-12-10-head/README.md`.
- A Linux x86_64 RFC 8441 h2c binary-echo check (4-KiB payload, 1000
  roundtrips) measured 17,040 ns/roundtrip for netz/netz, 19,284 for netz
  client + Hyper server, 17,371 for Hyper client + netz server and 19,357
  for Hyper/Hyper. The netz server is the faster receiver and netz-net is
  6.7x faster than the macOS reference (114.0 us). Cross-platform
  observation, not a same-host A/B. Evidence:
  `docs/evidence/linux_verify/2026-12-09/README.md`.

## HTTP/3 versus quic-go

Balanced 2x2, 4-MiB streams (24 samples per cell): download medians 68.08
(netz/netz), 69.48 (netz client), 56.67 (netz server) and 57.33
(quic-go/quic-go) logical MiB/s; upload medians 64.16, 51.98, 66.92 and 54.56.
The netz receiver is about 12 MiB/s ahead in both directions and netz-net
beats quic-go/quic-go on the standard shape. At 64 MiB the receiver lead
persists (11-17 MiB/s) while the quic-go sender is 5.9-8.6 MiB/s ahead on bulk
upload. Evidence: `docs/evidence/http3_quic_go_matrix/2026-12-08/`.

A 2026-12-09 recheck on the current tree (24 samples per cell, the benchmark
explicitly keeps PMTUD off for this shape) measured download 69.42, 72.04,
60.92 and 58.39, and upload 66.66, 54.69, 70.02 and 53.16; the ordering is
unchanged and the deltas are within run variance. Evidence:
`docs/evidence/http3_quic_go_matrix/2026-12-09-standard/`.

On the Linux x86_64 host at the adopted sendmmsg pin (`4117b94`, 2026-12-10),
the same 4-MiB 2x2 (24 samples per cell, Go 1.24.13, PMTUD off) measured
upload 208.67 (netz/netz), 233.13, 179.08 and 167.44, and download 204.62,
148.64, 242.51 and 161.12 logical MiB/s. The netz sender is 39% ahead on
upload and 50% ahead on download against the same peer, while the same-host
netz receiver trailed the quic-go receiver by 10-16% in that measurement (see
the timing correction below); a `perf` profile of the
receiver is 77% user-space with no single hotspot. Receiver work is the next
Linux target. Evidence:
`docs/evidence/quic_sendmmsg/2026-12-10/README.md`.

Those download cells used a harness that rebuilt the 16-MiB expected payload
inside the timed region on every sample. `09413858` reuses the payload set
built once before the round loop (the upload path already did), removing
8.6-10.4% of client CPU from the timed download. With the fixed harness the
netz receiver measured about 4% ahead on the single-stream download (186.5
versus 179.2 MiB/s) and about 6.6% behind on four streams (159.0 versus
170.2) at `0b5cf411`. At `da091b8b`, after the ACK-retire and buffered-growth
adoptions, the alternating comparison is parity on four streams (netz
invocation medians 159.4-167.3 versus quic-go 159.9-168.8) and netz about 5%
ahead on one stream (183.0 versus 174.0); host drift moved both
implementations by up to 8 MiB/s between blocks. Library A/Bs used the same
harness on both sides and are unaffected. Evidence:
`docs/evidence/http3_download_timing_fix/2026-12-10/README.md`.

At `6ff430a0`, the upload sender comparison against the same netz server
receiver has every netz sample above every quic-go sample: 179.6 versus
128.8 MiB/s at four streams (+39%) and 180.6 versus 112.5 at one stream
(+60%) at the median of medians. Evidence:
`docs/evidence/http3_upload_sender_head/2026-12-10/README.md`.

At `527ce9d2`, the upload server receiver comparison (same netz client
sender) has the netz server ahead of the quic-go server: 4-stream high mode
178.7-185.9 versus 169.1-178.4 MiB/s and 1-stream 182.3-183.3 versus
166.2-176.5, with one shared-host stall block near 97 MiB/s in each cell.
The earlier 12% netz server receiver deficit is reversed. Evidence:
`docs/evidence/http3_upload_server_receiver_head/2026-12-10/README.md`.

At `aa2aff66`, the 64-MiB-per-stream bulk upload (same netz server receiver)
has every netz sample (239.8-256.3 MiB/s) above every quic-go sample
(172.4-181.6), +39% at the mean. The earlier record's quic-go sender lead on
bulk upload is reversed. Evidence:
`docs/evidence/http3_bulk_upload_sender_head/2026-12-10/README.md`.

A direct Linux `recvmmsg` receive fast path (with per-message ECN control)
cut the 4-stream download client's syscalls 4.9x (29,349 `io_uring_enter` to
3,264 `recvmmsg` plus 685 `io_uring_enter`) but did not improve throughput:
the single-stream shapes regressed from the extra shallow-queue attempt and
the four-stream shapes stayed inside the baseline range. The candidate was
rejected and zio remains at `4117b94`. A call-graph profile at `e450eacf`
then shows the remaining download gap is feedback-bound rather than
receive-CPU-bound: the netz and quic-go clients use similar CPU per sample
(74 versus 69 ms) while the netz client sends about three times more
feedback datagrams (7,012 versus 2,387 per four rounds), and the netz sender
is CPU-bound processing them. ACK thresholds 4 and 8 did not improve the
download (8 halved it), so smooth ACK decimation or cheaper sender-side ACK
processing are the next candidates. Evidence: the same file.

A HEAD profile at `85872f62`, after the ACK retirement, shows the ACK and
recovery subtree at about 5-6% of sender self time with no dominant
function: loss detection is the largest at 1.83%, each recovery-queue
operation is below 0.9%, and AEAD, frame encoding and the harness dominate
the rest. The ACK-retirement fix removed the previous 9.54% hotspot, so no
further single ACK-path optimization is indicated; thinning ACKs remains
rejected because it hurt the peer sender. Evidence:
`docs/evidence/http3_sender_profile/2026-12-10-head/README.md`.

A HEAD receiver profile at `85872f62` shows the same spread: memcpy 6.52%
(QPACK response decode 1.6%, stream reassembly 1.06%, ACK encoding 1.01%),
response routing 4.23%, decrypt 3.05%, zio poll 2.81% and GHASH 2.48%, with
no dominant function. The receiver is already ahead of the quic-go receiver
against the same sender, so the profile does not indicate a throughput
optimization. Evidence:
`docs/evidence/http3_receiver_profile/2026-12-10-head/README.md`.

At `aebc3427`, the recovery queue retires an acknowledged prefix with a head
index and compacts once per 256 retirements instead of moving the live queue
on every ACK, removing the `Queue.applyAck` memmove that was 9.54% of the
sender's CPU. A fixed-binary A/B pinned to CPUs 28-30 swept the four-stream
shapes: download 146.5 versus 138.0 MiB/s (+6.2%) and upload 179.9 versus
156.7 (+14.7%) at the median of per-invocation medians; the single-stream
shapes improved their medians by 2.9-7.1%. Evidence:
`docs/evidence/quic_ack_queue_retire/2026-12-10/README.md`.

At `cd9a1f71`, the HTTP/3 buffered response set reserves its configured
per-stream bound once a stream passes 64 KiB instead of growing
geometrically to the full body, removing the realloc copies that were about
4.4% of the download client's CPU. The four-stream download A/B swept every
candidate invocation median (171.2-177.3) above every baseline median
(160.2-165.4 MiB/s), +5.4% at the median of medians, while the streaming
single-stream path and the upload controls were unchanged. Evidence:
`docs/evidence/http3_response_buffer_growth/2026-12-10/README.md`.

At `1e3b1a1d`, a one-chunk HTTP/3 body batch routes through the fragment
path instead of the multi-chunk batch preflight. A fixed-binary ReleaseFast
A/B swept the single-stream 4-MiB upload at 272.3-283.7 versus 184.9-203.8
MiB/s (about +42%), matching the fragment API's standalone result; the
four-stream multi-chunk path is unchanged (overlapping 211.0-229.9 versus
196.9-232.8). The same one-chunk routing on the server response path was
rejected: the download direction is receiver-bound and its A/B ranges
overlapped (single-stream 196.3-220.3 versus 197.0-212.2; four-stream
198.7-217.0 versus 195.8-206.8). Evidence:
`docs/evidence/http3_body_one_chunk/2026-12-10/README.md`.

At `bd79496c`, HTTP/3 response bodies can be borrowed in place:
`HandshakeClient.responseDataSlice` returns the buffered DATA payload without
copying and `consumeResponseData` consumes the verified prefix. A
fixed-binary ReleaseFast A/B on the single-stream 4-MiB download swept
256.1-258.6 versus 200.7-222.7 MiB/s (+15.0% slowest-candidate to
fastest-baseline, +21.5% between means). The four-stream shape keeps the
buffered aggregate path (overlapping 214.3-220.1 versus 212.3-224.0): a
streamed round-robin version reached 211.8 MiB/s, below the buffered shape,
so the harness branches on stream count. Evidence:
`docs/evidence/http3_response_slices/2026-12-10/README.md`.

With DPLPMTUD enabled on the netz endpoints (`--pmtud`; now the library
default), the
same 4-MiB 2x2 (12 samples per cell) measures download medians 81.08
(netz/netz), 88.09 (netz client), 71.68 (netz server) and 72.43
(quic-go/quic-go) logical MiB/s, and upload medians 78.99, 65.04, 85.17 and
68.39; that is +19-27% and +23-25% per cell against the non-PMTUD matrix. A
fixed-binary interleaved A/B on 64-MiB upload swept all five rounds: PMTUD
median 74.97 versus 65.04 MiB/s (+15.3%), and the slowest PMTUD sample
(67.87) beat the fastest off sample (67.30). A 2026-12-09 recheck with the
current tree (24 samples per cell) measured 81.66, 60.72, 84.80 and 65.93;
the cross-pair deltas are within run variance and the receiver/sender
ordering is unchanged. Evidence:
`docs/evidence/http3_pmtu_probe/2026-12-09/` and
`docs/evidence/http3_quic_go_matrix/2026-12-09-pmtud/`.

`HandshakeSessionOptions.max_stream_frame_data` now defaults to 0, which
derives the DATA frame limit from the connection: the live datagram minus
128 bytes, or the DPLPMTUD probe size minus 128 when PMTUD is enabled.
Applications that enable PMTUD get the larger frames without tuning the
session options; explicit non-zero values still override the derivation.

DPLPMTUD is on by default (`OneRttConfig.enable_pmtud = true`). The
2026-12-09 default-on run exercised the unset field through the four public
HTTP/3 endpoints, the WebSocket-over-H3 interop and the raw QUIC
quic-go/quinn gates; all passed. The HTTP/3 and WebTransport benchmark
harnesses select PMTUD from their own flag and pass in both the standard
(off) and `--pmtud` (on) matrices. Fixed-datagram benchmark harnesses now
pin `enable_pmtud = false` explicitly, so later runs cannot silently change
shape. The QUIC migration case is blocked only by the missing loopback
aliases on this host. Preconfigured (externally negotiated) transports keep
PMTUD opt-in through `PreconfiguredConnectionOptions.enable_pmtud`.
Evidence: `docs/evidence/quic_pmtud_default/2026-12-09/`.

At `11164430`, the 4-MiB four-stream matrices (12 samples per cell, Go
1.24.13, PMTUD off) measure download medians 253.25 (netz/netz), 168.48
(netz client + quic-go server), 239.41 (quic-go client + netz server) and
157.67 (quic-go/quic-go) logical MiB/s, and upload medians 230.19, 226.46,
169.57 and 164.93. netz/netz is 60.6% ahead of quic-go/quic-go on download
and 39.6% on upload; the netz receiver is 5.8% ahead on download and
1.6-2.8% on upload, reversing the 10-16% receiver deficit recorded at
`4117b94`; the netz sender is 50% ahead on download and 36-37% on upload.
ACK decimation is not indicated by throughput for these shapes; the extra
netz feedback datagrams remain a CPU-cost observation (the client sends
about one feedback datagram per 8 received: 7,372 for 58,449 at
`11164430`), not a measured gap. With PMTUD on (the
library default), the same matrices measure download medians 296.14, 156.79,
279.75 and 151.34, and upload medians 258.58, 255.92, 158.24 and 154.50
logical MiB/s: netz/netz is 95.7% ahead on download and 67.4% on upload,
the receiver is 5.9% ahead on download and 1.0-2.4% on upload, and the
sender is 88.9% and 63.4-65.6% ahead. Evidence:
`docs/evidence/http3_download_head/2026-12-10/README.md`.

A kernel loopback capture of the same 4-stream download (64 MiB logical per
run) measured netz-net 73,036,522 total IP bytes versus quic-go-quic-go
71,475,255 (netz 2.2% more), so the logical download lead is not from moving
fewer bytes; netz sends 42.8% fewer feedback bytes (508,056 versus 887,773)
and 46.7% fewer feedback packets. The upload capture measures netz-net
71,758,639 versus 71,564,247 total IP bytes (netz 0.27% more) with 2.50x
fewer feedback bytes, so the upload lead is likewise not from moving fewer
bytes. Evidence: the same file.

The high-level `writeBodyFragment` path now caps its first fragment at
`currentSendDatagramSize() - 128`, so a 1200-byte datagram carries a
~1072-byte STREAM frame instead of the ~600-byte frame produced by the old
packet-length halving fallback. A fixed-binary interleaved A/B on the new
fragment benchmark shape (4 MiB, one stream, netz-net) measured 73.35 versus
40.98 MiB/s (+79%); every fixed invocation's median beat every baseline
invocation's median. Evidence:
`docs/evidence/http3_fragment_path/2026-12-09/`.

## WebTransport versus wtransport

Stream upload, balanced 2x2 (40 samples per cell): netz/netz 64.41, netz client
+ wtransport server 45.78, wtransport client + netz server 75.30,
wtransport/wtransport 62.74 logical MiB/s. The wtransport client sender is
11-17 MiB/s ahead and the netz server receiver 13-19 MiB/s ahead; the fastest
pair combines the wtransport client with the netz server. Datagram ping-pong
(32-byte payload, 8 samples per cell) p50 medians: 70.3 us (netz/netz), 74.7
(netz client), 75.1 (netz server) and 92.5 us (wtransport/wtransport); the
netz-net pair is 24% faster than the peer pair. Evidence:
`docs/evidence/webtransport_wtransport_matrix/2026-12-08/`.

A Linux x86_64 2x2 of the same stream shape (40 samples per cell) first
measured 24.59 (netz/netz), 221.67 (netz client + wtransport server), 197.47
(wtransport client + netz server) and 158.16 (wtransport/wtransport, bimodal
78.56-307.95) logical MiB/s. The netz-net cell was an outlier because
`SentPacketTracker` retained the complete sent history once a lost packet
that the peer never acknowledges again pinned the acknowledged prefix; the
netz server's early loss pattern produced such packets, loss detection then
scanned the growing history on every ACK, the client saturated one core, its
RTT estimate inflated to ~10.8 ms and pacing collapsed. The fix retires lost
and never-in-flight packets with the acknowledged prefix, scans loss
detection from a `first_active_index` cursor, and keeps a trailing lost run
for persistent-congestion detection. The same matrix now measures 172.33
(98.97-183.83), 213.10 (126.04-233.87), 209.11 (193.99-216.33) and 157.63
(150.38-363.04) logical MiB/s: netz-net is 7.0x faster, the cross pairs stay
within noise, and the client's peak live bytes at 25 rounds drop from
15.85 MB to 6.19 MB. Cross-platform observation, not a same-host A/B.
Evidence: `docs/evidence/linux_verify/2026-12-09/README.md`.

The sender then replaced the fixed 128-byte packet reserve with
`Connection.streamPacketReserve()`, which covers the short header, AEAD tag,
a maximum-width STREAM frame header, and any HANDSHAKE_DONE/ACK_FREQUENCY
control appended to the first 1-RTT packet. The same Linux matrix measures
180.52 (169.33-192.14), 225.14 (203.71-245.21), 195.51 (117.12-207.88) and
155.22 (141.46-320.81) logical MiB/s: the sender cells gain 4.7-5.7%, the
netz-net sender emits 6.3% fewer UDP datagrams (96,520 versus 103,053 for
100 MiB) and 37% fewer losses, and an interleaved fixed-binary A/B won 21 of
24 runs with the losses inside the host's high-mode spread. The
wtransport-client+netz-server cell is receiver-bound and its lower median
comes from one uniformly slow 117-121 MiB/s run while the other seven
measured 192-207; the pure-Rust control also moved from 157.63 to 155.22.
Evidence: `docs/evidence/linux_verify/2026-12-09/README.md`.

The CONNECT/WebTransport progress pump then began draining the retained
16-datagram socket batch before returning, so WebTransport maintenance
(per-stream stats and lifecycle sweeps) runs once per batch instead of once
per datagram. The same Linux matrix measures 243.62 (145.01-256.71), 232.15
(225.22-249.32), 266.86 (100.12-287.78) and 154.21 (82.57-185.41) logical
MiB/s: the netz server receiver gains 35-36%, an interleaved fixed-binary
A/B won 6/6 runs at 235-253 versus 170-178, and netz-net now leads all four
pairs at 9.9x its morning median. Unpinning the client while the server
stays on one core raises the same upload to ~350 MiB/s, so the pinned matrix
measures a single-core sender rather than a protocol ceiling. The low minima
and the pure-Rust control's 82.57 are shared-host stalls; medians and
per-run A/B are the usable evidence. Evidence:
`docs/evidence/linux_verify/2026-12-09/README.md`.

At a shared 1472-byte MTU (`--pmtud`; the benchmark disables PMTUD unless
asked), wtransport/wtransport rises to
78.12 MiB/s (+24.5%) while netz-net stays at 65.78; a same-binary A/B measures
66.73 off versus 65.84 MiB/s with PMTUD (off wins 4/5 rounds). The netz WT
sender is not MTU-bound, so the benchmark keeps PMTUD off and the sender
path is the next
target. Evidence: `docs/evidence/webtransport_wtransport_pmtud/2026-12-09/`.

The zio `sendmsg_x` batch experiment lifted the netz-net WT upload from
64.77 to 67.55 MiB/s (+4.3%), but the netz client + wtransport server pair
is bimodal and the candidate suppressed its high mode: the baseline reached
66.07 MiB/s in one interleaved round while the candidate never exceeded
34.44. The change was reverted (zio `4099e6f`, netz pin `8f4ce3a`). The
NCG bimodality itself is a pre-existing receiver-side issue. Evidence:
`docs/evidence/webtransport_sendmsg_x/2026-12-09/` and
`docs/evidence/webtransport_wtransport_matrix/2026-12-09-baseline/`.

A follow-up probe added one-microsecond opportunistic ACK servicing after
each WT send batch. It did not remove the low mode (three of five candidate
rounds stayed near 29 MiB/s) and lowered the overall median from 66.24 to
32.37, so it was rejected and reverted. The manual `--receive-pump` result
was confounded by run order. Server and client profiles then showed the
wtransport server parked in both modes and the netz client running the same
`sendmsg` path, so the low mode is a macOS scheduling artifact rather than a
protocol defect: `taskpolicy -t 3` reduces its frequency (one of ten runs
versus three of ten) but does not eliminate it. The high-mode throughput is
66-68 MiB/s. Evidence:
`docs/evidence/webtransport_ncg_bimodality/2026-12-09/`.

At `05a8d772`, a same-run alternating comparison of the stream shape
(4 MiB, 20 warmup and 5 measured iterations, CPUs 28-30) measured netz-net
221.7-227.5 versus wtransport-wtransport 160.5-169.4 MiB/s: every netz
sample beats every wtransport sample, and the median of medians is 225.8
versus 164.8 (+37%). The earlier netz-net deficit (1.27, then 1.123 median
ratio) is reversed at the current revision, which carries the ACK
retirement, receive batching and response-buffer growth adoptions. Evidence:
`docs/evidence/webtransport_wtransport_parity/2026-12-10/README.md`.

A recheck at `15027b8d`, after the HTTP/3 response-slice, one-chunk body and
PMTUD-default adoptions, measured netz-net 214.0-229.7 versus
wtransport-wtransport 153.1-172.0 MiB/s in the same alternating method:
every netz sample beats every wtransport sample and the median of medians is
about 215.8 versus 166.9 (+29%). The later HTTP/3 adoptions did not regress
the WebTransport stream path. Evidence: the same file.

## QUIC

Verified handshake at `7a08f16c` (`--mode=handshake`, 500 iterations): p50
289,250 ns, p99 579,500 ns, 2436.2 connections/s; with
`--skip-server-verification`: p50 241,958 ns, 2846.0 connections/s. The ~47 us
delta is P-256 CertificateVerify table precompute and double scalar
multiplication. Evidence: `docs/evidence/quic_handshake_recheck/2026-12-08/`.

On the Linux x86_64 host the external quic-go handshake gate (5 ABBA samples
of 10 warmup + 100 measured connections) measured p50 276,494 ns / 3,615.7
connections/s for netz/netz, 313,780 for quic-go client + netz server,
362,546 for netz client + quic-go server and 519,959 for quic-go/quic-go.
Netz-net is 1.88x faster than quic-go/quic-go at p50 and has the tightest
p99; the netz server is the faster receiver. Evidence:
`docs/evidence/linux_verify/2026-12-09/README.md`.

At `a55283b9`, the same external gate measured p50 259,253 ns / 3,629
connections/s for netz/netz, 285,970 for quic-go client + netz server,
354,731 for netz client + quic-go server and 467,384 for quic-go/quic-go.
Netz-net is 1.80x faster than quic-go/quic-go at p50 with the tightest p99;
the server effect is about 26.9% and the client effect about 9.3%, so the
lead holds after the later QUIC and HTTP/3 adoptions. Evidence:
`docs/evidence/quic_handshake_head/2026-12-10/README.md`.

At `4d980c5a`, the same external gate measured p50 262,293 ns / 3,729.7
connections/s for netz/netz, 286,594 for quic-go client + netz server,
346,165 for netz client + quic-go server and 469,558 for quic-go/quic-go.
Netz-net is 1.79x faster at p50 with the tightest p99; the server effect is
about 24.2% and the client effect about 8.5%, so the lead holds after the
RFC 10069 path-CID fix. Evidence:
`docs/evidence/quic_handshake_head/2026-12-10-pathcid-head/README.md`.

Bulk QUIC versus the historical quicz reference: stream upload 311.69 versus
228.77 MB/s, multi-stream 314.68 versus 244.85 MB/s, aggregate 730-901 versus
503-533 MB/s, DATAGRAM 297.06 versus 228.01 MB/s. See
`docs/quicz_parity.md` for the full table and its security/scheduling caveats.

## Known gap: single-connection stream sender

The single-connection stream sender was the main measured deficit in HTTP/3
and WebTransport before the packet-reserve and receive-batch work (roughly
5-20% depending on shape and peer). CPU accounting attributed it to a
saturated single thread: the netz upload client used 0.96-0.97 cores at
61.6-63.7 MiB/s while the quic-go client used 1.67-1.81 cores at 63.7-67.1
MiB/s against the same netz server. Send-path and receiver-cadence candidates
were evaluated with interleaved fixed-binary A/Bs; adopted entries are marked
and rejected ones are kept:

- connected UDP send (omit the destination sockaddr): 60.85 versus 61.10;
- inline nonblocking `sendmsg` before the event-loop op: 61.86 versus 61.60;
- 7-MiB `SO_SNDBUF`: 54.60 versus 61.39;
- dedicated sender-thread pump with a bounded queue: 64.39 versus 64.40;
- sender task on a worker executor with a bounded queue: 59.80 versus 61.52;
- macOS batched `sendmsg_x` in zio: neutral on the HTTP/3 4-message batch
  (run-level medians 79.48 versus 81.31; the candidate lost four of five
  rounds) and reverted after the WebTransport cross-implementation test:
  netz-net improved 64.77 to 67.55 MiB/s (+4.3%), but the netz client +
  wtransport server high mode disappeared (baseline reached 66.07 MiB/s;
  candidate maximum 34.44), so zio was reverted to `4099e6f` and the netz
  pin returned to `8f4ce3a`. A tier-3 controlled recheck confirmed the
  suppression: the baseline reached 65.64 MiB/s in one round while the
  candidate never exceeded 38.95.
- Linux `sendmmsg` batching in zio (adopted at `4117b94`): the fast path
  submits 4-16 datagrams per syscall (strace: 7322 `sendmmsg` and zero
  `sendmsg` versus the pinned io_uring baseline's 8393 `io_uring_enter` on a
  4-MiB single stream). ReleaseFast fixed-binary interleaved runs swept the
  64-MiB bulk shape strictly (candidate 247.9-262.5 versus baseline
  217.1-232.9 MiB/s) and raised the medians without regressions on the
  standard 4-stream shape (222.9 versus 214.8, +3.8%) and the 16-stream
  shape (232.8 versus 164.8, +41%). An earlier Debug-mode A/B that showed no
  win was discarded because that build mode is not the performance
  reference. Evidence: `docs/evidence/quic_sendmmsg/2026-12-10/README.md`.
- multi-packet `sendStream` batching (adopted at `adf73d10`):
  `sendStreamUntil` stages up to 16 packets per `sendManyProgress` call and
  commits only the socket-visible prefix. A ReleaseFast fixed-binary A/B on
  16-KiB write chunks (4 streams x 4 MiB) swept all six pairs at 237.9-267.4
  versus 96.7-115.2 MiB/s (about 2.6x). The one-packet raw-benchmark shape is
  unchanged because it uses `sendWithDeadline` rather than `sendStream`.
  Evidence: `docs/evidence/quic_stream_batch/2026-12-10/README.md`.
- receiver ACK cadence 1 instead of the default 2: 77.90 versus 82.51 MiB/s
  on the PMTUD 4-stream upload (the candidate lost four of five rounds); the
  default stays at two.
- pacing burst 32 packets instead of the default 10 on the WebTransport
  netz-net upload: 274.3 versus 243.9 MiB/s median with 6/8 interleaved wins,
  but two candidate runs (248.2 and 249.0) lost to the baseline's high mode
  (251.5 and 262.7), so the candidate was not adopted and the default burst
  stays at 10. The finding shows the per-chunk pacing wake still costs
  throughput on this shape; a future candidate must either keep the burst
  bounded by cwnd or remove the wake cost without changing the burst policy.
- skipping the session sweep on a pure pacing wake (no packet arrived):
  245.6 versus 234.8 MiB/s median but only 3/8 interleaved wins; both arms
  stayed bimodal (~233 and ~259 MiB/s), so the session sweep is not the
  pacing-wake cost. The change was reverted.

The queue handoff and blocking send path still offset the attempted overlap
on macOS; the batched `sendmsg_x` candidate remains rejected because the
64-datagram bursts suppress the wtransport receiver's high mode. On Linux,
zio now submits each `netSend` batch with `sendmmsg`, which strictly improved
the 64-MiB bulk upload, and multi-packet `sendStream` writes stage their
fragments into one batch, which swept the 16-KiB bulk-write A/B. Callers that
write one datagram per call still pay the per-call path. The post-PMTUD
profile that placed 703 of 788 (89%) and 702 of 785 (90%) main-thread samples
in the `sendmsg` syscall predates these changes, so the remaining sender gap
must be re-profiled on the current tree before choosing the next model. Larger
datagrams are
now available through DPLPMTUD (on by default) and recover most of the
HTTP/3 upload
gap on paths with MTU > 1200; the WebTransport sender does not benefit from
the larger MTU (see its section). The non-PMTUD matrix keeps the benchmark
MTU at 1280 for comparability. Evidence:
`docs/evidence/http3_quic_go_matrix/2026-12-08/`,
`docs/evidence/http3_sendmsg_x/2026-12-09/`,
`docs/evidence/http3_ack_cadence/2026-12-09/`,
`docs/evidence/http3_sender_profile/2026-12-09/`,
`docs/evidence/webtransport_sendmsg_x/2026-12-09/` and
`docs/evidence/webtransport_wtransport_matrix/2026-12-09-baseline/`.

After the exact stream packet reserve and the CONNECT receive-batch drain,
the Linux WebTransport matrix measures 243.62 (netz/netz), 232.15 (netz
client + wtransport server), 266.86 (wtransport client + netz server) and
154.21 (wtransport/wtransport) logical MiB/s. The sender emits 6.3% fewer UDP
datagrams and 37% fewer losses for the same 100 MiB, and netz-net now leads
all four pairs. The pinned netz client still runs at ~100% CPU at 243 MiB/s
while the same client reaches ~350 MiB/s unpinned, so the single-core sender
remains the limiter: the netz client + wtransport server cell is 232 versus
267 for the quinn client against the same netz server. A capture-backed check
on the same shape counted 108.68 MB of UDP payload for 104.86 MB of logical
data (3.6% framing/ACK overhead) and matched the userspace socket counters
within 0.05%, so the throughput is not inflated by hidden retransmissions.
A 1000-round run (4.08 GB logical) held a 248.3 MiB/s median, recorded zero
loss over 3.9M sent packets, and returned to zero live bytes with a 6.70 MB
peak, so the retirement fix has no long-run leak or decay.
Evidence: `docs/evidence/linux_verify/2026-12-09/README.md`.

On a remote Ubuntu x86_64 host (32 vCPU, glibc 2.39, Zig 0.16.0, Go
1.24.13; benchmark GSO/GRO disabled), a balanced 2x2 with 24 samples per
cell measured upload medians 212.00 (netz/netz), 122.66 (netz client +
quic-go server), 180.94 (quic-go client + netz server) and 169.19
(quic-go/quic-go) MiB/s; download medians were 174.08, 145.30, 125.91 and
149.77. The netz-net pair leads both directions; the cross pairs are
receiver-limited and the upload netz-client/quic-go-server cell is bimodal
(85.79-234.66). These are shared-host cross-platform observations, not a
same-host A/B against the macOS reference; the roughly 2.5-3x absolute
increase over macOS confirms the platform I/O path dominates the macOS
sender gap. After the sent-packet retirement fix, the same upload matrix
measured 200.22/189.19/178.76/158.40; the quic-go/quic-go control dropped 6%
on the shared host, so the netz-net lead over it stays at 1.26x and the netz
client + quic-go server cell rises from 122.66 to 189.19. With the exact
stream packet reserve the matrix measured 198.81/215.90/171.68/156.06; the
netz client + quic-go server cell reaches 215.90 while the quic-go/quic-go
control logged a 14.5 MiB/s host outlier. Evidence:
`docs/evidence/linux_verify/2026-12-09/README.md`.

## Open functional work

See `docs/evidence/core_protocol_acceptance/2026-12-08/README.md` for the
current acceptance ledger. Current shipping browsers expose WebTransport over
HTTP/3 only; the HTTP/2 mapping is an IETF draft covered by the independent
Python draft-15 peer, so browser HTTP/2 deployment is not applicable with
current browsers and complete draft conformance stays tracked by that peer.
QUIC IP migration, migration under
loss, NAT rebinding and handshake fault recovery are verified on the Linux
host (127.0.0.1/2/3), which the macOS host cannot run without those aliases;
native Linux runs are recorded in
`docs/evidence/linux_verify/2026-12-09/README.md`. RFC 10069 (QUIC multipath,
formerly `draft-ietf-quic-multipath`) milestones 1-6 are implemented: the
`initial_max_path_id` transport parameter
(default disabled), all nine `PATH_*` frame codecs with qlog views, per-path
packet number spaces and PPN nonces, per-path congestion/pacing/RTT/ECN/
recovery/PMTU/PTO, CID-to-path binding, PATH_STATUS, PATH_ABANDON including
path 0, MAX_PATH_ID/PATHS_BLOCKED/PATH_CIDS_BLOCKED, per-path
anti-amplification, path-bound local endpoints, distinct Linux loopback
aliases, and a round-robin scheduler helper. Acceptance is internal
closed-loop per the 2026-12-10 project decision; external RFC 10069 peer
cross-validation is not required (`docs/rfc10069_multipath_plan.md`). netz
provides RFC 9000 migration/path validation and application-level multipath
over independent connections (`docs/http3_multipath.md`).

## RFC 10069 multipath loopback benchmark (2026-12-10)

`tools/interop/quic_multipath_bench.zig` (`zig build quic-multipath-bench
-Doptimize=ReleaseFast`) runs a raw 1-RTT client/server pair over loopback,
transfers a bulk STREAM, and interleaves single-path (path 0) and dual-path
(path 0 + CID-routed path 1) rounds. ReleaseFast, 8 MiB per run, 2048-byte
chunks, pacing disabled. Re-measured at `bccc3fe4` after three harness fixes:
the partial-send loop is iterative (`bf891ca6`), the duplicate extra-path
PATH_ACK was removed (`84a6dbe6`; the visitor receive path already answers
PATH_ACK), and the client drains ACK/PTO recovery until the server reports
every byte (`bccc3fe4`). Earlier multipath numbers in this file predate those
fixes and are superseded.

macOS aarch64, per-packet API (`--batch 1`), 8 interleaved rounds:

| Round | single MiB/s | dual MiB/s |
| --- | --- | --- |
| 0 | 29.18 | 41.00 |
| 1 | 31.23 | 40.91 |
| 2 | 30.64 | 42.63 |
| 3 | 30.53 | 42.17 |
| 4 | 26.22 | 42.01 |
| 5 | 30.64 | 42.53 |
| 6 | 29.15 | 39.85 |
| 7 | 31.35 | 39.98 |

Mean single 29.87 MiB/s, dual 41.38 MiB/s (ratio 1.386). Every dual run beats
every single run, so the per-packet API shows a real aggregation gain.

Batched API (`sendManyProgressOnPath`), corrected at `49d15d33`: `sendBatch`
used to drain the whole transfer in its first call, so batched dual rounds
never alternated onto path 1 and earlier batched rows in this file compared
single-path against itself. With one batch per call, macOS 6 interleaved
rounds measured single 67.18 / dual 70.47 MiB/s (ratio 1.049) at batch 8 and
single 69.40 / dual 70.29 (ratio 1.013) at batch 16; individual rounds still
overlap, so no strict batched win is claimed.

Linux x86_64, 8 MiB per run, corrected at `49d15d33`:

| Mode | single mean MiB/s | dual mean MiB/s | ratio | strict wins |
| --- | --- | --- | --- | --- |
| batch 1 (8 rounds) | 68.21 | 123.37 | 1.809 | every dual run ahead |
| batch 8 (6 rounds) | 231.37 | 257.81 | 1.114 | mixed, high variance |
| batch 16 (6 rounds) | 265.03 | 278.76 | 1.052 | mixed, high variance |

The Linux per-packet result confirms the macOS aggregation gain (every dual
run 90.77-162.18 versus every single run 62.17-76.90). UDP GSO raises the
batched absolute ceiling above 250 MiB/s and dual batching showed a mean gain
with round-level variance at `49d15d33`.

A HEAD refresh at `25e9b197` on CPUs 0-1 measures batch 8 single 284.20 /
dual 322.32 MiB/s (1.134, one overlapping round) and batch 16 single 262.89 /
dual 318.13 (1.210, every dual round above every single round). The
recovery-queue ACK retirement and receive batching turned the batch-16 dual
case into a strict win; the earlier 1.052 overlap is superseded. Evidence:
`docs/evidence/rfc10069_multipath/2026-12-10-head/README.md`.

A post-fix recheck at `35de69ae`, after `4c0e726d` allowed path-CID issuance
on an open path before validation, repeated the batch-16 shape on the same
host: single 231.69-251.28 versus dual 257.01-307.18 MiB/s, every dual round
above every single round, means 242.13 versus 289.91 (1.197). Absolute values
drifted down with host load; the strict ordering and ratio hold, and the
per-path stats split the dual transfer almost evenly across both paths.
With `--batch 1` the same HEAD binary measured single 85.48-90.48 versus dual
139.71-148.65 MiB/s, every dual round ahead (means 88.71 versus 144.24,
1.626). Evidence:
`docs/evidence/rfc10069_multipath/2026-12-10-pathcid-head/README.md`.

### Capture-backed per-path accounting (2026-12-10)

`PathStats` exposes cumulative per-path packets/bytes, and the benchmark's
`--alias` arm binds the server to 127.0.0.1, the client to 127.0.0.2 and path
1 to 127.0.0.3. A loopback tcpdump on the Linux host at `49d15d33` matched the
counters exactly for the client-to-server direction: dual path 0 4,478,081
bytes and path 1 4,474,025 bytes, single path 0 8,941,464 bytes, all equal to
`PathStats`; the dual server-to-client wire total 199,735 bytes equaled
path0 received 99,179 plus path1 received 100,556. The single run's
server-to-client capture was 31,800 bytes larger than the processed counters
because trailing ACKs remained queued when the client stopped.

### Rejected: extra-path PATH_ACK coalescing (2026-12-10)

An opt-in policy (`local_path_ack_eliciting_threshold`,
`local_path_max_ack_delay_us`, per-path `path_ack` timer) was implemented at
`a52c30d9` and measured on the Linux batched shape. With the alternation fix,
the candidate either ran far ahead (344-465 MiB/s dual) or stalled the drain at
the 30 s deadline in 2 of 6 interleaved pairs, while the default per-packet
PATH_ACK policy stayed stable; no strict win exists and a stalling ACK policy
is unacceptable, so the policy was reverted. The experiment exposed a real
correctness bug that is retained: a PATH_ACK whose ECN counts lag the newly
acknowledged ECT0 packets (RFC 9000 §13.4.2.1 bleaching) used to fail the
connection; it now falls back to a plain ACK and disables marking on that path
(`5ec4e141`), with a regression test. Public HTTP/3 key-share sensitivity was
rechecked at `3b091aad`: all four endpoints pass with the default
X25519MLKEM768 + X25519 shares
(`docs/evidence/http3_public/2026-12-09.json`).
