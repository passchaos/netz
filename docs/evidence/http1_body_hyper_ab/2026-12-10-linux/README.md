# HTTP/1 body vs Hyper — Linux A/B and syscall attribution (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `341ae73c` for the body A/Bs below; the pipeline and 1-MiB body
gate was re-run at HEAD `742232d1` against the pinned Hyper revision (see
"Pinned-Hyper gate rerun"). Hyper fixture: the checked-in
`tools/hyper_http1_body` crate built with
`cargo build --release --offline --locked` (Hyper 1.11.0). The body A/Bs in
this record were measured against the Linux host's local Hyper checkout at
`084473f7` (version 1.11.0); the gate's stricter `67ace648` pin was re-run
separately through a temporary worktree and confirms the same directions.

## Workload

Both binaries run a client and a server in one process. In this A/B the netz
server backend was created on the main thread, so the spawned server thread
had no zio executor and used the blocking path; the executor-placement
section below measures the alternative placements. Each exchange sends one
POST with a fixed body and
receives a body of the same size over one persistent loopback TCP
connection. 16-KiB runs use 20 warmup and 200 measured exchanges; 1-MiB runs
use 5 warmup and 20 measured exchanges. Pinned to CPUs 0-1, eight
interleaved pairs with odd pairs netz-first and even pairs Hyper-first, after
one untimed warmup invocation of each binary.

## Results

16 KiB:

| Pair | netz ns | netz MiB/s | Hyper ns | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 18,183 | 1,718 | 12,360 | 2,528 |
| 2 | 18,607 | 1,679 | 12,762 | 2,448 |
| 3 | 18,338 | 1,704 | 12,298 | 2,540 |
| 4 | 17,383 | 1,797 | 12,330 | 2,534 |
| 5 | 17,071 | 1,830 | 12,274 | 2,545 |
| 6 | 17,559 | 1,779 | 12,317 | 2,536 |
| 7 | 17,715 | 1,763 | 12,340 | 2,532 |
| 8 | 17,477 | 1,788 | 12,245 | 2,551 |

Hyper won all 8 pairs: medians 12,330 versus 17,559 ns (Hyper about 1.42x
faster), ranges 12,245-12,762 versus 17,071-18,607 ns.

1 MiB:

| Pair | netz ns | netz MiB/s | Hyper ns | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 234,003 | 8,546 | 247,302 | 8,087 |
| 2 | 231,995 | 8,620 | 250,650 | 7,979 |
| 3 | 242,526 | 8,246 | 251,989 | 7,936 |
| 4 | 236,244 | 8,465 | 255,116 | 7,839 |
| 5 | 241,923 | 8,267 | 246,952 | 8,098 |
| 6 | 232,738 | 8,593 | 247,458 | 8,082 |
| 7 | 230,938 | 8,660 | 249,960 | 8,001 |
| 8 | 233,160 | 8,577 | 248,108 | 8,061 |

Netz won all 8 pairs: medians 234,003 versus 248,108 ns (netz about 1.06x
faster), ranges 230,938-242,526 versus 246,952-255,116 ns.

## Syscall attribution

`strace -f -c` over 2,000 16-KiB exchanges (100 warmup), pinned to CPUs 0-1:

| implementation | total | dominant calls |
| --- | --- | --- |
| netz | 27,429 | io_uring_enter 10,491, poll 6,301, sendmsg 4,200, recvfrom 4,200, sendto 2,100 |
| Hyper | 16,963 | epoll_wait 8,410, writev 4,200, recvfrom 4,205 |

The 16-KiB shape is syscall-bound (a `perf` profile is 90% kernel) and netz
issues about 1.6x the syscalls of Hyper per exchange; the 1-MiB shape is
bandwidth-bound and netz leads. The next HTTP/1 target is reducing zio's
per-stream-operation syscalls (for example a direct ready-socket send/recv
attempt before submitting to io_uring), not the parser or copy path.

## Rejected: direct send/recv fast path

A zio experiment added a direct non-blocking `sendmsg(MSG_DONTWAIT)` in
`netWriteImpl` before the io_uring `NetSend` op, and a second variant also
tried `recvmsg(MSG_DONTWAIT)` in `netReadImpl`. zio stayed at `4117b94` plus
the patch; netz ran at `23a6123c` with a path dependency.

Syscalls over 2,000 16-KiB exchanges:

| variant | total | io_uring_enter | poll | sendmsg | recvfrom |
| --- | --- | --- | --- | --- | --- |
| baseline | 27,429 | 10,491 | 6,301 | 4,200 | 4,200 |
| write-only | 25,333 | 8,392 | 4,201 | 8,400 | 4,200 |

The write fast path is real: syscalls drop 7.6% and the ready send buffer
completes in one `sendmsg` instead of an io_uring submit/reap pair. The
interleaved A/B, however, is not a strict sweep: at 16 KiB the write-only
candidate won 7 of 8 pairs (medians about 17,100 versus 17,600 ns, +2.8%)
with one 0.2% loss, and the 1-MiB control won 6 of 8 pairs (about +1%). The
combined read+write variant won only 6 of 8 pairs at both shapes (about +1%
at 16 KiB), because the waiting reads mostly return `EAGAIN` and still need
the async path.

The candidate was rejected per the strict interleaved-A/B rule and zio
remains at `4117b94`. The remaining 1.42x gap is dominated by the io_uring
submit/reap and executor wait (`io_uring_enter` about 5.2 and `poll` about
3.1 per exchange), not by the send syscall; the next candidate is
submit-and-wait coalescing or a readiness-aware read path in zio's io_uring
executor.

## Executor-placement attribution at `0ddb106d` (2026-12-10)

The A/B above ran the client on the main thread (zio main executor, io_uring
task path) and the server on a spawned thread whose backend had been created
on the main thread. That thread therefore had no zio executor and every
operation took `ev.executeBlocking` (poll + direct syscalls). The benchmark
now exposes `--server-backend=main|thread` and
`--client-backend=main|thread`: `main` keeps the historical placement,
`thread` runs the measured side on a thread without a zio executor, i.e. the
blocking path. Each table below was measured in one session; the host drifted
between sessions, so compare columns within a table only.

Server placement (client on the main executor), 16-KiB fixed body, 20 warmup
+ 200 measured exchanges, CPUs 0-1, 8 interleaved pairs:

| Pair | server main (blocking) ns | server thread (own runtime) ns |
| --- | --- | --- |
| 1 | 19,711 | 20,477 |
| 2 | 19,786 | 20,634 |
| 3 | 19,656 | 20,667 |
| 4 | 19,737 | 20,481 |
| 5 | 20,238 | 20,390 |
| 6 | 19,856 | 20,612 |
| 7 | 19,732 | 20,830 |
| 8 | 19,566 | 20,455 |

Every blocking-server run beats every own-runtime run (8/8): 19,566-20,238
versus 20,390-20,830 ns. The server-side io_uring task path costs about 4%
here, so the historical shape did not flatter netz by accident; forcing the
matched Hyper shape (a runtime on the server thread) would make the netz
number worse.

Client placement (server blocking):

| Pair | client main (io_uring) ns | client thread (blocking) ns |
| --- | --- | --- |
| 1 | 18,564 | 17,397 |
| 2 | 18,481 | 17,609 |
| 3 | 18,250 | 17,733 |
| 4 | 18,673 | 17,591 |
| 5 | 18,720 | 17,382 |
| 6 | 18,779 | 18,046 |
| 7 | 18,195 | 17,855 |
| 8 | 18,606 | 18,032 |

The blocking client wins 8/8: 17,382-18,046 versus 18,195-18,779 ns (about
4.5% at the mean). A second batch ran the thread arm first: 19,178-19,444
versus 19,677-19,910 ns, 4/4, about 2.6%. The direction holds in both orders.

## Fastest netz shape vs Hyper at `0ddb106d`

Both netz sides blocking (`--server-backend=main --client-backend=thread`)
against the same Hyper fixture, 16-KiB fixed body, 8 interleaved pairs, odd
pairs netz-first, one untimed warmup invocation of each binary:

| Pair | netz ns | Hyper ns |
| --- | --- | --- |
| 1 | 17,598 | 12,751 |
| 2 | 17,571 | 12,787 |
| 3 | 17,864 | 12,917 |
| 4 | 17,616 | 12,657 |
| 5 | 17,573 | 13,219 |
| 6 | 17,646 | 12,858 |
| 7 | 18,229 | 13,127 |
| 8 | 17,435 | 13,116 |

Hyper wins 8/8: netz 17,435-18,229 ns (mean 17,692) versus Hyper
12,657-13,219 ns (mean 12,928), about 1.37x. This is the fastest measured
netz shape, so the gap is not an executor-placement artifact. The remaining
cost is the per-message IO shape: netz writes the head and body as two
transport operations (`startRequest` / `startResponse` write the head, then
the body writer writes the body), while the Hyper syscall profile is one
`writev` and about one `recvfrom` per side per exchange; the blocking path
also polls before every operation. The next candidate is coalescing the head
with the first body write, not another executor change.

## Head/body coalescing at `d3e72976` (2026-12-10)

`StreamingRequestOptions.coalesce_head` and
`StreamingResponseOptions.coalesce_head` defer the serialized head until the
first body write or `finish`, so a fixed-length message reaches the transport
as one vectored write. It defaults to true after the `3e2ef023` audit; set it
false for the historical eager head write. It is ignored for
chunked/suppressed framing, 100-continue requests and deadline-bounded
starts, and `flushHead()` sends a deferred head early for headers-first
streaming. The benchmark gained `--coalesce-head`/`--no-coalesce-head` and
passes the option to both `startRequest` and `startResponse`.

16-KiB fixed body, both netz sides blocking, 20 warmup + 200 measured
exchanges, CPUs 0-1, 8 interleaved pairs (odd off-first, even on-first):

| Pair | coalesce off ns | coalesce on ns |
| --- | --- | --- |
| 1 | 17,424 | 10,718 |
| 2 | 17,699 | 11,275 |
| 3 | 17,511 | 11,034 |
| 4 | 17,490 | 11,259 |
| 5 | 17,710 | 11,417 |
| 6 | 17,816 | 11,018 |
| 7 | 17,275 | 11,177 |
| 8 | 17,985 | 11,016 |

Coalescing wins 8/8: 10,718-11,417 versus 17,275-17,985 ns, about 37% lower
at the mean. At `3e2ef023` the option became the default after the audit; the
same binary with `--no-coalesce-head` versus the default measured 8/8 again:
default 10,187-10,811 ns (mean 10,506) versus eager 18,189-18,768 (mean
18,393), about 43% lower. The 512-test HTTP/1 suite passes on Linux with the
flipped default, and the only non-test fixed-length caller audited (gRPC-web
over HTTP/1) uses chunked framing, which the option does not affect. The same
binary, coalesced, against the Hyper fixture in one
session (odd netz-first, one untimed warmup each):

| Pair | netz ns | Hyper ns |
| --- | --- | --- |
| 1 | 11,327 | 13,236 |
| 2 | 11,019 | 13,152 |
| 3 | 11,142 | 13,064 |
| 4 | 11,410 | 12,783 |
| 5 | 11,328 | 13,006 |
| 6 | 11,351 | 13,336 |
| 7 | 11,311 | 12,969 |
| 8 | 11,621 | 13,369 |

netz wins 8/8: 11,019-11,621 (mean 11,314) versus 12,783-13,369 (mean
13,114), about 14% ahead. The 16-KiB shape that was a 1.37-1.42x deficit is
now a lead. A second same-session A/B on the flipped-default binary, run
without any flag, measured netz 10,257-10,791 (mean 10,422) versus Hyper
12,845-13,418 (mean 13,103), netz 8/8, about 20% ahead. A third A/B with the
benchmark's default embedding (client on the main zio executor, server on the
spawned blocking thread) measured netz 10,034-10,731 (mean 10,421) versus
Hyper 12,443-13,117 (mean 12,667), netz 8/8, about 18% ahead, so the lead
does not depend on the both-blocking bench configuration. The chunked
control, where coalescing is ignored by construction, is neutral under
alternating order: the new binary wins 4/6 with means 266,209 versus 267,639
ns.

1-MiB fixed body control (5 warmup + 20 measured, 6 pairs): coalescing wins
6/6, 234,724-242,015 versus 242,874-249,992 ns, about 3.6% lower.

`strace` over 2,100 coalesced 16-KiB exchanges (both sides blocking) counts
poll 8,401, recvfrom 8,400, sendmsg 4,200 and writev 14: the sends drop to
one per side per exchange, while the receives remain two per side because the
streaming head read is still capped at `max_head_bytes` (4 KiB here).

## Head-read prefetch at `fe7fa226` (2026-12-10)

The coalesced write means the peer's first read already holds head and body,
but the streaming head read was capped at `max_head_bytes`, so the body still
needed a second read. `fe7fa226` lets the head read prefetch up to 16 KiB of
body data beyond `max_head_bytes`; the head-length limit itself is unchanged
(`findHeadEnd` still enforces it) and the read-ahead remains bounded by the
existing 64-KiB `buffered_read_ahead_bytes`.

16-KiB fixed body, both sides blocking, coalesced, 8 interleaved pairs
(odd base-first, even prefetch-first):

| Pair | no prefetch ns | prefetch ns |
| --- | --- | --- |
| 1 | 12,139 | 10,884 |
| 2 | 12,146 | 11,034 |
| 3 | 11,965 | 10,825 |
| 4 | 11,907 | 10,949 |
| 5 | 11,962 | 11,165 |
| 6 | 12,236 | 10,901 |
| 7 | 11,863 | 11,215 |
| 8 | 11,917 | 11,274 |

Prefetch wins 8/8: 10,825-11,274 versus 11,863-12,236 ns, about 8% lower at
the mean. The 64-KiB control (10 warmup + 100 measured, 4 pairs) wins 4/4:
20,423-20,992 versus 21,167-21,521 ns, about 3% lower. The 1-MiB control at
100 measured exchanges per run is neutral: means 232,690 versus 232,794 ns,
4/6 wins, so the prefetch does not regress the bandwidth-bound shape.

`strace` over 2,100 coalesced 16-KiB exchanges now counts poll 4,201,
sendmsg 4,200, recvfrom 4,200 and writev 14: one send, one receive and one
poll per side per exchange, the same message IO shape as Hyper.

Same-session A/B against Hyper (odd netz-first, one untimed warmup each):

| Pair | netz ns | Hyper ns |
| --- | --- | --- |
| 1 | 10,142 | 12,756 |
| 2 | 10,447 | 12,597 |
| 3 | 9,912 | 12,524 |
| 4 | 9,906 | 12,383 |
| 5 | 9,990 | 12,234 |
| 6 | 10,104 | 12,435 |
| 7 | 10,284 | 12,287 |
| 8 | 10,034 | 12,811 |

netz wins 8/8: 9,906-10,447 (mean 10,102) versus 12,234-12,811 (mean
12,503), about 24% ahead. The 16-KiB shape that started this record at a
1.42x deficit is now a 1.24x lead. The 1-MiB shape with the same final
binary also wins 6/6 (10 warmup + 100 measured): 229,171-234,636 versus
247,350-254,492 ns, about 8% ahead; one pair ran at ~410-450 us on both
sides and is host noise.

## Capture-backed wire accounting (2026-12-10)

Kernel loopback capture (`tcpdump -i lo -s 96`, TCP) around the 16-KiB
fixed-body benchmark with 20 warmup + 100,000 measured exchanges per binary
(1,638,400,000 payload bytes per direction), pinned to CPUs 0-1:

| implementation | client-to-server packets / wire bytes | server-to-client packets / wire bytes |
| --- | --- | --- |
| netz (default coalescing) | 99,678 / 1,647,528,281 | 99,679 / 1,645,933,547 |
| Hyper | 99,764 / 1,648,949,775 | 99,766 / 1,647,370,178 |

- Payload per direction is identical (1,638,400,000 bytes); netz moves
  0.086-0.087% fewer wire bytes and 0.09% fewer packets (slightly smaller
  headers), so the 16-KiB lead is not from moving fewer application bytes.
- Same-run ns/round-trip: netz 10,224 versus Hyper 12,251 (sequential, not
  interleaved; the interleaved A/B above is the adoption evidence).

## Chunked 1-MiB pinning check (2026-12-10)

The earlier Linux chunked gate (2026-12-09) pinned both binaries to CPU 0 and
measured netz about 1.37x ahead. A HEAD recheck with the same binaries and
workload (`--mode=chunked --body-bytes=1048576 --chunk-bytes=16384`, 5
warmup + 20 measured, 8 interleaved pairs):

| CPUs | netz ns range | Hyper ns range | result |
| --- | --- | --- | --- |
| CPU 0 | 242,405-246,454 | 329,042-337,834 | netz 8/8, about 1.36x |
| CPUs 0-1 | 277,966-284,714 | 281,227-289,216 | netz 4/8, parity |

The chunked shape is pinning-sensitive: on one core netz keeps the recorded
lead, while across two cores the same shape is parity. The fixed-body 16-KiB
and 1-MiB A/Bs above use CPUs 0-1. `strace` over four chunked exchanges
(1 warmup + 3 measured, CPUs 0-1) counts 34 send syscalls for netz
(16 sendmsg, 4 sendto, 14 writev) versus 40 writev for Hyper, so the
two-core parity is not explained by send syscall count; further chunked work
would target CPU/cache effects rather than IO count. A `perf` profile of the
chunked benchmark (2,000 exchanges, CPUs 0-1) is kernel-dominated: the top
symbols are kernel addresses, and the largest user-space entries are
`readChunkSize` (0.83%) and `fmt.parseInt` (0.68%), so no user-space chunked
hotspot is indicated.

## Pinned-Hyper gate rerun at `742232d1` (2026-12-10)

The full gate (`tools/interop/http1_hyper_benchmark.sh`) was re-run at HEAD
`742232d1` with `HYPER_ROOT` pointed at a temporary worktree of the pinned
revision `67ace6484db5d4a15367013847768f5f94f4b97d`; the shared checkout at
`084473f7` was left untouched and clean. Environment record: host
`robot-NUC13RNGi5`, x86_64, kernel `6.8.0-151-generic`, Zig 0.16.0, rustc
`1.102.0-nightly`, ReleaseFast, 5 ABBA samples pinned to CPU 0. Binary
SHA-256: pipeline netz `9219af19ca17f41278543cee24b275df40482374c05cbfb042f8005bd78eb28a`
versus Hyper `cd4a76268926ee489b7a3fedf193e3d4abec9ae5f76583f171506e2461d36439`;
body netz `f3a0ba9dfad297a264360b2e22030692bfa29cb266309033dbe346bf046e606a`
versus Hyper `b337eb210032996d2ec9edc14f3ef460319ace5fa3433199408d44c2766b6db3`.
Raw gate logs are archived as `pinned-gate-pipeline.log`,
`pinned-gate-body-fixed.log` and `pinned-gate-body-chunked.log` in this
directory.

Pipeline (16-deep, 200 warmup + 2,000 measured requests):

| Sample | netz ns/req | Hyper ns/req |
| --- | --- | --- |
| 1 | 579 | 624 |
| 2 | 546 | 622 |
| 3 | 554 | 637 |
| 4 | 551 | 638 |
| 5 | 558 | 623 |

netz wins 5/5: median 554 versus 624 ns/request (1.126x), ranges 546-579
versus 622-638 ns.

Streaming body (1 MiB body, 16-KiB chunks, 20 warmup + 200 measured):

| Sample | fixed netz ns | fixed Hyper ns | chunked netz ns | chunked Hyper ns |
| --- | --- | --- | --- | --- |
| 1 | 208,132 | 231,604 | 242,133 | 332,924 |
| 2 | 222,058 | 231,754 | 242,953 | 332,969 |
| 3 | 219,901 | 233,984 | 239,656 | 334,064 |
| 4 | 222,263 | 234,699 | 224,279 | 334,241 |
| 5 | 219,661 | 232,182 | 220,307 | 307,743 |

Fixed: netz wins 5/5, median 219,901 versus 232,182 ns (1.056x), ranges
208,132-222,263 versus 231,604-234,699 ns. Chunked: netz wins 5/5, median
239,656 versus 332,969 ns (1.389x), ranges 220,307-242,953 versus
307,743-334,241 ns. Every netz sample beats every Hyper sample in all three
workloads, so the pinned gate satisfies the strict interleaved-A/B rule.
The chunked result is CPU 0 only; the two-core control above remains parity.

## Conclusion

The macOS 16-KiB parity does not hold on Linux by default: the small-body
exchange was a measured netz deficit (about 1.37x at the mean even in netz's
fastest executor placement). Coalescing the head with the first fixed-length
body write plus the bounded head-read prefetch closes and reverses it: netz
is about 24% ahead of Hyper in the same-session A/B, with one send, one
receive and one poll per side per exchange, while the 1-MiB body remains
ahead and neutral under the prefetch. Coalescing is the default after the
`3e2ef023` audit; `coalesce_head = false` or `flushHead()` keeps headers-first
streaming possible. The pinned-Hyper gate re-run at HEAD (`742232d1`,
`67ace648`) confirms the current shape end to end: pipeline 1.126x, 1-MiB
fixed body 1.056x and 1-MiB chunked body 1.389x, with every netz sample
ahead of every Hyper sample.
