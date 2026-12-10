# HTTP/1 body vs Hyper — Linux A/B and syscall attribution (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `341ae73c`. Hyper fixture: the checked-in `tools/hyper_http1_body`
crate built with `cargo build --release --offline --locked` (Hyper 1.11.0).

## Workload

Both binaries run a client and a server in one process; the netz benchmark
gives the server its own backend/thread, matching the Hyper fixture's
dedicated server runtime. Each exchange sends one POST with a fixed body and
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

## Conclusion

The macOS 16-KiB parity does not hold on Linux: the small-body exchange is a
measured netz deficit (about 1.42x at the median), while the 1-MiB body
remains ahead. This is recorded as the next HTTP/1 optimization target; the
direct-syscall fast path alone does not close it.
