# HTTP/3 quic-go balanced 2x2 matrix

Library revision: `50a819b9` (the harness and Go fixture changes are in the
same commit batch; the 64-MiB upload fix is in the follow-up commit). Host:
aarch64 macOS, Zig 0.16.0, ReleaseFast, Go 1.24.13, quic-go v0.59.0.

The benchmark uses the harness defaults: a 1-MiB stream receive window and an
8-MiB connection window (`stream_window * max(streams, 8)`), with a 1280-byte
steady-state MTU. The 8/24-KiB constants in the binaries belong to the interop
path, not the benchmark.

## Method

The harness now accepts `--only=<role pair>` and the Go fixture accepts
`-role-pair=` plus a bounded graceful shutdown, so all four combinations can
run through the same checker:

- `netz-client+netz-server`
- `netz-client+quic-go-server`
- `quic-go-client+netz-server`
- `quic-go-client+quic-go-server`

`tools/interop/http3_quic_go_bench_matrix.sh` runs two repeats of four rotated
orders (32 harness invocations per direction). Every invocation uses one
warmup and three measured samples of four 4-MiB streams on a fresh connection
per sample, and the checker must accept every sample.

## Results, MiB/s

| role pair | download median | download range | upload median | upload range |
| --- | --- | --- | --- | --- |
| netz-client+netz-server | 68.08 | 60.26-70.53 | 64.16 | 43.99-69.36 |
| netz-client+quic-go-server | 69.48 | 55.71-72.88 | 51.98 | 46.00-57.67 |
| quic-go-client+netz-server | 56.67 | 42.98-61.89 | 66.92 | 51.17-70.73 |
| quic-go-client+quic-go-server | 57.33 | 48.44-59.80 | 54.56 | 44.56-56.99 |

Each cell has 24 samples. Factorial estimates from the additive model:

- download client effect (quic-go minus netz): -11.4 and -12.2 MiB/s, so the
  netz receiver is about 12 MiB/s ahead; server effect is within about
  1.4 MiB/s and the interaction is -0.7;
- upload server effect (quic-go minus netz): -12.2 and -12.4 MiB/s, so the
  netz receiver is again about 12 MiB/s ahead; the quic-go sender is about
  2.7 MiB/s ahead, inside the per-arm spread; the interaction is -0.2.

The netz-net pair is first in both directions. A recheck at `00a971ee` with
one repeat of four rotations (12 samples per cell) reproduced the ordering:
download 68.17 / 65.76 / 57.37 / 56.89 and upload 65.15 / 51.25 / 67.57 /
52.17 MiB/s (`recheck-download.log`, `recheck-upload.log`). The earlier
cross-pair-only readings (59.6 netz sender versus 54.6 quic-go sender; 64.9 netz server sender
versus 35.9 quic-go server sender) are consistent in direction but lacked the
same-implementation controls this matrix adds.

## Profiles

`download-client-profile.txt`: the netz receiver spends 1259 of 1292
main-thread samples parked in `kevent` inside
`receiveManyBytesIntoTimeout`; routing and ACK work is under 2%. The receive
side is waiting on the sender, not CPU-bound.

`download-server-profile.txt`: the netz sender spends 62 of 83 tracked
samples in `waitForPacingAvailabilityWithDeadline`; 18 are inside `sendmsg`.
The short-flow download is pacer-limited.

`upload-client-profile.txt`: the netz sender spends 1508 of 1697 samples
inside `sendmsg`; packet protection and framing are about 3.5%. The upload is
syscall-bound, and the 1-MiB socket-traffic counters agree with quic-go on
datagrams per transfer (1846-1863 versus 1842), so datagram size does not
explain the small sender difference.

## 64-MiB shape

A secondary matrix uses one 64-MiB stream, a 16-MiB stream window and one
repeat of four rotations (4 samples per cell). The first attempt exposed a
benchmark configuration gap: the netz upload server kept the production
16-MiB `max_body_bytes` and rejected the body with `PayloadTooLarge`.
`Config.sessionOptions()` now sets `max_body_bytes` to the configured body,
matching the handshake-transfer benchmark, and the rerun passed.

| role pair | download median | upload median |
| --- | --- | --- |
| netz-client+netz-server | 66.50 | 60.71 |
| netz-client+quic-go-server | 70.37 | 46.56 |
| quic-go-client+netz-server | 54.62 | 69.26 |
| quic-go-client+quic-go-server | 59.87 | 52.43 |

The receiver advantage persists (~11-17 MiB/s). On the bulk upload the
quic-go sender is 5.9-8.6 MiB/s ahead, so the netz-net pair falls behind
`quic-go-client+netz-server`. A three-round alternating A/B of
`--executors=1` versus `--executors=2` on that netz-net shape measured
medians of 61.6 versus 55.6 MiB/s (`executor-ab.log`), so extra executors do
not close the sender gap; the single executor stays. The bulk sender profile
(`upload-sender-bulk-profile.txt`) is still 1455 of 1693 samples inside
`sendmsg`, and the 64-MiB socket-traffic counters match (116557 versus
116544 datagrams), so the difference is send-path duty cycle rather than
datagram size. A local microbenchmark on this host measures 1280-byte
loopback sends at about 14.3 us with `sendmsg`, 14.5 us with `sendto`, and
11.8 us with `send` on a connected socket. That gap did not translate to the
QUIC sender: a fixed candidate/baseline pair where zio omits the destination
sockaddr on a connected single-peer client socket measured 60.85 versus
61.10 MiB/s over five alternating rounds (the candidate won one round), so
the connected-send fast path was rejected and reverted
(`connected-send-ab.log`). An inline nonblocking `sendmsg` before the loop
op was also tested and rejected: 61.86 versus 61.60 MiB/s over five
alternating rounds, so the per-send loop submission is already negligible
(`inline-send-ab.log`). Both results leave the sender gap attributable to
the single event loop serializing send syscalls with receive/ACK work.
A 7-MiB `SO_SNDBUF` (quic-go's desired send buffer) was also tested and
rejected: 54.60 versus 61.39 MiB/s over five alternating rounds, so the
default macOS send buffer is not the limiter (`send-buffer-ab.log`).

A dedicated sender-thread pump (bounded queue, packet preparation on the
caller overlapping socket writes on the pump) was implemented behind an
opt-in endpoint flag and rejected: 64.39 versus 64.40 MiB/s over five
alternating fixed-binary rounds, with the pump winning 2/5
(`send-pump-ab.log`). The queue handoff and the pump thread's blocking send
path offset the overlap. A second variant placed the pump on a worker
executor (two executors, main layout, the client's event loop on executor 0)
and was also rejected: 59.80 versus 61.52 MiB/s over five alternating rounds,
winning one (`send-pump-task-ab.log`). The background-executor layout cannot
host this client at all because its receive path uses a zio race group that
requires an event loop. The remaining gap is therefore not recoverable by
offloading the send syscalls alone.

CPU accounting during the same netz-net upload supports the concurrency
explanation: the netz client used 0.96-0.97 cores (about 0.86 s user and
5.1 s sys per 5 x 64 MiB) at 61.6-63.7 MiB/s, while the quic-go client used
1.67-1.81 cores (about 2.6 s user and 8.1 s sys) at 63.7-67.1 MiB/s against
the same netz server (`cpu-utilization.log`). Quic-go does more total CPU
work but overlaps it across threads; the netz sender is a saturated single
thread.

One exploratory netz-net 64-MiB download sample in the first bulk matrix
timed out on the client and then reported `StreamStateError` on the server
(`bulk-download-flake.log`). It did not reproduce in a 100-sample focused
stress run (median 65.76 MiB/s, range 57.88-68.96, `bulk-download-stress.log`)
or in a second 16-invocation matrix, so it is recorded as an unreproduced
flake rather than a characterized regression.

These absolute values measure the short-flow regime. The bulk single-stream
download shape remains the separate 64-MiB measurement (258.5 MiB/s) in
`docs/evidence/http3_client_download_ack/2026-12-08.json`; that shape uses a
larger datagram size, which is why it is not comparable with the 1280-byte
matrix.

## Limitations

`--socket-traffic` is rejected for `quic-go-client+quic-go-server`: the
socket-traffic checker requires a netz transport record. The matrix itself
does not use that mode.
