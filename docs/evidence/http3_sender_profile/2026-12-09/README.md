# HTTP/3 sender profile after DPLPMTUD default-on

## Method

Current tree (DPLPMTUD default on, derived DATA frame cap), HTTP/3 netz-net
upload, 4 MiB per stream over four streams, PMTUD enabled, one warmup and
20 measured samples per invocation. Both processes run in the highest
throughput tier (`taskpolicy -t 3`); the client is sampled at 1 ms during
the steady state.

## Result

- run 1: 706 of 788 main-thread samples in `sendManyProgress` ->
  `sendManyBytesProgressWithEcn` -> `io.netSendImpl` -> `waitForIo` ->
  `kqueue.checkCompletion` -> `__sendmsg` (703 samples in the syscall,
  89%).
- run 2: 705 of 785 samples on the same path (702 in the syscall, 90%).
- Medians: 74.41 and 74.76 MiB/s.

The profile is unchanged from the pre-PMTUD measurement: the single-threaded
sender still spends almost all of its on-CPU time in the per-datagram
`sendmsg` syscall through the zio event loop.

## Interpretation

PMTUD is the lever that already reduced this cost by sending fewer, larger
datagrams (+15.3% upload). The remaining gap against quic-go (about
4-5 MiB/s at the same receiver) is the single-threaded send syscall rate,
not protocol work. The batching attempts (`sendmsg_x` at 64 and 16
datagrams) either regressed the cross-implementation high mode or failed to
produce a clean sweep, and the ACK-cadence and executor changes were
rejected. Further improvement requires a different I/O or threading model
for the sender; no code change is made here.

Logs: `client-profile-1.txt`, `client-profile-2.txt`, `run-1.log`,
`run-2.log`.
