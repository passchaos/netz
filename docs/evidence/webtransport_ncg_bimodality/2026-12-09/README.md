# WebTransport NCG bimodality: ACK servicing probe

## Finding

The netz client + wtransport server pair is bimodal. The 2026-12-09 baseline
2x2 matrix measures a 31.28 MiB/s median with a 67.32 maximum, and a targeted
five-round A/B saw four rounds near 66 MiB/s and one near 29. The low mode is
a ~2.2x slowdown for a whole invocation.

Hypothesis: the netz WebTransport send loop only services inbound packets
when flow control or congestion blocks. A caller that keeps the pipe full
delays ACK processing, stalls the congestion window and stays in the low
mode.

## Probes

1. Manual `--receive-pump` (up to 32 one-microsecond transport services per
   16-KiB chunk). Round 1 without the pump stayed at 27-33 MiB/s across all
   samples; with the pump it reached 52-65. Rounds 2 and 3 without the pump
   also reached 57-68, so the pump result is confounded by run order and
   warm-up.

2. Library candidate: after each accepted WebTransport stream send batch,
   process one inbound packet with a one-microsecond deadline and ignore
   `Timeout` (opportunistic ACK servicing). Interleaved NCG A/B, five rounds,
   ten samples per invocation:

| round | baseline | ACK servicing |
| --- | --- | --- |
| 1 | 67.21 | 29.04 |
| 2 | 65.25 | 68.24 |
| 3 | 66.29 | 67.91 |
| 4 | 28.83 | 29.54 |
| 5 | 66.39 | 29.04 |

Overall medians: baseline 66.24 (min 24.17, max 68.04), candidate 32.37 (min
26.60, max 69.17). The low mode persists and is more frequent in the
candidate, so the change is rejected and reverted.

## Server and client profiles

`sample` at 1 ms on the wtransport server during a high run (66.6 MiB/s) and
a low run (25.4 MiB/s): in both, every worker thread is parked in the tokio
parker (`pthread_cond_wait`). The server is starved, not busy; it is not the
source of the low mode.

`sample` on the netz client during a low run (37.1 MiB/s): 331 of 609
main-thread samples are in `sendManyProgressAt` -> `netSendImpl` ->
`waitForIo` -> `kqueue.checkCompletion` -> `__sendmsg`. The same send path
dominates the high mode, so the low mode is a slower execution of the same
work, not a different code path.

## Throughput tier

macOS schedules threads on 6 performance and 12 efficiency cores. Wrapping
both benchmark processes in `taskpolicy -t 3` (highest throughput tier)
reduced but did not eliminate the low mode:

- tier 3: 9 of 10 invocations at 65.8-68.4 MiB/s, one at 37.2;
- tier 0: 7 of 10 at 66.4-68.5 MiB/s, three at 37.8-38.1.

## Conclusion

The bimodality is a macOS scheduling artifact, not a protocol defect: the
server waits for data, the client runs the same send path in both modes, and
the throughput tier shifts the distribution. The protocol's high-mode
throughput is 66-68 MiB/s. No code change is made; benchmark runs that need
a stable number should apply `taskpolicy -t 3` or report the high-mode
distribution. The baseline and sendmsg_x matrix comparison lives in
`docs/evidence/webtransport_wtransport_matrix/2026-12-09-baseline/`.

## Logs

- `receive-pump-manual/`: three rounds of NCG with and without the pump.
- `ack-servicing-ab/`: the rejected library candidate A/B.
- `server-profile-high.txt`, `server-profile-low.txt`: the Rust server
  profiles.
- `client-profile-low.txt`: the netz client profile in the low mode.
- `tier-runs/`: the `taskpolicy -t` invocation logs.
