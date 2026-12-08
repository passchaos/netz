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

## Conclusion

Opportunistic per-batch ACK servicing does not explain or fix the
bimodality. The low mode is not caused by the send loop's ACK cadence; it is
likely environmental (loopback/OS scheduling, CPU frequency, or the quinn
receive-buffer state) and remains an open item. The baseline and sendmsg_x
matrix comparison lives in
`docs/evidence/webtransport_wtransport_matrix/2026-12-09-baseline/`.

## Logs

- `receive-pump-manual/`: three rounds of NCG with and without the pump.
- `ack-servicing-ab/`: the rejected library candidate A/B.
