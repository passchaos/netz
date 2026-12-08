# HTTP/3 receiver ACK cadence A/B

## Question

The production high-level default ACKs every two ack-eliciting packets
(`netz_ack_every = 2`). Does ACKing every packet (`1`) grow the sender's
congestion window faster enough to offset the extra ACK traffic?

## Method

Fixed binary from the current tree (DPLPMTUD default on, derived DATA frame
cap), netz-net upload, 4 MiB per stream over four streams, PMTUD enabled,
one warmup and five measured samples per invocation, five interleaved
rounds. The harness `--netz-ack-every` applies to both endpoints.

## Results, logical MiB/s medians per invocation

| round | ack_every=2 (default) | ack_every=1 |
| --- | --- | --- |
| 1 | 83.75 | 77.68 |
| 2 | 84.17 | 76.66 |
| 3 | 82.12 | 76.76 |
| 4 | 79.28 | 82.77 |
| 5 | 77.32 | 76.96 |

Overall medians: 82.51 versus 77.90 (ack_every=1 loses four of five rounds;
overall min 59.06 versus 71.52). The extra ACK traffic does not pay for the
marginal cwnd feedback.

## Decision

Rejected; the production default of two is retained. Logs: `ack-2-*.log`,
`ack-1-*.log`.
