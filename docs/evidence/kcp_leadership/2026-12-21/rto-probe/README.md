# Timeout bursts before advancing ACKs

The fixed production baseline is `02bd03bfb8`. An isolated Debug
peer records timeout selections, echoed timestamps and post-input
UNA on the relay's monotonic clock. The same 2 MiB application
workload runs at RTT 20 ms and 10 Mbit/s. Each fixture acts after
the 320th large forward admission. One holds scheduled reverse
delivery until its 120 ms deadline. The other drops reverse packets
for 120 ms. The real-UDP transfer receipts verify payload integrity.

## Baseline before the first advancing ACK

| Fixture | Plain median timeout selections | FEC median timeout selections | Original echo for first retry |
|---|---:|---:|---:|
| Delayed ACK delivery | 52 | 34 | 8/8 |
| Reverse packet loss | 53.5 | 40.5 | 0/8 |

The first advancing ACK after the timeout arrives at a median of
36.0 ms plain and 47.6 ms FEC during the hold. In the actual reverse
loss runs the medians are 65.5 ms and 68.2 ms. The counts cover retries
selected before that ACK and include every measured trace, including
incidental relay drops. The raw logs preserve delivered bytes, the
first timeout flight, and the sender's sampled RTT and window.
[Trace archive](noisy-ack-flights.tar.gz) · [Hold trace audit](trace-hold-audit.json) · [Loss trace audit](trace-outage-audit.json)

## Spacing quiet-flight retries

The candidate immediately retries the oldest timed-out segment. When
it is the first timeout in a multi-segment flight on a sampled queued
path, first retries of later segments with no ACK gap evidence receive
spaced deadlines. The spacing starts from a floor of half the span or
10 ms, whichever is smaller. The span is three minimum RTTs capped
at 60 ms. Existing RTO deadlines can extend those times. An ACK echoing
the probe's retransmission removes the spacing. Gap evidence and repeat
retransmissions use the ordinary path.

The wraparound regression checks the same deadline through `check`,
`update` and the send scan. It also shows that a gap bypasses a hold.
The echo regression exercises original and retry timestamps separately.
Debug passes 427 tests and the public authenticated FEC echo.
[Candidate patch](spacing.patch) · [Debug build](logs/probe-debug.log)

The two-pair diagnostic repeat uses traced Debug images on both sides.
Before the first advancing ACK, the plain delayed-ACK median falls
from 40 to 19 timeout selections. FEC records 32 on both sides. When
reverse packets actually drop, the medians fall from 47 to 35 plain
and from 41 to 36 FEC. This scoped trace measures timing and retries.
[Candidate and baseline traces](probe-flight-traces.tar.gz)

## Optimized holds and reverse loss

Each workload uses sixteen paired ReleaseFast transfers per profile.
The paired retry ratios count every retransmission across the transfer.

| Fixture | Profile | Old → new retry median | Paired retry ratio and 95% interval | Throughput ratio and 95% interval |
|---|---|---:|---:|---:|
| Delayed ACK delivery | Plain | 51.5 → 21.5 | 0.441 [0.365, 0.538] | 1.003 [0.971, 1.035] |
| Delayed ACK delivery | FEC | 40 → 24.5 | 0.618 [0.537, 0.806] | 1.012 [0.984, 1.018] |
| Reverse packet loss | Plain | 53 → 32 | 0.604 [0.547, 0.744] | 1.035 [1.019, 1.058] |
| Reverse packet loss | FEC | 40.5 → 37 | 0.901 [0.795, 0.987] | 0.994 [0.967, 1.025] |

The plain hold wire ratio is `0.984 [0.982, 0.988]`. The FEC hold
wire interval crosses parity. Queue drops, intentional impairment
counts and both runtime receipts remain in the raw logs.
[Hold ratios](paired-hold-retry-audit.json) · [Reverse loss ratios](paired-outage-retry-audit.json)

The forward outage discards large forward payload datagrams for 100 ms
after the same trigger. The 16-pair plain throughput ratio is
`0.998 [0.980, 1.042]`, with retry medians 61.5 and 53. FEC throughput is
`0.985 [0.961, 1.048]`, with retry medians 89.5 and 44.5. Every trial
records a real forwarded-payload discard and completes 2 MiB with
the expected checksum. Paired retry ratios are `0.776 [0.693, 0.949]`
plain and `0.525 [0.425, 0.613]` FEC.
[Forward drop audit](paired-forward-loss-audit.json) · [Retry audit](paired-forward-loss-retry-audit.json)

The six rows of seeded 1% random loss, three-packet bursts and reordering
all cross throughput parity on the initial eight pairs. The initial
FEC reorder5 median is `0.923 [0.885, 1.074]`. It is repeated in the
broader qualification. [Seeded loss audit](paired-loss-audit.json)

The separate 16-pair loopback repeat pins peers to CPUs 12 and 13. Its
plain throughput is `1.062 [0.900, 1.255]` and FEC is
`1.019 [0.876, 1.209]`. Six hot runtime layouts and the 16-byte adaptive
trailer match the baseline. The optimized suite passes 431 tests
including four official C cases. [Loopback audit](paired-loopback-audit.json) · [Trailer layout](probe-state-size.json)

## Natural mixed contention

Sixteen pairs per profile run paced KCP alongside fixed QUIC through
10 → 5 → 15 → 10 Mbit/s. All 128 flows pass payload verification.
Plain KCP retries fall from 8.5 to 2 and FEC retries fall from 4 to
1.5 at the median. KCP throughput ratios are `1.001 [0.997, 1.007]`
plain and `0.997 [0.989, 1.005]` FEC. The paired KCP forward-byte share,
QUIC throughput and common serialization span intervals cross parity.
[Mixed audit](probe-mixed-audit.json)

## Steady links and reordering

The 16-pair reordering follow-up gives `1.061 [0.849, 1.145]` plain
and `1.011 [0.983, 1.031]` FEC throughput. The first ordinary-link
screen gives `0.957 [0.932, 0.974]` for the unpaced 2 MiB capped plain
row and `1.018 [1.003, 1.027]` for the uncapped RTT20 FEC row. The
2 MiB capped result gets a separate 16-pair repeat.
[Reorder repeat](reorder-repeat-audit.json) · [Initial steady links](paired-ordinary-audit.json)

The 2 MiB repeat on the same CPUs gives plain throughput
`1.029 [0.964, 1.053]` and FEC `0.973 [0.937, 0.993]`. The median FEC
ratio is 0.970 in the five pairs with zero retransmissions on both
sides and 0.975 in the other eleven pairs. This breakdown describes
the observed result, with a separate alternate-CPU repeat for both modes.
[Same-CPU capped repeat](capped-repeat-audit.json)

The alternate CPU repeat uses the same 2 MiB workload on CPUs 12
and 13. Its 16-pair results are `1.012 [0.979, 1.032]` plain and
`1.026 [0.987, 1.047]` FEC, with FEC retry medians of zero on both
sides. Neither initial throughput loss is reproduced in this repeat.
[Alternate-CPU capped repeat](capped-alt-audit.json)

## Fixed transport references

The fixed QUIC suite verifies 312 transfers. At the 10 Mbit/s default
single-flow setting, native throughput is `0.842 [0.822, 0.860]`
plain and `0.776 [0.739, 0.793]` FEC relative to QUIC. The corresponding
median UDP bytes per application byte are 1.083 and 1.161 for KCP
and 1.056 for QUIC. The stable-link gaps remain larger than the
wire-byte differences. [QUIC audit](probe-quic-audit.json)

All eight initial native old/new scaling throughput intervals cross
parity across 128 transfers. The 64-transfer isolated N1 repeat gives
`1.170 [0.690, 1.657]` plain and `1.190 [1.035, 1.617]` FEC. The stock
Go qualification verifies 384
transfers in 32 rows, all with higher KCP throughput intervals. At
256 FEC connections and 1024 bytes per payload, the native/Go ratios
are `2.013 [1.700, 2.132]` shared and `1.664 [1.570, 1.848]` isolated.
[Native scaling audit](probe-native-scaling-audit.log) · [Stock Go audit](probe-go-scaling-audit.log)

The complete corpus contains 1,704 verified transfers. The compact
spacing state is the release candidate. The controlled fixture and
qualification archives retain both original peer logs and results.
[Controlled results](controlled-release-results.tar.gz) · [Qualification results](qualification-results.tar.gz)

The timing probe rebuilds from the baseline by applying
`sender-trace.patch` and `retry-trace.patch` and placing
`sender_trace.zig` in `src/kcp/runtime/`. The same-source diagnostic
peer is a Debug fixture. The paired performance runs use frozen
ReleaseFast images. `trace_fixture.py hold` and
`trace_fixture.py outage` add the relay schedule timestamp to the two
existing controlled workloads. `analyze_flights.py` checks the timed
sender records against that timestamp.
