# Idle time on the default single-stream cap

The fixed baseline is `a07465982d`. Four repetitions per profile run
native KCP, an instrumented KCP peer, and fixed QUIC at RTT 20 ms and
10 Mbit/s. Plain and FEC use the same 32 KiB application shape with
512 KiB and 2 MiB completed transfers. Source and relay traces use
one monotonic clock. Idle intervals are clipped between the first and
last forward datagrams of at least 1,000 bytes.

The first short diagnostic run completed every transfer. The audit
caught a queued 32-byte reverse control datagram left at teardown in
three QUIC trials. The relay now finishes forwarding admitted packets
before closing. A UDP regression fails on the previous behavior with
a receive timeout and passes with the drain. The original receipts
remain in the rejected trace archive. Every reported matrix comes
from the corrected fixture. Four unit tests and a separate four-transfer
UDP repeat cover the final teardown implementation.
[Teardown logs](logs/) · [First trace](teardown-before.tar.gz) · [Final UDP repeat](relay-verified.tar.gz) · [Audit](relay-verified-audit.json)

## Measured idle time

The columns separate the first 150 ms of large-data serialization
and the remaining time. Values are medians of four runs.

| Fixed ReleaseFast peer | 512 KiB initial | 512 KiB later | 2 MiB initial | 2 MiB later |
|---|---:|---:|---:|---:|
| KCP plain | 52.7 ms | 80.4 ms | 52.7 ms | 360.5 ms |
| KCP FEC | 47.8 ms | 79.4 ms | 47.3 ms | 268.7 ms |
| QUIC | 24.2 ms | 0 ms | 24.4 ms | 0 ms |

The separately instrumented default KCP sender attributes every
observed idle interval to waiting for ACK credit with a full window.
The 2 MiB later medians are 404.8 ms plain and 219.5 ms FEC. The small
plain and FEC KCP traces and all four long FEC traces record zero
retransmissions. At the start of the 2 MiB payload, both have a window
of two following the fixture's ready exchange. During later gaps,
time-weighted plain windows range from 32 to 45 across the four runs.
FEC ranges from 43 to 50.
In the fixed ReleaseFast 2 MiB control, about 339 ms plain and 269 ms
FEC of the later idle time overlap a compact ACK between completion
of serialization and forwarding. This overlap measures time during
which feedback has already entered propagation.
[512 KiB attribution](idle-524288-state.json) · [2 MiB attribution](idle-2097152-state.json)

## Existing pacing control

The same fixed ReleaseFast image with derived pacing uses essentially
all of the link after 150 ms. Median later idle time is 0 ms plain and
0.017 ms FEC. Completion goodput is 8.937 Mbit/s plain and 8.763 Mbit/s
FEC, compared with 9.219 Mbit/s in the fixed QUIC control. The probe
retains the early idle intervals and the original per-peer receipts.
[Paced attribution](idle-paced-state.json)

## Additive credit with a stable queued RTT

The first congestion-avoidance candidate keeps ordinary additive
credit while a delayed sample is rising or during active loss recovery.
When a valid ACK's RTT is at or below the smoothed RTT on a queued path,
it grants one extra ordinary additive step. It uses the existing early
retransmission policy and no additional session storage. The Debug
regression exercises equality, rising delay and a recovering flight.
[Candidate patch](credit.patch) · [Build logs](logs/)

The fixed ReleaseFast comparison uses the same native source baseline
and alternating pair order, with the controller pinned to CPU 2 and
workers to CPUs 4, 5 and 6. Every candidate/baseline entry below is the
median paired ratio with its bootstrap 95% interval. Each row used
16 pairs.

| Payload | Profile | Goodput | CPU time | Wire bytes | Median retries, baseline → candidate |
|---|---|---:|---:|---:|---:|
| 512 KiB | Plain | 0.997 [0.970, 1.011] | 1.001 [0.977, 1.045] | 1.000 [1.000, 1.001] | 0 → 0 |
| 512 KiB | FEC | 0.999 [0.989, 1.003] | 1.011 [0.989, 1.046] | 1.000 [0.994, 1.001] | 0 → 0 |
| 2 MiB | Plain | 1.003 [0.981, 1.038] | 0.994 [0.972, 1.033] | 1.000 [0.999, 1.001] | 2 → 2 |
| 2 MiB | FEC | 0.991 [0.976, 1.015] | 1.002 [0.969, 1.062] | 1.000 [0.999, 1.002] | 0 → 0 |

The independent audit verified all 288 transfers, including eight pairs
per profile on loopback, uncapped RTT20, seeded 1% loss, three-packet
bursts and 5 ms reordering. All fourteen goodput intervals include 1.0.
The candidate passed 428 Debug tests and 432 ReleaseFast tests including
C interop.
The runtime patch was withdrawn after this screen.
[Fixed candidate manifest](credit.manifest.json) · [Full intervals](credit-summary.json) · [Capped audit](credit-capped-audit.json) · [Other links audit](credit-links-audit.json) · [Raw trials](credit-results.tar.gz)

The [diagnostic archive](idle-results.tar.gz) contains raw relay and
peer receipts. Extract it and run `analyze_idle.py` on each extracted
`results.json` to reproduce the idle reports. `sender-trace.patch` and
`sender_trace.zig` describe the isolated Debug instrumentation.
