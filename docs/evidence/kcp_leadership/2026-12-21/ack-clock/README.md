# ACK-clock limits and original-send timeout echoes

An isolated Debug peer records local sender state after input, application
enqueue, pacing drain, deferred ACK flush and timer ticks. The relay and
sender use the same monotonic clock. Replay clips sender intervals at
the bandwidth changes and pacing deadlines, with separate accounting
for assigned-but-unsent segments, paced output and a full send window.
The fixed ReleaseFast control runs on the same relay. The instrumentation
is used to attribute stalls and retains protocol delivery checks.

## Shared-link diagnosis

Four pairs per profile use the published sender at `62a05c24a4`, with
both paced KCP/QUIC and matched KCP at 10 → 5 → 15 → 10 Mbit/s. In the
initial mixed overlap, plain spends 99.6% of the median trace interval
at a full send window awaiting ACK credit. FEC spends 95.4%. After the
rise, the respective medians are 75.1% and 88.3%, compared with 14.3%
and 11.5% for pending local pacing alone. The FEC congestion-window
median in that phase is one segment in the mixed case and 26 in the
matched KCP case.

All four mixed FEC traces record timeout retransmissions after the rate
drop, with zero relay drops of KCP traffic. In three, the next advancing
ACK arrives 6.9–15.7 ms after the timeout, within the sampled path
minimum RTT. A separate build records the exact timestamps of timeout
sends and their matching ACKs. Two plain traces and one FEC trace have
an authenticated ACK echoing a timed-out segment's original timestamp.
The confirmed FEC echoes arrived 17–22 ms after retry selection.
[Mixed sender audit](mixed-state.json) · [Matched sender audit](matched-state.json) · [Exact echo audit](echoes.json)

## First recovery candidate

The first timeout records the sequence and original timestamp when it
retries a segment on its first retransmission. A matched ACK can confirm
that exact earlier send. The sender retains its timeout window until the
old transmitted flight retires. At that point it can restore the already
reduced slow-start threshold, capped by the send and receive windows.
The restoring ACK earns no additional window credit. The candidate keeps
normal timeout and fast retransmission scheduling.

The regression crosses both sequence and timestamp wrap. The original
echo restores the window from one to four only at flight retirement.
An ACK echoing the retry retains a one-segment window at that boundary.
The baseline test fails with a window of one where the new case expects
four. Debug passes 425 tests. ReleaseFast passes 429 including four
official C interoperability tests. Both modes pass the public
authenticated FEC echo. [Build and test logs](logs/)

## Controlled ACK delivery hold

The real UDP relay holds reverse delivery until 120 ms after the
320th large forward admission. Delayed ACKs stay queued. The fixture
injects zero packet drops. After the trigger, each 2 MiB transfer holds
32–76 reverse datagrams. Eight of the 64 measured plain/FEC trials
record incidental queue drops, all in plain. Independently audited
transfer checksums pass for every trial.

| Fixed image comparison at 10 Mbit/s | Candidate / baseline throughput and 95% interval | Pair wins |
|---|---:|---:|
| Plain, all pairs | 1.125 [1.019, 1.164] | 14/16 |
| Plain, both sides record zero drops | 1.070 [1.010, 1.182] | 8 pairs |
| FEC, all pairs record zero drops | 1.030 [1.011, 1.062] | 12/16 |

Sender retransmission medians are 50.5/52.5 plain and 39.5/40.0 FEC.
The improvement applies to resuming transmission after the ACK hold.
[Hold audit](hold-delay-audit.json)

## Rate-step contention and ordinary links

The initial mixed comparison covers 64 flows. The repeat covers 128
flows with sixteen old/new pairs per paced KCP profile against the same
QUIC image. The plain KCP full-transfer ratio is
`1.113 [1.093, 1.179]`. Its overlap forward wire share rises from a median
6.9% to 23.4%, with paired ratio `3.197 [2.830, 3.977]`. The competing
QUIC throughput is `0.832 [0.797, 0.884]` of the initial plain comparison.
The common large-forward serialization span ratio is
`0.898 [0.847, 0.914]`. The FEC throughput, overlap share and common span
intervals cross parity in the repeat.
[First screen](proof-mixed-audit.json) · [16-pair repeat](proof-mixed-repeat-audit.json)

The 224-transfer ordinary bulk matrix covers capped RTT20, ordinary
RTT20, seeded random loss, bursts, reordering and 4 MiB loopback. All
fourteen plain/FEC throughput intervals cross parity. The initial
plain loopback median is `0.917 [0.735, 1.074]` and plain reorder5 is
`0.936 [0.855, 1.156]`. The 128-transfer follow-up has all four throughput
intervals crossing parity. Plain reorder5 is `1.008 [0.834, 1.134]`.
Plain loopback remains variable at `0.854 [0.753, 1.094]`. Its paired CPU
ratio is `1.017 [0.998, 1.040]`, its wire interval crosses parity and both
sides record zero median retries.
[Ordinary bulk audit](proof-bulk-audit.json) · [Bulk repeat](proof-bulk-repeat-audit.json)

## Fixed QUIC and native scale

The fixed QUIC suite independently verifies 312 completed transfers.
On the default 10 Mbit/s link, the KCP plain and FEC throughput ratios
are `0.843 [0.813, 0.862]` and `0.765 [0.763, 0.772]`.
[Fixed QUIC audit](proof-quic-audit.json)

These fixed reference runs use the first candidate. The 384-transfer
stock Go matrix has 30 KCP wins and two crossing throughput intervals.
At 256 connections with 1024-byte FEC, native/Go throughput is
`1.771 [1.550, 2.101]` shared and `1.593 [1.349, 1.696]` isolated.
The initial single-connection isolated FEC throughput loss is
`0.708 [0.586, 0.921]`. Its 16-pair repeat is
`1.090 [0.811, 1.686]`.

The alternate-CPU loopback repeat uses CPUs 12 and 13 for the peers.
Plain throughput remains low at `0.894 [0.827, 0.992]` across sixteen
pairs. Its paired CPU ratio is `1.010 [0.982, 1.031]`. FEC throughput
crosses parity. The first candidate was withdrawn after this repeat.
[First-candidate reference receipts](fixed-references.tar.gz) · [Focused repeats](first-proof-repeat.tar.gz)

## Recovery isolated from routine sends and ACKs

The refinement only checks the echoed sequence and timestamp after a
retransmission. Restoring the window uses the existing timeout-active
check and a separate recovery routine. The sender stores the proof
sequence as a bounded backward distance from the flight boundary.
The new state reuses the packet trailer's previous capacity by removing
the unused last-delay-reduction timestamp. The MTU resize test now
exercises retention of a pending timeout proof.

DWARF measures 16 bytes for the baseline adaptive trailer, 28 in the
first candidate and 16 in the refinement. The refinement's retry-echo
observer and timeout-active recovery routine have separate symbols.
The 16-pair held-ACK repeat gives plain throughput
`1.131 [1.111, 1.199]` and FEC throughput `1.007 [0.981, 1.049]`.
The alternate-CPU repeat on the same CPUs as the first candidate gives
plain loopback `1.080 [0.977, 1.265]` and FEC
`1.086 [0.950, 1.376]`. Its plain CPU ratio is
`0.978 [0.967, 1.023]`. The first candidate's throughput loss is absent
in this repeat. [Trailer layout](timeout-state-layout.json) · [Held-ACK repeat](cold-hold-audit.json) · [Loopback repeat](cold-loopback-audit.json)

There are five plain transfers with incidental queue loss in the
compact held-ACK repeat. The eleven plain pairs with zero drops on both
sides retain `1.113 [1.111, 1.180]`. The sixteen FEC pairs record zero
queue drops and have retransmission medians of 36 baseline and 40
candidate. Plain medians are 51 on both sides.
[Compact hold audit](cold-hold-delay-audit.json)

The compact mixed repeat independently verifies 128 flows. All rows
use the same fixed QUIC executable and 16 alternating pairs.
Median first large-datagram ingress offsets stay within 3.4 ms.

| Paced profile | KCP throughput ratio and 95% interval | Forward KCP share | Common forward span ratio |
|---|---:|---:|---:|
| Plain | 1.176 [1.102, 1.214] | 6.9% → 22.5% | 0.850 [0.823, 0.907] |
| FEC | 1.104 [1.012, 1.131] | 8.1% → 26.3% | 0.905 [0.883, 0.988] |

The competing QUIC client's throughput ratios are `0.859 [0.830, 0.887]`
and `0.849 [0.826, 0.908]` in the plain and FEC pairs. The forward span
uses the first to last large datagram on the shared serializer. KCP and
QUIC throughput use their separately verified end-to-end timings.
[Compact mixed audit](cold-mixed-audit.json)

The compact ordinary bulk suite verifies 224 transfers in 14 paired
rows. Thirteen throughput intervals cross parity. The 1% random-loss
FEC row is `1.002 [1.001, 1.020]`. The full Debug suite passes 425 tests
and ReleaseFast passes 429 including four official C interop tests.
The authenticated FEC echo and six hot-state layout comparisons pass.
[Compact bulk audit](cold-bulk-audit.json) · [Hot layout audit](cold-layout.json)

The compact fixed QUIC suite independently verifies 312 transfers.
Default single-flow 10 Mbit/s throughput remains at
`0.848 [0.840, 0.856]` plain and `0.766 [0.747, 0.778]` FEC against
the fixed QUIC peer. [Compact QUIC audit](cold-quic-audit.json)

The compact native old/new scaling matrix has 128 verified transfers.
All eight throughput intervals cross parity. Single-connection
isolated FEC is `1.066 [0.748, 1.816]`. At 256 shared FEC connections
the median p99 is 7.26 ms baseline and 7.49 ms candidate.

The compact stock Go matrix verifies 384 transfers, with all 32
throughput intervals favoring native. The 256-connection FEC ratios
at 1024 bytes are `2.069 [1.935, 2.140]` shared and
`1.715 [1.687, 1.753]` isolated.
[Compact candidate transfers](cold-results.tar.gz)

The archived corpus has 2,932 verified transfers across the sender
probes, controlled holds, both candidates, ordinary and mixed repeats,
and the fixed references. The compact implementation is the release
candidate. [Sender traces](sender-traces.tar.gz) · [First candidate and control transfers](candidate-results.tar.gz)

## Replay

Rebuild the baseline at `62a05c24a4`. Apply `compact-recovery.patch` for
the refined candidate or `recovery.patch` for the first candidate in a
separate checkout. For the sender probe,
apply `sender-trace.patch` to the baseline and copy `sender_trace.zig`
into `src/kcp/runtime/`. Apply `retry-trace.patch` for the exact-echo
probe. Build the resulting diagnostic images with Debug.

Run the paired validation from the repository root with fixed binaries.

```sh
evidence=docs/evidence/kcp_leadership/2026-12-21/ack-clock
suite=tools/interop/kcp/contention
taskset -c 2,4,5,6 python3 "$evidence/compare_hold.py" "$baseline" "$candidate" \
  --pairs 16 --output zig-out/ack-hold-replay
python3 "$evidence/check_hold.py" zig-out/ack-hold-replay/results.json
taskset -c 2,4,5,6,7,8 python3 "$suite/run.py" "$baseline" "$quic" \
  --candidate "$trace" --native-lead-ms 65 --step --pairs 4 \
  --profiles plain-paced fec-paced --output zig-out/ack-clock-replay
python3 "$suite/check.py" zig-out/ack-clock-replay/results.json
python3 "$evidence/analyze_sender.py" zig-out/ack-clock-replay/results.json
```
