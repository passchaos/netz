# KCP goal continuation

## Withdraw the four-queue segment retirement prototype (2026-12-21)

Production stays at `6d0db6f682`. Lazy contiguous prefix reclamation passes
435 Debug and 439 ReleaseFast/official-C tests and makes single-segment
retirement about 26 times faster. Plain/no-congestion bulk gains 13.7% with
3.9% less CPU, but the 24-row native scaling matrix has no proven throughput
wins and retains N256/plain throughput loss, N64/plain p99 cost and eight
higher-RSS intervals. Sixteen-pair throughput/tail repeats cross parity;
N256 RSS remains 2.4% higher in all 16 pairs. The prototype is withdrawn;
all 1,792 transport trials, original failures and source snapshots remain
retained. Restoration passes 430 Debug and 434 ReleaseFast/official-C tests
and authenticated FEC echo.
[Queue experiment and raw evidence](../evidence/kcp_leadership/2026-12-21/segment-queue/README.md)

The new current-source official ikcp comparison has 14 crossing intervals.
The rejected candidate's stock-Go matrices retain 31/32 scaling and 11/12 bulk
proven wins; they do not qualify a new production default. Next isolate
transmitted-segment retirement and allocation growth/remapping, while keeping
official core leadership, stock-Go small-message tails/wire, broader
bottleneck/service and production lifecycle/security/resource gates open.

## Preserve pacing credit through rate changes and drained queues (2026-12-21)

Derived-rate changes now settle elapsed time at the prior rates. Queue drain
credits the reservation through the last send's actual start before merging,
while the post-send clock excludes blocked-output time. Deterministic before
failures and 20 isolated tests verify both defects. Final 430 Debug and 434
ReleaseFast/official-C tests pass. The FEC service gate drains old retained
groups and checks the original full recovery plus ACK-proven partial groups.

All 1,632 final KCP/reference transfers pass raw audits. Stock-Go scaling has
31/32 proven throughput wins and one crossing; production bulk has 11/12
wins and one crossing. Paced RTT20/rate10 throughput beats Go 1.553 plain
and 1.736 FEC. Initial native scaling costs remain preserved, with sixteen-pair
throughput/CPU/p99 repeats crossing parity. The 1,360 earlier transfers and
intermediate failed verification attempts remain retained.
[Exact credit and KCP qualification](../evidence/kcp_leadership/2026-12-21/rate-accounting/README.md)

Continue current-version official ikcp core comparisons, remaining stock-Go
small-message tails/wire and production lifecycle/security/resource gates.
The user clarified that best means best against other KCP implementations;
QUIC is an auxiliary comparison and not a completion requirement.

## Trace startup rates and reject rate-only growth bounds (2026-12-21)

Synchronized sender/relay traces show duplex probing at derived rates of
31.7–40.0 Mbit/s plain and 34.1–34.3 Mbit/s FEC on the 10 Mbit/s forward
serializer. The first plain trace drops at 100.38 ms; its RTT stops probing
after the queue fills. Shared traces stop at windows 36–41 and have no drops.

A per-RTT doubling boundary with an RTT hold passes unit/interop tests but
times out in the real-UDP diagnostic screen. Removing that hold completes
160 fixed ReleaseFast transfers, yet loses significantly on all four duplex
rows. Short plain/FEC ratios are 0.434/0.442, long ratios 0.713/0.694, with
more CPU, wire bytes and retries. Both candidates are withdrawn.
[Startup-rate traces and all trials](../evidence/kcp_leadership/2026-12-21/startup-rate/README.md)

Measure reservation/actual bucket credits and clocks, queue ready times,
and ARQ timestamps against actual departure around rate changes and the
first retry. Separate local admission delay from forward queue feedback
before another startup-rate policy. Keep both layouts, short/long transfers,
FEC modes and the complete original acceptance scope.

## Pace one additional segment per advancing ACK (2026-12-21)

Buffered two-MTU traces show plain duplex probing at 46–51 Mbit/s
with smoothed RTT 21–22 ms at the first forward drop. Limiting
paced probe growth to one segment per advancing ACK lowers the
2 MiB duplex plain retry median from 4.5 to 1 but adds 15–20 ms
of initial idle across the long profiles. Shared 512 KiB goodput
drops 3.6% plain and 4.3% FEC. Ten-MTU FEC reservation alone
has a crossing outage throughput interval and a 6.9% CPU cost.
Both controls remain archived and the production candidates are withdrawn.
[Source-isolated trace and paired audits](../evidence/kcp_leadership/2026-12-21/startup-growth/README.md)

Use the rate-accounting and departure measurements to separate
pacing admission delay from RTT before changing startup credit again.
Retain the real forward outage as a check of FEC recovery and of
the pacing queue during retransmission.

## Separate wire bursts from FEC reservation (2026-12-21)

Two MTUs reduces the shared 2 MiB later ingress count p95 to 3
datagrams per millisecond. Derived-rate ACK queueing persists.
On duplex the candidate reaches about 32 Mbit/s of forward ingress
in the 20 ms before first drops near 100 ms. Its 2 MiB goodput
ratios to the usual pacing are 0.795 plain and 0.897 FEC. Six MTUs
also raises retry counts. With both arms capped at 10 Mbit/s, duplex
drops disappear and the two-MTU shared plain ACK wait p95 falls from
29.4 to 12.6 ms, with a 29% paired CPU cost. The candidate was
withdrawn after 352 audited transfers.
[Wire-burst and outage qualification](../evidence/kcp_leadership/2026-12-21/wire-burst/README.md)

Trace congestion window, RTT, derived rate and actual departures
through the first 120 ms and the first duplex drop. Use the measured
feedback to test a bounded startup rate without requiring a known link
ceiling. The 100 ms outage shows a 16.4% FEC gain and a 13.5% plain
loss. Isolate FEC admission in a control with the usual wire burst
before changing recovery policy.

## Separate forward and reverse serialization on the cap (2026-12-21)

In eight pairs on the fixed 2 MiB workload, independent reverse
serialization raises default plain/FEC goodput by 21.4%/15.4%.
The late compact-ACK wait p95 goes from 44.4/38.1 ms to zero.
Default duplex KCP retains a startup gap and reaches 0.958/0.947 of
fixed QUIC goodput. The shared-link 9.6 Mbit/s pacing ceiling separates
queue delay from useful capacity. It lowers late ACK wait p95 to
6.8 ms for both profiles, with lower goodput and higher CPU.
[Duplex and ceiling qualification](../evidence/kcp_leadership/2026-12-21/duplex-cap/README.md)

## Isolate ACK-credit idle time on the single-flow cap (2026-12-21)

At 20 ms RTT and 10 Mbit/s, a fixed 2 MiB ReleaseFast KCP sender leaves
360.5 ms plain and 268.7 ms FEC of idle time after startup. Fixed QUIC
leaves zero. Separate synchronized sender traces attribute the idle to a
full congestion window while application data is queued. The existing
derived pacing option reduces later idle to 0 ms plain and 0.017 ms FEC.
Completion goodput is 8.937/8.763 Mbit/s versus QUIC's 9.219 Mbit/s.
The stable-RTT additive-credit prototype's four capped intervals cross
parity. The patch is retained with the audited results.
[Solo cap traces and candidate pairs](../evidence/kcp_leadership/2026-12-21/solo-idle/README.md)

## Space quiet-flight timeout retries (2026-12-21)

The oldest timed-out segment still retries immediately. First retries
without gap evidence get a paced deadline on sampled paths with queue
delay, bounded by 60 ms after the first timeout. A matching echo of the
probe retry releases the spacing. The wraparound test verifies the
shared timer deadlines and checks that gap evidence bypasses spacing.

The sixteen held-ACK pairs reduce retry medians from 51.5 to 21.5
plain and from 40 to 24.5 FEC. Plain wire bytes fall 1.6% with a
crossing throughput interval. Actual reverse loss gains 3.5% plain
throughput. In a 100 ms actual forward data outage, FEC retries fall
from 89.5 to 44.5 and both throughput intervals cross parity.
The paced mixed repeat lowers retry medians from 8.5 to 2 plain and
from 4 to 1.5 FEC. Its throughput and overlap share intervals cross parity.
Default single-flow capped throughput is 0.842 plain and 0.776 FEC
relative to fixed QUIC. Repeats on the alternate CPUs cross parity
for both 2 MiB capped profiles.
[Staged retry traces and benchmarks](../evidence/kcp_leadership/2026-12-21/rto-probe/README.md)

## Recover at the reduced threshold from an original timeout echo (2026-12-21)

Synchronized sender and relay traces place most backlogged KCP time
in ACK-window wait. In mixed FEC after the bandwidth rise, the median
window is one segment. An exact matching ACK can echo the first timed-out
segment's original send. The controller reopens the window at its reduced
threshold once the old flight retires. The compact implementation keeps
the adaptive trailer at 16 bytes. The 16-pair held-ACK repeat gains 13.1%
plain throughput, and the FEC throughput interval crosses parity.
The compact 16-pair paced mixed repeat improves 17.6% plain and 10.4%
FEC goodput. Its common forward serialization span shortens by 15.0%
and 9.5%, respectively.
Default single-flow capped throughput remains 0.848 plain and 0.766
FEC relative to the fixed QUIC peer.
[ACK-clock diagnosis and recovery qualification](../evidence/kcp_leadership/2026-12-21/ack-clock/README.md)

The restore addresses the window after the ACK returns. Measure how
many retries leave before the first advancing ACK under queue delay
and genuine loss. Use those traces to test fewer redundant retries
without slowing recovery from a dropped data record or ACK train.

## Bandwidth steps and delivery-rate experiments (2026-12-21)

The contention fixture now changes a shared FIFO from 10 to 5 to 15
to 10 Mbit/s, including packets that cross step boundaries. It replays
queue wait, utilization, recovery, both clients' throughput and
forward overlap share from raw UDP timing receipts. Matching KCP peers
swap CPU assignments and launch order in alternating pairs.

At the capacity rise the published paced KCP/QUIC mix uses 92.5% of
the plain link and 90.3% of the FEC link at the median. Overlap byte
shares are 6.9% and 7.9%. Neither flight-based delivery pacing prototype
established a repeatable gain against the fixed QUIC flow. The growing
queue variant's FEC gain in the first matching KCP run redistributed
wire share, with its common forward span interval crossing parity.
[Bandwidth-step and pacing evidence](../evidence/kcp_leadership/2026-12-21/rate-step/README.md)

For the mixed-transport gap, record congestion window, in-flight
segments and forward and reverse queue waits through startup and the
capacity rise. Separate ACK starvation from local pacing admission
before selecting the next congestion or recovery change.

## Congestion growth under sustained queue delay (2026-12-21)

The first delay crossing stops probing. Later delayed ACKs earn
additive segment credit without the extra credit used on a drained
path. The new two-flow fixture measures nanosecond UDP ingress and
forwarding, replayable queue admission, overlap share and verified
full-transfer goodput, with both KCP FEC profiles and a QUIC control.

With first data ingress aligned within about 7 ms at the median,
the plain unpaced overlap share rises from 15.2% to 35.5%. Its second
half rises from 12.4% to 43.1%. Paced FEC throughput improves 9.3%.
The first late-join plain loss reverses in the 16-pair repeat and
the ordinary RTT20 plain repeat crosses parity.
[Shared-bottleneck evidence](../evidence/kcp_leadership/2026-12-20/shared-bottleneck/README.md)

Continue with more bottleneck rates, competing KCP senders and longer
overlap, including changing available bandwidth. Use the relay tool
to verify where delivery-based pacing changes utilization, completion
latency and both flows' shares before considering a default change.

## Hold the congestion window when delay ends probing (2026-12-20)

The first delay crossing ends probing and holds the current congestion
window. The 16-pair repeat shows capped FEC throughput ratios of
`1.034 [1.010, 1.055]` at 512 KiB and `1.024 [1.010, 1.055]` at 2 MiB.
The plain capped rows and both ordinary RTT20 rows cross parity in the
repeat. Default 10 Mbit/s bulk remains at 0.830 plain and 0.753 FEC
against fixed QUIC. [Trace and qualification](../evidence/kcp_leadership/2026-12-20/rate10-window-attribution/README.md)

The 2 MiB relay traces show that queued KCP senders exhaust congestion
credit during the longer idle intervals. Shorter gaps account for much
of the idle time after startup. Test flight-level delivery sampling and
pacing against burst formation, measuring admission and ACK timing at
sub-millisecond resolution. Include competing traffic and both FEC modes.

## FEC receiver-report scheduling experiments (2026-12-20)

Sending the first FEC report query before the next queued PUSH reduced
parity after 32 clean ACKs. At 10 Mbit/s, the 16-pair ReleaseFast wire
ratios were 0.993 at 512 KiB and 0.998 at 2 MiB, with both throughput
intervals crossing parity. The 1% loss FEC throughput ratio fell to
`0.907 [0.855, 0.980]`. The earlier 10-event candidate also failed the
default-FEC service test. Both source patches and all measured trials are
retained in the [FEC scheduling evidence](../evidence/kcp_leadership/2026-12-20/fec-feedback-prefetch/README.md).

For the remaining 10 Mbit/s throughput gap, correlate relay idle periods
with the sender's usable congestion window, queued segments, in-flight
sequence range and retransmission deadlines. Measure startup and steady
state separately for the 512 KiB and 2 MiB transfers.

## Direct compact ACK receive checkpoint (2026-12-20)

Compact ACK receive now validates extents and future cursors before
using the shared ACK retirement path directly. It skips the temporary
raw KCP header buffer. The sender attempts negotiated ACK compression
before the generic FEC classification scan. Wrapped and repeated ACK
tests check RTT, event count, congestion window and retirement.

The repeated ACK fixture uses 0.779 of old user instructions for one
entry and 0.897 for 32. The capped-link short and long old/new repeat
puts every throughput interval across parity. Default QUIC rate10
retains bulk ratios of 0.814 plain and 0.722 FEC. [Direct ACK evidence](../evidence/kcp_leadership/2026-12-20/direct-compact-ack/README.md)

## Negotiated compact ACK checkpoint (2026-12-20)

Authenticated peers negotiate a compact standalone ACK record with a
shared receive window and the original per-ACK sequence and timestamp.
The expanded cumulative cursor remains exact across sequence wrap.
Both versions of the record feed the common receive path. Mixed tests
against the predecessor and a pre-compact-header image audit 128
transfers and observe the original format in both directions.

The 256-transfer native comparison gives wire ratios of 0.921 plain
and 0.919 FEC for loopback echo64, and about 0.990 for both rate10 bulk
profiles. The first loopback FEC bulk throughput loss crosses parity
in the 16-pair repeat. Go scaling has 32 winning throughput intervals.
The two default QUIC rate10 throughput rows remain at 0.816 plain
and 0.747 FEC. [Compact ACK evidence](../evidence/kcp_leadership/2026-12-20/compact-ack/README.md)

## Timeout flight recovery checkpoint (2026-12-20)

One timeout cut establishes the slow-start threshold for the transmitted
flight. Additional timeouts and fast retries inside it preserve that
cut. A matching low-delay ACK of new data can continue slow start while
the smoothed RTT still reflects the queue before the timeout.

With a 120 ms reverse-path outage at 10 Mbit/s, 16 alternating pairs of
2 MiB transfers show throughput ratios of 1.064 plain and 1.037 FEC,
with both intervals above parity. Regular loss1 and reorder5 repeats
cross parity. Default QUIC rate10 remains at 0.824 plain and 0.737
FEC. [Timeout recovery evidence](../evidence/kcp_leadership/2026-12-20/timeout-flight-recovery/README.md)

## ACK send queue retirement checkpoint (2026-12-20)

Duplicate ACKs and window advertisements without cumulative progress skip
the send-buffer copy. An adjacent selective ACK shares the cumulative
retirement and the wraparound test checks the exact remaining order, UNA
and the RTT sample. In eight ReleaseFast pairs with 255 segments outstanding,
the duplicate-ACK fixture used 14.1% of baseline user instructions. Four
N256 real-UDP instruction intervals crossed parity.

Bulk, shared/isolated scaling and targeted 16-pair repeats retain the
initial tail and CPU costs in the evidence. The default QUIC matrix
verified 312 transfers. Ten bulk rows win and the two 10 Mbit/s rows
remain at 0.809 plain and 0.732 FEC. The relay trace exposes unused
serialization time during startup and, in some 2 MiB runs, after a
retransmission. The fractional-RTT experiment was withdrawn after the
2 MiB rate10 FEC throughput loss.
[ACK retirement evidence](../evidence/kcp_leadership/2026-12-20/ack-retirement/README.md)

## Periodic flush ACK cursor checkpoint (2026-12-20)

Periodic flushes now retain the cumulative receive cursor from each queued
ACK's arrival. With three in-order PUSHes acknowledged in an ACK-only
datagram, the sender sees cumulative cursors `1, 2, 3`, preserving per-ACK
RTT samples and progress used by congestion control and FEC. The regression
exercises both the ACK-only path and a periodic flush that runs one
millisecond before the ACK deadline.

The four-seed ReleaseFast startup screen found repeated loss recovery at
10/64 and 10/128 on the 10 Mbit/s link. The eight-pair Debug follow-up with
faster low-window probing gained FEC throughput on that link
(`1.037 [1.001, 1.073]`) and lost plain throughput
(`0.951 [0.940, 0.991]`). The probe experiment is archived with the
[periodic ACK evidence](../evidence/kcp_leadership/2026-12-20/periodic-ack-cursor/README.md).

## Clean zero-gap partial-group FEC parity checkpoint (2026-12-20)

Clean-qualified zero-gap partial FEC groups now emit zero parity, while
single-gap clean partial groups retain one retention-releasing parity and
multi-gap/unqualified/stale/raw/non-adaptive paths retain configured parity;
receiver systematic delivery and bounded expiry/eviction storage are verified.
Debug417 and ReleaseFast/official-C421 tests, both public echo examples and
unchanged layouts pass; independent checkers verify zero failures: production
448/28, scaling 384/32, QUIC 312/26 and paired old/new FEC echo 80/5. Production
bulk is 11 wins/0 losses/1 crossing (93/96 pair wins), CPU/RSS 28/28, echo p50
16/16, p99 14/16 and wire 20/28; FEC bulk wire is 1.200-1.229 loopback, 1.269
RTT20/cc and 1.278 loss1/cc versus Go 1.428-1.447. Scaling is 30 wins/0 losses/
2 crossing (246/256 pair wins, p50/CPU/RSS 32/32, p99 27/32, wire 16/32, all 16
FEC wire rows lower). QUIC bulk is 10 wins/2 losses (rate10 plain 0.814, FEC
0.731); FEC echo64 wire falls to RTT20 7.664, loss1 8.066, rate10 7.669 and
reorder5 8.233 versus prior 8.319/8.567/8.287/8.990. Paired old/new echo cuts
FEC wire 7.5%/4.1%/7.7% on RTT20/loss1/rate10 with 8/8 wins each and unchanged
retransmissions; latency medians and loopback full-group wire cross parity.

Next reduce remaining header/ACK wire overhead, close QUIC rate10 plain/FEC and
plain echo wire, reduce production crossing/echo p99 and scaling small-N
crossings/p99, and continue enabled-pacing CPU/tail, broader FEC service/loss,
lifecycle/platform/security and current-platform reference gates in
ACCEPTANCE.md. See
[clean partial-zero evidence](../evidence/kcp_leadership/2026-12-20/clean-partial-zero/README.md).

## Delay-based slow-start exit checkpoint (2026-12-20)

Congestion-controlled slow start now exits into additive avoidance when
smoothed RTT exceeds `minimum_rtt + max(4 ms, minimum_rtt)` with a sampled
nonzero minimum RTT, recording `ssthresh = cwnd`, disabling probing and keeping
the current window; standard 1/2 startup behavior, wire format, profiles and
hot layouts are unchanged. Debug417 and ReleaseFast/official-C421 tests, both
public echo examples and unchanged layouts pass; independent checkers verify
zero failures: paired impaired old/new160 (startup10/128 derived pacing),
QUIC auto312/26 rows and QUIC cap312/26 rows. Paired rate10 improves plain
1.034 [1.028, 1.040] 8/8 (retransmits 15 -> 0, wire 1.132 -> 1.095, lower CPU)
and FEC 1.448 [1.092, 2.099] 8/8 (retransmits 28.5 -> 0, wire 1.346 -> 1.187);
loss1 FEC wins 1.015 [1.004, 1.139] 7/8 while other impaired rows cross
parity. QUIC auto bulk is 9 wins/1 crossing/2 losses: loopback 3.345x/3.950x,
RTT20 1.215x/1.240x, burst3 plain 0.997 crossing/FEC 1.547x, loss1
1.452x/1.764x (7/8), reorder5 3.560x/6.532x, and rate10 improves to
0.985 [0.978, 0.993] plain and 0.922 [0.916, 0.927] FEC but remains loss;
auto CPU is 16/10, p50 7/7, p99 4/10, RSS/wire 26/26 losses versus QUIC. Cap
retains its opt-in high-capacity limits with reorder5 wins 3.855x/3.813x.

Next reduce plain/FEC wire overhead (header and clean partial-group parity),
close default-startup rate10 and enabled-pacing CPU/tail, and continue
broader FEC service/loss, lifecycle/platform/security and current-platform
reference gates in ACCEPTANCE.md. See
[slow-start delay-exit evidence](../evidence/kcp_leadership/2026-12-20/slow-start-delay-exit/README.md).

## Pacing hot-path and rate-cache checkpoint (2026-12-20)

Optional pacing now mirrors the reservation bucket into the actual-send budget
while no queue has diverged them, conservatively merges both budgets after a
drained queue, skips full/backward bucket refill arithmetic, caches raw
window/FEC/RTT/limit/MTU rate inputs, uses native 64-bit derived-rate division
with an exact 128-bit fallback, and precomputes worst-case FEC reservation
requirements; default pacing, wire format, profiles and hot layouts are
unchanged. The shared QUIC workload's OOB collector timeout check is
transport-agnostic so `build-kcp-quic-bench` compiles. Debug416 and
ReleaseFast/official-C420 tests, both public echo examples and unchanged hot
layouts pass; independent checkers verify zero failures: paired old/new
enabled scaling128, enabled scaling512, QUIC auto312/26 rows and QUIC
1.25 MB/s cap312/26 rows. Paired old/new CPU/p99 rows mostly cross under load
37, and retired-instruction ratios are 0.993-0.995 plain and 1.004-1.014 FEC,
while enabled pacing still adds 1.7-2.9% user instructions over disabled. The
512-transfer enabled matrix improves its outcome classes to throughput 1
win/2 losses/29 crossing, p50 4/2/26, p99 1/2/29, CPU 0/6/26 (previously
0/10/22), RSS 0/9/23 and wire 32 crossing; retained costs include six CPU
losses, N256 isolated FEC throughput 0.942 [0.910, 0.999], and enabled CPU/tail
not yet closed. QUIC auto bulk is 8 wins/2 crossings/2 losses (loopback
3.399x/3.207x, RTT20 1.200x/1.231x, burst3 plain 0.934 crossing/FEC 1.517x,
loss1 plain 1.241 crossing/FEC 1.375x, reorder5 3.508x/7.259x, rate10
0.954/0.797 losses); cap retains high-capacity limits and reorder5 wins
3.508x/3.237x.

Next reduce the remaining enabled-pacing per-packet work (rate refresh and
direct admission), revisit ACK piggybacking when pacing admits immediate
output, close QUIC rate10 plain/FEC and burst3 plain, plain echo wire,
broader FEC service/loss matrix and further lifecycle/platform/security and
current-platform reference gates in ACCEPTANCE.md. See
[pacing hot-path evidence](../evidence/kcp_leadership/2026-12-20/pacing-hot/README.md).

## Multi-peer lifecycle and platform matrix checkpoint (2026-12-20)

Real UDP matrix covers FEC off/on and broadcast/per_connection policies:
four-peer concurrent exchange, graceful draining, fresh admission during
draining and full state release; two-peer idle-timeout cleanup with stale
handle rejection; default-FEC service loss test made deterministic by
suppressing feedback pings during the loss window. Debug414,
ReleaseFast/official-C418, public echo and unchanged layouts pass; test-only
checkpoint with no production source/wire/profile/default change. Remaining
gates: QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail,
broader FEC service/loss matrix and further expanded lifecycle/platform/
security qualification.

## Zero clean full-group FEC parity checkpoint (2026-12-20)

Clean full 10-data FEC groups now emit zero parity (receiver compacts on all
systematic shards) and clean partial groups emit one retention-releasing
parity; raw/unqualified/loss/stale paths retain configured full parity.
Debug412, ReleaseFast/official-C416, public echo and unchanged layouts pass;
independent checkers verify QUIC 312/26, production 448/28 and scaling 384/32
with zero failures. Production FEC wire drops to 1.167-1.175 loopback, 1.268
RTT20/cc and 1.277 loss1/cc versus Go 1.428-1.447; bulk is 11 wins/0 losses/1
crossing (93/96 pair wins), CPU/RSS 28/28, echo p50 15/16, p99 14/16, wire
20/28. QUIC FEC wire improves to loopback 1.182, RTT20 1.268, loss1 1.277 and
rate10 1.176; rate10 FEC ratio improves from 0.692 to 0.738 but remains a
loss (plain 0.821). Scaling is 29 wins/0 losses/3 crossing (244/256 pair wins,
p50/CPU/RSS 32/32, p99 31/32, wire 16/32, all 16 FEC wire rows lower).

Next close QUIC rate10 plain/FEC and plain echo wire, reduce production
crossing/echo p50-p99 and scaling small-N crossings/p99, expand FEC service/loss
matrix, reduce enabled-pacing CPU/tail, and continue expanded security/
lifecycle/platform gates in ACCEPTANCE.md.

## Expanded security and platform qualification checkpoint (2026-12-20)

Real authenticated UDP tests verify tampered ACK/close/OOB records (FEC
off/on) preserve peer state and delivery, wrong-source authenticated records
are rejected before delivery, runtime authentication-failure budget 2 rejects
subsequent records, Linux loopback interface binding works by name/index with
FEC off/on and missing interfaces reject, and IPv6 wildcard FEC lifecycle
completes. Debug412, ReleaseFast/official-C416, public echo and unchanged
layouts pass; test-only checkpoint with no production source/wire/profile/
default change. Remaining gates: QUIC rate10 plain/FEC and plain echo wire,
enabled-pacing CPU/tail, broader FEC service/loss matrix and further expanded
security/lifecycle/platform qualification.

## Current official ikcp reference requalification checkpoint (2026-12-20)

The official ikcp comparison harness now compiles with the shared OOB-capable
workload and bounds client teardown wait (250 ms) so seeded final-ACK loss
cannot cause a 30 s timeout; the failed first run (170 trials) is preserved.
Independent checkers verify 480 trials: core 224/14 rows and 16-pair followups
for rtt20 bulk, rtt20_loss1 bulk and loopback echo. Loopback bulk immediate is
a proven gain 1.0539 (7/8), rtt20 echo64 immediate 1.0058 (6/8); core
loopback echo1024 immediate loss did not repeat (followup 1.0001 crossing);
rtt20_loss1 bulk batch followup wins 1.0187 (12/16); rtt20/loss1 bulk
immediate/batch retain crossing intervals with small median deficits
(0.9643-1.0017 core, 0.9792-1.0187 followups); loopback bulk batch and other
echo rows cross parity under high load. No production source/wire/profile/
default changed. Remaining gates: QUIC rate10 plain/FEC and plain echo wire,
enabled-pacing CPU/tail, broader FEC service/loss matrix, expanded security,
lifecycle/platform and current-platform reference qualification.

## Default-FEC service and loss adaptation checkpoint (2026-12-20)

A real authenticated UDP default-FEC 10+3 service test verifies clean
qualification and parity reduction on 512 KiB echo transfers, four consecutive
record drops recovered byte-identically through ARQ with increased
retransmissions and clean eligibility invalidated, and exact 3-parity
restoration for the following 10-shard group. Debug407, ReleaseFast/
official-C411, public echo and unchanged layouts pass; test-only checkpoint
with no production source, wire, profile or default change. Remaining gates:
QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail, broader FEC
service/loss matrix, expanded security, lifecycle/platform and current-platform
reference qualification.

## Receive-batch ACK coalescing checkpoint (2026-12-20)

Reliable UDP receive batches now defer due ACKs until batch dispatch completes
and coalesce them into one authenticated datagram; each ACK retains its
arrival-time cumulative cursor, preserving per-ACK RTT, retirement, fast-ack,
congestion growth and FEC clean-link progress. Debug406, ReleaseFast/
official-C410, public echo and unchanged layouts pass; independent checkers
verify QUIC 312/26, production 448/28 and scaling 384/32 with zero failures.
Production bulk is 12 wins/0 losses/0 crossing (96/96 pair wins), CPU/RSS
28/28, wire 20/28, echo p50 14/16 and p99 13/16; all 12 bulk wire rows are
lower (plain 1.068-1.090 versus Go 1.085-1.102, FEC 1.258-1.413 versus
1.428-1.447) and bulk CPU drops substantially. QUIC bulk is 10 wins/2 losses:
loopback 5.160x/3.925x, RTT20 1.329x/1.293x, burst3 1.346x crossing/1.981x,
loss1 1.265x/1.970x, reorder5 3.367x/6.845x, rate10 0.819/0.692 losses; RTT20
wire improves to 1.074/1.315 versus QUIC 1.057. Scaling is 30 wins/0 losses/2
crossing (246/256 pair wins, p50/CPU/RSS 32/32, p99 30/32, wire 16/32).

Next close QUIC rate10 plain/FEC and plain echo wire/piggyback costs, reduce
small echo p50/p99 and scaling isolated crossings/p99, expand FEC default-path/
service qualification, reduce enabled-pacing CPU/tail, and continue expanded
security, lifecycle/platform and current-platform reference gates in
ACCEPTANCE.md. See
[ACK batching evidence](../evidence/kcp_leadership/2026-12-20/ack-batching/README.md).

## Queue-free accelerated probing checkpoint (2026-12-20)

Queue-free adaptive probing now grows threefold per round trip on measurable
paths (minimum RTT at least 5 ms) while local sub-5 ms paths keep
one-segment-per-ACK probing; configured 1/2 startup, delay reduction, wire
format and FEC defaults are unchanged. Clean receiver-report queries prefetch
at 16 authenticated progress events while adaptation still requires all 32.
Debug402, ReleaseFast/official-C406, public echo and unchanged layouts pass;
independent checkers verify QUIC 312/26, production 448/28 and scaling 384/32
with zero failures. QUIC bulk is 10 wins/2 losses: loopback 4.415x/3.473x,
RTT20 1.279x/1.339x, burst3 1.373x/1.976x, loss1 1.324x/1.998x and reorder5
3.156x/7.061x (plain/FEC), with rate10 0.814/0.688 losses. Production bulk is
12 wins/0 losses/0 crossing (95/96 pair wins), CPU/RSS 28/28, echo p50 15/16,
p99 14/16 and wire 13/28; clean FEC wire is 1.287-1.299 loopback, 1.337
RTT20/cc and 1.333 loss1/cc versus Go 1.428-1.442. Scaling is 32 wins/0
losses/0 crossing (247/256 pair wins, p50/CPU/RSS 32/32, p99 28/32, wire
16/32).

Next close QUIC rate10 plain/FEC and FEC-off wire overhead, reduce small
production/scaling p99 and wire costs, expand FEC default-path/service and
loss adaptation qualification, reduce enabled-pacing CPU/tail, and continue
expanded security, lifecycle/platform and current-platform reference gates in
ACCEPTANCE.md. See
[queue-free probing evidence](../evidence/kcp_leadership/2026-12-20/queue-free-probing/README.md).

## Clean-link adaptive FEC parity checkpoint (2026-12-20)

Clean-qualified adaptive FEC reduces full 10-data groups to one
retention-releasing parity and partial groups to the configured ratio even
with multiple unacknowledged records; a separate bounded clean report survives
pending refresh queries while retransmission, multi-gap, age and idle expiry
restore full parity. Debug400, ReleaseFast/official-C404, public echo and
unchanged layouts pass; independent checkers verify QUIC 312/26, production
448/28 and scaling 384/32 with zero failures. Production bulk is 11 wins/0
losses/1 crossing (94/96 pair wins), CPU/RSS 28/28, echo p50/p99 16/16, wire
13/15; FEC wire drops to 1.260-1.342 versus Go 1.428-1.492 on clean rows.
Scaling is 31 wins/0 losses/1 crossing (248/256 pair wins, p50/CPU/RSS 32/32,
p99 28/32, wire 16/16). QUIC FEC rows are loopback 4.745x, burst3 1.521x,
loss1 1.569x, reorder5 4.748x, RTT20 0.982 crossing and rate10 0.690 loss.

Next close QUIC rate10 plain/FEC and RTT20 gaps, expand FEC default-path/
service and loss adaptation qualification, reduce enabled-pacing CPU/tail and
FEC-off wire, and continue expanded security, lifecycle/platform and
current-platform reference gates in ACCEPTANCE.md. See
[FEC clean adaptation evidence](../evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/README.md).

## Stock-Go adaptive requalification checkpoint (2026-12-20)

Adaptive congestion default is requalified against pinned stock kcp-go at
matched startup 1/2 with zero failures. Production verifies 448 transfers /
28 paired rows: bulk throughput 11 proven wins, 0 losses, one crossing
(93/96 pair wins), CPU/RSS lower 28/28, echo p50 16/16 and p99 medians 14/16,
wire 12/16 split. Scaling verifies 384 trials / 32 paired rows: all 32
throughput rows proven wins (1.324-3.883, 248/256 pair wins), p50/CPU/RSS
32/32, p99 29/32 and wire 16/16. Retained costs remain explicit: rtt20_loss1
plain/no-congestion crossing, 16/28 production wire losses, 2/16 echo p99 and
3/32 scaling p99 median costs.

Next close QUIC rate10/FEC-wire gaps, FEC adaptation/service qualification,
enabled-pacing CPU/tail, FEC-off wire, expanded security, lifecycle/platform
and current-platform reference gates in ACCEPTANCE.md. See
[stock-Go adaptive evidence](../evidence/kcp_leadership/2026-12-20/stock-go-adaptive/README.md).

## Adaptive congestion probing checkpoint (2026-12-20)

Congestion avoidance now probes by delay while smoothed RTT stays near the
path minimum, backs off and holds under queue delay, and keeps legacy loss
recovery; a multi-in-flight RTO cushion avoids spurious queueing timeouts and
adaptive state sits after the owned packet buffer with unchanged hot layouts.
Optional FEC derived pacing now accounts for parity wire bytes. Debug398,
ReleaseFast/official-C402, public echo and unchanged layouts pass; the
independent matched-startup QUIC checker verifies 312 transfers / 26 rows with
zero failures. Impaired bulk ratios improve substantially over prior
matched-startup evidence: RTT20 0.915/0.905, burst3 0.851/1.522, loss1
0.988/1.483, rate10 0.760/0.622 and reorder5 2.269/5.021; loopback remains 8/8
wins and echo tails improve or cross without proven loss. Retained gaps are
rate10, small RTT20 bulk loss, crossing burst3/loss1 plain rows and FEC rate10
wire overhead.

Next close the retained rate10 bottleneck and FEC adaptation/service gaps,
requalify stock-Go production/scaling with the adaptive default, reduce
enabled-pacing CPU/tail and FEC-off wire overhead, and continue expanded
security, lifecycle/platform and current-platform reference qualification in
ACCEPTANCE.md. See
[adaptive congestion evidence](../evidence/kcp_leadership/2026-12-20/adaptive-congestion/README.md).

## Unreliable datagram comparative qualification checkpoint (2026-12-19)

A real authenticated UDP OOB burst workload, pinned Go adapter OOB mode and
independent checker now qualify native and stock kcp-go unreliable datagrams
across six link conditions and 64/1024/1240-byte payloads. All 288 bursts and
18 paired rows pass independent raw-log, bitmap, checksum, FEC, queue,
resource, relay and paired-statistics checks; all 48 loopback bursts deliver
completely, native compact capacity is 1247 bytes versus Go 1240, and the
explicit native queue 2048/4 MiB versus default 32/64 KiB is recorded. The
matrix found and fixed active-reader staged-batch eviction during concurrent
stream polling; the new regression fails before and passes after, hot layouts
remain unchanged, and Debug394/ReleaseFast+official-C398 plus public echo pass.
Loopback completion speedups are 2.343 [1.525,3.666] p64, 1.536 [1.241,2.560]
p1024 and 1.975 [0.929,2.630] p1240; CPU/RSS favor native while wire overhead,
API send cost, rate10 queue loss and reorder/tail rows remain explicit. No wire,
profile or default policy changed.

Next close the expanded production lifecycle/platform matrix, FEC
default-path/adaptation service qualification, expanded security gates,
matched-startup QUIC impaired-link/wire gaps, enabled-pacing CPU/tail costs,
bottleneck adaptation, FEC-off wire overhead and current-platform reference
performance qualification in ACCEPTANCE.md. See
[OOB comparison evidence](../evidence/kcp_leadership/2026-12-19/oob-comparison/README.md).

## Production reconnect and draining checkpoint (2026-12-19)

Real authenticated UDP lifecycle coverage now verifies reconnect while a
previous peer drains under max_draining=1, rejection then timer-driven recycling
and reconnect with max_draining=0, and idle-timeout draining releasing peers and
timers before a fresh connection transfers data. Debug393 and
ReleaseFast/official-C397 tests, public authenticated FEC echo and unchanged
audited hot layouts pass. No production source, wire/profile/default change or
performance claim follows.

Next close the expanded production lifecycle/platform matrix, FEC
default-path/adaptation service qualification, expanded security gates,
matched-startup QUIC impaired-link/wire gaps, enabled-pacing CPU/tail costs,
bottleneck adaptation, FEC-off wire overhead, full unreliable-datagram
comparative qualification and current-platform reference performance
qualification in ACCEPTANCE.md. See
[reconnect evidence](../evidence/kcp_leadership/2026-12-19/reconnect-draining/README.md).

## Cross-suite security vectors checkpoint (2026-12-19)

Independent Go handshake vectors now cover all three AEAD suites plus
stream/datagram/FEC/MTU/ACK parameter combinations and an asymmetric selected
server parameter set, matching every handshake byte and master while preserving
the original fixture bytes. Real authenticated UDP tests verify every suite
with FEC off/on, stream/OOB delivery, tampered-record rejection through the
authentication-failure counter and continued delivery. Debug390 and
ReleaseFast/official-C394 tests, public authenticated FEC echo and unchanged
audited hot layouts pass. No production source, wire/profile/default change or
performance claim follows.

Next close expanded production security gates and the remaining production
lifecycle/platform matrix, FEC default-path/adaptation service, matched-startup
QUIC impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck
adaptation, FEC-off wire overhead and current-platform reference performance
qualification in ACCEPTANCE.md. See
[security vector evidence](../evidence/kcp_leadership/2026-12-19/security-vectors/README.md).

## Compact authenticated datagram capacity checkpoint (2026-12-19)

Unreliable datagram capacity now follows the negotiated compact authenticated
header instead of always subtracting legacy overhead: 1247 payload bytes at
MTU 1280 with compact records (33-byte header/tag), retaining 1236 bytes for
legacy and high-ID/pre-seeded-counter fallback. Real UDP tests verify the exact
1280-byte wire datagram, byte-identical FEC on/off echo, oversized rejection
and compact/legacy capacity behavior. Debug388 and ReleaseFast/official-C392
tests, public authenticated FEC echo and unchanged audited hot layouts pass.
No framing/security/profile/default change or performance claim follows.

Next close the full unreliable-datagram comparative qualification, production
lifecycle/platform matrix, FEC default-path/adaptation service, expanded
security gates, matched-startup QUIC impaired-link/wire gaps, enabled-pacing
CPU/tail costs, bottleneck adaptation, FEC-off wire overhead and current-platform
reference performance qualification in ACCEPTANCE.md. See
[compact datagram evidence](../evidence/kcp_leadership/2026-12-19/compact-datagrams/README.md).

## Runtime configuration pressure checkpoint (2026-12-19)

Expanded pressure gates cover live authenticated UDP MTU/window/timing/RTO/ACK
changes with FEC off/on, preserving partial stream reads, bidirectional
delivery, endpoint counters and configured session state. Receive-window
growth allocation failure preserves queued/buffered data and retries without
leaks; stream-mode switching requires empty receive queues and buffers.
No-rate one-segment backpressure deadline expiry, cancellation, abort,
shutdown and remote close preserve the exact committed MSS prefix, and a
concurrent writer resumes byte-identically. Debug386 and ReleaseFast/
official-C390 tests, public authenticated FEC echo and unchanged audited hot
layouts pass. No production source, wire, profile or default changed and no
performance claim follows.

Next close the remaining production lifecycle/platform matrix, FEC
default-path/adaptation service qualification, expanded security gates,
matched-startup QUIC impaired-link/wire gaps, enabled-pacing CPU/tail costs,
bottleneck adaptation, FEC-off wire overhead and current-platform reference
performance qualification in ACCEPTANCE.md. See
[runtime configuration evidence](../evidence/kcp_leadership/2026-12-19/runtime-configuration/README.md).

## Parser and allocation-failure boundary checkpoint (2026-12-19)

Receive input now promotes contiguous segments before recording their ACK, so
an allocation failure cannot acknowledge data that remains stuck in the
receive buffer. Malformed multi-segment batches are still validated atomically
before any state change, including ACKs that would retire sent data. FEC
encoder `push` reserves coding storage before updating pending group/policy
history, and new decoder groups store their first shard before evicting or
appending cached groups, preserving cached recovery state on allocation
failure. Debug381 and ReleaseFast/official-C385 tests, the public authenticated
FEC echo and all audited hot layouts pass; Peer4992/Owner880/Encoder184/
Context3584/Node64/Registry48 retain every original member offset. No wire,
frame, profile or default policy changes and no performance claim follow.

Next close the remaining production lifecycle/platform, FEC adaptation/service,
security, current-platform and reference performance gates, including the
matched-startup QUIC impaired-link/wire gaps, enabled-pacing CPU/tail costs,
bottleneck adaptation and FEC-off wire overhead in ACCEPTANCE.md. See
[parser boundary evidence](../evidence/kcp_leadership/2026-12-19/parser-boundaries/README.md).

## Matched-startup reference comparison checkpoint (2026-12-19)

The scaling harness now accepts `--native-startup INITIAL_WINDOW
SLOW_START_THRESHOLD`, strips ambient startup environment variables, records
the requested policy and validates actual per-peer receipts with the verified
connection count; production and QUIC harnesses already supported the same.
Tooling tests pass (4 records + 7 scaling policy tests), and independent
checkers plus raw receipt audits verify 1112 transfers / 2224 receipts:
production stock-Go 416, scaling stock-Go 384 and QUIC 312, all at native
startup 1/2 matched to stock Go 1/2. Default startup remains 1/2 and no tuned
policy is promoted.

Matched-startup production native/Go throughput is 7 wins/1 loss/4 crossing
with CPU/RSS 26/26 wins, p50 11/0/3, p99 3/0/11 and wire 10/12/4; bulk
loopback wins 2.084/1.964, RTT20 plain crosses 1.010 and FEC loses 0.977,
burst3 1.040/1.314, loss1 0.969/1.317, rate10 1.175/1.190 and reorder5
1.168/1.955. Matched-startup scaling has throughput 30/0/2, p50 32/32, p99
22/0/10, CPU/RSS 32/32 and wire 16/16; N256 shared plain/FEC throughput is
1.947/1.845 with CPU 1.671/1.612 and RSS 2.709/2.576. Matched-startup QUIC
(1/2, default pacing disabled) wins loopback 2.452/1.822 and reorder5
1.099/2.116 but loses RTT20 0.343/0.330, burst3 0.365/0.501, loss1
0.335/0.529 crossing and rate10 0.678/0.574, with 2/4 and 2/3/1 throughput
counts. Retained costs: production RTT20 FEC 0.977 and 12 wire losses,
scaling 16/16 wire split, QUIC impaired-link/RSS/wire gaps. The strongest-KCP
objective remains active.

Next close the matched-startup QUIC impaired-link and wire gaps, remaining
enabled-pacing CPU/tail costs, bottleneck adaptation, FEC-off wire and every
original security, lifecycle, parser/resource and current-platform requirement
in ACCEPTANCE.md. See
[matched-startup evidence](../evidence/kcp_leadership/2026-12-19/matched-startup/README.md).

## Pacing hot-path overhead checkpoint (2026-12-19)

Optional pacing now admits a full-credit empty queue without a clock read or
bucket refill, peeks the reservation bucket in place for bounded admission,
reads one clock for direct output and charges both budgets at admission, keeps
the post-output clock for queued drain, skips idle pacing timer scheduling and
avoids pacing calls on peer input/tick/next paths without waiting keys, queued
work or active blocks. Debug372, ReleaseFast/official-C376, public
authenticated FEC echo and 59 focused tests pass. Hot layouts remain
identical to the previous pacing checkpoint: Peer4992/Owner880/Encoder184/
Context3584/Node64/Registry48. Default pacing remains disabled.

The core matrices verify 1648 transfers plus 128 paired old-versus-new enabled
transfers with zero failures. Auto pacing QUIC loopback bulk wins
2.596/2.294, RTT20 plain 1.173, FEC loss1/burst3/reorder5 1.599/1.554/2.916
and reorder5 plain 1.490; rate10 remains 0.949/0.568 losses and burst3 plain
0.454. Enabled scaling improves to throughput 1 win/5 losses/26 crossing
(previously 1/8/23), p50 1/9/22, CPU 0/10/22 (previously 0/14/18), RSS 1/9/22
and wire 32 crossing; N256 shared plain/FEC CPU ratios are 0.985/0.983
(previously 0.948/0.970) and throughput 1.013/0.984 (previously 0.946/0.974).
The paired old/new comparison confirms lower CPU on every N256 row and shared
plain throughput 1.023 [1.007,1.076] with 8/8 wins; N1 ratios cross and p99
mostly improves. Retained costs: N256 isolated throughput 0.941/0.963 and
p50 0.966/0.974, N8/FEC isolated p99 0.748, small CPU/RSS rows, QUIC rate10
and burst3-plain gaps, and default scaling 64-connection FEC shared losses
retained for followup. Stock-Go default/auto/cap production matrices verify
416 transfers each: default wins all 12 bulk throughput, CPU/RSS 26/26 and
wire 8/14/4; auto has bulk 11/0/1 (rate10 FEC 1.439 crossing), CPU 24/0/2,
RSS 26/26 and wire 8/13/5; cap has bulk 7/3/2, CPU 16/8/2, RSS 26/26 and wire
7/13/6. Go scaling default/auto/cap verify 384 transfers each: default
throughput/p50/CPU/RSS 32/32, p99 23/0/9 and wire 16/16; auto throughput
31/0/1, p50/CPU/RSS 32/32, p99 26/0/6 and wire 16/16; cap throughput 22/8/2,
p50 24/8/0, p99 13/7/12, CPU 26/1/5, RSS 32/32 and wire 16/16. Default bulk
is 0/1/3 with a previous-versus-new production default comparison crossing
all four profiles; the default 64/1024 FEC followup loss does not persist
against the previous image (1.017 crossing). The retained audit rechecks 15
stages, 4384 transfers and 8768 original peer receipts with zero failures.

Next close the remaining enabled-pacing CPU/tail costs, QUIC rate10/burst3
gaps, FEC-off wire overhead and bottleneck adaptation, and continue every
original security, lifecycle, parser/resource, matched-startup reference and
current-platform requirement in ACCEPTANCE.md. See
[full pacing overhead evidence](../evidence/kcp_leadership/2026-12-19/pacing-overhead/README.md)
and [API](PACING.md).

## Pacing queue precision checkpoint (2026-12-19)

Optional pacing now allocates queue entries and compact plaintext storage lazily
up to `queue_packets` entries and `queue_packets * MTU` bytes, compacts on ring
wrap and releases storage when drained. An empty queue whose reservation and
actual-send budgets both admit a record seals and sends immediately without
copying plaintext or arming a timer; failed sends still retain the accepted
plaintext for retry. The derived rate is cached until window/RTT/ceiling/MTU
inputs move, a smoothed RTT at or below one millisecond or a zero minimum RTT
sample uses the 100us floor, pacing timers skip clock reads when idle, and
queued drain reuses one rate computation and one post-send clock read.
Debug371, ReleaseFast/official-C375, public authenticated FEC echo and 58
focused tests pass. The hot-layout audit is unchanged from the previous pacing
checkpoint: Peer4992/Owner880/Encoder184/Context3584/Node64/Registry48.

The core matrices verify 1648 transfers plus 128 paired old-versus-new enabled
transfers and 32 default followup transfers with zero failures. Auto pacing
QUIC loopback throughput now wins 2.437/2.721 versus QUIC, RTT20 plain 1.069,
FEC loss1/burst3/reorder5 1.698/1.637/4.933 and reorder5 plain 1.392; rate10
still loses 0.915/0.483, burst3 plain 0.435 and loss1 plain crosses. Enabled
scaling now has throughput 1 win/8 losses/23 crossing (previously 0/29/3), p50
0/12/20, p99 1/3/28, CPU 0/14/18 and wire 1/0/31; N256 shared plain1024 RSS is
21180 versus 21038 KiB (previously 63870 versus 21086). The paired old/new
enabled comparison confirms N1/p1024 speedups 1.37-2.21 (some crossing), N256
speedups 1.04-1.145, lower CPU on every row and shared N256 RSS reduced about
3.0x plain / 2.3x FEC. Retained costs: N256/p1024 enabled throughput 0.946/
0.974, CPU 0.948/0.970 and p50 losses; QUIC rate10/burst3-plain remain;
default scaling has small RSS costs and a load-affected N256 loss that crosses
in a 16-pair followup (0.970 [0.896,1.294]). No default promotion follows.

Stock-Go production auto 416 transfers has bulk throughput 11 wins/0 losses/1
crossing (rate10 FEC 0.839 crossing), CPU 22/0/4, RSS 26/0/0, p50 9/0/5, p99
6/0/8 and wire 8/14/4; cap has bulk throughput 6/3/3, CPU 16/9/1, RSS 26/0/0,
p50 5/3/6, p99 2/2/10 and wire 8/13/5. Go scaling auto wins 32/32
throughput/p50/CPU/RSS, p99 25/0/7 and wire 16/16; cap wins 22/8/2
throughput, p50 24/7/1, p99 17/8/7, CPU 26/0/6, RSS 32/32 and wire 16/16.
Default bulk completes 64 transfers with all four throughput intervals
crossing, CPU 1/0/3, RSS crossing and wire 1/3. Go production default 416
transfers has bulk throughput 11/0/1 (rate10 plain 1.159 crossing), CPU and
RSS 26/26, p50 11/0/3, p99 6/0/8 and wire 9/14/3; Go scaling default 384
transfers has throughput 28/0/4, p50 31/0/1, p99 26/0/6, CPU and RSS 32/32 and
wire 16/16. The retained audit rechecks 13 stages, 4272 transfers and 8544
original peer receipts with zero failures.

Next close the remaining enabled-pacing CPU/tail costs, QUIC rate10/burst3
gaps, FEC-off wire overhead and bottleneck adaptation, and continue every
original security, lifecycle, parser/resource, matched-startup reference and
current-platform requirement in ACCEPTANCE.md. See
[full pacing queue evidence](../evidence/kcp_leadership/2026-12-19/pacing-queue/README.md)
and [API](PACING.md).

## Reliable pacing checkpoint (2026-12-19)

Optional per-connection pacing for reliable PUSH and FEC records is implemented
without changing the default path. Standard ACKs, window control, handshake and
unreliable datagrams stay outside the data budget; FEC-protected ACK records
share it while retaining ARQ delivery proof. The final precision images add
control-only bypass, admitted-rate preservation across derived-rate decreases,
nanosecond indexed output deadlines and a bounded per-peer plaintext queue.
Debug367, ReleaseFast/official-C371, public authenticated FEC echo, 54 focused
tests, Python receipt suites and exact image rebuilds pass. The layout audit
checks all 73 original Peer/Encoder/Owner members: Peer 4960 to 4992, Owner
864 to 880, Encoder 176 to 184; Context/Node/Registry remain unchanged.

The final matrices verify 4112 successful transfers with zero failures:
QUIC auto/cap 312 each, default/enabled scaling 512 each, default bulk 64,
stock-Go production default/auto/cap 416 each and stock-Go scaling default/
auto/cap 384 each. The full retained audit rechecks 19 stages, 6958 transfers
and 13916 raw peer receipts; both earlier proof QUIC timeouts remain rejected.
Auto pacing wins QUIC loopback 1.793/1.324, RTT20 plain 1.083 and FEC
loss1/burst3/reorder5 1.606/1.619/6.901, while rate10 loses 0.943/0.727,
loss1 plain 0.871 and burst3 plain 0.433. The 1.25 MB/s ceiling hurts
high-capacity links. Default scaling has one small throughput loss (0.995),
27 small RSS losses and otherwise crossing intervals; enabled scaling has 29
throughput losses, 32 CPU/RSS losses and queue RSS 63870 vs 21086 KiB at N256
shared plain1024. Stock-Go production wins 11/12/6 bulk rows for default/auto/
cap; Go scaling default wins 32/32 throughput/p50/CPU/RSS, auto 28/2/2 and cap
22/2/8, with FEC-off wire 16 wins/16 losses. No default promotion follows.

Next reduce enabled-pacing queue memory and CPU/tail overhead, close the QUIC
rate10/burst3 and FEC-off wire gaps, add bottleneck adaptation, and continue
every original security, lifecycle, parser/resource, matched-startup reference
and current-platform requirement in ACCEPTANCE.md. See
[full pacing evidence](../evidence/kcp_leadership/2026-12-19/pacing/README.md)
and [API](PACING.md).

## Configurable congestion startup checkpoint (2026-12-19)

Core startup can be configured before the first update; runtime endpoints inherit
the policy on both peer roles. Standard 1/2 values remain the default. Debug351,
ReleaseFast/official-C355, authenticated echo and 2896 audited transfers pass.
10/128 establishes RTT20 throughput ratios 1.216/1.212 versus QUIC, and FEC
loss1/burst3/reorder5 wins 1.816/1.804/7.014. Rate10 remains 0.733/0.561 losses,
FEC-off loss1 crosses and burst3 loses. Both eight-pair stock-Go matrices win
all12 bulk throughput and all26 CPU/RSS rows, with explicit native startup versus
standard Go1/2; this is not a matched-startup comparison. Sixteen-pair followups
cross the selected default p50/p99/CPU and Go p99 losses. Tuned N1/plain64
isolated and N1/FEC64 shared p50 losses remain, as do small RSS costs and both
profiles'14 Go wire losses. QUIC retains26 wire/RSS losses and10 echo CPU losses
per profile. Owner adds16 aligned bytes while other hot types stay fixed.
No tuned default or strongest-KCP claim follows.

Next add and qualify pacing/bottleneck adaptation with matched startup, retaining
all current scaling/service/security/lifecycle/parser/resource/reference gates.
See [full startup evidence](../evidence/kcp_leadership/2026-12-19/congestion-startup/README.md)
and [API](CONGESTION.md).

## One-time capacity promotion checkpoint (2026-12-19)

Confirmed FEC records now skip repeated capacity negotiation, preserve later
caller-selected packing limits and mark transmit capability only after a
successful packing upgrade. Two baseline regressions (342/344) now pass; final
Debug344/ReleaseFast-officialC348, example, unchanged crypto vectors, all73
original offsets and six sizes pass. Only three KCP source/test files change.

All2544 successful transfers and25 raw-audit stages pass, including128 full-size
old/new transfers. Shared FEC CPU improvement remains unproven. Native primary
throughput/p99/CPU losses and the initial shared N8/p64 probe loss cross in224
sixteen-pair followups; native_immediate bulk loss crosses in128 full-profile
followups. Echo128 followups retain burst3/p64 p99 ratio0.99016; other selected
primary timing/CPU losses do not persist. Every rejected/slow sample remains.
Go scaling keeps32 throughput/p50/CPU/RSS wins,28 p99 wins/4 crossing and16
FEC-off wire losses. RTT20 Go plain wins1.00813; FEC loses0.96799/0.97200.
See [complete evidence](../evidence/kcp_leadership/2026-12-19/once-capacity/README.md).

A separate48-transfer1000-request wire diagnostic, validated within its explicit
subset scope, separates20 extra bytes per echo and1101 fixed excess bytes for
both payloads and endpoint shapes. Its full-matrix rejection is preserved and
does not substitute for the complete384-transfer reference gate. Exact fixed
setup/control/drain attribution requires a packet trace. Restored pinned Go
source and native enqueue inspection contradict periodic-only/stale-clock gap
assumptions, so next trace actual FEC packet/window timing and reduce the wire
costs while preserving all original latency, security/lifecycle/resource,
pacing/adaptation, current-platform and official-ikcp/QUIC requirements.
The complete strongest-KCP objective stays active.

## Confirmed compact receive-capacity checkpoint (2026-12-19)

New peers reserve compact capacity while keeping initial legacy packing. Initial
confirmation preserves old u32 epoch metadata; authenticated compact support
permits a capacity reply, and ordinary compact records confirm reverse capacity.
No additional handshake packet/round trip or nonce change is introduced. Recent
compact and genuine pre-compact 93cec peers pass 128 full-size mixed transfers.
Core capacity-only MTU changes allocate nothing and preserve fragments/failures.

Final Debug 342/ReleaseFast-official C 346, public FEC echo, twelve Go vectors,
all prior nine vector bytes, all 73 offsets and six sizes pass. All 2240 final-image
transfers and 19 raw-audit stages pass. Initial/full-size-incompatible and premature
u32-metadata candidates, every failed/slow/interrupted trial and default-prefix/
invalidated builds remain retained. See [final evidence](../evidence/kcp_leadership/2026-12-19/confirmed-arq-mtu/README.md).

Sixteen-pair RTT20 plain throughput wins 1.04362 vs fixed native and1.00715 vs
pinned Go; FEC vs native wins 1.00279 while FEC vs Go loses 0.96617. Go scaling
wins 32/32 throughput/p50/p99/CPU/RSS, retaining 16 FEC-off wire losses. Native
N256/FEC64 shared followups win throughput1.03822/p99 1.25873; retained local
costs are N1/FEC64 CPU 0.97382, N8/FEC1024 p50 0.98164, small RSS and capability
wire bytes. Rate10 echo timing/CPU primary losses cross in followup; stock-Go
reorder5 plain echo p50/p99 win in followup but its wire0.91451 loses. Stock-Go
FEC bulk wins loss1/rate10/reorder5, RTT20 loses 0.96401, and burst3's1.24868
interval crosses 0.80307-1.30898 with slow native samples preserved.

The complete strongest-KCP objective remains active. Next close the retained
RTT20 FEC/burst3-tail and FEC-off wire gaps, reduce local CPU/p50 costs using the
clock/operation profile, and continue every original pacing/adaptation, security,
lifecycle, parser/resource, current-platform and official-ikcp/QUIC requirement.

## RTT-aware exact retry checkpoint (2026-12-19)

Runtime `early_retransmit` now enables exact ordinary retry deadlines and bounded
RTT-aware fast/early gap retries. The raw core default stays false. Matched RTT
samples maintain a saturated u16 minimum in existing padding; sampled RTO growth
extends older budgets, duplicate gaps cannot repeat before RTO, and `check`/
`update` share loss selection. Per-scan immutable inputs and an inlined rare
RTO-growth branch reduce selection overhead. Core/runtime initial options and
stats are described in [RETRANSMISSION.md](RETRANSMISSION.md).

Debug 331, ReleaseFast/official-C 335, public authenticated FEC echo and all 73
original member offsets/six hot sizes pass. Four official tests cover sixteen
policy/sequence scenarios, explicit clock/sequence wrap and unique message IDs.
All 2,688 final-image transfers pass independent checks and raw audits; rejected
v7/v8 matrices and all earlier probes remain preserved. FEC native sixteen-pair
bulk wins burst3 1.2099, loss1 1.2152, rate10 1.0422 and reorder5 1.8737;
RTT20 crosses. Non-FEC throughput crosses five links. Pinned-Go scaling wins
32/32 throughput/p50/CPU/RSS, p99 30/32, and wire remains 16 wins/16 losses.
Go FEC bulk wins loss1 1.1473, rate10 1.1102 and reorder5 2.0911; burst3
1.1105 crosses and RTT20 0.9679 loses. See
[complete exact-retry evidence](../evidence/kcp_leadership/2026-12-18/rtt-loss-branch/README.md).

Retained costs: NoCC loopback bulk throughput 0.9647/0.9801 and small CPU costs,
N8/FEC-off1024 isolated p99 0.9349 and small targeted CPU costs, non-FEC reorder5
wire 0.9747, RTT20 versus Go, burst3 slow throughput samples and 16 FEC-off Go
wire losses. The short N1/FEC1024 loss and other primary native throughput/p99
losses do not persist in followups; a separate 1000-request diagnostic also
crosses throughput/p99 while retaining CPU 0.9926.

The complete strongest-KCP objective stays active. Next reduce retained local
throughput/CPU/p99 and FEC-off wire costs, close RTT20/burst3 reference gaps,
and continue pacing/adaptation plus every original current-platform service,
security, lifecycle, parser/resource and official-ikcp/QUIC requirement.


## On-demand parity coding and receive storage checkpoint (2026-12-18)

The encoder retains only data shards and codes selected parity rows directly
into the output frame; decoder groups allocate on arrival and round byte
capacity more closely. Framing, AEAD, parity contents, timing/retention guards,
failed-output indices and all 73 original offsets remain unchanged (Owner 848,
Peer 4960, Encoder 176, Node 64, Registry 48, Context 3584). Debug 318 and
ReleaseFast/official-C 322 tests, public authenticated FEC echo and mixed
old/new transfers pass. All 2,672 primary/followup transfers pass independent
checks. N256/FEC sixteen-pair RSS gains are p64 shared 1.0635 and isolated
1.0307, p1024 shared 1.0743 and isolated 1.0454; p1024 shared medians are
35,794 to 33,318 KiB and isolated 58,588 to 55,976 KiB. All 16 targeted scaling
throughput intervals cross; p99/p50/CPU each have 1 win and 15 crossing, so
primary p99/p50 losses do not persist. Fixed-native impaired bulk proves
reorder5 throughput 1.0546 and crosses the other four links. Go scaling has
32/32 throughput/p50/RSS, 22/32 p99, CPU 30/0/2 and wire 16 wins/16 losses.
Retained costs: burst3 echo CPU 0.9219, small single-peer RSS and N8 wire costs,
RTT20/p1024 echo RSS 16 KiB (an earlier larger step did not reproduce), burst3
Go bulk throughput 0.8738 and burst3/reorder5 Go wire losses, FEC-off wire
losses and the remaining service/pacing/adaptation/security/lifecycle/resource/
reference gates. See
[on-demand parity evidence](../evidence/kcp_leadership/2026-12-18/fec-on-demand-parity/README.md).

The complete strongest-KCP objective stays active. Next close impaired bulk
throughput/wire and FEC-off wire gaps, refine the retained small CPU/RSS costs,
and continue official ikcp/QUIC production, pacing/adaptation and the full
current-platform requirements in ACCEPTANCE.md.

## Burst-safe deferred full-parity FEC checkpoint (2026-12-18)

Deferred partial-group batching no longer requires `remote_gap < 2`; bursty
multi-gap links can batch groups under the existing ACK/retention-safe
deadlines while adaptive qualification stays disabled there, so deferred
multi-gap groups close with full configured parity and retain burst recovery.
Wire/AEAD/KCP/FEC framing, profiles, `Owner=848`, `Peer=4960`, `Encoder=176`
and all 73 original offsets are unchanged; feedback records and old/new
interoperability are unchanged. 316 Debug and 320 ReleaseFast/official-C tests,
public authenticated FEC echo, both optimized peers, layout and actual mixed
old/new transfers pass. All 2,224 primary and followup transfers pass
independent checks. Echo burst3 sent bytes win `1.406`/`1.521` primary and
`1.226`/`1.295` sixteen-pair followup with all burst3 p99 intervals crossing
parity. Stock-Go burst3 echo wire improves from `0.672` loss to `0.964`
`[0.907-1.010]` crossing (`9.589` vs Go `9.387` bytes/application byte) while
burst3 echo p99 wins `2.815` (`60.8` vs `157.9` ms); burst3 bulk wire is `0.984`
crossing primary/`0.982` tiny loss followup and throughput `0.889` crossing
primary/`0.890` loss followup. Native scaling primary is throughput 1/0/31,
p50 0/1/31, p99 1/2/29, CPU 1/0/31, wire 1/1/30; N8/FEC, N256/FEC and FEC0
followups all cross parity. Go scaling has 29/32 throughput wins, 32/32
p50/CPU/RSS, 22/32 p99 wins and 16/24 wire. Stock-Go service has throughput
3/0/3, p50 6/0/1, p99 4/0/3, CPU/RSS 13/13 and wire 5/2/6; followup impaired
bulk has reorder5 throughput win `1.154`, RTT20/loss1 crossing and burst3
`0.890` loss, while direct fixed-native impaired bulk followup crosses all four
conditions (burst3 `1.0702`). Retained costs: burst3 bulk throughput versus Go,
loss1/reorder5 bulk wire versus Go, FEC-off Go wire 16 losses, RTT20-loss1 p64
p99 medians, small loopback sub-millisecond p99/CPU and RTT20 p1024 RSS
layout-sensitive costs, and N256/FEC1024 RSS above older baselines. See
[burst-safe deferral evidence](../evidence/kcp_leadership/2026-12-18/fec-burst-deferral/README.md).

The whole strongest-KCP objective stays active. Next reduce burst3 bulk
throughput and loss1/reorder5 bulk wire versus Go, FEC-off Go wire losses,
RTT20-loss1 p99 tradeoffs and N256/FEC1024 RSS, and continue pacing/adaptation,
official ikcp/QUIC production comparisons and every current-platform security/
lifecycle/resource/service gate in ACCEPTANCE.md.

## Reorder-aware FEC loss reports and single-gap tolerance checkpoint (2026-12-18)

Receiver feedback now tracks a bounded 256-record receive bitmap that lets
reordered arrivals fill holes, reports the largest contiguous missing run with
a one-record allowance for a run starting inside the recent 8-record guard,
and keeps recent holes across queries while discarding reported older history.
A single-gap report no longer resets partial qualification or deferred
batching; only a multi-gap report resets partial/deferral and triggers
recovery, while adaptive partial parity still sends at least one parity shard
and keeps the at-most-one-unacknowledged guard. Stability qualification also
accepts higher scheduling variance when the RTT margin plus one group age fits
receiver retention. Packet/AEAD/KCP/FEC wire formats, `Owner=848`, `Peer=4960`,
`Encoder=176` and all 73 original offsets are unchanged; feedback records keep
their existing query/report wire shape. 315 Debug and 319
ReleaseFast/official-C tests, public authenticated FEC echo, both optimized
peers, layout and actual mixed old/new transfers pass. All 2,032 primary and
followup transfers pass independent checks; intermediate and rejected attempts
are preserved. Echo sent bytes are 8 wins/0 losses/4 crossing primary and
4/0/2 in sixteen-pair followup; RTT20-loss1 p64 p99 primary loss `0.8436` did
not persist as significant in followup (`0.839` crossing), retaining an
unfavorable median. Stock-Go echo wire now has RTT20 `8.260` vs Go `8.905`
(win `1.078`), loss1 `8.538` vs `8.953` (`1.049` crossing, previously `0.808`
loss), reorder5 `9.058` vs `8.960` (`1.006` crossing, previously `0.5542`
loss) and burst3 `13.907` vs `9.387` (`0.672` loss, improved from `0.6376`),
with burst3 p99 win `2.741`. Native scaling primary is throughput 2/0/30,
p99 3/0/29, wire 0/1/31 (tiny N8/FEC isolated `0.9994`); N8/FEC followup
retains p50 `0.984` and N256/FEC1024 isolated RSS loss did not repeat. Go
scaling keeps 30/32 throughput, 32/32 p50/CPU/RSS, 13/32 p99 wins and 16/24
wire. Stock-Go service has CPU/RSS 13/13 wins, p50 3/0/4, p99 2/0/5,
throughput 1/2/3 and wire 6/3/4; impaired bulk followup has reorder5
throughput win `1.096`, RTT20 `0.962` and burst3 `0.834` losses, loss1 `0.946`
crossing, while direct fixed-native impaired bulk followup crosses all four
conditions (burst3 `0.9278` unfavorable median). Retained costs: burst3
echo/bulk wire and RTT20/burst3 bulk throughput versus Go, RTT20-loss1 p64
p99 medians and elapsed, N8/FEC isolated p64 p50, FEC-off Go wire losses, and
N256/FEC1024 RSS above older baselines. See
[reorder-aware feedback evidence](../evidence/kcp_leadership/2026-12-18/fec-reorder-feedback/README.md).

The whole strongest-KCP objective stays active. Next reduce burst3 echo/bulk
wire and RTT20/burst3 bulk throughput versus Go, FEC-off Go wire losses, the
N8/FEC p50 cost and N256/FEC1024 RSS, refine RTT20-loss1 p99 tradeoffs, and
continue pacing/adaptation, official ikcp/QUIC production comparisons and every
current-platform security/lifecycle/resource/service gate in ACCEPTANCE.md.

## Negotiated compact authenticated header checkpoint (2026-12-18)

New peers negotiate a 17-byte compact authenticated packet header through the
existing authenticated `connect_ack`/`pong` exchange with no extra packets or
round trip; legacy 28-byte headers remain supported and actual mixed old/new
peers pass 64 transfers. The compact header carries a 48-bit connection
ID/counter, 16-bit epochs and a 33-byte authenticated overhead; KCP/FEC framing,
payloads, authentication and all 73 original offsets (Owner 848, Peer 4960,
Encoder 176; Context 3584) are unchanged. 309 Debug and 313 ReleaseFast/official
C tests, public authenticated FEC echo, both optimized peers and independent Go
compact vectors pass. All 2,544 primary/followup transfers pass independent
checks; u48 and pre-fast-path packed attempts are preserved. Native scaling wire
wins 32/32 (p64 FEC0 `1.1225`, FEC1 `1.1100`; p1024 `1.0199`/`1.0177`); Go
scaling wire doubles to 16 wins/16 losses (all FEC-on rows `1.078-1.210`; FEC0
p64 `0.917-0.920` and p1024 `0.9865-0.987` remain losses), throughput 30/32,
p50/CPU/RSS 32/32, p99 25/32. RTT20 echo p64 wire becomes `8.648` vs Go `8.905`
(win `1.0298`); echo sent bytes 8 wins/0 losses/4 crossing primary and 10/0/2 followup, p99 all
crossing; stock-Go CPU/RSS 13/13 wins, p50 4/0/3, p99 4/0/3, throughput 2/1/3,
wire 5/8. Retained costs: FEC-off wire 16 Go losses, burst3/loss1/reorder echo
wire `0.6376`/`0.808`/`0.5542`, RTT20 bulk vs Go followup, shared p64/bulk
CPU/throughput/p50 and loopback echo p50 ~2-3% code-layout costs (confirmed by a
legacy-only control build), and N256/FEC1024 RSS above the older baseline. See
[compact header evidence](../evidence/kcp_leadership/2026-12-18/fec-compact-header/README.md).

The whole strongest-KCP objective stays active. Next reduce remaining FEC-off
wire losses and burst3/loss1/reorder echo wire, recover the small code-layout
CPU/p50 costs, reduce N256/FEC1024 RSS, and continue pacing/adaptation, official
ikcp/QUIC production comparisons and every current-platform security/lifecycle/
resource/service gate in ACCEPTANCE.md.

## Rounded partial FEC parity guard checkpoint (2026-12-18)

Clean adaptive partial groups now use nearest rounding of the configured parity
ratio and require at most one unacknowledged record on both deferred and
qualified paths; multi-record loss retains full configured parity. Wire/FEC
framing, authentication, receiver behavior and all 73 original offsets (Owner
848, Peer 4960, Encoder 176) are unchanged. 305 Debug and 309
ReleaseFast/official-C tests, public authenticated FEC echo and both optimized
peers pass. All 2,288 primary/followup transfers pass independent checks;
unguarded-rounding and safety-deferral attempts are preserved. Echo sent bytes
are 6 wins/0 losses/6 crossing primary and 7/0/1 in followup; RTT20 echo wire
falls from 10.746 to 9.640 bytes/application byte versus Go 8.905 (0.9238,
previously 0.8287), with all primary/followup p99 intervals crossing (unguarded
burst3 p99 losses did not persist). Native scaling has throughput 2/1/29, p99
2/1/29, CPU 0/2/30, RSS 1/0/31, wire 1/0/31; primary losses did not repeat in
followups. Go scaling has 29/32 throughput wins (3 crossing, 0 losses), 32/32
p50/CPU/RSS, 13/32 p99 wins (19 crossing, 0 losses) and wire 8/24; N256/FEC64
shared RSS is 23.5 vs Go 86.4 MiB and N256/FEC1024 shared 35.8 vs 87.5 MiB.
Stock-Go service has CPU 12/0/1, RSS 13/13, p50 6/0/1, p99 3/0/4, throughput
2/1/3; rtt20/burst3 bulk followups remain below Go while direct native
comparisons cross parity. Retained costs: N256/FEC1024 RSS, burst3/reorder echo
wire 0.6315/0.4977 vs Go, RTT20 echo wire 9.64 vs 8.91, some burst3 p99 medians,
small FEC-off p50/RSS costs, reorder5 p64 p99 followup 0.9773 and Go wire 24/32
losses. See
[parity guard evidence](../evidence/kcp_leadership/2026-12-18/fec-parity-guard/README.md).

The whole strongest-KCP objective stays active. Next reduce the remaining
N256/FEC1024 RSS, close the retained Go wire and burst3/reorder echo wire gaps,
refine burst3 p99 medians, and continue pacing/adaptation, official ikcp/QUIC
production comparisons and every current-platform security/lifecycle/resource/
service gate in ACCEPTANCE.md.

## Lazy FEC encoder shard storage checkpoint (2026-12-18)

FEC encoder storage now grows to the largest observed shard instead of
allocating the full configured payload stride per connection; wire/FEC framing,
authentication, receiver behavior and all 73 original offsets (Owner 848, Peer
4960, Encoder 176) are unchanged. 304 Debug and 308 ReleaseFast/official-C
tests, public authenticated FEC echo and both optimized peers pass. All 2,224
primary and followup transfers pass independent checks; rejected receiver
capacity/per-shard attempts are preserved. Native scaling has RSS 11 wins/1
loss/20 crossing (N256/FEC64 shared 30.9 to 23.5 MiB, ratio 1.3086; N256/FEC1024
shared 1.0233), throughput 0/1/31 and wire all crossing; N256 targeted 16-pair
RSS wins all four rows (`1.3091`, `1.1554`, `1.0244`, `1.0140`) with
throughput/p99/CPU/wire crossing. Go scaling has 31/32 throughput wins (1
crossing, 0 losses), 32/32 p50/CPU/RSS, 25/32 p99 and unchanged 8/24 wire rows;
N256/FEC64 shared RSS is 23.6 vs Go 86.3 MiB and N256/FEC1024 shared 35.9 vs
87.0 MiB. Echo primary RSS is 4 wins/0 losses/8 crossing and followups do not
repeat primary p50/p99/CPU/elapsed losses; stock-Go burst3/rtt20 bulk vs Go
remain unfavorable (0.9022/0.9790) while direct native baseline/candidate
comparisons cross parity. Retained costs: N256/FEC1024 RSS still above the older
shared-subscription baseline, isolated N64/FEC1024 FEC-off CPU/throughput/p99
followup costs, Go wire 24/32 losses and RTT20 echo wire 10.76 vs Go 8.91. See
[encoder storage evidence](../evidence/kcp_leadership/2026-12-18/fec-encoder-storage/README.md).

The whole strongest-KCP objective stays active. Next reduce the remaining
N256/FEC1024 RSS and FEC-off layout cost, close the retained Go wire and RTT20
echo wire gaps, refine impaired-link p99 versus wire tradeoffs, and continue
pacing/adaptation, official ikcp/QUIC production comparisons and every
current-platform security/lifecycle/resource/service gate in ACCEPTANCE.md.

## Direct official ikcp comparison checkpoint (2026-12-18)

The current KCP core was requalified directly against pinned official ikcp
(`b1a7a210`) on the identical UDP driver and fixed binary `8f00a9fd` from
source `5ef4010a6`. All 224 core and 256 sixteen-pair followup transfers pass
independent byte/source/log audits; loopback immediate bulk is a proven win at
1.2905 (1.2106-1.3619, 8/8), up from the 2026-12-15 baseline's 1.161, while
loopback batch 1.0090 and all six echo rows cross parity. The core RTT20 batch
loss 0.9783 (0/8) and RTT20-loss1 immediate loss 0.9563 (1/8) did not
reproduce: sixteen-pair followups give RTT20 batch 0.9979/1.0021 crossing,
RTT20-loss1 immediate 1.0140 (12/16) and 1.0005 crossing, and RTT20-loss1 batch
1.0002 crossing plus 1.0189 (12/16) win. All RTT20 bulk trials send identical
wire counts with zero timeout retransmits. The remaining unfavorable row is a
small RTT20 immediate median deficit (0.9891/0.9906/0.9936; followup two
interval 0.9700-0.9985) under 15-18 host load on 12 CPUs, with clean pairs
within ±1% and outliers shared-host scheduling stalls. See
[direct ikcp comparison evidence](../evidence/kcp_leadership/2026-12-18/ikcp-comparison/README.md).

The whole strongest-KCP objective stays active. Next investigate the residual
RTT20 immediate median cost, reduce the remaining Go wire and RTT20 echo wire
gaps, refine impaired-link p99 versus wire tradeoffs, reduce N256/FEC1024 RSS,
and continue pacing/adaptation, official ikcp/QUIC production comparisons and
every current-platform security/lifecycle/resource/service gate in
ACCEPTANCE.md.

## Deferred partial-group FEC parity checkpoint (2026-12-18)

Stable clean runtime partial FEC groups now defer their 5 ms seal to an ACK or
retention-safe batch deadline, while cold/unstable/lossy paths keep prompt
parity; clean deferred partial groups with at most one unacknowledged record use
proportional parity and acknowledged groups emit one retention-releasing parity.
Receiver groups use compact rounded on-demand storage and skip parity bytes when
all actual data was delivered. Wire framing, profiles, authentication and all
73 original offsets (Owner 848, Peer 4960, Encoder 176) are unchanged;
`policy.State` grows 120 to 128 bytes in the existing frame tail.

303 Debug and 307 ReleaseFast/official-C tests, public authenticated FEC echo,
both optimized peers and layout checks pass. All 1,360 primary and 576 followup
transfers pass independent checks; the preserved full-storage v1 attempt retains
its RSS regression. Pinned Go scaling has 28/32 throughput (4 crossing, 0
losses), 32/32 p50, 17/32 p99 (15 crossing, 0 losses), 32/32 CPU and 32/32 RSS
wins, wire 8 wins/24 losses; N256/FEC1024 shared is 1.9580 (1.812-1.983) with
p99 2.014, CPU 1.667, RSS 2.362 and wire win 1.162, isolated 1.6233
(1.582-1.708). Native N256/FEC64 shared proves 1.3093 (wire 1.3152), isolated
1.1745; N256/FEC1024 shared proves 1.5528 (followup 1.5521, wire 1.9541),
isolated 1.2508 (followup 1.2705, wire 1.7526); N64/FEC1024 shared primary p99
loss did not repeat (followup 1.287). RTT20 echo UDP bytes drop from 68,109 to
41,072; stock-Go RTT20 bulk followup crosses 1.0084 with CPU/RSS wins and
burst3 echo p99 wins 3.5958. Retained costs: N256/FEC1024 RSS 0.894/0.944,
burst/loss echo p99 15-25 ms worse (followup burst3 0.5577/0.5126, loss1
0.6368/0.7505; still better than Go 195/50 ms), N64/FEC64 shared followup wire
0.989, tiny N1/N8 FEC-off RSS ~0.2%, RTT20 echo wire 10.761 versus Go 8.905,
Go wire 24/32 losses, and all ordinary native bulk intervals crossing. See
[deferred partial FEC evidence](../evidence/kcp_leadership/2026-12-18/deferred-partial-fec/README.md).

The whole strongest-KCP objective stays active. Next refine the impaired-link
p99 versus wire tradeoff, reduce N256/FEC1024 RSS, close the retained Go wire
and RTT20 echo wire gaps, and continue pacing/adaptation, official ikcp/QUIC
comparisons and every current-platform security/lifecycle/resource/service gate
in ACCEPTANCE.md.

## Shared targeted wait subscription checkpoint (2026-12-17)

Broadcast endpoints configured with `max_connections > 128` now allocate the
shared waiter registry at bind and route peer changes/handoff through targeted
subscriptions; default `max_connections <= 128` endpoints and small
per-connection paths keep the original storage, progress word and broadcast
path, with no packet activation header. Static activation replaces the
intermediate v1 dynamic-header and v2 fast-path attempts, both preserved with
their small-N and burst3 bulk losses.

296 Debug and 300 ReleaseFast/official-C tests, public authenticated FEC echo,
both optimized peers and all 73 original offsets (Owner 848, Peer 4960,
Encoder 176) pass. All 1,360 primary, 384 targeted v3 and 512 sixteen-pair
followup transfers pass independent checks. Pinned Go scaling has 31/32
throughput, 32/32 p50, 26/32 p99, 32/32 CPU and 32/32 RSS wins; shared
N256/FEC1024 is now a proven win at 1.3932 (1.2746-1.5960) with p50 1.5022,
p99 1.5515, CPU 1.2673 and RSS 2.6349, and isolated is 1.3639
(1.3379-1.4212). Native N256/FEC0 shared proves 1.3271 (followup 1.3582),
N256/FEC64 isolated 1.2332 and shared 1.3368, N256/FEC1024 isolated 1.2298 and
shared 1.2161, with N256/FEC wire gains on isolated p64/p1024 and shared p64.
Retained costs remain explicit: Go wire shared N256/FEC1024 5.934 versus 3.512
bytes/application byte (0.5919) and 26/32 wire losses, pure RTT20 service bulk
0.9723 (followup 0.9646), RTT20 echo wire 17.71 versus Go 8.91, loopback echo
p1024 p50 0.9658 (followup 0.9864), N8/shared/FEC followup p50 0.9774,
N64/FEC1024 isolated CPU 0.9790 and throughput followup 0.9528 crossing,
N256/FEC0 shared wire 0.9993 and original native_cc bulk 0.8312 (followup
crossing 0.9797). See
[shared-subscription evidence](../evidence/kcp_leadership/2026-12-17/shared-subscription-static/README.md).

The whole strongest-KCP objective stays active. Next address the retained Go
wire/partial-protection gap, pure RTT20 service bulk, RTT20 echo wire, default
FEC wire efficiency and pacing/adaptation, official ikcp/QUIC comparisons, and
every current-platform security/lifecycle/resource/service gate in
ACCEPTANCE.md.

## FEC report-refresh checkpoint (2026-12-17)

Retransmission now invalidates the prior receiver report while retaining clean
progress, forcing full parity until a fresh zero-gap report resumes adaptive
parity; partial report freshness uses a bounded 1000 ms zero-gap window while
spacing keeps its original 32-progress window. The FEC codec encodes only the
selected leading parity rows. No wire format, field, allocation or hot-state
layout change is added.

294 Debug and 298 ReleaseFast/official-C tests, authenticated echo, both
optimized peers and exact Owner/Peer/Encoder layouts pass. All 1,360 primary,
544 followup, 64 targeted v1, 64 targeted v2 and 32 burst3-repeat transfers
pass independent checks. Pinned Go scaling has 30/32 throughput, 32/32 p50,
25/32 p99, 29/32 CPU and 32/32 RSS wins; isolated N256/FEC1024 throughput is a
proven 1.0947 (1.0821-1.1602) with p50 1.3185 and RSS 1.55. Native
N64/FEC1024 shared proves 1.0497 throughput; N256/FEC followups show favorable
CPU medians on all four rows. Retained gaps remain explicit: shared
N256/FEC1024 Go throughput 0.9039/CPU 0.8202/wire 0.5910, pure RTT20 service
bulk 0.9643 (followup 0.9719), RTT20 echo wire 17.76 versus Go 8.91, burst3
echo p99 followup 0.9833 (repeat crossing 1.0004), N1/FEC-off isolated
throughput 0.8248 (followup crossing) and N64/FEC1024 shared RSS 0.9947. See
[adaptive report-refresh evidence](../evidence/kcp_leadership/2026-12-17/adaptive-report-refresh/README.md).

The whole strongest-KCP objective stays active. Next address default FEC wire
efficiency and shared N256/FEC CPU, pure RTT20 service bulk, pacing/adaptation,
official ikcp/QUIC comparisons and every current-platform security/lifecycle/
resource/service gate in ACCEPTANCE.md.

## Adaptive partial-parity checkpoint (2026-12-17)

Runtime FEC encoders now scale partial-group parity on clean authenticated
directions: 32 cumulative ARQ advances plus a fresh matched zero-gap receiver
report enable `ceil(real_data*parity/data_shards)` parity (minimum one) while
retaining standard real-data announcement and receiver compaction. Raw/control
groups, full groups, configured thresholds/gaps, lossy/reordered paths,
retransmissions, recovery, output failures and policy changes preserve full
configured parity; no wire format, field, allocation or hot-state layout
changes. The policy tail grows by eight bytes in the existing frame allocation.

292 Debug and 296 ReleaseFast/official-C tests, authenticated echo, both
optimized peers and exact Owner/Peer/Encoder layouts pass. All 1,360 primary
and 800 followup transfers pass independent checks. Native N256/FEC64 gains
1.1090 shared and 1.0798 isolated (followup shared 1.1491); N256/FEC wire gains
1.017-1.122 across followup rows; N64/FEC1024 wire gains 1.05-1.08. Go scaling
has 30/32 throughput and p50 wins, 23/32 p99, 30/32 CPU and 32/32 RSS; retained
shared N256/FEC1024 CPU/wire, RTT20 service bulk 0.9566 (followup 0.9704),
RTT20 echo wire 17.8 versus Go 8.9, tiny echo query costs and microsecond N1
costs remain explicit. See
[adaptive partial-parity evidence](../evidence/kcp_leadership/2026-12-17/adaptive-partial-parity/README.md).

The whole strongest-KCP objective stays active. Next address remaining default
FEC wire efficiency and shared N256/FEC CPU, RTT20 service bulk, pacing and
adaptation, and every current-platform security/lifecycle/resource/service/
reference gate in ACCEPTANCE.md rather than reducing the objective to this
internal policy checkpoint.

## Confirmed-record checkpoint (2026-12-17)

Confirmed ARQ/FEC/control records now avoid unnecessary confirmation allocation
when OOB is negotiated and their TX epoch has room. Three real UDP regressions
reproduce OutOfMemory in the old runtime; reliable/FEC writes and graceful close
now succeed under continued confirmation allocation failure. Fresh-pong caching,
nonce/packet/byte limits, key-update retries and instance/deadline boundaries
remain. Optional record output lives in key_updates/output.zig; Peer.send keeps
its explicit original non-OOB branch and direct send path.

218 Debug, 222 ReleaseFast/official C and public encrypted FEC echo pass. Both
320-transfer candidates are retained and independently byte checked, 640 total.
The first has default throughput and isolated p99/CPU costs and is not selected.
The final candidate has scoped reliable-capability bulk and OOB64 p50 gains;
all default/scaling throughput intervals cross parity. Two small scaling RSS
costs, a tiny isolated wire cost and OOB1024/FEC p50 cost remain explicit.
[Confirmed-record evidence](../evidence/kcp_leadership/2026-12-17/confirmed-records/README.md)
contains every source/binary/dependency identity, actual capability record,
failure, metric and negative row. Do not claim universal/default performance
adoption or completion of the original strongest-KCP objective.

The whole goal stays active. Continue original default notification costs,
full reference/service/resource qualification, FEC wire efficiency and adaptive
policy/pacing work rather than reducing the objective to these record repairs.

## Confirmed-send checkpoint (2026-12-17)

Confirmed OOB records within current packet/byte budgets now use the direct
protected send path. Two regressions prove unnecessary confirmation allocation
in the prior checkpoint, including a public receive-update allocation failure
followed by an OOB send under continued allocation pressure. Both original tests
fail; final 215 Debug, 219 ReleaseFast/official C and public FEC echo pass.
All 256 fixed matching-driver transfers pass independent checks: 64 OOB versus
ff651c11d, 64 OOB versus original dc53dfc35, 64 bulk and 64 shared scaling.
Original-relative 1024/no-FEC p50 has a small gain, 1.00545 (1.00081–1.01650),
and repair-relative 64/no-FEC lifetime CPU improves. Shared N256/no-FEC p99 also
improves, 1.01669 (1.01103–1.03771). Other OOB latency and all
bulk/scaling throughput intervals cross parity. Two original-relative OOB RSS
costs remain explicit. See [confirmed-send evidence](../evidence/kcp_leadership/2026-12-17/confirmed-send/README.md).

The whole goal remains active. Next examine confirmed ARQ/control sends with
OOB negotiated, retaining fresh-pong caching and the full original security,
lifecycle, default notification, service, FEC/adaptation/pacing and current
official ikcp/QUIC/stock-Go performance/resource gates. Do not substitute this
small measured gain or allocation repair for completion of those gates.

## Key-confirmation checkpoint (2026-12-17)

The next runtime security gap is now reproduced and repaired. Lost encrypted
confirmations stop unidirectional OOB sends; the first repair also reproduces a
simultaneous-update deadlock after both transmit budgets are exhausted. Cached
probe and pong ciphertext, a reserved control record, 100 ms retry/reply bounds
and original-deadline exact-instance waits address those cases. The final Debug
suite passes 213 tests and ReleaseFast/official C passes 217, including all AEAD suites, allocation/output failure,
duplex recovery and both notification policies' timeout/cancel/abort/shutdown/
remote-close boundaries. The evidence and qualification state are in
[key-confirmation/README.md](../evidence/kcp_leadership/2026-12-17/key-confirmation/README.md).

All 192 matching-driver transfers pass independent checks: 64 ordinary bulk,
64 N64/N256 shared scaling and 64 OOB echo. All ordinary/scaling throughput
intervals cross parity. OOB 1024/no-FEC p50 has a measured paired cost of about
0.75%, and three small OOB RSS costs remain explicit. Save the functionality
repair experimentally; do not claim zero default cost or industry leadership.
Next remove avoidable confirmation work from already-confirmed OOB sends and
requalify against these fixed sources. Preserve every current negative row.

Keep the full original objective active. This repair does not settle default
notification costs, automatic scheduling, isolated tails, FEC wire efficiency,
pacing/adaptation or full current official ikcp/QUIC/service/resource gates.

The active user objective is industry-leading functionality and performance,
including production UDP connections, FEC and authenticated encryption. It is
not achieved. Do not reduce the objective to the completed core/benchmark work.
The full gate list is [ACCEPTANCE.md](ACCEPTANCE.md).

## Current checkpoint (2026-12-16)

The user explicitly narrowed subsequent platform work to the current
Linux/aarch64 host. Defer Windows/macOS development and verification; retain
their completed historical evidence. Concentrate all remaining functionality,
throughput, tail latency, CPU/allocation/memory and security work on this host.

Connection application-byte rate limits are implemented and verified: Debug
146 tests, ReleaseFast/official ikcp interop 150 tests, Windows GNU, formal
32-bit bucket compilation and authenticated echo. The instance-owned optional
store preserves exact committed prefixes and interruptible UDP/timer waits.
All 256 fixed native scaling and 64 fixed 4 MiB default transfers pass their
independent checkers; scaling intervals all cross parity and no bulk interval
shows a significant regression. Do not turn these into a strict no-regression
bound or an industry-leading performance claim.

The six-link stock-Go application-rate bulk matrix has 384 verified transfers,
24 paired rows and no failures. Preserve the measured losses and the distinct
pre-enqueue/native versus post-enqueue/Go scheduling. Go's requested 1 MiB/s
actually quantizes +0.07076%, confirmed by its public Bucket.Rate. Additional
limited small-message qualification passes 128 transfers / eight rows, all p50
intervals above parity and lower median p99, with no failures. The functional
checkpoint follows the required commit/pull/reverify/push sequence. Complete evidence and fixed source manifests
are under `write-rate-boundary`, `write-rate-native-scaling`,
`write-rate-native-bulk`, `write-rate-production`, and `write-rate-echo`.

The rate checkpoint is fully committed/pulled/reverified/pushed as `547de2b3d`.
Fixed next-stage baselines are `netz-kcp-rate-qualified-production/scaling`.
Data-only FEC recovery is now integrated while keeping generic full reconstruction
and all parity output. The new packet callback-failure regression fails on the
rate baseline because it reconstructs unused parity; the candidate passes all
152 Debug tests, six pinned codec profiles through 32+16, bounded 4+2 erasures,
no-allocation/error buffer/flag tests and packet retry/compaction. Current-platform
ReleaseFast/interop 156, authenticated echo and production/scaling builds pass.
All 256 fixed native scaling and 64 bulk intervals cross parity; no significant
regression or proven optimization gain is established. The first stock-Go full
matrix (447 successes + one startup EADDRINUSE) remains preserved. The independent
port-reservation fix `48ddbf0fa` is committed/pulled/reverified/pushed; the same
fixed candidate now passes the complete 448-transfer rerun / 28 rows, zero
failures, 24 proven ratios above parity. RTT20 congestion bulk still loses,
1.076 versus 1.116 MiB/s, ratio 0.964. Save evidence with the final functional
commit/pull/reverify/push sequence. The
operations/ draft reuses the continuously held first direction guard and has
uncompiled clock-count, expired-ready-input and unused-guard regressions.
operation path is now integrated as an uncommitted candidate, following fresh
Linux/aarch64 FEC/no-FEC CPU profiles with 6217 samples and zero loss. Clock
reads use 21-26% of user cycles; state deadline admission is a major ancestor.
The ready-input regression reproduces two clock reads on the pushed baseline.
Continuous first-guard ownership passes Debug156/ReleaseFast160 and all original
rate/close/instance/OOB/crypto/FEC checks. Initial fixed native scaling has 256
transfers / 16 rows, nine proven throughput gains and no significant regression;
all four 4 MiB intervals cross parity. Initial construction/destruction remain
out-of-line in the fixed binary. Preserve every initial sample. The inline
candidate passes Debug156/ReleaseFast160 and completes another 320 native
transfers, but regresses N1/64 (ratio 0.9878, CI 0.8207-0.9985) and 4 MiB
FEC/congestion (0.9934, CI 0.9887-0.9984); it is not adopted. A third candidate
passes the already admitted Guard directly, without an extra operation object,
and retains guard release before direction release on every exit. It passes
Debug156/ReleaseFast160 and completes 320 native plus 384 stock-Go scaling
transfers, but 4 MiB FEC/congestion again regresses (0.9919, CI 0.9778-0.9990),
so it is not adopted. All native scaling intervals show no significant
regression and 12 prove gains; the bulk regression still controls promotion.
A fourth candidate passes a pointer view of the same Guard into the loop,
removing the duplicate Guard copy while preserving original wait branches.
Debug156/ReleaseFast160, authenticated echo and both builds pass. Its complete
native 256 scaling / 64 bulk matrices have no significant regression and 10
scaling gains; FEC/congestion bulk proves a 1.0561 gain (CI 1.0294-1.0618).
Complete stock-Go scaling verifies 384 transfers / 32 rows, zero failures,
29 throughput intervals above parity. N256 shared 1024/FEC still loses at
21.790 versus 28.518 MiB/s (ratio 0.7567); isolated throughput crosses parity
and p99 remains 51.957 versus 13.935 ms. Independent checkers pass. Save the
complete evidence and follow commit/pull/reverify/push before completion.
Preserve all prior candidates and raw negative results.
The operation checkpoint is not complete or a general performance win.

A bounded available-stream-prefix draft remains independent and uncompiled.
A native multi-peer output-coalescing draft remains independent and uncompiled;
its caller must still flush before returning and preserve singleton/large/portable
behavior. Neither draft is integrated or a measured gain. Do not weaken the
all-parity/5 ms service or declare the complete industry-leading goal achieved.

Finish protection-policy/wire pacing/scheduling, full lifecycle/security/resource,
native Linux/aarch64 integration and current official ikcp/QUIC comparative gates.
The latest pushed stock-Go scaling still loses N256 shared 1024/FEC (22.273
versus 29.932 MiB/s) and isolated tails (51.176 versus 13.733 ms). The complete
user goal stays active. Every functional checkpoint requires commit, pull/rebase,
relevant re-verification and push before completion.

## Historical checkpoint record

Completed and pushed:

- `895f38dba`: ACK-only output and bounded ACK count/deadline scheduling.
- `3af7a9df4`: matching-policy, identical-driver official ikcp comparison.
  All 224 transfers verify bytes and completion; 14 paired summary rows.
  Only immediate-ACK loopback bulk demonstrates a gain (1.16x, 7/8 wins,
  bootstrap interval above parity). Other intervals cross parity.
- `75a4e2c32`: systematic Reed-Solomon codec. Six combinations match pinned
  `klauspost/reedsolomon v1.14.2` and recover maximum data erasures.
  Debug/ReleaseFast and Windows compilation pass; packet FEC is still pending.
- Validated runtime setters, impossible-ACK rejection and sparse receive
  allocation are implemented in this checkpoint; 37 core/interop tests and
  Windows GNU compilation pass. The sparse-allocation test first
  reproduced OutOfMemory with a 16 KiB allocator and a 65535-segment window.

Evidence and tools:

- `tools/interop/kcp/comparison/`: shared-driver reference adapter and paired
  runner/checker. Baseline in `docs/evidence/kcp_leadership/2026-12-15/core/`.
- Preserved session binaries: `zig-out/bin/netz-kcp-quic-baseline` (original
  scheduled-ACK QUIC comparison) and `zig-out/bin/netz-kcp-ikcp-baseline` (first
  direct implementation comparison). These are local artifacts, not portable
  committed binaries. Recorded hashes and original source revisions identify
  their provenance; rebuild historical sources when necessary.
- A 1 GiB baseline CPU profile under `profile/` has 449 cycles:u samples.
  Application checksum work contributes about 27%; do not attribute this to
  protocol overhead. `perf` works for same-user user-space sampling here.
- Current reference checkout `/tmp/netz-kcp-go-reference` at
  `f7d332cad5a5abc5ded9bc02f89f81803ffff866`; host Go is 1.27.3.
  The production kcp-go public API has stream connections/listeners, FEC,
  AEAD, a shared timer scheduler, batched UDP, rate limits and OOB data.
  A direct kcp-go benchmark has not yet been implemented.

Next required work:

1. Implement the production UDP layer with client/listener/connection lifecycle,
   bounded admission and buffering, deadlines/cancellation, shared timer
   scheduling with idle suspension, source-address preservation and batched I/O.
2. Add authenticated packet protection with standard AES-GCM/ChaCha20-Poly1305,
   prepared vail contexts, fresh handshake-derived directional keys, safe nonce
   counters, replay filtering, key updates and authenticated close handling.
   A stateless cookie can validate return addresses before allocating sessions;
   fresh acceptance entropy must prevent key/nonce reuse on handshake replay.
3. Integrate the FEC codec into bounded shard groups, framing, expiry and
   authenticated receive processing. Validate configurable/adaptive profiles
   and interoperability, not only arithmetic vectors.
4. Add the kcp-go production comparison and complete multi-connection, loss,
   bandwidth contention, FEC, security, CPU/allocation/memory and portability gates.
5. Profile before hot-path changes. Candidates include clock/scheduling work,
   payload allocation, queue operations and FEC SIMD. Preserve fixed baselines
   and measure paired gains; no such optimization is claimed yet.

All functional changes require commit, pull/rebase, relevant re-verification
and push. Keep the goal active while any gate or required feature remains.



Latest verified runtime checkpoint:

- FEC packet groups/cookie-X25519 primitives are committed and pushed as
  f717e6ad1; session 13970 completed with code zero and must not be restarted.
- src/kcp/runtime/ contains actual authenticated UDP connect/accept/data/close,
  CSPRNG key setup, per-peer ARQ/FEC and deadline-aware socket operations.
  Current 72 tests, Debug/ReleaseFast example/build and Windows compilation pass.
  macOS remains open because the current host lacks the framework SDK.
- Twelve two-process Debug smoke cases pass through loopback, RTT 20 ms and
  1% loss, with and without FEC. A close-confirmation failure was reproduced
  and fixed; original and recheck evidence lives under native-runtime/.
- The shared endpoint now synchronizes concurrent connects/accepts/reads/writes,
  retains admissions in a bounded queue and has an optional application-owned
  `run` pump. A receive-lock starvation failure with a blocked reader and two
  writers was reproduced and fixed with state-progress wakeups. Eight FEC
  connections pass on one/four executors; abort/cancel/shutdown regressions pass.
  Endpoints still require all operations joined before destruction. Next add
  batching/wildcard reply-source control and the kcp-go production comparator.
- Also expand lifecycle/admission/idle/reconnect/close-loss/portability tests,
  complete rate control and qualify OOB, and profile/qualify performance against all
  original acceptance gates. The complete industry-leading objective stays active.

Production comparator checkpoint:

- `tools/interop/kcp/production/` builds a clean pinned stock kcp-go adapter,
  preserves its UDP batching, and compares matching immediate ACK/window/MTU
  profiles with FEC and congestion on/off.
- All 56 short real UDP transfers / 28 paired rows pass across loopback,
  RTT 20 ms and 1% loss. These are smoke results only. Eight alternating full
  rounds, native allocation counts and concurrent/resource/contention gates
  remain required; no production industry-leading claim is established.

Authenticated close metadata now validates before changing remote EOF, and
authenticated abort returns ConnectionClosed. Two focused regressions raise
the current Debug gate to 74 tests; the fixed production baseline binaries
remain at 562da769c.

The first full production baseline launch failed because copied binaries lacked
executable mode; no protocol workload ran. All 448 failures are retained under
production-baseline/. Executable modes and input validation/cleanup are fixed;
new measurements must use production-baseline-v2/ and the fixed native source
manifest at 562da769c, rather than overwriting the failed run.

Client handshake lifetimes now honor handshake_timeout_ms as well as the caller
deadline. Cancel/admission-limit/blackhole and all endpoint initialization
allocation-failure regressions pass; current Debug gate is 76 tests.

Native authenticated datagrams now have explicit capability negotiation, MTU
bounds, bounded owned queues, empty-message and short-output behavior, and can
overlap blocked stream reads. Tamper/replay/overflow and allocation failures
are covered. Debug/ReleaseFast pass 83 tests and Windows GNU compilation passes in this
checkpoint; commit/pull/reverification/push records the completed feature. Rate control, batched I/O
and wildcard reply-source control still remain open.

The corrected eight-round production baseline has completed: 448 verified
transfers / 28 paired rows, no failed samples. Evidence under production-baseline-v2
includes all unfavorable results: congestion-enabled loopback bulk is 95.3 vs
115.4 MiB/s, FEC+congestion 57.7 vs 96.3. Profile under production-profile shows
clock reads (22% client / 37% receiver), FEC encoding (19% client) and repeated
runtime/deadline work. Next optimize measured costs while preserving strict
deadlines and requalify against fixed baselines. No industry-leading claim.

Profiled optimization checkpoint:

- Debug/ReleaseFast pass 92 tests; Windows GNU compiles. Endpoint-owned RS
  generators, scalar/NEON parity, single-erasure recovery, selective ACK FEC,
  strict deadline admission, direct/partial stream reads and terminal ACK
  repair are implemented and tested.
- The candidate completes all 448 kcp-go matrix transfers. All gaps remain
  visible; loopback congestion/FEC is still slower than kcp-go.
- Direct fixed native pairs verify 64 transfers: FEC speedup 1.44-1.46,
  uncongested/protected-off speedup 1.016-1.025; every interval exceeds parity.
  Preserve these binaries and artifacts for the next optimization.
- `/tmp/netz-kcp-udp-fast.zig` is an independent Linux syscall draft that passes
  real IPv4/IPv6, source/truncation and empty datagram tests. It is not yet
  integrated. Next reduce per-datagram std.Io task overhead while preserving
  cancellation and progress wakes; add batching and wildcard reply-source
  preservation, rate control and full scaling/resource/platform qualification.

Native UDP fast-path checkpoint:

- Linux own-provider nonblocking send/receive, bounded fair receive yielding,
  strict ready-packet deadlines and cancellation preservation are implemented.
  Authenticated retries re-confirm admission; provisional server restart renews
  keys. Debug/ReleaseFast 97 tests and Windows GNU compile pass.
- 448 original + 384 rate/burst/reorder transfers pass with 52 paired rows;
  all four loopback bulk profiles beat stock kcp-go in 8/8 rounds, ratios 1.41-1.98.
  Delayed/bandwidth gaps remain visible; no industry-leading completion claim.
- 64 direct pairs show fast-path gains 1.64-1.75x, all intervals above parity.
- Scaling tools under tools/interop/kcp/scaling/ are in progress: Debug smoke
  verifies 1/8/64 connections, shared and isolated clients, FEC off/on and pinned
  stock kcp-go. Finish ReleaseFast/full resource/scaling qualification before
  treating these as ranking evidence.
- /tmp/netz-kcp-packetinfo.zig independently verifies wildcard IPv4 replies
  preserve the destination 127.0.0.2. Integrate source preservation next, add
  batching and rate control, then complete all original acceptance gates.

Source-address checkpoint:

- Linux own-provider wildcard endpoints retain destination/interface metadata
  and send handshake, data and timer/FEC output from each peer's local address.
  IPv6 link-local scope is preserved. Cookies bind the local address/port and
  reject replay across addresses sharing one wildcard listener.
- `Connection.localAddress()` and `remoteAddress()` expose copied addresses.
  Real two-local-address IPv4 and IPv6 authenticated echo/close tests pass.
  Debug/ReleaseFast pass 103 tests; Windows GNU compile passes. Native capture
  on other providers/platforms and macOS runtime remain open.
- Full independent scaling evidence has 384 verified trials, 32 paired rows,
  no failures. Shared native N256/1024/FEC is 9.449 vs stock kcp-go 29.869 MiB/s
  (paired ratio 0.316); p99 28.31 vs 13.58 ms and CPU 5.31 vs 1.54 s.
  The baseline stays frozen at fbac3642c. Complete tooling/evidence lives under
  scaling-baseline/. Shared and isolated client rows are explicitly separate.
  The inherited Python-controller RSS contaminates baseline wait4 memory;
  schema 2 additionally collects executable-verified per-process VmHWM. Twelve
  raw smoke trials and an independent inherited-RSS regression pass.
- A verified N256/1024/FEC profile records `pump.tick` at 30.95% client / 27.19%
  server, `owner.pollAfter` at 22.03% / 23.25%, clock at 14.48% / 15.69% and
  memset at 4.15% / 6.81%. Next eliminate per-packet full-peer timer scans with
  bounded indexed scheduling, then measure before changing FEC storage.
  Batching, rate control, delayed/bandwidth/scaling/resource/platform acceptance
  and full industry-leading qualification remain required; keep the goal active.

Indexed timer continuation:

- The endpoint reserves one indexed timer per retained peer, updates only
  affected peers and services due ARQ/FEC/idle/pending/close/drain work.
  Idle peers without timeouts/protocol work occupy no entry. Total retained
  peers are bounded and abort unlinks before freeing. Debug/ReleaseFast pass
  111 tests and Windows GNU compiles. A focused regression first reproduced
  overdue FEC work being postponed; all failed/intermediate logs are retained.
- Initial indexed candidate completes 384 stock-Go transfers and 128 direct
  native pairs. Gains at N64/N256 are 1.138-1.980, all eight intervals above
  parity. N256/1024/FEC remains slower than Go: 15.473 vs 27.346 MiB/s.
  Default 5 ms partial groups retain all configured parity, producing 4.392x
  UDP bytes per verified bidirectional payload versus Go's 1.756x. Do not hide
  this default-profile failure or weaken erasure protection to claim a win.
- Initial 4 MiB comparisons exposed 1.8% no-FEC and 0.7% FEC uncongested
  regressions against an exact source-only baseline. Removing no-progress
  reschedules and full-window duplicate flushes fixes them: final four rows
  win 8/8 with 1.056-1.073 ratios, every interval above parity. Full-window due
  retransmission still emits immediately. Latest fixed binaries are
  netz-kcp-timers-window-production and netz-kcp-timers-window-scaling.
- The final stock-Go matrix has completed 384 verified transfers / 32 paired
  rows, zero failures, 28/32 intervals above parity. N256/1024/FEC is 16.319
  vs Go 27.772 MiB/s, paired 0.586; CPU 3.058 vs 1.596 s and process-specific
  peak RSS 35430 vs 87684 KiB. N256 FEC in both client shapes remains open.
  Final fixed native pairs complete 128 transfers / eight rows, no failures,
  gains 1.139-2.057 and every interval above parity. A final creation guard
  rejects duplicate wire IDs to preserve peer/timer ownership; its separate
  verification does not relabel the frozen measured binary hashes.
  Complete creation-guard binaries are netz-kcp-timers-guard-production and
  netz-kcp-timers-guard-scaling; the packet/timer path is unchanged.
  Earlier/intermediate attempts remain under timers*, with exact manifests.
  A verified 75 MiB/direction N256 profile has 901/896 cycles:u samples and no
  lost samples; clock is 20.64%/19.47%, memset 12.54%/13.05%, tick 5.27%/4.27%.
  Its longer 300-request workload is exploratory, not a timing qualification.
- /tmp/netz-kcp-native-batch.zig independently verifies batch IPv4/IPv6,
  empty/truncated packets, order and wildcard per-message reply source.
  It is not integrated. Next finish indexed-timer qualification and push,
  then implement batched UDP and configurable protection policy, improve the
  measured FEC/clock/task costs, and complete rate/lifecycle/platform gates.
  Preserve the complete industry-leading goal as active.

Connection identity continuation:

- 70212af3b completed commit/pull/reverification/push for indexed timers and
  window scans, with all timing attempts and failed intermediate regressions
  preserved. The complete industry-leading goal remains open.
- Three real UDP regressions reproduce stale handles reading a re-admitted
  peer's address, stale abort deleting that peer, and a server offering a cookie
  for an outgoing reserved ID. Instance identity and authenticated admission
  reservation checks fix these failures. Provisional cleanup now removes only
  its own instance; an additional cancellation-ownership regression passes.
- Debug/ReleaseFast pass 115 tests and Windows GNU compiles; authenticated echo
  and native/scaling builds pass. The final 64 fixed 4 MiB pairs verify bytes:
  both no-FEC intervals exceed parity, FEC intervals cross parity. Final real
  shared/isolated UDP smoke and commit/pull/reverify/push are completing.
  Keep instance checks on every connection path and avoid retaining Peer
  pointers across unlocked poll. Wire formats remain unchanged.
- Initial four-profile 4 MiB pairs show near parity but about 0.4% FEC/congestion
  cost. Preserve that intermediate evidence. The current version reuses the
  timer-node wire ID instead of duplicating it in Peer and places the instance
  allocator after hot Owner fields; functional/window/crypto layout stays stable.
  Final fixed binary names are netz-kcp-generation-layout-production and
  netz-kcp-generation-layout-scaling; preserve all intermediate records.
- Next integrate the verified UDP batch prototype and protection-policy
  configuration, reduce measured clock/FEC work, and complete rate-control,
  resource/lifecycle/security and supported-platform qualification. Do not
  claim industry leadership while the N256 FEC and other full gates remain open.

Native UDP batch continuation:

- Linux own-provider recvmmsg/sendmmsg, per-message wildcard source routing,
  owned ciphertext rings and raw receive stages are integrated under
  src/kcp/runtime/udp/. Storage is bounded at bind; batch size 1-32 is
  configurable. Other providers/platforms retain std.Io behavior.
- Final Debug has 123 runtime/core tests; ReleaseFast plus interop has 127 tests.
  Windows GNU compiles, authenticated echo and native/scaling builds pass.
  Three final tests cover systematic data commit before parity, sizes 1/2/32
  and the portable Threaded provider. Both final binaries are byte-identical
  to the fixed prompt qualification candidates; evidence records the hashes.
- Raw stages preserve expired/cancelled and undispatched datagrams; fair yield
  follows committed state and unlock. Output owns reused ciphertext and consumes
  only actual sent prefixes. Waiting receive drains the available suffix before
  dispatch. Counters describe input/output groups rather than syscall tracing.
- All initial failures and intermediate candidates remain under udp-batch*.
  The single-packet candidate severely regresses N1/1024/FEC (paired 0.749,
  CI 0.665-0.918). Prompt small single-peer writes preserve systematic output
  before parity. The final full native matrix has 256 completed transfers / 16
  rows; N1 intervals cross parity, N64/N256 all eight rows win 8/8, gains
  1.120-1.242 with intervals above parity. N256/1024/FEC is 17.035 to 19.094
  MiB/s, paired 1.131, CI 1.114-1.195, CPU 2.939 to 2.589 seconds.
- Final 64 4 MiB direct transfers / four rows pass: no-FEC congestion off/on
  177.758/182.893 to 238.161/241.311 MiB/s; FEC with congestion off/on
  144.901/147.522 to 188.789/183.839 MiB/s. Paired gains 1.265-1.341,
  all intervals exceed parity. FEC/congestion wins 7/8; its slow pair remains.
- Final stock-Go matrix has 384 completed transfers / 32 rows, no failures,
  29/32 throughput intervals above parity. N256/1024/FEC shared remains slower:
  19.017 versus Go 28.448 MiB/s, paired 0.657, CI 0.639-0.681, CPU 2.602
  versus 1.564 seconds. Isolated endpoint tails also remain worse. Native 5 ms
  partial groups and all parity remain unchanged; Go stock 500 ms policy is
  recorded explicitly. Full source/binary/runner and raw log evidence is under
  udp-batch-prompt-scaling/. Do not claim completion from throughput alone.
- Fixed binaries are netz-kcp-udp-batch-prompt-production/scaling. Complete
  implementation/verification changes require commit, pull/rebase,
  relevant re-verification and push before the checkpoint is complete.
- Next remove redundant encoder virtual-column zeros and receiver eager full
  storage zeros, initializing virtual coding prefixes only during actual
  recovery. A /tmp source draft and poisoned-storage erasure test are prepared
  but uncompiled; no gain is claimed. Preserve FEC service, qualify fixed
  scaling/bulk comparisons, then finish protection policy, rate/pacing,
  lifecycle/security/resource/platform and every original acceptance gate.
  Keep the full industry-leading goal active.

FEC initialization continuation:

- Source and evidence use the pushed UDP batch baseline 60451d062. Encoder
  virtual data columns are never read by encodePrefix, so their eager zeros are
  removed. Physical shards record actual lengths and zero only required coding
  padding. Receiver storage is not eagerly cleared; virtual coding prefixes are
  initialized only for actual reconstruction. Wire formats, all configured
  parity, allocation bounds and the 5 ms partial-group deadline are unchanged.
- Debug has 124 tests; ReleaseFast/interop has 128. Windows GNU, authenticated
  echo and native/scaling builds pass. The deterministic poisoned-allocator test
  covers four real-data sizes and all 56 bounded erasure patterns in 4+2.
  Initial and refined source/binary manifests and all intermediate logs remain.
- Full native 256 transfers / 16 rows verify bytes, no failures, eight proven
  gains and no statistically significant regression. N64/N256 FEC gains
  1.173-1.202; N256/1024/FEC is 18.448 to 21.012 MiB/s, ratio 1.138,
  CI 1.127-1.148, 8/8 wins, CPU 2.688 to 2.337 s. Shared-host unrelated
  compilation affected part of the run and is explicitly recorded.
- Full 64 4 MiB transfers and 32 initial-versus-refined pairs pass. Their
  intervals cross parity; do not claim a bulk or refinement-only gain.
- Full stock-Go verifies 384 transfers / 32 rows, no failures and 28/32
  throughput intervals above parity. N256/1024/FEC shared is 22.279 versus Go
  29.043 MiB/s, ratio 0.763, CI 0.761-0.777; CPU 2.207 versus 1.537 s and
  peak process RSS sums 32666 versus 87446 KiB. Isolated is 29.863 versus
  29.043, ratio 1.024, CI 0.980-1.045; it reaches uncertain parity and its tail
  remains 50.717 versus 13.855 ms. Keep all four unfavorable/crossing rows.
- Verified 75 MiB/direction profiles have 701/697 cycles:u samples and no lost
  samples. Memset is 1.44%/0.87%, clock 23.07%/21.01%; client clock ancestry
  includes read/poll lockBefore and poll validateDeadline. Original captures
  are losslessly committed as .perf.data.gz with checked SHA256; local raw
  captures live under zig-out/kcp-fec-padding-profile/. These are diagnostic
  observations, not instrumented timing qualification.
- Fixed complete binaries are netz-kcp-fec-lazy-padding-production/scaling.
  This verified checkpoint still requires commit/pull/reverify/push before
  completion. Next reduce repeated admission/readiness work without weakening
  deadlines: /tmp/netz-kcp-operation-candidate has an uncompiled guard-ownership
  module draft. A larger targeted-wake change must prove receiver handoff and
  stable wake storage across ID reuse, cancellation and abort. Stock kcp-go's
  decoder uses ReconstructData; data-only recovery is another required candidate.
  Protection-policy configuration/adaptation, pacing/rate control, full original
  service/security/resource/platform and industry-leading acceptance stay open.

Concurrent datagram-reader continuation (in progress):

- Baseline 5fff5f042 is fully committed/pulled/reverified/pushed. A deterministic
  real UDP test proves a waiting one-slot OOB reader loses two of three valid
  encrypted packets while a blocked stream reader owns reception (max batch 3).
- The ordered raw pool retains interested ciphertext, preserves copied source
  metadata and skips blocked OOB while dispatching reliable/control packets.
  Capacity is max(3, receive_batch_limit+1), at most 33; inactive cached messages
  are dropped under incoming pressure to preserve socket-read capacity.
- Debug 133, ReleaseFast/interop 137 and Windows GNU pass. Tests cover one/four
  executors, batch 1/32, FEC off/on, Threaded provider, cancelled readers,
  another peer's handshake/stream during OOB backlog, full-buffer reuse,
  expiry/cancel ownership, extra-slot wildcard sources and ID reuse rejection.
- Initial and layout-only candidates have significant default-path regressions;
  preserve all reader-pool*/reader-layout* results. Reader metadata now occupies
  a header in the existing datagram-slot allocation, leaving Queue/Peer field
  layouts intact. Diagnostic verifies Peer 4960/4960, session 3624/3624, keys 0/0.
- Current fixed binaries are netz-kcp-reader-header-production/scaling. Full native
  256 transfers / 16 rows and four-profile 4 MiB 64 transfers pass; no interval
  proves a significant regression, most cross parity. Complete stock-Go is live
  under reader-header-scaling; join the existing handle, never restart on timeout.
  Finish its independent checker and commit/pull/reverify/push before completion.
- /tmp/netz-kcp-rate-candidate has four passing standalone integer-bucket tests
  and a 32-bit compile gate. Production integration remains undone. Pinned Go
  writeWait runs after ARQ enqueue; native pre-queue admission must record that
  difference and prove deadlines/cancel/closure/partial-prefix/rate bounds.
- /tmp/netz-kcp-data-recovery-candidate verifies data-only recovery across every
  bounded 4+2 erasure while preserving missing parity buffers/flags; four tests
  pass. It is not integrated. The pinned reference decoder uses ReconstructData.
- /tmp/netz-kcp-platform-candidate has a parsed three-runner native KCP workflow
  draft. Existing Windows/macOS CI compiles, but full native KCP runtime gates
  are absent; the unauthenticated Actions API returned 403, no runtime evidence.
  Keep all original protection-policy, pacing/rate, scheduling, security/resource/
  interop/platform and industry-leading acceptance open and the goal active.

Final concurrent-reader checkpoint:

- The valid baseline regression reports accepted=1 dropped=2 max_batch=3. The
  ordered raw pool now preserves interested ciphertext while reliable/control
  frames and another peer's handshake progress. Incoming pressure evicts newest
  inactive cached packets to retain receive capacity. All application bounds,
  deadlines/cancellation and source/instance authentication remain in force.
- Final reader state lives in a prefixed existing queue allocation, preserving
  Queue/Peer field layouts. Diagnostics confirm Peer 4960/4960, session 3624/3624
  and keys 0/0. Initial and layout-only regressions remain preserved; never relabel.
- Debug 133, ReleaseFast/interop 137, Windows GNU, echo and native/scaling builds
  pass. Tests cover 1/4 executors, 1/32 batches, FEC off/on, Threaded provider,
  cancellation, queue/old-instance isolation, full raw-buffer reuse, expiry,
  wildcard extra-slot source metadata and other-peer stream/handshake progress.
- Final native 256 transfers / 16 rows and 4 MiB 64 transfers / four rows pass,
  no statistically significant regression. Most intervals cross parity, so do
  not claim a strict no-regression bound or general performance gain.
- Final stock-Go has 384 transfers / 32 rows, zero failures and 30/32 throughput
  intervals above parity. N256 shared FEC still loses: 64-byte ratio 0.884,
  CI 0.865-0.898; 1024-byte 22.273 versus 29.932 MiB/s, ratio 0.744,
  CI 0.739-0.762, CPU 2.206 versus 1.502 s. Isolated 1024/FEC wins throughput
  1.035, CI 1.024-1.054, but p99 remains 51.176 versus 13.733 ms.
- Fixed final binaries are netz-kcp-reader-header-production/scaling. Complete
  code/evidence requires commit/pull/reverify/push. Source logs and unfavorable
  attempts remain under reader-boundary, reader-pool*, reader-layout*, reader-header*.
- Continue connection rate integration, data-only FEC recovery, protection-policy/
  pacing/scheduling and every original security/resource/interop/platform gate.
  The standalone rate and data-recovery drafts pass four tests each but are not
  production features. Three-platform native CI draft is parsed but not installed;
  the unauthenticated Actions API returns 403. Keep the complete goal active.


FEC policy continuation:

- Baseline is pushed 4db3727fd. Per-connection FEC policy now validates outgoing
  sealing age, incoming retention, parity data threshold and final-two-shard gap.
  It reschedules existing deadlines and validates instance identity under state.
  Standalone parity setters retain pre-activation timestamp history and failed
  parity output resumes its original group/index. Skipped partial groups retain
  normal ARQ retransmission and encrypted duplicate suppression.
- The first fixed candidate passes 172 Debug/176 ReleaseFast+interop tests and
  all 704 transfers, but FEC/no-CC bulk and N1/1024/FEC significantly regress.
  It is not adopted; all exact manifests, raw attempts and checks are retained.
- The refinement stores 16 bytes of policy/history after the maximum output frame
  in the existing allocation. Peer/Encoder/Owner remain 4960/176/848 bytes and all
  73 direct field offsets match baseline. Debug174, ReleaseFast+interop178 and
  the current public authenticated FEC echo pass. Full native 256 scaling and
  64 bulk transfers pass; every throughput interval crosses parity, with no
  proven gain or significant regression. Full stock-Go verifies 384 transfers,
  zero failures and 29/32 throughput intervals above parity. N256/1024/FEC
  shared is 21.261 versus Go 28.294 MiB/s, paired 0.7472 (0.7454-0.7649).
  Isolated is 27.923 versus 28.294, paired 0.9695 (0.9306-1.0031), with p99
  52.459 versus Go 14.150 ms. These remaining gaps keep the complete goal open.
- Evidence is under fec-policy-boundary and fec-policy-frame-* on 2026-12-16.
  All independent checkers pass. The required commit/pull/reverification/push
  sequence defines checkpoint completion. Preserve prior native and Go gaps
  and the full original objective.
- Next expose initial endpoint policy and record policy settings in real
  comparative workloads. Compare full-group protection with stock Go's 500 ms
  gap rule while retaining explicit partial-recovery, loss, service/resource and
  default-policy gates. Do not promote a reduced-redundancy default from favorable
  loopback throughput. Refresh current profiles before optimizing repeated clock
  reads and shared broadcast wake work. Automatic adaptation, pacing, lifecycle/
  security/resource pressure and current official ikcp/QUIC acceptance stay open.


Initial endpoint policy checkpoint:

- Pushed source baseline c26b6de46 is authoritative. `Options.fec_policy` now
  supplies immutable initial outgoing/retention controls before first connected
  or accepted data; per-instance overrides/reuse retain endpoint defaults.
  Input bounds/profile validation precedes UDP/allocation. Pure policy data is
  separated from connection mutation; reflected runtime settings preserve every
  other option and the existing 848/4960/176 Owner/Peer/Encoder layout.
- The current source passes Debug180/ReleaseFast+official C interop184, public
  initial-policy echo, all metadata-buffer/allocation-failure and raw-evidence
  forgery tests. Exact baseline/candidate binaries and source/build/dependency
  provenance are preserved; no unsuccessful/slow attempt is discarded.
- All 1168 main transfers verify: default bulk64/native scaling256, same-binary
  policy256, stock-Go384 and six-condition production208. Default scaling has
  no demonstrated gain/regression; no-FEC/congestion bulk has a small gain.
- Experimental policy is 500/500 ms, minimum10, gap500 on 10+3. N256/1024 shared
  changes 21.548 to 45.193 MiB/s on the same binary (2.1071, 2.0494-2.1304,
  8/8 wins). Seven policy rows improve, N8/64 isolated regresses (0.9323).
  Stock-Go has 28/32 intervals above parity; N256 shared is 43.449 versus Go
  23.961 (1.7901, 1.5634-1.9197). Isolated is 37.407 versus 23.961, with
  p99 47.185 versus 16.772 ms. RTT20 bulk remains slower, ratio0.9698.
- All protection/service differences stay explicit: Go protects pure ACKs with
  FEC and uses group-distance retention without an elapsed age; native pure ACKs
  keep AEAD and the experiment delays/skips partial parity with bounded500ms
  retention. This evidence supports an option, not a uniform default promotion
  or completion of the original objective. Match ACK protection and sparse loss
  repair before any future adaptation/default decision.
- Current fixed-policy profiles on separate CPUs verify 250 MiB each direction,
  exact settings and zero lost samples. Raw captures are losslessly retained with
  SHA256. Clock cost remains 19.93/21.39%; profile time/RSS cannot rank capacity.
- Next reduce scoped admission/clock/broadcast-wake overhead while preserving
  receiver handoff, deadlines, cancellation and instance lifetime. Finish matched
  FEC protection, adaptation/pacing and every original service/security/resource/
  current official ikcp/QUIC gate. The full Linux/aarch64 goal stays active.
  This checkpoint requires the commit/pull/reverification/push sequence.


Shared wait reentry and receive-batch notification checkpoint:

- Baseline is pushed9f9ca7a20. Operation loops reenter original-deadline/instance
  admission after every wake, so their internal poll omits the redundant clock
  check. Public poll/accept/handshake keep their check. Baseline tests reproduce
  expected3/found4 clocks; new read/busy-read/OOB/close paths use3. Expiry, cancel,
  shutdown/reuse, unconsumed replacement bytes and four-byte rate prefixes pass.
- Input advances every packet generation under state, then publishes the complete
  batch after output flush on success/error, before state unlock/yield. Original
  receive-owner handoff and other notifications stay immediate. Real encrypted
  three-packet/mixed batches reproduce4/5 wakes before and2 afterward. OOB OOM
  retains authenticated receive state. All188Debug/192ReleaseFast+official C
  tests, public echo, hot sizes848/4960/176 and73member offsets pass.
- Clock-only source/builds are retained as reentry-clock, without ranking them.
  Final fixed binaries are reentry-progress. All1552main trials verify: native
  default bulk64/scaling256, full-policy native256, default Go384/full Go384 and
  service208. Eight native gains/no significant regressions remain explicit;
  default N256/1024/FEC1.0820(1.0435-1.1293,8/8), full-policy shared1.0412.
- Default Go26/32 intervals beat parity; N256 shared1024/FEC remains21.962 versus
  Go27.505, paired0.7995, isolated p9954.176 versus14.402ms. Full policy31/32
  intervals beat parity; N256 shared47.305 versus28.324, paired1.6610, isolated
  p9947.528 versus14.105ms. Protection, retention, crypto/wire and quality differ.
  Six-condition service9/13wins retains all four uncertain rows and cap context.
- Current full-policy profiles verify250MiB each direction, actual settings and
  zero lost samples; lossless gzip/SHA256 captures are retained. Clock14.39/17.41%
  versus previous19.93/21.39% is diagnostic, not instrumented capacity ranking.
- Next reduce remaining repeated admission and global/per-peer wake costs with
  lifetime-safe cancellation/handoff, then quantify matched ACK protection and
  sparse repair/adaptation without sacrificing quality. Default N256 bandwidth,
  isolated tails, pacing and every original security/lifecycle/resource/current
  official ikcp/QUIC gate stay open. Evidence is under reentry-boundary and its
  referenced matrices. Required commit/pull/reverification/push defines completion.


Admitted polling checkpoint:

- Baseline59817a9bb is fixed. Nonblocking shared/read/OOB/direction inspection can
  transfer its original admission guard into polling. The pump consumes it into
  a local guard, then unlocks for actual wait/I/O; subsequent state entry checks
  deadline and instance. Single-peer/uncontended reads use the original compiled
  loop, while write/close retain independent admission. Read logic is cohesive in
  operations/read.zig. Mutex/deadline/consumption assertions and all188Debug/
  192ReleaseFast+official C tests/public echo pass;73hot-state offsets are intact.
- Five fixed candidates preserve every patch, dependency/source/binary identity,
  raw sample and checker. Caller-pointer/default N1/1024FEC, local-guard/full N1/64,
  direct/full N1/1024 and contention-only/full isolatedN64 regressions are retained
  and not adopted. Their3664trials plus final1552=5216primary trials remain.
- Final admitted-specialized has320default native,256full native,384default Go,
  384full Go and208six-link service trials, zero failures and all checks passing.
  Six native gains/no significant regression; default N256/1024FEC1.0328
  (1.0153-1.0440,7/8wins),21.290to22.045MiB/s. Other uncertain rows stay visible.
- Default Go29/32 wins remains shared22.477versus27.366MiB/s(0.8094), isolated
  p9955.012versus14.547ms. Full Go30/32wins has shared42.707versus26.985
  (1.5830,1.4697-1.7003,8/8), isolated p9946.540versus14.551ms. FEC/ACK scopes,
  partial deadlines, retention and crypto/wire security differences are explicit.
  Six-link9/13wins retains RTT20bulk0.9734 and three uncertain rows.
- Final250MiB/dir profiles verify exact settings/zero lost samples and preserve
  gzip/SHA256captures. Clock shares11.07/8.10% are diagnostic, not timing/RSS rank.
- Next prioritize actual per-connection wake subscriptions and receive-owner
  handoff with stable cancellation/instance lifetime, then matched protection,
  sparse repair/adaptation, default FEC bandwidth and all original pacing/
  security/lifecycle/resource/current official ikcp/QUIC gates. The full goal
  stays active. Evidence is under admitted-poll-boundary and referenced matrices;
  commit/pull/reverification/push remains the functional completion boundary.


Per-instance wake continuation (2026-12-17):

- The admitted checkpoint is fully committed/pulled/reverified/pushed as
  aec4d9d91. Its original 188Debug/192ReleaseFast/official C gates and all1552
  final transfers are independently reverified; source and both fixed binaries
  match the recorded qualification. Do not restart terminal previous runs.
- Per-peer subscriptions are stack-owned under endpoint state; normal/error/
  cancellation cleanup and instance removal detach before destruction. Input
  batches publish affected peers once, and receive handoff selects one oldest
  unnotified waiter in constant time. Public/global polling retains its contract.
- First scoped-wake and second scoped-uncontended each complete1552 primary
  transfers with zero failures and every checker passing. First default shared
  N256/1024/FEC beats Go1.06377, but full-policy isolatedN256p99 regresses1.8%.
  Second restores free/single polling but loses full-policy isolatedN64/64
  throughput0.90623(0.87583-0.95166). Neither is adopted. All patches, binaries,
  raw negative samples, independent checks and paired resource intervals remain
  in instance-wake-boundary and its referenced matrices.
- Third scoped-storage moves32-byte endpoint and8-byte peer indices into
  aligned buffer tails excluded from all packet slices. Logical capacities and
  immutable FEC policy remain protected.196Debug/200ReleaseFast+official C,
  public authenticated FEC echo and both optimized builds pass. Actual DWARF
  Owner/Peer/Encoder848/4960/176 and all73 baseline offsets match. New unaligned/
  prefix/overflow/allocation-failure tests and original cancellation/shutdown/
  reuse, encrypted batch/error/OOB, rates, source and FEC tests pass.
- Fixed third binaries are netz-kcp-scoped-storage-production/scaling. Full
  default/full native, default/full Go and four-profile bulk matrices are in
  progress under instance-wake-storage-*. Finish service, independent raw checks
  and paired CPU/p50/p99/memory/wire analysis before adoption. Preserve all
  unsuccessful/slow attempts; throughput alone cannot establish completion.
- Current first-candidate shared profiles verify250MiB each direction, default
  policy on256 connections and zero loss;4531baseline/3698candidate samples
  show clock9.62/11.11% to4.11/3.08%, diagnostically. The corrected isolated
  profile verifies250MiB per direction and still exposes high tails. Both
  transports request4MiB UDP receive buffers; no buffer mismatch is established.
- Continue toward actual isolated wait/retransmission tracing, matched ACK
  protection, default FEC byte efficiency, adaptation/wire pacing and all
  original lifecycle/security/resource/current official ikcp/QUIC gates. The
  complete Linux/aarch64 objective stays active. Every adopted functional
  checkpoint requires commit, pull/rebase, relevant verification and push.


Interest fast-path continuation:

- Third scoped-storage completes all1552 primary trials, every checker and
 196Debug/200ReleaseFast/echo. Original73offsets and848/4960/176 sizes match.
 Default native has6gains/no throughput regression, both Go matrices32/32wins,
 but full-policy N64/64,N64/1024,N256/64isolated andN1/1024shared regress.
 It is not adopted. Keep all first/second/third binaries and raw losses.
- Fourth scoped-interest keeps buffer-owned indices but uses the low bit of
 the internal futex word for unnotified interest, and advances real progress
 by two. Empty-interest paths skip metadata; subscriber work stays out of the
 inlined ordinary notify. Register/unregister/publication refresh the flag under
 state, including data committed on error.197Debug and public echo pass;
 optimized production/scaling/interop builds are running. Full protocol counters
 and original-generation deadline/instance reentry remain unchanged.
- The full original Linux/aarch64 objective remains open. Finish all fourth
 candidate native/Go/service/resource checks and commit/pull/reverify/push only
 after actual qualification. No candidate is a general industry-leading claim.


Latest fixed checkpoint:

- Fourth scoped-interest passes197Debug/201ReleaseFast+official C, public
 authenticated FEC echo and both builds. Actual original73offsets and
848/4960/176 sizes match. Fixed binaries/source/dependency manifests and live
 tool handles are in instance-wake-boundary/continuation-state.json. Poll actual
 handles/processes before interpreting that record as live; do not restart solely
 because an observation expires.
- Full default/full native, default/full Go and64bulk trials are now running
 under instance-wake-interest-*. After bulk completes, run208six-link service
 trials on4/5/6, then all independent checkers and paired resource intervals.
 Every earlier candidate remains preserved with its negative evidence.
- Commit/pull/reverify/push remains required before declaring this feature
 complete. The full original functionality/performance objective remains active.


Latest run update:

- Fourth scoped-interest64bulk is terminal and independently verified, zero
 failures. All four intervals cross parity; no gain or significant regression
 is proven. Do not restart it. Full208six-link service has already started,
 alongside the four remaining scaling matrices. Exact current tool handles
 and completed-session information are in continuation-state.json.
- Finish actual matrix/quality/resource evidence before adopting or completing
 this functional change. Original full functionality/performance goal is active.


Fifth candidate current checkpoint:

- Fourth scoped-interest completes1552trials/all checkers, but full-policy
 isolatedN1/64andN256/1024throughput regress. It is not adopted. Preserve all
 four previous source/binary identities and every negative/raw sample.
- Fifth scoped-single retains a single-instance endpoint's own peer progress
 word, enabling shared subscriptions after another retained instance. Conversion
 rounds upward and wakes global inspection; removal/reuse cannot restore an old
 observed word. A realfutex test covers the transition and full32-bit mono wrap.
198Debug/202ReleaseFast/officialC, public encrypted FEC echo, both builds and
 original73offsets/848/4960/176sizes pass.
- Fifth64bulk is terminal and independently verified; all four intervals cross
 parity. Full default/full native, default/full Go and208six-link service are
 running under instance-wake-single-*. Actual handles and completed sessions
 are in continuation-state.json; poll them before treating any record as live.
 Finish raw checks and paired CPU/tail/memory/wire intervals before adoption.
- Clean external reference f7d332c/86635137 has been restored, matching pinned
 binary provenance. SECURITY-NEXT.md identifies a missing direct runtime check
 for OOB key-update confirmation loss; primitive tests alone do not prove it.
- Keep the original whole Linux/aarch64 goal active. Commit/pull/reverify/push
 is required for every adopted feature; no candidate yet proves industry-best.


Sixth candidate implementation checkpoint:

- Fifth scoped-single completes1552transfers/all independent checks, but
 full-policy isolatedN64/1024andN256/64throughput regress. It is not adopted.
 Preserve every previous candidate identity and all positive/negative raw rows.
- Sixth scoped-index leaves mono packet and Peer allocations at their original
 sizes. At second-instance admission it transactionally prepares a shared
 plaintext tail containing a bounded hash index; no Peer is moved. Failed
 activation preserves existing pointer, buffer, queued data and instance count.
- Target-value nodes have intrusive bucket/FIFO links, no Peer pointers and no
 per-wait heap allocations. Exact ID/instance matching survives forced bucket
 collisions, notification/removal unlinks before wake, and handoff is O(1).
 Mono-to-shared progress still rounds upward, preventing lost registration wake.
200Debug/shared-allocation-failure tests and public encrypted FEC echo pass;
 optimized production/scaling/interop builds are running. Original member layout
 still requires current binary verification, as do all performance/resource gates.
- The full original Linux/aarch64 goal is active. This candidate is not adopted
 until fixed native/Go/service/resource checks and commit/pull/reverify/push.


Latest indexed candidate verified checkpoint:

- Sixth scoped-index passes200Debug/204ReleaseFast+officialC, both optimized
 builds and public authenticated FEC echo. Actual848/4960/176sizes and all73
 original member offsets match. Clean pinned kcp-go source remains restored.
- Its64bulk transfers are terminal, independently verified and have zero
 failures. All four intervals cross parity; no strict gain/regression bound.
 Default/full native, default/full Go and208six-link service are running
 under instance-wake-index-*. Current real tool handles/completed sessions are
 in continuation-state.json; poll them before declaring any process live.
- The shared hash index is allocated only at the second retained instance.
 Mono packet/output allocations remain original; peer pointers never move.
 Transactional allocator-failure tests preserve old peer/buffer/queued state.
 Hash collisions and reused IDs cannot cross instance targets; wait nodes do
 not point into peer storage. Complete source/dependency/binary/layout
 provenance is preserved. Finish actual resources and every negative row
 before adoption, then commit/pull/reverify/push.
- The original whole functionality/performance goal stays active. Isolated
 tails, defaultFECwire efficiency, pacing/adaptation, full lifecycle/security/
 resource and current officialikcp/QUIC gates still require work.


Current public-policy checkpoint:

- NotificationPolicy exposesbroadcast(default) andper_connection(explicit).
 Defaultbroadcast retains original storage/32-bit progress for multiple peers;
 per_connection uses the bounded shared index, cleanup and receive handoff.
203Debug/two-policy encrypted FEC on1/4executors,207ReleaseFast+officialC,
 public encrypted FEC echo and both policy builds pass.73original offsets
 and848/4960/176sizes match.
- First public-policy default matrix had4small throughput regressions; all raw
 data and binaries remain. Directbroadcast now calls original polling/notify
 templates without scoped target arguments. Fixed binaries are
 netz-kcp-notification-direct-broadcast/targeted-production/scaling.
- Direct default64bulk is terminal, independently verified, zero failures. All
 four paired intervals cross parity near1. Actualbroadcast process records
 are checked separately; wrong/missing/duplicate records fail a forgery check.
 Four complete default scaling matrices and208six-link service are running
 undernotification-direct-*. Exacthandles/terminal states are recorded in
 continuation-state.json; poll them instead of trusting stored liveness.
- Finish default quality/resource checks and same-source optionalstrategy
 tradeoffs beforecommit/pull/reverify/push. Do not promote targeted or claim
 industrybest from subset gains. Full originalgoal remainsactive; automatic
 scheduling, isolatedtails, FECefficiency, pacing/adaptation, lifecycle/security/
 resource and current officialikcp/QUIC remain open.


Experimental save checkpoint:

- Publicnotificationpolicy passes203Debug/207ReleaseFast+officialC,publicecho,
 realencryptedFEC on1/4executors andoriginal73offsets/848/4960/176sizes.
- All1584final same-driver primarytrials independentlypass (256+256native,
384+384Go,64bulk,208service,32policy pairs). Actual fixedpolicy records and
 CPU/tail/RSS/wireintervals are preserved. Olddifferent-driver datasets remain.
- Two nativebroadcast losses remain (N8/1024/FEC andfullN64/64shared), so this
 is an experimental save point, not a defaultperformance adoption. Same-source
 targetedN256/1024shared has1.24188throughput andlowerCPU/p99; isolated remains
 uncertain withhigherp99. Keepall losses andfull originalgoalactive.
- Savecode/evidence onkcp-notification-policy, pullorigin/main, rerun relevant
 verification andpush. Continue default-cost/automatic scheduling andexplicit
 SECURITY-NEXT runtime key-confirmation-loss qualification afterward.


ACK-aware FEC checkpoint (2026-12-17):

- V1 removed all parity after authenticated cumulative ARQ delivery proof.
  Despite 512 successful baseline/V1 transfers, it delayed partial-group
  compaction and increased receiver RSS substantially. It is rejected; all
  fixed sources, failures, negative resource rows and raw receipts are retained
  under docs/evidence/kcp_leadership/2026-12-17/fec-link-control.
- V2 retains one standard parity to announce the actual group size and release
  delivered receiver storage. Unknown/control/unacknowledged groups retain
  configured redundancy. Mid-group tracking activation remains conservative;
  coded output retries keep the selected parity limit despite later ACKs.
- 225 Debug, 229 ReleaseFast/official C, public authenticated FEC echo, both
  optimized peers and all 73 original offsets/848/4960/176 sizes pass. The
  existing encoder tail grows by 24 bytes; no per-group allocation is added.
- All 368 final transfers independently pass: 32 periodic, 128 concurrent,
  64 native bulk and 144 current-default stock Go. All 880 prior/final primary
  transfers and source/binary/dependency identities are preserved. Periodic
  64/1024-byte UDP bytes fall about 44%/49%; CPU/tail intervals cross parity.
  FEC isolated N64/N256 throughput improves about 8%/14% with favorable paired
  intervals; shared and ordinary bulk throughput intervals cross parity. V1
  storage growth is removed, while small measured RSS costs remain recorded.
- Impaired bulk versus clean pinned stock Go still has intervals crossing
  parity. RTT20 small echo retains about 22.3 UDP bytes/application byte versus
  Go 8.9-9.4. Complete service/resource/lifecycle/security/reference gates,
  default notification costs and adaptive FEC/pacing remain open. Keep the
  complete strongest-KCP objective active; this checkpoint is not proof of
  industry leadership or a strict all-resource no-regression result.


Authenticated directional FEC feedback checkpoint (2026-12-17):

- All three rejected spacing/inference candidates retain160 complete transfers,
  exact sources and negative tail/resource rows. Unconditional spacing doubles
  burst p99; reverse-direction inference fails asymmetric loss. Neither is adopted.
- New candidate uses existing AEAD ping/pong bodies to obtain record-gap reports
  from the actual receiver. Matched/fresh query IDs, worst-gap cached replies,
  three fresh-nonce retries/cooldown, legacy full-parity fallback and key budgets
  preserve protection. First parity wave recovers every actual partial data shard;
  ACKs retire successful waiting tails, and failures resume selected coded outputs.
- 257Debug/261ReleaseFast+official C, public authenticated echo, both optimized
  builds and all73original offsets/848/4960/176sizes pass. Frame policy tail is
 112bytes (+72this baseline), with no per-group allocation or new Peer member.
- All1728final transfers independently pass:80critical,192full echo,512native
  scaling,64bulk,208six-link Go,32periodic,128long N1,64long directed,64actual
  old/new compatibility and384complete Go scaling. All1888prior/final primary
  transfers and every negative/source/binary/dependency identity are preserved.
- Stable/loss/cap RTT20 wire drops20-23%; selected CPU intervals improve. Native
  N256/1024/shared/FEC improves throughput17.6%, CPU cost14.4%, wire25.5%.
  Original N1/no-FEC loss does not repeat, but N1/FEC isolated retains1.4%
  throughput cost. Directed tails cross parity in sixteen-pair follow-ups; earlier
  eight-pair loss remains. Small RSS and feedback wire costs are explicit.
- Current pinned Go has30/32 scaling throughput wins, with sharedN256/FEC64
  and1024still losing (1024ratio0.86134). Isolated p9952.366vs14.582ms remains
  high. Pure RTT20 bulk loses0.96397; other impaired intervals and small-message
  wire gaps remain. Live upstream heads match both pinned KCP/Go references.
- Save this verified functional/evidence checkpoint on experimental
  kcp-notification-policy with commit/pull/reverify/push. No main promotion,
  industry-leading completion or strict all-resource no-regression claim follows.
  Keep full current-platform goal active; prioritize shared default-FEC wire,
  isolated tails, pacing and every remaining security/lifecycle/resource/reference
  requirement in ACCEPTANCE.md.


Atomic successful-read publication checkpoint (2026-12-17):

- Fixed baseline is 023b85e. N256/shared/1024 profiles verify 250 MiB per
  direction; AES/clock/scheduling dominate, while parity preparation is only
  1.7–2.3%. These instrumented results are diagnostics, not throughput wins.
- Real UDP baseline read consumes and publishes, then separately locks/releases
  its direction and publishes again (expected one, actual two advances).
  Successful queued/message/partial-stream/EOF reads now release direction in
  the same held state guard and publish once. Errors/cancellation retain their
  ordinary cleanup; empty stream chunks keep ownership and continue.
- 262 Debug, 266 ReleaseFast/official-C, public authenticated FEC echo, both
  optimized peers and all 73 original offsets/848/4960/176 sizes pass. Four
  nearby real UDP tests cover publication count, partial stream, undersized
  non-consuming messages and a second same-direction reader. No field or
  allocation is introduced.
- All 1552 primary transfers independently pass: 32 critical, 512 native,
  384 Go, 192 echo, 208 Go service, 64 bulk and 160 justified followups.
  Complete native has two small throughput wins and 30 crossing intervals;
  both shared N256/FEC rows remain uncertain. All original negative p99/CPU
  rows are preserved; five sixteen-pair followups do not repeat an unfavorable
  interval for those same metrics. New small N8 p50/rate10 elapsed/RSS costs
  remain explicit. This is an experimental internal-work reduction, not a
  strict all-resource improvement.
- Go scaling retains 30/32 proven throughput wins; shared N256/FEC64 loses
  0.96469 and FEC1024 has unfavorable median 0.84856 with crossing interval.
  Isolated p99 remains 52.66291 versus 14.42218 ms. Go service has six primary
  wins, six crossing and pure RTT20 bulk loss 0.96304. Scaling 25/32 and service
  11/13 wire intervals favor Go. All source/binary/dependency/raw/resource
  evidence is under 2026-12-17/fec-coding-cost.
- Save the verified internal change on kcp-notification-policy with the required
  commit/pull/reverification/push sequence. Keep the complete current-platform
  strongest-KCP objective active; prioritize shared FEC wire/CPU cost, isolated
  tails, pacing and every remaining ACCEPTANCE.md requirement.


Policy-aware short-RTT FEC checkpoint (2026-12-17):

- Starting checkpoint is 85a3e9e06dc5. Eight diagnostic peer transfers reject
  mixed ACK/PUSH and identify RTT <= group age as the shared feedback gate.
  The old baseline fails two UDP cases (262/264 pass). V1 is rejected after two
  native losses; preserve 544 checked native and 246 partial Go trials, all
  identities and the verified terminal lifecycle. Count-only policy regression
  then finds two unnecessary queries; all prior sources remain separate.
- Final shared FEC predicate honors actual redundancy, minimum/gap policy and
  selected coded limits. Retain jitter, clean authenticated delivery, actual
  receiver reports, legacy retries, key budgets and bounded recovery deadlines.
  267 Debug/271 ReleaseFast+official-C, public echo, real 20/2ms data+parity
  erasures without ARQ retry and original 73 offsets/848/4960/176 sizes pass.
  No runtime field or allocation is added.
- All 1616 final transfers independently pass. Native shared N256/FEC64/1024
  improves throughput 24.1%/21.7%, CPU cost 18.3%/17.0% and UDP cost 25.6%/27.3%.
  Current pinned Go has 32/32 throughput and p50 wins, including both original
  shared FEC gaps. Keep every original loss, unfavorable median and small RSS
  followup cost. Both live upstream heads match the pinned references.
- The full current-platform objective remains active. Isolated p99 remains
  50.28950 versus Go 13.46580ms; pure RTT20 bulk loses 0.96366. Go CPU31/32 and
  RSS32/32 favor netz, while shared1024 CPU, 25/32 scaling wire and 11/13 service
  wire rows remain unfavorable. Save this experimental checkpoint through
  commit/pull/reverification/push, then prioritize isolated receive scheduling,
  direct future/stale ACK RTT coverage and all original ACCEPTANCE requirements.
  Current source evidence and complete records are under
  2026-12-17/mixed-arq-proof/bounded-queries; SOURCE-AUDIT-NEXT.md requires direct
  evidence before additional repairs and records per-datagram ACK accounting.


Selected ACK receipt and packet-packing checkpoint (2026-12-17):

- Starting checkpoint is 5cb7c8ad001a. All ten direct baseline regressions fail
  (268/278 pass): unmatched/retired/duplicate ACKs alter RTT, cumulative UNA
  obscures the match, and failed preceding output marks an unpacked PUSH/retry
  selected. Preserve both baseline runs and every corrected fixture source.
- Match selected ACKs before UNA retirement; bound UNA by the transmitted
  prefix and filter future fast-ACK signals while preserving the official
  conservative timestamp rule. Plan transmission metadata and commit only
  after successful packing. Nearby modules own ACK and transmission logic.
- 279 Debug, 283 ReleaseFast/official-C, public authenticated FEC echo, both
  optimized peers and all original 73 offsets/848/4960/176 sizes pass. Real UDP/
  AEAD with FEC off/on verifies unknown, genuine, duplicate and impossible ACKs
  plus continued data delivery. Final fixed binaries match preliminary bytes;
  source/workload/dependency identity is independently audited.
- All 1872 final primary/follow-up transfers pass; all 1904 earlier/final
  transfers and every negative row remain under 2026-12-17/ack-rtt-boundary.
  Native primary throughput has one win/four losses/27 crossing intervals.
  Nine native and two echo rows receive sixteen-pair repeats; their original
  unfavorable metrics do not repeat, but all costs/medians stay recorded.
- Bulk follow-up retains FEC-immediate CPU loss and about 2% throughput loss;
  ordinary congestion-controlled bulk additionally loses about 1.5% throughput
  and 0.9% CPU. This is a correctness checkpoint with measured performance
  costs, not a strict all-resource improvement. Profile actual bulk work before
  assigning a mechanism, then qualify the existing public scheduling budget.
- Current Go scaling has 29/32 throughput and 31/32 p50 wins. Shared FEC1024
  throughput is uncertain and CPU loses; isolated p99 is 50.96284 versus
  14.10408 ms. Pure RTT20 bulk loses 0.97624; 25/32 scaling and 11/13 service
  wire intervals remain unfavorable. Both live upstream heads match the pins.
- Functional checkpoint 337fad3329de completed commit/pull/reverify/push. The
  complete original current-platform goal remains active, including isolated tails, core/bulk
  costs, wire, pacing/adaptation, official ikcp/QUIC performance and all remaining
  security/lifecycle/resource/service requirements in ACCEPTANCE.md.


Selected transmission metadata cost checkpoint (2026-12-17):

- Starting checkpoint is ebb01cacb644. Eight fixed 512 MiB profiles verify
  sender instruction increases of 7.16%/5.50% after the ACK repair; receiver
  changes remain small. Actual flush assembly loads whole segment metadata
  before deciding to send. First fields-only candidate retains 288 complete
  trials and eight additional profiles, including its adverse FEC/CC bulk row.
- Final direct eligibility checks precede a compact timestamp/count/RTO/deadline
  plan; the reason is computed only on a selected send. Commit remains after
  successful packing. All original ACK/failed-output/retry/wrap contracts pass
  279 Debug/283 ReleaseFast+official-C tests, public echo, optimized peers and
  original 73 offsets/848/4960/176 sizes. Final eight diagnostic profiles reduce
  sender instructions another 2.28%/1.75% relative to the first candidate.
- All 2128 final primary/follow-up transfers pass; all 2440 intermediate/final/
  diagnostic transfers, original failures and adverse metrics are retained in
  2026-12-17/bulk-receipt-cost. Independent raw audit verifies 4832 peer logs
  and 48 exact compressed perf archives. Sources, binaries and clean dependency
  commits are fixed and workload-matched; no active matrix competes with builds.
- Ordinary-immediate 4/64 MiB throughput improves 1.02669/1.02761 with favorable
  intervals. Selected bulk CPU also improves. Against pre-repair, the original
  significant bulk losses do not repeat; a small 16-pair immediate loss crosses
  parity at 32 pairs, while FEC/CC gains 1.00499. Retain all unfavorable medians.
- Native primary has three throughput and three CPU losses; shared original
  costs do not repeat in sixteen-pair checks, but N64/1024/no-FEC isolated
  throughput/CPU still lose 0.97910/0.97518 with upper bounds close to parity.
  Echo original adverse intervals do not repeat. No strict all-resource claim.
- Go scaling has 30/32 throughput wins, but isolated N256/FEC1024 p99 remains
  56.39032 versus 18.61088 ms; 28/32 scaling and 11/13 service wire rows lose.
  RTT20 and capped RTT20 bulk lose 0.97088/0.96005. Both live heads match pins.
- Functional checkpoint 4781cab51bdc completed commit/pull/reverify/push. Next
  prioritize isolated receive scheduling through the existing public executor
  budget and safe packet/lock/cancellation ownership. Keep the full original
  current-platform objective active, including the retained N64 cost, wire,
  FEC adaptation/pacing, official ikcp/QUIC and all remaining acceptance gates.

Direct single-task receive wait checkpoint (2026-12-17):

- Starting checkpoint is 10929b050967. Instrumented isolated N256/FEC profiles
  reject receive dispatch as the tail cause: select-arm start averaged 1.73 ms
  (max 77.6 ms), return-to-main-wake 0.93 ms (max 84.4 ms), and cancel/join of
  two losing arms 3.39 ms (max 118.4 ms), while dispatch averaged 4.4 us. A
  minimal zio UDP ping-pong reproduced direct p99 4.2-4.6 ms versus one helper
  task plus event wait 20.4-20.9 ms.
- Single-participant endpoints now use one public timed net_receive on the
  receive-owner task, with activity wake delivered as a filtered local empty
  datagram; shared, datagram, source-routed and non-Linux paths keep the
  original select path. Stage owns the optional WaitState pointer so actual
  Owner/Peer/Encoder/Node/Registry sizes and all member offsets remain 848/
  4960/176/64/48 and byte-identical to baseline.
- 281 Debug, 285 ReleaseFast including 4 official C interop tests, public
  authenticated FEC echo, both optimized peers and two nearby wait regressions
  pass. All 1552 primary transfers, 128 intermediate and 320 follow-up
  transfers pass independent checks; raw-audit verifies 2000 trials, 4000 raw
  logs and all fixed binary hashes.
- Isolated N256/FEC1024 p99 drops 51.7 to 14.0 ms (16-pair repeat 52.21 to
  15.00 ms); FEC64 42.5 to 12.2 ms; FEC0 p99 44.8 to 6.46 ms with throughput
  1.088. Isolated N64 FEC throughput wins 1.17-1.37 and RSS improves broadly.
  Retained cost: isolated N256/FEC throughput/CPU/wire lose about 15% and
  1.33x wire because fair scheduling crosses the default 5 ms FEC group age
  and increases partial-group parity (16-pair repeats confirm 0.853).
- Original shared N256/FEC0 loss 0.912 did not repeat in a 16-pair repeat
  (1.037 crossing); all six shared follow-up throughput intervals cross parity.
  Current Go scaling has 29/32 throughput, 30/32 p50, 28/32 p99, 29/32 CPU and
  32/32 RSS wins; isolated N256/FEC1024 p99 is now 16.45 vs Go 17.02 ms, while
  shared CPU 0.921 and FEC wire 1.7-1.75x remain adverse. Pure RTT20 service
  bulk still loses 0.979; echo retains two tiny tail/median losses; bulk rows
  retain small pre-repair/long-bulk losses near parity.
- Save the verified functional change on kcp-notification-policy with the
  required commit/pull/reverification/push sequence. Keep the full current-
  platform strongest-KCP objective active; prioritize default FEC partial-group
  wire/CPU amplification, shared FEC CPU/wire, pure RTT20 service bulk, pacing/
  adaptation, official ikcp/QUIC and all remaining acceptance gates.
