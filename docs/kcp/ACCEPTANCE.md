# KCP functionality and performance acceptance

User objective: make netz KCP industry-leading in functionality and performance.
The confirmed scope includes the protocol core and production UDP transport,
connection management, FEC, and authenticated encryption. The previous
KCP-versus-QUIC benchmark alone does not establish this objective.

The user clarified on 2026-12-21 that "best" means best against other KCP
implementations. Official ikcp and kcp-go are the primary reference gates;
other representative KCP implementations should be assessed when extending
the comparison coverage. QUIC is an optional additional reliable-transport
reference. Beating QUIC is not a completion requirement for this goal.

The 2026-12-21 segment-queue experiment is withdrawn. It passes 435 Debug and
439 ReleaseFast/official-C tests and retains 1,792 verified transport trials,
but its plain bulk gain does not remove native scaling throughput, tail and
RSS costs. Sixteen-pair throughput/tail repeats cross parity while N256 RSS
remains 2.4% higher. Production stays at `6d0db6f682`; restoration passes 430
Debug and 434 ReleaseFast/official-C tests and authenticated FEC echo. The new
current-source official ikcp matrix has 14 crossing intervals, so it does not
establish core leadership.
No original goal requirement is removed or completed.
[Withdrawn queue experiment](../evidence/kcp_leadership/2026-12-21/segment-queue/README.md)

The 2026-12-21 credit-conservation checkpoint fixes elapsed-rate accounting
and reservation credit discarded at queue drain. It passes 430 Debug and
434 ReleaseFast/official-C tests and 1,632 final KCP/reference transfers.
Stock-Go scaling has 31/32 proven throughput wins, and production bulk 11/12;
native scaling's original throughput/CPU costs and crossing sixteen-pair
repeats remain explicit. All 1,360 initial trials are retained. This closes
the two accounting defects and strengthens default FEC service verification;
the original complete functionality/performance goal remains open.
[Credit-conservation evidence](../evidence/kcp_leadership/2026-12-21/rate-accounting/README.md)

This goal remains open until every gate below has current, reproducible evidence.
A successful optimization or a reduced benchmark is progress, not completion.

The 2026-12-21 startup-rate continuation retains synchronized sender/relay
samples and 160 independently audited fixed transfers. Both bounded-rate
prototypes were withdrawn: the first has a 120-second diagnostic timeout,
and the second loses all four duplex throughput rows with additional CPU,
wire bytes and retries. The restored current implementation passes 427 Debug
tests. No original functionality/performance gate is removed or completed by
this diagnostic checkpoint.
[Startup-rate evidence](../evidence/kcp_leadership/2026-12-21/startup-rate/README.md)

The user narrowed the platform scope on 2026-12-16: focus optimization and
acceptance on the current Linux/aarch64 host. Windows/macOS work is deferred;
already completed cross-platform evidence remains historical and is not a
current completion requirement. The full current-platform functionality,
performance, service, security and resource gates remain required.

## Reference implementations

- Official ikcp: pinned `b1a7a2101dcbb96017681a500d6b82bbe5a88766`,
  repository-owned MIT reference under `tools/interop/kcp/reference/`.
- kcp-go: upstream snapshot `f7d332cad5a5abc5ded9bc02f89f81803ffff866`.
  Production transport includes FEC, authenticated encryption, batched UDP,
  connection/listener APIs and a shared timer scheduler. Its source and version
  must be pinned in the eventual comparison harness.
- QUIC remains an additional reliable-transport comparison, with encryption,
  congestion and ACK-policy differences recorded explicitly.

## Required functionality

| Area | Acceptance evidence | Current status |
|---|---|---|
| Official KCP ARQ wire and ordered delivery | Bidirectional official reference interop in message/stream modes, loss/reordering/duplicates, sequence/clock wrap | Initial gate passes |
| ACK scheduling | Manual, immediate and bounded batch/deadline policies; no early retransmit side effects; failed output retains pending ACKs | Core and authenticated UDP integration tested. Receive batches coalesce due ACKs into authenticated records with per-ACK cumulative progress, RTT, congestion growth, fast-ack accounting and FEC clean-link qualification. The periodic and ACK-only flushes both pass the per-arrival cursor regression. Production/scaling/QUIC wire and CPU gains remain qualified with retained echo and rate10 gaps. [Periodic ACK evidence](../evidence/kcp_leadership/2026-12-20/periodic-ack-cursor/README.md) |
| Runtime configuration | Safe MTU/window/timing/RTO changes, backpressure, partial stream reads, observable counters and deadlines | Expanded pressure gates pass: live authenticated UDP MTU/window/timing/RTO/ACK changes preserve partial reads and counters, receive-window growth allocation failure preserves data, no-rate backpressure deadline/cancel/abort/shutdown/remote-close preserve exact prefixes, stream switching waits for receive quiescence; production lifecycle/platform matrix pending |
| Application write rate | Exact per-instance application-byte budget, atomic messages, partial prefixes, dynamic configuration and interruptible waits | Integer bucket, optional instance store and real UDP deadline/cancel/abort/shutdown/remote-close/isolation tests implemented; fixed stock-Go six-link bulk 384 and loopback echo 128 qualifications pass; cap/scheduling differences and bandwidth gaps remain explicit |
| Resource and parser boundaries | Allocation-failure recovery, malformed datagrams, bounded queues and buffers, stale/invalid acknowledgments | Expanded core/runtime audit passes: atomic malformed batches, receive/encoder/decoder allocation-failure recovery, bounded receive/ACK/datagram queues and authenticated malformed records; production lifecycle/platform matrix pending |
| Production UDP connections | Client/listener/session lifecycle, bounded admission, multi-peer routing, socket deadlines/cancellation, shutdown/reconnect, idle timer suspension | Concurrent endpoint/connect/accept/data/close, bounded admission queue, cancellation/shutdown, optional autonomous pump, indexed peer deadlines with idle suspension, Linux wildcard destination/interface preservation and bounded owned UDP batches implemented; real reconnect under draining capacity, zero-draining rejection/recycling and idle-timeout cleanup verified; real Linux loopback interface binding by name/index with FEC on/off and IPv6 wildcard FEC lifecycle verified; four-peer reconnect/draining and two-peer idle-timeout cleanup matrix verified across FEC off/on and both notification policies with full peer/timer release; expanded lifecycle/platform gates pending |
| FEC | Systematic Reed-Solomon interoperability/correctness, configurable data/parity, loss recovery, expiry and memory bounds | Codec, bounded/expiring groups, authenticated UDP and data-only recovery implemented with six-profile reference/erasure/allocation/retry tests; per-instance sealing/retention/parity threshold/gap policy and encrypted UDP/ARQ fallback tests implemented; clean-link adaptive full/partial parity uses bounded receiver feedback (queries prefetched at 16 progress events, adaptation at 32), emits zero parity for clean full groups (receiver compacts on all systematic shards) and clean zero-gap partial groups (systematic shards delivered immediately; bounded receiver storage released by age expiry or group/byte eviction) while clean single-gap partial groups emit one retention-releasing parity and loss/stale/multi-gap paths retain full parity; real-UDP default-FEC 10+3 service test verifies clean parity reduction, four-record loss recovery through ARQ, clean invalidation and exact full-parity restoration; broader default-path service/loss matrix qualification remains open |
| Unreliable datagrams | Authenticated optional capability, MTU bounds, message preservation, replay/tamper rejection and bounded receive queue | Gate passes: compact authenticated datagrams use the full 1247-byte payload budget at MTU 1280 (legacy 1236) with exact 1280-byte wire verification; bounded key-confirmation/update, authenticated duplicate replies and interruptible waits verified; concurrent stream polling preserves active reader batches; 288-burst comparative qualification against pinned kcp-go across six link conditions and 64/1024/1240-byte payloads passes with 1247 versus 1240 capacity, explicit native queue 2048/4 MiB configuration and all raw receipts/resources checked |
| Authenticated encryption | Standard AEAD with safe nonce/key lifecycle, tamper/replay rejection, key isolation, handshake and peer validation tests | Standard AEAD, replay/key updates, cookie/X25519 UDP handshake and independent Go packet/handshake vectors across all suites implemented; real authenticated UDP all-suite FEC on/off stream/OOB delivery and tamper rejection verified; tampered ACK/close/OOB state isolation, wrong-source authenticated rejection and runtime authentication-failure budget enforcement verified; expanded production security gates pending |
| Current-platform integration | Public package API, runnable examples and native Linux/aarch64 functionality/performance/resource gates | Current Linux/aarch64 production, scaling and QUIC matrices qualified; official ikcp same-driver comparison harness rebuilt and current-tree 8-pair core plus 16-pair followups verified (480 audited trials); multi-peer reconnect/draining and idle-timeout cleanup matrix across FEC/notification policies, Linux interface binding and IPv6 wildcard FEC lifecycle verified; remaining expanded lifecycle/platform, security and service gates pending; Windows/macOS work deferred by the user |

## Required performance evidence

1. Preserve fixed-binary baselines before changing hot-path code.
2. Compare netz and official ikcp on the same UDP driver and application shape,
   matching MTU, windows, ACK policy, timer precision, congestion, buffering,
   batching, byte verification and receiver completion timing.
3. Compare the full production transport against kcp-go, recording differences
   in runtime, FEC, encryption, scheduling and wire overhead.
4. Cover small-message p50/p99, completed bulk throughput, concurrent sessions,
   idle/active connection scaling, CPU, allocations, retained memory, UDP traffic,
   and bounded queue behavior. Include loopback, delayed/lossy links, bandwidth
   caps, burst loss/reordering and bottleneck contention.
5. Use at least eight alternating rounds on fixed CPUs. Preserve every raw log,
   failed/slow attempt, source/version/binary hash, checksum and resource count.
   Report paired ratios/wins and uncertainty; a confidence interval crossing
   parity is not a proven win. Shared-host load limits absolute-capacity claims.
6. Do not establish industry leadership from a tuned KCP-versus-QUIC subset,
   disabled congestion alone, sender-only enqueue speed, incompatible security,
   or one favorable workload. Remaining parity gaps keep the objective open.

Initial same-driver ikcp baseline: [2026-12-15 evidence](../evidence/kcp_leadership/2026-12-15/README.md). Only one scenario establishes a gain; industry leadership remains unproven.

Each verified functional change is committed, pulled/rebased, reverified and
pushed, according to the working agreement. Performance and reliability changes
are recorded together with their evidence.

Latest indexed-timer implementation: Debug/ReleaseFast 111 tests and Windows GNU
compilation pass. All four 4 MiB profiles beat the exact native source baseline
in 8/8 rounds with intervals above parity. Full stock-Go connection scaling has
384 verified trials, 28/32 proven wins, and visible N256 FEC failures (shared
1024-byte ratio 0.586). These implementation gains do not complete the goal.
Default partial-FEC policy, packet/byte work, batching, rate control and all
remaining service/security/resource/platform gates still require qualification.
The final duplicate-ID creation guard is separately tested and does not relabel
the frozen timing qualification binaries.

Peer-instance protection additionally passes 115 Debug/ReleaseFast tests and
Windows GNU compile: stale handles cannot operate on re-admitted IDs, abort and
provisional cancellation remove only their own instance, and authenticated
incoming handshakes cannot occupy outgoing reserved IDs. Wire formats are
unchanged. Six shared/isolated runtime smoke transfers and 64 fixed bulk pairs
verify the final build; no-FEC intervals exceed parity and FEC intervals cross it.
This safety change does not complete the remaining production/performance gates.

Native UDP batching additionally passes 127 ReleaseFast/interop tests, 123 Debug
runtime/core tests and Windows GNU compilation. Final production/scaling binaries
are byte-identical to the fixed qualification candidates. All 256 direct native
scaling and 64 4 MiB bulk transfers verify completion, with proven N64/N256 and
bulk implementation gains. The final stock-Go matrix has 384 verified transfers
and 29/32 throughput intervals above parity. N256 FEC remains slower (shared
1024-byte ratio 0.657), and isolated endpoint tail latency remains worse. These
retained limitations keep the complete functionality/performance goal open.

Lazy FEC initialization/padding additionally passes 124 Debug and 128
ReleaseFast/interop tests, Windows GNU and native/scaling builds. Complete fixed
native scaling (256 transfers) proves N64/N256 FEC gains while retaining all
crossing/unfavorable rows; bulk (64) and refinement (32) intervals cross parity.
Complete stock-Go scaling (384) has 28/32 throughput intervals above parity:
N256 shared 1024-byte FEC remains slower, ratio 0.763; isolated reaches uncertain
parity, ratio 1.024, with a higher tail. Verified current CPU profiles show clock
21-23% and memset 0.87-1.44%. No original feature, service, resource, security
or supported-platform gate is removed or considered achieved by these gains.

Concurrent message-reader repair additionally passes 133 Debug/137
ReleaseFast/interop tests and Windows GNU. It fixes the verified three-valid-OOB
batch dropping two messages while a stream receiver owns the socket. Held
ciphertext stays bounded and other-peer reliable/handshake work progresses.
Queue storage headers preserve the original Peer size and instance/source checks.
Final fixed native 256 and bulk 64 transfers show no significant regression;
most intervals cross parity. Full stock-Go 384 transfers has 30/32 throughput
intervals above parity, with N256 shared FEC still slower and isolated tails
still higher. No original remaining goal requirement is removed or completed
by these results.

Connection-direction first-guard admission additionally passes 156 Debug and
160 ReleaseFast/core/official ikcp tests, authenticated echo and native/scaling
builds. The continuously held first state guard removes a redundant first
unlock/relock/clock read while preserving deadlines, cancellation, instance
checks and exact write prefixes; Peer/Owner field layouts are unchanged. Fixed
native 256 scaling and 64 four-profile 4 MiB transfers have zero failures and
no significant regression; FEC/congestion bulk proves a 1.0561 paired gain
(interval 1.0294-1.0618, 7/8 wins). Complete stock-Go scaling verifies 384
transfers and 29/32 throughput intervals above parity. N256 shared 1024-byte
FEC still loses (21.790 versus 28.518 MiB/s, ratio 0.7567) and isolated p99
remains 51.957 versus 13.935 ms. No original remaining goal requirement is
removed or completed by these results.


Per-connection FEC protection additionally passes 174 Debug and 178
ReleaseFast/official C interop tests plus the current public authenticated FEC
example. Validated setters change outgoing age, incoming retention, parity
threshold and gap decisions per instance, rescheduling existing groups. Full
systematic delivery, clock/group wrap, prior history, output failures and ARQ
fallback retain their contracts. Policy state occupies 16 additional bytes in an
existing frame allocation; Peer/Encoder/Owner sizes and all 73 field offsets
match baseline. The rejected first candidate's two significant regressions and
all 704 transfers remain preserved. The refined complete 320 native transfers
have all 20 throughput intervals crossing parity, no demonstrated gain or
significant regression. Complete stock-Go scaling verifies 384 transfers and
29/32 intervals above parity: N256 shared 1024/FEC remains slower, 21.261 versus
28.294 MiB/s, paired 0.7472 (0.7454-0.7649). Isolated p99 remains 52.459 versus
14.150 ms. Automatic adaptation, pacing and every original current-platform
service/security/resource/interop/performance gate remain open. No remaining
requirement is removed or considered achieved by this functional checkpoint.


Initial endpoint FEC policy additionally passes 180 Debug and 184
ReleaseFast/official C interop tests. New connected/accepted peers inherit
validated local controls before first data; overrides and ID reuse preserve
instance isolation. Packet buffers exclude immutable policy tails, all allocation
failure points release storage, and hot state retains all 73 baseline offsets.
Default implementation qualification verifies 320 transfers with no significant
regression. An explicit 500/500/10/500 experiment has 256 same-binary policy and
384 stock-Go transfers plus 208 six-condition service transfers, all verified.
N256/1024/shared improves 21.548 to 45.193 MiB/s on the same executable, paired
2.1071 (2.0494-2.1304, 8/8 wins). Stock-Go scaling has 28/32 throughput intervals
above parity; N256 shared is 43.449 versus 23.961 MiB/s, paired 1.7901, while
isolated p99 remains 47.185 versus 16.772 ms. N8/64 isolated regresses under the
experimental policy, and RTT20 bulk is slower than Go, ratio 0.9698. Pure-ACK FEC
scope, partial recovery age, receiver retention and security/wire overhead differ;
no uniform default or industry-leading claim follows. Current verified profiles
still show 19.93/21.39% clock cycles. Automatic adaptation, matched protection,
pacing and all original current-platform security/service/resource/interop gates
remain open. Evidence is under initial-policy-boundary and its referenced matrices.


Operation reentry and committed receive-batch notification additionally pass
188 Debug and 192 ReleaseFast/official C interop tests plus the public initial
FEC echo. A normal progress wake reuses the caller's next fresh original-deadline
admission, reducing four clock reads to three while preserving expiry, cancel,
closed/reused instances and exact prefixes. Real authenticated stream/OOB/mixed
batches reduce four/five notifications to two; error paths publish receive state
before unchanged handoff. Owner/Peer/Encoder sizes and all 73 offsets are intact.
All 1552 main transfers pass independent checks. Native default/full-policy
implementation comparisons have eight proven gains and no significant regression:
default N256/1024/FEC is 1.0820 (1.0435-1.1293, 8/8), full policy 1.0412
(1.0233-1.2184). Default Go has 26/32 intervals above parity but shared N256 FEC
still loses, 21.962 versus 27.505 MiB/s, ratio0.7995; isolated p99 is 54.176
versus 14.402 ms. Full-policy Go has 31/32 intervals above parity, shared N256
47.305 versus 28.324 (1.6610), but isolated p99 remains 47.528 versus 14.105.
Six-condition service has nine winning and four crossing intervals. Current
verified full-policy profiles show clock14.39/17.41% versus prior19.93/21.39%.
All unmatched protection, policy/resource/service costs and original adaptation,
pacing, security/lifecycle and current official ikcp/QUIC gates remain open.


Contention-aware admitted polling additionally passes188Debug/192ReleaseFast+
official C tests and the public initial-policy echo. Continuously held state-only
read/OOB/direction checks transfer matching original-deadline ownership into a
locally owned pump guard. Single-peer/uncontended reads retain the original loop;
write/close keep separate admission after possible I/O. Expected2/found3 clock
regression is fixed while expiry, cancellation, reuse, prefixes and notification
contracts pass. Hot state retains all73 offsets. Four rejected candidates retain
all3664primary trials and regression evidence. The final1552trials all verify:
default320native/full-policy256native have six demonstrated gains and no
significant regression; default N256/1024/FEC paired1.0328(1.0153-1.0440).
Default Go29/32 throughput intervals exceed parity, but shared22.477 versus
Go27.366MiB/s still loses; isolated p9955.012 versus14.547ms. Full policy30/32
intervals exceed parity, shared42.707 versus26.985(1.5830), while isolated p99
46.540 versus14.551ms remains worse. Six-link service9/13wins retains RTT20bulk
loss0.9734 and uncertain rows. Current250MiB/dir lossless profiles show clock
11.07/8.10%, diagnostic only. Matched FEC protection, default bandwidth, tails,
adaptation/pacing and all original security/lifecycle/resource/ikcp/QUIC gates
remain open; no complete industry-leading claim follows.

Successful-read direction release additionally passes 262 Debug and 266
ReleaseFast/official-C tests, public authenticated FEC echo and optimized native
peers. A real UDP baseline regression proves duplicate publication; success now
releases ownership under the same state guard as consumption. Partial streams,
undersized non-consuming messages and competing readers have nearby regressions;
existing empty-stream/deadline/cancel/shutdown/instance tests remain green.
All 1552 fixed transfers and independent checks pass, preserving all unfavorable
original rows and five sixteen-pair followups. Native shared N256 FEC gains
remain unproven; stock-Go FEC64 still loses, FEC1024 has an unfavorable median
with crossing interval, and isolated tails/wire gaps persist. Small followup
p50/elapsed/RSS costs remain recorded in
[the complete evidence](../evidence/kcp_leadership/2026-12-17/fec-coding-cost/README.md).
The experimental internal-work reduction does not close any remaining whole
current-platform performance, functionality, security, lifecycle or reference
gate above. The original strongest-KCP objective remains active.


Policy-aware short-RTT directional FEC additionally passes 267 Debug and 271
ReleaseFast/official-C tests, public authenticated echo, real 20/2ms double
packet erasures without ARQ retransmission, optimized peers and all 73 original
member offsets/848/4960/176 sizes. Authenticated clean short RTT now qualifies
feedback; the shared redundancy predicate honors minimum/gap policy, selected
coded limits and every original recovery/budget/deadline boundary. All 1616
fixed transfers and independent checks pass; rejected V1, 790 prior completed
trials including partial Go, every original loss and 160 final followups remain
in [the complete evidence](../evidence/kcp_leadership/2026-12-17/mixed-arq-proof/bounded-queries/README.md).
Complete pinned Go scaling has 32/32 throughput and p50 wins, but isolated p99,
25/32 wire rows, shared1024 CPU, pure RTT20 service bulk and 11/13 service wire
rows still have explicit gaps. Both current upstream heads match the pins.
The experimental checkpoint does not complete the full current-platform
functionality/performance/security/lifecycle/resource/reference objective.


Selected ACK receipt and successful packet-packing additionally pass 279 Debug
and 283 ReleaseFast/official-C tests, public authenticated FEC echo and both
optimized peers. Ten baseline failures prove unmatched/repeated RTT sampling,
UNA-before-match and premature transmission metadata after output failure.
The repair preserves valid cumulative samples, sequence/clock wrap, retry
deadlines and the official conservative fast-ACK rule. Real connected UDP/AEAD
with FEC off/on verifies unknown/genuine/duplicate/impossible ACKs and continued
delivery. Final source/workload/dependency identities and all 73 original
member offsets/848/4960/176 sizes are verified, with no added runtime field.
All 1872 final transfers and independent checks pass; all 1904 earlier/final
transfers, failed fixtures and unfavorable metrics remain in
[the complete evidence](../evidence/kcp_leadership/2026-12-17/ack-rtt-boundary/README.md).
Native/echo original adverse intervals do not repeat in justified sixteen-pair
checks, but bulk retains about 1.5-2% throughput and CPU costs. No strict
all-resource improvement follows. Go scaling has 29/32 proven throughput wins;
isolated p99 remains 50.96284 versus 14.10408 ms, shared FEC1024 CPU loses,
pure RTT20 bulk loses 0.97624 and 25/32 scaling plus 11/13 service wire rows
remain unfavorable. Both live upstream heads match the pins. Every remaining
whole current-platform requirement above remains open; this experimental
correctness checkpoint does not complete the strongest-KCP objective.


Compact selected transmission metadata additionally passes 279 Debug and 283
ReleaseFast/official-C tests, public authenticated FEC echo, optimized peers and
all original 73 member offsets/848/4960/176 sizes. Fixed long profiles and actual
assembly identify eager whole-segment reads; a direct eligibility check now
precedes a compact metadata plan that still commits only after successful
packing. Every ACK, retry, wrap, failed output and selected-prefix boundary is
preserved. All 2128 final transfers and independent checks pass; all 2440
intermediate/final/diagnostic trials and every adverse metric are preserved in
[the complete evidence](../evidence/kcp_leadership/2026-12-17/bulk-receipt-cost/README.md).
Raw audit verifies 4832 peer logs and 48 lossless perf archives. Ordinary immediate
4/64 MiB throughput gains 1.02669/1.02761 have favorable intervals; selected CPU
rows improve, while original significant bulk losses do not repeat against the
pre-repair reference. Native isolated N64/1024/no-FEC retains small paired
throughput/CPU costs. No strict all-resource improvement follows. Current Go has
30/32 proven throughput wins, but isolated N256/FEC1024 p99 remains 56.39032
versus 18.61088 ms, 28/32 scaling wire intervals lose, and RTT20/capped RTT20
bulk plus 11/13 service wire rows remain adverse. Live heads match both pins.
Every remaining whole current-platform requirement above remains open; this
experimental performance checkpoint does not complete the strongest-KCP goal.

Direct single-task receive wait additionally passes 281 Debug and 285
ReleaseFast/official-C tests, public authenticated FEC echo, both optimized
peers and two nearby regressions. Single-participant endpoints now wait on one
public timed receive in the receive-owner task, with filtered local activity
wake; shared, datagram, source-routed and non-Linux paths retain the original
select path. Actual Owner/Peer/Encoder/Node/Registry sizes remain
848/4960/176/64/48 with all member offsets identical to baseline. All 1552
primary transfers, 128 intermediate and 320 follow-up transfers pass; raw audit
verifies 2000 trials, 4000 raw logs and every fixed binary hash in
[the complete evidence](../evidence/kcp_leadership/2026-12-17/isolated-tail-scheduling/README.md).
Isolated N256/FEC1024 p99 falls from 51.7 to 14.0 ms (repeat 52.21 to 15.00 ms),
FEC64 from 42.5 to 12.2 ms, and FEC0 from 44.8 to 6.46 ms with throughput 1.088;
isolated N64 FEC throughput improves 1.17-1.37 and RSS broadly improves.
Retained costs: isolated N256/FEC throughput/CPU lose about 15% and wire rises
about 1.33x because fair scheduling crosses the default 5 ms FEC group age;
shared primary losses did not repeat in 16-pair repeats. Current pinned Go has
29/32 throughput, 30/32 p50, 28/32 p99, 29/32 CPU and 32/32 RSS wins; isolated
N256/FEC1024 p99 is 16.45 versus Go 17.02 ms, while shared CPU 0.921, FEC wire
1.7-1.75x, pure RTT20 bulk 0.979 and service/echo tiny losses remain explicit.
Every remaining whole current-platform requirement above remains open; this
experimental scheduling checkpoint does not complete the strongest-KCP goal.

Adaptive proportional partial-group FEC parity additionally passes 292 Debug
and 296 ReleaseFast/official-C tests, public authenticated FEC echo, both
optimized peers and 73 unchanged hot-state offsets (Owner 848, Peer 4960,
Encoder 176). Clean authenticated directions with 32 cumulative ARQ advances
and a fresh zero-gap receiver report scale partial-group parity to
`ceil(count*parity/data)` (minimum one shard); retransmissions, gaps, recovery,
output failures and policy changes restore full configured parity, while raw
FEC callers retain original behavior. All 1,360 primary and 800 sixteen-pair
followup transfers pass independent checks and resource calculations. Native
N256/FEC64 throughput improves 1.1090 (1.0449-1.1563, 8/8) shared and 1.0798
(1.0152-1.1022) isolated, with 16-pair shared 1.1491 (1.0347-1.1948); wire
improves on all four N256/FEC followup rows (1.0171-1.1216), and N64/FEC1024
wire improves 1.0495-1.0759. Pinned Go scaling has 30/32 throughput, 30/32 p50,
23/32 p99, 30/32 CPU and 32/32 RSS wins. Retained gaps remain explicit: shared
N256/FEC1024 Go throughput 0.9253, shared/isolated CPU 0.8203/0.8837, wire
5.94 versus Go 3.51 bytes/application byte, pure RTT20 service bulk 0.9566
(followup 0.9704), RTT20 echo wire 17.8 versus Go 8.9, tiny burst/reorder echo
query costs and microsecond N1 p50/p99 followup costs. See
[the complete evidence](../evidence/kcp_leadership/2026-12-17/adaptive-partial-parity/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

FEC report-refresh and limited parity coding additionally pass 294 Debug and
298 ReleaseFast/official-C tests, public authenticated FEC echo, both optimized
peers and all 73 original offsets (Owner 848, Peer 4960, Encoder 176).
Retransmission invalidates the prior receiver report while retaining clean
progress, forcing full parity until a fresh matched zero-gap report resumes
adaptive parity; partial report freshness uses a bounded 1000 ms zero-gap
window while spacing retains its original 32-progress window; the codec encodes
only the selected leading parity rows. All 1,360 primary, 544 sixteen-pair
followup, 64 targeted v1, 64 targeted v2 and 32 burst3-repeat transfers pass
independent checks and resources. Pinned Go scaling has 30/32 throughput, 32/32
p50, 25/32 p99, 29/32 CPU and 32/32 RSS wins; isolated N256/FEC1024 throughput
is now a proven win at 1.0947 (1.0821-1.1602) with p50 1.3185 and RSS 1.55.
Native N64/FEC1024 shared proves throughput 1.0497 (1.0186-1.0792, 8/8) and
CPU/wire gains, while N256/FEC 16-pair followups show favorable CPU medians on
all four rows with throughput intervals crossing. Retained costs remain
explicit: shared N256/FEC1024 Go throughput 0.9039, CPU 0.8202, wire 0.5910,
pure RTT20 service bulk 0.9643 (followup 0.9719), RTT20 echo wire 17.76 versus
Go 8.91, burst3 echo p99 followup 0.9833 (repeat crossing 1.0004), N1/FEC-off
isolated throughput 0.8248 (followup crossing) and N64/FEC1024 shared RSS
0.9947. See
[the complete evidence](../evidence/kcp_leadership/2026-12-17/adaptive-report-refresh/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Targeted shared wait subscriptions for high-fanout broadcast endpoints
additionally pass 296 Debug and 300 ReleaseFast/official-C tests, public
authenticated FEC echo, both optimized peers and all 73 original offsets
(Owner 848, Peer 4960, Encoder 176). Broadcast endpoints configured with
`max_connections > 128` activate shared subscription storage at bind; default
`max_connections <= 128` endpoints and small per-connection paths retain the
original storage, progress word and broadcast path with no activation header.
All 1,360 primary, 384 targeted v3 and 512 sixteen-pair followup transfers pass
independent checks; the preserved v1 full qualification (1,360 transfers) and
v2 targeted matrix (384 transfers) retain their earlier small-path losses.
Pinned Go scaling has 31/32 throughput, 32/32 p50, 26/32 p99, 32/32 CPU and
32/32 RSS wins; shared N256/FEC1024 is now a proven win at 1.3932
(1.2746-1.5960) with p50 1.5022, p99 1.5515, CPU 1.2673 and RSS 2.6349, and
isolated is 1.3639 (1.3379-1.4212). Native N256/FEC0 shared proves 1.3271
(followup 1.3582), N256/FEC64 isolated 1.2332 and shared 1.3368, and
N256/FEC1024 isolated 1.2298 and shared 1.2161. Retained costs remain explicit:
Go wire shared N256/FEC1024 5.934 versus 3.512 bytes/application byte (0.5919)
with 26/32 wire losses, pure RTT20 service bulk 0.9723 (followup 0.9646), RTT20
echo wire 17.71 versus Go 8.91, loopback echo p1024 p50 0.9658 (followup
0.9864), N8/shared/FEC followup p50 0.9774, N64/FEC1024 isolated CPU 0.9790
(throughput followup 0.9528 crossing), N256/FEC0 shared wire 0.9993 and
original native_cc bulk 0.8312 (followup crossing 0.9797). See
[the complete evidence](../evidence/kcp_leadership/2026-12-17/shared-subscription-static/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Deferred partial-group FEC parity and compact receiver storage additionally pass
303 Debug and 307 ReleaseFast/official-C tests, public authenticated FEC echo,
both optimized peers and all 73 original offsets (Owner 848, Peer 4960,
Encoder 176); `policy.State` grows from 120 to 128 bytes in the existing frame
tail. Stable clean runtime partial groups defer sealing to ACK or retention-safe
batch deadlines, clean deferred groups with at most one unacknowledged record
use proportional parity, and receiver groups use compact rounded on-demand
storage with delivered-parity skipping. All 1,360 primary and 576 followup
transfers pass independent checks; the preserved full-storage attempt retains
its RSS regression. Pinned Go scaling has 28/32 throughput (4 crossing, 0
losses), 32/32 p50, 17/32 p99 (15 crossing, 0 losses), 32/32 CPU and 32/32 RSS
wins, with wire 8 wins/24 losses; N256/FEC1024 shared throughput is 1.9580
(1.812-1.983) with p99 2.014, CPU 1.667, RSS 2.362 and wire win 1.162, while
isolated is 1.6233 (1.582-1.708). Native N256/FEC64 shared proves 1.3093 (wire
1.3152) and isolated 1.1745; N256/FEC1024 shared proves 1.5528 (followup 1.5521,
wire 1.9541) and isolated 1.2508 (followup 1.2705, wire 1.7526); N64/FEC1024
shared primary p99 loss did not repeat (followup 1.287). Retained costs remain
explicit: N256/FEC1024 RSS 0.894 shared/0.944 isolated, burst/loss echo p99
15-25 ms worse (followup burst3 0.5577/0.5126, loss1 0.6368/0.7505, still better
than Go's 195/50 ms), N64/FEC64 shared followup wire 0.989, tiny N1/N8 FEC-off
RSS costs about 0.2%, RTT20 echo wire 10.761 versus Go 8.905, RTT20 bulk
followup crossing 1.0084 and Go wire 24/32 losses; ordinary native bulk is all
crossing. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/deferred-partial-fec/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Direct identical-driver qualification of the current core against pinned
official ikcp (`b1a7a210`) additionally passes all 224 core and 256 sixteen-pair
followup transfers with independent byte/source/log audits; the fixed binary is
`8f00a9fd` from source `5ef4010a6`. Loopback immediate bulk proves 1.2905
(1.2106-1.3619, 8/8) versus the 2026-12-15 baseline's 1.161; loopback batch
1.0090 and all six echo rows cross parity. The core RTT20 batch loss 0.9783
(0/8) and RTT20-loss1 immediate loss 0.9563 (1/8) did not reproduce in two
independent sixteen-pair followups: RTT20 batch is 0.9979/1.0021 crossing,
RTT20-loss1 immediate is 1.0140 (12/16) and 1.0005 crossing, and RTT20-loss1
batch is 1.0002 crossing plus 1.0189 (12/16) win. All RTT20 bulk trials send
identical wire counts (436 immediate datagrams or 435 batched client datagrams,
534,754 bytes) with zero timeout retransmits. The only remaining unfavorable
bulk row is a small RTT20 immediate median deficit (0.9891/0.9906/0.9936;
followup two interval 0.9700-0.9985) under 15-18 host load on 12 CPUs; clean
pairs stay within ±1% and outliers are shared-host scheduling stalls. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/ikcp-comparison/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Lazy FEC encoder shard storage additionally passes 304 Debug and 308
ReleaseFast/official-C tests, public authenticated FEC echo, both optimized
peers and all 73 original offsets (Owner 848, Peer 4960, Encoder 176). Encoder
storage now grows to the largest observed shard instead of allocating the full
configured payload stride per connection; wire, FEC framing, profiles,
authentication and receiver behavior are unchanged. All 2,224 primary and
followup transfers pass independent checks; rejected receiver capacity and
per-shard attempts are preserved with exact patches and binaries. Native
scaling has throughput 0 wins/1 loss/31 crossing (loss did not repeat), RSS 11
wins/1 loss/20 crossing, and N256/FEC64 shared RSS improves 30.9 to 23.5 MiB
(`1.3086`), N256/FEC1024 shared `1.0233`; N256 targeted 16-pair RSS wins all
four rows (`1.3091`, `1.1554`, `1.0244`, `1.0140`) with throughput/p99/CPU/wire
crossing. Go scaling has 31/32 throughput wins (1 crossing, 0 losses), 32/32
p50/CPU/RSS and 25/32 p99 wins with unchanged 8/24 wire rows; N256/FEC64 shared
RSS is 23.6 versus Go 86.3 MiB and N256/FEC1024 shared 35.9 versus 87.0 MiB.
Echo primary RSS is 4 wins/0 losses/8 crossing; followups do not repeat primary
p50/p99/CPU/elapsed losses, and stock-Go direct native comparisons on rtt20 and
burst3 bulk cross parity. Retained costs: N256/FEC1024 RSS still exceeds the
older shared-subscription baseline, isolated N64/FEC1024 FEC-off CPU/throughput/
p99 followups retain a small cost, stock-Go burst3/rtt20 bulk medians remain
below Go with wire 10/13 losses, and N256/FEC1024 vs Go throughput is 1.9289
(1.876-1.961) while Go wire retains 24/32 losses. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/fec-encoder-storage/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Rounded partial FEC parity with an at-most-one-unacknowledged-record guard
additionally passes 305 Debug and 309 ReleaseFast/official-C tests, public
authenticated FEC echo, both optimized peers and all 73 original offsets
(Owner 848, Peer 4960, Encoder 176). Clean adaptive partial groups use nearest
rounding of the configured parity ratio; deferred and qualified paths require at
most one unacknowledged record, retaining full parity for multi-record loss.
Rejected unguarded-rounding and safety-deferral attempts are preserved. All
2,288 primary/followup transfers pass independent checks. Echo sent bytes are 6
wins/0 losses/6 crossing primary and 7/0/1 in sixteen-pair followup; RTT20 echo
wire falls from 10.746 to 9.640 bytes/application byte versus Go 8.905 (ratio
0.9238, previously 0.8287), while primary/followup p99 intervals all cross
parity (round-only burst3 p99 losses 0.7943/0.7224 did not persist). Stock-Go
service has CPU 12 wins/0 losses/1 crossing, RSS 13/13, p50 6/0/1, p99 3/0/4
and throughput 2/1/3; rtt20/burst3 bulk followup remain below Go (0.9646/0.8814)
while direct native comparisons cross parity. Native scaling has throughput
2/1/29, p99 2/1/29, CPU 0/2/30, RSS 1/0/31 and wire 1/0/31; significant primary
losses did not repeat in followups, retaining tiny FEC-off p50/RSS costs and a
small reorder5 p64 p99 followup cost 0.9773. Go scaling has 29/32 throughput
wins (3 crossing, 0 losses), 32/32 p50/CPU/RSS, 13/32 p99 wins (19 crossing, 0
losses) and wire 8/24; N256/FEC64 shared RSS is 23.5 vs Go 86.4 MiB and
N256/FEC1024 shared 35.8 vs 87.5 MiB. Retained costs: N256/FEC1024 RSS remains
above the older baseline, burst3/reorder echo wire versus Go 0.6315/0.4977,
RTT20 echo wire still 9.64 vs Go 8.91, some burst3 p99 medians and small FEC-off
costs, Go wire 24/32 losses and all pacing/adaptation/security/lifecycle/
resource/service gates. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/fec-parity-guard/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

In-band negotiated compact authenticated headers additionally pass 309 Debug and
313 ReleaseFast/official-C tests, public authenticated FEC echo, both optimized
peers and all 73 original offsets (Owner 848, Peer 4960, Encoder 176; Context
3584). The 17-byte compact header (48-bit connection ID/counter, 16-bit epochs,
33-byte authenticated overhead) is negotiated through the existing
authenticated `connect_ack`/`pong` exchange with no extra packets or round trip;
legacy headers remain supported and actual mixed old/new peers pass 64
transfers. Independent Go vectors now cover both headers across all suites. All
2,544 primary/followup transfers pass independent checks; rejected u48 and
pre-fast-path packed attempts are preserved. Native scaling wire wins 32/32
(p64 FEC0 `1.1225`, FEC1 `1.1100`; p1024 `1.0199`/`1.0177`); Go scaling wire
doubles to 16 wins/16 losses (all FEC-on rows win `1.078-1.210`; FEC0 p64
`0.917-0.920` and p1024 `0.9865-0.987` remain losses), with 30/32 throughput
wins, 32/32 p50/CPU/RSS and 25/32 p99 wins. RTT20 echo p64 wire becomes
`8.648` versus Go `8.905` (win `1.0298`, previously `9.640` loss); echo sent
bytes are 8 wins/0 losses/4 crossing primary and 10/0/2 followup with p99 all
crossing;
stock-Go service has CPU 13/13 and RSS 13/13 wins, p50 4/0/3, p99 4/0/3,
throughput 2/1/3 and wire 5/8. Retained costs: FEC-off wire still higher than
Go (16 wire losses), burst3/loss1/reorder echo wire `0.6376`/`0.808`/`0.5542`,
RTT20 bulk followup below Go while direct native comparisons cross parity,
shared-endpoint p64 and bulk CPU/throughput/p50 costs and loopback echo p50
~2-3% costs attributed to code layout by a legacy-only control build, and
N256/FEC1024 RSS still above the older baseline. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/fec-compact-header/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Reorder-aware FEC receiver feedback and single-gap tolerance additionally pass
315 Debug and 319 ReleaseFast/official-C tests, public authenticated FEC echo,
both optimized peers, layout and actual mixed old/new transfers (64). Receiver
feedback keeps a bounded 256-record receive bitmap with an 8-record guard that
tolerates one potentially reordered record per recent run, retains recent holes
across queries and discards reported older history; single-gap reports preserve
adaptive partial qualification and deferred batching while multi-gap reports
reset them, and retention-safe stability accepts higher jitter when the RTT
margin plus group age fits receiver retention. Packet/AEAD/KCP/FEC wire
formats, profiles and all 73 original offsets (Owner 848, Peer 4960, Encoder
176) are unchanged; intermediate/rejected attempts are preserved. All 2,032
primary and followup transfers pass independent checks. Echo sent bytes are 8
wins/0 losses/4 crossing primary and 4/0/2 in sixteen-pair followup; RTT20-loss1
p64 p99 primary loss 0.8436 did not persist as significant in followup (0.839
crossing) but retains an unfavorable median. Stock-Go echo wire has RTT20
8.260 vs Go 8.905 (win 1.078), loss1 8.538 vs 8.953 (1.049 crossing, previously
0.808 loss), reorder5 9.058 vs 8.960 (1.006 crossing, previously 0.5542 loss)
and burst3 13.907 vs 9.387 (0.672 loss, improved from 0.6376), with burst3 p99
win 2.741. Native scaling primary has throughput 2/0/30, p99 3/0/29, CPU
2/2/28, RSS 1/5/26 and wire 0/1/31 (tiny N8/FEC isolated 0.9994); N8/FEC
followup retains p50 0.984 and N256/FEC1024 isolated RSS loss 0.9826 does not
repeat. Go scaling has 30/32 throughput, 32/32 p50/CPU/RSS, 13/32 p99 wins and
16/24 wire rows. Stock-Go service has CPU/RSS 13/13 wins, p50 3/0/4, p99 2/0/5,
throughput 1/2/3 and wire 6/3/4; impaired bulk followup has reorder5
throughput win 1.096, RTT20 0.962 and burst3 0.834 losses, loss1 0.946
crossing, while direct fixed-native impaired bulk followup crosses all four
conditions (burst3 0.9278 unfavorable median). Retained costs: burst3 echo/bulk
wire and RTT20/burst3 bulk throughput versus Go, RTT20-loss1 p64 p99 medians
and elapsed, N8/FEC isolated p64 p50, FEC-off Go wire losses and N256/FEC1024
RSS above older baselines. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/fec-reorder-feedback/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.

Burst-safe deferred full-parity FEC groups additionally pass 316 Debug and 320
ReleaseFast/official-C tests, public authenticated FEC echo, both optimized
peers, layout and actual mixed old/new transfers (64). Deferred partial-group
batching now also covers multi-gap links up to the existing ACK/retention
deadlines; adaptive qualification remains disabled there so deferred multi-gap
groups emit full configured parity and keep burst recovery. Wire/AEAD/KCP/FEC
formats, profiles and all 73 original offsets (Owner 848, Peer 4960, Encoder
176) are unchanged. All 2,224 primary and followup transfers pass independent
checks. Echo burst3 sent bytes win 1.406/1.521 primary and 1.226/1.295
followup with all burst3 p99 intervals crossing; stock-Go burst3 echo wire
improves from 0.672 loss to 0.964 [0.907-1.010] crossing (9.589 vs Go 9.387
bytes/application byte) while burst3 echo p99 wins 2.815 (60.8 vs 157.9 ms);
burst3 bulk wire is 0.984 crossing/0.982 followup loss and throughput 0.889
crossing/0.890 loss. Native scaling primary has throughput 1/0/31, p50 0/1/31,
p99 1/2/29, CPU 1/0/31, wire 1/1/30; N8/FEC, N256/FEC and FEC0 followups all
cross parity. Go scaling has 29/32 throughput wins, 32/32 p50/CPU/RSS, 22/32
p99 wins and 16/24 wire. Stock-Go service has throughput 3/0/3, p50 6/0/1, p99
4/0/3, CPU/RSS 13/13 and wire 5/2/6; impaired bulk followup has reorder5
throughput win 1.154, RTT20/loss1 crossing and burst3 0.890 loss, while direct
fixed-native impaired bulk followup crosses all four conditions (burst3
1.0702). Retained costs: burst3 bulk throughput versus Go, loss1/reorder5 bulk
wire versus Go, FEC-off Go wire 16 losses, RTT20-loss1 p64 p99 medians, small
loopback sub-millisecond p99/CPU and RTT20 p1024 RSS layout-sensitive costs and
N256/FEC1024 RSS above older baselines. See
[the complete evidence](../evidence/kcp_leadership/2026-12-18/fec-burst-deferral/README.md).
Every remaining current-platform performance, functionality, security,
lifecycle, resource and reference gate above remains open; this checkpoint does
not complete the strongest-KCP objective.


On-demand FEC parity coding additionally passes 318 Debug and 322
ReleaseFast/official-C tests, public authenticated FEC echo, all hot-state
layout checks and actual mixed old/new transfers (64). The encoder retains
only data columns and codes each selected row into the output frame; decoder
storage grows on arrival with finer capacity rounding. Framing, AEAD, parity,
retention/ACK guards, failed-output index consumption and all 73 original
offsets stay unchanged. All 2,672 primary/followup transfers pass independent
checks. N256/FEC sixteen-pair RSS wins all four rows (p64 shared/isolated
1.0635/1.0307, p1024 1.0743/1.0454); p1024 shared is 35,794 to 33,318 KiB and
isolated 58,588 to 55,976 KiB. All sixteen targeted native throughput intervals
cross; p50/p99/CPU each have one win and fifteen crossing, so primary p50/p99
losses do not repeat. Native impaired bulk wins reorder5 1.0546 and crosses
the other four conditions. Go scaling has throughput/p50/RSS 32/32 wins,
p99 22/32, CPU 30/0/2 and unchanged wire 16/16; stock-Go CPU/RSS wins 13/13.
Retained costs include burst3 echo CPU 0.9219, tiny N1/FEC0 RSS and N8 wire
costs, 16 KiB RTT20/p1024 echo RSS (the earlier larger step did not repeat),
burst3 Go bulk throughput 0.8738, burst3/reorder5 Go wire and FEC-off wire
losses. See [complete on-demand parity evidence](../evidence/kcp_leadership/2026-12-18/fec-on-demand-parity/README.md).
The whole strongest-KCP objective remains active, including every outstanding
current-platform service, functionality, pacing/adaptation, security,
lifecycle, resource and reference requirement above.


RTT-aware exact retransmission additionally passes 331 Debug and 335
ReleaseFast/official-C tests, public authenticated FEC echo and all 73 original
offsets (Owner 848, Peer 4960, Encoder 176, Node 64, Registry 48, Context 3584).
The local initial runtime switch shares exact `check`/`update` retry selection,
tracks a validated RTT floor, extends older sampled RTO budgets and suppresses
repeated fast/early attempts until RTO; raw core default behavior remains
available. Inlined per-scan loss inputs preserve all inline layouts and framing.
The four official-C tests now cover sixteen policy/sequence scenarios, explicit
clock/sequence wrap and unique complete message IDs. See public
[retry configuration](RETRANSMISSION.md).

All 2,688 final-image transfers pass independent checks and full raw audits;
all rejected variants and slow/negative trials remain preserved. Native FEC
sixteen-pair impaired bulk proves burst3 1.2099, loss1 1.2152, rate10 1.0422,
reorder5 1.8737 and four wire wins; RTT20 crosses. Non-FEC throughput crosses
all five links, retaining reorder5 wire loss 0.9747. Go scaling wins 32/32
throughput/p50/CPU/RSS and 30/32 p99, with wire 16 wins/16 losses. Go FEC bulk
proves loss1 1.1473, rate10 1.1102, reorder5 2.0911; burst3 1.1105 crosses
and RTT20 0.9679 loses. Stock-Go CPU/RSS wins 26/26. Targeted native throughput
primary losses do not persist; short and 1000-request N1/FEC1024 throughput/p99
cross. Retained costs include NoCC bulk throughput 0.9647/0.9801 and small CPU
costs, N8/FEC-off1024 isolated p99 0.9349, small targeted CPU costs, burst3
slow samples and all remaining FEC-off/reference wire costs. Complete evidence
is [indexed here](../evidence/kcp_leadership/2026-12-18/rtt-loss-branch/README.md).
Every original current-platform functionality, performance, service, resource,
security, lifecycle, pacing/adaptation and reference requirement remains open
where not already satisfied. This checkpoint does not complete the goal.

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


Configurable congestion startup passes 351 Debug and 355 ReleaseFast/official-C
tests, real authenticated UDP with FEC on/off and 2896 independently checked
transfers. Core changes are before-first-update and allocation-free; endpoint
policy is inherited before timers. Standard 1/2 defaults stay fixed. Owner grows
848 to 864 due to stored startup configuration; all original member changes are
audited and Peer/Encoder/Context/registry layouts remain unchanged. 10/128
RTT20 wins versus QUIC are 1.216/1.212, and FEC loss1/burst3/reorder5 wins are
1.816/1.804/7.014. Both rate10 rows lose, FEC-off loss1 crosses and burst3 loses.
Both stock-Go profiles win all12 bulk throughput and all26 CPU/RSS rows with
explicit native startup versus standard Go1/2, retaining14 wire losses each.
Sixteen-pair followups cross selected default timing/CPU and Go p99 losses;
tuned N1/plain64 isolated and N1/FEC64 shared p50 costs remain. QUIC retains26
wire/RSS and10 echo CPU losses per profile. Small configuration/RSS costs remain.
Full pacing/adaptation, matched-startup reference comparison
and every existing security/lifecycle/parser/resource/reference requirement
remain open; this checkpoint does not complete the strongest-KCP objective.

## Reliable pacing checkpoint (2026-12-19)

Optional per-connection pacing for reliable PUSH/FEC records passes Debug367,
ReleaseFast/official-C371, public authenticated FEC echo, 54 focused tests,
Python receipt suites and byte-identical image rebuilds. Standard ACKs, window
control, handshake and unreliable datagrams bypass the data budget; protected
FEC ACKs share it while retaining delivery proof. The nanosecond indexed queue,
admitted-rate preservation and control bypass are covered by regressions and
the layout audit; Peer4992/Owner880/Encoder184 retain all original 73 members,
Context3584/Node64/Registry48 unchanged. Default pacing is disabled.

The final images verify 4112 transfers with zero failures: QUIC auto/cap312
each, default/enabled scaling512 each, default bulk64, stock-Go production
default/auto/cap416 each and Go scaling default/auto/cap384 each. The retained
audit covers19 stages/6958 transfers/13916 raw receipts and preserves both
rejected proof QUIC timeouts. Auto pacing QUIC loopback ratios are1.793/1.324,
RTT20 plain1.083 and FEC loss1/burst3/reorder5 1.606/1.619/6.901; rate10 loses
0.943/0.727, loss1 plain0.871 and burst3 plain0.433. The 1.25MB/s ceiling hurts
high-capacity links. Default scaling retains one0.995 throughput loss and27
small RSS losses; enabled scaling retains29 throughput losses,32 CPU/RSS
losses and queue RSS63870 vs21086 KiB at N256 shared plain1024. Stock-Go
production wins11/12/6 bulk rows for default/auto/cap; Go scaling default wins
32/32 throughput/p50/CPU/RSS, auto28/2/2 and cap22/2/8, with FEC-off wire16/16.
No tuned default or strongest-KCP claim follows. Full pacing/bottleneck
adaptation, resource reduction, matched-startup reference comparison and every
existing security/lifecycle/parser/resource/current-platform requirement remain
open; this checkpoint does not complete the strongest-KCP objective.

## Pacing queue precision checkpoint (2026-12-19)

Optional pacing now grows compact queue storage lazily up to bounded capacity,
compacts on ring wrap and releases it when drained. Empty-queue records that
pass both budgets seal and send immediately without plaintext copying or a
timer; failed sends still retain accepted plaintext for retry. Derived rate is
cached until window/RTT/ceiling/MTU inputs change, a smoothed RTT at or below
one millisecond or zero minimum RTT sample uses the 100us floor, and idle
pacing timers avoid clock reads. Debug371, ReleaseFast/official-C375, public
authenticated FEC echo and 58 focused tests pass. All 73 original hot members
and sizes remain unchanged: Peer4992/Owner880/Encoder184/Context3584/Node64/
Registry48.

Core qualification verifies 1648 matrix transfers plus 128 paired old-versus-
new enabled transfers and 32 default followup transfers with zero failures.
Auto pacing QUIC loopback throughput wins 2.437/2.721 versus QUIC, RTT20 plain
1.069, FEC loss1/burst3/reorder5 1.698/1.637/4.933 and reorder5 plain 1.392;
rate10 still loses 0.915/0.483, burst3 plain 0.435 and loss1 plain crosses.
Enabled scaling has throughput 1 win/8 losses/23 crossing (previously 0/29/3),
p50 0/12/20, p99 1/3/28, CPU 0/14/18 and wire 1/0/31; N256 shared plain1024
RSS is 21180 versus 21038 KiB (previously 63870 versus 21086) and FEC1024 is
33812 versus 33672 (previously 76544 versus 33634). Paired old/new enabled
comparison confirms N1/p1024 speedups 1.37-2.21 (some crossing), N256 1.04-
1.145, lower CPU on every row and shared N256 RSS reduced about 3.0x plain and
2.3x FEC. Retained costs: N256/p1024 enabled throughput 0.946/0.974, CPU
0.948/0.970, twelve p50 and eight RSS rows; default scaling has small RSS
costs and a load-affected N256 plain loss that crosses in a 16-pair followup
(0.970 [0.896,1.294]). Stock-Go production auto has bulk throughput 11/0/1
(rate10 FEC 0.839 crossing), CPU 22/0/4, RSS 26/0/0, p50 9/0/5, p99 6/0/8 and
wire 8/14/4; cap has bulk 6/3/3, CPU 16/9/1, RSS 26/0/0, p50 5/3/6, p99
2/2/10 and wire 8/13/5. Go scaling auto wins 32/32 throughput/p50/CPU/RSS,
p99 25/0/7 and wire 16/16; cap wins 22/8/2 throughput, p50 24/7/1, p99
17/8/7, CPU 26/0/6, RSS 32/32 and wire 16/16. Default bulk completes 64
transfers with all throughput intervals crossing, CPU 1/0/3, RSS crossing and
wire 1/3. Go production default has bulk throughput 11/0/1 (rate10 plain
1.159 crossing), CPU/RSS 26/26, p50 11/0/3, p99 6/0/8 and wire 9/14/3; Go
scaling default has throughput 28/0/4, p50 31/0/1, p99 26/0/6, CPU/RSS 32/32
and wire 16/16. The retained audit rechecks 13 stages, 4272 transfers and
8544 original peer receipts with zero failures. The 1.25MB/s ceiling remains
opt-in and no default promotion follows.

Full enabled-pacing CPU/tail closure, QUIC rate10/burst3 and FEC-off wire
gaps, bottleneck adaptation, matched-startup reference comparison and every
existing security/lifecycle/parser/resource/current-platform requirement remain
open; this checkpoint does not complete the strongest-KCP objective. Evidence
is under [pacing-queue](../evidence/kcp_leadership/2026-12-19/pacing-queue/README.md).

## Pacing hot-path overhead checkpoint (2026-12-19)

Optional pacing now admits a full-credit empty queue without a clock read or
bucket refill, peeks the reservation bucket in place for bounded admission,
reads one clock for direct output and charges both budgets at admission, keeps
the post-output clock for queued drain, skips idle pacing timer scheduling and
avoids pacing calls on peer input/tick/next paths without waiting keys, queued
work or active blocks. Debug372, ReleaseFast/official-C376, public
authenticated FEC echo and 59 focused tests pass; all audited hot layouts
remain identical to the previous checkpoint (Peer4992/Owner880/Encoder184/
Context3584/Node64/Registry48). Default pacing remains disabled.

Core qualification verifies 1648 matrix transfers plus 128 paired old-versus-
new enabled transfers with zero failures. Auto pacing QUIC loopback bulk wins
2.596/2.294, RTT20 plain 1.173, FEC loss1/burst3/reorder5 1.599/1.554/2.916
and reorder5 plain 1.490; rate10 remains 0.949/0.568 losses and burst3 plain
0.454. Enabled scaling has throughput 1 win/5 losses/26 crossing (previously
1/8/23), p50 1/9/22, p99 1/3/28, CPU 0/10/22 (previously 0/14/18), RSS 1/9/22
and wire 32 crossing; N256 shared plain/FEC CPU ratios are 0.985/0.983
(previously 0.948/0.970) and throughput 1.013/0.984 (previously 0.946/0.974).
Paired old/new comparison confirms lower CPU on every N256 row and shared
plain throughput 1.023 [1.007,1.076] with 8/8 wins; N1 ratios cross and p99
mostly improves. Retained costs include N256 isolated throughput 0.941/0.963
and p50 0.966/0.974, N8/FEC isolated p99 0.748, small CPU/RSS rows, QUIC
rate10/burst3-plain gaps and default 64-connection FEC shared losses retained
for followup. Stock-Go default/auto/cap production matrices verify 416
transfers each (default bulk 12/0/0, CPU/RSS 26/26, wire 8/14/4; auto bulk
11/0/1, CPU 24/0/2, wire 8/13/5; cap bulk 7/3/2, CPU 16/8/2, wire 7/13/6).
Go scaling default/auto/cap verify 384 each (throughput 32/32, 31/0/1 and
22/8/2; p50 32/32, 32/32 and 24/8/0; CPU 32/32, 32/32 and 26/1/5; RSS 32/32
for all; wire 16/16 for all). Default bulk is 0/1/3 with a previous-versus-new
production comparison crossing all four profiles; the default 64/1024 FEC
followup loss does not persist against the previous image (1.017 crossing).
The retained audit rechecks 15 stages, 4384 transfers and 8768 original peer
receipts with zero failures.

Full enabled-pacing CPU/tail closure, QUIC rate10/burst3 and FEC-off wire
gaps, bottleneck adaptation, matched-startup reference comparison and every
existing security/lifecycle/parser/resource/current-platform requirement remain
open; this checkpoint does not complete the strongest-KCP objective. Evidence
is under [pacing-overhead](../evidence/kcp_leadership/2026-12-19/pacing-overhead/README.md).

## Matched-startup reference comparison checkpoint (2026-12-19)

The scaling harness now accepts `--native-startup` and validates actual
per-peer receipts with the verified connection count; production and QUIC
harnesses already supported the same. Tooling tests pass (4 records + 7
scaling policy tests), and independent checkers plus raw receipt audits verify
1112 transfers/2224 receipts: stock-Go production 416, scaling 384 and QUIC
312, all at matched native startup 1/2. Default startup remains 1/2.

Matched-startup production native/Go throughput is 7 wins/1 loss/4 crossing
with CPU/RSS 26/26, p50 11/0/3, p99 3/0/11 and wire 10/12/4; bulk loopback
2.084/1.964, RTT20 1.010 crossing/0.977 FEC loss, burst3 1.040/1.314, loss1
0.969/1.317, rate10 1.175/1.190 and reorder5 1.168/1.955. Matched-startup
scaling has throughput 30/0/2, p50 32/32, p99 22/0/10, CPU/RSS 32/32 and wire
16/16; N256 shared plain/FEC throughput is 1.947/1.845 with CPU 1.671/1.612
and RSS 2.709/2.576. Matched-startup QUIC (1/2, default pacing disabled) wins
loopback 2.452/1.822 and reorder5 1.099/2.116, loses RTT20 0.343/0.330,
burst3 0.365/0.501, loss1 0.335/0.529 crossing and rate10 0.678/0.574, with
2/4 plain and 2/3/1 FEC throughput counts. Retained costs: production RTT20
FEC 0.977 and 12 wire losses, scaling 16/16 wire split, QUIC impaired-link/
RSS/wire gaps. The complete strongest-KCP objective remains active; remaining
bottleneck adaptation, enabled-pacing CPU/tail, FEC-off wire, security,
lifecycle, parser/resource and current-platform gates stay open. Evidence is
under [matched-startup](../evidence/kcp_leadership/2026-12-19/matched-startup/README.md).

## Parser and allocation-failure boundary checkpoint (2026-12-19)

Receive input now promotes contiguous data before recording its ACK, so an
allocation failure cannot leave an ACK for data stuck in the receive buffer;
malformed multi-segment batches are validated atomically before any state
change. FEC encoder storage reservation precedes group/policy updates, and new
decoder groups store their first shard before evicting or appending cached
groups, preserving existing recovery state on allocation failure. Debug381 and
ReleaseFast/official-C385 tests, the public authenticated FEC echo and all
audited hot layouts pass: Peer4992/Owner880/Encoder184/Context3584/Node64/
Registry48 keep every original member offset. No wire/frame/profile format
changes or default promotion are introduced, and this checkpoint makes no
performance claim. Full production lifecycle/platform, FEC adaptation/service,
security, current-platform and reference performance gates remain open. Evidence
is under [parser-boundaries](../evidence/kcp_leadership/2026-12-19/parser-boundaries/README.md).

## Runtime configuration pressure checkpoint (2026-12-19)

Expanded test-only pressure gates now cover live authenticated UDP MTU,
window, timing, minimum-RTO and ACK-policy changes with FEC off/on while
preserving partial stream reads, bidirectional delivery, endpoint counters and
configured session state. Receive-window growth allocation failure preserves
the caller buffer, queued and buffered data, and retries without leaks; stream
mode switching waits for empty receive queues and buffers. With a one-segment
send queue and no rate limit, backpressure deadline expiry, cancellation,
abort, shutdown and remote close all preserve the exact committed MSS prefix,
and a concurrent writer resumes byte-identically. Debug386 and
ReleaseFast/official-C390 tests, the public authenticated FEC echo and all
audited hot layouts pass; no production source, wire, profile or default
changed and no performance claim follows. Full production lifecycle/platform,
FEC adaptation/service, security, current-platform and reference performance
gates remain open. Evidence is under
[runtime-configuration](../evidence/kcp_leadership/2026-12-19/runtime-configuration/README.md).

## Compact authenticated datagram capacity checkpoint (2026-12-19)

Datagram capacity now follows the negotiated authenticated header format
instead of always subtracting the legacy 44-byte overhead: compact peers use
the 33-byte authenticated header/tag and admit 1247 payload bytes at MTU 1280,
while legacy peers and high-ID/pre-seeded-counter fallback retain 1236 bytes.
Real UDP tests verify an exact 1280-byte wire datagram, byte-identical echo with
FEC on/off, oversized rejection and compact/legacy predicate behavior. Debug388
and ReleaseFast/official-C392 tests, the public authenticated FEC echo and all
audited hot layouts pass; no wire framing, security, profile or default policy
changed and no performance claim follows. Full unreliable-datagram comparative
qualification and all remaining lifecycle/platform, FEC adaptation/service,
security, current-platform and reference performance gates remain open.
Evidence is under
[compact-datagrams](../evidence/kcp_leadership/2026-12-19/compact-datagrams/README.md).

## Cross-suite security vectors checkpoint (2026-12-19)

Independent Go handshake vectors now cover AES-128-GCM, AES-256-GCM and
ChaCha20-Poly1305 with default, datagram+FEC/stream-off, high-ACK/MTU and
asymmetric selected-server parameter cases; every HELLO/COOKIE/FINISH/ACCEPTED
byte and derived master matches, and the original fixture remains
byte-identical. A real authenticated UDP regression verifies every suite with
FEC off/on, stream and OOB delivery, tampered-record rejection through the
runtime authentication-failure counter and continued delivery. Debug390 and
ReleaseFast/official-C394 tests, the public authenticated FEC echo and all
audited hot layouts pass; no production source, wire, profile or default
changed and no performance claim follows. Expanded production security gates
and all remaining lifecycle/platform, FEC adaptation/service, current-platform
and reference performance gates remain open. Evidence is under
[security-vectors](../evidence/kcp_leadership/2026-12-19/security-vectors/README.md).

## Production reconnect and draining checkpoint (2026-12-19)

Real authenticated UDP reconnect coverage now verifies a fresh instance admitted
while the previous peer drains under `max_draining = 1`, rejection while a peer
drains with `max_draining = 0` followed by timer-driven recycling and reconnect,
and idle-timeout draining releasing peers and timer indexes before a fresh
connection transfers data. Debug393 and ReleaseFast/official-C397 tests, the
public authenticated FEC echo and all audited hot layouts pass; no production
source, wire, profile or default changed and no performance claim follows.
Expanded production lifecycle/platform and all remaining FEC adaptation/service,
security, unreliable-datagram, current-platform and reference performance gates
remain open. Evidence is under
[reconnect-draining](../evidence/kcp_leadership/2026-12-19/reconnect-draining/README.md).

## Unreliable datagram comparative qualification checkpoint (2026-12-19)

A real authenticated UDP OOB burst workload, pinned Go adapter OOB mode and
independent paired checker now qualify native and stock kcp-go unreliable
datagrams across loopback, RTT 20 ms, 1% loss, shared 10 Mbit/s, burst3 loss and
reorder5 with payloads 64/1024/1240 bytes. All 288 bursts and 18 paired rows
pass raw-log, bitmap, checksum, FEC-policy, queue, resource, relay and paired-
statistics checks; all 48 loopback bursts deliver completely, lossy conditions
retain measured delivery and crossing/unfavorable rows, native compact capacity
is verified at 1247 bytes versus Go 1240, and the explicit native benchmark
queue of 2048 slots / 4 MiB versus production default 32/64 KiB is recorded.
The matrix exposed and fixed active-reader staged-batch eviction during
concurrent stream polling: a new real UDP regression fails before the fix and
passes after it, hot layouts remain Peer 4992 / Owner 880 / Encoder 184 /
Context 3584 / Node 64 / Registry 48, and Debug394 plus
ReleaseFast/official-C398 tests and the public authenticated FEC echo pass.
Loopback completion speedups are 2.343 [1.525, 3.666] at p64, 1.536
[1.241, 2.560] at p1024 and 1.975 [0.929, 2.630] at p1240; CPU and RSS favor
native while wire overhead, API send cost and reorder/tail rows remain explicit.
No wire format, profile or default policy changed. Expanded production
lifecycle/platform, FEC default-path/adaptation service, expanded security,
matched-startup QUIC impaired-link/wire, enabled-pacing CPU/tail, bottleneck
adaptation, FEC-off wire overhead and current-platform reference performance
gates remain open. Evidence is under
[oob-comparison](../evidence/kcp_leadership/2026-12-19/oob-comparison/README.md).

## Adaptive congestion probing checkpoint (2026-12-20)

Congestion avoidance now probes with one-segment-per-ACK growth while smoothed
RTT stays within `max(2 ms, minimum_rtt / 3)` of the path minimum, backs off
and holds when queue delay persists, and keeps legacy fast/timeout recovery.
A bounded `smoothed_rtt + 40 ms` RTO cushion applies only with multiple records
in flight; adaptive state lives after the owned packet buffer, preserving all
audited hot layouts. Optional derived pacing now scales its effective window by
the negotiated FEC parity ratio so FEC wire bytes are budgeted correctly.
Debug398 and ReleaseFast/official-C402 tests, the public authenticated FEC echo
and unchanged layouts (Peer 4992 / Owner 880 / Encoder 184 / Context 3584 /
Node 64 / Registry 48) pass. The independent matched-startup QUIC checker
verifies 312 transfers / 26 paired rows with zero failures: impaired bulk
ratios improve from the previous matched-startup evidence to 0.915/0.905
(RTT20), 0.851/1.522 (burst3), 0.988/1.483 (loss1), 0.760/0.622 (rate10) and
2.269/5.021 (reorder5), while loopback remains 8/8 wins and echo p99 improves
or crosses without a proven loss. Retained gaps include rate10, small RTT20
bulk loss, crossing burst3/loss1 plain rows and FEC rate10 wire overhead.
Stock-Go production/scaling requalification, FEC default-path/adaptation
service, enabled-pacing CPU/tail, FEC-off wire, expanded security,
lifecycle/platform and current-platform reference performance gates remain
open. Evidence is under
[adaptive-congestion](../evidence/kcp_leadership/2026-12-20/adaptive-congestion/README.md).

## Stock-Go adaptive requalification checkpoint (2026-12-20)

The adaptive congestion default is requalified against pinned stock kcp-go at
matched startup 1/2. The independent production checker verifies 448 transfers
/ 28 paired rows with zero failures: bulk throughput is 11 proven wins, 0
losses and one crossing row (93/96 pair wins), with native lower CPU and RSS
in 28/28 rows, echo p50 lower in 16/16 rows and p99 medians lower in 14/16;
wire is lower in 12 and higher in 16 rows. The independent scaling checker
verifies 384 trials / 32 paired rows with zero failures: all 32 throughput
rows are proven wins (1.324-3.883, 248/256 pair wins), p50/CPU/RSS medians are
lower on 32/32 rows, p99 on 29/32 and wire splits 16/16. Fixed production
`1be3a2c0...` and scaling `e0918e1e...` binaries and manifests are recorded.
Retained costs include the crossing rtt20_loss1 plain/no-congestion bulk row,
16/28 wire losses, 2/16 echo p99 and 3/32 scaling p99 median costs. QUIC
rate10/FEC-wire gaps and FEC adaptation/service, enabled-pacing CPU/tail,
FEC-off wire, expanded security, lifecycle/platform and current-platform
reference gates remain open. Evidence is under
[stock-go-adaptive](../evidence/kcp_leadership/2026-12-20/stock-go-adaptive/README.md).

## Clean-link adaptive FEC parity checkpoint (2026-12-20)

Clean-qualified adaptive FEC now reduces full 10-data groups to one
retention-releasing parity and partial groups to the configured proportional
ratio even with multiple unacknowledged records; a separate bounded clean
report survives pending refresh queries while retransmission, multi-gap
reports, age and idle expiry restore full parity. Debug400 and
ReleaseFast/official-C404 tests, public echo and unchanged hot layouts pass.
All three independent checkers verify zero failures: QUIC 312 transfers/26
rows, production 448/28 and scaling 384/32. Production bulk is 11 proven wins,
0 losses and one crossing (94/96 pair wins), CPU/RSS 28/28, echo p50/p99
16/16, wire 13/15; FEC wire drops to 1.260-1.342 versus Go 1.428-1.492 on clean
rows. Scaling is 31 proven wins, 0 losses and one crossing (248/256 pair wins,
p50/CPU/RSS 32/32, p99 28/32, wire 16/16). QUIC FEC rows improve to loopback
4.745x, burst3 1.521x, loss1 1.569x, reorder5 4.748x, RTT20 0.982 crossing and
rate10 0.690 loss with wire 1.278 versus 1.059. Retained gaps: QUIC rate10
plain/FEC, RTT20 crossing, rtt20 FEC/no-congestion wire 1.432, production
plain/no-congestion loss1 crossing, scaling one crossing row and p99/wire
costs. Enabled-pacing CPU/tail, FEC-off wire, expanded security,
lifecycle/platform and current-platform reference gates remain open. Evidence
is under
[fec-clean-adaptation](../evidence/kcp_leadership/2026-12-20/fec-clean-adaptation/README.md).

## Queue-free accelerated probing checkpoint (2026-12-20)

Queue-free adaptive probing now grows threefold per round trip on measurable
paths (minimum RTT at least 5 ms, smoothed RTT within
`max(1 ms, minimum_rtt / 10)` of the minimum) while local sub-5 ms paths keep
one-segment-per-ACK probing; the configured 1/2 startup, delay reduction, wire
format and FEC defaults are unchanged. Clean receiver-report queries are
prefetched after 16 authenticated progress events while adaptation still
requires all 32 events and a fresh zero/single-gap report. Debug402 and
ReleaseFast/official-C406 tests, public echo and unchanged hot layouts pass.
Independent checkers verify zero failures: QUIC 312 transfers/26 rows,
production 448/28 and scaling 384/32. QUIC bulk is 10 wins and 2 losses:
loopback 4.415x/3.473x, RTT20 1.279x/1.339x, burst3 1.373x/1.976x, loss1
1.324x/1.998x and reorder5 3.156x/7.061x (plain/FEC), with rate10 plain 0.814
and FEC 0.688 remaining losses. Production bulk is 12 proven wins, 0 losses,
0 crossing and 95/96 pair wins with CPU/RSS 28/28, echo p50 15/16, p99 14/16
and wire 13/28; clean FEC wire is 1.287-1.299 loopback, 1.337 RTT20/cc and
1.333 loss1/cc versus Go 1.428-1.442. Scaling is 32/32 proven wins (1.457-3.831,
247/256 pair wins), p50/CPU/RSS 32/32, p99 28/32 and wire 16/32. Retained gaps:
QUIC rate10 plain/FEC and wire overhead, rtt20 FEC/no-congestion wire 1.432,
small production echo p50/p99 and scaling p99 costs, enabled-pacing CPU/tail,
FEC-off wire, expanded security, lifecycle/platform and current-platform
reference gates. Evidence is under
[queue-free-probing](../evidence/kcp_leadership/2026-12-20/queue-free-probing/README.md).

## Receive-batch ACK coalescing checkpoint (2026-12-20)

Reliable UDP receive batches now defer due ACKs until batch dispatch completes
and coalesce them into one authenticated datagram; each queued ACK retains its
arrival-time cumulative cursor and ACK-only batched datagrams preserve per-ACK
RTT sampling, retirement, fast-ack accounting, congestion growth and FEC
clean-link progress. Batch/delay ACK policy, mixed datagrams, single-packet
echoes, the OOB reader-pool path, wire format, profiles and defaults are
unchanged. Debug406 and ReleaseFast/official-C410 tests, public echo and
unchanged hot layouts pass. Independent checkers verify zero failures: QUIC
312 transfers/26 rows, production 448/28 and scaling 384/32. Production bulk is
12 wins/0 losses/0 crossing (96/96 pair wins), CPU/RSS 28/28, wire 20/28,
echo p50 14/16 and p99 13/16; all 12 bulk wire rows are lower (plain loopback
1.068 versus Go 1.085, RTT20 1.074-1.075, loss1 1.087-1.090; FEC loopback
1.258-1.296, RTT20/cc 1.314, loss1/cc 1.313) and bulk CPU drops substantially.
QUIC bulk is 10 wins and 2 losses: loopback 5.160x/3.925x, RTT20
1.329x/1.293x, burst3 1.346x crossing/1.981x win, loss1 1.265x/1.970x and
reorder5 3.367x/6.845x; rate10 remains 0.819/0.692 losses with unchanged
wire, and non-rate10 bulk wire improves (RTT20 plain 1.074 versus 1.057, FEC
1.315 versus 1.057). Scaling is 30 wins/0 losses/2 crossing (246/256 pair
wins), p50/CPU/RSS 32/32, p99 30/32 and wire 16/32 with all 16 FEC rows lower.
Retained gaps: rate10 plain/FEC, plain echo wire and small echo p50/p99 costs,
scaling isolated plain crossing rows and p99 costs, enabled-pacing CPU/tail,
FEC-off wire, expanded security, lifecycle/platform and current-platform
reference gates. Evidence is under
[ack-batching](../evidence/kcp_leadership/2026-12-20/ack-batching/README.md).

## Default-FEC service and loss adaptation checkpoint (2026-12-20)

A real authenticated UDP default-FEC 10+3 service test now verifies clean-link
qualification and parity reduction on 512 KiB echo transfers, then drops four
consecutive client records during an 8 KiB transfer and requires byte-identical
delivery through ARQ retransmission, increased retransmission counters and loss
of adaptive clean eligibility. A following exact 10-shard group must emit
exactly 3 parity shards, verifying full configured parity restoration after
loss. Debug407 and ReleaseFast/official-C411 tests, public echo and unchanged
hot layouts pass. This is a test-only qualification checkpoint: no production
source, wire format, profile or default changed and no performance claim
follows. Remaining gates include QUIC rate10 plain/FEC and plain echo wire,
enabled-pacing CPU/tail, broader FEC service/loss matrix, expanded security,
lifecycle/platform and current-platform reference qualification. Evidence is
under [fec-service](../evidence/kcp_leadership/2026-12-20/fec-service/README.md).

## Current official ikcp reference requalification checkpoint (2026-12-20)

The same-driver official ikcp comparison harness now compiles against the
shared OOB-capable workload (unsupported OOB interface methods) and bounds the
client's post-workload teardown wait to 250 ms so seeded final-ACK loss cannot
turn teardown into a 30 s timeout; the first failed run and its 170 completed
trials are preserved. Independent checkers verify 480 trials across the 8-pair
core matrix (224/14 rows) and 16-pair followups for rtt20 bulk, rtt20_loss1
bulk and loopback echo. Loopback bulk immediate remains a proven core gain
(1.0539, 7/8); rtt20 echo64 immediate is a small proven win (1.0058, 6/8).
The core loopback echo1024 immediate loss did not repeat in a 16-pair followup
(1.0001 crossing); rtt20_loss1 bulk batch followup is a proven win (1.0187,
12/16); rtt20 and rtt20_loss1 bulk immediate/batch retain crossing intervals
with small median deficits (0.9643-1.0017 core; 0.9792-1.0187 followups).
Loopback bulk batch and all other echo rows cross parity under high host load.
No production source, wire, profile or default changed; remaining production/
QUIC/pacing/security/lifecycle and broader service gates stay open. Evidence
is under
[ikcp-requalification](../evidence/kcp_leadership/2026-12-20/ikcp-requalification/README.md).

## Expanded security and platform qualification checkpoint (2026-12-20)

Real authenticated UDP tests now verify tampered ACK/close/OOB records (FEC
off/on) leave client send/receive state, close state and OOB counts unchanged
while failure counters advance and delivery continues; valid encrypted records
from a wrong source address are rejected before delivery; and a runtime
authentication-failure budget of 2 rejects the following valid record without
delivering OOB or advancing the peer context count. Platform tests verify Linux
loopback interface binding by name and index with FEC off/on, missing-interface
rejection and IPv6 wildcard FEC connect/echo/close lifecycle. Debug412 and
ReleaseFast/official-C416 tests, public echo and unchanged hot layouts pass.
This is a test-only qualification checkpoint: no production source, wire,
profile or default changed and no performance claim follows. Remaining gates
include QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail,
broader FEC service/loss matrix and further expanded security/lifecycle/platform
qualification. Evidence is under
[security-platform](../evidence/kcp_leadership/2026-12-20/security-platform/README.md).

## Zero clean full-group FEC parity checkpoint (2026-12-20)

Clean-qualified full 10-data FEC groups now emit zero parity because the
receiver knows the configured shard count and compacts on all systematic data
shards; clean partial groups emit one retention-releasing parity announcing
their real data count instead of the configured proportional ratio. Raw,
unqualified, multi-gap, stale, retransmitted and non-adaptive paths retain
configured full parity; acknowledged non-clean groups retain one parity.
Debug412 and ReleaseFast/official-C416 tests, public echo and unchanged hot
layouts pass; independent checkers verify zero failures: QUIC 312 transfers/26
rows, production 448/28 and scaling 384/32. Production FEC wire improves to
loopback 1.167-1.175 (prior 1.258-1.296), RTT20/cc 1.268 (prior 1.314) and
loss1/cc 1.277 (prior 1.313) versus Go 1.428-1.447; production bulk is 11 wins,
0 losses, one crossing (rtt20_loss1 plain/no-congestion 1.059 [0.981,1.662],
5/8), CPU/RSS 28/28, echo p50 15/16, p99 14/16 and wire 20/28. QUIC bulk is 10
wins/2 losses: rate10 plain 0.821 and FEC 0.738 (improved from 0.692) with FEC
wire 1.176 (prior 1.269) versus QUIC 1.056; other FEC wire rows improve to
loopback 1.182, RTT20 1.268 and loss1 1.277. Scaling is 29 wins/0 losses/3
crossing (244/256 pair wins), p50/CPU/RSS 32/32, p99 31/32, wire 16/32 with
all 16 FEC wire rows lower. Retained gaps: rate10 plain/FEC, production
crossing row/echo p50-p99/plain echo wire, scaling small-N crossings/p99,
enabled-pacing CPU/tail, broader FEC service/loss matrix and expanded
security/lifecycle/platform gates. Evidence is under
[fec-zero-full](../evidence/kcp_leadership/2026-12-20/fec-zero-full/README.md).

## Multi-peer lifecycle and platform matrix checkpoint (2026-12-20)

Real authenticated UDP lifecycle tests now cover FEC off/on crossed with
broadcast/per-connection notification policies: four concurrent peers exchange
data, close gracefully while draining, admit and complete a fresh connection
during draining, and release all peers/timers/pending/accepted state with five
accepted connections; two concurrent peers idle-timeout and drain to full
release while stale handles reject writes. The default-FEC service loss test
also suppresses feedback-query pings during the injected loss window so its
full-parity restoration assertion is deterministic. Debug414 and
ReleaseFast/official-C418 tests, public echo and unchanged hot layouts pass.
This is a test-only qualification checkpoint: no production source, wire,
profile or default changed and no performance claim follows. Remaining gates
include QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail,
broader FEC service/loss matrix and further expanded lifecycle/platform and
security gates. Evidence is under
[lifecycle-matrix](../evidence/kcp_leadership/2026-12-20/lifecycle-matrix/README.md).

## Pacing hot-path and rate-cache checkpoint (2026-12-20)

Optional pacing now mirrors the reservation bucket into the actual-send budget
while no queue has diverged them, conservatively merges both budgets after a
drained queue, skips full/backward bucket refill arithmetic, caches raw
window/FEC/RTT/limit/MTU rate inputs, uses native 64-bit derived-rate division
with an exact 128-bit fallback, and precomputes worst-case FEC reservation
requirements; default pacing, wire format, profiles, startup and hot layouts
are unchanged. The shared QUIC workload's OOB collector timeout check is
transport-agnostic so `build-kcp-quic-bench` compiles. Debug416 and
ReleaseFast/official-C420 tests, both public echo examples and unchanged hot
layouts pass; independent checkers verify zero failures: paired old/new
enabled scaling128, enabled scaling512, QUIC auto312/26 rows and QUIC
1.25 MB/s cap312/26 rows. Paired old/new throughput/p50 rows all cross under
host load 37; CPU has seven crossings and one N1 FEC shared loss, retired
instructions are 0.993-0.995 plain and 1.004-1.014 FEC, and enabled pacing
still adds 1.7-2.9% user instructions over disabled. The 512-transfer enabled
matrix improves to throughput 1 win/2 losses/29 crossing (previously 1/5/26),
p50 4/2/26 (previously 1/9/22), p99 1/2/29 (previously 1/3/28), CPU 0/6/26
(previously 0/10/22), RSS 0/9/23 and wire 32 crossing; retained costs include
six CPU losses, N256 isolated FEC throughput 0.942 [0.910, 0.999], and open
enabled CPU/tail closure. QUIC auto bulk is 8 wins/2 crossings/2 losses
(loopback 3.399x/3.207x, RTT20 1.200x/1.231x, burst3 plain 0.934 crossing/FEC
1.517x, loss1 plain 1.241 crossing/FEC 1.375x, reorder5 3.508x/7.259x, rate10
0.954/0.797 losses); the opt-in 1.25 MB/s cap still limits high-capacity links
and wins reorder5 3.508x/3.237x. Retained gaps: enabled-pacing CPU/tail,
QUIC rate10 plain/FEC and burst3 plain, plain echo wire, broader FEC
service/loss matrix and expanded lifecycle/platform/security and
current-platform reference gates. Evidence is under
[pacing-hot](../evidence/kcp_leadership/2026-12-20/pacing-hot/README.md).

## Delay-based slow-start exit checkpoint (2026-12-20)

Congestion-controlled slow start now exits into additive avoidance when
smoothed RTT exceeds `minimum_rtt + max(4 ms, minimum_rtt)` with a sampled
nonzero minimum RTT, recording `ssthresh = cwnd`, disabling probing, resetting
the additive increment and keeping the current window; standard 1/2 startup
behavior, wire format, profiles, startup defaults and hot layouts are
unchanged. Debug417 and ReleaseFast/official-C421 tests, both public echo
examples and unchanged layouts pass; independent checkers verify zero failures:
paired impaired old/new160 (startup10/128 derived pacing), QUIC auto312/26 rows
and QUIC cap312/26 rows. Paired rate10 improves plain 1.034 [1.028, 1.040]
8/8 (retransmits 15 -> 0, wire 1.132 -> 1.095, lower CPU) and FEC 1.448
[1.092, 2.099] 8/8 (retransmits 28.5 -> 0, wire 1.346 -> 1.187); loss1 FEC is
a 7/8 win 1.015 [1.004, 1.139] while other impaired rows cross parity (rtt20
FEC 0.988 [0.977, 1.008], reorder5 plain 0.912 [0.774, 1.402]). QUIC auto bulk
is 9 wins/1 crossing/2 losses: loopback 3.345x/3.950x, RTT20 1.215x/1.240x,
burst3 plain 0.997 crossing/FEC 1.547x, loss1 1.452x/1.764x (7/8), reorder5
3.560x/6.532x, and rate10 improves from 0.954/0.797 to 0.985 [0.978, 0.993]
plain and 0.922 [0.916, 0.927] FEC but remains loss; auto CPU is 16/10,
p50 7/7, p99 4/10 and RSS/wire 26/26 losses versus QUIC. The opt-in cap keeps
high-capacity limits and reorder5 wins 3.855x/3.813x, with CPU 4/16/6 and
RSS/wire 26/26 losses. Retained gaps: default-startup pacing-disabled rate10,
plain/FEC wire overhead (rate10 1.095/1.185 versus QUIC 1.056), burst3 plain
crossing, reorder5 plain retransmissions/tail, enabled-pacing CPU/tail,
broader FEC service/loss and expanded lifecycle/platform/security and
current-platform reference gates. Evidence is under
[slow-start-delay-exit](../evidence/kcp_leadership/2026-12-20/slow-start-delay-exit/README.md).

## Clean zero-gap partial-group FEC parity checkpoint (2026-12-20)

Clean-qualified zero-gap partial FEC groups now emit zero parity, while
single-gap clean partial groups retain one retention-releasing parity and
multi-gap/unqualified/stale/raw/non-adaptive paths retain configured parity;
receiver systematic delivery and bounded expiry/eviction storage are verified.
Debug417 and ReleaseFast/official-C421 tests, both public echo examples and
unchanged hot layouts pass; independent checkers verify zero failures:
production 448/28, scaling 384/32, QUIC 312/26 and paired old/new FEC echo
80/5. Production bulk is 11 wins/0 losses/1 crossing (93/96 pair wins), CPU/RSS
28/28, echo p50 16/16, p99 14/16 and wire 20/28; FEC bulk wire is 1.200-1.229
loopback, 1.269 RTT20/cc and 1.278 loss1/cc versus Go 1.428-1.447. Scaling is
30 wins/0 losses/2 crossing (246/256 pair wins, p50/CPU/RSS 32/32, p99 27/32,
wire 16/32, all 16 FEC wire rows lower). QUIC bulk is 10 wins/2 losses (rate10
plain 0.814, FEC 0.731); FEC echo64 wire improves to RTT20 7.664, loss1 8.066,
rate10 7.669 and reorder5 8.233 (prior 8.319/8.567/8.287/8.990). Paired
old/new echo cuts FEC wire 7.5%/4.1%/7.7% on RTT20/loss1/rate10 with 8/8 wins
and unchanged retransmissions; latency medians and loopback full-group wire
cross parity. Retained gaps: rate10 plain/FEC, QUIC wire/RSS, plain echo wire,
production crossing/echo p99, scaling small-N crossings/p99, enabled-pacing
CPU/tail, broader FEC service/loss matrix and expanded lifecycle/platform/
security and current-platform reference gates. Evidence is under
[clean-partial-zero](../evidence/kcp_leadership/2026-12-20/clean-partial-zero/README.md).

## Holding the congestion window when delay ends probing (2026-12-20)

The first delay crossing disables probing and holds the current window.
The sender resumes additive congestion growth when the queue drains.
The window regression, authenticated FEC echo, official C interop and
six hot layout comparisons pass. The first ReleaseFast FEC service test
failed and its same-seed repeat passed.

The old/new bulk screen and repeat verify 416 transfers. The capped FEC
repeat gains 3.4% at 512 KiB and 2.4% at 2 MiB with intervals above
parity. The initial RTT20 plain loss crosses parity in the repeat.
The N1 shared FEC scaling loss also crosses parity in its 16-pair repeat.
Stock kcp-go scaling verifies 384 transfers with 30 throughput intervals
above parity. The 312-transfer QUIC suite still has default capped bulk
ratios of 0.830 plain and 0.753 FEC. The Linux/aarch64 requirement
continues to include bottleneck contention, paced and unpaced resource
costs, and expanded lifecycle, security and reference gates.
[Capped-link trace and qualification](../evidence/kcp_leadership/2026-12-20/rate10-window-attribution/README.md)

## Shared bottleneck and conservative window growth (2026-12-21)

Two authenticated UDP flows now have a reproducible shared-FIFO
competition qualification with solo, QUIC-only, late-start and aligned
data-start controls. The audit verifies actual forwarding and byte
receipts. The additively growing controller improves the overlap wire
share in all four aligned profiles. Plain unpaced is 35.5% from 15.2%,
and paced FEC's full-transfer goodput ratio is `1.093 [1.069, 1.112]`.
The late-start plain loss reverses in the 16-pair repeat. The unpaced
2 MiB capped plain row retains higher retransmission counts despite
a crossing throughput interval. This is one 20 ms / 10 Mbit/s shared
bottleneck qualification. The broader pacing, fairness, service,
security, resource and reference requirements remain active.
[Shared-bottleneck evidence](../evidence/kcp_leadership/2026-12-20/shared-bottleneck/README.md)

## Bandwidth-step recovery and matched-flow pacing (2026-12-21)

The real UDP fixture now qualifies a scheduled shared link, replaying
capacity across packets that span a transition. It retains both peer
receipts and checks phase-specific utilization, recovery, queue wait
and sharing against KCP and QUIC. The paced KCP/QUIC mix still retains
an overlap share gap as capacity changes. Two delivery-rate prototypes
and their positive and negative results are archived. The 16-pair
mixed plain repeat has crossing intervals for first-flow throughput,
queue wait and up-step utilization. Broader congestion adaptation,
service, resource and reference requirements remain open.
[Bandwidth-step qualification](../evidence/kcp_leadership/2026-12-21/rate-step/README.md)

## Timeout recovery with an original-send echo (2026-12-21)

Matching the first timed-out segment's sequence and original timestamp
lets the controller restore its reduced threshold after the old flight
retires. The wraparound regression covers both an original echo and a
retry echo. The compact implementation preserves the existing 16-byte
adaptive trailer. Its held-ACK workload gains 13.1% plain throughput
in sixteen pairs, with a crossing interval for FEC. Existing retry
deadlines remain in effect. In the compact mixed repeat, KCP goodput
gains 17.6% plain and 10.4% FEC, and the common forward span shortens in
both profiles. Redundant retransmissions under delayed ACKs, broader
congestion adaptation and the remaining service, resource, security
and reference requirements stay open.
[Synchronized trace and qualification](../evidence/kcp_leadership/2026-12-21/ack-clock/README.md)

## Spaced timeout retries on queued paths (2026-12-21)

The first timeout retries immediately and bounds spacing for later
unconfirmed first retries to 60 ms. A matching retry echo removes the
spacing and gap evidence bypasses it. The regression covers sequence
and timer wrap and consistency between check, update and flush.

Held-ACK plain/FEC retry medians fall from 51.5/40 to 21.5/24.5.
The actual forward outage lowers FEC retries from 89.5 to 44.5 and
both throughput intervals cross parity. Reverse-loss plain gains 3.5%.
The paced contention repeat also lowers retry counts. The alternate-CPU
capped repeat crosses parity in both profiles. The 16-byte adaptive
trailer, 427 Debug tests, 431 ReleaseFast and official interop tests,
and fixed reference gates pass. Default single-flow rate10 and the
broader pacing, service, security and resource requirements remain open.
[Timeout spacing evidence](../evidence/kcp_leadership/2026-12-21/rto-probe/README.md)

## Default capped single-flow idle attribution (2026-12-21)

The shared-UDP fixture drains admitted datagrams at teardown and
records its monotonic origin for constant-rate links. The UDP
regression reproduces a previously unforwarded control record.
At RTT20 and 10 Mbit/s, the default sender traces tie idle time to
congestion-window credit. Optional derived pacing nearly fills the
link after 150 ms in the same 2 MiB workload, with completion goodput
still below fixed QUIC for both profiles. The extra additive-credit
candidate records crossing goodput intervals in all 14 paired rows
and was withdrawn. Default capped throughput and the pacing, service,
security and resource requirements remain open.
[Replayed idle traces and audited pairs](../evidence/kcp_leadership/2026-12-21/solo-idle/README.md)

## Independent reverse-link serialization control (2026-12-21)

The real UDP fixture independently serializes directions when requested
and audits concurrent forwarding and shared queue admission. Across
160 verified transfers it localizes much of the long default capped gap
to reverse ACK wait. The 2 MiB duplex default plain/FEC goodput ratios
to fixed QUIC remain 0.958/0.947. Another 96 transfers cap pacing at
9.6 Mbit/s. The cap lowers shared-link ACK queueing and prevents duplex
plain drops in eight pairs, with lower goodput and higher CPU.
Native pacing, startup, shared-link goodput and the full service,
security, reference and resource gates remain open.
[Independent-direction and pacing-ceiling evidence](../evidence/kcp_leadership/2026-12-21/duplex-cap/README.md)

## Narrow paced wire-burst screen (2026-12-21)

The candidate separates FEC output reservation from the wire burst.
One-MTU encrypted FEC service, two-MTU key updates and independent
wire-budget tests pass. Across 320 audited solo transfers, derived
two-MTU pacing smooths one-millisecond ingress but causes duplex losses
and higher retransmits. An identical 10 Mbit/s ceiling for both arms
removes duplex drops. It improves shared plain ACK queueing at a paired
CPU cost of 29%. In 32 real-outage transfers the FEC throughput gain
coexists with a plain throughput loss. The candidate was withdrawn
and the exact runtime and fixture patch is retained. Startup rate,
pacing costs, contention and the other accepted gates remain open.
[Audited wire-burst results](../evidence/kcp_leadership/2026-12-21/wire-burst/README.md)

## Paced ACK growth and isolated FEC reservation (2026-12-21)

The startup controls add 320 audited real UDP transfers. Each narrow
plain duplex trace still probes at its first admission drop. One
segment per advancing ACK lowers duplex plain retries and shared
plain ACK wait, with higher startup idle and shared short-transfer
throughput losses. The ten-MTU FEC control's real-outage throughput
interval crosses parity, while CPU rises 6.9%. Both alternatives
remain experimental. Startup, pacing, rate10 parity and the original
functionality and resource gates remain open.
[Source-isolated trace and paired audits](../evidence/kcp_leadership/2026-12-21/startup-growth/README.md)
