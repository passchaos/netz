# Bounded early retransmission candidate

The active strongest-KCP goal retains its full Linux/aarch64 scope. This
candidate starts at `78b61005b` and targets impaired bulk throughput/recovery.
It remains experimental until the full fixed-binary qualification passes.

## Mechanism

Core `Config.early_retransmit` is false by default. The runtime exposes an
initial `Options.early_retransmit` switch (true in the experimental candidate).
With it enabled, a flush that admits no new send segments may retransmit on
one valid gap ACK. This includes a full send window with queued application
data; checking an empty send queue would incorrectly exclude that case.
Fast/early sends set a sentinel in the existing fast-ACK counter so additional
ACKs cannot repeat that retry before RTO. A timeout clears the sentinel and
keeps the established backoff and half-range bounds. Fast/early retries reset
the segment RTO to the current RTT estimate, avoiding an old inflated value.
Early retransmissions use the existing fast-retransmit counter and congestion
response. ACK validation, timestamp protection, packet framing, encryption,
FEC and output commitment rules retain their contracts.

## Initial evidence

Pinned kcp-go `f7d332cad5a5abc5ded9bc02f89f81803ffff866` uses early retries
when its flush adds no new segments and suppresses repeated fast/early retries
until RTO. The preceding native burst3 bulk qualification had 12.5 client
retransmits versus Go 10.5. Its native MTU reservation is also more conservative;
that separate compatibility issue is not changed by this candidate.

Debug 324/324 tests and public encrypted FEC echo pass (`logs/debug-wiring.log`).
Focused tests cover queued full windows, new-data exclusion, freshly stamped
ACK duplicates, clock wrap, timeout recovery, disabled policy/fast resend,
retry limits, and propagation of both public flag values into each peer.
ReleaseFast Peer 4960, Encoder 176 and Owner 848 and all original direct offsets
match baseline (`layout-initial.json`). The first cross-mode Debug/Release
comparison saw the Debug container layout difference; the saved same-mode
Debug comparison passes (`debug-layout.json`, `debug-layout-attempt.json`).
The initial failed test used old timestamps to expect a repeated fast retry;
its failure is retained in `logs/debug-initial.log` and the corrected valid
later-segment ACK test passes.

Frozen v1 production SHA256:
`f176362a0c57d294efe6c549a9baffcae579cf30a5582ca33c7f35c843466bd9`.
Frozen v1 scaling SHA256:
`820055ba5319134289b6b2064e5a350bac2500b8773ce868ecb7ec7804c44b78`.
All source patches, new files, dependency revisions and unchanged workload
sources are retained in the manifests. `probe.py` alternates baseline,
candidate and pinned Go on four impaired bulk conditions, retaining every
raw result/failure; these four-pair probes do not establish qualification.

## Rejected v1 probe

All 48 exploratory transfers pass byte/completion checks. Immediate one-gap
retry is rejected: reorder5 candidate/baseline throughput is 0.6850, median
wire rises 1.6324 to 2.1760 and client retransmits 25.5 to 101. Burst3 throughput
ratio is 0.8697 and retransmits 12 to 16; loss1 has an uncertain 1.1193 median
and RTT20 0.9895. `probe-v1/results.json` and `logs/probe-v1.log` retain every
alternating baseline/candidate/Go transfer, failure list, binary/source hash
and shared-host load. These four-pair results reject the candidate rather than
establish a qualified ranking.

## RTT-aware v2 probe

All 48 transfers pass. The RTT plus max(two variances, half interval) gap
boundary substantially improves burst3 (candidate/baseline throughput 1.3762,
median retransmits 0 vs 13.5) and loss1 (1.4512). Reorder5 remains 0.8915 and
wire 1.7100 vs 1.6614; this candidate is not adopted. Production/scaling hashes
are 82fc4527ceec45eb09eb4894c3e4e45801b1412cd9c392b4ce5a792bc0ae2c18 /
622199c2a0371b33bd1bc3fb6361e236399b3beb32856a7fb96ca7908871021a.
`check` and `update` now share gap deadlines, with cancellation on ACK progress
and no deadline from an unmatched/unsampled future-time ACK. Debug 326 tests
and the public echo pass. All source inputs stayed unchanged during build,
and ReleaseFast layout matches baseline. The original ordinary-RTO `update`
path can still wait for the next periodic flush after `check` returns the RTO;
the next candidate adds a direct regression for that case.

## Precise deadline v3 candidate

The regression reproduces the RTO mismatch: data sent at 5 ms has RTO 205 ms,
`check(200)` returns 205 but `update(205)` originally sends nothing before the
periodic 210 ms flush. The failed 326/327 run remains in
`logs/debug-v2-rto-regression.log`. With the policy enabled, ordinary retry
expiry now drives full update even without an RTT sample or fast retransmit;
due ACKs are included in that full flush. Raw core defaults still use the
original policy. The gap wait now uses RTT plus max(three variances, one
interval), clipped before an earlier RTO. Its timer is canceled by ACK progress
and repeated gap retries remain suppressed until RTO.

Debug 327/327 tests and public authenticated FEC echo pass in
`logs/debug-v3.log`. The source snapshot for the pending optimized build is
`build-inputs-v3.json`; no source edits are made during that build. The next
probe also includes the bandwidth-limited condition to check congestion costs.

## v3 preliminary performance

All 60 five-link FEC bulk triples pass. Candidate/baseline throughput medians
are RTT20 0.9751, burst3 1.3632, loss1 1.3304, reorder5 1.5177 and rate10 1.0012.
Reorder5 wire falls 1.6312 to 1.4684 and retransmits 27 to 8. Burst3 has zero
median retransmits and wire 1.4359 vs baseline 1.5018. RTT20 remains unfavorable
and rate10 crosses; these four-pair probes are not a final qualification.
Production/scaling hashes are
3fb5f5e863cead94c93a76b4f7098cf14df67e1af561bc74218b40fe8d00e468 /
1eee2f2cb5a554b63939de90ecc75ec96658c633bed48661a1e10064d19948a6.
A separate FEC-off probe tests whether the new default has a cost on that path.
`probe-on.py` retains the exact original FEC-on driver for v1/v2/v3; subsequent
probes store their driver source and requested FEC mode directly in results.

## v3 non-FEC tradeoff

All 60 non-FEC triples pass. Candidate/baseline throughput is RTT20 0.9777,
burst3 0.9704 (crossing), loss1 0.9078, reorder5 1.6005 and rate10 0.9997
(crossing). Reorder5 wire improves 1.1829 to 1.1045 and retransmits 34 to 3;
loss1 retransmits improve 7.5 to 5 while its extra waiting reduces throughput.
This default is not adopted. `probe-v3-fec0/results.json` retains the exact
driver, source/binary hashes, all trials and failures. The next candidate
separates lower-layer/FEC grace from measured RTT variance so stable non-FEC
loss can recover promptly without discarding the reorder gains.

## Independent recovery grace v4 candidate

Core `reorder_grace_ms` supplies an explicit 0..5000 ms lower-layer recovery
margin; the runtime uses 10 ms with negotiated FEC and 0 without FEC. The
sampled RTT variance still contributes three variances on both paths. This
keeps v3's FEC recovery margin while stable non-FEC links avoid its compulsory
one-interval delay. No-gap scans skip unnecessary deadline arithmetic. The
public endpoint flag and both runtime grace values have regression coverage;
stable-gap tests separate RTT variance and lower-layer grace. Debug 328/328 and
public authenticated FEC echo pass (`logs/debug-v4.log`), and the same-mode
Debug layout is unchanged (`debug-layout-v4.json`). Optimized v4 build inputs
are frozen in `build-inputs-v4.json`.

Frozen v4 production/scaling hashes:
d8111402dfe9f7a54023becb75191743e2f6b452ce8dd16c115a5dabc20e05c7 /
49fa824ce489f57f656d198fe62f52d39834cbe4faf78e4d37412bf072ecf47e.
The optimized layout passes all original offsets (`layout-v4.json`) and every
source hash stayed unchanged during build. Both five-link non-FEC and FEC
triple probes run serially; their commands and exit codes are kept in
`probe-v4-runs.json`, with complete driver sources retained by each result.

## v4 two-path probe

Both 60-transfer triples pass. FEC candidate/baseline throughput is RTT20
0.9937, burst3 1.2517, loss1 1.2978, reorder5 1.6875 and rate10 0.9372. The
non-FEC medians are 0.9938, 1.0177, 1.0618, 0.9318 and 0.9223 respectively;
non-FEC reorder5 wire rises 1.2030 to 1.2399. Stable loss recovery improves but
the non-FEC reorder cost remains, so v4 is not adopted. Both result sets and
all raw triples remain. The next candidate retains one interval of additional
reorder tolerance only when sampled variance exceeds a single clock tick;
its runtime FEC path (10 ms explicit grace with 10 ms interval) keeps the
same mathematical margin as v4.

## Jitter-aware v5 candidate

A variance above one millisecond retains one full interval of reorder grace;
zero/one-tick variance keeps its measured three-variance margin. Explicit FEC
recovery grace remains 10 ms. The FEC runtime formula is therefore identical
to v4; the non-FEC formula combines stable-loss recovery with extra protection
for measurable reorder jitter. Tests cover 0/1/2 ms variance and Debug 329/329
plus the public echo pass (`logs/debug-v5.log`). The next two-path experiment
uses eight alternating triples per condition, preserving all prior outcomes.

V5 ReleaseFast/official-C regression passes 333/333 tests and both peers build
(`logs/release-tests-v5.log`); all source hashes remained unchanged. Optimized
hot-state offsets match (`layout-v5.json`). Frozen production/scaling hashes:
d66cc14cbbf849f8bd225c50a86b41f1150bba66ff1f226e4172884d438c7d03 /
1e753e614b0f555dd1ff12868e518d9ea02466f86a86554d3cd39dd7f0b77366.
Both eight-pair five-link probes run serially and retain their full commands
and exit codes (`probe-v5-runs.json`). Their individual results include the
complete driver, fixed binary/source manifests, policy and process receipts.

## Eight-pair v5 findings

All 240 two-path triples pass. FEC candidate/baseline throughput medians are
RTT20 0.9943, burst3 1.2518, loss1 1.1629, reorder5 1.5855 and rate10 0.8988.
Non-FEC medians are 1.0021, 1.0101, 1.0244, 0.9278 and 0.9581. The non-FEC
reorder regression remains significant and the candidate is not adopted.
Every rate10 relay round has zero queue drops in baseline, candidate and Go,
yet native retransmits remain: FEC candidate median 6.5 vs baseline 3.
The existing per-segment timeout may retain an old smaller RTT estimate after
validated ACKs increase the session RTO. The next candidate computes one
effective timeout shared by selection, check and update, preserving backoff
and raw default semantics. All prior complete raw triples remain retained.

## Adaptive in-flight timeout v6 candidate

Validated ACKs can increase the current session RTO after a segment entered the
window. The enabled policy now uses an effective timeout that preserves the
segment's existing budget/backoff and adds any increase from the current RTO.
Flush selection, retry preparation, gap clipping, check and update all use
that same timeout. Timeout backoff starts from at least the newer estimate;
raw defaults retain their original semantics. A public check/update regression
uses a validated RTT sample to extend an in-flight deadline from 25 to 26 ms
and verifies that update honors that extension. Debug 330/330 tests and the
public authenticated FEC echo pass (`logs/debug-v6.log`).

Frozen v6 production/scaling hashes:
7d80c2ce8f87d08787b9097d5b634879216f918cd8d33111743b7e9e14b9da42 /
f68afcfb6e6c42ded9e86b0735776b10eb2ab2b328f0b450acfe66e35f795d3b.
Optimized field offsets match baseline (`layout-v6.json`), source inputs stay
unchanged during build, and `probe-v6-runs.json` retains both serial commands.

## Eight-pair v6 findings

All 240 triples pass. Non-FEC candidate/baseline throughput is RTT20 1.0103,
burst3 1.0272, loss1 1.0127, reorder5 0.9158 and rate10 1.0663. FEC medians
are 1.0007, 1.3025, 1.1836, 1.8562 and 1.0797 respectively. Rate10 FEC median
retransmits fall 9 to 0.5; reorder5 FEC falls 30 to 1. The remaining non-FEC
reorder regression is significant, so v6 is not adopted. Historical minimum
validated RTT is added next to distinguish persistent delay inflation from
one-tick variance rounding, while keeping stable-link recovery prompt.

## Validated RTT history v7 candidate

A bounded u16 minimum RTT tracks only matched, valid RTT samples. Persistent
smoothed RTT inflation beyond one tick or 1/16 of that floor retains an
interval of reorder grace even when integer variance rounds down. Stable
same-latency one-tick samples retain their smaller margin. FEC's 10 ms grace
and the existing variance margin remain intact. Tests distinguish identical
current RTT/variance with different valid histories, and runtime unmatched/
future/duplicate ACK tests include the new minimum estimate. Debug 331/331
and public authenticated FEC echo pass (`logs/debug-v7.log`); same-mode hot
sizes/offsets remain unchanged (`debug-layout-v7.json`). The u16 history fits
existing inline state padding, without increasing Peer size.

Frozen v7 production/scaling hashes:
9d38565b0bdba7bdaf8f288058f7741030446640c3f626d0240e34587161999b /
92c3c0f19787340ad0007d3b4439a3e4589a82bbcda7ae7835bcd4a09ed457bb.
Optimized all-member layout passes (`layout-v7.json`), source input hashes stay
unchanged during build, and `probe-v7-runs.json` retains serial two-path commands.

## Eight-pair v7 evidence

All 240 triples pass. Non-FEC candidate/baseline medians are RTT20 0.9939,
burst3 1.0227, loss1 1.0261, reorder5 1.0508 and rate10 0.9945; its earlier
significant reorder regression does not repeat, while the small clean-link
cost remains. FEC medians are 1.0152, 1.2541, 1.2582, 1.8263 and 1.0274.
FEC burst3 retains a slow sample and its interval crosses; reorder5 has a
strong positive interval. All slow/negative records remain for full matrix
and sixteen-pair followup. This candidate proceeds to complete qualification;
no industry-leading or completed-goal claim is established by these probes.
