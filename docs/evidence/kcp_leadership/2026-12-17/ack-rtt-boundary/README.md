# ACK sampling and selected transmission boundaries

Starting checkpoint: `5cb7c8ad001aae0a7d45e5cd80f675ed0ad87e37`.
The previous turn completed commit/pull/reverification/push and full fixed
qualification; it was progress. The complete strongest-KCP objective stays
active. Fixed `ack-rtt-baseline` peers preserve its exact source and identity.

## Reproduced behavior

ACK input previously sampled RTT before matching the sequence against the
send buffer. Future, retired and repeated selective ACKs could change estimates.
Cumulative UNA could remove a valid match before lookup, requiring the match
to be captured first. A future high ACK could also mask a valid fast-ACK signal.

PUSH and retransmission counters previously changed before packet packing.
If packing first flushed an earlier packet and that output failed, a following
unpacked segment could incorrectly appear transmitted. Its ACK and cumulative
UNA could then affect unsent data. The exact baseline sources and failed logs
retain 268/276 tests (eight failures) and 268/278 (ten failures).

## Repair and protection

The receive module snapshots ACK membership and the acknowledged prefix in one
bounded pass before retirement. RTT requires a matching selected transmission.
The untransmitted suffix bounds valid cumulative UNA; future ACK signals cannot
mask legitimate signals or retire untransmitted entries. Duplicate selective
fast-ACK behavior and the official conservative timestamp rule remain intact.

The flush module plans initial/timeout/fast transmission changes and applies
them after the writer accepts the current segment. An already packed packet
whose output fails remains a selected attempt; an unpacked suffix keeps its
prior timestamp, retry counters and deadline. No runtime field or allocation is
added. Cohesive receive/ACK and flush/transmission modules own the new logic.

Tests cover unmatched and repeated ACKs, UNA-before-lookup, sequence/clock wrap,
failed ACK and PUSH packet prefixes, successful retry, timeout/fast retry state,
duplicates in one packet and an invalid signal beside a valid one. Initial
candidate failures exposed two fixture issues; their exact log and sources are
retained. The zero-RTT fixture now sends genuine data, and explicit flush drives
the retry instead of a not-yet-due update. The preliminary 278 Debug and 282
ReleaseFast/official-C tests passed, with 32 checked critical transfers.

A nearby real connected UDP/AEAD test then verifies unknown, real, duplicate
and impossible cumulative ACKs with FEC disabled and enabled. It uses the actual
remote peer under its state guard, waits for replay processing and verifies that
pending data remains deliverable. Its first run failed before ACK processing:
the FEC-disabled fixture had a FEC-specific policy. The exact source and failed
278/279 log are retained; the corrected final 279 Debug and 283 ReleaseFast/
official-C tests, public authenticated FEC echo and both optimized builds pass.

## Final identities and qualification

Final `ack-rtt-authenticated` peers were frozen only after the corrected build
completed successfully. Their manifests include final sources, build log,
workloads, dependencies and hashes. Workloads, dependencies, optimize mode,
notification policy and Zig version match the fixed baseline. The added test
does not change executable bytes: final production/scaling SHA256 values equal
the preliminary receipt peers, while final source manifests include the test.
Actual Owner/Peer/Encoder sizes remain 848/4960/176, with all 73 original
member offsets intact and no new allocation or runtime field.

All 1392 final primary transfers independently pass: 32 critical, 512 native
scaling, 384 pinned-Go scaling, 192 six-link reliable echo, 208 Go service and
64 bulk. All 480 justified sixteen-pair follow-up transfers also pass: 288
native, 64 echo and 128 bulk. Main and follow-up stages run serially without
concurrent implementation or test builds. All 1904 preliminary/final transfers,
failed fixtures, negative rows, raw logs and receipts remain preserved. Initial
and follow-up samples are not pooled. `commands.json`, the receipt-embedded
driver, `initial-assessment.json` and `final-assessment.json` reproduce the
coverage and independently checked paired metrics.

## Performance assessment and remaining costs

The complete native primary matrix has one favorable throughput interval, four
unfavorable and 27 crossing parity. N64/shared/1024 with FEC off/on loses about
2%; N256/shared/FEC64 is 0.96735, and FEC1024 is 0.90807. Primary p50, p99, CPU
and RSS also have explicit unfavorable intervals. The final critical FEC1024
p50 loses separately. Sixteen-pair repeats cover every internal row with an
unfavorable metric interval. None of those native/echo original intervals
repeats for the same metric, but unfavorable medians remain. N256/shared/
FEC1024 follow-up throughput is 0.98585 (0.90833-1.03362), not a proven win.

Bulk retains a measured cost. Follow-up `native_fec_immediate` CPU loses
0.98486 (0.97921-0.99104), repeating its primary CPU loss; throughput loses
0.98010 (0.93006-0.98572). Follow-up `native_cc` also loses throughput 0.98526
(0.97697-0.99547) and CPU 0.99099 (0.97713-0.99685), though its primary CPU
interval was favorable. Primary `native_immediate` CPU loss does not repeat.
Every original/new unfavorable median and interval stays in the assessment.
GNU-time bulk RSS remains labelled separately from executable-specific scaling
RSS. Shared-host load limits absolute-capacity conclusions. This correctness
checkpoint does not demonstrate a strict all-resource performance improvement.

Pinned Go scaling has 29/32 proven throughput wins, three crossing intervals,
31/32 p50 wins, 21/32 p99 wins, 30/32 CPU wins and 32/32 RSS wins. Shared
N256/FEC1024 throughput is uncertain, ratio 0.98170 (0.93656-1.03898), with an
unfavorable median. Its CPU loses 0.88494. Isolated N256/FEC1024 p99 remains
50.96284 versus Go 14.10408 ms. Scaling wire has 25/32 unfavorable intervals.
Go service pure RTT20 bulk still loses 0.97624 (0.96947-0.99218); 11/13 service
wire rows remain unfavorable. Live official KCP and kcp-go heads match both pins.

The complete strongest-KCP objective remains active. First profile the verified
bulk cost before attributing it to ACK membership scans or transmission planning;
then qualify bounded isolated receive scheduling. Current official ikcp/QUIC
performance, adaptation/pacing and every remaining functionality, service,
security, lifecycle and resource requirement in ACCEPTANCE.md remain required.
Functional commit `337fad3329dec57a75442ce6957943e32cc178f8` completed
commit/pull/reverification/push on `kcp-notification-policy`. The pull was up to
date; both post-pull builds pass and actual binary hashes still match the
qualified peers. `postpull-validation.json` and exact logs preserve that
sequence. No main promotion or industry-leadership completion follows.

## Independent isolated-tail investigation

Current native receive only marks a cooperative yield after 64 fast packets and
resets that count on a blocking fallback. The pinned runtime is under `zig-pkg/`;
its public `maybeYield` charges the adaptive 100us scheduling budget on every
call and forces an I/O poll on exhaustion, with no queue-size guess. Fast native
I/O bypasses the adapter's ordinary suspension points. This identifies a bounded
next experiment for isolated p99 after this separate ACK change is committed.
It is not yet performance evidence; packet ownership, cancellation, deadlines
and all remaining full-goal gates still require direct qualification.
