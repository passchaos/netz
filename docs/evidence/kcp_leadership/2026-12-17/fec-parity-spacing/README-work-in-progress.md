# RTT-aware spacing of additional FEC parity

Starting commit: b479106e308b7ef5671a56b35d193a319570a21b.
Fixed baseline production/scaling executables preserve the previous qualified
ACK-aware implementation. Their complete source/dependency/build identities
match the authoritative checkout before this change. Pure ACK packets already
bypass FEC by default; the remaining RTT20 wire cost comes from partial PUSH
groups emitting all three parity records at 5 ms before cumulative ACK returns.
Pinned clean stock Go codes only full groups and skips non-contiguous parity.
Those protection and framing differences remain explicit.

The new real UDP regression fails on the starting implementation: at 5 ms it
finds three FEC records where two are expected. All 225 original tests pass,
225/226 overall. The original test source and terminal failure log are retained.
An intermediate single-primary candidate passes Debug but is refined before
performance testing: a multi-data-shard partial group needs a sufficient first
wave to retain prompt recovery of every actual data shard. Its exact source and
logs are preserved. Test cancellation cleanup initially discarded an error union;
the failed compile and complete source are retained separately before correction.

The refined encoder sends a prompt parity wave containing one parity per actual
data shard, up to the configured parity limit. Only redundancy beyond that
requirement waits for authenticated cumulative delivery proof or a bounded RTT
deadline. Full, raw, unknown/control and threshold/gap-skipped groups retain
their existing behavior. The initial systematic output is immediate. A new PUSH
finishes an unacknowledged pending tail before reusing the same coding columns;
there is no pending-group queue or per-group allocation.

A waiting tail can be retired only after its entire first wave succeeds and all
PUSH records are cumulatively acknowledged. Any failed wave/tail output resumes
the original selected parity limit and cannot be retired by a later ACK.
Validation errors preserve policy and deadline; a valid policy change resumes
already-coded output immediately. Group and clock wrap retain serial comparisons.
RTT policy is enabled only after a sampled RTT exceeds the original group age.
Its delay uses smoothed RTT plus twice its variation, bounded by half the remaining
local retention budget. This local bound is not a negotiated remote-retention
guarantee; asymmetric explicit policies remain part of the original acceptance
gates. Wire format and AEAD authentication remain unchanged.

237 Debug tests and public authenticated FEC echo pass. Tests cover first-wave
whole-partial-group erasure, deferred-parity-only recovery, receiver compaction,
ACK retirement, new PUSH progress, raw/control/full groups, prompt/tail output
failures, wrap, dynamic policy and saturated/exhausted timing bounds. Real UDP
drops the systematic data and first parity, then confirms exact delivery from
the deferred parity with zero timeout/fast retransmits and no retained storage.
Optimized/official-C tests and final executable layouts are still pending.

`echo.py` compares identical native drivers and completed byte/resource receipts
over all six original link conditions, both payloads and eight alternating pairs.
It retains the original full echo counts: loopback 300+30, impaired 60+5. Actual
reliable-mode, interval, capability, notification and default FEC policy records
are reread from both peers. CPU and RSS are measured over process lifetime,
including setup and drain; RSS is sampled only after executable verification.
Paired p50/p99, elapsed, CPU, RSS and UDP-byte intervals are independently
recomputed. This complements the periodic, complete 512-transfer native scaling,
64-transfer ordinary bulk and 208-transfer six-link clean stock-Go matrices.
No unfavorable, failed or partial attempt is dropped.

The full strongest-KCP goal remains active. Performance/reference and resource
qualification must finish before accepting this checkpoint. Current defaults,
complete lifecycle/security/service/reference gates, automatic policy and pacing
remain part of the original objective; this change alone cannot prove leadership.


## Rejected unconditional spacing

The optimized first candidate passes 241 KCP/official-C tests and all 32
initial paired transfers. Its 1% loss probe reduces UDP bytes about 43%, with
CPU ratio 1.09639 (1.03817-1.13230), while p50/p99 intervals cross parity and
RSS has a small cost. The burst-loss probe rejects it: p99 baseline/candidate
ratio 0.49976 (0.40441-0.61299), roughly 29 versus 57 ms. Elapsed ratio
0.96492 (0.94895-0.97769) also regresses, with extra ARQ retransmissions.
Its exact source/binary manifests, all raw positive/negative rows and rejection
are preserved in spaced-rejection.json. It is not promoted or relabeled.

The next candidate adds real link-history qualification: cold peers and peers
with observed recovery, retransmission, unstable RTT or stale progress retain
prompt full redundancy. Only a mature run of 32 clean authenticated cumulative
advancements with stable sampled RTT permits spacing. This is channel evidence,
not a supplied benchmark condition. Every valid loss/instability or idle expiry
resets that history. The full first-wave, ACK-retirement and retry contracts stay
in place; this candidate still requires fresh fixed-binary qualification.


## Loss-aware candidate

The adaptive implementation passes 241 Debug tests and public encrypted FEC echo.
The stable-history tail state records only bounded recent progress and one
transmission counter. A valid recovered ARQ packet clears history immediately;
changed retransmission totals, nonzero sampled RTT variance and progress older
than 1000 ms also clear qualification. Duplicate/backward prefixes cannot count
toward 32 clean advancements. A validated policy change clears history and
resumes coded output; invalid settings preserve both. Low RTT and empty encoder
work follow the original update path.

New tests cover cold sampled-RTT peers retaining full parity, duplicate/backward
progress, recovery/retransmit/variance/idle resets and clock wrap. The mature
real-UDP erasure test now uses the ordinary 30 ms minimum RTO and still recovers
from deferred parity with no ARQ retransmission. Optimized tests, exact layouts
and all new fixed-binary quality/resource comparisons remain pending.


The final history-qualified build passes 245 ReleaseFast/official-C tests and
241 Debug tests, both optimized peer builds and public authenticated FEC echo.
Actual DWARF confirms all 73 original runtime member offsets and sizes
848/4960/176. The policy tail is 64 bytes, 24 bytes beyond this round's
40-byte baseline, with no per-group allocation. The fixed adaptive manifests
are separate from the rejected unconditional candidate. Live upstream checks
confirm both pinned Go and official KCP commits still match their remote HEADs;
current-reference-heads.json records the time and clean local Go source.


## Refined loss observations

The strict zero-variance candidate completes 48 critical transfers without
transport failures and removes the first candidate's significant burst-tail
regression. It is not promoted: stable-link UDP-byte median ratio is 1.00000
(1.00000-1.22994), and random-loss is only 1.00201 (1.00000-1.01013).
Its fixed binaries, source, small RSS costs and every row remain preserved.

The refined candidate allows RTT variance up to the configured sealing age,
while observing actual FEC recovery, retransmission and missing finalization.
Incomplete retained groups are checked only after four sealing windows (at
least 20 ms), allowing normal timer/network jitter. In negotiated immediate-ACK
mode, prefix progress arriving without an explicit ACK also resets history.
These observations cover data, parity and ACK loss; the runtime reads no test
condition, synthetic loss rate or relay state. A valid loss/instability signal
resumes an already-coded pending tail immediately. Failed FEC output clears
qualification while preserving selected parity/retry semantics.

245 Debug tests and public encrypted FEC echo pass before the cohesive ARQ
feedback extraction. New tests validate ACK payload/suffix classification, late
partial-group finalization and compaction, wrapped loss grace, immediate pending
tail fallback and send-failure history reset. Final extraction verification and
the new production binary are pending; all refined probes and full matrices
still must finish.


The observed-loss draft completes 48 checked critical transfers. Stable RTT20
UDP-byte ratio is 1.27489 (1.26985-1.27527), about 22% fewer bytes. Random-loss
ratio is 1.14632 (1.06604-1.20343), about 13% fewer. Burst p99 ratio
0.99378 (0.98331-1.19254) crosses parity, unlike the rejected unconditional
regression. CPU intervals cross parity and small RSS costs remain.

An independent idle-progress contract fails on this draft: after 31 old clean
advancements, a confirmation 1001 ms later incorrectly completes the streak.
The failure, exact old link source and test scope are preserved. The owning
link module now clears stale history before counting fresh progress; final
verification and rebuilt binaries are still required.

`asymmetric.py` adds a critical one-way burst check. It reuses the exact original
relay method, changing only its burst predicate to select a direction. Original
and generated source plus every real directed-loss counter are preserved and
independently checked. Both native drivers and all timer/rate/seed logic stay
identical. This checks that adaptive protection does not depend on loss in the
opposite direction; it does not replace the six-link and full resource matrices.


## Rejected one-way-loss inference

Both directed burst matrices complete 16 checked transfers with no primary
failures. Server-to-client-only loss rejects the observed draft: p99 ratio
0.58005 (0.46053-0.80754), about 25 versus 44 ms; elapsed ratio
0.98589 (0.96916-0.99833) also regresses. Client-to-server p99 is unfavorable
with ratio 0.56199 (0.55452-1.00189). All exact direction counters, source,
small wire gains and RSS costs remain preserved. The opposite receive direction
cannot establish the outbound direction's loss behavior.

The next design uses authenticated receiver feedback before enabling spacing.
The existing encrypted ping/pong kinds accept opaque bodies and every record's
packet number is global across key epochs. A receiver can report consecutive
record-number gaps for the sender's actual direction. A versioned query/reply
inside ping/pong preserves packet/handshake formats and leaves legacy peers
with full prompt parity. Queries require bounded retries and matching IDs;
duplicate replies must retain the worst reported gap. No additional per-group
allocation or endpoint/peer member is needed. This design remains unqualified
until implementation, replay/key-update tests and all comparative gates pass.


## Authenticated directional feedback

The implemented candidate reports observed global encrypted-record number gaps
from the actual receiver. Versioned 13-byte queries and 14-byte reports use
existing ping/pong kinds. Spacing requires a matching authenticated report,
recent local cumulative progress and a reported maximum gap below two. Legacy
empty replies never qualify spacing. Gap reports are valid for 32 cumulative
segments and 1000 ms from their query; fresh queries refresh that evidence.
Unknown versions and non-FEC peers retain empty-pong behavior.

Three fresh-nonce attempts are followed by a cooldown; inactive peers cancel
pending queries. Duplicate queries/replies retain the worst gap and cannot
downgrade observed burst loss. Both peers' directional counters and request IDs
are separate. Reports older than a second or with unmatched IDs cannot enable
spacing. The receiver's own reverse-direction recovery is no longer used as
evidence of transmit loss. Missing, failed or unsupported feedback keeps the
original prompt full parity. Optional messages reserve pending parity and one
key-confirmation slot, and never start a key update.

State uses the existing encoder frame tail with byte-aligned fields, no new
Peer/Owner member or per-group allocation. A feedback test verifies real AEAD
reports enabling a prompt wave and a later burst report resuming the remaining
coded parity. Other tests cover worst-gap caching, fresh-nonce bounded retries,
legacy fallback, unmatched/tampered/replayed reports, global record numbering
across key updates and preservation of the retained empty epoch-confirmation
reply. 257 Debug tests and public encrypted FEC echo pass; optimized tests,
actual layouts and all new fixed-binary performance/resource gates are pending.


The feedback candidate now passes 261 optimized KCP/official-C tests, 257
Debug tests, both optimized peer builds and public authenticated FEC echo.
Final fixed executable hashes and actual layout measurements are preserved
in the feedback manifests and feedback-layout.json. Owner/Peer/Encoder sizes
848/4960/176 and all 73 original members remain unchanged. The policy tail is
112 bytes, 72 beyond this checkpoint baseline, with no per-group allocation.
The critical 80-transfer sequence is running, followed by the required complete
192 echo / 512 native scaling / 64 bulk / 208 stock-Go / 32 periodic transfers
if the critical quality gates permit adoption. Source, failed/negative candidate
and directed-relay evidence remain separate. No full-goal completion or strict
all-resource no-regression claim follows from unit tests or the layout check.


All 80 feedback critical transfers and independent checks complete with no
primary failures. Stable/random-loss UDP-byte ratios are 1.24989
(1.23951-1.25511) and 1.24435 (1.24134-1.25511), about 20% fewer bytes.
Their p99/CPU intervals cross parity. Symmetric burst keeps full prompt
protection; feedback adds about 0.3% wire cost, preserved explicitly.

Both directed burst probes return p99 medians near 25 ms, compared with the
rejected observed draft's 44 ms. Direction 0 p99 ratio 1.00341
(0.80046-1.03015) crosses parity. Direction 1 retains a small unfavorable
paired ratio 0.99080 (0.82528-0.99959), while raw medians are 24.927 versus
24.982 ms. It is not hidden or called no-regression. Directed byte ratios
1.10937 (1.10408-1.11229) and 1.10726 (1.10245-1.11302) establish about
10% fewer bytes. CPU intervals cross parity and small RSS costs are preserved.
Complete matrices and separate 16-pair directed follow-ups must resolve the
remaining tradeoffs before adoption; they cannot erase the original rows.


The complete 192-transfer six-link native echo matrix independently passes.
Every p50/p99 interval crosses parity. Stable RTT20 byte ratios are 1.25511
(1.24987-1.25511) for 64 and 1.30404 (1.27990-1.30431) for 1024 bytes;
random loss ratios are 1.24301 (1.23868-1.25511) and 1.29476
(1.28534-1.30431); rate-cap ratios are 1.24817 (1.24382-1.25443) and
1.30419 (1.30419-1.30419). These establish about 20-23% fewer bytes.
Process-lifetime CPU ratios for random-loss 1024 and capped 64/1024 are
1.07115 (1.04690-1.09422), 1.13892 (1.03249-1.18066) and 1.12835
(1.02748-1.23189). Other CPU intervals cross parity. Burst/reordering retain
small feedback wire and RSS costs, explicitly preserved in the full results.

The full 512-transfer native shared/isolated scaling matrix is running. Early
N1 rows include wide intervals and a no-FEC isolated 1024 throughput cost;
these require targeted follow-up and do not establish a general regression
or a strict no-regression result. New mixed.py verifies actual fixed old/new
client and server executables, completed reliable receipts and concurrent
executable-specific RSS sampling. Its compatibility matrix follows the
performance runs serially.


The complete 512 native scaling transfers and 32-row resource recomputation
pass independently. N256/1024/shared/FEC throughput ratio is 1.17605
(1.07944-1.20790), process-lifetime CPU 1.16808 (1.07157-1.18164),
and wire 1.34144 (1.10212-1.36829). p99 and RSS intervals cross parity.
N64 FEC and N256 isolated throughput intervals cross parity. N256 isolated
FEC RSS has a small cost, ratio 0.99330 (0.97808-0.99878). The sole decisive
throughput loss is N1/1024/isolated without FEC, 0.96014
(0.83272-0.99572); a 16-pair, 1000-iteration follow-up is required. All
other losses and resource intervals remain in the complete matrix.

All 64 ordinary native bulk transfers and independent checks pass. Throughput
ratios are 0.98899 (0.98440-1.00463) no-FEC/congestion, 1.00406
(0.98786-1.03753) FEC/congestion, 0.93812 (0.83293-1.03231) immediate
FEC and 0.99076 (0.97690-1.00513) immediate without FEC. Every interval
crosses parity; unfavorable medians are retained. Ordinary bulk uses GNU time
maximum RSS, with its scope stated in the resource output.


The 128-transfer N1 follow-up (16 pairs, 1000 iterations) independently passes.
Original no-FEC isolated throughput loss does not recur: 1.00083
(0.96841-1.03591). FEC isolated retains a small throughput cost, 0.98576
(0.96688-0.99941), while its p50/p99/CPU intervals cross parity. Shared
no-FEC/FEC throughput ratios 0.97829 (0.96072-1.02226) and 0.98644
(0.97088-1.02369) cross parity; FEC shared p50 has a small cost. These longer
results do not delete the earlier significant loss or establish strict
no-regression.

Both separate 16-pair directed matrices complete 32 transfers each and pass
independent raw/direction checks. Direction 0 p99 ratio is 0.97359
(0.95908-1.02113), direction 1 is 1.01864 (0.94129-1.03328), both crossing
parity. Byte ratios 1.10817 (1.10245-1.11056) and 1.10652
(1.10245-1.11021) retain about 10% fewer bytes. Small RSS costs and the
earlier eight-pair direction-1 p99 loss remain explicit. Actual mixed-version
compatibility and complete 384-transfer stock-Go scaling are running next.
