# Experimental KCP notification policy checkpoint

This branch is an experimental save point, not an adopted performance default
or completion of the original industry-leading goal. NotificationPolicy exposes
broadcast(default) andper_connection. Functional gates pass203Debug,207
ReleaseFast/officialC, encryptedFEC on1/4executors and publicecho. All73old
member offsets and848/4960/176sizes match.

The final comparison rebuildsAECruntime andcurrentruntime withidentical
driver/build files,dependency revisions andgeneratedbroadcast settings. Every
raw policy record,byte receipt andresource is independently checked. All1584
final primarytrials pass:256defaultnative,256fullnative,384Go,384fullGo,64bulk,
208six-link service and32same-source policy pairs. Native defaults still have
N8/1024/FECthroughput0.98486(0.87612-0.99571) andfull-policyN64/64shared
0.96323(0.87457-0.97336), so zero-costdefault performance remains unproven.

Same-sourceN256/1024/FECshared targeted throughput rises21.257to26.932MiB/s,
paired1.24188(1.21055-1.29930,8/8);CPU2.283to1.767s,p9914.482to9.970ms.
Isolated throughput1.01623crossesparity andp9954.392to56.120ms remains a
tradeoff. The option is explicit and never claimed universally better. Earlier
different-driver comparisons andevery failed/slow/negative attempt are preserved
without relabeling. Full default-costoptimization,automatic scheduling,isolated
tails,FECefficiency,pacing/adaptation,security/lifecycle/resources andcurrent
officialikcp/QUIC gates remain open.

The commit/pull/reverification/push save sequence must succeed; the full original
user objective staysactive regardless of this experimental branch.

# Per-instance connection wait subscriptions

The pushed baseline is aec4d9d91. Its fixed admitted-specialized production and
scaling binaries retain full KCP/workload/dependency source identities and hashes
under ../admitted-poll-boundary/. The baseline passes 188 Debug and 192
ReleaseFast/official ikcp tests, public authenticated echo, and the independent
checkers for all 1552 final primary transfers. Pull, 192-test re-verification and
push succeed; their raw records are retained here.

The new real-connection regression reproduces the baseline's shared global
futex: 188/190 tests pass, with the two subscription assertions failing. In the
candidate, each parked operation registers a stack-owned node against the exact
peer instance while state remains locked. Input, application reads/queues,
direction release, rates and policy changes notify that peer's subscribers.
All peer-list access stays under endpoint state; no peer pointer survives a
wait. Destruction wakes and detaches nodes before freeing the peer, and normal,
timeout and cancellation returns unregister under an uncancelable lock.

An endpoint queue contains only unnotified subscribers. Publishing removes each
notified node in constant time; receive-lock handoff selects its oldest remaining
node in constant time. A waiter that unregisters while reception is free passes
the opportunity onward. Shutdown and global admission still wake every affected
operation. Public poll/accept/handshake retain their ordinary global wait and
strict post-wait deadline check; connection operations retain original deadline
and instance reentry. The registry and parking logic form a cohesive waiters/
module. Subscription nodes need no heap allocation.

All 193 Debug tests pass. Three registry tests verify isolated publication,
one-at-a-time handoff and destruction/address reuse. The real API tests verify
that reading another connection does not notify the parked instance, abort wakes
it once, and cancellation detaches before a later abort. Original encrypted
stream/OOB/mixed/error batch tests now additionally assert one instance wake,
one receive handoff and a third connection remaining asleep. Real single-slot
message-reader tests identify the parked node under state instead of assuming
the global futex address; native/portable reception, FEC, cancellation and other
peer handshake/stream progress remain exercised. Original reentry tests cover
expired/canceled/shutdown/reused handles and exact limited write prefixes.

The first candidate test run's four failures are preserved: the old message
consumer probes waited for the global futex address. The second run's compile
failure is also retained: the replacement probe needed to map a peer lookup
error into its cancelable vtable signature. The corrected third/final runs pass.
These records are not protocol-loss evidence or performance measurements.

ReleaseFast/official ikcp passes all 197 tests; both optimized peers and the
public Debug authenticated initial-policy FEC echo pass. All 64 fixed native
bulk transfers pass independent checks. Every bulk throughput interval crosses
parity: no gain or significant regression is established. Six-condition
production has 208 verified transfers and 13 paired rows, zero failures and an
independent qualification pass. Six throughput intervals exceed parity; the
seven other intervals cross it, including RTT20/loss/burst/capped bulk. The
explicit 500/500/10/500 native policy, stock Go ACK protection/retention,
different handshake/replay/key/close semantics and shared-host load remain part
of their interpretation.

Fixed executable DWARF records Owner 848 to 880 bytes and Peer 4960 to 4976;
the registry occupies 32 endpoint bytes and each stack node is 56 bytes.
layout.py records binary hashes with these measured sizes. paired_resources.py
additionally reconstructs paired p50/p99, lifetime CPU, executable-verified RSS
and UDP bytes per application byte, retaining every metric's median, win count
and bootstrap interval. Its throughput must exactly match the independently
checked original summary. Two full prior native/Go matrices validate the
analysis; prior isolated N256/1024/FEC tails and CPU have intervals below parity.
The raw inherited wait4 RSS is never substituted for process-specific memory.

## Preserved candidate gates

Both initial candidates complete all 1552 primary transfers with zero failures
and independent checks: 64 bulk, 256 default native, 256 full-policy native,
384 default Go, 384 full-policy Go and 208 service trials. Every source patch,
new file, dependency hash, binary identity, raw sample and negative row remains.

| Fixed candidate | Evidence governing adoption |
|---|---|
| scoped-wake | Nine native throughput gains and no throughput regression; full-policy N256/1024 isolated p99 ratio is 0.98196 (0.95248-0.99719), so it is not adopted |
| scoped-uncontended | Preserves the original single/uncontended poll; full-policy N64/64 isolated throughput ratio is 0.90623 (0.87583-0.95166), so it is not adopted |
| scoped-storage | Restores all73 offsets; full-policy isolatedN64/64,N64/1024,N256/64 and sharedN1/1024 throughput regress, so it is not adopted |
| scoped-interest | Default native4gains/no throughput loss; full-policy isolatedN1/64 andN256/1024 lose, so it is not adopted |
| scoped-single | Restores mono progress and safe transition, but full-policy isolatedN64/1024 andN256/64 throughput lose; not adopted |
| scoped-index | Keeps mono allocations, lazily creates a shared target hash index and retains no Peer pointer in any wait node; qualification is in progress |

Initial default Go has 31/32 intervals above parity; full policy has 30/32.
Default N256/1024 shared is 30.841 versus Go29.035 MiB/s, paired1.06377
(1.04112-1.07907,8/8). Its CPU interval crosses parity, wire bytes per client
byte are8.777 versus3.512, and isolated p99 remains55.855 versus13.812ms.
Full-policy shared has paired2.17313, while isolated p99 remains47.573 versus
13.966ms. These are first-candidate results and are not attributed to later
sources. The second candidate's default shared has paired1.08792; its large
isolated N64 regression still governs adoption. CPU sets and shared-host load
are recorded separately for each matrix; source comparisons use fixed original
native7/8 and12/13 CPUs.

Third-candidate storage tests cover unaligned packet lengths, protected prefix
and registry bytes, length overflow and every aligned allocation-failure path.
All196 Debug and200 ReleaseFast/official C tests, both optimized peers and the
public authenticated FEC echo pass. DWARF proves Owner/Peer/Encoder remain
848/4960/176 bytes and all73 original observed member offsets match exactly.
Registry32 and peer-list8 bytes plus bounded alignment padding are owned by
existing packet allocations; the logical packet capacities exclude all metadata.
Cancellation and peer destruction detach stack subscriptions before freeing
these allocations. The first two candidates' larger hot headers are preserved
as rejected evidence rather than silently relabeled.

Matched default-policy shared profiles verify250MiB each direction, all256
connection policies,4531 baseline/3698 first-candidate samples and zero lost
samples. Clock shares9.62/11.11% versus4.11/3.08% are diagnostic. An initial
isolated profile launch used an invalid executor argument; its source, command
and failed logs remain. The corrected isolated profile verifies250MiB each
direction and preserves its exact first-candidate binary. Profile wrapper CPU/
RSS and instrumented timings do not rank capacity. Raw captures are losslessly
archived with SHA256 verification.

Third-candidate full native/Go/service coverage also completes1552 transfers
with zero failures and independent checks. Default native has six proven gains
and no throughput regression; full policy has five gains and four losses. Both
Go matrices have32/32 throughput intervals above parity, but this does not erase
the direct native regressions. Every unfavorable sample and source identity is
preserved separately. scoped-interest avoids metadata loads when the unnotified
queue is empty, and keeps subscriber work outside the inlined ordinary notify
path. Real progress-wrap, other-peer isolation and post-publication removal
tests pass197Debug; packet/generation/byte counters retain their original
widths. The low interest bit never changes wire formats or caller generation
checks. Public/global waits retain notification on every real state change.

Complete fourth-candidate native/Go/service/resource qualification and the final
commit/pull/reverification/push sequence are pending. No industry-wide leadership
is established. The full Linux/aarch64 goal
still includes default FEC bandwidth, isolated tails, matched ACK protection,
adaptation/pacing and all original security/lifecycle/resource/current official
ikcp/QUIC gates.


Fourth current checkpoint:197Debug/201ReleaseFast+official C, both builds and
public authenticated FEC echo pass. Exact original73hot offsets and
848/4960/176sizes match. All64bulk transfers independently verify, with four
intervals crossing parity and no established gain/regression. Complete
default/full native, default/full Go and208six-condition service are running.
The candidate is not adopted or functionally complete until final qualification
and commit/pull/reverification/push. continuation-state.json records actual
live tool handles; inspect those handles/processes rather than treating the
record as liveness or restarting any terminal run.

The fourth candidate completes all1552 primary transfers with zero failures and
independent checks. Its two full-policy isolated losses remain: N1/64 ratio
0.95352(0.88248-0.98409) andN256/1024ratio0.93914(0.92649-0.98111). Default
sharedN256/1024/FEC improves1.27792, but this does not control adoption. Its
default/full Go matrices have27/29 intervals above parity; all crossing rows and
the large isolated tails remain recorded.

Fifth scoped-single treats a one-instance endpoint's original word as its peer
notification. After another instance it enables shared subscriptions, retaining
that mode across removals and reuse. Conversion rounds an odd progress word
upward; a real futex test proves removal/reuse cannot restore a waiting caller's
old value. This avoids a lost wake during mode conversion. Original deadlines,
same-direction ownership, OOB reception and stale-instance contracts remain.
All198Debug/202ReleaseFast+official C, both builds and public authenticated FEC
echo pass; original73offsets and848/4960/176sizes match. All64bulk transfers
independently verify with four intervals crossing parity. Full scaling and
six-link service are running; this candidate remains unadopted until quality,
resource and commit/pull/reverification/push gates pass.

The external clean kcp-go checkout has been restored at the exactf7d332c commit
and86635137 tree recorded by the existing fixed reference binaries; provenance
is in restored-reference.json. SECURITY-NEXT.md records the next explicit
runtime key-confirmation qualification rather than assuming current primitive
tests prove it. The full original goal remains active.

Fifth scoped-single completes all1552 primary transfers with zero failures and
independent checks. Full-policy isolatedN64/1024ratio0.94226(0.91870-0.97684)
andN256/64ratio0.89970(0.76595-0.94924) remain significant losses. Its mono
progress restoration does not suffice for adoption. All earlier records remain.

Sixth scoped-index preserves the original mono plaintext and per-peer output
allocations. Before admitting a second instance it prepares a shared buffer
containing bounded hash buckets, copies packet/policy bytes and commits only
after successful peer initialization and insertion. Failure preserves the
existing peer pointer, queued data, original buffer and instance count. Wait
nodes contain target ID/instance values and intrusive bucket/FIFO links; they
retain no peer buffer or Peer pointer. Publication unlinks them from both
indices before waking, and a removed instance cannot remove a reused ID's node.
Forced bucket-collision tests exercise exact target isolation. Bucket count is
a checked power of two sized from the retained-peer bound; receive handoff and
unlink remain constant time. Wait operations allocate no heap storage.

All200Debug tests pass, including all aligned buffer/policy/overflow checks and
every shared-activation allocator failure. Public encrypted FEC echo passes;
optimized builds and full qualification remain pending. Header/member-layout
and source/binary proofs are still required for this candidate. The entire user
goal remains active through the final commit/pull/reverification/push gate.


Latest sixth verification:200Debug/204ReleaseFast+officialC, both peers, public
AES-GCM/FEC echo and all73baseline offsets/848/4960/176sizes pass. All64bulk
transfers independently verify, with every interval crossing parity. The four
complete scaling matrices and208six-link service are running. Exact current
handles and terminal bulk status are in continuation-state.json. This remains
a candidate through full quality/resource and Git completion gates.

Sixth scoped-index completes all1552 primary trials and independent checks with
zero failures. Default native has8 gains and no throughput loss, full policy has
2 gains and2 isolated losses: N64/1024ratio0.95320(0.91241-0.98105),
N256/64ratio0.86357(0.75783-0.96956). Default/full Go have31/31 intervals above
parity; six-link service has8 gains and1 loss. Those gains do not remove the
isolated regressions, so this candidate is not adopted.

The next bounded-handoff candidate notifies its exact peer and, only when
reception is free, hands one waiting operation the socket. Owned reception keeps
strict peer isolation. A direct real-endpoint test verifies two notifications
in the free case (target plus one receiver), one target notification when owned,
and a third subscriber staying asleep in both cases.201Debug tests and public
encrypted FEC echo pass. Optimized builds and fixed-source performance/resource
qualification remain pending; all previous negative records stay preserved.


Current configurable-policycheckpoint:NotificationPolicy.broadcast is default
 andper_connection isexplicit. Both policies pass203Debug,207ReleaseFast/
 officialC, encryptedFECconcurrency on1/4executors and publicecho. Original
73offsets/848/4960/176sizes match. First defaultnative had4small regressions
 and ispreserved. Directbroadcast usesoriginalpoll/notify templates; its64bulk
 transfers independentlyverify withallintervals crossingparity. Every actual
 broadcast processrecord matchesitsfixedmanifest; forgedwrong/missing/duplicate
 records are rejected. Full defaultsourcing/scaling/Go/service/resource checks
 are running, then same-source optionalpolicy tradeoffs remain required. This
 feature is not complete beforecommit/pull/reverify/push; the wholeusergoal stays
 active. Exactcurrent toolhandles and completedbulkstatus are in
 continuation-state.json and requireactualpolling beforetreating anyrun aslive.
