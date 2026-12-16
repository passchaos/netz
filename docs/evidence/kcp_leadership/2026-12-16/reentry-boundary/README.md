# Fresh operation admission and committed receive-batch notification

The pushed baseline is 9f9ca7a20734c6cf929a65139e040d304c93869f. Its fixed
initial-policy production/scaling binaries match complete committed KCP and
workload sources. The clock-only reentry-clock candidate is preserved separately;
its source excludes the subsequently introduced wake tests. It passes 184 Debug
and 188 ReleaseFast/official C tests but is not used to claim timing gains.

The final combined candidate is netz-kcp-reentry-progress-production/scaling.
snapshot.py retains full patch/new sources, KCP/workload/build hashes, dependency
revisions and exact executable identities. Its hot Owner/Peer/Encoder sizes
848/4960/176 and all 73 direct field offsets match baseline. No policy, queue,
encryption, ARQ/FEC wire or memory-cap setting changes.

## Operation admission

Connection read/write/close, same-direction acquisition and datagram receive
loops immediately reenter lockBefore after a normal progress wake. That admission
checks the original absolute deadline under state before inspecting the instance
or touching bytes. Their operation-only poll path removes the redundant clock
check after the futex wake. Public endpoint poll, accept and handshake paths keep
the original post-wake check. Cancellation and socket/timer processing checks
remain unchanged; no Peer pointer survives unlocked polling.

A deterministic callback on a real bound endpoint reproduces expected 3/found
4 clock calls on the pushed source: 183 of 184 tests pass. The final source uses
three calls for read, direction-busy read, OOB receive and close. Other cases
advance the clock beyond the deadline while making bytes ready, cancel, shut
down or reuse the ID. They verify Timeout/Cancelled/Closed results, unconsumed
replacement bytes and intact replacement direction/reader ownership. A limited
writer keeps its exact four-byte accepted prefix through every failure.

## Receive notification

While state and receive ownership remain held, packet dispatch advances each
packet's generation. withInputProgress publishes the full batch once, after
output flush and on both successful/error return paths. The notification occurs
before state unlock or yielding; receive-owner handoff retains its own wake.
Other state changes continue notifying immediately. The progress word is a
wakeup version, not a packet counter.

Real AES-GCM UDP tests reproduce four notifications for three valid stream/OOB
packets and five for valid/invalid packets. All four packets still dispatch;
the combined source produces one committed-batch notification plus one handoff
notification. The OOB allocation-failure case preserves authenticated replay
state and publishes it before handoff. Existing blocked-reader, held-ciphertext,
source/instance, cancellation, timer, key/close and allocation cases all pass.
The failed initial datagram-method test compile and all failing baseline logs
are retained. Final Debug188 and ReleaseFast/official C192 pass, as does the
public authenticated initial-policy echo example.

## Native implementation qualification

All 576 direct native transfers verify bytes/receipts and pass independent
checkers: default bulk64/scaling256 and fixed-full-policy scaling256. There are
eight demonstrated throughput gains across 36 rows and no significant regression;
crossing/unfavorable rows are kept. Three bulk intervals cross parity;
FEC/no-congestion is 1.0622 (1.0028-1.1949, 7/8 wins). Default scaling has five
intervals above parity. Shared N256/64 off/on FEC improves 1.0743/1.0503 with
8/8 wins, reduced CPU and lower median p99. N256/1024/FEC improves 1.0820
(1.0435-1.1293, 8/8), 18.429 to 19.560 MiB/s; CPU 2.681 to 2.507 seconds
and p99 18.821 to 17.470 ms. These are paired same-CPU implementation gains.

Fixed 500/500/10/500 native scaling has two demonstrated gains. N256/1024/shared
is 43.325 to 44.889 MiB/s, paired 1.0412 (1.0233-1.2184, 7/8), with p99
9.982 to 8.369 ms. The other three N256 intervals cross parity: shared64 ratio
0.9579 (0.9106-1.0818), isolated64 1.0897 (0.9819-1.1676), isolated1024
1.0112 (0.9688-1.0948). No general full-policy gain or strict regression bound
is established by the uncertain rows.

## Stock Go and service qualification

Default stock-Go scaling verifies 384 trials/32 rows with 26 throughput intervals
above parity. N256/1024/FEC shared remains slower: 21.962 versus Go 27.505 MiB/s,
paired 0.7995 (0.7620-0.8191, 0/8 wins), CPU 2.233 versus 1.593 seconds and
wire bytes per client byte 8.774 versus 3.512. Isolated wins throughput, 30.336
versus 27.505, ratio 1.0969 (1.0781-1.1363, 8/8), but p99 remains 54.176
versus Go 14.402 ms. Default partial groups and all configured parity remain.

Full-policy stock-Go scaling verifies another 384 trials, with 31/32 throughput
intervals above parity. N256/1024 shared is 47.305 versus Go 28.324 MiB/s,
paired 1.6610 (1.5828-1.7415, 8/8), p99 7.433 versus 14.105 ms and CPU
1.073 versus 1.562 seconds. Isolated is 43.849 versus 28.324, ratio 1.5319
(1.5090-1.5610, 8/8), while p99 remains 47.528 versus 14.105 ms.

The 208 production transfers cover loopback, RTT20, seeded 1% loss, shared
10 Mbit/s drop-tail, burst-three loss and seeded 5 ms reordering, with congestion
and FEC enabled. All 13 rows verify actual policy, complete bytes and after-exec
RSS/CPU; nine intervals exceed parity and four cross it. RTT20 bulk remains
uncertain and unfavorable, ratio 0.9824 (0.9742-1.0074). Loss/burst bulk and
reorder bulk also cross parity. Capped bulk improves 1.1500 (1.0371-1.2210,
8/8), a constrained-throughput result. Burst/loss echo p99 are 101.273/39.677
versus Go 156.108/50.230 ms. Every slow and uncertain sample remains preserved.

All 1552 main transfers complete without failures and pass independent checks.
Default native uses 7/8 and bulk4/5/6; default Go12/13. Full native uses4/5 after
bulk ends; full Go7/8 after default native ends; service4/5/6 after full native
ends. Disjoint simultaneous matrices and unrelated host load limit absolute
capacity comparisons. Native protects data/window control with FEC while pure
ACKs keep AEAD; Go includes ACKs in FEC. Native's 5 ms partial protection versus
the experimental 500 ms/full-group policy, retention, authenticated handshake,
replay/key epochs and 44/11-byte versus 28/8-byte overhead differences remain
explicit. These results do not promote a uniform policy or prove industry best.

## Current profile and remaining goal

The fixed full-policy profile on separate CPUs1/2 verifies 262144000 bytes in
each direction, actual 500/500/10/500 settings and zero lost samples. Clock user
cycles are 14.39/17.41%, compared with the previous verified candidate's
19.93/21.39% captures. Instrumented times/inherited perf-wrapper RSS do not rank
capacity. Raw captures are preserved losslessly as gzip with SHA256 verification
in ../reentry-profile/. Remaining clock and per-peer wake work, isolated tails,
default N256 FEC bandwidth, matched protection, adaptation/pacing and every
original service/security/resource/official ikcp/QUIC gate keep the Linux/aarch64
goal active. This checkpoint requires commit/pull/reverification/push success.
