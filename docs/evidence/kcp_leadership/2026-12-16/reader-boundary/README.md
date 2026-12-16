# Concurrent stream/message receive boundary

Fixed baseline 5fff5f042 is pushed and independently qualified. A real authenticated
UDP regression starts a blocked stream receiver and proves a datagram reader is
waiting on the same endpoint's progress futex. It sends three valid encrypted
OOB packets in one native send batch while state ownership delays dispatch.
The application queue has one slot.

The valid baseline test reports `accepted=1 dropped=2 max_batch=3`, then the second
message times out. Debug has 124 passing existing tests and one new failure.
The original probe-name compilation failure is also retained separately.
The receiver owns and dispatches the whole batch before the waiting message reader
can consume its first packet. This is a verified production concurrency gap.

Fix receive staging to retain interested messages within a bounded pool while
processing later reliable/control packets. Preserve ciphertext/source ownership,
strict deadlines/cancellation, ID-instance protection and queue bounds. Keep one
free receive slot so held OOB data cannot block all subsequent stream traffic.
Verify single/multiple executors, portable/single-packet paths, cancellation,
resource pressure, normal input and full original acceptance. No fix is claimed yet.

The candidate now passes 132 Debug tests, 136 ReleaseFast/interop tests, Windows
GNU compilation, authenticated echo and both native/scaling builds. New cases
cover one/four executors, single/batch reception, FEC off/on, the portable
Threaded provider, cancelled message readers, a held OOB backlog while another
peer completes handshake/stream delivery, full raw-buffer reuse, expiry/cancel
retention, and old held ciphertext rejected by a replacement connection instance.

Datagram-enabled endpoints use an ordered bounded receive pool with capacity
max(3, receive_batch_limit+1), at most 33 slots. One slot stays available for
subsequent input; inactive cached messages are evicted under incoming pressure
before reducing the next read's capacity. Application queue count/byte bounds
remain enforced. Held packets retain ciphertext and copied local-source metadata.
Only authenticated dispatch enters the application queue; interest associates
with the current connection instance. Pool compaction preserves arrival order
while skipping blocked OOB packets and processing reliable/control packets.

Data-only endpoints retain the linear dispatch path and existing batch limits.
The fixed full native matrix, 4 MiB pairs and stock-Go comparison are in progress
against pushed baseline 5fff5f042. No performance claim or completed checkpoint
is made before qualification and commit/pull/reverify/push.

The first candidate's full native/bulk results are preserved under
reader-pool-pairs and reader-pool-bulk-pairs, including N256/64/FEC ratio
0.999265 (CI 0.995249-0.999861) and no-FEC/congestion bulk ratio 0.990577
(CI 0.958174-0.995388). These significant regressions are not promoted.

The layout candidate restores the original 32-element linear arrays and direct
cursor loop, storing the message-only extra slot separately. It passes 133 Debug,
137 ReleaseFast/interop tests, Windows GNU and native/scaling builds. A new real
wildcard test fills 32 retained slots, receives through the extra slot, and verifies
its 127.0.0.2 destination metadata while the original 127.0.0.1 packet stays intact.
A local capture-name compilation error was corrected only after the original
build terminated; all failed logs remain preserved. Current fixed targeted/full
performance qualification is in progress; no completion or leadership claim.

The layout-only candidate still regresses N1/64/FEC and N256/1024/FEC; all results
remain under reader-layout-pairs. Layout diagnostics record Peer 4976 versus
4960 bytes. Reader state is now stored in one prefixed datagram-slot allocation
instead of adding Peer fields. Queue/Peer field declarations retain their original
layout; the new diagnostic confirms 4960/4960 bytes, session 3624/3624 and
keys 0/0. Debug passes all 133 tests. ReleaseFast/Windows and new fixed-binary
performance qualification are still in progress. No superseded result is relabeled.

The storage-header candidate passes full Debug 133 and ReleaseFast/interop 137
plus Windows compilation. Four-profile 4 MiB qualification verifies all 64
transfers, with every interval crossing parity; median reductions and wide
intervals remain explicit under reader-header-bulk-pairs. Full native and stock-Go
qualification are in progress against the pushed FEC baseline.

Final storage-header qualification is complete: 133 Debug, 137 ReleaseFast/interop,
Windows GNU, authenticated echo and both builds pass. Peer remains 4960 bytes.
All 256 native pairs / 16 rows and 64 4 MiB pairs / four rows verify completion;
no interval demonstrates a significant regression, most cross parity. All initial
negative candidates and their manifests remain in sibling evidence directories.

The full stock-Go matrix completes 384 transfers / 32 rows, no failures and
30/32 throughput intervals above parity. N256 shared FEC remains slower,
1024-byte ratio 0.744; isolated 1024/FEC reaches a proven 1.035 throughput gain
but still has a higher tail. This is a verified functional repair, not completion
of industry leadership. Commit/pull/reverify/push is required before the checkpoint
is complete. All remaining original gates remain active.
