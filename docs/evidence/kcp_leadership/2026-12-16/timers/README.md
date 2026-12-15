# Indexed peer timer qualification

The native endpoint reserves one indexed timer slot per retained peer. Packet
and application progress update only the affected peer; receive ownership
services due ARQ/FEC/idle/pending/close/drain work. Idle peers with no timeout
or protocol work occupy no slot. Removal unlinks the node before freeing it.
Total retained peers are bounded by max_connections + max_draining + 1.
Core/FEC packet handling shares the operation's millisecond clock sample while
absolute caller/socket deadlines continue to use fresh clock samples.

First Debug/ReleaseFast pass 108 tests and Windows compiles. A later focused
regression reproduces an expired FEC group being postponed by state progress
(104/105 tests pass, one fails). The first native binary and complete runtime
patch are preserved as zig-out/bin/netz-kcp-timers-first and first-candidate.json.
The fix preserves due state after input/application work and applies a 1 ms
retry only after servicing a still-due core timer. Invalid address/AEAD input
does not update timer state. The initial test syntax failure is also preserved.

Final Debug passes 109 tests and Windows GNU compiles. New tests cover 512 idle
peers with zero timer visits, pending/idle timeout and drain removal, abort
without stale nodes, bounded peer creation, continued progress with an overdue
FEC group, and randomized indexed queue insertion/removal/reuse.

pair-smoke/ validates the direct scaling runner/checker with four byte-verified
transfers using the same fixed baseline binary on both sides. This tests
measurement plumbing, not candidate performance or ranking. Fixed binary
production/scaling qualification remains required before performance claims.
The complete industry-leading objective remains active.

Final progress/window version passes Debug/ReleaseFast 110 tests and Windows
GNU compilation. It reschedules application work only after state changes and
avoids duplicate full-window send-buffer scans, retaining control and due
retransmission flushes. An actual UDP/decryption test verifies a due
retransmission still emits behind a full window. Four 4 MiB profiles win 8/8,
with 1.056-1.073 ratios and all intervals above parity. The final stock-Go matrix
has 384 verified transfers and 28/32 proven wins; N256 FEC remains slower.

The independent batch source prototype also verifies two real IPv4/IPv6 cases,
including wildcard per-message reply routing. It is preserved but not integrated.

The final duplicate-ID creation guard preserves one peer/timer per wire ID.
Its regression proves a second creation cannot replace the existing peer or
its deadline. Debug/ReleaseFast pass 111 tests and Windows GNU compiles; six
real shared/isolated/stock-Go smoke transfers validate the final guarded build.
This creation-only addition does not relabel the measured timing binaries.
