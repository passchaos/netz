# First connection-direction state admission

The runtime baseline is pushed d97d62742. The current Linux/aarch64 CPU profiles
verify 250 MiB in each direction for N256/1024, with and without FEC. The four
captures contain 6217 cycles:u samples, zero lost samples, and preserved raw
captures in ../data-qualified-profile/. Clock reads use 21.85/21.31% of client/
server user cycles with FEC and 25.86/24.88% without. State admission and progress
polling are major ancestors. These instrumented times do not rank throughput.

The original direction acquisition releases state and immediately reacquires it
for the first read/write/close check. A true bound connection with ready input
reproduces `expected 1, found 2` clock calls on the pushed baseline: 154 tests
pass and one fails (155 total). The candidate keeps the admitted state guard
continuously held into the first check. Every later entry after an unlocked wait
uses the original deadline with fresh admission; no Peer pointer crosses polling.
No Peer or Owner fields are added. DWARF layouts remain Peer 4960 / Owner 848,
with every field matching baseline for all three completed candidates.

Every initial and unsuccessful candidate is preserved with exact embedded
source patches/new sources, binary hashes, build logs, raw samples and checks:

- The operation-object candidate passes Debug156/ReleaseFast160 and all
  256 native scaling / 64 bulk transfers. It proves nine scaling gains, no
  significant scaling regression, and all four bulk intervals cross parity.
  Init/deinit remain out-of-line in the fixed binary.
- The fully inline object candidate passes the same functional gates and
  completes 320 native transfers. It regresses N1/64 (ratio 0.9878, interval
  0.8207-0.9985) and FEC/congestion bulk (0.9934, 0.9887-0.9984), so it is
  not adopted. Independent checkers still verify its complete bytes and coverage.
- The direct-Guard-copy candidate also completes 320 native and 384 stock-Go
  transfers, with no failures. Twelve native scaling gains and no significant
  scaling regressions do not override its FEC/congestion bulk regression
  (0.9919, 0.9778-0.9990). It is not adopted. N256 shared 1024/FEC remains
  22.469 versus Go 30.186 MiB/s; isolated throughput wins 1.020 but p99 is
  49.699 versus Go 13.577 ms. The limitations stay visible.

The current candidate returns a pointer view of the single admitted Guard,
eliminating the extra Guard copy. Inner unlock marks that same guard inactive;
the next entry reacquires state with a fresh deadline. Outer cleanup unlocks an
unused guard before releasing direction ownership. All 156 Debug and 160
ReleaseFast/core/official ikcp tests, authenticated echo and both builds pass,
including empty input/segments, expiration, cancellation, abort, shutdown,
remote close, instance reuse, FEC/OOB and exact limited/output-failure prefixes.

The current candidate's first gate verifies all 64 four-profile 4 MiB transfers.
No interval demonstrates a significant regression. FEC/congestion is a 1.0561
paired gain (interval 1.0294-1.0618, 7/8 wins); the other three intervals cross
parity. Complete 256 native and 384 stock-Go scaling matrices verify all bytes
and coverage with zero failures; both independent checkers pass. Ten of 16
native scaling throughput intervals exceed parity and none demonstrate a
significant regression. Stock-Go throughput has 29 of 32 intervals above parity.
N256 shared 1024/FEC still loses (21.790 versus Go 28.518 MiB/s, ratio 0.7567,
interval 0.7450-0.7668). Isolated throughput crosses parity (ratio 1.0273,
interval 0.9517-1.0339) and p99 remains 51.957 versus Go 13.935 ms.
These limits remain acceptance work. The functional checkpoint still requires
commit/pull/reverification/push. No industry-leading claim is established.

All parity, 5 ms partial-group service, buffering, crypto, UDP batching and
deadlines remain unchanged. The original goal remains open on Linux/aarch64,
including read/poll/shared-wake costs, FEC configuration/adaptation, pacing,
lifecycle/security/resource and current official ikcp/QUIC comparative gates.
