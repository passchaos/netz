# Native UDP batch implementation

Linux own-provider nonblocking recvmmsg/sendmmsg batches preserve per-message
source/destination metadata. Receive stages and ciphertext output rings are
bounded to 32 packets and allocated at bind. Pending raw packets remain owned
between polls; pending encrypted suffixes survive partial/failed output.
Nested output scopes coalesce ARQ, FEC, handshake and close output while retaining
fresh absolute socket deadlines. Existing providers/platforms use the single-packet
std.Io path. A configured batch size of one disables batching.

Final Debug passes 123 runtime/core tests; ReleaseFast plus interop passes 127 tests.
Windows GNU compilation, authenticated echo and both native/scaling builds pass.
Final production/scaling binaries are byte-identical to the fixed prompt candidates.
The binary comparison and complete logs are retained in this directory. Existing production
lifecycle/concurrency/FEC/source/instance tests pass. Added tests verify both IP
families, empty/truncated packets and order, mixed local reply addresses, partial
send prefix, expired kernel/staged packets, cancellation after a full receive
budget with committed data and unlocked state, one-slot active datagram reads,
and failed-output retry/counters. Ciphertext storage owns reused caller buffers.

The first test assumed four packets require four polls and timed out after the
first batch consumed them. It now verifies the actual received count. An initial
closed-descriptor injection returned Unexpected; the retained regression was
replaced by a real deadline failure/retry test for the supported socket contract.
All initial output and failed logs remain preserved.

The prompt candidate preserves immediate systematic output for small single-peer
writes, fixing the intermediate severe N1/1024/FEC regression. A focused runtime
regression observes successful systematic packet commit while the encoder is
still emitting parity and verifies all three actual encrypted packets in order.
Real 3000-byte authenticated FEC transfers pass with batch sizes 1/2/32 and the
portable Threaded provider.

The prompt native matrix completes 256 transfers and 16 eight-round rows, with
no failures. N64/N256 gains 1.120-1.242, all eight intervals above parity. N1
intervals cross parity. All 64 4 MiB transfers also pass, four paired gains 1.265-1.341 with intervals
above parity. Full stock-Go completes 384 transfers / 32 rows, no failures and
29/32 throughput intervals above parity. N256 FEC and isolated tails remain
unfavorable. A functional checkpoint requires commit/pull/reverification/push.
The complete industry-leading objective and N256 FEC/rate/platform gates remain open.
