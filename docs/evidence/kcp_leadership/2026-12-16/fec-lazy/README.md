# FEC lazy initialization candidate

Encoder encodePrefix reads only active data columns; unused data shards require
no memset. Receiver group storage is allocated without eager clearing. Physical
shards retain their actual lengths, and padding is zeroed only up to the actual
coding length before encoding/reconstruction. Flags are initialized, and virtual coding prefixes
are zeroed immediately before actual Reed-Solomon reconstruction. Fully delivered
physical groups compact before reconstruction and avoid virtual zeroing entirely.
Framing, allocations/retained-memory limits, all parity and the 5 ms deadline are
unchanged. This targets the verified pre-batch profile's ~13% memset cost.

Debug passes 124 runtime/core tests. A new deterministic nonzero-backed fixed
allocator test covers four real-data sizes, variable lengths, reverse ordering,
and every 56 bounded erasure pattern (up to two losses in 4+2). Existing maximum
erasure, partial-group/reuse, allocation-failure, vectors, authenticated UDP,
source/cancellation/identity/portable-provider tests remain in the full gate.

The initial candidate passes 128 ReleaseFast/interop tests and Windows compilation
and verifies 32 target transfers: N256/64/FEC paired gain 1.279, CI 1.241-1.306;
N256/1024/FEC gain 1.132, CI 1.077-1.150. That candidate retains eager physical
padding and is explicitly separate. The complete lazy-padding candidate passes
124 Debug tests and Windows compilation; ReleaseFast and its full fixed native
scaling/bulk and stock-Go comparisons are in progress. No final gain or leadership
is claimed. All initial results remain preserved.
All completed changes require commit/pull/reverification/push.

Final complete candidate passes 124 Debug, 128 ReleaseFast/interop tests,
Windows GNU compilation, authenticated echo and native/scaling builds.
The full native matrix verifies 256 transfers / 16 rows, eight intervals above
parity and none demonstrating significant regression. N64/N256 FEC gains are
1.173-1.202; N256/1024/FEC wins 8/8, ratio 1.138, CI [1.127, 1.148],
CPU 2.688 to 2.337 seconds. All 64 4 MiB transfers and 32 refinement pairs pass;
those intervals cross parity and prove no separate gain.

Full stock-Go verifies 384 transfers / 32 rows, with 28/32 throughput intervals
above parity. N256/1024/FEC shared remains slower (paired 0.763); isolated
reaches parity with a crossing interval and higher tail latency. Verified current
profiles have 701/697 samples, zero lost samples; memset is 1.44%/0.87%,
clock reads 23.07%/21.01%. All original acceptance and industry-leading goals
remain active. This functional checkpoint requires commit/pull/reverify/push.
