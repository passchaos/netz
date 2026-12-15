# Systematic FEC codec verification

The native codec uses GF(256), polynomial 0x11d, with a systematic normalized
Vandermonde generator compatible with `klauspost/reedsolomon v1.14.2`.
Six pinned reference combinations verify every parity byte and full recovery
from the maximum allowed number of erased data shards. Exhaustive 3/2 erasure
patterns and all codec/decode allocation failures are also verified.

The integrated KCP suite passes 29 tests (25 native/aggregation tests plus four
official ARQ interop tests) in Debug and ReleaseFast. Current sources compile
for x86_64 Windows GNU. [Release log](release.log) and [Windows log](windows.log)
record the checks. The fixture generator and its locked Go manifest live next
to the codec under `src/kcp/fec/fixtures/`.

This delivers the erasure codec. UDP FEC framing, shard-group expiry/resource
bounds, adaptive receive configuration, encryption integration and FEC
performance comparison remain required by the full acceptance contract.
