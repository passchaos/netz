# Data-only packet FEC recovery

The fixed runtime baseline is pushed 547de2b3d. Codec.reconstructData shares the
validated reconstruction algorithm and restores missing data while preserving
absent parity buffers and false presence flags. Generic reconstruct continues
to restore data and parity. Packet Group.recover uses the data-only path;
encoder profiles, all parity output, 5 ms partial-group deadlines, authentication,
receiver expiry/memory limits and wire bytes remain unchanged.

The original packet regression passes 147 tests and fails one (148 total):
after recovered-data delivery fails, the baseline has regenerated an absent
parity shard. The fixed test preserves poisoned parity through the callback
error, retries delivery with Decoder.drain, compacts retained storage, and
rejects duplicate delivery when a late parity packet arrives.

Current Linux/aarch64 Debug passes 152 tests, and ReleaseFast/core/official ikcp
interop passes 156. Authenticated UDP echo and production/scaling builds pass.
New unit tests cover all bounded 4+2 erasures, no allocations when data is
present, both decode-matrix allocation failures preserving buffers and flags,
and six pinned klauspost/reedsolomon v1.14.2 maximum-erasure profiles through
32+16. All existing poisoned-storage/virtual-shard/expiry/allocation/crypto/ARQ
tests remain passing. The Windows compilation log predates the user's platform
narrowing and remains historical; no further other-platform work is required.

All 256 native scaling and 64 four-profile 4 MiB transfers complete and pass
independent checkers. Every throughput interval crosses parity, so these
requested default matrices show no statistically significant regression or
proven optimization gain. Keep all slow samples and wide intervals.

The first complete stock-Go attempt is preserved under
../data-recovery-production/: 447 successful transfers and one failed stock-Go
startup (UDP EADDRINUSE, then invalid barrier), with no completed workload
record from the failed peers. Its independent checker rejects the matrix.
The driver reserved ports too briefly; the independent port fix 48ddbf0fa is
committed, pulled, reverified and pushed. All original samples remain intact.

The same immutable candidate binaries complete the full original 448-transfer
production matrix in ../data-recovery-production-v2/: 28 complete paired rows,
zero failures, and independent qualification passes. Twenty-four ratio intervals
exceed parity, two cross it, and two remain below it. Nothing replaces the failed
pair in the first matrix. Source and runtime binary identity are checked after
the port-fix synchronization. The functional checkpoint requires the final
commit/pull/reverification/push sequence before completion.

All four loopback bulk profiles beat stock Go: native 241.605/242.192 MiB/s
without FEC and 189.592/190.059 with FEC, versus Go 83.327/116.840 and
100.929/98.568 respectively (congestion off/on). RTT20 congestion-enabled
bulk remains slower, native 1.076 versus Go 1.116 MiB/s with or without FEC,
paired ratio 0.964. These visible gaps keep industry leadership unproven.
The before/after native intervals all cross parity, so the stock-Go differences
must not be attributed to data-only recovery as a measured optimization gain.

Manifests embed baseline revision, exact source patch/new source, workloads and
binary hashes. Logs retain the red baseline, standalone six-test prototype,
Debug/ReleaseFast/echo/build checks and all attempted comparisons. Subsequent
work and acceptance focus on Linux/aarch64. Profile before optimizing available
stream reads or state/wake scheduling; original FEC policy, pacing, lifecycle,
security/resource, official ikcp/QUIC and industry-leading goals remain open.
