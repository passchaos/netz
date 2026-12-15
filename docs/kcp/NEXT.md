# KCP goal continuation

The active user objective is industry-leading functionality and performance,
including production UDP connections, FEC and authenticated encryption. It is
not achieved. Do not reduce the objective to the completed core/benchmark work.
The full gate list is [ACCEPTANCE.md](ACCEPTANCE.md).

Completed and pushed:

- `895f38dba`: ACK-only output and bounded ACK count/deadline scheduling.
- `3af7a9df4`: matching-policy, identical-driver official ikcp comparison.
  All 224 transfers verify bytes and completion; 14 paired summary rows.
  Only immediate-ACK loopback bulk demonstrates a gain (1.16x, 7/8 wins,
  bootstrap interval above parity). Other intervals cross parity.
- `75a4e2c32`: systematic Reed-Solomon codec. Six combinations match pinned
  `klauspost/reedsolomon v1.14.2` and recover maximum data erasures.
  Debug/ReleaseFast and Windows compilation pass; packet FEC is still pending.
- Validated runtime setters, impossible-ACK rejection and sparse receive
  allocation are implemented in this checkpoint; 37 core/interop tests and
  Windows GNU compilation pass. The sparse-allocation test first
  reproduced OutOfMemory with a 16 KiB allocator and a 65535-segment window.

Evidence and tools:

- `tools/interop/kcp/comparison/`: shared-driver reference adapter and paired
  runner/checker. Baseline in `docs/evidence/kcp_leadership/2026-12-15/core/`.
- Preserved session binaries: `zig-out/bin/netz-kcp-quic-baseline` (original
  scheduled-ACK QUIC comparison) and `zig-out/bin/netz-kcp-ikcp-baseline` (first
  direct implementation comparison). These are local artifacts, not portable
  committed binaries. Recorded hashes and original source revisions identify
  their provenance; rebuild historical sources when necessary.
- A 1 GiB baseline CPU profile under `profile/` has 449 cycles:u samples.
  Application checksum work contributes about 27%; do not attribute this to
  protocol overhead. `perf` works for same-user user-space sampling here.
- Current reference checkout `/tmp/netz-kcp-go-reference` at
  `f7d332cad5a5abc5ded9bc02f89f81803ffff866`; host Go is 1.27.3.
  The production kcp-go public API has stream connections/listeners, FEC,
  AEAD, a shared timer scheduler, batched UDP, rate limits and OOB data.
  A direct kcp-go benchmark has not yet been implemented.

Next required work:

1. Implement the production UDP layer with client/listener/connection lifecycle,
   bounded admission and buffering, deadlines/cancellation, shared timer
   scheduling with idle suspension, source-address preservation and batched I/O.
2. Add authenticated packet protection with standard AES-GCM/ChaCha20-Poly1305,
   prepared vail contexts, fresh handshake-derived directional keys, safe nonce
   counters, replay filtering, key updates and authenticated close handling.
   A stateless cookie can validate return addresses before allocating sessions;
   fresh acceptance entropy must prevent key/nonce reuse on handshake replay.
3. Integrate the FEC codec into bounded shard groups, framing, expiry and
   authenticated receive processing. Validate configurable/adaptive profiles
   and interoperability, not only arithmetic vectors.
4. Add the kcp-go production comparison and complete multi-connection, loss,
   bandwidth contention, FEC, security, CPU/allocation/memory and portability gates.
5. Profile before hot-path changes. Candidates include clock/scheduling work,
   payload allocation, queue operations and FEC SIMD. Preserve fixed baselines
   and measure paired gains; no such optimization is claimed yet.

All functional changes require commit, pull/rebase, relevant re-verification
and push. Keep the goal active while any gate or required feature remains.


Latest verified transport building blocks:

- `c922ff289`: established packet AEAD/replay/key updates, committed and pushed.
- FEC packet groups and cookie/X25519 handshake are now verified by 62 tests in
  Debug/ReleaseFast and by Windows compilation. Session 13970 completed with
  exit code zero; do not restart it. Its logs are retained under
  `docs/evidence/kcp_leadership/2026-12-15/transport-primitives/`.
- Next implement actual UDP client/listener/connection lifecycle. The runtime
  must generate fresh private seeds and nonces, preserve active acceptance
  idempotency, admit server connections only after encrypted confirmation,
  use per-peer crypto contexts and FEC groups, and handle close/EOF/deadlines.
- Crypto overhead is 44 bytes and FEC header/length overhead is 11 bytes;
  derive the ARQ MTU from the negotiated UDP payload limit. Admission, buffered
  data, timer scheduling, concurrent operations, source address preservation,
  batched I/O and kcp-go production comparison are still required gates.
