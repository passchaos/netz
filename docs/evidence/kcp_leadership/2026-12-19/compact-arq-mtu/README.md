# Full ARQ payload budget after compact-header confirmation

This checkpoint starts at `6fbfc756d676eabf7f35c7f97fb3d690abff8797` and retains
the complete Linux/aarch64 strongest-KCP objective. The fixed baseline is the
published RTT-aware retry production/scaling pair; `baseline.json` proves its
source and binary identity before this change.

Native records currently negotiate a 17-byte authenticated header instead of
28 bytes, but ARQ still reserves the 44-byte legacy authenticated overhead.
FEC framing is exactly 11 bytes and stays unchanged. This candidate reserves
the compact payload capacity during peer creation while keeping the initial
packing limit at the legacy budget. A valid authenticated compact marker
promotes that limit through `Session.setMtuWithinCapacity`, reusing existing
packet storage. Pending receive storage and FEC encoding/decoding capacity
already cover the maximum negotiated payload.

The new core operation validates range, existing fragment sizes and capacity
before changing the limit or congestion byte credit; it never allocates. The
existing allocating MTU setter keeps its behavior and shares validation.
Crypto sealing and budget promotion share `Context.usesCompactHeader`, so high
IDs or pre-seeded high counters retain legacy selection. Runtime contexts start
at packet zero, allow at most 2^20 fresh packets per u16 traffic-key epoch and
exhaust keys before 2^36 packets, below the 2^48 compact boundary. Cached
confirmation retransmissions reuse ciphertext and do not advance this counter.
The existing crypto fallback format and counter semantics remain available.

Tests cover four physical MTUs, FEC on/off, exact outer packet budgets,
pre-confirmation and compact promotion, high-ID/counter legacy selection,
no-allocation core transitions, busy queued/in-flight shrink and capacity errors.
Real UDP connected peers transfer four full-MSS records with FEC both off/on.
Current Debug is 338/338 with the public authenticated FEC echo; the first
verifier omitted the new importing test block and its original successful log
is retained. ReleaseFast/official-C 342 and both optimized peers pass.
All original 73 field offsets and six sizes pass in `layout.json`.

Production baseline SHA256:
`84294120c7a4867b435f6dda53239defd185f1beea4ec2b811b5c44d43a72b92`.
Scaling baseline SHA256:
`ef70c4685cb7487bcc6a02089207fe4656c23efd0be490694501727c4c6a2452`.

After frozen-image probes, complete native/Go/echo/stock-Go/bulk/mixed and
selected followups run serially on fixed CPUs. Every failed, slow or adverse
sample, source/dependency/workload hash and raw receipt remains retained.
The full objective includes all remaining service, resource, pacing/adaptation,
security, lifecycle and official-ikcp/QUIC requirements in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).


Frozen candidate production SHA256:
`8248f88cd2316dd03fba682d2f658513b6ea277330000a54e70dc8ce96a875f6`.
Frozen candidate scaling SHA256:
`7f39ee16d9d30f890bf95f669b57d4e4c38d273c7acf1b2d4687628e856a7090`.

Initial fixed RTT20 bulk qualification uses sixteen alternating pairs with
FEC on/off versus current native and pinned-Go peers, 128 transfers total.
Full native/Go/echo/stock-Go/bulk/mixed qualification remains required.


The 128-transfer initial RTT20 probe passes all independent checks. Non-FEC
throughput versus the frozen native baseline wins 1.0418 [1.0342,1.0477], while
FEC 1.0003 [0.9964,1.0032] crosses. Versus pinned Go, non-FEC wins 1.0065
[1.0011,1.0179] (1.11295 versus 1.11281 MiB/s medians), closing the former
RTT20 non-FEC throughput gap in this probe. FEC still loses 0.9711
[0.9636,0.9751] and is not relabeled as improved. All raw traffic/CPU/RSS
receipts remain in native-rtt20, native-rtt20-fec0 and go-rtt20.

The full six-stage 1,632-transfer matrix now runs on the same source/dependency
fingerprints and frozen peers. Default selection, full comparative performance
and the complete strongest-KCP goal require the remaining original gates.
