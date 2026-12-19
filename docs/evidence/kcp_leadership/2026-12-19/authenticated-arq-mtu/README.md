# Retained receive-capacity candidate: not adopted

This candidate completed 2,240 successful transfer checks and all 16 raw-audit
stages, but it does not satisfy the final compatibility requirement. Historical
pre-compact commit `93cec7dcf170be2a87c389988553bba5240e85a8` reads all 32 bits
of seen_epoch and rejects an initial high-bit capacity declaration. The recent
compact peer matrix cannot establish compatibility with that generation.
The corrected final candidate is [confirmed-arq-mtu](../confirmed-arq-mtu/README.md).
All frozen source manifests, successful/slow timing, native/Go/service matrices,
full-size recent-peer transfers and the interrupted 115-success/24-timeout echo
stage remain retained. Its complete 192-transfer echo rerun had zero failures.

The preserved construction and earlier verification notes follow.

This candidate retains the full Linux/aarch64 strongest-KCP objective. The
preceding [initial MTU candidate](../compact-arq-mtu/README.md) has all 1,760
probe/primary transfers passing, but its added full-size mixed-version probe
finds a real gap: new-client/old-server FEC bulk times out. The original mixed
echo sizes could not establish compatibility for maximum FEC shards. Initial
sources, frozen images and all three successful/one failed mixed trials remain
preserved; that candidate is not adopted.

Both peers reserve compact payload capacity, initially retaining the legacy
packing limit. Non-FEC receivers already admit full compact ARQ records. FEC
promotion additionally requires an authenticated receive-capacity declaration.
The existing exact capability marker remains unchanged. Capacity-bearing
connect_ack/pong records use the legacy header's upper seen-epoch half, leaving
the low u16 epoch and nonce unchanged. Old native decoders ignore that upper
half, authenticate the complete header and keep their existing compact-header
negotiation. New receivers read the declaration only after successful AEAD
authentication. A capability pong uses eleven additional bytes once, with no
extra packet or round trip; normal data records remain compact.

Crypto sealing, retry/key-confirmation handling and budget promotion share this
explicit declaration. All existing packet counters/key budgets and core MTU
setters retain their contracts. The capacity-only core operation reuses owned
storage, preserving fragments and failure atomicity. No persistent hot-state
fields are added; all original offsets and six type sizes remain required.

Independent Go generation now includes nine AEAD packet vectors across all
three suites. The original six packet bytes remain identical; the three new
vectors cover authenticated capacity metadata. Tests also cover tampering,
nonzero epoch values, nonce preservation, invalid capability kinds, legacy
FEC selection and full-MSS real UDP transfers. The full-size mixed-version
matrix is required before complete native/Go/echo/stock-Go/bulk/mixed timing.

The frozen baseline remains the published RTT-aware retry pair at `6fbfc756d`.
Current status: source prepared; Debug339 and ReleaseFast/official-C343 builds
follow. Every negative/slow/intermediate result remains retained. This work
does not complete remaining FEC/RTT20, wire, pacing/adaptation, security,
lifecycle, resource and official-ikcp/QUIC requirements in ACCEPTANCE.md.


Corrected Debug 339/339 and public authenticated FEC echo pass. The initial
standalone header fixture omitted the tag-sized decode buffer; that failure
and correction are retained. ReleaseFast/official-C343 is running. The first
fixed-image gate is a full-size old/new bulk matrix across both roles, FEC
on/off, loopback/loss1 and eight alternating pairs (64 transfers), verified
from actual peer logs by `check_mixed_bulk.py`.


Corrected Debug339 and ReleaseFast/official-C343 pass, including public
authenticated FEC echo, all nine independent Go vectors and unchanged original
six vector bytes. All original 73 offsets and six hot-state sizes pass in
`layout.json`; source/dependency inputs remain unchanged. Frozen production
SHA256 is `171a3bf4bc8b47a96820f7527b6e11c4d3e75ed7dee0b3fa48e67814b72ab31d`;
scaling is `ebb123994483219e09e4cb2c788b6ef5c9e280256408e42c3403b593aa9600e8`.
The initial full-size mixed-version gate now runs before performance timing.


All 64 full-size mixed-version bulk transfers pass independent raw checks:
new/old client/server roles, FEC off/on, loopback and RTT20-loss1, eight
alternating pairs. The initial new-client/old-server FEC timeout is repaired.
Old compact-capable FEC peers keep the legacy ARQ budget; full receive capacity
is promoted only when authenticated metadata confirms it. The original
compact marker and low seen-epoch/nonce interpretation remain compatible.
All raw logs and the failed initial candidate remain retained. The fixed
RTT20 native/Go probe now runs before the complete six-stage matrix.


All 128 RTT20 probe transfers pass independent checks. Non-FEC versus current
native wins 1.0432 [1.0374,1.0451]; FEC 1.0001 [0.9956,1.0037] crosses.
Against pinned Go, non-FEC wins 1.0060 [1.0013,1.0083], with medians
1.11794 versus 1.11056 MiB/s. FEC remains slower 0.9686 [0.9642,0.9714],
with 1.07392 versus 1.10754 MiB/s; this gap is retained. The complete six-stage
1,632-transfer matrix now runs on the same frozen images. The successful
64-transfer maximum-size mixed-version gate precedes it; no narrow small-echo
check is used to establish full-size compatibility. Full followups, raw audits
and commit/pull/reverify/push remain required before this functional checkpoint
is treated as complete; the strongest-KCP objective remains active.
