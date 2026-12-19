# QUIC STREAM retransmission packet-number budget

The current KCP/QUIC core comparison stopped after 203 completed transfers:
QUIC's `rtt20_loss1` bulk pair 3 returned `DatagramTooLarge`. The independently
sampled authenticated-runtime comparison reproduced the same seeded failure.
Both partial matrices, successful trials and failed client/server logs remain
preserved in the adjacent evidence directories.

The Debug probe reproduced the failure on round 15. Its error trace identifies
`Connection.retransmitCandidateOnPath`: recovery retains the reliable payload
from the original packet, but a larger truncated packet-number field can make
the retransmitted packet exceed the 1280-byte path limit.

Automatic STREAM packetization now retains three bytes for possible growth
from a one-byte packet number to a four-byte number. Both automatic single and
batch STREAM budget checks share `stream_packet_budget.zig`. Actual packet
numbers remain adaptive. This changes automatic payload packing slightly;
complete performance comparisons use freshly built fixed binaries.

The real-UDP regression loses a two-packet numbered STREAM flight and forces
valid skipped packet numbers requiring two, three and four bytes. It verifies
retransmission and the decrypted data prefix. Before the change it fails at
the same `DatagramTooLarge` check; after the change all 36 focused tests pass.
The complete Debug suite passes 1231 tests with two skips. The optimized fixed
binary completes sixteen seeded 1% loss bulk probes without failures. The repaired full ReleaseFast suite passes 1231/1233 tests with two skips;
its final receipt is retained with the complete comparison matrices.

The existing native KCP candidate and its old/new compatibility qualification
remain owned by the active MTU recovery pipeline. This QUIC fix and the
additional comparisons do not establish the complete strongest-KCP objective
in `docs/kcp/ACCEPTANCE.md`.
