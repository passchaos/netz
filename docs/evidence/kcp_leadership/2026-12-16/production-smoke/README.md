# Stock kcp-go production comparison smoke

All 56 byte-verified transfers and 28 requested paired rows pass. This is one
round with short workloads, not qualification or industry leadership evidence.
It covers AES-256-GCM, FEC off/10+3, congestion on/off, loopback, RTT 20 ms and
RTT 20 ms with 1% independent seeded loss. No failed attempt was dropped.

The runner preserves stock kcp-go UDP batching, matches immediate ACK/MTU/window
and ARQ timing settings, and records different framing/security/close semantics.
Both bulk endpoints verify all bytes; sender timing ends after the receiver's
length/checksum receipt. Raw logs, requested matrix, binary/source/reference
hashes, resource counts and independent checker are retained. A full baseline
requires eight alternating rounds with the original workload sizes. CPU counts
here include process startup and drain; received Go bytes are explicitly inferred
from authenticated plaintext counts plus AEAD overhead.
