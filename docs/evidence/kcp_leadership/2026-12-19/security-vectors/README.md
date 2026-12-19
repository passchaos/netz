# Cross-suite handshake vectors and runtime tamper rejection

Independent Go handshake generation now covers all three authenticated AEAD
suites and multiple parameter sets: default parameters, stream-off with
datagrams+FEC 10/3 and mtu 1200/ack 1/0, mtu 900/ack 8192/5000, and an
asymmetric client 1280/server-selected 1100 parameter set. The native client
and server match every HELLO, COOKIE, FINISH, ACCEPTED byte and derived
connection master for all four cases. The original single handshake fixture and
the existing packet fixtures remain byte-identical.

A real authenticated UDP regression now runs every suite (AES-128-GCM,
AES-256-GCM, ChaCha20-Poly1305) with FEC off and on, verifying stream and
unreliable datagram delivery, rejecting a tampered authenticated record through
the runtime authentication-failure counter without disturbing the connection,
and delivering subsequent stream data. No production source, wire format,
profile or default policy changed; hot layouts are unchanged.

## Verification

`debug.log` records Debug `test-kcp` 390/390 (388 prior tests plus the new
handshake-vector and runtime AEAD suite tests) and the public authenticated FEC
echo example. `release.log` records ReleaseFast 394/394 (390 `test-kcp` plus 4
official C `interop-kcp` tests) and the public echo example. `layout.log` and
`layout-audit.json` recheck the same byte-identical layouts: Peer 4992, Owner
880, Encoder 184, Context 3584, waiter Node 64 and Registry 48. No performance
claim follows; expanded production security gates and all other remaining
requirements stay open.

The complete strongest-KCP objective remains active. Remaining gates include
expanded production security and lifecycle/platform qualification, FEC
default-path/adaptation service qualification, matched-startup QUIC
impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck adaptation,
FEC-off wire overhead and current-platform reference performance qualification
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit `8f6d16d2db` was pulled (already up to date),
reverified after pull with Debug 390/390 plus public echo
(`postpull-verify-debug.log`) and ReleaseFast/official-C 394/394 plus public
echo (`postpull-verify-release.log`), rechecked against the unchanged hot
layouts (`postpull-layout.log`), and pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
