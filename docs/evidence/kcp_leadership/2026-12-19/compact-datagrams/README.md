# Compact authenticated datagram capacity

Unreliable datagrams previously subtracted the 44-byte legacy authenticated
overhead from the negotiated UDP MTU even after both peers negotiated the
33-byte compact header. Datagram capacity now follows the same
`usesCompactHeader()` predicate as outbound record sealing: compact peers get
the full 1247-byte payload budget at a 1280-byte MTU (33-byte header/tag),
while legacy peers and peers with high connection IDs or pre-seeded counters
retain the 44-byte bound and 1236-byte payload budget. Datagram framing,
AEAD, replay/key handling, negotiation and defaults are unchanged.

Real UDP regressions verify the exact 1280-byte wire record for the maximum
1247-byte datagram with FEC on and off, byte-identical echo delivery, the
rejected 1248-byte payload, and the compact/legacy capacity predicate. Docs
for authenticated datagrams and packet MTU bounds record the new budget.

## Verification

`debug.log` records Debug `test-kcp` 388/388 (386 prior tests plus 2 new
datagram capacity tests) and the public authenticated FEC echo example.
`release.log` records ReleaseFast 392/392 (388 `test-kcp` plus 4 official C
`interop-kcp` tests) and the public echo example. No hot state layout or wire
header format changed; `layout.log` and `layout-audit.json` recheck the same
byte-identical layouts: Peer 4992, Owner 880, Encoder 184, Context 3584, waiter
Node 64 and Registry 48. No performance claim or default promotion follows;
full unreliable-datagram comparative qualification remains open.

The complete strongest-KCP objective remains active. Remaining gates include
production lifecycle/platform matrix coverage, FEC default-path/adaptation
service qualification, expanded security gates, matched-startup QUIC
impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck adaptation,
FEC-off wire overhead and current-platform reference performance qualification
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit `d1c274db98` was pulled (already up to date),
reverified after pull with Debug 388/388 plus public echo
(`postpull-verify-debug.log`) and ReleaseFast/official-C 392/392 plus public
echo (`postpull-verify-release.log`), rechecked against the unchanged hot
layouts (`postpull-layout.log`), and pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
