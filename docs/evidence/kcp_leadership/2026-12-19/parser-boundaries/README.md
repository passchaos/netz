# Parser and allocation-failure boundaries

Receive input now promotes contiguous segments into the ordered receive queue
before recording their ACK. A failed queue-capacity allocation therefore cannot
leave an ACK queued for data that remains stuck in the receive buffer, where the
peer would not retransmit it. Malformed multi-segment batches remain validated
in full before any state mutation, including ACKs that would otherwise retire
sent data.

FEC encoder `push` reserves coding storage before updating the pending group or
policy/acknowledgment history, so an allocation failure leaves group count,
first timestamp, acknowledged end, last push timestamp/gap and emitted frames
unchanged. New FEC decoder groups now store their first shard before evicting
cached groups or appending the entry; allocation failure preserves every
existing cached group, retained byte count and newest group identity, and a
retry can complete normally. Existing-group store and recovery paths retain
their bounded retention/eviction behavior.

No wire header, FEC frame, crypto record, handshake, configuration profile or
default policy changes. All audited hot layouts remain byte-identical to the
previous checkpoint: Peer 4992, Owner 880, Encoder 184, Context 3584, waiter
Node 64 and Registry 48, with every original member offset unchanged. The
previous fixed production/scaling/QUIC images are untouched; this checkpoint
makes no performance claim and promotes no default.

## Verification

`debug.log` records Debug `test-kcp` 381/381 (372 prior tests plus 9 new
boundary tests) and the public authenticated FEC echo example. `release.log`
records ReleaseFast 385/385 (381 `test-kcp` plus 4 official C `interop-kcp`
tests) and the public echo example. `build-peer.log` records the isolated
ReleaseFast production peer build at
`zig-out/boundary-qualified/bin/netz-kcp-native-peer` (SHA256
`09c0c67a6037b568bcaeb6b725584e31ca1d0a15d4160ab1567bbf26c1f38ddf`).
`layout.log` and `layout-audit.json` compare that candidate with the previous
fixed production image `5af2fb0fbf2e3b32e695bfb9dbc6147b40c9372af42cefa81115b4cad1dad3f7`.

New tests:

- `src/kcp/receive_test.zig`: allocation failure at every receive allocation
  point never acknowledges unpromoted data; transient failures recover on retry
  without leaking; eight malformed suffix variants plus a valid-ACK prefix
  leave send/receive/ACK/estimate/window state unchanged; receive-window wrap
  bounds queued and buffered segments and rejects out-of-window pushes without
  growing state.
- `src/kcp/fec/alloc_test.zig`: encoder storage allocation failure preserves
  the pending group and policy history and retries; decoder new-group failure
  at every allocation point preserves the existing cached group and retained
  bytes and retries.
- `src/kcp/runtime/boundary_test.zig`: authenticated malformed records
  (truncated, bad command, length overrun, fragment, impossible ACK, close,
  FEC, oversized datagram and malformed handshake) preserve the live
  connection and bidirectional delivery with FEC off/on; combined FEC,
  datagrams, pacing and per-connection endpoint bind/create/send releases every
  allocation failure point.

Existing tests continue to cover stale/invalid/duplicate ACKs, datagram queue
ownership and bounds, compact/MTU budgets, pacing queue bounds, key-update
failure recovery and official C interop.

## Remaining scope

The full strongest-KCP objective remains active. Remaining gates include
production lifecycle/platform pressure coverage, FEC default-path/adaptation
service qualification, expanded security gates, matched-startup QUIC
impaired-link/wire gaps, enabled-pacing CPU/tail costs, bottleneck adaptation,
FEC-off wire overhead and current-platform reference performance qualification
in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The functional commit `7d7c490bce` was pulled (already up to date),
reverified after pull with Debug 381/381 plus public echo
(`postpull-verify-debug.log`) and ReleaseFast/official-C 385/385 plus public
echo (`postpull-verify-release.log`), rechecked against the unchanged hot
layouts (`postpull-layout.log`), and pushed. `postpull-receipts.json` and
`publication.json` record the complete receipt; `git-pull.log` and
`git-push.log` retain the remote branch sequence.
