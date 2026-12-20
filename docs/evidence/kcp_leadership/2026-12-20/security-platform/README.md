# Expanded security and platform qualification gates

This test-only checkpoint expands production security and current-platform
coverage without changing production KCP code, wire formats, defaults or hot
layouts.

## New real-UDP coverage

`src/kcp/runtime/security_matrix_test.zig`:

- Tampered authenticated ACK, close and OOB records (FEC off and on) are
  rejected with incremented authentication-failure counters; client
  `send_una`, `receive_next`, `remote_final`, connection status and received
  OOB count remain unchanged, and bidirectional authenticated delivery
  continues afterwards.
- A valid encrypted record sent from a different UDP source address is rejected
  as an invalid packet before decryption/delivery; authentication-failure and
  OOB counters stay unchanged, no OOB enters the queue, and valid delivery
  succeeds afterwards.
- With a runtime authentication-failure budget of 2, two tampered records are
  counted, then a subsequent valid record is rejected at the budget boundary:
  no OOB is delivered, the endpoint failure counter advances, and the peer
  context stays at its configured count of 2.

`src/kcp/runtime/platform_test.zig`:

- On Linux, authenticated UDP endpoints bound to the loopback interface by
  name (`lo`) and by resolved interface index complete FEC off/on connect,
  echo and graceful close; a missing interface name returns
  `error.InterfaceNotFound`.
- An IPv6 wildcard authenticated listener with FEC enabled preserves the
  reply source and completes connect, echo and graceful close lifecycle with
  one accepted connection.

## Verification

`logs/debug.log` records Debug `test-kcp` 412/412 (407 prior tests plus five new
security/platform tests) and the public authenticated FEC echo example.
`logs/release.log` records ReleaseFast 416/416 (412 `test-kcp` plus 4 official C
`interop-kcp` tests) and the public echo example. No production source changed
relative to the ikcp-requalification checkpoint; `layout.log` and
`layout-audit.json` recheck the same byte-identical hot layouts: Peer 4992,
Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry 48. No
wire/profile/default change or performance claim follows.

The complete strongest-KCP objective remains active. Remaining gates include
QUIC rate10 plain/FEC and plain echo wire, enabled-pacing CPU/tail, broader FEC
service/loss matrix, further expanded lifecycle/platform coverage and the
broader production/service gates in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Publication verification

The checkpoint commit `da9d81a96c` was pulled (already up to date), reverified
after pull with Debug 412/412 plus public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 416/416 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
