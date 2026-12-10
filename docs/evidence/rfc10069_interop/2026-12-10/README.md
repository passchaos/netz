# RFC 10069 external interop - picoquic handshake and path CID (2026-12-10)

> Project decision (2026-12-10): RFC 10069 multipath validation is internal
> closed-loop; external peer cross-validation is not required for this new
> RFC. This directory archives the picoquic attempt for reference only. It
> found and fixed one real netz gap (proactive path-CID issuance on an open
> path, `85fa959b`); the remaining differences are peer-side.

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
netz revision `d0410608` plus the interop changes below. Peer: picoquic HEAD
`6ba6804` (2026-12-09), built with `-DPICOQUIC_FETCH_PTLS=Y`, run as
`picoquicdemo -M`.

## Result

- netz-net self-test with `--multipath`: handshake, echo and close pass,
  so the flag advertises and accepts `initial_max_path_id` between netz
  peers.
- picoquic client to netz server: the QUIC handshake completes. The netz
  server logs
  `record=multipath-negotiation ... local_max_path_id=1 peer_max_path_id=2`,
  so both endpoints parsed the other's `initial_max_path_id` transport
  parameter (RFC 10069 section 3): netz advertised 1 and picoquic advertised
  2.
- The drain mode lets the demo connection close cleanly. netz proactively
  accepts path 1 and issues a path-bound CID; after the fix described below
  the server logs `record=interop-path-cid result=ok`, and picoquic's qlog
  receives the frame:
  `path_new_connection_id path_id=1 connection_id=6d78303163696431`
  (hex for `mx01cid1`). This proves PATH_NEW_CONNECTION_ID interop.
- picoquic did not send a PATH_CHALLENGE in this demo scenario, so path 1
  remains unvalidated (`path1_present=true path1_validated=false
  path1_rx_bytes=0`). The demo's `-A 0.0.0.0/0` alternative-path creation
  needs a different client shape (or a longer scenario) before PATH_CHALLENGE
  and PATH_RESPONSE can be observed.

## RFC compliance fix found by the interop

`sendPathNewConnectionId` used to send the frame on the target path, so it
returned `PathNotValidated` for an unused path. RFC 10069 section 3.2.1
recommends issuing CIDs for unused path IDs and shows the frame traveling on
path 0; the function now keeps the target path when it is validated and
otherwise sends on the first open path. The 73 focused RFC 10069 tests and
the 35-test distinct-loopback-alias gate pass with the change.

Raw logs: [picoquic-handshake-server.log](picoquic-handshake-server.log),
[picoquic-path-cid-server.log](picoquic-path-cid-server.log).

## Internal closed-loop validation at `81638838`

`zig build test-quic -j1` at `81638838`, after the path-CID fix, passes:
1230 passed, 2 skipped, 0 failed. Log: [quic-root.log](quic-root.log).
The cross-protocol roots at `71958e94` also pass: HTTP/3 1017/1017
([log](http3-root.log)) and WebTransport 806/806 ([log](wt-root.log)).
Together with the focused RFC 10069 tests (73), the
distinct-loopback-alias gate (35) and the aggregation A/B, this is the
multipath acceptance evidence per the project decision; no external peer is
required.

## Path validation attempt against the picoquic server

The netz client gained `--open-path` and `--alpn=`. With the picoquic server
(`picoquicdemo -M -p <port> -c <netz-test-cert> -k <netz-test-key> -w <dir>`,
ALPN `hq-interop`, which picoquic's ALPN selector accepts):

- the handshake and TP negotiation succeed (`peer_max_path_id=2`);
- the client opens path 1, issues its own path-1 CID, sends
  PATH_CIDS_BLOCKED (the peer has not provided a path CID) and one
  PATH_CHALLENGE;
- picoquic never issues a path-1 CID (`peer_path_cid_bytes=0`), so it never
  answers the challenge and the path stays unvalidated. picoquic HEAD
  `6ba6804` also has no PATH_CIDS_BLOCKED handling (the frame is absent from
  its source), so this is a peer-side provisioning gap for client-opened
  paths, not a netz failure.

## Next

- Either patch picoquic to issue path CIDs for unused path IDs, or use its
  client direction with an application response it accepts, so
  PATH_CHALLENGE/PATH_RESPONSE and PATH_ACK are exercised across
  implementations.
- Then carry application data on both paths and verify netz `PathStats`
  against the peer's path counters.
