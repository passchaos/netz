# RFC 10069 QUIC multipath — implementation plan

Status: **milestones 1-6 implemented; external interop open**. netz supports
RFC 9000 connection migration and path validation (active migration, NAT
rebinding, preferred address, `disable_active_migration`), and application-
level multipath over independent connections (`docs/http3_multipath.md`).
RFC 10069 (formerly `draft-ietf-quic-multipath`) is a published IETF QUIC
extension; the wire foundation, per-path transport state, CID binding, path
lifecycle, scheduling helper and loopback evidence are complete. Only a
public RFC 10069 peer for external interop is missing.

## What the RFC adds

- Transport parameter `initial_max_path_id` (0x3e): the highest path ID an
  endpoint will maintain at handshake.
- Path IDs: path 0 is the initial path; new IDs are monotonically increasing
  and never reused. Every connection ID is bound to exactly one path ID.
  Path IDs are 32-bit because the PPN nonce carries them in its high 32 bits;
  larger values are protocol violations.
- One packet number space **per path**; each path's numbers start at 0. The
  AEAD nonce uses a 96-bit path-and-packet-number (PPN) field instead of the
  packet number alone, so nonces stay unique across paths.
- 1-RTT-only frames:
  - `PATH_ACK` (0x3e/0x3f, with and without ECN counts)
  - `PATH_ABANDON` (0x3e75)
  - `PATH_STATUS_BACKUP` (0x3e76), `PATH_STATUS_AVAILABLE` (0x3e77)
  - `PATH_NEW_CONNECTION_ID` (0x3e78), `PATH_RETIRE_CONNECTION_ID` (0x3e79)
  - `MAX_PATH_ID` (0x3e7a), `PATHS_BLOCKED` (0x3e7b),
    `PATH_CIDS_BLOCKED` (0x3e7c)
- Standard `NEW_CONNECTION_ID`/`RETIRE_CONNECTION_ID` remain valid for path 0
  only; CID rotation cannot cross paths. Retiring CIDs does not close a path;
  only `PATH_ABANDON` does.
- RFC 9000 `PATH_CHALLENGE`/`PATH_RESPONSE` validate new paths; the RFC leaves
  address discovery and traffic scheduling to the application.

## Milestones

1. **Wire foundation (no behavior change).** — **done.** `initial_max_path_id`
   is in the transport parameters (default disabled), the nine frame types are
   in the codec with encode/decode/wire-length coverage, qlog frame views
   exist, and every `PATH_*` frame is a protocol violation on receive unless
   `initial_max_path_id` was advertised (and cannot be sent unless the peer
   advertised it). Path identifiers are capped at the 32-bit PPN ceiling on
   both encode and receive, and received path IDs must stay within the locally
   advertised limit. Unit tests: transport-parameter round trip, frame round
   trips at varint boundaries, rejection without negotiation, and unknown-frame
   behavior unchanged.
2. **Per-path packet number spaces.** — **in progress.** Done: the RFC 10069
   §2.4 PPN nonce (`protection.packetProtectionNonceForPath` /
   `pathAdjustedIv`), path-adjusted 1-RTT keys (`withPathIv` /
   `keyUpdateKeysWithPathIv`, path 0 byte-identical to RFC 9001), and
   `quic.path.State` — one per path holding its packet number space plus an
   independent congestion controller, pacer, RTT estimator, ECN state and
   retransmittable-frame recovery queue (packet numbers restart per path, so
   the recovery queue must never be shared).
   Path 0 is a `quic.path.State` and the connection path registry
   (`addPath`/`findPath`/`pathState`/`pathCount`) creates the same shape for
   extra paths. `Connection.sendOnPath(path_id, frames)` sends one packet on a
   registered path using that path's packet number, PPN nonce, congestion,
   pacer, RTT, ECN and recovery state while path 0 keeps the existing fast
   path. `processReceivedBytesOnPathAt(path_id, ...)` opens extra-path
   datagrams with the PPN nonce, tracks their packet numbers in the path's
   space without rewriting the primary peer address, and answers
   ack-eliciting packets with `PATH_ACK` (`sendPathAck`); received `PATH_ACK`
   frames acknowledge the target path's sent packets and drain its recovery
   queue. PTO is per path: `ptoDeadline`/`lossDetectionTimerDeadline` take
   the earliest deadline across paths, and `retransmitPtoProbesAt` retransmits
   each path's recovery candidates on that same path with its own packet
   numbers and state. Each path also carries its own remote address
   (`quic.path.State.peer`), `sendManyOnPath` batches packets on a
   registered path, and `sendManyProgressOnPath` exposes the same
   prefix-progress contract as `sendManyProgressAt`. Path validation is per path: `sendPathChallengeOnPath`
   sends a PATH_CHALLENGE on the path, the peer answers with PATH_RESPONSE on
   the same path, and application frames are rejected with
   `PathNotValidated` until validation succeeds (only probing frames may use
   an unvalidated path). ECN is per path: extra-path sends mark ECT0 only from
   that path's own validation state, and a PATH_ACK carrying usable ECN
   counters validates the path (a plain PATH_ACK for ECT packets disables
   marking on it); CE deltas reduce that path's congestion window. qlog is
   path-aware: `packet_sent`/`packet_received` records carry the RFC 10069
   `path_id`. A received `PATH_ACK` also runs RFC 9002 packet-threshold loss
   detection on its path, and `retransmitPathPacketThresholdLosses` (drained
   after extra-path receives) resends those losses there. Local CIDs carry an
   RFC 10069 path binding (`bindLocalConnectionIdToPath`), and 1-RTT receives
   look up the packet's destination CID to select that path automatically
   (long headers stay on the initial path). PATH_STATUS is tracked per path:
   `sendPathStatus` advertises backup/available with a per-path sequence, and
   received PATH_STATUS frames update `pathStatus` while stale sequences are
   ignored. PATH_ABANDON is implemented for every path, including path 0:
   `abandonPath` sends the frame on another open path (RFC 10069 §3.4
   recommends this), blocks further sends, retires the peer-issued CID for
   that path, and requires another validated path before the initial path can
   be abandoned. A received PATH_ABANDON is answered on another open path
   unless a response was already sent; receiving it for the only open path
   closes the connection with NO_VIABLE_PATH. A PATH_ACK for an abandoned path
   is silently ignored (§3.4.3), packets still arriving on an abandoned path
   are acknowledged on another open path, and PATH_STATUS/PATH_CHALLENGE/
   PATH_RESPONSE/PATH_NEW_CONNECTION_ID/PATH_RETIRE_CONNECTION_ID frames for
   abandoned paths are ignored. PTO/loss/ACK servicing skips abandoned paths,
   and retransmittable frames still pending on an abandoned path are migrated
   to another open path's recovery queue so its PTO resends them there
   (RFC 10069 §5.6 cross-path retransmission) instead of stranding stream
   data. `Connection.nextSchedulablePath`
   provides the milestone-5 minimal round-robin helper: it cycles path 0 and
   registered paths while skipping unvalidated, abandoned and peer-requested
   backup paths. Path-bound CIDs are implemented: `sendPathNewConnectionId`
   issues a local CID bound to a path and advertises it with
   PATH_NEW_CONNECTION_ID; a received PATH_NEW_CONNECTION_ID becomes that
   path's destination CID (connection-unique, per-path sequence, stale
   sequences ignored), and sends on the path use it. PATH_RETIRE_CONNECTION_ID
   is handled: a received retire only drops a local CID bound to that path
   (unknown/never-issued sequences are protocol violations), and
   `sendPathRetireConnectionId` retires a peer path CID. PTO backoff is per
   path (RFC 9002 §6.2.1): each path's PTO deadline uses its own backoff
   count, probes increment that path's count, and a PATH_ACK resets it.
   `active_connection_id_limit` is enforced per path for issued local CIDs
   (`countPathCids`), matching RFC 10069 §2.2. The borrowed visitor/batch
   receive path is CID-aware: `ReceivedPacketView` carries `path_id`,
   extra-path datagrams use the path's keys and packet numbers with an
   immediate PATH_ACK, and the HTTP/3 cursor skips its path-0 ACK
   bookkeeping for those packets. PMTU state is per path: each path owns a
   `pmtud` state and sizes packets from it, while probe scheduling stays on
   the initial path. Milestone 2 is complete.
3. **Path-bound connection IDs.** — **done.** CID-to-path binding,
   `PATH_NEW_CONNECTION_ID`/`PATH_RETIRE_CONNECTION_ID`, per-path
   `active_connection_id_limit`, and `PATH_ABANDON` CID retirement are
   implemented. Path-ID ceilings are dynamic: `sendMaxPathId` raises the local
   receive ceiling and advertises it, received `MAX_PATH_ID` raises the peer's
   send ceiling monotonically (non-increasing values are ignored and values
   below the peer's advertised initial limit are protocol violations),
   `openPath` enforces the peer's current ceiling, and `PATHS_BLOCKED`/
   `PATH_CIDS_BLOCKED` are validated and recorded for the application.
   Multipath frames require both endpoints to have advertised
   `initial_max_path_id` (RFC 10069 §2).
4. **Path lifecycle and status.** — **done.** The application-facing path API
   exists (`addPath`/`openPath`, `sendPathChallengeOnPath`, `abandonPath`,
   `sendPathStatus`, `pathStatus`, `pathState`). Each extra path can bind its
   own local UDP endpoint (`setPathLocalEndpoint` plus
   `processReceivedBytesOnPathOnEndpointAt`), so a path's 4-tuple may differ in
   both addresses; extra-path traffic never migrates the connection's path-0
   send socket. Anti-amplification is per path: a server sending on an
   unvalidated extra path is limited to three times the bytes received on that
   path (RFC 9000 §8.1), while path 0 keeps the connection-level migration
   accounting.
5. **Scheduler and interop.** Keep scheduling policy application-owned but
   provide a minimal round-robin/backup helper; run loopback multi-path
   aggregation and failover tests (127.0.0.1/2/3), then external interop if a
   peer with RFC 10069 support is available. — **partially done.** The
   round-robin helper and a loopback self-interop aggregation test exist: one
   STREAM is split across path 0 and a CID-routed path 1 and reassembled
   byte-for-byte; a failover test sends half the stream on path 1, abandons
   it, and finishes on path 0 with reassembly verified; and a path-bound
   local-endpoint test proves path 1 traffic uses its own socket while path 0
   keeps the connection endpoint, and a dual-path loss/reordering test drops a
   path-1 datagram (PTO retransmits on path 1) and delivers cross-path chunks
   out of order with byte-exact reassembly. The distinct-loopback-alias gate
   passes on the Linux host (127.0.0.1/2/3, skipped on macOS); external
   RFC 10069 interop remains, with no public RFC 10069 peer found (the
   available multipath forks use non-RFC frames).
6. **Performance and evidence.** Measure aggregation, backup failover and
   single-path regression against the current stack; capture-backed wire
   accounting per path; update `docs/performance_status.md` only after
   fixed-binary interleaved A/Bs. — **done.** The loopback benchmark
   (`tools/interop/quic_multipath_bench.zig`) measures a strict-interleaved
   per-packet aggregation gain: on macOS every dual run beats every single
   run (mean 41.38 vs 29.87 MiB/s, ratio 1.386), and on Linux every dual run
   beats every single run (mean 123.37 vs 68.21 MiB/s, ratio 1.809). After the
   batch-alternation fix (`49d15d33`), batched dual rounds now use both paths
   and show mean gains (macOS 1.049, Linux 1.114 at batch 8) with overlapping
   rounds, so no strict batched win is claimed. Capture-backed per-path
   accounting is verified: `PathStats` matched a loopback tcpdump exactly on
   both client-to-server path flows. The extra-path PATH_ACK coalescing
   candidate was rejected after stalling 2 of 6 batched pairs; the ECN
   bleaching fallback it exposed is retained as a correctness fix.

## Normative audit (2026-12-10)

A line-by-line audit of the published RFC 10069 against the current source
closed these MUST-level gaps:

- `initial_max_path_id` above 2^32-1 is now rejected during transport-
  parameter validation, so the handshake closes with
  TRANSPORT_PARAMETER_ERROR (`validateTransportInteger`). Previously only the
  QUIC varint ceiling was enforced.
- Advertising `initial_max_path_id` with a zero-length connection ID now
  closes the handshake with PROTOCOL_VIOLATION on both endpoints
  (`validateClientTransportParameters`, `validateServerTransportParameters`).
- An extra-path PATH_CHALLENGE datagram is expanded to at least 1200 bytes
  (`padPathValidationFramesOnPath`), so validation proves the QUIC minimum
  MTU on that path as RFC 10069 §3.1 requires.
- Extra-path validation retransmits a fresh challenge value on each PTO
  (RFC 9000 §8.2.4); after `default_max_challenge_transmissions` it sends
  PATH_ABANDON with PATH_UNSTABLE_OR_POOR on another open path (RFC 10069
  §3.1). If no open path remains, the connection closes with
  NO_VIABLE_PATH.
- `addPath` rejects new paths to the peer's handshake address when the peer
  advertised `disable_active_migration` (RFC 10069 §2.2); paths to other
  addresses, such as the preferred_address, remain available.
- A received PATH_NEW_CONNECTION_ID whose Retire Prior To covers the
  replaced CID now sends PATH_RETIRE_CONNECTION_ID for it (RFC 9000 §5.1.2
  applied per path by RFC 10069 §4.4). The retire frame travels on the first
  open path, so an abandoned path 0 does not block it.
- Closing and draining states persist for three times the largest PTO among
  open paths (RFC 10069 §2.6).
- Short-header receives match the destination CID against every locally
  issued CID length instead of assuming the initial CID length. This fixes
  routing for PATH_NEW_CONNECTION_ID values whose length differs from the
  initial CID; previously such packets failed authentication.

The two SHOULD-level notes are resolved as follows. Key updates are driven
by the AEAD confidentiality limit and the acknowledgement threshold, so the
interval between a confirmed update and the next one is the time needed to
send the whole confidentiality budget (2^23 packets for AES-GCM). Even at
millions of packets per second that interval exceeds three times the largest
PTO, so no separate timer is needed; the limit itself is the security bound.
PATH_STATUS retransmission is generic, so an older status may be resent on
PTO, but the receiver ignores it by the per-path sequence number. Suppressing
it in the recovery queue would require candidate-index changes for a
few-byte saving, with no wire-correctness benefit. External RFC 10069 interop
remains blocked on the absence of a public peer.

A candidate peer was identified on 2026-12-10: picoquic HEAD
(`6ba6804`, 2026-12-09) implements the multipath draft with exactly the
RFC 10069 codepoints - `initial_max_path_id` 0x3e, PATH_ABANDON 0x3e75,
PATH_STATUS 0x3e76/0x3e77, PATH_NEW/RETIRE_CONNECTION_ID 0x3e78/0x3e79,
MAX_PATH_ID 0x3e7a, PATHS_BLOCKED 0x3e7b and PATH_CIDS_BLOCKED 0x3e7c -
matching netz's `src/quic/mod.zig` constants. Picoquic comments label the
implementation draft-20; the published RFC is draft-21 with no wire change
from draft-21, so the shared codepoints make a draft-20/21 interop attempt
worthwhile. The remaining work is a network harness: the current netz
multipath benchmark uses preconfigured 1-RTT keys, so the harness must use
the full handshake with `initial_max_path_id` enabled and an application
protocol that both sides speak (a minimal picoquic C peer against netz's
handshake echo server is the smallest shape).

The first external handshake succeeded at `8be35ce2`: the handshake bench
gained a `--multipath` mode, and `picoquicdemo -M` completed the QUIC
handshake with the netz echo server. netz logged `local_max_path_id=1
peer_max_path_id=2`, so both endpoints parsed the other's
`initial_max_path_id` transport parameter. A drain mode then let the demo
connection close cleanly and exercised proactive path-CID issuance:
`record=interop-path-cid result=ok`, and picoquic's qlog received
`path_new_connection_id path_id=1 connection_id=6d78303163696431`, proving
PATH_NEW_CONNECTION_ID interop. The demo did not send a PATH_CHALLENGE, so
path 1 remains unvalidated; a client shape that opens the alternative path
is the next step for PATH_CHALLENGE/PATH_RESPONSE and PATH_ACK.

The interop also found and fixed a real RFC gap: `sendPathNewConnectionId`
used to send the frame on the target path and rejected unused paths with
`PathNotValidated`. RFC 10069 section 3.2.1 recommends issuing CIDs for
unused path IDs and shows the frame traveling on path 0; the function now
keeps the target path when validated and otherwise sends on the first open
path. The 73 focused RFC 10069 tests and the 35-test alias gate pass.

A client-side open-path mode (`--open-path`, `--alpn=`) then connected to
the picoquic server with ALPN `hq-interop`, negotiated `peer_max_path_id=2`,
issued its own path-1 CID, sent PATH_CIDS_BLOCKED and one PATH_CHALLENGE.
picoquic HEAD `6ba6804` never issued a path-1 CID (`peer_path_cid_bytes=0`)
and has no PATH_CIDS_BLOCKED handling, so the challenge was not answered;
this is a peer-side provisioning gap for client-opened paths. Evidence:
`docs/evidence/rfc10069_interop/2026-12-10/README.md`. The next step is to
patch picoquic to issue path CIDs for unused path IDs, or use its client
direction with an accepted application response, then verify
PATH_CHALLENGE/PATH_RESPONSE and dual-path data.

## Risks

- Milestone 2 rewrites packet-number/nonce/recovery plumbing shared by every
  QUIC path; it needs the full QUIC root and interop gates before any
  performance work.
- RFC 10069 changes the AEAD nonce construction; a mistake is a wire-visible
  security bug, so the PPN derivation needs independent vectors and negative
  tests.
- No known shipping external peer is guaranteed to implement RFC 10069; interop
  may start with self-interop and unit vectors until a peer is available.
- Migration and multipath must coexist: the RFC's path IDs supersede the
  RFC 9000 migration path-epoch bookkeeping, so milestone 2 must reconcile
  both models rather than layering one on the other.

## Acceptance gates

- QUIC root (`test-quic`) and the existing migration/handshake-fault interop
  gates stay green at every milestone.
- New tests: transport-parameter negotiation, frame codecs, PPN nonce vectors,
  per-path ACK/recovery, CID binding limits, path abandon/status, aggregation
  and failover.
- No default behavior change: a peer that does not advertise
  `initial_max_path_id` must see exactly today's single-path behavior.
