# Core protocol focused acceptance — 2026-12-08

Base revision: `dd6edf61`, Zig 0.16.0, macOS aarch64. The WebTransport timing
tests in this run include test-only hardening that replaces single-shot polls
with bounded waits and removes an optional-unwrap panic; no production protocol
code changed after the recorded base revision.

These are the repository's focused protocol roots (`test-http1`, `test-http2`,
`test-http3`, `test-quic`, `test-websocket`, `test-webtransport`) run on the
host. They prove the in-repo feature and lifecycle suites for this revision;
they do not replace the external-peer, browser, cross-platform or benchmark
gates indexed in the per-protocol parity documents.

| Suite | Result | Command |
| --- | --- | --- |
| HTTP/1.1 | 511 passed, 0 skipped, 0 failed | `zig build test-http1 -j1 -Dtest-progress=true --summary failures` |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed | `zig build test-http2 -j1 -Dtest-progress=true --summary failures` |
| HTTP/3 | 1009 passed, 4 skipped, 0 failed | `zig build test-http3 -j1 -Dtest-progress=true --summary failures` |
| QUIC | 1160 passed, 25 skipped, 0 failed | `zig build test-quic -j1 -Dtest-progress=true --summary failures` |
| WebSocket | 574 passed, 1 skipped, 0 failed | `zig build test-websocket -j1 -Dtest-progress=true --summary failures` |
| WebTransport | 804 passed, 2 skipped, 0 failed | `zig build test-webtransport -j1 -Dtest-progress=true --summary failures` |

Logs: [http1.log](http1.log), [http2.log](http2.log), [http3.log](http3.log),
[quic.log](quic.log), [websocket.log](websocket.log),
[webtransport.log](webtransport.log). Skipped tests are platform- or
capability-gated (Linux-only `/proc` input, unsupported GRO, and unconfigured
127.0.0.0/8 aliases).

## External peers in the same period

- HTTP/1.1 and HTTP/2: curl 8.7.1, libcurl 8.7.1 and nghttp2 1.68.1 in both
  roles over cleartext and TLS
  ([2026-12-07](../../http_external_clients/2026-12-07.json)); Hyper 1.11.0
  both roles over cleartext/TLS and h2c/TLS, including trailers, Expect,
  CONNECT, Upgrade, redirect, pool reuse, cancellation, GOAWAY drain and
  KeyUpdate ([HTTP/1](../../http1_hyper/2026-12-08.json),
  [HTTP/2](../../http2_hyper/2026-12-08.json),
  [unified pool](../../http_unified_hyper/2026-12-08.json),
  [HTTP/1 Linux A/B](../../http1_hyper_ab/2026-12-09/evidence.json),
  [HTTP/2 body Linux A/B](../../http2_body_hyper_ab/2026-12-09/evidence.json)).
- HTTP/2 conformance: strict h2spec 2.6.0 147/147 over h2c, TLS 1.3 and TLS 1.2
  after the RFC 9113 5.3.1 self-dependency fix
  ([2026-12-07](../../http2_h2spec/2026-12-07.json)).
- QUIC: Quinn 0.11.11 loss/reorder/corruption/Retry/NAT rebinding/long-run in
  both roles ([2026-12-07](../../quic_quinn/2026-12-07.json)); the client
  default now sends only X25519MLKEM768 and X25519 key shares to keep the
  ClientHello compact ([public H3](../../http3_public/2026-12-08.json)); the
  Linux external handshake gate measured netz-net p50 276,494 ns versus
  519,959 ns for quic-go/quic-go
  ([2026-12-09](../../linux_verify/2026-12-09/README.md)).
- WebSocket: Chrome `ws`/`wss` and RFC 8441 Hyper direct/CONNECT-proxy matrices
  ([browser](../../browser_interop/2026-12-07.json),
  [RFC 8441](../../websocket_hyper_h2/2026-12-08.json)).
- WebTransport: Chrome 152, Firefox 161/162 reset-only, wtransport both
  roles, wtransport churn and long-run churn, and the draft-15 HTTP/2 Python
  peer
  ([Chrome](../../webtransport_chrome/2026-12-07.json),
  [Firefox](../../webtransport_firefox/2026-12-07.json),
  [Firefox Linux](../../webtransport_firefox/2026-12-09.json),
  [wtransport](../../webtransport_wtransport/2026-12-07.json),
  [churn](../../webtransport_wtransport_churn/2026-12-07.json),
  [churn Linux](../../linux_verify/2026-12-09/README.md),
  [H2 draft](../../webtransport_h2_python/2026-12-08.json)).
- Public HTTP/3: all four endpoints passed with the production default at
  `3b091aad` (ByteDance 200, Cloudflare 200, quic.tech 200, Meta 302; two
  consecutive full runs on 2026-12-09;
  [2026-12-09](../../http3_public/2026-12-09.json)).

## Open acceptance work

- Public HTTP/3: the four-endpoint gate passed at `f9c9120b` with the
  X25519-only fallback and again at `3b091aad` with the default
  X25519MLKEM768 + X25519 key shares (ByteDance 200, Cloudflare 200,
  quic.tech 200, Meta 302; two consecutive full runs on 2026-12-09). The
  2026-12-08 Cloudflare/quic.tech failures were network/key-share flakiness
  that no longer reproduces on this host. Keep watching on other networks.
- QUIC IP migration across distinct loopback aliases is verified on the Linux
  host (127.0.0.1/2/3; see the Linux recheck below). The macOS host cannot run
  it without those aliases; NAT rebinding and the in-repo path fuzz remain
  covered.
- RFC 10069 (QUIC multipath, formerly `draft-ietf-quic-multipath`) milestone 1
  is implemented: `initial_max_path_id` transport parameter (default
  disabled), all nine `PATH_*` frame codecs with qlog views, negotiation
  gating that treats `PATH_*` frames as protocol violations until
  `initial_max_path_id` is advertised, and the 32-bit path-ID ceiling.
  Milestone 2 foundations are in place: PPN nonce derivation, path-adjusted
  1-RTT keys, and `quic.path.State` holding an independent packet number
  space, congestion controller, pacer, RTT estimator, ECN state and recovery
  queue per path (path 0 included), with a connection path registry.
  `sendOnPath` sends one packet on a registered path using that path's state
  and PPN nonce, and `processReceivedBytesOnPathAt` receives on a registered
  path with automatic `PATH_ACK` replies; received `PATH_ACK` frames
  acknowledge the target path's packets, PTO retransmits each path's
  recovery candidates on that same path, each path carries its own remote
  address, `sendManyOnPath` batches packets on a registered path, and
  `sendPathChallengeOnPath` validates a path (PATH_CHALLENGE/PATH_RESPONSE on
  the same path) before application frames are allowed, ECN marking plus
  PATH_ACK ECN validation are per path, qlog packet events carry the path ID,
  and PATH_ACK drives per-path packet-threshold loss detection and
  retransmission. Local CIDs carry RFC 10069 path bindings, so 1-RTT receives
  route to the bound path automatically, PATH_STATUS backup/available is
  tracked and advertised per path, PATH_ABANDON stops an extra path on both
  sides, and `nextSchedulablePath` provides a round-robin helper that skips
  unvalidated/abandoned/backup paths, path-bound CIDs are issued and adopted
  through PATH_NEW_CONNECTION_ID, PATH_RETIRE_CONNECTION_ID drops a local
  CID only when it is bound to the named path, PTO backoff is per path, and a
  loopback aggregation test splits one STREAM across two CID-routed paths and
  reassembles it byte for byte, `active_connection_id_limit` is enforced per
  path for issued CIDs, the visitor/batch receive path routes by CID with the
  path ID exposed to callbacks, a failover test abandons a path mid-stream
  and finishes on the initial path, and PMTU state is per path. Path-0
  abandonment, distinct loopback aliases and external RFC 10069 interop
  remain future milestones in `docs/rfc10069_multipath_plan.md`; netz
  currently provides RFC 9000 migration/path validation and application-level
  multipath over independent connections. A loopback multipath benchmark
  (`tools/interop/quic_multipath_bench.zig`) measured dual-path aggregation as
  neutral on this host (28.70 vs 28.40 MiB/s mean, not every interleaved run
  ahead), so no aggregation gain is claimed; see
  `docs/performance_status.md`.
- HTTP/2 WebTransport: the independent Python draft-15 peer passes in both
  directions at `26a4ed45` (five client and four server CONNECT requests,
  rejected 429, virtual streams, DATAGRAM, credit resume, reset 42,
  reliable-size 6, STOP 4294967295, reuse-after-error, drain and close;
  [gate log](../../webtransport_h2_python/2026-12-08/gate-26a4ed45.log)).
  Browser HTTP/2 deployment coverage and complete draft conformance remain
  open.
- Repeatable native runs beyond macOS aarch64 are recorded on the Linux host
  (`docs/evidence/linux_verify/2026-12-09/README.md`).
- The performance phase, after functional acceptance.

## Recheck at `400a3c96`

The focused roots were rerun after the HPACK Huffman decode optimization, the
QUIC unauthenticated-short-packet discard fix, and the WebTransport benchmark
control changes. All six roots pass:

| Suite | Result |
| --- | --- |
| HTTP/1.1 | 511 passed, 0 skipped, 0 failed |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed |
| HTTP/3 | 1009 passed, 4 skipped, 0 failed |
| QUIC | 1161 passed, 25 skipped, 0 failed |
| WebSocket | 574 passed, 1 skipped, 0 failed |
| WebTransport | 804 passed, 2 skipped, 0 failed |

The QUIC count is one higher than the `dd6edf61` run because of the new
blocking-receive authentication-discard regression test.

The first HTTP/3 run failed
`http3.runtime.concurrent.command_completion_tests.test.HTTP/3 concurrent
command cancellation joins skipped stack command before return` with
`expected 1, found 2` joins under host load averages around 14. An immediate
rerun of the same binary and seed family passed 1009/1013 with 4 skipped, so
the failure is recorded as a timing flake, not a regression
([flake log](recheck-http3-flake.log), [clean rerun](recheck-http3.log)).

Logs: [HTTP/1](recheck-http1.log), [HTTP/2](recheck-http2.log),
[HTTP/3](recheck-http3.log), [QUIC](recheck-quic.log),
[WebSocket](recheck-websocket.log), [WebTransport](recheck-webtransport.log).

## Recheck at `5e763463`

After the QPACK dynamic-table tombstone rehash and the HPACK eviction-probe
and cached-hash changes, all six roots pass again:

| Suite | Result |
| --- | --- |
| HTTP/1.1 | 511 passed, 0 skipped, 0 failed |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed |
| HTTP/3 | 1010 passed, 4 skipped, 0 failed |
| QUIC | 1161 passed, 25 skipped, 0 failed |
| WebSocket | 574 passed, 1 skipped, 0 failed |
| WebTransport | 804 passed, 2 skipped, 0 failed |

HTTP/3 is one higher than the `400a3c96` recheck because of the new QPACK
dynamic-table churn regression test. The separate QUIC shared-endpoint soak
step passes 2/2 with the new 256-connection run alongside the 64-connection
baseline.

Logs: [HTTP/1](recheck-5e763463-http1.log),
[HTTP/2](recheck-5e763463-http2.log),
[HTTP/3](recheck-5e763463-http3.log),
[QUIC](recheck-5e763463-quic.log),
[WebSocket](recheck-5e763463-websocket.log),
[WebTransport](recheck-5e763463-webtransport.log).

## Revert verification at `32c4af95`

The opt-in receive-pump experiment measured a regression (32.78 vs 45.12 MiB/s
on the HTTP/3 download arm) and was reverted. Production code is back to the
`5e763463` state; only documentation and evidence changed afterwards. The
affected roots were re-run:

| Suite | Result |
| --- | --- |
| HTTP/3 | 1010 passed, 4 skipped, 0 failed |
| QUIC | 1161 passed, 25 skipped, 0 failed |

HTTP/1, HTTP/2, WebSocket and WebTransport are unchanged from the `5e763463`
recheck. Logs: [HTTP/3](revert-32c4af95-http3.log),
[QUIC](revert-32668c43-quic.log).

## Recheck at `272ff728`

The blocked-budget DATA-stop fix, the bulk ACK decimation and the WebTransport
retirement test synchronization landed after the `5e763463` recheck. All six
protocol roots were rebuilt and run again at `272ff728` with a cold global Zig
cache:

| Suite | Result |
| --- | --- |
| HTTP/1 | 511 passed, 0 skipped, 0 failed |
| HTTP/2 | 1014 passed, 0 skipped, 0 failed |
| HTTP/3 | 1011 passed, 4 skipped, 0 failed |
| QUIC | 1162 passed, 25 skipped, 0 failed |
| WebSocket | 574 passed, 1 skipped, 0 failed |
| WebTransport | 804 passed, 2 skipped, 0 failed |

The counts match the `5e763463` recheck plus the new ACK-decimation test in the
QUIC root and the blocked-budget regression test in the HTTP/3 root. The public
package surface gate (`test-package`) also passes 28/28 tests at this revision.
Raw log: [roots-272ff728.log](roots-272ff728.log).

## Linux recheck (2026-12-09)

On the Ubuntu x86_64 host (kernel 6.8, glibc 2.39, Zig 0.16.0) the focused
roots pass natively: HTTP/1 511/511, HTTP/2 1023/1023, HTTP/3 1016/1016,
WebSocket 575/575, WebTransport 806/806 and QUIC 1190/1192 with 2 platform
skips. HTTP/3, WebTransport and QUIC were re-run after the sent-packet
retirement, exact stream packet reserve and CONNECT receive-batch drain; the
TCP roots are unaffected. The macOS full library suite also passes after
those changes, and the public package surface gate (`test-package`) passes
28/28 on the Linux host. The HTTP/3 capture gate also passes with the
Linux AF_PACKET tool: the checker validates the loopback pcap against the
client/server logs for the 4-stream 4-MiB netz-net upload in the
capture-backed shape.

The Linux host can run the loopback-alias gates the macOS host cannot:
`interop-quic-quic-go` exits 0 with IP migration across 127.0.0.1/2/3
(pre-probe rejection, validated probes on distinct source ports), migration
under deterministic loss with probe retries and NAT rebinding; and
`interop-quic-handshake-fault` exits 0 with v1/v2 handshake recovery after
outbound loss and corruption in both roles and directions. The HTTP/3,
WebSocket-over-H3 and WebTransport external gates also exit 0. This closes
the active-migration and repeatable-native-run items. Current shipping
browsers expose WebTransport over HTTP/3 only; the HTTP/2 mapping remains an
IETF draft exercised by the independent Python draft-15 peer, which passes in
both directions. Browser HTTP/2 deployment is therefore not applicable with
current browsers, and complete draft conformance stays tracked by that peer.
Evidence: `docs/evidence/linux_verify/2026-12-09/README.md`.
