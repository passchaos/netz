# Core protocol completion and correctness

The objective covers HTTP/1.1, HTTP/2, HTTP/3, QUIC, WebSocket and
WebTransport. Functional completeness and correctness are the current phase;
comparative performance optimization follows their acceptance. Completing one
feature or passing one selected suite does not complete this objective.

Historical revision labels: short hashes in acceptance entries recorded before
the 2026-12-11 identity migration may not resolve after the history rewrites.
The evidence files, test logs and the current tree are authoritative; such a
label identifies the recorded run rather than a currently fetchable commit.

## Requirements and authorities

| Protocol | Contract to audit | Feature and interoperability authority |
| --- | --- | --- |
| HTTP/1.1 | RFC 9110/9112 request/response framing, persistence, streaming, trailers, interim responses, Upgrade/CONNECT, TLS and URI/proxy composition | [HTTP review](http-overview.md), [Hyper parity](hyper_parity.md) |
| HTTP/2 | RFC 9113 frames and stream state, HPACK, flow control, multiplexing, streaming, priority, reset/GOAWAY and Extended CONNECT | [Hyper parity](hyper_parity.md), [streaming contracts](http_streaming.md) |
| HTTP/3 | RFC 9114/QPACK messages and critical streams, streaming, flow control, priority, push, GOAWAY, CONNECT and pooled/direct request contracts | [HTTP review](http-overview.md), [QUIC/H3 parity](quicz_parity.md) |
| QUIC | v1/v2 TLS handshakes and protection, recovery/PTO, congestion, flow/stream control, DATAGRAM, resumption, Retry, CID lifecycle and path migration | [QUIC parity](quicz_parity.md) |
| WebSocket | RFC 6455 framing, role/masking, fragmentation and UTF-8, control/close, RFC 7692 compression and H1/H2/H3 transport composition | [WebSocket parity](websocket_zig_parity.md) |
| WebTransport | Supported H3 and H2 drafts, admission, Session and stream lifecycle, DATAGRAM, flow control, reliable reset, close/drain and multiplexed endpoints | [WebTransport parity](webtransport_parity.md), [H2 capsules](webtransport_http2_capsules.md) |

Acceptance must cover both endpoint roles and each advertised owning API:
buffered and incremental I/O, Reader sources, sinks, timeout/deadline forms,
concurrent operations, cancellation, shutdown and ownership transfer. Borrowed
storage must survive until its users join; completed results transfer once.
Invalid or expired admission must preserve state and emit no application data.
Input, queue, stream and memory bounds must hold through malformed input,
allocation failure, backpressure and repeated connection/session churn.

Independent peers must verify the actual wire contract. Core references include
Hyper/h2spec, quic-go/s2n-quic/Quinn, independent WebSocket clients,
wtransport and browser network stacks. A scripted H2 Capsule peer proves its
tested transcript; it does not prove broad draft interoperability. QUIC tests
must extend loss, reordering, corruption and path-churn distributions beyond
the currently recorded short loopback cases. Native runtime verification must
cover the advertised platform/backend combinations separately from compilation.

## Current work

The functional acceptance for the six protocols is verified at the current
head: all six roots pass, the independent-peer gates (quic-go, Quinn,
wtransport, Hyper, h2spec, curl/nghttp2) pass, Chrome and Firefox browser
interop pass, and RFC 10069 multipath is accepted by internal closed-loop
evidence (focused RFC 10069 tests, the distinct-loopback-alias gate, the
aggregation A/B and capture-backed per-path accounting; external peer
cross-validation is not required per the 2026-12-10 project decision).
Remaining open items are external breadth that the goal does not require:
independent draft-15 browser protocol interop, the Firefox STOP_SENDING
limitation, and browser/proxy deployment breadth. Existing parity documents
record delivered features and historical results; the sections below carry
the current evidence.

- Focused acceptance: the 2026-12-08 run passes all six protocol roots
  (HTTP/1.1 511, HTTP/2 1014, HTTP/3 1009 + 4 skipped, QUIC 1160 + 25 skipped,
  WebSocket 574 + 1 skipped, WebTransport 804 + 2 skipped) at `dd6edf61`, and
  a recheck at `400a3c96` after the HPACK Huffman optimization and QUIC
  receive-discard fix passes the same roots with QUIC at 1161 + 25 skipped;
  one HTTP/3 concurrent-command timing test flaked under load and passed on an
  immediate same-binary rerun. See
  [the acceptance evidence](evidence/core_protocol_acceptance/2026-12-08/README.md).
- HEAD acceptance: the 2026-12-10 runs at `3d1f4f39` pass all six roots on
  both platforms. Linux x86_64: HTTP/1.1 512, HTTP/2 1023, HTTP/3 1017,
  QUIC 1230 + 2 skipped, WebSocket 575, WebTransport 806. macOS aarch64:
  HTTP/1.1 512, HTTP/2 1014, HTTP/3 1013 + 4 skipped, QUIC 1206 + 26 skipped,
  WebSocket 574 + 1 skipped, WebTransport 804 + 2 skipped. Both runs follow
  the RFC 10069 path-CID fix, the per-path receive routing, the HTTP/1
  coalescing/prefetch defaults and the HPACK work. See
  [the Linux evidence](evidence/core_protocol_acceptance/2026-12-10-head-linux/README.md)
  and
  [the macOS evidence](evidence/core_protocol_acceptance/2026-12-10-head-macos/README.md).
- Post-migration acceptance: the 2026-12-11 runs re-validate all six roots
  after the identity migration. macOS aarch64 at `9a8b1c2d2`: HTTP/1.1 512,
  HTTP/2 1014, HTTP/3 1013 + 4 skipped, QUIC 1206 + 26 skipped, WebSocket 575
  + 1 skipped, WebTransport 807 + 2 skipped. Linux x86_64 at `323350428`:
  HTTP/1.1 512, HTTP/2 1023, HTTP/3 1017, QUIC 1230 + 2 skipped, WebSocket
  576, WebTransport 809. All six steps on both platforms returned rc=0. A
  macOS recheck at `005ba3242`, after the listener key-update forwarding,
  passes the same six roots with the same counts. See
  [the post-migration evidence](evidence/core_protocol_acceptance/2026-12-11-head/README.md).
- Focused recheck: the 2026-12-11 run at `4bfae6315` covers the only sources
  changed since the 2026-12-10 HEAD acceptance (WebSocket and WebTransport
  attempt inspection plus the H3 endpoint rejection surface). WebSocket passes
  575 + 1 skipped and WebTransport passes 805 + 2 skipped; the
  `test-webtransport` build step's spurious `failed command:` line was
  contradicted by direct test-binary execution. Follow-up regression tests at
  `b094a50b` and `3d524bc3` lock the tunnel CLOSE auto-ack and duplex
  peer-CLOSE code/reason contracts, raising the direct WebTransport count to
  807 passed, 2 skipped; the duplex filter also passes natively on the Linux
  x86_64 host at `06d415980`. See
  [the focused root evidence](evidence/protocol_roots/2026-12-11/README.md).
- Examples: the 2026-12-11 gate at `5613fda71` compiles all 186 specs
  (134 `run-*` examples and 52 benchmarks) with rc=0; the run reused the warm
  cache from the 181-spec gate earlier the same day. A follow-up gate at
  `e7e91bdf0` compiles all 187 specs (135 `run-*` examples and 52 benchmarks)
  with rc=0 in 1612 seconds, covering the new HTTP/2 duplex CLOSE example. A
  third gate at `f428bfb64` compiles all 188 specs (136 `run-*` examples and
  52 benchmarks) with rc=0 in 1729 seconds, covering the new HTTP/2
  `EndpointListener` example; the listener example also runs natively on the
  Linux x86_64 host at `63a711431`. A rerun at `885fdc0fb`, after the shared
  `applicationProtocol()` accessor and the endpoint/listener example updates,
  recompiles all 188 specs with rc=0 in 1606 seconds. A fourth gate at
  `7f208d0f0` compiles all 189 specs (137 `run-*` examples and 52 benchmarks)
  with rc=0 in 1652 seconds, covering the new HTTP/1 `flushHead` long-polling
  example. A rerun at `c69a5601b`, after the listener key-update forwarding,
  recompiles all 189 specs with rc=0 in 1571 seconds. A second rerun at
  `9797392b0`, after the listener stream echo and test extensions, recompiles
  all 189 specs with rc=0 in 1528 seconds. See
  [the 186-spec gate evidence](evidence/examples_gate/2026-12-11/head-186/README.md),
  [the 187-spec gate evidence](evidence/examples_gate/2026-12-11/head-187/README.md),
  [the 188-spec gate evidence](evidence/examples_gate/2026-12-11/head-188/README.md)
  and [the 189-spec gate evidence](evidence/examples_gate/2026-12-11/head-189/README.md).
- Forward-proxy Reader and manual HTTP/1 streaming: implementation and scoped
  acceptance are recorded in [the delivery evidence](evidence/http_forward_proxy_streaming/2026-12-07/README.md).
- Independent HTTP/1.1 and HTTP/2 peers: the 2026-12-07 aarch64 macOS
  `interop-http-external-clients` run passed curl, libcurl and nghttp2 in both
  endpoint roles over cleartext and TLS; results and the AArch64 ctypes shim
  are recorded in [the gate evidence](evidence/http_external_clients/2026-12-07.json).
  Hyper 1.11.0 also passed both HTTP/1.1 and HTTP/2 in both roles on the same
  host, including bodies/trailers, informational/Expect, CONNECT, Upgrade,
  redirect, pool reuse, flow-blocked cancellation, GOAWAY drain and KeyUpdate,
  and the unified pool selected Hyper h1/h2 with two-request reuse plus the
  shared seven-request cancellation batch; see
  [the HTTP/1 Hyper evidence](evidence/http1_hyper/2026-12-08.json),
  [the HTTP/2 Hyper evidence](evidence/http2_hyper/2026-12-08.json), and
  [the unified Hyper evidence](evidence/http_unified_hyper/2026-12-08.json).
- HTTP/2 conformance: strict h2spec 2.6.0 passed 147/147 over h2c, TLS 1.3 and
  TLS 1.2 on aarch64 macOS after fixing RFC 9113 5.3.1 self-dependent
  HEADERS/PRIORITY handling, and Hyper 1.11.0 passed both roles over h2c and
  TLS; see [the h2spec evidence](evidence/http2_h2spec/2026-12-07.json).
- WebSocket: the RFC 8441 Hyper gate passed both the direct TLS/h2 and
  three-process CONNECT-proxy matrices on aarch64 macOS with Hyper 1.11.0,
  including KeyUpdate, fragmented text, Ping/Pong, unsolicited Pong and bounded
  close; see
  [the Hyper evidence](evidence/websocket_hyper_h2/2026-12-08.json).
- HTTP/3 public interop: at `e6b42c8f` the four-endpoint gate passed on
  aarch64 macOS (ByteDance 200, Cloudflare 200, quic.tech 200, Meta 302).
  ByteDance and Meta used the production X25519MLKEM768+X25519 default;
  Cloudflare and quic.tech timed out on the first hybrid-share attempt and
  passed after the fetch tool fell back to X25519-only for the remaining
  attempts. The library default is unchanged; explicit `--key-exchange`
  choices are never overridden, and each attempt retains the 8-second
  DNS/connect/handshake deadline. Full HTTP/3 (1009 passed, 4 skipped) and
  QUIC (1161 passed, 25 skipped) roots pass. See
  [the public H3 evidence](evidence/http3_public/2026-12-08-fallback.json).
  A 2026-12-08 recheck at `be93df31`, after the QPACK/HPACK changes, passed
  ByteDance 200, Cloudflare 200 (after the X25519 fallback) and Meta 302;
  quic.tech timed out at handshake on every attempt, including X25519, and is
  recorded as endpoint/network unavailability rather than a QPACK regression.
  See [the recheck](evidence/http3_public/2026-12-08-recheck.json).
- HTTP/3 quic-go interop on macOS: the 2026-12-08 `interop-http3-quic-go` run
  passed both endpoint roles over QUIC v1 and v2 with Go 1.24.13, covering
  bodies/trailers, dropped STOP_SENDING cancellation with retransmission and a
  concurrent sibling, redirect pool reuse, and 103/102 informational responses.
  The gate now uses a portable timeout helper instead of GNU `timeout` and
  empty-safe array expansion for the bash 3.2 default on macOS. See
  [the quic-go evidence](evidence/http3_quic_go/2026-12-08.json).
- QUIC recovery, Retry and path-churn breadth: independent Quinn 0.11.11
  loss/reorder DATAGRAM and stream fault cases, a server-forced Retry,
  UDP-proxy outbound loss/corruption/reorder in both directions, a Quinn client
  NAT rebind, and a 64-stream single-connection long-run now pass on aarch64
  macOS. The shared-endpoint soak now runs a 256-connection generation and
  reclamation pass alongside the original 64-connection baseline, with v1/v2
  and AES-128/AES-256 coverage and zero retained allocator bytes at teardown.
  Active IP migration remains environment-limited by the loopback alias
  requirements. See [the Quinn evidence](evidence/quic_quinn/2026-12-07.json).
- WebTransport: Chrome cancellation, DATAGRAM, stream, reuse and close coverage
  passed on aarch64 macOS in addition to the earlier Linux run; Firefox
  161.0.1 also passed the reset-only matrix on macOS, while its full
  STOP_SENDING mode still times out in the browser after
  `ReadableStreamDefaultReader.cancel()`; the draft-15 HTTP/2 Python peer and
  the pinned wtransport peer passed in both directions on the same host, and a
  scoped wtransport loss/reorder churn matrix passed in both roles. Broaden H2
  draft peer coverage and audit capability differences among public adapters.
  See [the browser evidence](evidence/webtransport_chrome/2026-12-07.json),
  [the Firefox evidence](evidence/webtransport_firefox/2026-12-07.json),
  [the H2 peer evidence](evidence/webtransport_h2_python/2026-12-08.json),
  [the wtransport evidence](evidence/webtransport_wtransport/2026-12-07.json),
  and [the churn evidence](evidence/webtransport_wtransport_churn/2026-12-07.json).
- Cross-protocol APIs: continue checking body replay, partial progress, source
  and callback errors, deadlines, trust policy and same-connection reuse.
  Reader bodies with declared trailers now stream through an HTTPS CONNECT
  tunnel and reuse it for a second request, and response sink failures now
  have explicit H1/H2/H3 retirement and reuse coverage; see
  [the CONNECT streaming evidence](evidence/http_connect_reader_streaming/2026-12-07/README.md)
  and [the sink-failure evidence](evidence/http_sink_failures/2026-12-07/README.md).
- Delivery: make required external peer and native platform gates repeatable
  for the source revision being accepted.

## Recheck at `37506561` (2026-12-10)

The six focused protocol roots pass at the performance head after the HTTP/3
response slices, recovery-queue ACK retirement, buffered response growth and
the download timing fix: HTTP/1.1 511/511, HTTP/2 1014/1014, HTTP/3 1013/1017
(4 skipped), QUIC 1206/1232 (26 skipped), WebSocket 574/575 (1 skipped) and
WebTransport 804/806 (2 skipped) on aarch64 macOS. The
`interop-http3-quic-go` and `interop-webtransport-wtransport` gates passed at
the same revisions, and the Linux host also passed
`interop-websocket-h3-quic-go` (RFC 9220, both roles over QUIC v1/v2) and
`interop-quic-quinn` (both roles against the published Quinn crate). See
[the acceptance evidence](evidence/core_protocol_acceptance/2026-12-10-head/README.md).

## Recheck at `71fa9d11` (2026-12-10)

The six focused protocol roots pass on the current tree after the RFC 10069
multipath completeness work (path-0 abandonment, MAX_PATH_ID ceilings,
per-path anti-amplification, path-bound local endpoints, batch/PTO timestamp
fixes, dual-path loss/reordering coverage): HTTP/1.1 511/511, HTTP/2
1014/1014, HTTP/3 1012/1016 (4 skipped), QUIC 1202/1228 (26 skipped),
WebSocket 574/575 (1 skipped) and WebTransport 804/806 (2 skipped). Multipath
acceptance, Linux loopback-alias and cross-platform aggregation evidence are
in [the multipath record](evidence/rfc10069_multipath/2026-12-10/README.md);
the focused logs are in
[the recheck evidence](evidence/core_protocol_acceptance/2026-12-10/README.md).
The same revision passes all six roots natively on the Linux x86_64 host
(HTTP/1.1 511, HTTP/2 1023, HTTP/3 1016, QUIC 1226/1228 with 2 skipped,
WebSocket 575, WebTransport 806). The independent-peer gates were also rerun
at `1ec1baf9`: HTTP/3 quic-go (v1/v2, both roles), Quinn (both roles plus
fault reorder), WebTransport wtransport (both role pairs), WebSocket Hyper H2
(direct and CONNECT proxy), HTTP/2 Hyper (both roles, TLS), strict h2spec
2.6.0 (147/147 over h2c, TLS 1.3 and TLS 1.2), HTTP/1 Hyper and the unified
Hyper pool all passed. The curl/nghttp2 external-client gate also passed on
the Linux host (curl 8.5.0, nghttp/nghttpd 1.59.0, both roles, cleartext and
TLS, H1 chunked and H2 multiplexed bodies/trailers). The HTTP/2
server-push/informational gate also passes at `06488c03` in both roles over
h2c and TLS: the netz client accepts push with the promise before the parent
and a shared decoder dictionary, the netz server honors a client push opt-out
(RST_STREAM, parent 204), and 103/102 informational responses flow in both
directions ([log](evidence/core_protocol_acceptance/2026-12-10/external-http2-h2-push.log)).
RFC 10069 multipath validation is internal closed-loop per the project
decision on 2026-12-10: the focused RFC 10069 tests, the
distinct-loopback-alias gate, the loopback aggregation A/B and the
capture-backed per-path accounting are the acceptance evidence, and external
peer cross-validation is not required for this new RFC. An external picoquic
attempt is archived for reference
([evidence](evidence/rfc10069_interop/2026-12-10/README.md)); it found and
fixed one real netz gap (proactive path-CID issuance on an open path,
`85fa959b`), and its remaining differences are peer-side.

A normative audit of the published RFC 10069 then closed the remaining
MUST-level gaps: `initial_max_path_id` is capped at 2^32-1 with
TRANSPORT_PARAMETER_ERROR, advertising it with a zero-length connection ID
closes with PROTOCOL_VIOLATION, extra-path PATH_CHALLENGE datagrams are
expanded to 1200 bytes, failed extra-path validation retransmits on PTO and
finally sends PATH_ABANDON (NO_VIABLE_PATH if no path remains), `addPath`
rejects new paths to a handshake address protected by
`disable_active_migration`, Retire Prior To retires the replaced per-path
CID, closing/draining use three times the largest PTO among open paths, and
short-header routing now matches every locally issued CID length instead of
assuming the initial CID length. The focused QUIC root passes, and the
HTTP/3 and WebTransport roots pass after the receive-routing change. The
audit and remaining SHOULD-level notes are in
[the RFC 10069 plan](rfc10069_multipath_plan.md#normative-audit-2026-12-10).

## Recheck at `87a9a004` (2026-12-09)

- Full QUIC root at `81638838`, after the RFC 10069 path-CID fix: **1230
  passed, 2 skipped, 0 failed**
  ([log](evidence/rfc10069_interop/2026-12-10/quic-root.log)). The HTTP/3
  root (**1017/1017**) and WebTransport root (**806/806**) also pass at
  `71958e94`
  ([HTTP/3 log](evidence/rfc10069_interop/2026-12-10/http3-root.log),
  [WebTransport log](evidence/rfc10069_interop/2026-12-10/wt-root.log)).
- Full `test-lib` at `cd0d124d`, the first full run after HTTP/1 head/body
  coalescing became the default: only the two known gRPC LRS
  `source-limit` host-load flakes failed (`error=Canceled phase=accepting`);
  the filtered rerun `-Dtest-filter="automatic LRS peer source-limit"`
  exited 0, so the HTTP/1 default flip did not regress the library. Logs:
  [full.log](evidence/lib_test_head/2026-12-10/full.log).
- Full `test-lib` at `772ee710`, after the RFC 10069 recovery-migration and
  path-stats work: **7547 passed, 52 skipped, 0 failed**
  ([log](evidence/core_protocol_acceptance/2026-12-10/lib-test.log)).
- Full `test-lib` at `b9e1613b`, at the adopted sendmmsg pin (zio `4117b94`):
  **7549 passed, 52 skipped, 2 failed**. Both failures are the known gRPC LRS
  host-load flake (`automatic LRS peer provenance/sotw/source-a` and
  `source-b`, `error=Timeout phase=reports`), which predates these changes;
  the filtered rerun passes 234/234
  ([logs](evidence/core_protocol_acceptance/2026-12-10/README.md#full-library-suite-at-b9e1613b)).
- Full `test-lib` at `062f2db1`, after the DPLPMTUD-default regression fixes:
  **7506 passed, 51 skipped, 0 failed**. The two follow-up API fixes below are
  covered by their filtered tests. Evidence:
  [the green run](evidence/quic_pmtud_default/2026-12-09/lib-test-final-green.log)
  and [the regression/fix record](evidence/quic_pmtud_default/2026-12-09/README.md).
- DPLPMTUD is on by default for handshake-established QUIC connections
  (`OneRttConfig.enable_pmtud = true`); preconfigured transports keep it opt-in
  through `PreconfiguredConnectionOptions.enable_pmtud`. In the 2026-12-09
  default-on run the four public HTTP/3 endpoints, the WebSocket-over-H3 gate
  and the raw QUIC quic-go/Quinn gates left the setting unset and passed.
  The HTTP/3 and WebTransport benchmark harnesses pin `enable_pmtud` per run;
  their standard gates pass with it off and their `--pmtud` matrices pass with
  it on, while fixed-datagram harnesses now pin it off explicitly. The
  HTTP/3 quic-go v1/v2 gate was re-run at `39b44dfe` with the harness flag off:
  both roles pass bodies/trailers, cancellation with a surviving sibling,
  redirect pool reuse and 103/102 informational responses. The public
  four-endpoint gate was re-run at `9205fc48` with the default on (ByteDance
  200, Cloudflare 200, quic.tech 200, Meta 302). Evidence:
  [the H3 gate](evidence/http3_quic_go/2026-12-09.json) and
  [the public gate](evidence/http3_public/2026-12-09-current-tree.json).
  Active IP migration remains environment-limited by the missing loopback
  aliases.
- `HandshakeSessionOptions.max_stream_frame_data = 0` derives the DATA frame
  limit from the connection: the live send datagram minus 128 bytes, or the
  DPLPMTUD probe ceiling minus 128 when PMTUD is enabled. The high-level
  fragment path uses the same live cap (`85d4edc4`, +79% on its interleaved
  A/B).
- `setApplicationDatagramSize` mirrors the size into `pmtud_max_probe_size`
  and disables active probing at or below the QUIC minimum, so an explicit cap
  is not overridden by the default-on probe ceiling (`4edc82b8`). `Client.init`
  validates the active PMTUD ceiling against the endpoint socket cap and leaves
  a disabled ceiling dormant (`87a9a004`). `OneRttConfig.apply` applies the same
  minimum-ceiling rule for direct configs, so `pmtu.State.init` cannot
  substitute its 1472-byte default and probe past the caller's ceiling
  (`c5067b84`). The focused QUIC root passes on the current tree
  (`zig build test-quic -j1`, exit 0).
- Strict h2spec 2.6.0 passes 147/147 over h2c, TLS 1.3 and TLS 1.2, and the
  Hyper 1.11.0 gate passes both roles over h2c/TLS (bodies/trailers,
  keep-alive, concurrency, flow-blocked cancellation, GOAWAY drain, pooled
  senders, redirects, CONNECT proxy and KeyUpdate) on the current tree. The
  shared HPACK Huffman decode optimization therefore kept HTTP/2 conformance
  and interoperability. The unified pool gate also selects Hyper h1/h2 and
  completes the shared seven-request batch with cancellation, a late sibling
  and later reuse. The HTTP/1.1 Hyper gate also passes both roles over
  cleartext and TLS with informational responses, Expect/100, CONNECT,
  Upgrade, redirects, pooled reuse, drain, KeyUpdate and trailer rejection.
  Independent curl 8.7.1, libcurl and nghttp2 1.68.1 peers also pass in both
  roles over cleartext/TLS with H1 chunked and H2 multiplexed bodies and
  trailers. Evidence:
  [the h2spec gate](evidence/http2_h2spec/2026-12-09.json),
  [the HTTP/2 Hyper gate](evidence/http2_hyper/2026-12-09.json),
  [the unified pool gate](evidence/http_unified_hyper/2026-12-09.json),
  [the HTTP/1 Hyper gate](evidence/http1_hyper/2026-12-09.json) and
  [the external peers](evidence/http_external_clients/2026-12-09.json).
- The RFC 8441 WebSocket gate passes over h2c, TLS and a three-process Hyper
  CONNECT-proxy route on the current tree, including fragmented text,
  Ping/Pong, bounded close, unsolicited Pong and KeyUpdate. The RFC 9220 gate
  also passes over QUIC v1 and v2 in both roles at `376e0f74`, with Extended
  CONNECT, origin, subprotocol, masked fragmented text, permessage-deflate,
  Ping/Pong, bounded close and key updates. The Autobahn adapter smoke also
  passes cleartext and TLS at `8c7a35be` with eight concurrent clients,
  fragmented control frames, compression with and without context takeover,
  isolated protocol/UTF-8 errors and worker recovery; its TLS arm requires an
  OpenSSL-backed Python 3.10+. Evidence:
  [the RFC 8441 gate](evidence/websocket_hyper_h2/2026-12-09.json),
  [the RFC 9220 gate](evidence/websocket_h3_quic_go/2026-12-09.json) and
  [the Autobahn smoke](evidence/websocket_autobahn/2026-12-09.json).
- The independent draft-15 WebTransport-over-HTTP/2 Python peer passes in
  both directions on the current tree with the full CONNECT, virtual stream,
  DATAGRAM, credit, reset/STOP, capsule-fragmentation, drain and close
  transcript, exercising the shared HPACK decoder against an independent h2
  implementation. Evidence:
  [the H2 draft gate](evidence/webtransport_h2_python/2026-12-09/README.md).
- A draft-15 normative-requirement audit against the current source confirms
  the core contract is implemented and covered by the gate plus unit tests:
  SETTINGS_WT_ENABLED gating (values above 1 are PROTOCOL_ERROR and CONNECT
  waits for the acknowledged setting), SETTINGS_ENABLE_CONNECT_PROTOCOL,
  Origin verification (403), invalid `webtransport-init` rejection (400),
  optimistic capsules ignored until acceptance, WT_MAX_DATA /
  WT_MAX_STREAM_DATA / WT_MAX_STREAMS monotonicity and flow-control errors,
  reset/stop state errors, PADDING tolerance, and UTF-8 CLOSE with
  half-close. Browser/proxy deployment and independently implemented peer
  breadth remain the open items, not the core draft contract.
- The draft-16 H3 WebTransport audit confirms the negotiation and framing
  contract: SETTINGS_WT_ENABLED (`0x2c7cf000`) values above 1 are
  H3_SETTINGS_ERROR, sessions wait for the peer SETTINGS, the draft-16 and
  legacy enable codepoints select the wire version, `:protocol` is
  `webtransport-h3` or `webtransport`, and H3 DATAGRAM,
  `max_datagram_frame_size` and `reset_stream_at` are required. Origin (403),
  flow-control capsules, WT_STREAM framing, reset/stop error remapping and
  UTF-8 CLOSE follow the same coverage as the H2 audit.
- Linux x86_64 native verification at `a341d978` (remote Ubuntu, kernel 6.8,
  32 vCPU, glibc 2.39, Zig 0.16.0): HTTP/1.1 511/511, WebSocket 575/575,
  WebTransport 806/806 and QUIC 1187/1189 (2 skipped) pass. HTTP/2
  1016/1023 and HTTP/3 1005/1016 initially crashed in
  `runtime.concurrent_tests` because the 1 MiB worker stack was smaller than
  the binary's 1.33 MiB static TLS block (`pthread_create` EINVAL). The H2/H3
  engines now default to `std.Thread.SpawnConfig.default_stack_size`; the
  same host then passes HTTP/2 1023/1023 and HTTP/3 1016/1016. All six roots
  now pass natively on Linux, and the HTTP/3 quic-go, RFC 9220
  WebSocket-over-H3, WebTransport wtransport and strict h2spec
  (147/147 over h2c/TLS 1.3/TLS 1.2) gates plus the Autobahn cleartext/TLS
  smoke also pass (exit 0). Evidence:
  [the Linux run](evidence/linux_verify/2026-12-09/README.md).
- Cross-protocol performance state, including the PMTUD matrices and every
  rejected candidate, lives in [performance_status.md](performance_status.md).

## Performance acceptance after functionality

A 2026-12-08 macOS aarch64 baseline at `d9a651e2` records the sampler-backed
HTTP/1 parse, HTTP/2 HPACK, HTTP/3 QPACK and QUIC padding-parse medians in
[the macOS baseline evidence](evidence/macos_performance_baseline/2026-12-08/README.md).
The checked-in Linux baselines remain unchanged; the macOS fingerprint does not
compare against them. Candidate optimizations still require interleaved A/B
runs that preserve bytes, ordering, lifecycle, error behavior and memory
ownership. A preliminary interleaved HTTP/1 16-KiB body comparison against
Hyper measured netz at a 168-us median versus Hyper 125 us, but the harnesses
used different runtime topologies. After giving the netz benchmark a dedicated
server backend/thread, the interleaved medians were 141.3 us (221 MiB/s) for
netz versus 137.8 us (226 MiB/s) for Hyper with overlapping ranges; the earlier
gap was a harness-topology artifact, not a confirmed library regression. See
[the A/B evidence](evidence/http1_body_hyper_ab/2026-12-08/README.md).

The first microbenchmark optimization targets the shared HPACK/QPACK Huffman
decoder, which a macOS `sample` profile showed at 1033 of 1435 decode-block
samples. A big-endian 32-bit bit-window refill replaced the byte-at-a-time
refill, and the redundant per-symbol masks were removed because every
extraction already reads only the meaningful low `bit_count` window. In eight
interleaved pairs on the same host, stateful decode improved 1.204x (7/8
wins), decode-into 1.092x (7/8), decode-owned 1.179x (6/8), stateful
round-trip 1.050x (7/8) and stateless round-trip 1.027x (5/8); encoder and
header-validation scenarios split wins and stayed inside host noise. The
Huffman unit tests, HPACK/QPACK filters, and full HTTP/2 and HTTP/3 roots pass.
See [the Huffman decode evidence](evidence/hpack_huffman_decode/2026-12-08.json).

An aligned HTTP/2 body A/B against Hyper 1.11.0 uses the same dedicated
server-thread topology as the HTTP/1 body comparison: a fixed body in each
direction over one persistent h2c connection, 65,535-byte windows, and
byte-exact verification on both sides. For 16-KiB bodies with 20 warmup and
200 measured exchanges, netz measured a 79.5-us median (393 MiB/s) versus
Hyper 141.7 us (220 MiB/s); netz won all eight interleaved pairs at a median
per-pair ratio of 0.561 with non-overlapping ranges. A second eight-pair batch
with 1-MiB bodies and 5 warmup / 20 measured exchanges measured 2.82 ms
(710 MiB/s) versus 4.17 ms (479 MiB/s), a median per-pair ratio of 0.670 with
8/8 wins. See
[the HTTP/2 body A/B evidence](evidence/http2_body_hyper_ab/2026-12-08/README.md).

The HTTP/3 quic-go benchmark gate now runs natively on aarch64 macOS after
making its CPU enumeration, pinning, timeout, empty-array and Python-version
handling portable; the Linux-only AF_PACKET capture unit tests are skipped
outside Linux. Four 4-MiB streams with fresh connections per sample over QUIC
v1 measured upload medians of 59.6 MiB/s for the netz sender versus 54.6 MiB/s
for quic-go, and download medians of 64.9 MiB/s for the netz server sender
versus 35.9 MiB/s for quic-go. Every sample verified four finished streams,
exact bytes, the expected checksum and the runtime identities; the workload
remains same-application-shape and unpinned on macOS, and the absolute values
are not comparable with the Linux rerun. See
[the macOS HTTP/3 benchmark evidence](evidence/http3_quic_go/2026-12-08-bench-macos.json).

On Linux, zio now submits each `netSend` batch with `sendmmsg` (zio
`4117b94`), and the fixed-binary ReleaseFast A/B swept the 64-MiB bulk
upload (candidate 247.9-262.5 versus baseline 217.1-232.9 MiB/s); the
production PMTUD default reached 283-287 MiB/s. The 2x2 refresh at the
adopted pin measures the netz sender 39% ahead on upload and 50% ahead on
download against the same quic-go peer, while the same-host netz receiver
trailed the quic-go receiver by 10-16%. That download comparison predates
`146c76b0`, which stopped rebuilding the 16-MiB expected payload inside the
timed region; the corrected receiver comparison at `db784cc9` was about 4%
ahead on the single-stream download and about 6.6% behind on four streams,
and at `eae235e3` it is parity on four streams and about 5% ahead on one.
Comparative `perf` profiles are
structurally similar (77-78% user-space, 22% kernel) with no single hotspot,
so receiver work is the next target. Multi-packet `sendStream` writes now
stage up to 16 packets per batch: a 16-KiB chunk A/B (4 streams x 4 MiB)
swept at 237.9-267.4 versus 96.7-115.2 MiB/s. HTTP/3 one-chunk body batches
now route through the fragment path, sweeping the single-stream 4-MiB upload
at 272.3-283.7 versus 184.9-203.8 MiB/s while the four-stream path is
unchanged. HTTP/3 response bodies now borrow the receive buffer through
`responseDataSlice`/`consumeResponseData`, sweeping the single-stream 4-MiB
download at 256.1-258.6 versus 200.7-222.7 MiB/s; the four-stream shape
keeps the buffered aggregate path (overlapping 214.3-220.1 versus
212.3-224.0). The recovery queue now retires acknowledged prefixes with a
head index and compacts once per 256 retirements instead of moving the live
queue on every ACK, sweeping the four-stream shapes at 146.5 versus 138.0
MiB/s download and 179.9 versus 156.7 upload. The buffered HTTP/3 response
set now reserves its configured per-stream bound once a stream passes
64 KiB, sweeping the four-stream download at 171.2-177.3 versus
160.2-165.4 MiB/s (+5.4%) while the streaming single-stream path and uploads
are unchanged. See
[the sendmmsg evidence](evidence/quic_sendmmsg/2026-12-10/README.md),
[the stream-batch evidence](evidence/quic_stream_batch/2026-12-10/README.md),
[the one-chunk evidence](evidence/http3_body_one_chunk/2026-12-10/README.md),
[the response-slice evidence](evidence/http3_response_slices/2026-12-10/README.md)
[the ACK-retire evidence](evidence/quic_ack_queue_retire/2026-12-10/README.md)
and [the buffered-growth evidence](evidence/http3_response_buffer_growth/2026-12-10/README.md).

The RFC 8441 WebSocket cross-pair gate also runs natively on aarch64 macOS
after making its timeout, CPU enumeration and pinning handling portable. Five
checked runs with 20 warmups and 1,000 4-KiB binary echoes measured a
netz-client+Hyper-server median of 110.3 us (70.8 logical MiB/s) and a
Hyper-client+netz-server median of 78.4 us (99.6 MiB/s), with every run
verifying the exact bytes, checksum 522,240,000 and completion. The harness
has no same-implementation controls and macOS runs unpinned, so this remains
a cross-pair observation rather than a stack attribution. See
[the WebSocket cross-pair evidence](evidence/websocket_hyper_h2_bench/2026-12-08.json).

The WebTransport wtransport gate also runs natively on aarch64 macOS after the
same timeout, CPU-enumeration and pinning portability changes. Three runs with
one 4-MiB stream and 5,000 32-byte DATAGRAM round trips verified every sample's
bytes, checksum and completion. The stream directions show wide run-to-run
variance: one window measured the netz-client direction at 284.5-300.9 ms
(13.3-14.1 MiB/s), while later windows of the same client measured 65.3-93.2 ms
(42.9-61.3 MiB/s); the wtransport-client direction ranged from 65.1 to
98.4 ms. DATAGRAM p50 stayed at 80.0-84.4 us in both directions. The earlier
13-14 MiB/s regime is not reproducible, so the cross-pair gate is not a
reliable attribution instrument on this shared host. A candidate that drained
received packets during the blocking send path's pacing waits regressed to a
0.787 median ratio (1/8 wins) and was reverted; a benchmark-only receive pump
improved one pump arm within the run but later arms failed with
`AuthenticationFailed`. That exposed a blocking-receive bug: the first
unauthenticated short-header packet was propagated instead of being counted
and discarded. The blocking visitor, timer-servicing and HTTP/3
detached-response paths now share the dispatcher's discard policy, with a
regression test; the plain owning single-packet API keeps surfacing
pre-authentication errors. After the fix, five large pump runs completed with
24 counted and discarded authentication failures. Connection stats and a temporary RTT probe from the
slow window place the delay on the client's ACK-processing side rather than
server ACK generation, but that performance lead remains host-dependent.
Same-implementation controls now run after the benchmark advertises
`reset_stream_at` and the netz server accepts the netz benchmark user agent:
in one loaded window, netz-net measured 80.97 ms versus 63.62 ms for
wtransport-wtransport, while a wtransport client against the netz server
measured 65.29 ms, pointing at the netz client's blocking send path. An
eight-pair alternating confirmation then measured netz-net at 78.86 ms versus
60.57 ms for wtransport-wtransport (median ratio 1.27, 2/8 wins), and a
parameter sweep showed ACK cadence is the dominant lever: ack-8 measured
63.04 ms versus the 82.09-ms base, while larger chunks helped only ~6% and a
larger stream window was neutral. Both netz peer profiles show `sendmsg`/ACK
overhead rather than a crypto hotspot. Enabling negotiated ACK_FREQUENCY in
the benchmark (min_ack_delay 1,000 us, request threshold 7) measured a
61.98-ms median, a 24% improvement that essentially matches
wtransport-wtransport; the library keeps the request opt-in so ordinary
connections preserve the peer's ACK policy. A default-policy ACK batching
candidate was rejected after it broke WebTransport flow-control and
write-deadline tests in two consecutive runs. A thresholded variant that
coalesces only batches of at least eight datagrams passes the HTTP/3, QUIC
and WebTransport roots and won 8/8 interleaved pairs at a 1.123 median ratio
under the default ACK policy; a threshold sweep kept 8 (threshold 4 measured
1.07 with 6/8 wins, threshold 16 was neutral), and the opt-in ACK_FREQUENCY
path remains available on top. See
[the WebTransport benchmark evidence](evidence/webtransport_wtransport_bench/2026-12-08.json),
[the rejected candidate](evidence/quic_pacing_receive_service/2026-12-08.json),
[the receive-discard fix](evidence/quic_unauthenticated_short_packet_discard/2026-12-08.json),
and [the same-implementation controls](evidence/webtransport_wtransport_controls/2026-12-08/README.md).

Use the [performance playbook](performance-playbook.md) and per-protocol
reference workloads after functional acceptance. Compare fixed binaries in
interleaved A/B runs with equal payloads, TLS/trust policy, wire features,
limits and runtime topology. Validate bytes, ordering, lifecycle, error behavior
and memory ownership with every candidate. Preserve original regression and
rejected-candidate evidence. Throughput, latency and memory improvements cannot
be obtained by removing functionality or weakening correctness.
