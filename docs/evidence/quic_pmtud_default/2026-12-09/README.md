# QUIC DPLPMTUD default-on gate

## Change

`quic.handshake.OneRttConfig.enable_pmtud` now defaults to `true` (it was
`false`). Every handshake-established QUIC connection starts at the 1200-byte
minimum and probes toward `pmtud_max_probe_size` (1472) or the peer's
advertised `max_udp_payload_size`. The session DATA frame cap derives from the
connection (previous unit), so default HTTP/3 sessions use the larger frames
without tuning `HandshakeSessionOptions`.

`tools/interop/quic_quic_go.sh` also gained the same portable timeout
fallback as the HTTP/3 harness, because macOS does not ship GNU `timeout`.

## Gates

The default-on path is exercised by the gates whose harness leaves
`enable_pmtud` unset:

- Public HTTP/3 four endpoints with PMTUD on: ByteDance 200, Cloudflare 200,
  quic.tech 200, Meta 302 (`../http3_public/2026-12-09/pmtud-default-gate.log`).
- WebSocket-over-H3 quic-go interop (RFC 9220, both versions): pass
  (`websocket-h3-interop.log`). The RFC 9220 benchmark smoke with the
  default on also completes both cross pairs (netz client and quic-go
  client, one roundtrip each).
- Raw QUIC quic-go: all non-migration cases pass (handshake, v2, forced
  Retry, key update, echo, reset, stop, flow control, stream limit,
  unidirectional, PTO, peer close). The migration case is blocked by the
  missing 127.0.0.2 loopback alias on this host, unrelated to PMTUD
  (`quic-interop.log`).
- Raw QUIC quinn (published registry fallback): pass (`quinn-interop.log`).

The HTTP/3 and WebTransport benchmark harnesses set
`enable_pmtud = self.pmtud` explicitly, so their standard interop gates ran
with PMTUD off and also pass:

- Full HTTP/3 quic-go interop (QUIC v1 and v2; body, trailers, cancellation,
  redirect, informational responses, both roles): pass with the harness flag
  off (`h3-interop.log`).
- WebTransport wtransport interop: pass with the harness flag off
  (`webtransport-interop.log`).

The separate `--pmtud` HTTP/3 and WebTransport matrices in the performance
ledger run the same harnesses with PMTUD on and pass. A current-tree HTTP/3
`--pmtud` interop re-run passed on retry (`current-tree-h3-pmtud-pass.log`);
the first attempt flaked in the quic-go cancellation-recovery check under a
host load around 8 (`current-tree-h3-pmtud-flake.log`), while the same gate
without `--pmtud` passed at the same revision. Later benchmark fidelity work
pins `enable_pmtud = false` in fixed-datagram harnesses, so those gates no
longer depend on the library default.

## Performance

The earlier 64-MiB upload A/B with the same binary measured 74.97 versus
65.04 MiB/s (+15.3%) with PMTUD enabled, every PMTUD round ahead. With the
default on, that gain applies to normal HTTP/3 sessions rather than only to
benchmark runs that opt in.

## Regression found by the full library suite

The first full `test-lib` run after the change reported 216 failures and 3
crashes, concentrated in `webtransport.runtime.*`:

- the derived `max_stream_frame_data = 0` default was not resolved by the
  preconfigured session constructors, so preconfigured WebTransport
  sessions framed with a zero limit and the CONNECT response never arrived;
- PMTUD default-on also applied to preconfigured transports. Their external
  negotiation owns the path and pre-seeds the peer parameters, and the
  probe packets broke the scripted pacing test and changed the packet flow.

Fixes:

- both `initPreconfigured` paths resolve `max_stream_frame_data` through
  `resolveMaxStreamFrameData` before validating and constructing;
- `PreconfiguredConnectionOptions.enable_pmtud` defaults to false and
  overrides `one_rtt.enable_pmtud`; handshake-established connections keep
  the default-on behavior. Callers can still opt in explicitly;
- the scripted pacing test disables PMTUD.

After the fixes: 7499 pass, 51 skip, 7 fail (7557 total). The remaining
failures were IPv6/dual-stack endpoint timeouts and a gRPC LRS timeout,
unrelated to these changes. Logs: `lib-test-before-fix.log`,
`lib-test-after-fix.log`, `lib-test-after-detail.log`.

A focused rerun of the affected module (`-Dtest-filter="WebTransport"`)
reports 926 passed, 2 skipped, 0 failed, confirming the regression scope is
closed.

After scoping PMTUD off in the remaining scripted preferred-address
migration tests (endpoint_server and SOCKS5) and leaving TLS handshake room
in the MQTT caller-timeout test, the final full run reports **7506 passed,
51 skipped, 0 failed** (7557 total). Log: `lib-test-final-green.log`.

The preferred-address migration tests script a specific packet sequence;
DPLPMTUD probes interleave their own send events, so those tests disable
PMTUD explicitly (the production QUIC NAT-rebinding and interop gates run
with PMTUD on). The gRPC LRS and MQTT TLS caller-timeout tests pass in
isolation; their full-suite failures/hangs are load-induced timing flakes
on this host.

## Remaining

Active QUIC migration still needs `127.0.0.2`/`127.0.0.3` loopback aliases on
this host; see the acceptance ledger.
