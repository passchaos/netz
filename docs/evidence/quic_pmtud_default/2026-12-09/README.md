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

All gates were run with the new default on this tree:

- Full HTTP/3 quic-go interop (QUIC v1 and v2; body, trailers, cancellation,
  redirect, informational responses, both roles): pass (`h3-interop.log`).
- Public HTTP/3 four endpoints with PMTUD on: ByteDance 200, Cloudflare 200,
  quic.tech 200, Meta 302 (`../http3_public/2026-12-09/pmtud-default-gate.log`).
- WebTransport wtransport interop: pass (`webtransport-interop.log`).
- WebSocket-over-H3 quic-go interop (RFC 9220, both versions): pass
  (`websocket-h3-interop.log`).
- Raw QUIC quic-go: all non-migration cases pass (handshake, v2, forced
  Retry, key update, echo, reset, stop, flow control, stream limit,
  unidirectional, PTO, peer close). The migration case is blocked by the
  missing 127.0.0.2 loopback alias on this host, unrelated to PMTUD
  (`quic-interop.log`).
- Raw QUIC quinn (published registry fallback): pass (`quinn-interop.log`).

## Performance

The earlier 64-MiB upload A/B with the same binary measured 74.97 versus
65.04 MiB/s (+15.3%) with PMTUD enabled, every PMTUD round ahead. With the
default on, that gain applies to normal HTTP/3 sessions rather than only to
benchmark runs that opt in.

## Remaining

Active QUIC migration still needs `127.0.0.2`/`127.0.0.3` loopback aliases on
this host; see the acceptance ledger.
