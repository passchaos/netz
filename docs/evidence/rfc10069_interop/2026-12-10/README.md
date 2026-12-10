# RFC 10069 external interop - first picoquic handshake (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
netz revision `8be35ce2` (`--multipath` mode on
`tools/interop/quic_handshake_bench.zig`). Peer: picoquic HEAD `6ba6804`
(2026-12-09), built with `-DPICOQUIC_FETCH_PTLS=Y`, run as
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
  2. The connection then reaches the application echo.
- The echo fails with `InvalidEcho` because `picoquicdemo` sends its own demo
  request instead of the benchmark's 32-byte marker. That is an
  application-protocol mismatch, not a transport failure.

Raw log: [picoquic-handshake-server.log](picoquic-handshake-server.log).

## Next

- Add a drain mode to the netz echo server (or a minimal picoquic client
  that sends the marker and closes with the benchmark close code) so the
  connection completes cleanly.
- Run picoquic with `-A 0.0.0.0/0` to create a second path and call netz
  `acceptPath(1, peer)`, exercising PATH_CHALLENGE/PATH_RESPONSE and PATH_ACK
  across implementations.
