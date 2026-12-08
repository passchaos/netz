# HTTP/3 PMTUD probe

## Finding

Handshake-established QUIC connections use `quic.congestion.default_max_datagram_size`
(1200 bytes) and expose no PMTUD option: `handshake.OneRttConfig` has no
`enable_pmtud`/`pmtud_max_probe_size`, and the 1-RTT DPLPMTUD state is only
reachable through the direct `one_rtt` API, where it is opt-in and disabled by
default. quic-go enables PMTUD by default and grows toward the path MTU
(~1452 bytes on IPv4), so a production netz HTTP/3 connection sends ~21% more
datagrams for the same payload than quic-go on the same path.

## Prototype

The probe added `enable_pmtud`/`pmtud_max_probe_size` to
`handshake.OneRttConfig`, mapped them into the connection config (raising the
send-buffer cap to the probe size while the first packets stay at 1200),
added `--pmtud`/`--pmtud-max-probe-size` to the HTTP/3 benchmark and the Go
fixture, raised the application chunk to `probe_size - 128`, and capped DATA
frames by `connection.currentSendDatagramSize() - 128` in the HTTP/3 body
send paths. The QUIC-root PMTU tests passed.

The end-to-end smoke failed with `DatagramTooLarge` from
`sendManyProgressWithDeadline`. With PMTUD the initial datagram size is 1200
while the application chunk is 1344 bytes, so `appendDataStreamFrames` splits
one chunk into multiple DATA frames; the paced batch passes that frame list
as one packet, and the QUIC packetizer rejects the combined packet because it
exceeds the current 1200-byte datagram. The non-PMTUD benchmark avoids this
because its chunk size equals the per-frame limit, so every packet holds one
frame.

## Next step

Complete the integration before enabling PMTUD for HTTP/3:

- split an oversized body chunk into one-frame packets in the paced batch
  (preserving stream offsets, FIN placement and progress accounting), or let
  the packetizer split a frame list across packets with exact progress;
- keep the DATA frame cap at `currentSendDatagramSize()` minus the real
  packet overhead rather than a fixed margin, including piggybacked ACK
  frames;
- then A/B PMTUD on/off on a path with MTU > 1200, and run the QUIC/HTTP3
  roots plus quic-go/wtransport interop before considering a default change.

The prototype was reverted; the tree remains at the last verified revision.
