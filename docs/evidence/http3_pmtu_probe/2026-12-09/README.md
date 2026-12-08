# HTTP/3 DPLPMTUD integration

## Finding

Handshake-established QUIC connections use `quic.congestion.default_max_datagram_size`
(1200 bytes) and expose no PMTUD option: `handshake.OneRttConfig` has no
`enable_pmtud`/`pmtud_max_probe_size`, and the 1-RTT DPLPMTUD state is only
reachable through the direct `one_rtt` API, where it is opt-in and disabled by
default. quic-go enables PMTUD by default and grows toward the path MTU
(~1452 bytes on IPv4), so a production netz HTTP/3 connection sends ~21% more
datagrams for the same payload than quic-go on the same path.

## Integration

- `handshake.OneRttConfig` gains `enable_pmtud` (default `false`) and
  `pmtud_max_probe_size` (default `quic.pmtu.max_ipv4_udp_payload_size`).
  `apply()` raises the send-buffer cap to the probe size while the first
  packets stay at QUIC's 1200-byte minimum, and forwards both values to the
  connection config.
- `http3.runtime.HandshakeClient.currentSendDatagramSize()` exposes the live
  datagram size (including PMTUD growth) so applications that pace their own
  body chunks can slice writes below it.
- `HandshakeSessionOptions.max_stream_frame_data` now defaults to 0, which
  derives the DATA frame limit from the established connection: the live
  datagram minus 128 bytes, or the DPLPMTUD probe size minus 128 when PMTUD is
  enabled. Applications that enable PMTUD no longer need to raise the frame
  cap themselves; explicit non-zero values still override the derived limit.
  `runtime.resolveMaxStreamFrameData` implements the derivation and has a
  unit test.
- The HTTP/3 benchmark gains `--pmtud` and `--pmtud-max-probe-size=`, the Go
  fixture gains `-pmtud` (`DisablePathMTUDiscovery: !config.pmtud`), and the
  checker, harness and 2x2 matrix driver forward the flag. With PMTUD the netz
  application chunk grows to `probe_size - 128` (1344 at 1472); quic-go keeps
  its 1152-byte frames.
- The benchmark client slices every upload write to
  `min(effectiveChunk(), currentSendDatagramSize() - 128)` per batch, so one
  chunk stays one frame in one packet while the path MTU grows.
- The benchmark's per-stream receive buffer estimate now sizes DATA-frame
  overhead with the smaller of the local effective chunk and the 1152-byte
  quic-go frame, plus a 4096-byte margin for the response HEADERS block. The
  previous 1024-byte margin with a 1344-byte local chunk underestimated a
  quic-go sender by 689 bytes and failed a 4-MiB download with
  `StreamBufferTooLarge`.

## First prototype failure

The first end-to-end smoke failed with `DatagramTooLarge` from
`sendManyProgressWithDeadline`. With PMTUD the initial datagram size is 1200
while the application chunk was 1344 bytes, so `appendDataStreamFrames` split
one chunk into multiple DATA frames; the paced batch passes that frame list as
one packet, and the QUIC packetizer rejects the combined packet. The benchmark
now avoids this by slicing each write to the live datagram size. The
production fragment path (`writeBodyFragment`/`body_fragment.write`) already
caps each fragment by `currentSendDatagramSize()` and re-splits on packet
overflow, so it is PMTUD-safe without changes.

The paced batch body API (`sendRequestBodyBatchPaced*`) requires each caller
chunk to fit one packet at the current datagram size; the benchmark's dynamic
slicing is the intended usage pattern. Automatically splitting an oversized
caller chunk inside the batch API remains follow-up work.

## Results

Upload and download use 4 MiB per stream over four streams, one warmup and
three measured samples per harness invocation, with four rotated pair orders
(12 samples per cell). A/B uses 64 MiB on one stream, five samples per
invocation, five interleaved off/PMTUD rounds with the same binary. All runs
use the final binaries built from this tree.

A/B, netz client + netz server, 64-MiB upload, logical MiB/s:

| round | off | PMTUD |
| --- | --- | --- |
| 1 | 64.39 | 76.73 |
| 2 | 65.04 | 73.24 |
| 3 | 66.16 | 70.94 |
| 4 | 64.23 | 77.58 |
| 5 | 65.47 | 74.97 |

The PMTUD arm wins every round: overall median 74.97 versus 65.04 (+15.3%),
and the slowest PMTUD sample (67.87) still beats the fastest off sample
(67.30).

Balanced 2x2, 4-MiB streams, 12 samples per cell, logical MiB/s:

| role pair | upload median | upload range | download median | download range |
| --- | --- | --- | --- | --- |
| netz-client+netz-server | 78.99 | 61.33-83.35 | 81.08 | 73.07-83.23 |
| netz-client+quic-go-server | 65.04 | 51.55-68.97 | 88.09 | 68.40-89.33 |
| quic-go-client+netz-server | 85.17 | 76.93-86.52 | 71.68 | 55.13-74.76 |
| quic-go-client+quic-go-server | 68.39 | 63.44-69.81 | 72.43 | 56.56-76.28 |

Against the non-PMTUD 24-sample matrix from 2026-12-08 the same cells improve
by +23-25% on upload and +19-27% on download. The factorial picture is
unchanged: the netz receiver is ahead by +14-17 MiB/s on upload and +9-16
MiB/s on download, the quic-go sender is +3.4-6.2 MiB/s ahead on upload, and
the download server sender is near parity (netz server -7.0 in the
netz-client cell, +0.8 in the quic-go-client cell). The fastest pair therefore
combines the quic-go sender with the netz receiver: quic-go client + netz
server on upload (85.17) and netz client + quic-go server on download (88.09).
netz-net is second in both directions.

Logs: `ab-upload-64mib/`, `upload-matrix/`, `download-matrix/`. The upload
matrix and A/B were rerun with the final binaries after the download buffer
sizing fix; the earlier pre-fix upload matrix is superseded by
`upload-matrix/`.

## Remaining work

- Teach the paced batch body API to split an oversized caller chunk across
  packets internally (preserving `committed_chunks` prefix semantics), or
  document the one-packet chunk contract on the public methods.
- DPLPMTUD is now on by default (`OneRttConfig.enable_pmtud = true`); the
  full interop and public gates are recorded in
  `docs/evidence/quic_pmtud_default/2026-12-09/`. The benchmark can still
  disable it with an explicit `--pmtud` off arm.
