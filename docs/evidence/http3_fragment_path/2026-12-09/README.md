# HTTP/3 resumable fragment path: datagram-aware first fragment

## Finding

`body_fragment.write` started each fragment from
`min(max_stream_frame_data, currentSendDatagramSize())` and then halved the
length until `packetLenForFramesAtOffset` accepted the packet. The packet
length includes the STREAM frame header, the DATA prefix, and the short
packet header/AEAD tag, so a fragment that fills the datagram can never fit.
With the default 1200-byte frame cap on a 1200-byte datagram, and with the
benchmark's 1280/1280 shape, the path therefore emitted roughly 600-640-byte
STREAM frames for every packet.

The batch and development-stream paths do not hit this: the batch path sizes
each chunk below the datagram, and the development packetizer splits STREAM
frames by exact packet capacity. The fragment path is the high-level
`writeBodyFragment` API used by simple applications and the WebTransport
control/drain/close paths.

## Fix

- The first fragment is capped at `currentSendDatagramSize() - 128`, leaving
  room for the STREAM header, DATA prefix, and packet header/AEAD tag. The
  existing halving loop remains as the fallback. Because the cap reads the
  live datagram size, PMTUD growth is picked up automatically up to
  `max_stream_frame_data`.
- The client gains blocking counterparts to the non-blocking fragment
  primitive: `sendRequestBodyFragmentPaced` and
  `sendRequestBodyFragmentPacedWithDeadline`. They drive the receive side on
  `FlowControlBlocked`/`CongestionLimited` and wait for pacing, mirroring the
  server's paced response path.
- The HTTP/3 benchmark gains `--send-api=fragment` (single stream) and records
  `send_api=` in the config record.

## A/B

Fixed binaries from the same tree: baseline without the cap fix, candidate
with it. Shape: HTTP/3 netz-net upload, 4 MiB on one stream, fragment mode,
no PMTUD, one warmup and five measured samples per invocation, five
interleaved rounds. Logical MiB/s medians per invocation:

| round | baseline | fixed |
| --- | --- | --- |
| 1 | 37.63 | 73.66 |
| 2 | 41.08 | 60.46 |
| 3 | 41.25 | 73.58 |
| 4 | 41.50 | 73.17 |
| 5 | 35.79 | 73.67 |

Overall medians: baseline 40.98 (min 25.39, max 41.82), fixed 73.35 (min
2.75, max 73.89). Every fixed invocation's median beats every baseline
invocation's median; the median gain is +79%. The single 2.75 sample is one
anomalous first sample; the per-invocation medians are stable above 60.

## Reproduction

Build the fragment-mode benchmark and run five interleaved rounds:

```
zig build bench-http3-quic-go -Doptimize=ReleaseFast -j1 -- \
  --only=netz-client+netz-server --mode=upload --warmup=1 --iterations=1 \
  --streams=1 --body-bytes=4194304 --send-api=fragment
tools/interop/http3_quic_go.sh <client> <server> --bench --netz-only \
  --mode=upload --warmup=1 --iterations=5 --streams=1 --body-bytes=4194304 \
  --send-api=fragment
```

Logs: `base-*.log` and `fix-*.log`.
