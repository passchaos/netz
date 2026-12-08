# WebTransport DPLPMTUD probe

## Finding

The 2026-12-08 WebTransport matrix pinned both endpoints to 1200-byte
datagrams: the netz bench used a fixed `max_datagram_size`, and the
wtransport fixture set `initial_mtu`/`min_mtu` to 1200 with MTU discovery
disabled. The netz sender trailed wtransport by 11-17 MiB/s, matching the
HTTP/3 single-connection sender finding. This probe asks whether raising the
path MTU closes that gap.

## Method

Both endpoints run at an effective 1472-byte UDP payload:

- netz enables DPLPMTUD with `--pmtud`: the connection starts at 1200 and
  probes toward `pmtud_max_probe_size` (1472); `max_stream_frame_data` rises
  to `probe_size - 128` (1344) and the transport advertises the larger
  `max_udp_payload_size`.
- the wtransport fixture accepts `--pmtud` (translated to its own config) and
  pins `initial_mtu`/`min_mtu` to 1472 with discovery disabled, so both
  implementations transmit the same fixed steady-state MTU.

The benchmark control record grows from 82 to 84 bytes and carries the
effective MTU, so the netz and wtransport control protocols agree on the
transport shape.

The 2x2 matrix runs two repeats of four rotated pair orders (32 invocations,
40 samples per cell), each with 20 warmup and 5 measured samples of one 4-MiB
stream. The A/B runs netz-net with five interleaved off/PMTUD rounds and the
same binary.

## Results

Matrix, logical MiB/s medians (40 samples per cell), against the 2026-12-08
1200-byte matrix:

| role pair | 1200 median | 1472 median | delta |
| --- | --- | --- | --- |
| netz-client+netz-server | 64.41 | 65.78 | +2.1% |
| netz-client+wtransport-server | 45.78 | 46.08 | +0.7% |
| wtransport-client+netz-server | 75.30 | 76.87 | +2.1% |
| wtransport-client+wtransport-server | 62.74 | 78.12 | +24.5% |

A/B, netz-net stream upload, logical MiB/s:

| round | off | PMTUD |
| --- | --- | --- |
| 1 | 65.76 | 66.75 |
| 2 | 67.03 | 65.99 |
| 3 | 66.77 | 65.82 |
| 4 | 67.04 | 65.76 |
| 5 | 67.78 | 65.70 |

Off wins four of five rounds: overall median 66.73 versus 65.84 (-1.3%). The
netz-net PMTUD candidate is rejected.

## Interpretation

The wtransport sender is MTU-bound: the wtransport/wtransport pair gains
24.5% at 1472, and the wtransport client gains about 2% against the netz
server. The netz WebTransport sender is not MTU-bound. Larger frames do not
lift it, and the same-binary A/B shows a small consistent regression, so
PMTUD is not enabled for WebTransport by default. The netz WT sender shares
the HTTP/3 single-connection limit: it submits one packet per fragment
through `body_fragment.write` and is bound by per-packet processing and
scheduling rather than datagram size.

PMTUD remains opt-in for both the library and the WT benchmark. The flag is
kept for measurement, and the next optimization target is the netz WT sender
path itself.

## Reproduction

Build the benchmark binaries and run the matrix:

```
zig build bench-webtransport-wtransport -Doptimize=ReleaseFast -j1 -- \
  --only=netz-client+netz-server --mode=stream --warmup=1 --iterations=1 \
  --streams=1 --bytes-per-stream=4194304 --pmtud
tools/interop/webtransport_wtransport_bench_matrix.sh \
  <netz-client> <netz-server> <out-dir> 2 stream true
```

A/B (one round shown; run five interleaved off/PMTUD rounds):

```
tools/interop/webtransport_wtransport.sh <server> <client> --bench \
  --only=netz-client+netz-server --mode=stream --warmup=20 --iterations=5 \
  --streams=1 --bytes-per-stream=4194304 [--pmtud]
```

Logs: `stream-matrix/`, `ab-netzn-net-stream/`.
