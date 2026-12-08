# WebTransport multi-packet send batching (macOS `sendmsg_x`)

## Finding

The earlier HTTP/3 probe rejected the zio `sendmsg_x` fast path on a 4-message
batch shape: the candidate lost four of five interleaved rounds and the flow
looked ACK-limited rather than syscall-throughput-limited. The WebTransport
stream sender is a different shape. `webtransport/runtime/stream.zig`
(`sendWithProgress`) builds up to 64 one-frame packets per call and submits
them through `connection.sendManyProgress` ->
`Endpoint.sendManyBytesProgress` -> zio `netSendImpl`, which still issued one
`sendmsg` per datagram. The larger batch is new evidence, so the same zio
patch was retested against the WT shape.

## Patch

zio `netSendImpl` gains a macOS fast path: batches of 2-64 messages without
the confirmation flag build an `msghdr_x` array and call `sendmsg_x` once; a
partial or failed batch falls back to the portable per-message path for the
unsent suffix, preserving exact progress and error semantics. Committed in
zio as `e1232d0` on the `zig-0.16` branch; the netz pin is updated to that
commit.

## A/B

Shape: WebTransport netz-net stream upload, 4 MiB on one stream, 20 warmup
samples, no PMTUD, fixed binaries from the same tree. Logical MiB/s medians
per invocation:

| session | baseline | candidate |
| --- | --- | --- |
| 5 samples, local-path build | 66.25, 65.43, 65.51, 65.41, 66.50 | 68.18, 69.09, 68.97, 67.33, 68.19 |
| 5 samples, pinned build | 65.23, 66.03, 65.60, 65.26, 65.20 | 68.27, 66.60, 64.20, 68.32, 65.87 |
| 10 samples, pinned build (decisive) | 65.20, 64.76, 64.95, 65.32, 63.55 | 67.50, 68.54, 68.61, 67.03, 67.28 |

The first and the decisive sessions are clean sweeps. In the decisive
session the candidate's slowest invocation (67.03) still beats the
baseline's fastest (65.32), and the overall medians are 64.77 versus 67.55
(+4.3%). The second session lost one round at five samples (64.20); that
did not reproduce with ten samples per invocation and is attributed to
small-sample noise.

## Decision

Adopted. The win is specific to the multi-packet WebTransport batch; the
HTTP/3 4-message result stays neutral and its earlier rejection stands.
The zio change is shared, so the HTTP/3 matrix should be rechecked for
regressions in a future batch, but the 4-message A/B showed no regression
(overall median slightly higher, run-level mixed).

## Reproduction

```
# zio e1232d0, netz pin updated
zig build bench-webtransport-wtransport -Doptimize=ReleaseFast -j1 -- \
  --only=netz-client+netz-server --mode=stream --warmup=1 --iterations=1 \
  --streams=1 --bytes-per-stream=4194304
tools/interop/webtransport_wtransport.sh <server> <client> --bench \
  --only=netz-client+netz-server --mode=stream --warmup=20 --iterations=10 \
  --streams=1 --bytes-per-stream=4194304
```

Logs: `ab-5samples/`, `ab-pinned-5samples/`, `ab-pinned-10samples/`.
