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

Reverted. The netz-net gain is real, but the cross-implementation pair
regresses. The netz client + wtransport server pair is bimodal: the baseline
reaches a ~66 MiB/s high mode in some invocations while the sendmsg_x
candidate never does.

Targeted interleaved NCG A/B (10 samples per invocation, five rounds):

| round | baseline | sendmsg_x |
| --- | --- | --- |
| 1 | 28.66 | 29.48 |
| 2 | 28.51 | 29.70 |
| 3 | 29.46 | 29.96 |
| 4 | 28.60 | 29.51 |
| 5 | 66.07 | 29.17 |

The low-mode medians are comparable, but the baseline's high mode (66.07,
overall max 66.61) disappears entirely in the candidate (max 34.44). The
2026-12-09 baseline and sendmsg_x 2x2 matrices show the same picture: NCG
medians 31.28 versus 30.81 with baseline max 67.32 and candidate max 33.97;
netz-net improves +4.0%; the other pairs are within noise. The 64-datagram
bursts overwhelm the quinn receive path, so the zio change was reverted
(`4099e6f`) and the netz pin returned to `8f4ce3a`. The HTTP/3 4-message
result stays neutral and its rejection stands.

## Capped batch follow-up

A capped variant (at most 16 datagrams per `sendmsg_x` call, looping over
larger batches) was retested under the highest throughput tier
(`taskpolicy -t 3`):

- netz-net A/B (10 samples per invocation, five interleaved rounds):
  baseline 66.62/66.39/66.16/64.50/65.00 versus candidate
  67.80/67.31/66.03/65.48/63.97. The candidate wins three of five rounds;
  not a clean sweep, median gain about 1.6%.
- NCG A/B (tier 3): both arms still hit the scheduling low mode (two of five
  rounds each), so the cap neither removes the artifact nor shows a stable
  gain.

Rejected; zio stays at `4099e6f` (tree equal to `8f4ce3a`). Logs:
`capped-16/`.

## Tier-controlled 64-batch recheck

The earlier 64-batch NCG rejection was measured without throughput-tier
control, so it was repeated with both processes in `taskpolicy -t 3` (ten
samples per invocation, five interleaved rounds):

| round | baseline | sendmsg_x (64) |
| --- | --- | --- |
| 1 | 36.93 | 38.17 |
| 2 | 65.64 | 37.61 |
| 3 | 36.23 | 37.73 |
| 4 | 38.93 | 38.95 |
| 5 | 36.83 | 37.22 |

The baseline still reaches the 65.64 MiB/s high mode in one round; the
candidate never exceeds 38.95. The 64-datagram bursts suppress the quinn
high mode even with the highest throughput tier, so the rejection stands.
Logs: `full-64-tier3/`.

## Reproduction

```
# baseline: zio 8f4ce3a; the rejected candidates used zio e1232d0 (64-batch)
# and a 16-message cap
zig build bench-webtransport-wtransport -Doptimize=ReleaseFast -j1 -- \
  --only=netz-client+netz-server --mode=stream --warmup=1 --iterations=1 \
  --streams=1 --bytes-per-stream=4194304
tools/interop/webtransport_wtransport.sh <server> <client> --bench \
  --only=netz-client+wtransport-server --mode=stream --warmup=20 \
  --iterations=10 --streams=1 --bytes-per-stream=4194304
```

Logs: `ab-5samples/`, `ab-pinned-5samples/`, `ab-pinned-10samples/`,
`ab-ncg/`, and `capped-16/`.
