# WebTransport same-implementation controls — 2026-12-08

Base revision: `2567ad97`, Zig 0.16.0, macOS aarch64, ReleaseFast.
Peer: wtransport 0.7.1 at `d96cbb87c9127fcb453fb05bbb47ef93402daec2`.

## Why these controls

The cross-pair `bench-webtransport-wtransport` gate compares
netz-client+wtransport-server with wtransport-client+netz-server, so a
difference cannot be attributed to either stack. Two changes enable
same-implementation controls:

- the benchmark transport parameters now advertise `reset_stream_at = true`,
  matching wtransport's default and satisfying the draft-16 reliable-reset
  negotiation between two netz peers;
- the netz bench server accepts both the `wtransport-benchmark` and
  `netz-benchmark` user agents, so a netz client can connect to it.

## Workload

One 4-MiB WebTransport stream per round, 20 warmup rounds and 5 measured
rounds over one persistent QUIC v1 connection. The client times each round.
Runs were sequential on the same host; load averages were around 29 at the end
of the window, so these are single-window observations rather than an
interleaved A/B.

## Commands

```sh
# netz-net control
netz-webtransport-wtransport-server bench-server 0 \
  --mode=stream --warmup=20 --iterations=5 --streams=1 --bytes-per-stream=4194304
netz-webtransport-wtransport-client bench-client <port> \
  --mode=stream --warmup=20 --iterations=5 --streams=1 --bytes-per-stream=4194304

# wtransport-wtransport control
netz-webtransport-wtransport bench-server 0 \
  --mode=stream --warmup=20 --iterations=5 --streams=1 --bytes-per-stream=4194304
netz-webtransport-wtransport bench-client <port> \
  --mode=stream --warmup=20 --iterations=5 --streams=1 --bytes-per-stream=4194304
```

## Results

| Pair | Round-trip samples (ms) | Median (ms) | Median (MiB/s) |
| --- | --- | --- | --- |
| netz client → netz server | 80.34, 79.37, 80.97, 88.40, 89.42 | 80.97 | 49.40 |
| wtransport client → wtransport server | 63.62, 62.12, 62.34, 69.53, 78.73 | 63.62 | 62.88 |
| wtransport client → netz server (earlier window) | — | 65.29 | 61.26 |

The wtransport-client→netz-server row is from the random-CID gate run in
`docs/evidence/webtransport_wtransport_bench/2026-12-08/random-cid-stream.log`
and is included only as a reference point from the same host period.

## Interpretation

The netz server is competitive: a wtransport client measured 65.29 ms against
it, close to the 63.62-ms wtransport-wtransport median. The netz client against
the netz server measured 80.97 ms, about 27% above wtransport-wtransport and
24% above the wtransport client against the same netz server. This points at
the netz client's blocking send path rather than the server, consistent with
the earlier ACK-processing lead. The gap is not yet a confirmed regression
because the controls were sequential single-window runs under a heavily loaded
host.

## Interleaved confirmation

Eight alternating pairs of netz-net versus wtransport-wtransport (odd pairs
netz-first, even pairs wtransport-first) confirmed the gap:

| Pair | netz-net (ms) | wtransport-wtransport (ms) |
| --- | --- | --- |
| 1 | 87.13 | 60.57 |
| 2 | 88.97 | 60.28 |
| 3 | 83.27 | 60.52 |
| 4 | 78.58 | 92.57 |
| 5 | 79.15 | 62.49 |
| 6 | 76.63 | 60.57 |
| 7 | 76.61 | 60.14 |
| 8 | 78.08 | 78.45 |
| median | 78.86 | 60.57 |

The median per-pair ratio is 1.27. Netz won only 2/8 pairs, and both wins
coincide with wtransport outliers (92.57 and 78.45 ms); the other six
wtransport runs were 60.1-62.5 ms. The netz-net range was 76.6-89.0 ms.

## Parameter sweep

Two netz-net runs per variant, same workload:

| Variant | Median (ms) |
| --- | --- |
| base (16-KiB chunks, ack every 2, 1-MiB window) | 82.09 |
| chunk 64 KiB | 77.34 |
| stream window 4 MiB | 85.99 |
| ack every 1 | 103.55 |
| ack every 4 | 67.13 |
| ack every 8 | 63.04 |
| chunk 64 KiB + ack every 4 | 66.74 |

ACK cadence is the dominant lever: ack-4 cuts 18% and ack-8 cuts 23%,
approaching the 60.57-ms wtransport-wtransport median. Larger chunks help only
~6%, a larger stream window is neutral, and more frequent ACKs are worse.
`--netz-ack-every` configures both peers in this harness, so the upload
direction's improvement comes primarily from the receiver's ACK policy.

## Profile

A 2-second `sample` of each netz peer during the netz-net upload (host load
around 10-12) showed:

- server: `__ulock_wait` 1204, `__sendmsg` 817, `__recvmsg` 172, `kevent` 71,
  and no dominant user-space crypto or frame-processing hotspot;
- client: `__ulock_wait` 612, `__sendmsg` 524, `__recvmsg` 22.

The server spends roughly a third of the sampled time in `sendmsg`, consistent
with one ACK datagram per small ACK threshold. The gap is therefore in ACK
send/receive cadence rather than encryption throughput.

## ACK_FREQUENCY negotiation

The library's `practical_transport_parameters` already advertises
`min_ack_delay = 1_000`, but the benchmark overrides the transport parameters
and had left it unset, so no peer could request ACK_FREQUENCY. Setting
`min_ack_delay = 1_000` and `OneRttConfig.ack_frequency_request =
.{ .ack_eliciting_threshold = 7 }` (one ACK per eight ack-eliciting packets)
in the benchmark produced:

| Run | Median (ms) |
| --- | --- |
| 1 | 67.02 |
| 2 | 61.98 |
| 3 | 60.89 |
| median | 61.98 |

That is a 24% improvement over the 82.09-ms base and essentially matches the
60.57-ms wtransport-wtransport median, using a standards-compliant negotiated
request rather than a non-negotiated local threshold change. The library keeps
`ack_frequency_request = null` as its default so ordinary connections preserve
the peer's transport-parameter ACK policy; applications can opt in through
`OneRttConfig.ack_frequency_request`, and the benchmark now exercises it.

## Caveats

- The netz client's `record=result role_pair=` label is hardcoded to
  `netz-client+wtransport-server`; in the netz-net control the server is a
  netz peer. The server log labels the same connection
  `wtransport-client+netz-server`. The timings are still valid.
- The wtransport-wtransport server exited with `control stream finish timed out`
  after the client had completed all five measured rounds and received the
  expected checksums; this is the Rust peer's own control-channel teardown, not
  a netz failure.
- No CPU pinning is available on macOS; load averages were around 10-15 during
  the interleaved A/B and parameter sweep, and around 29 during the earlier
  single-window control.
- Checksums: every measured round reported checksum 534,773,760 and
  4,194,304 bytes per stream.

## Source hashes

- `tools/interop/webtransport_wtransport_bench.zig`
  `32966a8fca7d017db833db8d6e36794ea3303fbb5ff7ee586092f7597cfda1ff`
- `tools/interop/webtransport_wtransport_client.zig`
  `33ad7989ad1b8a77d8a597a618da2a9356d6b0e9853694ed84f8586a2aedf3da`
- `tools/interop/webtransport_wtransport_server.zig`
  `4da376707eb28ba33d4b6d1dffc86ee839f09b378029d05c7f3fbe36535adc54`

## Files

- [netz-net-client.log](netz-net-client.log)
- [netz-net-server.log](netz-net-server.log)
- [wtransport-wtransport-client.log](wtransport-wtransport-client.log)
- [wtransport-wtransport-server.log](wtransport-wtransport-server.log)
- [ab/](ab/) (eight-pair interleaved confirmation)
- [variants/](variants/) (chunk/ACK/window parameter sweep)
- [ackfreq/](ackfreq/) (ACK_FREQUENCY negotiation runs)
