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

## Caveats

- The netz client's `record=result role_pair=` label is hardcoded to
  `netz-client+wtransport-server`; in the netz-net control the server is a
  netz peer. The server log labels the same connection
  `wtransport-client+netz-server`. The timings are still valid.
- The wtransport-wtransport server exited with `control stream finish timed out`
  after the client had completed all five measured rounds and received the
  expected checksums; this is the Rust peer's own control-channel teardown, not
  a netz failure.
- No CPU pinning is available on macOS; load averages were around 29 during the
  final runs.
- Checksums: every measured round reported checksum 534,773,760 and
  4,194,304 bytes per stream.

## Source hashes

- `tools/interop/webtransport_wtransport_bench.zig`
  `0270f7d878179497112d3f443b94b3060e06e4b519f0cfc701a3ec7f97ca6299`
- `tools/interop/webtransport_wtransport_client.zig`
  `33ad7989ad1b8a77d8a597a618da2a9356d6b0e9853694ed84f8586a2aedf3da`
- `tools/interop/webtransport_wtransport_server.zig`
  `4da376707eb28ba33d4b6d1dffc86ee839f09b378029d05c7f3fbe36535adc54`

## Files

- [netz-net-client.log](netz-net-client.log)
- [netz-net-server.log](netz-net-server.log)
- [wtransport-wtransport-client.log](wtransport-wtransport-client.log)
- [wtransport-wtransport-server.log](wtransport-wtransport-server.log)
