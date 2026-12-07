# macOS performance baseline recheck — 2026-12-08

Base revision: `53bd757d`, Zig 0.16.0, `aarch64/macos/cpu18/ReleaseFast`.
This refresh re-records the four maintained microbenchmarks after the shared
HPACK Huffman decode optimization and the QUIC receive/ACK changes. The
checked-in `benchmarks/baselines/*.json` Linux files remain untouched.

Each command used 5 timed samples and 1 warmup:

```sh
zig build bench-http1-parse -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 --baseline=<dir>/http1-parse.json --update-baseline
zig build bench-http2-hpack -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 --baseline=<dir>/http2-hpack.json --update-baseline
zig build bench-http3-qpack -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 --baseline=<dir>/http3-qpack.json --update-baseline
zig build bench-quic-padding-parse -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 --baseline=<dir>/quic-padding-parse.json --update-baseline
```

## Medians at `53bd757d`

| Benchmark | Scenario | Median (ns) |
| --- | --- | --- |
| bench-http1-parse | borrowed | 11,221,792 |
| bench-http1-parse | owned | 12,850,791 |
| bench-http1-parse | owned-host | 19,715,458 |
| bench-http2-hpack | encode | 10,942,292 |
| bench-http2-hpack | decode | 22,776,625 |
| bench-http2-hpack | decode-into | 22,237,750 |
| bench-http2-hpack | decode-owned | 23,496,583 |
| bench-http2-hpack | stateful-roundtrip | 20,417,375 |
| bench-http2-hpack | stateless-roundtrip | 52,103,959 |
| bench-http3-qpack | encode | 50,189,625 |
| bench-http3-qpack | large | 740,471,625 |
| bench-http3-qpack | churn | 51,542,959 |
| bench-http3-qpack | decode | 30,549,875 |
| bench-quic-padding-parse | padding-only | 28,659,833 |
| bench-quic-padding-parse | padding+ping | 27,954,542 |

## Comparison with the `d9a651e2` baseline

The stored-baseline comparison is host-state-sensitive on this shared machine.
The HPACK decode improvements are corroborated by a fixed-binary interleaved
A/B; the other shifts are informational.

| Scenario | `d9a651e2` median | `53bd757d` median | Ratio |
| --- | --- | --- | --- |
| HTTP/1 borrowed | 12,208,542 | 11,221,792 | 1.088x |
| HTTP/1 owned | 12,943,375 | 12,850,791 | 1.007x |
| HPACK decode | 30,440,166 | 22,776,625 | 1.337x |
| HPACK decode-into | 27,987,792 | 22,237,750 | 1.259x |
| HPACK decode-owned | 30,506,750 | 23,496,583 | 1.298x |
| HPACK stateless-roundtrip | 60,673,584 | 52,103,959 | 1.164x |
| QPACK encode | 51,239,875 | 50,189,625 | 1.021x |
| QPACK decode | 29,165,791 | 30,549,875 | 0.955x |
| QUIC padding-only | 25,999,041 | 28,659,833 | 0.907x |

The padding stored-baseline difference was checked with an eight-pair
interleaved A/B between the `d9a651e2` benchmark binary and the `53bd757d`
binary: padding-only measured a 1.01 median ratio (current wins 5/8) and
padding+ping 1.03 (5/8). The apparent 0.907x stored-baseline shift is therefore
host state, not a code regression; the padding parse path was not modified.
The QPACK decode/encode shifts are within the same host-state noise band.

## Usage

Use these JSON files as the baseline for future `bench-gate` runs on this host
and fingerprint. They are not comparable with the Linux baselines or with
recordings from a differently loaded host.
