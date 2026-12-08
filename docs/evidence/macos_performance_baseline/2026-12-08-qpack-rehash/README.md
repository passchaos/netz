# macOS performance baseline — QPACK rehash refresh, 2026-12-08

Base revision: `834a0954`, Zig 0.16.0, `aarch64/macos/cpu18/ReleaseFast`.
This refresh re-records the four maintained microbenchmarks after the QPACK
dynamic-table tombstone rehash. The checked-in `benchmarks/baselines/*.json`
Linux files remain untouched.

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

## Medians at `834a0954`

| Benchmark | Scenario | Median (ns) |
| --- | --- | --- |
| bench-http1-parse | borrowed | 13,225,667 |
| bench-http1-parse | owned | 16,883,708 |
| bench-http1-parse | owned-host | 16,019,167 |
| bench-http2-hpack | encode | 10,067,583 |
| bench-http2-hpack | decode | 22,587,250 |
| bench-http2-hpack | decode-into | 22,162,291 |
| bench-http2-hpack | decode-owned | 24,108,375 |
| bench-http2-hpack | stateful-roundtrip | 20,863,542 |
| bench-http2-hpack | stateless-roundtrip | 58,536,083 |
| bench-http2-hpack | encoder-churn | 8,264,000 |
| bench-http2-hpack | decoder-churn | 1,409,875 |
| bench-http2-hpack | header-validation | 6,666,084 |
| bench-http3-qpack | encode | 62,136,250 |
| bench-http3-qpack | large | 812,801,916 |
| bench-http3-qpack | churn | 9,568,750 |
| bench-http3-qpack | decode | 31,404,416 |
| bench-quic-padding-parse | padding-only | 31,051,458 |
| bench-quic-padding-parse | padding+ping | 28,885,083 |

## Comparison with the `53bd757d` recheck

The stored-baseline comparison is host-state-sensitive on this shared machine.
The QPACK churn improvement is corroborated by the fixed-binary interleaved
A/B in `docs/evidence/http3_qpack_churn_rehash/2026-12-08.json`; the other
shifts are informational.

| Scenario | `53bd757d` median | `834a0954` median | Ratio |
| --- | --- | --- | --- |
| HTTP/1 borrowed | 11,221,792 | 13,225,667 | 0.848x |
| HTTP/1 owned | 12,850,791 | 16,883,708 | 0.761x |
| HPACK encode | 10,942,292 | 10,067,583 | 1.087x |
| HPACK decode | 22,776,625 | 22,587,250 | 1.008x |
| HPACK decode-owned | 23,496,583 | 24,108,375 | 0.975x |
| HPACK stateless-roundtrip | 52,103,959 | 58,536,083 | 0.890x |
| QPACK encode | 50,189,625 | 62,136,250 | 0.808x |
| QPACK decode | 30,549,875 | 31,404,416 | 0.973x |
| QPACK churn | 51,542,959 | 9,568,750 | 5.387x |
| QUIC padding-only | 28,659,833 | 31,051,458 | 0.923x |

The QPACK churn path was the only code change between the two recordings. Its
fixed-binary A/B measured a 556.5 ns/insert baseline median versus 97.0
ns/insert for the candidate, with the candidate winning all eight pairs. The
encode and large shifts are outside the changed path and are treated as host
state; the earlier fixed-binary A/B also measured encode and decode parity.

## Usage

Use these JSON files as the baseline for future `bench-gate` runs on this host
and fingerprint. They are not comparable with the Linux baselines or with
recordings from a differently loaded host.
