# macOS performance baseline — HPACK hash refresh, 2026-12-08

Base revision: `c0cb61f5`, Zig 0.16.0, `aarch64/macos/cpu18/ReleaseFast`.
This refresh re-records the four maintained microbenchmarks after the HPACK
eviction-probe reuse and cached-hash changes. The checked-in
`benchmarks/baselines/*.json` Linux files remain untouched.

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

## Medians at `c0cb61f5`

| Benchmark | Scenario | Median (ns) |
| --- | --- | --- |
| bench-http1-parse | borrowed | 14,487,291 |
| bench-http1-parse | owned | 16,167,625 |
| bench-http1-parse | owned-host | 16,292,375 |
| bench-http2-hpack | encode | 12,481,750 |
| bench-http2-hpack | decode | 27,446,750 |
| bench-http2-hpack | decode-into | 23,571,250 |
| bench-http2-hpack | decode-owned | 24,564,583 |
| bench-http2-hpack | stateful-roundtrip | 21,132,375 |
| bench-http2-hpack | stateless-roundtrip | 54,250,958 |
| bench-http2-hpack | encoder-churn | 4,618,042 |
| bench-http2-hpack | decoder-churn | 1,324,541 |
| bench-http2-hpack | header-validation | 6,444,375 |
| bench-http3-qpack | encode | 63,152,250 |
| bench-http3-qpack | large | 961,358,375 |
| bench-http3-qpack | churn | 10,530,334 |
| bench-http3-qpack | decode | 36,574,792 |
| bench-quic-padding-parse | padding-only | 37,912,584 |
| bench-quic-padding-parse | padding+ping | 36,328,834 |

## Comparison with the `b4a29fd4` refresh

The stored-baseline comparison is host-state-sensitive on this shared machine.
Only the HPACK encoder-churn path changed between the two recordings; its
improvement is corroborated by the fixed-binary interleaved A/Bs. The other
shifts are informational.

| Scenario | `b4a29fd4` median | `c0cb61f5` median | Ratio |
| --- | --- | --- | --- |
| HPACK encoder-churn | 8,264,000 | 4,618,042 | 1.790x |
| HPACK decoder-churn | 1,409,875 | 1,324,541 | 1.064x |
| HPACK decode | 22,587,250 | 27,446,750 | 0.823x |
| QPACK churn | 9,568,750 | 10,530,334 | 0.909x |
| QUIC padding-only | 31,051,458 | 37,912,584 | 0.819x |

The HPACK encoder-churn fixed-binary A/B measured 184.0 to 158.0 ns/insert
for the eviction-probe reuse and 151.5 to 108.0 ns/insert for the cached
hashes; combined, encoder churn fell from 184.0 to 108.0 ns/insert (1.70x),
with every candidate run beating every baseline run in both A/Bs. The
maintained 50,000-insert benchmark includes table setup and compaction and
measured 92.4 ns/insert here. See
`docs/evidence/http2_hpack_eviction_probe_reuse/2026-12-08.json` and
`docs/evidence/http2_hpack_cached_hashes/2026-12-08.json`.

## Usage

Use these JSON files as the baseline for future `bench-gate` runs on this host
and fingerprint. They are not comparable with the Linux baselines or with
recordings from a differently loaded host.
