# macOS performance baseline — 2026-12-08

Base revision: `d9a651e2`, Zig 0.16.0, `aarch64/macos/cpu18/ReleaseFast`.
These are the first macOS baselines for the sampler-backed microbenchmarks,
recorded after the six-protocol focused acceptance set. The checked-in
`benchmarks/baselines/*.json` files remain the `x86_64/linux` baselines and are
not overwritten. The harness fingerprint (`aarch64/macos/cpu18/ReleaseFast`)
intentionally does not compare against those Linux files.

Each command used 5 timed samples and 1 warmup; the JSON files retain every raw
sample and the environment fingerprint.

```sh
zig build bench-http1-parse -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 \
  --baseline=.zig-cache/macos-baseline/http1-parse.json --update-baseline
zig build bench-http2-hpack -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 \
  --baseline=.zig-cache/macos-baseline/http2-hpack.json --update-baseline
zig build bench-http3-qpack -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 \
  --baseline=.zig-cache/macos-baseline/http3-qpack.json --update-baseline
zig build bench-quic-padding-parse -Doptimize=ReleaseFast -- \
  --samples=5 --warmup=1 \
  --baseline=.zig-cache/macos-baseline/quic-padding-parse.json --update-baseline
```

## Median sample totals

| Benchmark | Scenario | Median (ns) |
| --- | --- | --- |
| bench-http1-parse | borrowed | 12,208,542 |
| bench-http1-parse | owned | 12,943,375 |
| bench-http1-parse | owned-host | 12,865,208 |
| bench-http2-hpack | encode | 10,218,000 |
| bench-http2-hpack | decode | 30,440,166 |
| bench-http2-hpack | decode-into | 27,987,792 |
| bench-http2-hpack | stateful-roundtrip | 22,311,958 |
| bench-http2-hpack | stateless-roundtrip | 60,673,584 |
| bench-http2-hpack | encoder-churn | 7,718,500 |
| bench-http2-hpack | decoder-churn | 1,318,875 |
| bench-http3-qpack | encode | 51,239,875 |
| bench-http3-qpack | large | 773,218,792 |
| bench-http3-qpack | churn | 50,787,042 |
| bench-http3-qpack | decode | 29,165,791 |
| bench-quic-padding-parse | padding-only | 25,999,041 |
| bench-quic-padding-parse | padding-then-ping | 25,922,458 |

The numbers are host- and build-mode-specific. They are a starting point for
interleaved A/B optimization, not a comparison claim against Hyper, quic-go or
any other implementation. The performance playbook still requires every
candidate to preserve bytes, ordering, lifecycle, error behavior and memory
ownership, and to beat every baseline run in interleaved A/B.

## Scope

The six-protocol functional acceptance for this revision is recorded in
[`docs/evidence/core_protocol_acceptance/2026-12-08/README.md`](../../core_protocol_acceptance/2026-12-08/README.md).
Remaining functional breadth items (stable-network public HTTP/3, active QUIC
IP migration, a second H2 draft peer, non-macOS native runs) are environment-
or scope-limited and remain open; this baseline does not close them.
