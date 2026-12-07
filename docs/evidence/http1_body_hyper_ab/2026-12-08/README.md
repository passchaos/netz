# HTTP/1 body vs Hyper — interleaved A/B

Base revision: `a5591c7a` (benchmark harness change), Zig 0.16.0, macOS
aarch64, ReleaseFast.

## Workload

Both binaries stream a 16-KiB fixed body in each direction over one persistent
loopback TCP connection, with 20 warmup iterations and 200 measured iterations.
Runs were interleaved netz/Hyper three times.

```sh
zig build bench-http1-body -Doptimize=ReleaseFast -- \
  --mode=fixed --body-bytes=16384 --warmup=20 --iterations=200
tools/hyper_http1_body/target/release/netz-hyper-http1-body \
  --mode=fixed --body-bytes=16384 --warmup=20 --iterations=200
```

## Aligned topology result

The netz benchmark originally ran its client and `io.async` server on one zio
backend, while the Hyper fixture gives the server a dedicated thread and
current-thread Tokio runtime. The benchmark now gives the netz server its own
backend and thread as well, matching the Hyper fixture's two-thread topology.

| Pair | netz ns/round-trip | netz MiB/s | Hyper ns/round-trip | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 137,956 | 226 | 139,865 | 223 |
| 2 | 142,448 | 219 | 137,817 | 226 |
| 3 | 141,315 | 221 | 129,624 | 241 |
| median | 141,315 | 221 | 137,817 | 226 |

Netz is within ~2.5% of Hyper at the median, and the ranges overlap
(netz 138.0-142.4 us, Hyper 129.6-139.9 us). This is not a confirmed library
regression and is not a target for a blind micro-optimization.

## Earlier unaligned observation

Before the topology alignment, netz measured a 168-us median versus Hyper
125 us. A longer 50,000-iteration netz-only run measured 152 us / 205 MiB/s,
and a 3-second `sample` showed the main thread dominated by
`RuntimeTransport.writeAll` and `clientReadSome` waiting in the zio kqueue path
(`__sendto`/`__recvfrom`) with no user-space CPU hotspot. The gap was therefore
a harness-topology artifact, not a library defect.

## Files

- [aligned-ab.log](aligned-ab.log)
- [interleaved-ab.log](interleaved-ab.log) (unaligned)
- [netz-50k.log](netz-50k.log)
- [sample.txt](sample.txt)

Benchmark source: `examples/benchmarks/bench_http1_body.zig`
SHA-256 `11fba8e0bf6e64ad5123838779e20d0675de454cfd5f5186c99c695b12cb9bb1`.
