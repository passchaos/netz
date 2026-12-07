# HTTP/1 body vs Hyper — preliminary interleaved observation

Base revision: `8910fa45`, Zig 0.16.0, macOS aarch64, ReleaseFast. This is a
preliminary reference observation, not an optimization result.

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

## Results

| Pair | netz ns/round-trip | netz MiB/s | Hyper ns/round-trip | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 163,055 | 191 | 127,689 | 244 |
| 2 | 200,439 | 155 | 109,405 | 285 |
| 3 | 168,474 | 185 | 125,295 | 249 |
| median | 168,474 | 185 | 125,295 | 249 |

A longer netz-only run (50,000 iterations) measured 152,097 ns/round-trip and
205 MiB/s, so the short-run numbers are warmup/iteration-count sensitive. The
two harnesses also use different checksum definitions, so only timing and
aggregate body rate are compared.

## Why this is not yet an optimization target

The runtimes and harnesses are not topology-aligned. Netz's benchmark runs the
client and `io.async` server on one zio backend; the Hyper fixture runs its
client and server on a multi-thread Tokio runtime. The performance playbook
requires equal runtime topology before treating a gap as a library regression.

A 3-second `sample` of the 50,000-iteration netz run shows the main thread
dominated by `RuntimeTransport.writeAll` and `clientReadSome` waiting in the
zio kqueue path (`__sendto`/`__recvfrom`); no user-space CPU hotspot was
identified. The next step is to align runtime topology and count syscalls/wakes
per round trip, then optimize only if the aligned comparison still shows a
consistent gap.

## Files

- [interleaved-ab.log](interleaved-ab.log)
- [netz-50k.log](netz-50k.log)
- [sample.txt](sample.txt)
