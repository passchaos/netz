# HTTP/2 body vs Hyper — interleaved A/B

Base revision: `c7f9ab85` (HPACK Huffman decode optimization), Zig 0.16.0,
macOS aarch64, ReleaseFast. Hyper is the local `~/Work/hyper` checkout at
`67ace6484db5d4a15367013847768f5f94f4b97d` (v1.11.0).

## Workload

Both binaries run a client and a server in one process with a dedicated
server thread/runtime, send one POST `/body` with a fixed body, receive a body
of the same size, and repeat over one persistent h2c connection. Each run uses
20 warmup exchanges followed by 200 measured exchanges for the 16-KiB
workload, or 5 warmup and 20 measured exchanges for the 1-MiB workload. Both
sides set `TCP_NODELAY`, use 65,535-byte stream and connection receive windows,
verify every received body byte, and require the exact server-side request
count.

```sh
zig build bench-http2-body -Doptimize=ReleaseFast -- \
  --mode=fixed --body-bytes=16384 --warmup=20 --iterations=200
tools/hyper_http2_flow/target/release/netz-hyper-http2-body \
  --mode=fixed --body-bytes=16384 --warmup=20 --iterations=200
```

The Hyper fixture is built from the checked-in `tools/hyper_http2_flow`
crate with `cargo build --release --offline --locked`.

## 16-KiB result

Eight interleaved pairs, odd pairs netz-first and even pairs Hyper-first. One
untimed invocation of each binary warmed the process/page caches before the
measured batch. Host load averages were 14.93/10.40/10.48 during the batch;
only the interleaved ratio and per-pair wins are claimed.

| Pair | netz ns/round-trip | netz MiB/s | Hyper ns/round-trip | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 79,743 | 391 | 141,801 | 220 |
| 2 | 79,664 | 392 | 141,686 | 220 |
| 3 | 78,323 | 398 | 151,964 | 205 |
| 4 | 87,847 | 355 | 161,171 | 193 |
| 5 | 82,930 | 376 | 146,592 | 213 |
| 6 | 78,717 | 396 | 140,431 | 222 |
| 7 | 78,708 | 397 | 140,393 | 222 |
| 8 | 79,284 | 394 | 140,689 | 222 |
| median | 79,474 | 393 | 141,743.5 | 220 |

Netz won all 8 pairs at a median per-pair ratio of 0.561 (about 1.78x
faster). The ranges do not overlap: netz 78,323-87,847 ns versus Hyper
140,393-161,171 ns. The per-pair ratios were 0.5624, 0.5623, 0.5154, 0.5450,
0.5657, 0.5606, 0.5606 and 0.5636.

## 1-MiB result

Eight interleaved pairs with the same ABBA order and process warmup; host load
averages were 14.93/10.40/10.48 at batch start and 13.98/10.27/10.44 at the
end. Each run transfers 20 x 1 MiB in each direction.

| Pair | netz ns/round-trip | netz MiB/s | Hyper ns/round-trip | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 2,758,920 | 724 | 4,101,289 | 487 |
| 2 | 2,955,795 | 676 | 4,118,037 | 485 |
| 3 | 5,178,510 | 386 | 9,035,656 | 221 |
| 4 | 2,783,283 | 718 | 4,220,052 | 473 |
| 5 | 2,823,516 | 708 | 4,208,258 | 475 |
| 6 | 2,827,750 | 707 | 4,438,720 | 450 |
| 7 | 2,736,393 | 730 | 4,088,889 | 489 |
| 8 | 2,806,722 | 712 | 4,132,727 | 483 |
| median | 2,815,119 | 710 | 4,170,492.5 | 479 |

Netz won all 8 pairs at a median per-pair ratio of 0.670 (about 1.49x
faster). Pair 3 hit a host-wide hiccup that slowed both implementations
(netz 5,178,510 ns, Hyper 9,035,656 ns), so the ranges overlap; only the
median ratio and per-pair wins are claimed.

## Cold-start batch

A separate 16-KiB eight-pair batch without the process warmup measured netz
at an 81,495-ns median versus Hyper 146,899 ns (median ratio 0.560, 7/8 wins)
and is retained for transparency.

## Scope notes

- Both harnesses are same-application-shape: the HTTP/2 framing and SETTINGS
  exchange are implementation-owned. Netz advertises a larger
  `SETTINGS_MAX_FRAME_SIZE` than Hyper's 16-KiB default, but the 16-KiB body
  fits one DATA frame on both sides, and the 1-MiB body is bounded by
  application-sized writes on both sides.
- The two implementations report different checksum representations; each
  side independently verifies every received byte and the exact request
  count.
- The results are host- and topology-specific. They do not by themselves
  establish a cross-platform HTTP/2 throughput claim.

## Files

- [ab.log](ab.log) (accepted 16-KiB warmed batch)
- [ab-1m.log](ab-1m.log) (accepted 1-MiB warmed batch)
- [ab-cold-start.log](ab-cold-start.log)
- Benchmark source: `examples/benchmarks/bench_http2_body.zig`
  SHA-256 `df090cc0009ed41310023198b149c842cbfd447697ae81ebaeca63acce04e958`
- Hyper fixture: `tools/hyper_http2_flow/src/bin/body.rs`
  SHA-256 `72d962181afe5d9bdfe754ca39697795d5b7f8365b1e8a741e42f3f71a08f2b9`
- netz binary SHA-256
  `55cb3faeaafb155d0f0ea29041a147498a563c22d501f8e18b9e3c3fa404145e`
- Hyper binary SHA-256
  `4384b9db6ff82209f05e9cdd7416666e485ce1e8a1d199b47310682ff681ccbc`
