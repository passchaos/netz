# HTTP/2 h2c end-to-end shapes, zio recheck

Library revision: `5941efc6`. Host: aarch64 macOS, Zig 0.16.0, ReleaseFast.
Hyper 1.11.0 at `67ace6484db5d4a15367013847768f5f94f4b97d`, built with
`RUSTC_BOOTSTRAP=1 cargo bench --bench end_to_end ... --features full`.

## Topology fix

`examples/benchmarks/bench_http2_h2c.zig` previously ran the client and the
server task on one single-thread executor. It now uses
`Backend.initWithBackgroundExecutors(allocator, 1)`: the blocking client stays
on the calling thread and the server task runs on a dedicated worker,
matching the Hyper criterion bench's blocking client plus Tokio worker shape.
With the cooperative layout the same binary measured 73.9 us for consecutive
empty and 72.3 us per 10-request batch; the background layout measures 45.8
and 51.9 us, so the earlier shape understated netz.

## Results

netz medians over three runs (ranges in parentheses); Hyper criterion runs
from `hyper-shapes.log`:

| shape | netz | Hyper | netz speedup |
| --- | --- | --- | --- |
| consecutive x1 empty | 45,757 ns (43,641-49,203) | 52,962 ns | 1.16x |
| consecutive x1 req 10 b | 44,229 ns (43,823-45,151) | 81,672 ns | 1.85x |
| consecutive x1 req 100 KiB | 91,465 ns (90,377-92,415) | 187,456 ns | 2.05x |
| parallel x10 empty | 51,893 ns/batch (51,256-52,155) | 75,489 ns/batch | 1.46x |
| parallel x10 req 10 KiB x100 chunks | 6,813,487 ns (6,621,864-6,840,004) | 12,456,333 ns | 1.83x |
| parallel x10 res 1 MiB | 5,296,314 ns (5,224,341-5,430,466) | 8,077,965 ns | 1.53x |

A second Hyper run measured 51,435 / 83,980 / 188,152 / 76,577 /
12,554,783 / 8,164,558 ns, so the ratios are stable at 1.12-2.06x.

These are same-host macOS numbers. The historical 2026-08-17 ranges in
`docs/hyper_parity.md` were CPU-pinned Linux runs with the Threaded backend
and are not comparable with the zio numbers.
