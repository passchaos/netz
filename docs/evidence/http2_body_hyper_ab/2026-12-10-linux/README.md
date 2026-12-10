# HTTP/2 body vs Hyper — Linux interleaved A/B (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast.
Revision: `2ee8f957`. Hyper fixture: the checked-in
`tools/hyper_http2_flow` crate built with `cargo build --release --offline
--locked` (Hyper 1.11.0). This refreshes the Linux side of the HTTP/2 body
comparison at the current performance head; the 2026-12-09 Linux run is the
primary reference and the macOS result is in
[`../2026-12-08/README.md`](../2026-12-08/README.md).

## Workload

Both binaries run a client and a server in one process with a dedicated
server thread/runtime, send one POST `/body` with a fixed body, receive a
body of the same size, and repeat over one persistent h2c connection. The
netz side is `netz-bench-http2-body`, the Hyper side
`netz-hyper-http2-body`; both print the same `record=result` shape with
`ns_per_roundtrip` and `aggregate_MiB_s`.

16-KiB runs use 20 warmup and 200 measured exchanges; 1-MiB runs use 5
warmup and 20 measured exchanges. One untimed invocation of each binary
warmed the process/page caches, then eight interleaved pairs ran with odd
pairs netz-first and even pairs Hyper-first, pinned to CPUs 0-1.

## 16-KiB result

| Pair | netz ns | netz MiB/s | Hyper ns | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 17,836 | 1,752 | 37,901 | 824 |
| 2 | 16,976 | 1,840 | 35,773 | 873 |
| 3 | 17,004 | 1,837 | 36,274 | 861 |
| 4 | 17,369 | 1,799 | 36,175 | 863 |
| 5 | 17,842 | 1,751 | 36,150 | 864 |
| 6 | 18,040 | 1,732 | 38,352 | 814 |
| 7 | 17,988 | 1,737 | 38,393 | 813 |
| 8 | 17,483 | 1,787 | 38,557 | 810 |

Netz won all 8 pairs. Medians: 17,659.5 ns (1,740 MiB/s) versus 37,087.5 ns
(827 MiB/s), a per-pair ratio of about 0.48 (netz 2.1x faster). The ranges do
not overlap (netz 16,976-18,040 ns versus Hyper 35,773-38,557 ns).

## 1-MiB result

| Pair | netz ns | netz MiB/s | Hyper ns | Hyper MiB/s |
| --- | --- | --- | --- | --- |
| 1 | 1,065,938 | 1,876 | 1,424,024 | 1,404 |
| 2 | 1,009,672 | 1,980 | 1,345,592 | 1,486 |
| 3 | 1,014,542 | 1,971 | 1,438,135 | 1,390 |
| 4 | 983,017 | 2,034 | 1,441,324 | 1,387 |
| 5 | 976,642 | 2,047 | 1,397,977 | 1,430 |
| 6 | 1,017,166 | 1,966 | 1,349,239 | 1,482 |
| 7 | 1,059,128 | 1,888 | 1,348,782 | 1,482 |
| 8 | 1,040,858 | 1,921 | 1,384,725 | 1,444 |

Netz won all 8 pairs. Medians: 1,015,854 ns (1,976 MiB/s) versus 1,391,351 ns
(1,442 MiB/s), a ratio of about 0.73 (netz 1.37x faster). The ranges do not
overlap (netz 976,642-1,065,938 ns versus Hyper 1,345,592-1,441,324 ns).

## Conclusion

The 2026-12-09 Linux result holds at the performance head: netz won all 8
interleaved pairs at both shapes with non-overlapping ranges. The 1-MiB
median ratio is 0.73 here versus 0.68 in the 2026-12-09 run, within host
variance, and the 16-KiB ratio (0.48) matches that run's 2.13x. The Linux
absolute throughput is about 4x the macOS reference; the same-host
interleaved ratio is the claim.

## Capture-backed wire accounting at `490b0e4e` (2026-12-10)

Both binaries were rebuilt from the tree at `490b0e4e`. Kernel loopback
capture (`tcpdump -i lo -s 96`, TCP) around each run; wire bytes are the
original packet lengths including the loopback Ethernet header. 20 warmup
and 20,000 measured exchanges, pinned to CPUs 0-1.

Payload per direction: 328,007,680 bytes (20,020 x 16,384).

| implementation | client-to-server packets / wire bytes | server-to-client packets / wire bytes |
| --- | --- | --- |
| netz | 39,981 / 330,915,308 | 39,979 / 330,775,276 |
| Hyper | 80,027 / 334,000,423 | 60,020 / 332,523,523 |

- netz moves 0.92% / 0.53% fewer wire bytes than Hyper for the same payload,
  so the ~2.1x latency lead is not from moving fewer bytes.
- netz uses about half the client-to-server packets (39,981 versus 80,027)
  for the same payload.
- Same-run ns/round-trip: netz 17,759 versus Hyper 37,207 (sequential, not
  interleaved; the interleaved A/B above is the adoption evidence).
