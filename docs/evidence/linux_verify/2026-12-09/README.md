# Linux x86_64 native verification (2026-12-09)

## Method

Source: `main` at `5786dbfa`, cloned from the public repository; pinned sibling
path dependencies (`harnessz`, `kron`, `vail`, `vort`, `webpkiz`, `pbz`,
`regexz`). Host: remote Ubuntu, kernel 6.8.0-151-generic, x86_64, 32 vCPU,
62 GiB RAM, glibc 2.39, Zig 0.16.0. Commands were run in a `$HOME`-relative
workspace; no host address, login name, or credential is recorded here.

```
zig build test-http1 --summary all
zig build test-http2 --summary all
zig build test-http3 --summary all
zig build test-websocket --summary all
zig build test-webtransport --summary all
zig build test-quic --summary all
```

## Results

| root | result |
| --- | --- |
| HTTP/1.1 | 511/511 passed |
| HTTP/2 | 1016/1023 passed, 7 crashed |
| HTTP/3 | 1005/1016 passed, 11 crashed |
| WebSocket | 575/575 passed |
| WebTransport | 806/806 passed |
| QUIC | 1187/1189 passed, 2 skipped |

## Finding and fix

Every HTTP/2 and HTTP/3 crash was in `runtime.concurrent_tests` and aborted
inside `std.Thread.spawn` at `std/Thread.zig:779`, where `pthread_create`
returned `EINVAL` and Zig maps that to `unreachable`. The test binary's
static TLS segment is 1.33 MiB (`readelf -lW`: TLS memsz `0x155760`), larger
than the 1 MiB worker stack requested by the concurrent engine. Minimal
reproductions without that large static TLS spawn 512 nested threads with
1 MiB stacks successfully, and replacing the explicit stack with the
platform default (16 MiB) makes the failing test pass. The HTTP/2 and HTTP/3
engines now default to `std.Thread.SpawnConfig.default_stack_size`.

After the fix on the same host:

| root | result |
| --- | --- |
| HTTP/2 | 1023/1023 passed, exit 0 |
| HTTP/3 | 1016/1016 passed, exit 0 |

All six roots now pass natively on Linux; the earlier 7/11 crashes were the
static-TLS/stack-size interaction, not a protocol wire-behavior difference.

## Preliminary HTTP/3 upload

```
zig build bench-http3-quic-go -Doptimize=ReleaseFast -j1 -- \
  --netz-only --mode=upload --warmup=2 --iterations=10 \
  --streams=4 --body-bytes=4194304
```

Shape: fresh connection per sample, 4 streams x 4 MiB, standard 1280-byte
steady state, benchmark GSO/GRO disabled. Ten samples measured 195.6-209.1
MiB/s, median 205.8 MiB/s. The same netz-net shape measures 66.66 MiB/s on
macOS aarch64 (standard matrix). This is a cross-platform observation, not a
same-host A/B; it confirms the macOS single-connection sender plateau is the
platform I/O path rather than protocol logic. The host has Go 1.22.2, so a
Linux quic-go 2x2 needs a Go 1.24 toolchain and is the next comparison.
