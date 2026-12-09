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

## Finding

Every HTTP/2 and HTTP/3 crash is in `runtime.concurrent_tests` and aborts
inside `std.Thread.spawn` at `std/Thread.zig:779`, where `pthread_create`
returns `EINVAL` and Zig maps that to `unreachable`. The same tests pass on
macOS aarch64. Minimal reproductions on the same host spawn 512 nested
threads successfully, with and without `std.Io.Threaded`; `ulimit -s
unlimited` does not change the crash; the failing worker pool requests a
1 MiB worker stack. The trigger is therefore specific to the concurrent test
harness/runtime interaction on this host, not a protocol wire-behavior
difference, and remains under investigation.

The four passing roots and the QUIC root establish native Linux coverage for
HTTP/1.1, WebSocket, WebTransport and QUIC. HTTP/2 and HTTP/3 remain open on
this host until the worker-spawn crash is resolved.
