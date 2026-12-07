# HTTP Reader streaming through CONNECT

Base revision: `58faf4cb`, Zig 0.16.0, macOS aarch64, 2026-12-07.

## Gap

The unified pool routed HTTPS origins through an HTTP proxy with CONNECT and
covered ordinary requests, but no regression exercised a Reader-backed request
body through that tunnel. The tunnel connection is deliberately an ordinary
origin connection (`isForwardProxy()` is false), so this test locks the
composition: CONNECT, origin TLS identity, origin-form target, chunked body
with a declared trailer, and same-tunnel reuse.

## Test

`src/http/client_proxy_tests.zig` adds:

`unified HTTP pool streams Reader bodies through CONNECT`

A loopback HTTP proxy accepts exactly one connection, authenticates the
CONNECT, and hands the stream to a TLS HTTP/1.1 origin. The origin receives two
POST requests on that one connection:

- `/stream?q=1` with body `streamed-one`
- `/stream?q=2` with body `streamed-two`

Each request must be chunked with the `x-request-complete: yes` trailer, must
not carry `Proxy-Authorization`, and must keep the route-specific `x-origin`
header. The pool uses a pinned P-256 origin identity and returns distinct
response bodies; a final `connectionCount() == 1` proves the second request
reused the CONNECT tunnel. A second CONNECT would block on the single-accept
fixture and fail the test.

## Result

| Gate | Result | Log |
| --- | --- | --- |
| `zig build test-http -j1 '-Dtest-filter=unified HTTP pool streams Reader bodies through CONNECT' -Dtest-progress=true --summary failures` | 109/109 passed; the new case is `http.client_proxy_tests.test.unified HTTP pool streams Reader bodies through CONNECT...OK` | [test.log](test.log) |

```sh
zig build test-http -j1 \
  '-Dtest-filter=unified HTTP pool streams Reader bodies through CONNECT' \
  -Dtest-progress=true --summary failures
```

HTTPS-to-proxy streaming now has in-repo coverage; independent proxy peers,
proxy challenge authentication, PAC/automatic selection and H3 over an HTTP
proxy remain outside this scoped result.
