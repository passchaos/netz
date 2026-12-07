# HTTP Reader streaming through CONNECT

Base revision: `58faf4cb`, Zig 0.16.0, macOS aarch64, 2026-12-07.

## Gap

The unified pool routed HTTPS origins through an HTTP proxy with CONNECT and
covered ordinary requests, but no regression exercised a Reader-backed request
body through that tunnel. The tunnel connection is deliberately an ordinary
origin connection (`isForwardProxy()` is false), so these tests lock the
composition for both negotiated protocols: CONNECT, origin TLS identity,
origin-form target, streamed body with a declared trailer, and same-tunnel
reuse.

## Tests

`src/http/client_proxy_tests.zig` adds:

- `unified HTTP pool streams Reader bodies through CONNECT` (HTTP/1.1)
- `unified HTTP pool streams Reader bodies through CONNECT with h2` (HTTP/2)

Each test uses a loopback HTTP proxy that accepts exactly one connection,
authenticates the CONNECT, and hands the stream to a TLS origin. The origin
receives two POST requests on that one connection:

- `/stream?q=1` with the protocol-specific first body
- `/stream?q=2` with the protocol-specific second body

Each request must carry the `x-request-complete: yes` trailer, must not carry
`Proxy-Authorization`, and must keep the route-specific `x-origin` header. The
HTTP/1.1 case uses chunked framing; the HTTP/2 case sends DATA then trailing
HEADERS. The pool uses a pinned P-256 origin identity and returns distinct
response bodies; a final `connectionCount() == 1` proves the second request
reused the CONNECT tunnel. A second CONNECT would block on the single-accept
fixture and fail the test.

## Result

| Gate | Result | Log |
| --- | --- | --- |
| `zig build test-http -j1 '-Dtest-filter=unified HTTP pool streams Reader bodies through CONNECT' -Dtest-progress=true --summary failures` | 109/109 passed; the new HTTP/1.1 case is `...streams Reader bodies through CONNECT...OK` | [test.log](test.log) |
| `zig build test-http -j1 '-Dtest-filter=unified HTTP pool streams Reader bodies through CONNECT with h2' -Dtest-progress=true --summary failures` | 109/109 passed; the new HTTP/2 case is `...streams Reader bodies through CONNECT with h2...OK` | [test-h2.log](test-h2.log) |

```sh
zig build test-http -j1 \
  '-Dtest-filter=unified HTTP pool streams Reader bodies through CONNECT' \
  -Dtest-progress=true --summary failures
zig build test-http -j1 \
  '-Dtest-filter=unified HTTP pool streams Reader bodies through CONNECT with h2' \
  -Dtest-progress=true --summary failures
```

HTTPS-to-proxy streaming now has in-repo coverage for both HTTP/1.1 and
HTTP/2; independent proxy peers, proxy challenge authentication,
PAC/automatic selection and H3 over an HTTP proxy remain outside this scoped
result.
