# HTTP forward-proxy streaming

Base revision: `1c52c9ee`, Zig 0.16.0, macOS aarch64, 2026-12-07.
`sources.json` records the final production/test hashes and the local dependency
revisions used by these gates. These are scoped workspace results; they do not
establish complete pinned CI or six-protocol acceptance.

## Reproduced gap and implementation

The unified HTTP connection rejected both manual streaming requests and Reader
bodies whenever `forward_proxy` was set. The first real-loopback Reader
regression failed before request delivery: the selected HTTP root passed
107/108 tests with the new Reader case failing at `Pool.requestUriWithDeadline`.
The existing branches returned `StreamingBodyUnsupported`.

The native HTTP/1 client now exposes `startForwardProxyUri` and its timeout and
deadline variants. They reuse `PreparedForwardProxyRequest` for URI, Host,
fragment stripping and combined header preparation, then serialize through the
ordinary streaming writer. Temporary URI/header descriptors are released after
head setup; trailer declarations belong to connection scratch. The unified
Client/Connection and Pool Reader/manual paths share this writer setup.

## Validation

| Gate | Result | Log |
| --- | --- | --- |
| Initial combined Debug proxy gate | Native H1 22/22; unified HTTP 114/117 | [initial-debug.log](initial-debug.log) |
| Final Debug proxy plus ordinary Reader/duplex regression | Native H1 22/22; unified HTTP 119/119 | [final-debug.log](final-debug.log) |
| Final ReleaseSafe proxy gate | 117/117 | [release-safe.log](release-safe.log) |

The initial Debug failures were three end-of-test `connectionCount == 1`
assertions. The fixture had already closed its sole accepted connection before
those observations. The corrected fixture waits on an explicit event until the
live-count assertion completes. It still requires all requests to arrive on one
accepted connection, and releases the event before joining. The original
failures remain archived.

Coverage includes Threaded and zio backends; a 48-KiB fixed-length Reader;
unknown-length chunked upload and trailers; an exact-zero Reader; fallback-body
precedence; successful Expect/100-continue; split manual writes and accepted
progress; response sinks and same-connection reuse. A separate early-417 peer
advertises keep-alive but accepts no request body: the Reader stays untouched,
the incomplete connection is not cached, and a later request uses a replacement
connection. Native tests cover rejected schemes/userinfo, expired and zero
budgets, allocation failure before output, owned trailer declarations and later
writer reuse. Ordinary direct H1/H2 Reader and H1 duplex cases remain in the
final Debug selection.

```sh
zig build test-http test-http1 -j1 \
  '-Dtest-filter=forward proxy' \
  '-Dtest-filter=unified HTTP client streams reader request bodies' \
  '-Dtest-filter=HTTP/1 duplex handle' \
  -Dtest-progress=true --summary failures
zig build test-http -j1 -Doptimize=ReleaseSafe \
  '-Dtest-filter=forward proxy' --summary all
```

HTTPS-to-proxy, proxy challenge authentication, PAC/automatic selection and H3
over an HTTP proxy remain outside this implementation. Further independent
proxy-peer validation and the broader protocol acceptance work remain open.
