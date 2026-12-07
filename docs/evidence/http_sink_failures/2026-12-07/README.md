# Response sink failures across HTTP/1.1, HTTP/2, and HTTP/3

Base revision: `b5bc7194`, Zig 0.16.0, macOS aarch64, 2026-12-07.

## Contract

A failing `ResponseSink.begin`, `data`, or `end` callback must not leave a
half-consumed message masquerading as a reusable connection:

- HTTP/2 and HTTP/3 reset only the affected stream; the connection remains
  reusable for later requests.
- HTTP/1.1 retires the connection because the unread body cannot be
  resynchronized; a pool discards that lease and the next request opens a
  replacement connection.

## Tests

| Protocol | Test file | Cases |
| --- | --- | --- |
| HTTP/1.1 | `src/http/client_tests/h1_sink_failure.zig` | data-callback failure; pool discards the unusable lease; the replacement POST is served on a second accepted connection |
| HTTP/2 | `src/http/client_tests/h2_sink_failure.zig` | begin, data and end failures independently; each handle deinit leaves `isReusable()` true; a final GET completes on the same connection |
| HTTP/3 | `src/http/client_tests/h3_sink_failure.zig` | begin, data and end failures independently; each handle deinit leaves `isReusable()` true; a final GET completes on the same QUIC connection |

The HTTP/1.1 and HTTP/2 cases run on both Threaded and zio backends. The
HTTP/3 cases already run on both backends in the core acceptance evidence.

## Result

| Gate | Result | Log |
| --- | --- | --- |
| `zig build test-http -j1 '-Dtest-filter=H1 connection after a sink failure' -Dtest-progress=true --summary failures` | 109/109 passed; the new case is `...discards an H1 connection after a sink failure...OK` | [h1.log](h1.log) |
| `zig build test-http -j1 '-Dtest-filter=H2 sink failures' -Dtest-progress=true --summary failures` | 107/107 passed; both new cases are `...H2 sink failures...OK` | [h2.log](h2.log) |

```sh
zig build test-http -j1 \
  '-Dtest-filter=H1 connection after a sink failure' \
  -Dtest-progress=true --summary failures
zig build test-http -j1 \
  '-Dtest-filter=H2 sink failures' \
  -Dtest-progress=true --summary failures
```

Source hashes are recorded in the accompanying JSON. This closes the
in-repo sink-failure contract for all three HTTP versions; external peers and
browser sinks remain covered by their separate gates.
