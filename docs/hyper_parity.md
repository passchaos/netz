# netz vs `/nav_env/Work/hyper` HTTP/1, HTTP/2 and HTTP/3 audit

This audit tracks direct same-host evidence for the HTTP/1 and HTTP/2 portion
of the netz improvement goal. Hyper's benchmark definitions are used where
possible instead of comparing unrelated codec microbenchmarks.

## HTTP/1 16-request pipeline

The current netz HTTP/1 parser, pipeline, and streaming-body benchmarks obtain
`std.Io` from zio and identify `zio-std-io` in their output. The two networked
benchmarks use `std.Io.async` for the local server; allocator telemetry does not
include the independently allocated zio runtime. The checked-in
`bench-http1-hyper` gate builds the Cargo.lock-pinned Hyper fixtures once, runs
fixed ReleaseFast binaries in an odd CPU-pinned ABBA-order sample set, and
rejects incomplete workload, timing arithmetic, runtime identity, revision, or
binary/lock hash evidence.

On 2026-09-15, five CPU-0 samples on an NVIDIA Jetson AGX Thor (`aarch64`,
Linux 6.8.12-1021-tegra) measured the zio-backed 16-request netz pipeline at
749-799 ns/request (761 ns median) and the Hyper server with its upstream
sync client at 842-854 ns/request (851 ns median), a 1.118x median advantage.
The same gate measured 1-MiB bidirectional bodies as follows:

```text
fixed:   netz 722.152-747.392 us (740.191 median)
         Hyper 768.572-783.444 us (779.315 median), netz 1.053x
chunked: netz 724.570-754.458 us (748.436 median)
         Hyper 951.686-967.723 us (953.148 median), netz 1.274x
```

These are named same-application-shape loopback workloads rather than a claim
that netz is universally faster. The older x86 measurements below used the
former `std.Io.Threaded` harness and remain historical evidence.

Hyper's `benches/pipeline.rs::hello_world_16` sends sixteen identical
bodyless requests on one TCP connection and enables `pipeline_flush(true)` for
sixteen `"Hello, World!"` responses. Hyper automatically adds a 29-byte Date
value. Netz now generates the same current IMF-fixdate through its ordinary
server path, so the benchmark no longer injects a fixed field and still sends
the same 89 response bytes per request. Netz performs 200 untimed warmup batches before
its 2,000 measured batches, matching the calibration intent of Rust's Bencher.

Equivalent netz command:

```sh
taskset -c 0 zig build bench-http1-pipeline -Doptimize=ReleaseFast
```

To remove this host's P-core/E-core scheduler variance, both compiled binaries
were pinned to CPU 0. The reference checkout was Hyper revision
`084473f728f9d07b3be5845475aa2f62ed9ff579`, built with
`rustc 1.98.0-nightly (e7815e522 2026-06-04)` and run with:

```sh
cd ~/Work/hyper
cargo bench --bench pipeline hello_world_16 --features full
HYPER_BENCH=$(
  find target/release/deps -maxdepth 1 -type f \
    -name 'pipeline-*' -executable -print -quit
)
taskset -c 0 "$HYPER_BENCH" --bench hello_world_16
```

2026-08-17 ranges, each from five pinned process runs:

```text
hyper hello_world_16:
  13.38-13.85 us / 16-request batch
  0.836-0.866 us/request

netz bench-http1-pipeline:
  11.38-12.03 us / 16-request batch
  0.711-0.752 us/request
  1.330-1.406 million requests/s
```

In this historical Threaded capture, netz was about 1.11-1.22x faster.

A 2026-09-04 three-run CPU-0 recapture after switching the benchmark to the
runtime-generated Date measured netz at 0.733-0.750 us/request
(11.73-12.00 us/batch) and Hyper at 13.50-13.54 us/batch
(0.844-0.846 us/request). Netz remained about 1.13-1.15x faster.

### macOS zio recheck, 2026-12-08

The current zio backend was compared against Hyper 1.11.0 on aarch64 macOS
with `zig build bench-http1-hyper -Doptimize=ReleaseFast`. The gate runs a
16-deep pipeline and 1-MiB fixed/chunked bodies with seven interleaved ABBA
samples; raw records, the cross-pair attribution, and the profile are in
[the HTTP/1 A/B evidence](evidence/http1_hyper_ab/2026-12-08/evidence.json).

```text
workload                 netz            Hyper           netz speedup
16-deep pipeline         3342 ns/req     3346 ns/req     1.001
1-MiB fixed body         1080169 ns      1154117 ns      1.068
1-MiB chunked body       1208508 ns      1521608 ns      1.259
```

The pipeline comparison runs the same application shape on both sides: a
blocking client on the calling thread and the server on a dedicated thread
(`Backend.initWithBackgroundExecutors`). With both endpoints embedded in one
single-thread executor the pipeline was 0.717-0.751; a six-way cross-pair
attribution showed that embedding, not zio I/O, was the entire gap. A netz
client against a Hyper server and a Hyper client against a netz server both
run at Hyper-to-Hyper speed (3217 and 3011 ns/request versus 3214/3248),
while the same-process netz pair costs 4406. The benchmark client also sets
`TCP_NODELAY` after connect, matching Hyper. A profile of the cooperative
shape attributes its time to `sendto`/`recvfrom` and `kevent` waits rather
than HTTP/1 parsing. The body transfers remain ahead of Hyper. This is a
same-application-shape comparison, not an equal-runtime claim.

## Implementation evidence

The result is backed by reusable runtime changes rather than a pre-rendered
benchmark response:

- HTTP/1, HTTP/2 and HTTP/3 server limits enable an automatic `Date` response
  field by default and allow it to be disabled. All three protocols share one allocation-free
  thread-local IMF-fixdate cache that refreshes only when the real-clock second
  changes. Explicit caller fields win case-insensitively; interim 1xx responses
  omit the generated field (HTTP/1 101 remains a final upgrade response); pure
  HTTP/1 and HTTP/3 codec helpers remain deterministic and wall-clock-free;
- ordinary, streaming and batched HTTP/1 responses, plus ordinary, streaming,
  bodyless/body batches, pushed responses and traditional/extended CONNECT in
  HTTP/2, all use the same production defaulting path. Batch preflight includes
  the generated field in header-size validation before reading the clock or
  mutating HPACK state, and one cached value is synchronously consumed for the
  whole batch;
- HTTP/3 development, preconfigured-protection, and authenticated-handshake
  runtimes add the same default to aggregate and streaming final responses,
  including both the parent and pushed response in server push and successful
  Extended CONNECT. Informational heads remain untouched, explicit `date` wins
  case-insensitively, and generated values are QPACK never-indexed so a
  once-per-second field cannot churn the dynamic table. Common header lists use
  stack storage with exact allocation fallback. HTTP/3's paced push aggregate
  commits only the parent/push heads up front, then streams both bodies and
  trailers under one deadline; this permits pushed bodies larger than the
  initial QUIC connection or unidirectional-stream window and stops an active
  push when the client sends `CANCEL_PUSH`;
- HTTP/1 trailer validation rejects connection-control fields (`Connection`,
  `Keep-Alive`, `Proxy-Connection`, and `Upgrade`) in addition to the existing
  framing, routing, authentication, response-control, and representation
  fields. One central policy covers aggregate and streaming encoders and
  decoders, so forbidden fields fail before local emission and cannot affect
  persistent-message reuse when received. The bidirectional Hyper process gate
  deliberately sends a real `Connection: close` trailer over cleartext and
  TLS; netz reports `InvalidTrailer` and closes that connection without a
  response;
- chunked trailer decoding preserves repeated same-name fields, their values,
  spelling, and wire order across aggregate and streaming readers. Aggregate
  and streaming request/response writers likewise emit every value as its own
  field line rather than comma-coalescing values with different field
  semantics. A trailer count exactly equal to `ParseOptions.max_headers`
  remains valid, while the next field fails with `TooManyHeaders`. This is
  covered against `/nav_env/Work/hyper` fixes `876effe1`, `de1483d7`, and
  `f584091a`;
- RFC 8470 Early-Data signaling is shared across HTTP/1, HTTP/2, and HTTP/3.
  Receivers treat any request instance, including repeated or invalid values,
  as replay risk; outbound requests require exactly one canonical value;
  responses and both trailer directions reject the field. Gateway helpers
  return preserve/set/none so HTTP/1 connection-token stripping cannot erase a
  replay-risk signal while translating to HTTP/2;
- response codecs and both owned/caller-storage parsers share the RFC 9112
  status-line grammar. Even an empty optional reason phrase retains its
  mandatory separating SP, while a peer line that omits that delimiter is
  rejected instead of being normalized differently by separate parser paths;
- 304 responses can preserve an explicit Transfer-Encoding as representation
  metadata, as permitted by RFC 9112, while aggregate and streaming writers
  suppress both content and the otherwise-required terminating chunk;
- Transfer-Encoding parsing validates coding and parameter tokens without
  allocation, honors commas inside quoted parameter values, rejects malformed
  or unterminated parameters, and rejects parameters on `chunked` itself.
  `http1/transfer_encoding.zig` now supplies the same iterator/state to codecs
  and runtime boundary scans: a quoted `chunked` parameter cannot manufacture
  a duplicate transfer coding, and invalid chunked parameters are rejected
  before a persistent response reader waits for EOF. Repeated field lines
  preserve coding order. Real TCP regressions cover buffered/unbuffered and
  streaming responses followed by another response, aggregate/streaming/batch requests,
  and invalid heads on an open connection. The Hyper interop peer additionally
  emits quoted commas and escaped quotes under cleartext and TLS, with both
  receive APIs followed by an ordinary request on the same connection;
- runtime body boundaries now come from parsed request/response heads, including
  the caller's response whitespace and invalid-field compatibility policy.
  A tolerated `Content-Length : 2` remains a two-byte body; it cannot fall back
  to reading through EOF or absorb a later response. The shared
  `http1/runtime/message/head.zig` plan handles fixed, chunked and close-delimited
  bodies after header validation and computes automatic 100 Continue from the
  accepted request fields. `parseOwnedRequestHead` and `parseOwnedResponseHead`
  supply owned descriptors and optional unfolded values without requiring body
  bytes; the start-line strings continue to borrow the input. Owning runtime
  reads use these APIs for opt-in obs-fold, and streaming results retain
  `header_value_storage` until deinit. Borrowed-head parsing keeps its existing
  contiguous-value contract. TCP regressions cover folded framing values,
  skipped malformed Transfer-Encoding, strict-default rejection, pipelined
  reads and folded-value lifetime after reuse; allocation and callback failures
  exercise owned-field cleanup;
- aggregate, pipeline-boundary, and streaming chunked readers share one RFC
  9112 chunk-extension parser. It accepts token or quoted-string values with
  bad whitespace, rejects empty names/values, invalid separators, controls and
  unterminated quoted strings, and retains the existing cumulative size bound;
- low-level request/response writers apply the same Host, HTTP-version and
  Transfer-Encoding grammar before reserving output; requests additionally
  reject missing or mismatched framing and both directions reject simultaneous
  Content-Length plus Transfer-Encoding instead of emitting ambiguous bytes.
  Non-empty response bodies must match a declared Content-Length, while empty
  HEAD-style metadata remains valid; pre-encoded chunked bodies must contain
  one complete body with valid trailers and no ambiguous suffix bytes, and
  explicit Trailer declarations must use permitted names, select chunked
  framing, and cover every emitted trailer field;
- CONNECT request authority must agree with Host across borrowed, owned and
  runtime validation, and senders reject request content, Content-Length,
  Transfer-Encoding and trailers as required by RFC 9110;
- TRACE request writers reject non-empty content, transfer coding and trailers;
  aggregate and streaming paths preserve a legal zero-length request instead
  of defaulting an unknown-length TRACE to chunked framing;
- request TE values use the transfer-coding grammar, reject the reserved
  `chunked` name, and require the HTTP/1.1 `Connection: TE` hop-by-hop marker;
  runtime writers synthesize a missing marker, while response writers reject
  the request-only field before emitting bytes;
- outbound Connection lists use strict token syntax and cannot nominate Host,
  Content-Length, Transfer-Encoding, Trailer, or Connection itself; Upgrade is
  limited to HTTP/1.1, requires its connection option and valid protocol-list
  syntax, and is mandatory on 101 responses;
- outbound Expect values use their list grammar; `100-continue` must be the
  sole expectation on an HTTP/1.1 request that will send non-empty content,
  and response writers reject the request-only field;
- both owned and caller-storage request parsers enforce Host cardinality and
  syntax before body parsing. For absolute-form and CONNECT requests, RFC 9112
  makes the request-target authority authoritative, so parsers rebind the
  exposed Host value to it without copying and never expose a conflicting wire
  Host to application routing. Checked writers continue to reject a different
  host, while allowing CONNECT's standard Host-without-target-port form;
- persistent clients/connections retain request/response header descriptors,
  trailer rendering and encoding buffers;
- server `Limits.request_head_timeout` applies one absolute deadline to each
  request head over TCP or TLS, starts while the connection is idle before its
  first byte, does not reset on trickled bytes, resets for each persistent
  request (and each unbuffered member of a pipeline batch), and stops before
  body reads; protocol transports remain behind `std.Io`, so deadline behavior
  is not split across an OS-specific public API;
- connection-owning HTTP/1 `serve*` helpers expose
  `Limits.max_request_headers` and map request-head byte/count overflow to a
  terminal `431 Request Header Fields Too Large` response with
  `Connection: close`, matching Hyper's server parse-error behavior. The
  handler is never called, `serveUntil` still reports the original
  `HeadersTooLarge` or `TooManyHeaders` to its observer, and lower-level
  `readRequest(ParseOptions)` remains caller-controlled. Malformed request
  lines, methods, versions, header syntax, and Host validation similarly map
  to terminal 400 responses. Internal head/body phase tracking keeps malformed
  or oversized chunked trailers, timeouts, EOF, TLS, and body-framing failures
  from being reflected. An independent
  `Limits.max_request_target_bytes` bound maps request-target overflow to
  terminal 414 without conflating it with the aggregate head-byte limit;
- client `Limits.response_head_timeout` applies one absolute deadline from the
  first required response byte through the final response head. Partial bytes
  and informational 1xx heads do not renew it, while body reads remain outside
  the budget. The same policy covers aggregate and streaming responses,
  Expect/100-continue, CONNECT and generic Upgrade over cleartext and TLS;
- non-chunked bodies are borrowed and sent with header+body vectored TCP I/O
  (or one TLS flush) instead of copied into a temporary whole-message buffer;
- `Limits.write_strategy` exposes connection-level `auto`, `vectored`, and
  `flatten` control for complete messages, response pipelines, and streaming
  body chunks, matching Hyper's explicit writev/flatten policy surface. The
  default preserves the existing behavior: ordinary header/body writes remain
  borrowed, response pipelines at or below 16 KiB are coalesced, and larger
  pipelines use wide POSIX writev. Explicit flattening uses independent
  connection-owned reusable storage so prepared heads and streaming
  terminators cannot be invalidated while copied. Allocation and overflow
  failures before the first transport call remain retryable; transport errors
  retain the fail-closed connection rule;
- `Connection.writeResponses` validates and flushes a response pipeline in one
  transport write, matching Hyper's `pipeline_flush` scheduling shape;
- small response pipelines remain coalesced for minimal syscall/iovec overhead,
  while pipelines above 16 KiB validate every response first, retain only
  encoded heads/chunk framing, and borrow fixed bodies into one writev instead
  of copying the entire batch. The batch-only encoded bytes, descriptor list,
  and iovec list are allocated together on first pipeline use, removing three
  empty containers from ordinary client and server connections while retaining
  their warmed capacity. Its descriptor and iovec views now share one aligned
  backing allocation, shrinking the lazy batch state from 96 to 72 bytes and
  reducing its metadata backing allocations from two to one. Streaming
  trailer-name descriptors and backing names are likewise allocated only when
  a writer must retain them through `finishTrailers`; generated `Trailer:`
  values use 256 stack bytes with an
  exact temporary fallback. Complete-message trailers therefore create no
  persistent trailer state. The retained streaming descriptors and copied
  names share one pointer-aligned backing allocation, reducing that state from
  72 to 24 bytes and its first-use allocations from three to two. Multi-chunk
  streaming descriptors and iovecs likewise share one
  pointer-aligned backing allocation in a 24-byte lazy state, reducing first
  use from three allocations to two while retaining warmed capacity. Each
  hexadecimal chunk header reserves the exact platform maximum (18 bytes on
  64-bit targets) instead of 32. Contiguous flattening reuses the response-batch
  allocation because those buffers must coexist, removing its standalone empty
  list from ordinary connections. Request Host/TE normalization, framing
  validation, generated fields, and final encoding likewise share one reusable
  header-descriptor list instead of copying through a second retained list. A
  representative cold request first dropped from three scratch allocations to
  two. Final
  header descriptors now use 16 uninitialized stack slots with an exact
  allocation fallback for larger sets, leaving only the encoded-byte
  allocation on the common cold path; returned heads own their encoded bytes
  after temporary descriptor storage is released. The warmed aggregate and
  streaming paths allocate nothing further. The exact-width Content-Length
  decimal buffer is likewise call-local during head encoding instead of
  remaining resident for the connection lifetime;
- complete requests, single responses, and both coalesced and borrowed response
  batches finish all validation and allocation before transport I/O. Once a
  write begins, any transport error permanently retires the HTTP/1 connection:
  the peer may have received an arbitrary prefix and HTTP/1 has no stream reset
  that can restore framing. The same rule covers CONNECT/Upgrade handshakes and
  automatic `100 Continue`; pooled leases therefore discard failed sockets.
  Deterministic tests expose four-byte socket-visible prefixes before failure,
  while invalid Content-Length preflight remains retryable without any write;
- HTTP/1.1 response trailer fields require the associated request's exact
  `TE: trailers` token. Owned and streaming request values expose
  `acceptsTrailers()`; low-level response options carry that explicit
  capability, while the high-level serve loop derives it automatically and
  cannot be overridden by the handler. Unnegotiated trailer responses fail
  before their head is written. This is stricter than Hyper's silent trailer
  suppression and prevents an application from believing integrity metadata
  reached a client when it was discarded;
- `Connection.readRequestBatchInto` parses request heads and fixed or chunked
  bodies into caller storage, borrows one receive buffer and consumes its
  prefix once per batch. It validates the complete batch before mutation, then
  strips chunk framing in place and compacts the pipelined suffix without a
  body allocation. Trailer syntax/count/forbidden-name rules are enforced,
  while the intentionally trailer-less borrowed result discards trailer
  metadata;
- borrowed head parsing scans CRLF-delimited lines once instead of first
  scanning for CRLFCRLF and then rescanning every header line.
- strict header-line parsing now combines colon discovery with RFC token
  validation and combines value validation with OWS-boundary tracking. Its
  token-byte classification uses a compile-time 256-entry table, following the
  audited picohttpparser approach. An isolated borrowed-parser profile drove
  this change; five CPU-0 runs improved from 333-335 to 280-282 ns/op, while a
  full 0-255 equivalence test preserves the prior token grammar.
- request framing now returns the selected body mode, parsed Content-Length and
  TE+CL must-close decision from one header scan. This removes the prior second
  Content-Length parse and extra field-name scans; the isolated borrowed parser
  improved again from a 282-ns median to 264 ns. Valid final `chunked` retains
  precedence over malformed Content-Length while still forcing close, matching
  the existing anti-smuggling contract and its new explicit regression.
- Host validation now finds structural delimiters, brackets and the optional
  port colon in one pass instead of repeatedly searching the same authority.
  The isolated borrowed parser improved from a 264-ns median to 238 ns; existing
  malformed-authority, IPv6-literal and port-range tests retain the strict
  request-smuggling boundary.
- forcing the compact header-line parser inline reduced the isolated borrowed
  median from 238 to 231 ns and also improved both owned benchmark modes. Two
  seemingly plausible alternatives were rejected by direct A/B: a scalar
  CRLF/header state machine lost the standard library's vectorized delimiter
  scan, while vectorized colon search reintroduced a second name pass.

Connection persistence and Upgrade decisions scan every repeated `Connection`
field as one comma-separated token list while ordinary `header()` lookup still
returns the first field. Thus a later `close` token overrides an earlier
`keep-alive`, and an `upgrade` token on any field enables an otherwise valid
request or 101 response handoff. Aggregate, borrowed-head, streaming, writer,
serve-loop, and pooled-client paths share this rule, including pool eviction
when a later response field carries `close`. This matches Hyper's `get_all`
handling for connection-close reuse decisions rather than inspecting only the
first field.
When the serve loop must add `close` or HTTP/1.0 `keep-alive`, it now appends a
missing token instead of replacing existing `Connection` fields. Hop-by-hop
extension declarations such as `Connection: x-hop` therefore remain attached
to their fields, while `close` still wins across the combined repeated list.

Request framing also follows Hyper's smuggling hardening when both
`Transfer-Encoding` and `Content-Length` are present: chunked decoding still
wins and `Content-Length` is removed from borrowed, aggregate, and streaming
request metadata, but the request is marked `must_close` so `keepAlive()` is
false regardless of header order or an explicit `Connection: keep-alive`. The
HTTP/1 serve loop therefore completes exactly that response with
`Connection: close` and never interprets a buffered pipeline suffix as another
request. Response parsing now applies the symmetric intermediary boundary:
Transfer-Encoding wins, every received Content-Length is removed from borrowed,
aggregate, and streaming metadata (including an invalid value in either field
order), and `must_close` prevents the socket from returning to the client pool.
A real-socket regression deliberately keeps the ambiguous-response connection
open; the second request must arrive on a fresh accepted socket, proving reuse
does not depend on EOF or a peer-supplied `Connection: close`.

The parser also mirrors Hyper's explicitly opt-in HTTP/1 compatibility
controls while preserving strict defaults.
Header field names retain their exact input spelling in both borrowed and
owned parse results; lookup remains ASCII case-insensitive. Writers expose a
per-message `HeaderNameCasing` policy: `.preserve` keeps caller spelling, while
`.title_case` renders each dash-separated component in conventional HTTP/1
title case without allocating or mutating the supplied fields. The same policy
applies to generated fields and terminal chunked trailer lines; `Trailer`
header value tokens remain caller-authored metadata.
`allow_multiple_spaces_in_request_line_delimiters` accepts repeated ASCII SP
between method, target and version, and
`allow_spaces_after_header_name_in_responses` accepts SP/HTAB immediately
before a response field colon. Direction-specific
`ignore_invalid_headers_in_requests` and
`ignore_invalid_headers_in_responses` can skip an otherwise malformed header
line, but still reject NUL and bare CR rather than permitting ambiguous line
boundaries. Response whitespace tolerance never affects requests or trailers,
preserving the request-smuggling boundary described by Hyper's public API.
Both owned and caller-buffer head parsers share these rules. The corresponding
local Hyper/httparse tests and netz parity tests pass on the same
malformed/default and accepted/opt-in wire forms:

```sh
cd ~/Work/hyper
cargo test --features full \
  test_parse_allow_request_with_multiple_spaces_in_request_line
cargo test --features full \
  test_parse_allow_response_with_spaces_before_colons
cd ~/.cargo/registry/src/rsproxy.cn-e3de039b2554c837/httparse-1.10.1
cargo test test_ignore_header_line_with_whitespaces_after_header_name_in_request
cargo test test_ignore_header_line_with_whitespaces_after_header_name_in_response

cd ~/project-z/netz
zig test -ODebug \
  --test-filter 'HTTP/1 Hyper-shaped parser compatibility' ...
zig test -ODebug \
  --test-filter 'HTTP/1 invalid-header compatibility' ...
```

Client response parsing also exposes an opt-in
`ParseOptions.allow_http_0_9_responses`, matching Hyper's
`http09_responses` switch while retaining a strict default. The aggregate and
callback-streaming clients classify fragmented `H`, `HT`, `HTT`, and `HTTP`
prefixes before falling back to a headerless response, so a split HTTP/1.x
status line is never mistaken for legacy body data and malformed `HTTP/...`
still fails the normal parser. Accepted HTTP/0.9 data is represented as a 200
close-delimited response, remains subject to the configured body and absolute
deadline limits, rejects empty EOF, and permanently retires the connection.
The response-head timeout covers classification until the first unambiguous
legacy body byte; caller-owned whole-response deadlines continue through the
EOF-delimited body.
Runtime clients accept this legacy response form only for GET requests. The
lower-level `parseResponse` option is intentionally request-context-free, so
callers using that codec directly remain responsible for applying method
semantics.
The representation is receive-only: every request and response writer rejects
`.http_0_9`.

Aggregate EOF-delimited response reads now share
`src/http1/runtime/message/close_delimited.zig` across buffered HTTP/1,
non-buffered HTTP/1, and opt-in HTTP/0.9. The body budget includes bytes already
coalesced after the response head, so peer EOF cannot bypass a small
`max_body_bytes` limit. Every later read is bounded to the remaining quota plus
one overflow-detection byte; the total is checked before retaining bytes or
growing the buffer, under the original absolute deadline. An oversized
prebuffered entity fails before more I/O even if the peer remains silent and
an allocator refuses every allocation. Exact and zero-length limits still
accept legal EOF, while the legacy empty-response rejection remains in force.
Real TCP, standard TLS and certificate-pinned native TLS clients become
unusable after overflow. A warmed pool rejects an overflowing reused socket
without applying its stale-connection retry policy, releases its connection
slot, and completes a later request through a fresh connection. Deterministic
cases also cover HTTP/1.0 and non-chunked Transfer-Encoding precedence over
Content-Length, plus exact and maximum-word-size collector budgets.
The focused HTTP/1, HTTP/0.9, TLS and connection-pool Debug gate passes
440/440 tests; public-module checks pass 2/2.

The streaming chunked-body reader now applies the same opt-in obs-fold policy
to trailers instead of silently retaining a stricter second parser. Strict
mode continues to reject folded trailers. Compatibility mode unfolds each
continuation to one SP, owns the resulting values independently of receive
buffer compaction, and works when every trailer byte arrives in a separate
transport read. Focused request and response regressions cover both directions,
matching Hyper's documented response-side obsolete-line-folding behavior.

Folded fields now validate a complete logical field before allocating its
unfolded value. `http1/head/folded.zig` checks every continuation for NUL and
bare CR/LF even when an earlier malformed field or continuation was ignored;
ignoring an unrelated extension field cannot suppress ambiguous bytes later in
its group. Each accepted folded field owns one exact-sized value rather than
retaining all intermediate versions, so storage grows with input size rather
than the square of the continuation count. Empty whitespace-only continuations
also contribute one SP as RFC 9112 requires. Direct and real TCP regressions
cover discarded groups, safe continuation skipping, request/response decoding,
field cleanup on allocation failure and a 4,096-continuation response that fits
a 24-KiB allocation budget.

The aggregate chunked encoder now matches the streaming writer by eliding empty
application slices. Since a zero-sized HTTP/1 chunk is the message terminator,
emitting one for an empty slice would truncate any later chunks and trailers.
Mixed empty/non-empty and all-empty regressions verify one final terminator,
correct trailer placement, and exact-capacity allocation-free output.
The shared trailer validator now checks complete field-name and field-value
syntax before applying the forbidden-name policy. Array-based callers and the
streaming terminator therefore reject empty/invalid names and CR/LF value
injection before any terminator bytes are staged.

The aggregate HTTP/1 readers apply `Limits.max_body_bytes` to decoded chunk
payload only, not chunk-size lines, extensions, CRLF framing, trailers, or
bytes read ahead from the next pipelined message. Exact-limit and empty chunked
bodies therefore remain valid, while an oversized chunk is rejected as soon as
its size line is available. Trailer blocks have their own `max_head_bytes`
budget, and every chunk-size line has a shared
`max_chunk_extension_bytes + 32` wire bound. The limit is enforced whether or
not CRLF is already buffered, so one oversized complete line cannot bypass the
incremental check; the unbuffered adapter retains one-byte reads until it
discovers the exact message boundary. Pure decoding, aggregate framing, and
streaming-reader regressions cover the complete-line case.
All three paths now share a per-message budget for size-line padding and
extensions, including the final zero chunk. Repeated leading zeroes or
whitespace cannot bypass the aggregate allowance through streaming or pure
decoding. Canonical hexadecimal digits are required framing and do not consume
that padding budget, so many ordinary chunks remain valid. The per-line bound
excludes CRLF even when CR and LF arrive separately. Exact-budget pipelines,
large canonical-chunk bodies, independent trailers and rejected TCP streaming
connections have dedicated regressions; streaming rejects an over-budget size
line before delivering that chunk's payload and retires the connection.

The batch read path uses the same chunk wire scanner as aggregate reads, then
decodes only after every requested message and trailer block validates. Mixed
fixed/chunked pipelines, empty chunked bodies, extensions, trailers, TE+CL
terminal-request handling, and pipelined-suffix preservation are covered. Its
returned `consumed` length names the compacted prefix rather than the original
wire length, so the existing one-call `consumeRequestBatch` contract remains
valid. Because this borrowed API has no trailer output storage, valid trailer
fields are checked and discarded; callers that need them use the owned or
streaming request APIs. Aggregate chunk scanning also caps retained wire
framing relative to the decoded body budget, preventing many legal-size chunk
lines from amplifying a small body limit into unbounded buffering.

The pipeline benchmark accepts `--large-body` (16 × 64 KiB responses) to cover
the borrowed-body branch. Three CPU-0-pinned ReleaseFast runs completed at
10.66–10.79 us/request versus 15.43 us/request with the former whole-batch
copy, a 1.43–1.45x local improvement. The default same-shape Hyper 13-byte
benchmark remains coalesced and measured 0.742 us/request after this change.

## HTTP/1 bidirectional 1-MiB streaming bodies

Hyper's existing `end_to_end` benchmark includes fixed-size HTTP/1 bodies, but
does not expose a runnable 1-MiB fixed/chunked pair. The checked-in
`tools/hyper_http1_body` harness therefore imports the audited local Hyper
revision without modifying `~/Work/hyper`; `bench-http1-body` mirrors it.
Its Cargo lockfile pins the support crates and the wrapper builds offline after
the initial dependency cache is populated.
Both use one persistent connection, current-thread event loops, TCP_NODELAY,
20 warmup plus 200 measured round trips, a 1-MiB request and response, and
borrowed streaming receive. Fixed mode sends one exact Content-Length body per
direction. Chunked mode preserves 64 application chunks of 16 KiB per
direction; Hyper's `StreamBody` and netz's `writeChunks` retain those same
boundaries. Both now obtain their Date value from their normal server runtime.

Commands:

```sh
taskset -c 0 zig build bench-http1-body -Doptimize=ReleaseFast -- \
  --mode=fixed --warmup=20 --iterations=200
taskset -c 0 tools/bench_hyper_http1_body.sh \
  --mode=fixed --warmup=20 --iterations=200

taskset -c 0 zig build bench-http1-body -Doptimize=ReleaseFast -- \
  --mode=chunked --warmup=20 --iterations=200
taskset -c 0 tools/bench_hyper_http1_body.sh \
  --mode=chunked --warmup=20 --iterations=200
```

2026-08-19 ranges, each from five CPU-0-pinned process runs:

```text
fixed Content-Length, 1 MiB each direction:
  netz:  268.72-270.10 us/round-trip, 7,404-7,442 aggregate MiB/s
  hyper: 288.61-293.14 us/round-trip, 6,822-6,929 aggregate MiB/s
  netz is about 1.07-1.09x faster

chunked, 64 x 16 KiB each direction:
  netz:  284.04-286.06 us/round-trip, 6,991-7,041 aggregate MiB/s
  hyper: 414.64-417.45 us/round-trip, 4,790-4,823 aggregate MiB/s
  netz is about 1.45-1.47x faster
```

A three-run 2026-09-04 fixed-mode recapture with netz's generated Date measured
268.93-274.31 us/round-trip for netz and 287.20-288.11 us for Hyper, retaining
an approximately 1.05-1.07x latency advantage.

H1 enables TCP_NODELAY, fixed readers deliver socket bytes directly to
callbacks, chunk descriptors and vectored slice lists retain connection
scratch, and `writeChunks` batches many caller boundaries without concatenating
payloads. On POSIX, large HTTP/1 batches use the platform IOV limit instead of
Zig Threaded's portable eight-iovec cap. Chunked readers now read up to 64 KiB
directly into their retained connection buffer. One transport read may span
multiple size/data/CRLF records or reach the next pipelined message, while the
parser still invokes the callback at each wire-chunk boundary and commits only
the current message. This removes repeated exact-boundary reads without
aggregating a whole body. Both modes demonstrated an advantage in these
historical Threaded loopback workloads; neither establishes current zio
performance or whole-library superiority.

The same gate also covers a finer streaming shape without changing either
implementation: 1 MiB each direction as 1,024 x 1-KiB chunks, 10 warmups and
100 measured round trips. Three CPU-0 runs measured netz at 581.64-590.26 us
(3,388-3,438 aggregate MiB/s) versus Hyper at 2.031-2.653 ms
(753-984 MiB/s), a conservative 3.44-4.56x latency advantage. This stresses
boundary preservation rather than bulk copy: netz renders descriptors into
retained scratch and submits borrowed slices up to the POSIX IOV limit, while
the callback reader still observes every application chunk.

`bench-http1-body --stats` now adds the same thread-safe allocator telemetry as
the H2/WebSocket benchmarks. A short 1-MiB smoke used 37 allocations and
1,063,364 peak live bytes for fixed framing, versus 45 allocations and
1,288,250 peak live bytes for 64 x 16-KiB chunked framing. In both cases the
1-MiB application payload dominates live memory; retained chunk/vector scratch
adds roughly 225 KiB for chunked framing and allocation counts stay constant
across body bytes after warmup. The Hyper harness now accepts the same
`--stats` switch, enabled through an opt-in `allocation-stats` Cargo feature so
ordinary timing runs retain the system allocator directly. Its process-wide
atomic wrapper reports requested allocation/free/reallocation bytes and the
same size buckets without recursively allocating.

A matched CPU-0 run of the documented 1-MiB-per-direction, twenty-warmup,
hundred-iteration matrix measured:

```text
fixed:
  netz   286.850 us/op, 489 allocations, 1,063,300 peak live bytes
  Hyper  307.999 us/op, 4,899 allocations, 2,461,724 peak live bytes

16-KiB chunked:
  netz   304.222 us/op, 495 allocations, 1,269,638 peak live bytes
  Hyper  440.550 us/op, 34,417 allocations, 2,153,292 peak live bytes
```

Netz therefore used 90.0% fewer allocation calls and 56.8% less peak live
memory in fixed mode, and 98.6% fewer calls plus 41.0% less peak live memory in
chunked mode for this exact process-wide workload. Hyper's fixed-body run also
requested 100,692,363 cumulative bytes versus netz's 1,095,970; its chunked
run requested 3,469,637 versus netz's 1,309,426. These are allocator-request
counters rather than RSS measurements and include setup plus warmup on both
sides.

The benchmark evidence is complemented by a strict process-boundary semantic
gate. `zig build interop-http1-hyper -Doptimize=ReleaseFast` builds against the
audited local Hyper checkout and runs the same scenarios over fresh cleartext
and TLS 1.3 connections in both directions. Both netz executables obtain
`std.Io` from `netz.runtime.Backend`, whose implementation is zio; the audited
Hyper fixture uses a Tokio current-thread runtime. Terminal success records and
runner assertions bind the endpoint identities as `zio-std-io` and
`hyper-tokio`, so this gate verifies the execution backend as well as the wire
semantics. The encrypted half uses the checked-in localhost identity and each
client validates that certificate.
Each peer sends a POST with two chunked DATA contributions, explicitly
negotiates `TE: trailers`, and terminates with a request trailer. The receiving
peer verifies method, query-bearing target, custom header, reconstructed body,
and trailer. The response path repeats the two-chunk plus terminal-trailer
shape with status 201 and exact response metadata. Each direction then performs
an `Expect: 100-continue` exchange. The sender withholds its declared request
body until the other implementation emits an HTTP/1.1 100 response, and the
receiver verifies the body plus final response. Hyper observes netz's interim
response through its `on_informational` extension. Netz now exposes the same
shape through `InformationalObserver` on aggregate and streaming client reads;
callbacks receive each ordered borrowed 1xx head, while a configurable count
limit prevents an endless interim-response chain from causing unbounded work.
The Hyper fixture sends 103 Early Hints and 102 Processing with distinct
headers before a final 200, and the netz client validates every status/header
over both cleartext and certificate-verified TLS. Netz also uses
`RequestWriter.waitForContinue`, which consumes preceding non-100 1xx
responses and returns a typed owned final response if the server rejects the
expectation before the body. The external client gate exercises both
branches against raw wire responses in the same Hyper/Tokio fixture: a 103
Early Hints followed by 100 Continue releases the exact ten-byte body, while a
417 response causes netz to send zero body bytes, return the owned rejection,
reject further writes through the stale writer, and mark the connection
unusable. The peer waits for EOF and fails if any declared-body byte arrives,
so this is observable process-boundary evidence rather than an in-process state
assertion. The netz HTTP/1 server uses the same parser, streaming-body state,
vectored writer, persistent connection, and CONNECT tunnel surface over either
raw TCP or its native TLS transport. This is functional HTTP/1.1 and HTTPS
interoperability evidence rather than a benchmark proxy. A fresh 2026-11-01
run passed the cleartext/TLS POST-and-trailer, Expect 100-continue, CONNECT
tunnel, generic Upgrade, extension-method, graceful-drain and
connection-control/unnegotiated-trailer rejection transcripts; see
`docs/evidence/http1_hyper/2026-11-01.json`.

The same process gate now exercises that CONNECT surface directly in both
endpoint roles over cleartext and TLS. Each server writes its protocol preface
immediately after the 200 response so the receiving HTTP implementation must
preserve any already-read tunnel suffix during parser handoff. The clients then
send 17/18-byte opaque payloads and validate exact replies in the reverse
direction. Hyper uses `upgrade::on` with `with_upgrades`, while netz uses
`openConnectTunnel` and `acceptConnectTunnel`; the gate awaits tunnel-task
completion instead of inferring success from the HTTP status.
Successful CONNECT handoff now permanently marks the parent netz HTTP/1 client
or server connection unusable for HTTP framing, matching the existing generic
Upgrade ownership rule. A pooled lease therefore closes a handed-off tunnel
instead of returning it to idle reuse. Owned and streaming responses now share
the originating-method-aware persistence rule in
`src/http1/runtime/message/reuse.zig`, so an ordinary aggregate CONNECT with any
2xx response also leaves HTTP mode. A generic Upgrade retires HTTP at a parsed
101 before validating HTTP/1.1 and the selected protocol. Failed validation
aborts both socket directions while retaining TLS ownership for cleanup.
Ordinary CONNECT/Upgrade rejection responses remain reusable only when the
request and response permit persistence and the complete framed entity has
been consumed; HTTP/1.0 defaults, Connection close and EOF-delimited entities
retire the connection. Regressions in `src/http1/runtime/handoff_tests.zig`
cover buffered upgraded bytes, informational prefixes, exact later HTTP
requests after chunked rejection/trailers, allocator-free refusal of further
HTTP writes, pool retirement and failed 101 over standard/native TLS clients.
The client now also exposes a production
forward-proxy surface rather than requiring callers to construct raw start
lines. Persistent cleartext proxy connections send validated fragment-free
absolute-form targets with the origin authority as Host. One-shot HTTP/HTTPS
URI helpers connect to a validated cleartext proxy URI; HTTPS sends an
authority-form CONNECT with proxy-only headers, validates an empty 2xx entity,
then starts origin TLS on that exact stream and sends an origin-form request.
Proxy credentials therefore cannot leak into the authenticated origin request.
One caller deadline spans proxy DNS/TCP, CONNECT and interim heads, origin TLS,
and the final response. Real socket tests cover two different HTTP authorities
on one proxy connection plus CONNECT-to-vail-server/std-TLS-client HTTPS.
The one-shot URI surface also exposes bounded 300/301/302/303/307/308
following for direct and proxied HTTP/HTTPS. Location uses RFC 3986 relative
resolution with fragment removal and canonical loop detection. HTTPS-to-HTTP
downgrade is denied by default; cross-origin Authorization, Cookie and
Proxy-Authorization fields plus the request trailer section are stripped while
proxy-owned credentials remain on each proxy hop. A 303 changes every non-HEAD request to GET and removes body,
trailers and representation/framing fields. 301/302 POST-to-GET compatibility
is explicit policy, while 307/308 replay the borrowed method/body/trailers
unchanged. One absolute deadline covers the complete chain and the detailed
result reports its final URI and hop count. Real TCP tests cover same-origin
303, cross-origin credential isolation, 307 body replay and proxy retention;
two authenticated TLS listeners independently verify every HTTPS authority.
The external Hyper process gate independently returns that 303 over cleartext
and rustls TLS, then verifies POST-to-GET, body/content-header removal and
same-origin Authorization retention on the second physical connection.
HTTP/2 one-shot URI clients expose the same redirect policy over prior-
knowledge h2c and ALPN-authenticated TLS. HPACK fields receive the same Host,
credential, trailer and representation cleanup; 307/308 retain borrowed DATA
and safe trailers. Cross-origin client certificates are blocked by default and
TLS 1.2/1.3 resumption tickets are cleared, while every hop performs a fresh SETTINGS bootstrap under
one deadline. The Hyper HTTP/2 gate has a dedicated two-connection redirect
mode over h2c and rustls TLS that independently verifies 303 POST-to-GET,
same-origin Authorization, empty redirected DATA and removed content fields;
the existing pool, KeyUpdate, cancellation and two-phase GOAWAY matrix remains
in the same process gate.
Both authority-keyed pools expose the same ordinary, detailed, timeout and
absolute-deadline redirect forms. Each completed response is drained and its
lease released before the next URI is acquired: a same-origin hop can therefore
reuse that exact HTTP/1 or HTTP/2 connection, while a cross-origin hop follows
the pool's capacity/LRU and TLS-ticket policy. Credential headers and trailers
are stripped at the origin boundary, and pools configured with a client
identity reject cross-origin redirects by default.
Focused tests also reject any
subsequent HTTP read/write attempt while the tunnel retains the transport.
HTTP/1 CONNECT and generic Upgrade tunnels also expose `closeWrite`. Cleartext
uses the socket send-half shutdown; standard-library and vail TLS first send an
authenticated `close_notify` and then close the socket write direction. Reads
remain available for the peer's final data and EOF. Once shutdown starts, a
failed close, duplicate close, later application write, or TLS KeyUpdate is
rejected without touching the transport. Real CONNECT tests cover cleartext,
standard-library TLS client, vail TLS client and vail TLS server paths, while a
deterministic injected shutdown error covers the fail-closed transition.
The same tunnel exposes `writeParts` and arbitrary `writeSlices`, matching
Hyper `Upgraded`'s vectored-write surface. Cleartext retains caller slices
through wide POSIX iovecs and TLS consumes them under one flush boundary. A
real CONNECT exchange includes an empty middle slice and verifies exact bytes
in both directions. If any write fails after an unknown socket-visible prefix,
the tunnel permanently rejects later writes and TLS key updates while leaving
the read half available. HTTP/2 tunnels additionally expose timeout/deadline
variants for single, two-part, and arbitrary-slice writes. Their
`TunnelWriteProgress` reports application bytes and FIN independently: after a
flow-control deadline, callers resend only the uncommitted suffix, and an
invalid clock leaves both values zero. A real bidirectional CONNECT regression
covers the ordinary `Tunnel` and preflighted `TunnelWriter` paths across slice
boundaries. RFC 8441 Ping and Close build on that cursor: each retains one
encoded masked control frame across a timeout, prevents another WebSocket frame
from interleaving, and resumes only its uncommitted suffix. Ping restores normal
writes after completion; Close commits HTTP/2 END_STREAM exactly once.
HTTP/2's TLS listener now also exposes the same single-connection
`serveConnection` helper as the TCP and Unix listeners. A real TLS regression
serves two sequential requests, verifies the returned count, and checks the
terminal `GOAWAY(last_stream_id=3, NO_ERROR, "serve-complete")`.
HTTP/1's TLS listener likewise exposes plain `acceptStream`, `serveOne`, and
`serveConnection` entry points alongside its bounded accept variants. This
lets external accept loops adopt a connected socket without inventing a dummy
deadline and gives the TLS listener the same one-connection convenience
surface as the cleartext and Unix listeners.

Generic HTTP/1.1 `101 Switching Protocols` now has the same explicit transport
handoff rather than being available only through the WebSocket adapter. The
client validates `Connection: Upgrade`, the selected Upgrade token, empty HTTP
body/trailers, and then exposes any bytes read past the response head. The
server validates the corresponding request before sending 101 and transferring
its buffered request suffix. The Hyper process gate exercises both endpoint
roles over cleartext and TLS with protocol `netz-test`, bidirectional opaque
payloads, and an immediate server preface; the netz-server direction uses
Hyper's generic `upgrade::on`/`with_upgrades` path rather than WebSocket code.
The WebSocket HTTP/1 client additionally exposes a typed `ConnectAttempt`: an
application can inspect a rejected status, headers, decoded trailers, and a
bounded Content-Length/chunked/close-delimited body before mapping it to the
legacy `InvalidResponse` error. Successful attempts retain the normal 101
validation and exact buffered-byte handoff.

## HTTP/2 consecutive and parallel round trips

HTTP/2 and HTTP/3 now share field-content validation in
`src/http/field_value.zig`. RFC 9113 section 8.2.1 and RFC 9114 section 10.3
reject values with leading/trailing SP or HTAB across request, response and
trailer blocks. Empty values, internal whitespace and opaque non-ASCII bytes
remain valid. Encoding rejects invalid values before stream-ID, HPACK/QPACK or
wire mutation; the HTTP/3 codec also preserves a pre-existing output prefix.
Real TCP/protected-UDP regressions reject malformed fields with stream-scoped
protocol errors, keep application handlers uninvolved, and then decode healthy
messages that reuse the same dynamic HPACK/QPACK table entries. Header-value
validation therefore does not weaken compression-table synchronization or
connection reuse after a message error.

Hyper's `benches/end_to_end.rs` defines consecutive empty GET, consecutive
10-byte and 100-KiB POST, parallel x10 empty GET, max-window chunked request,
and max-window 1-MiB response scenarios on persistent HTTP/2 connections. The
netz h2c benchmark mirrors them with 1,000 untimed warmup iterations for small
messages (100 for 100 KiB) and 2,000 measured iterations. The 10-stream body
workloads use 5 warmups and 20 measured batches because each batch transfers
about 10 MiB. The current netz executable obtains `std.Io` from zio and
schedules its local server through `std.Io.async`; its output identifies
`zio-std-io`. Historical numbers below predate that migration:

```sh
taskset -c 0 zig build bench-http2-h2c -Doptimize=ReleaseFast

cd ~/Work/hyper
cargo bench --bench end_to_end http2_consecutive_x1_empty \
  --features full --no-run
HYPER_H2_BENCH=$(
  find target/release/deps -maxdepth 1 -type f \
    -name 'end_to_end-*' -executable -print -quit
)
taskset -c 0 "$HYPER_H2_BENCH" --bench http2_consecutive_x1_empty
taskset -c 0 "$HYPER_H2_BENCH" --bench http2_consecutive_x1_req_10b
taskset -c 0 "$HYPER_H2_BENCH" --bench http2_consecutive_x1_req_100kb
taskset -c 0 "$HYPER_H2_BENCH" --bench http2_parallel_x10_empty
taskset -c 0 "$HYPER_H2_BENCH" \
  --bench http2_parallel_x10_req_10kb_100_chunks_max_window
taskset -c 0 "$HYPER_H2_BENCH" \
  --bench http2_parallel_x10_res_1mb
```

The reference revision/toolchain are the same as the HTTP/1 comparison above.
Both servers now generate Date through their default production response path;
the netz benchmark contains no benchmark-only Date field.
Syscall traces verified equal steady-state wire shapes:

- empty: 19-byte request and 11-byte response for each implementation;
- 10-byte POST: 43 request bytes (24-byte HEADERS + 19-byte DATA) and an
  11-byte response for each implementation;
- 100-KiB POST: the same Content-Length and 16-KiB DATA framing, consumed
  incrementally by both servers rather than retained as one application body.

2026-08-17 ranges, each from five CPU-0-pinned process runs:

```text
http2_consecutive_x1_empty:
  netz:   9.55-9.96 us/op
  hyper: 12.51-12.54 us/op
  netz is about 1.26-1.31x faster

http2_consecutive_x1_req_10b:
  netz:  10.09-10.38 us/op
  hyper: 41.15-41.37 ms/op

http2_consecutive_x1_req_100kb:
  netz:  23.52-23.57 us/op
  hyper: 37.24-38.68 us/op
  netz is about 1.58-1.64x faster

http2_parallel_x10_empty:
  netz:  26.35-26.60 us/10-request batch
         2.63-2.66 us/request
  hyper: 47.50-48.46 us/10-request batch
         4.75-4.85 us/request
  netz is about 1.79-1.84x faster per batch

http2_parallel_x10_req_10kb_100_chunks_max_window:
  netz:  1.64-1.74 ms/10-stream batch
         164-174 us/request
  hyper: 3.36-3.40 ms/10-stream batch
         336-340 us/request
  netz is about 1.93-2.07x faster per batch

http2_parallel_x10_res_1mb (2026-08-19):
  netz:  1.663-1.671 ms/10-stream batch
         166.3-167.1 us/request
  hyper: 2.957-3.035 ms/10-stream batch
         295.7-303.5 us/request
  netz is about 1.77-1.82x faster per batch
```

A 2026-09-04 three-run CPU-0 recapture of the four direct Hyper benchmark
shapes after removing netz's fixed Date produced 9.980-10.288 us,
10.516-10.525 us, 23.173-23.279 us and 27.611-27.808 us/batch respectively.
Corresponding Hyper spot samples were 12.514 us, 41.012 ms, 37.168 us and
47.994 us/batch. The real automatic-Date path therefore preserves the earlier
ordering; the five-run ranges above remain the primary baseline.

### zio recheck, 2026-12-08

The h2c benchmark now runs the blocking client on the calling thread and the
server task on a dedicated background executor, matching the Hyper criterion
bench's shape. On aarch64 macOS against Hyper 1.11.0 at `67ace648`, three
netz runs (median) measured:

```text
shape                                  netz            Hyper           speedup
consecutive x1 empty                   45,757 ns       52,962 ns       1.16x
consecutive x1 req 10 B                44,229 ns       81,672 ns       1.85x
consecutive x1 req 100 KiB             91,465 ns      187,456 ns       2.05x
parallel x10 empty                     51,893 ns      75,489 ns       1.46x
parallel x10 req 10 KiB x100 chunks  6,813,487 ns  12,456,333 ns      1.83x
parallel x10 res 1 MiB               5,296,314 ns   8,077,965 ns      1.53x
```

A second Hyper run kept every ratio in the 1.12-2.06x band. These are
same-host macOS zio numbers; the Linux Threaded-backend ranges above are not
comparable with them. Raw logs are in
[the h2c zio evidence](evidence/http2_h2c_zio/2026-12-08/README.md).

For the response case, Hyper supplies one `Full<Bytes>` per stream. The locked
h2 0.4.15 scheduler splits it at the default 16-KiB frame limit and requeues
the stream after each frame. Netz uses the same 16-KiB round-robin contribution,
so the comparison matches not only body and window sizes but also DATA
interleaving.

The 10-byte result is a specific Linux TCP scheduling cliff, not a general
3,500x whole-stack claim. In the audited Hyper run, HEADERS and DATA are two
small `writev` calls and the response follows about 41 ms later. Netz preserves
the same two HTTP/2 frames and 43 wire bytes but submits their four borrowed
slices in one `sendmsg`, avoiding Nagle/delayed-ACK interaction. Larger bodies,
trailers, fragmented header blocks and flow-control-blocked streams use the
normal multi-write fallback.

HTTP/1 now also exposes the Body-style send boundary that was previously only
available for HTTP/2:

- `Client.startRequest` returns a stateful `RequestWriter`; fixed-length bodies
  are checked transactionally across writes, unknown HTTP/1.1 entity bodies use
  chunked transfer coding, and `finishTrailers` emits only fields announced by
  `Trailer`;
- `Connection.startResponse` provides the server counterpart and shares the
  existing HEAD, 1xx/204/304, and successful CONNECT body-suppression rules;
- chunk headers, borrowed application bytes, and CRLF are sent as vectored
  slices without a body-sized concatenation;
- a request writer owns the connection until its response is consumed, while a
  response writer releases it only after a complete fixed body or terminating
  chunk. Abandonment marks the HTTP/1 connection unusable because, unlike
  HTTP/2 RST_STREAM, HTTP/1 has no per-message reset that can restore framing.
- `Connection.readRequestStreaming` and `Client.requestStreaming` provide the
  receive-side counterpart. Fixed-length, chunked, trailer-bearing and
  close-delimited bodies are delivered as borrowed callback slices without a
  body-sized allocation; returned start-line/header/trailer metadata remains
  owned, and bytes already read from the next pipelined message stay buffered.
  `RequestWriter.readResponseStreaming` performs the same one-time response
  handoff after an incremental upload. Callback or framing failure poisons the
  HTTP/1 connection rather than risking reuse at an unknown message boundary.

Reusable implementation changes behind these H2 results:

- a shared Zig 0.16 stream-vector helper correctly reserves `netWrite`'s final
  data element as its splat pattern and handles partial writes;
- HTTP/1, HTTP/2 and WebSocket now use that single reviewed helper instead of
  three subtly incorrect copies;
- HPACK encoders retain their block scratch between HEADERS writes;
- peer `SETTINGS_HEADER_TABLE_SIZE` is now permission bounded by the independent
  local `Limits.max_encoder_table_size` memory ceiling. The default stays at
  4 KiB like current h2, so a peer advertising `u32::MAX` cannot grow a long-
  lived encoder toward 4 GiB; deployments can explicitly raise the local cap;
- common request/response descriptor lists use stack storage, with exact
  allocation fallback for larger caller header sets;
- a one-frame body with available flow credit is submitted together with its
  HEADERS frame without concatenating or copying application bytes;
- DATA frames are submitted in vectored bursts, TCP_NODELAY avoids delayed-ACK
  stalls at flow-window boundaries, and connection/stream receive windows are
  independently configurable;
- one connection read buffer can retain several coalesced frames, while
  ordinary owning APIs still receive independent frame copies;
- `readRequestStreaming` returns an owned request head/trailers and delivers
  borrowed DATA slices to a callback without body-sized aggregation;
- `requestStreaming` provides the symmetric client path: response DATA is
  delivered as borrowed callback slices while the returned status, initial
  headers and trailers remain owned. It skips valid informational responses,
  strictly accounts Content-Length, returns flow credit while the body is
  arriving, and sends RST_STREAM(CANCEL) when the callback fails, matching
  Hyper's `Incoming` frame-stream lifecycle without requiring an async body
  object;
- `Limits.max_local_error_reset_streams` mirrors h2/Hyper's connection-lifetime
  defense against peer-driven reset churn. It defaults to 1024, counts only
  RST_STREAM generated by the library for a peer-caused stream protocol error,
  and turns the next such reset into
  `GOAWAY(ENHANCE_YOUR_CALM, "too_many_internal_resets")`. `null` disables
  the guard; application cancellation and timeout cleanup do not consume it.
  Capacity-driven request and reserved-push `REFUSED_STREAM` responses do
  consume it, preventing a peer from turning the concurrency limit into an
  unbounded reset generator;
- `Limits.data_frame_budget` mirrors current h2's connection-wide defense
  against DATA fragmentation that flow control alone cannot bound. The
  automatic default follows half the receive connection window with a
  25,600-byte minimum, including adaptive-window growth; callers can select a
  fixed budget instead. Non-final payloads below 256 bytes consume their
  framing deficit until library buffering releases them, large payloads repay
  outstanding deficit, and final DATA is exempt because each stream has only
  one. Empty non-final DATA has an independent 100-frame lifetime ceiling, so
  large frames cannot erase an empty-frame attack. Exhaustion sends
  `GOAWAY(ENHANCE_YOUR_CALM, "too_many_data_frames")`; padded-empty wire tests
  prove accounting uses the decoded application payload while flow control
  still charges Pad Length and padding octets;
- `Connection.peerMaxConcurrentStreams`,
  `availableLocalStreamCapacity`, `activeLocalStreamCount`,
  `activePeerStreamCount`, and `peerExtendedConnectEnabled` expose the live
  peer SETTINGS and stream-accounting state needed by multiplexing schedulers.
  The capacity query uses the same priority-reservation calculation as the
  actual next-stream admission check and must be re-read after each open. A
  raw-peer test changes SETTINGS_MAX_CONCURRENT_STREAMS from 3 to 1 and then 4
  through the ordinary PING frame pump, while a real CONNECT test observes
  capacity exhaustion and restoration only after both halves close;
- client-side reserved PUSH_PROMISE streams now also consume the local
  `max_concurrent_streams` budget, following current h2's deliberate resource
  hardening beyond RFC 9113's exclusion. An excess promise is fully HPACK-
  decoded to preserve compression state, then receives
  `RST_STREAM(REFUSED_STREAM)` without retaining its owned headers. Refusals
  consume the existing peer-caused reset budget, so a promise churn attack
  eventually receives `GOAWAY(ENHANCE_YOUR_CALM)`; releasing an accepted
  reservation immediately restores capacity for a later monotonic push ID;
- pushed responses can arrive before the parent response completes. Client
  frame ingress decodes PUSH_PROMISE and pushed HEADERS in wire order, retains
  independent owned responses, and keeps normal headers deferred by PING in
  the same HPACK order. Applications may consume accepted pushes in a different
  order from their promise notifications. `Limits.max_buffered_pushes` defaults
  to 32 and `max_buffered_push_bytes` to 32 MiB across decoded field-section
  sizes and retained DATA. Count pressure refuses the excess push with CANCEL;
  byte pressure cancels only the affected push and preserves its typed
  `PushBufferFull` result. Per-response body limits remain independent, including
  HEAD/304 representation-length metadata. Buffered DATA advances connection and
  stream receive credit once, allowing a large push to finish before its parent
  under constrained windows; taking or canceling the response does not credit
  those bytes again. `readPushedResponseWithTimeout` and `WithDeadline` retain
  fragmented header/body progress for retry. Completed responses and first
  scoped errors remain observable after later reset or connection termination.
  Canceling after a fragmented-header timeout retires the response owner while
  retaining its started HPACK block. Later CONTINUATION bytes still advance the
  dictionary, and decoded fields are discarded once that canceled block ends.
  Both ordinary completion and decoded-field-limit rejection preserve a new
  sibling response that references the canceled block's dictionary entries.
  Malformed HPACK emits COMPRESSION_ERROR, invalid frame interleaving and DATA
  on a reserved push emit connection PROTOCOL_ERROR, and a zero WINDOW_UPDATE
  on an opened push remains a pushed-stream error. The state and orchestration
  live under `runtime/push/` with nearby allocation-failure and socket tests.
  Server-side `promisePush` and `writePushedResponse` now also expose timeout
  and absolute-deadline forms. Deadline-bound PUSH_PROMISE prepares its complete
  field section, including every CONTINUATION, before one tracked transport
  submission and commits staged HPACK only after success. Expired/foreign-clock
  budgets do not reserve a push ID or activate its stream; allocation failures
  release the provisional reservation and remain retryable. A pushed response
  whose HEADERS committed before a later DATA timeout is reset and retired,
  while a pre-output validation failure keeps the reservation retryable. Real
  blocked-socket, flow-control, allocator-failure and 32-KiB fragmented-promise
  round trips cover those boundaries.
  The Rust h2 process gate additionally flushes a complete push before queuing
  its parent, checks a shared HPACK field, and passes over h2c and verified TLS;
- Hyper's `max_send_buffer_size` bounds DATA retained by its asynchronous
  per-stream send queue. Netz's blocking writers do not own such a queue: they
  borrow caller slices only until each flow-controlled transport write returns,
  and report partial progress when peer input interrupts duplex writes. Adding
  the same-named limit here would constrain caller chunk size rather than bound
  retained memory, so it is intentionally not exposed;
- `startResponse` returns a stateful `ResponseWriter` for server-side streaming
  bodies. Separate writes preserve flow-control backpressure, cumulative
  Content-Length is validated before each frame is sent, DATA FIN and trailers
  terminate exactly once, and dropping an unfinished writer sends
  RST_STREAM(CANCEL). This mirrors Hyper/h2's `SendStream` lifecycle in the
  blocking runtime rather than requiring callers to reach private frame APIs.
  Both response and request writers expose timeout/deadline variants for DATA
  writes and finishes plus `committedBytes()`: successful DATA bursts advance
  the cursor even if the later flow-control wait times out, while an invalid or
  expired deadline leaves frames, windows, and writer state untouched. Callers
  can therefore retry exactly the remaining suffix without duplicating bytes;
- aggregate and informational response writers require the peer request stream
  to remain active. Once a final response releases it, a second final or 1xx
  write returns `InvalidStreamId` without emitting bytes or reclaiming a stream
  slot, and the same connection can serve the next request. Both writers now
  expose timeout/deadline forms. One absolute timestamp spans final HEADERS,
  DATA and trailers, while an informational HEADERS write consumes that same
  caller-owned budget without ending the stream. Expired or non-awake budgets
  fail before HPACK or stream mutation; a blocked/partial header submission
  follows the existing connection-reuse safety boundary. Real blocked-socket
  tests cover both APIs, and the audited h2 interop server sends 103, 102 and
  the final 200 under one deadline. When that operation budget expires after
  committed HEADERS, aggregate response cancellation captures a separate
  bounded terminal budget so a writable connection can preserve its siblings.
  Already-captured terminal budgets retain their original expiry;
- application `sendResetStream` and `sendGoAway` calls now expose matching
  timeout/deadline forms. Deadline validation precedes stream release,
  Last-Stream-ID mutation and large debug-data allocation. A successful reset
  releases both local/peer stream ownership only after the complete RST_STREAM
  write; GOAWAY commits its non-increasing boundary only after the complete
  frame. Any attempted control-frame write failure keeps the conservative
  connection-unusable boundary because a partial frame prefix cannot be
  recovered. Real blocked-socket, allocation-failure and ordered
  RST_STREAM-before-GOAWAY tests cover the public APIs. The Hyper graceful-drain
  fixture uses one absolute deadline for GOAWAY plus the final response, while
  the h2spec adapter bounds its protocol-error GOAWAY;
- the remaining application control writers now follow the same contract:
  typed/raw PRIORITY_UPDATE, ORIGIN, ALTSVC, explicit WINDOW_UPDATE and
  `releaseReceivedCapacity` all expose timeout/deadline forms. ORIGIN/ALTSVC
  encode completely before transport submission; a failed speculative idle
  priority write removes its reservation; WINDOW_UPDATE rolls back the current
  connection/stream increment on failure. Multi-frame credit release uses one
  absolute timestamp instead of renewing it per `u31` chunk. Any attempted
  partial control write still forbids connection reuse. Blocked-socket tests
  cover every writer, invalid-clock tests prove pre-mutation failure, and a
  real connection verifies deadline-bound ORIGIN/ALTSVC metadata delivery;
- `startRequest` provides the client-side counterpart. `RequestWriter` accepts
  bounded or length-unbounded DATA chunks, request trailers and transactional
  length retries, remains responsible for cancellation after request-body FIN,
  and hands off exactly once to either aggregate or callback-streaming response
  receive. This matches Hyper's request `Body` → h2 `SendStream` ownership
  boundary without aggregating the upload first. If response HEADERS or a peer
  reset arrives while upload DATA is blocked on flow control, netz preserves
  the one owned application frame, reports partial write progress through the
  writer state, closes the request half and transfers the response to either
  receive mode instead of discarding it. The pending storage stays bounded to
  one frame because control returns to the caller immediately, paralleling
  Hyper's independently driven response future/body pipe;
- incremental HTTP/2 request starts now bound actual opening
  HEADERS/CONTINUATION output under `startRequestWithTimeout`/`WithDeadline`.
  Early-response request-half FIN output uses the same write budget and
  preserves `ResponseAvailable` plus committed-byte state if that FIN fails.
  `Connection.startResponse`, `ServerDuplexStream.startResponse` and
  `finishResponseHeaders` have matching timeout/deadline entry points, as do
  request/response `finishTrailers`, duplex `finishRequestTrailers` and
  `finishResponseTrailers`, and client `closeRequestAfterResponse`. Preparation
  failure before response HEADERS submission retains the admitted stream and
  live HPACK encoder for retry; a submitted-frame failure forbids parent reuse.
  Content-Length validation remains transactional, and successful duplex FIN
  or trailers release concurrency only after the other half has also ended.
  Response-head preparation lives in `runtime/response/start.zig`; the common
  early-response upload finish lives in `runtime/request/early_response.zig`.
  Real blocked-socket, allocator-failure and same-connection round-trip tests
  sit beside their modules, while the Hyper gate uses bounded request starts
  and streaming response HEADERS/DATA/trailers over h2c and verified TLS;
- an early response can finish with DATA or trailers before the server's
  `RST_STREAM(NO_ERROR)` stopping the unfinished request body reaches the
  client. Once the response owner has consumed `END_STREAM`, the connection
  frame router now recognizes that later reset as a race on an already-closed
  stream instead of handing it to the next request. A real two-request
  regression verifies the first response body and trailers and then reuses the
  same connection successfully; resets for active streams remain observable,
  while idle stream IDs are still left to the owning parser's protocol-error
  path rather than being mistaken for closed streams;
- `RequestWriter.beginDuplex` and `Connection.acceptDuplexRequest` transfer a
  stream to a single-owner step driver whose request and response halves close
  independently. Client response and server request events expose owned heads,
  DATA, trailers, FIN, informational heads and resets; DATA writes report the
  exact committed prefix when peer input interrupts flow-control progress. Both
  client request writes and server response writes now expose relative-timeout
  and absolute-deadline forms for single slices, parts, slice lists, and final
  DATA. Their cumulative committed-byte cursors also advance after a deadline
  expires following a successful flow-control burst, allowing exact suffix-only
  continuation without replaying bytes. The
  same owner alternates socket pumping and writes, avoiding a second reader,
  preserving HPACK/CONTINUATION state across bounded timeouts, and preventing
  the classic both-sides-waiting-for-window-credit deadlock. Existing aggregate
  and callback-streaming APIs retain their sequential behavior;
- `requestBatchInto` opens bodyless streams together, accepts response frames in
  any stream order, and returns owned responses in request order.
  `requestBatchWithInformationalInto` adds borrowed, ordered 1xx callbacks
  correlated by request index and stream ID; the body-bearing and streaming
  batch variants expose the same observer contract, and each stream keeps an
  independent bounded informational-response count;
- `requestBatchWithPerStreamDeadlines` keeps the same single-reader bodyless
  multiplexing while delivering each owned response or error through a stable
  request-index observer. An expired member receives only its own
  `RST_STREAM(CANCEL)`; already charged connection credit is restored, late
  DATA is discarded, late HEADERS still update HPACK, and a later-deadline
  sibling plus a following request reuse the connection. A stalled
  HEADERS/CONTINUATION chain remains fail-closed because HTTP/2 forbids every
  sibling frame until that connection-serial block terminates;
- `requestBodyBatchInto` extends that boundary to DATA. It transactionally
  stages every HPACK block, then sends application-sized DATA contributions
  round-robin without copying payloads. When all unfinished uploads are
  flow-controlled, the sole connection owner processes WINDOW_UPDATE and
  early response frames before resuming the exact unsent suffix. A complete
  early response is retained in its request-indexed result while sibling
  uploads continue, avoiding both response-queue overflow and half-duplex
  deadlock. The server counterpart,
  `readRequestBatchStreamingInto`, routes interleaved DATA by stream ID into
  callbacks, validates each Content-Length and owns each head/trailer set. Its
  timeout/deadline variants preserve one awake-clock budget across control
  traffic, every request HEADERS/CONTINUATION chain, interleaved DATA, trailers,
  and sibling completion. A timeout before any stream admission preserves the
  partial frame for retry; after admission, call-local request state cannot be
  reconstructed, so every admitted member is cancelled and the connection
  fails closed. A callback-originated `error.Timeout` remains an application
  rejection and does not poison the synchronized connection;
- `writeResponseBatch` validates and encodes a bodyless response set before one
  submission; a deep-cloned HPACK encoder is committed only after the wire
  write succeeds, so a failed batch cannot desynchronize compression state;
- `writeResponseBodyBatch` extends the server boundary to complete bodies that
  need not fit current connection and per-stream credit. It stages all HPACK
  state and allocation before wire I/O, borrows payloads, submits each stream's
  application contribution round-robin, and pumps WINDOW_UPDATE while every
  unfinished stream is blocked. The scheduler rotates its starting stream so a
  small connection update cannot repeatedly favor stream zero. The
  corresponding `requestBatchStreamingInto` client path demultiplexes
  interleaved DATA by request index, continuously returns flow credit,
  validates each declared length, and retains only owned response metadata
  rather than a batch-sized body aggregate;
- `serveRequestBatchConcurrent` provides a bounded server-side handler batch.
  The connection owner reads the declared number of complete requests, starts
  each handler as its request becomes available, and writes responses in
  handler-completion order. Workers never access the connection: one owner
  retains frame-reader, HPACK and socket-write ordering, and each owned request
  remains alive until its response is submitted so response slices may borrow
  request storage. A handler failure resets only that stream with
  INTERNAL_ERROR, does not consume the peer-protocol-error reset budget, and is
  returned by input index. A handler's accidental 100-199 final response is
  instead replaced by a bodyless final 500 and reported as `InvalidStatus` in
  that request's result slot; successful siblings and later
  requests remain usable. Calls require an idle server-side request set, and a
  batch larger than the locally advertised SETTINGS_MAX_CONCURRENT_STREAMS
  limit is rejected before allocation or I/O. While handlers run, the owner
  races completions with one connection read, handles PING and other
  connection-control frames immediately, and retains application frames in a
  bounded wire-ordered queue. Cancellation preserves partial HTTP/2 frames and
  partial TLS records, so a trickled frame cannot delay an already-complete
  handler and canceling the read cannot desynchronize the encrypted stream.
  Real same-connection tests block `/slow`, require the later `/fast` response
  first, acknowledge a PING with a later request already on the wire, preserve
  that request for the next serve call, exercise partial-frame cancellation and
  stream-local handler failure, and then complete another request. The checked-in
  Hyper client repeats fast-before-slow over both h2c and TLS with its one-second
  keep-alive enabled. This is bounded aggregate admission, not Hyper's
  continuously accepting per-stream service executor: responses begin only
  after the declared request batch has been read, and CONNECT tunnels remain on
  their dedicated ownership APIs;
- large batch header blocks retain normal HEADERS/CONTINUATION framing.

### HTTP/2 constrained-window parallel responses

The max-window Hyper workload does not exercise response backpressure. A
checked-in companion harness therefore uses the same Hyper revision through a
local path dependency without modifying `~/Work/hyper`. Both peers run ten
bodyless requests, wait until all ten handlers exist, then concurrently stream
1 MiB per response with a 16-KiB maximum DATA frame size, an 8-KiB stream
window and the RFC default 65,535-byte connection window. Both clients drain
all response bodies concurrently. The current netz benchmark uses zio through
`std.Io` and runs its server as a `std.Io.async` task; historical timings below
were captured with `std.Io.Threaded`.

```sh
taskset -c 0 zig build bench-http2-flow -Doptimize=ReleaseFast -- \
  --warmup=5 --iterations=20
taskset -c 0 tools/bench_hyper_http2_flow.sh \
  --warmup=5 --iterations=20
```

2026-08-19 ranges, each from five CPU-0-pinned process runs:

```text
netz:  7.367-7.447 ms/10-stream batch
       1,342-1,357 body MiB/s
hyper: 10.192-10.379 ms/10-stream batch
       963-981 body MiB/s
netz is about 1.37-1.41x faster per batch
```

With automatic Date generated by the product path, three alternating
CPU-0-pinned runs on 2026-09-04 measured netz at 7.586-7.660 ms/batch
(1,305-1,318 MiB/s) and Hyper at 10.155-10.196 ms/batch
(980-984 MiB/s), a 1.33-1.34x latency advantage. An additional alternating
short-run A/B against the saved pre-change netz binary measured 7.487 ms median
with automatic Date versus 7.482 ms with the former fixed field, a 0.07%
difference inside normal run noise.

This evidence covers normal WINDOW_UPDATE-driven completion and round-robin
progress. End-to-end tests separately verify a member-stream reset is observed
while the server is blocked on response credit. It remains one synchronous
loopback shape, not a claim about all priorities, cancellation races or network
conditions.

The runtime also exposes opt-in `Limits.adaptive_window`, with a configurable
`adaptive_window_max` (16 MiB by default), for the receive side of either role.
It follows Hyper's BDP policy without floating-point or estimator allocation:
DATA starts a reserved-namespace PING sample, a matching ACK grows the target
when the sampled bytes reach two thirds of the previous estimate, and stable
samples progressively back off probe frequency. Connection growth is sent as
WINDOW_UPDATE and stream growth as SETTINGS_INITIAL_WINDOW_SIZE. SETTINGS are
serialized: growth measured before the initial or previous SETTINGS ACK is
max-coalesced, and existing plus future receive-stream windows switch together
only after the combined wire write succeeds. Stale/unrelated PING ACKs cannot
mutate the estimator, and public PING APIs reject the internal namespace.
DATA receive accounting now distinguishes an uncommitted local debit from
credit already granted by a successful adaptive control write. Once DATA
creates room for a queued WINDOW_UPDATE/SETTINGS grant, a later frame-budget
failure must not restore the old debit on top of that peer-visible credit.
At the 31-bit window maximum, that former rollback overflowed and reached an
unreachable error path instead of returning the terminal GOAWAY. The shared
receive transaction in `src/http2/runtime/flow/data.zig` now retains committed
accounting while ordinary pre-grant errors, deferred grants and partial control
write failures preserve their previous local-window rollback. Regression cases
decode the actual WINDOW_UPDATE, SETTINGS and ENHANCE_YOUR_CALM GOAWAY,
including a deferred grant blocked by a sibling's maximum window and a partial
wire write. A valid small DATA frame also proves the automatic frame budget
uses the newly committed adaptive target, so moving this boundary does not
reject data that became eligible after window growth.
The focused HTTP/2, HTTP2 and RFC 8441 Debug gate passes 643/643 tests;
public-module checks pass 2/2.

Both flow harnesses accept `--adaptive` and, like Hyper's public builder,
override fixed-window arguments with 65,535-byte stream and connection starting
windows. Their same-process topology, body, parallelism, warmup, measurement,
checksum, TCP_NODELAY and CPU placement are otherwise matched. The netz
harness uses a measurement-external in-process semaphore after the last response,
so its server cannot race client-side final flow-control writes without adding
PING traffic to the measured wire shape. A 40-process stress run completed
without a premature close. Five alternating CPU-0-pinned ReleaseFast runs on
2026-09-03, each with ten parallel 1-MiB responses, five warmups and twenty
measured batches, produced 2.687-3.056 ms/batch for netz (2.714 ms median) and
5.137-5.325 ms/batch for Hyper (5.261 ms median): netz was 1.94x faster at the
median. Every run verified the same 262,144,000-byte checksum. Three telemetry
runs used 1,623-1,630 netz allocations and 1,288,070 peak live bytes versus
35,999-36,319 Hyper allocations and 1,383,265-1,522,926 peak live bytes. Netz
therefore used about 95.5% fewer allocation calls, 99.4% fewer cumulative
allocated bytes, and 6.9-15.4% less peak live memory; its 1,162,243-byte
pre-teardown live count was 8.4% higher than Hyper's 1,072,615 bytes. These are
matched loopback workload results, not universal throughput or memory claims.

### RFC 9218 priority-aware response scheduling

HTTP/2 and HTTP/3 use the same Structured Fields Dictionary parser for both
Priority metadata and decoded PRIORITY_UPDATE values. Quoted strings, inner
lists and item parameters belonging to unknown extensions cannot introduce
fake urgency or incremental members. Duplicate keys use their final typed
value, while valid leading-zero integers and signed zero retain their numeric
meaning. Unknown types and out-of-range values use RFC 9218 defaults.
Dictionary OWS accepts HTAB at permitted separators; tabs inside strings or
inner lists remain invalid. `Priority.parse` yields defaults for malformed
dictionaries, while HTTP/2 PRIORITY_UPDATE retains strict rejection through
`Priority.parseStrict`.
Real TCP cases compare request metadata and control updates, and HTTP/3 cases
verify the same values through QPACK decoding, control-state cloning and
request lifecycle admission.
Priority metadata is advisory in both protocols. Invalid Dictionary syntax
discards the complete scheduling hint without rejecting an otherwise valid
request, response or trailer; the original field values remain available to
applications and intermediaries. Repeated Priority field lines are interpreted
in order as one Dictionary, so later duplicate members replace earlier values
while unrelated members remain in effect. This parsing uses constant auxiliary
space and rejects members split across field lines, as permitted by RFC 8941.
HTTP/2 PRIORITY_UPDATE still takes precedence over request metadata, and its
strict malformed-frame policy remains separate from advisory header handling.
TCP aggregate and streaming tests plus protected HTTP/3/QPACK cases verify
multiple fields, whole-hint invalidation, continued sibling progress and normal
HTTP field and Content-Length validation.

RFC 9218's priority-ignore policy also applies to inbound HEADERS and
PRIORITY frames. A server honors the client's initial
`SETTINGS_NO_RFC7540_PRIORITIES=1`, and endpoints configured to ignore legacy
signals skip their dependency and weight semantics. Frame layout, priority
field length, padding, CONTINUATION ordering and HPACK validation remain
enforced. The ordinary parser retains RFC 7540 self-dependency validation for
callers that still use that priority model.
Real TCP regressions cover both sources of the ignore policy, padded and
fragmented requests and responses, aggregate and duplex reads, server push,
and graceful-shutdown preadmission. Each response path completes a later
request using the same HPACK dynamic table, while the modern Priority field
continues to determine request urgency and incremental behavior.

When `SETTINGS_NO_RFC7540_PRIORITIES=1` is enabled, the same flow-controlled
batch writer now applies the Priority request field and later
`PRIORITY_UPDATE` signals to DATA selection:

- the lowest urgency that currently has both connection and stream credit is
  selected first;
- non-incremental responses at that urgency complete one at a time in ascending
  stream-ID order;
- incremental responses at that urgency share each application-chunk pass and
  rotate their starting stream;
- a high-urgency stream with zero stream credit does not idle usable
  connection credit that a lower-urgency stream can consume;
- priority is re-read each pass, so an update received while the writer pumps
  WINDOW_UPDATE can affect the next DATA burst.

The ordinary benchmark path remains round-robin so the Hyper comparison above
keeps its previous equal scheduling shape. An opt-in internal workload uses one
urgency-0 non-incremental stream, four urgency-2 incremental streams and five
urgency-5 incremental streams:

```sh
taskset -c 0 zig build bench-http2-flow -Doptimize=ReleaseFast -- \
  --priority --parallel=10 --body-bytes=1048576 \
  --stream-window=8192 --connection-window=65535 \
  --warmup=2 --iterations=5
```

Two sets of three CPU-0-pinned 2026-08-19 runs:

```text
7.880-8.015 ms/10-stream batch
1,247-1,268 body MiB/s
```

This is an internal overhead/repeatability baseline, not a cross-stack ratio.
The audited Hyper dependency, h2 0.4.15, queues streams without RFC 9218
urgency/incremental state and therefore cannot run an equal semantic workload.
End-to-end tests prove non-incremental stream-ID order, incremental sharing,
Priority-header ordering, PRIORITY_UPDATE precedence, and use of lower-urgency
connection credit while a more urgent stream has no stream credit.

All three HTTP versions share an explicit, bounded Content-Encoding layer for
aggregate responses. It parses repeated and comma-combined coding fields,
reverses stacked encodings, and supports gzip, RFC 1950 `deflate`, Brotli, and
Zstandard through Vort. Allocating and two-workspace caller-buffer variants
apply the decoded-size ceiling to every intermediate layer. The helper leaves
wire headers and encoded response ownership unchanged, avoiding the hidden
automatic-transform semantics that often complicate pooling and cache logic.
Single-layer streaming decoders report exact consumed/produced prefixes under
arbitrary input fragmentation and output backpressure, enforce independent
encoded/decoded byte ceilings, and require explicit EOF finalization so
truncation cannot be mistaken for a temporarily incomplete body.
The unified H1/H2/H3 `http.OwnedResponse` and its redirected wrapper now
forward `contentEncoding`, `decodeContentAlloc`, and `decodeContentInto`
directly to the selected protocol response. Repeated/stacked field parsing,
per-layer size limits, encoded response ownership, and caller-buffer scratch
semantics therefore remain identical without requiring callers to switch on
the negotiated protocol. Decoding stays explicit: pools still preserve exact
wire headers and bodies instead of silently rewriting cache or validator
semantics.

Response decoding now retains whether the originating request permits content.
HEAD, successful traditional CONNECT, 1xx, 204 and 304 responses keep their
Content-Encoding and representation-length metadata while allocating and
caller-buffer decode helpers return the empty application body. Their streaming
decoder factories likewise finish without constructing an inflater. Ordinary
empty gzip GET representations still fail the normal truncation checks.
HTTP/2's aggregate, body-bearing and independently-deadlined batch completion
paths also validate the actual empty body separately from a HEAD/304
Content-Length, and omit representation-only lengths from body-size limits.
Regressions retain Content-Length 123 under a one-byte body budget across seven
live HTTP/2 receive shapes, check H1 pipeline boundaries and H1/H3 response-head
decoder factories, and preserve the encoded GET failure control. The same
request semantics move with HTTP/3 shared-pool/redirect and push aggregation.
HTTP/1 response-head parsing now applies RFC 9112 section 6.3's bodyless
precedence before interpreting Content-Length or transfer-coding metadata.
Invalid, overflowing or conflicting lengths cannot move the known head-only
boundary; a valid representation length remains available to callers.
Streaming HEAD/204/304 responses preserve subsequent pipelined responses under
both one-byte and coalesced reads. Successful CONNECT leaves its first tunnel
bytes intact even with unusable framing fields, including HTTP/1.0 responses.
Ordinary GET and unsuccessful CONNECT retain strict body-framing validation.

The same response surface now exposes zero-allocation `headers()` and
`trailers()` iterators, plus case-insensitive `headerValues()` and
`trailerValues()` filters and first-value lookup. They retain field-section
order and duplicates such as multiple `Set-Cookie` or `Link` values, preserve
HTTP/1's original field-name spelling, and map the peer's HPACK/QPACK
Never-Indexed bit into the common field descriptor. Iterators contain only
borrowed field slices—not a copied owned response—and become invalid at the
response's existing deinit boundary. This closes the unified equivalent of
Hyper/http's `HeaderMap::iter`, `get_all`, and body-trailer access without a
temporary allocation or comma-joining fields whose grammar forbids it.
That complete repeated-field surface now feeds a protocol-neutral, explicit
`http.CookieJar`. It implements the December 2025 RFC6265bis-22 user-agent
algorithm rather than the stricter server grammar: CTLs and the 4,096-byte
name/value ceiling fail closed while legacy non-token values remain
interoperable; Max-Age overrides Expires and both are capped at the recommended
400 days. Deep-owned cookies retain host-only versus Domain identity, default
and explicit Path, Secure/HttpOnly, SameSite Strict/Lax/None/Default (including
the bounded Lax-allowing-unsafe window), case-insensitive prefix enforcement,
secure-cookie overlay protection, creation/access order, persistent/session
state, and deterministic bounded eviction. Domain cookies are disabled by the
secure default until an application explicitly accepts unchecked matching or
installs an up-to-date Public Suffix callback. The jar renders one ordered
Cookie value into caller or allocator storage without changing the underlying
pooled response. Its redirected-response entry point uses the owned
`final_uri`, preventing a cross-origin chain from storing state against the
initiating URI. `zig build interop-http-cookie-curl -Doptimize=ReleaseFast`
independently matches curl 8.5/libcurl's repeated Set-Cookie, default/explicit
Path, and ordinary/deep request ordering. It now also imports curl's generated
Netscape file into Netz and exports Netz state back through curl, requiring
identical Cookie values in both directions. A fresh 2026-11-01 run repeated
that live/import/export parity with ordinary `docs=two; root=one` and deep
`deep=three; docs=two; root=one` ordering; see
`docs/evidence/http_cookie_curl/2026-11-01.json`.
The current `draft-ietf-httpbis-layered-cookies` storage algorithm is also
implemented for `__Http-` and `__Host-Http-`: both require a secure origin plus
Secure and HttpOnly, while the Host form additionally requires host-only state
and an explicit `Path=/`. Prefix recognition follows the algorithm's
byte-lowercased comparison, and an empty-name/value-only cookie beginning with
any reserved prefix is rejected regardless of attributes. The same invariants
are enforced transactionally during binary snapshot and Netscape/curl restore,
so persistence cannot bypass live Set-Cookie policy. Focused tests cover mixed
case, missing attributes, Domain/Path violations, non-HTTP APIs, full snapshot
round trips, invalid lossy imports, and RFC 9220 request/response CookieJar
integration; cleartext RFC 8441 also proves a valid secure Host-Http cookie is
not emitted.
CHIPS `Partitioned` is implemented as a true compound storage key rather than
an ignored extension attribute. `CookiePartitionKey` carries a caller-supplied
schemeful top-level site plus Chrome's cross-site-ancestor bit; Netz validates
and canonicalizes the HTTP(S) site but deliberately requires the application
to resolve its registrable domain with a current PSL. Partitioned Set-Cookie
requires Secure and an explicit StoreContext key. Cookies with identical
name/domain/host-only/path coexist across keys, replacement/deletion and secure
overlay checks remain inside one partition, and retrieval emits only the
matching partition alongside ordinary unpartitioned cookies. A separate
configurable per-domain/per-partition limit defaults to 50, while the global
Jar bound still caps adversarial partition proliferation. The independent
CHIPS-recommended logical name+value budget defaults to 10 KiB per
domain/partition; deterministic oldest-access eviction applies after both new
stores and size-growing replacements, while other partitions and ordinary
cookies remain untouched. Snapshot restore rejects an over-budget partition
transactionally rather than silently evicting persisted state. Snapshot v2 retains
the complete key and reads unpartitioned v1 files; Netscape/curl export omits
partitioned state instead of unsafely flattening it. Tests cover key
canonicalization, ancestor-bit isolation, same-name replacement/deletion,
independent eviction, invalid/missing keys, v1 migration, v2 round trips and a
real RFC 9220 Partitioned request/Set-Cookie exchange.
Persistent state has two deliberately separate contracts. The full binary
snapshot preserves SameSite, host-only identity, creation/access order,
HttpOnly/Secure, absolute expiry and path/domain bytes; it excludes session and
already-expired cookies, carries a version plus CRC32, rejects duplicates and
current capacity/domain-policy violations transactionally, and caps restored
lifetime under the active policy. File helpers write mode 0600, fsync the
temporary inode, atomically replace the destination, and sync the parent
directory through the same internal durability primitive used by MQTT. CRC32
is corruption detection rather than authentication, and neither binary nor
text persistence encrypts Cookie secrets; at-rest confidentiality remains an
application/filesystem responsibility.
Netscape/curl text cannot represent SameSite or original timing, so every
`*NetscapeLossy` call requires `acknowledge_metadata_loss=true`; HttpOnly's
`#HttpOnly_` convention, host-only/Domain, Path, Secure, expiry, empty names,
and optional session cookies remain interoperable.
The shared `fuzz-parsers` target also sends every bounded arbitrary input
through Set-Cookie parsing, deep-owned storage, URI matching, caller-buffer
Cookie rendering, binary snapshot restore, lossy Netscape restore, and
teardown; its structured corpus includes persistent, Secure, HttpOnly,
SameSite, Path, binary-magic, and cookies.txt inputs.
`http.CookieSession` then composes that jar with the existing unified Pool
without copying its redirect implementation. Its adapter derives one
Never-Indexed Cookie field immediately before each hop, commits that hop's
Set-Cookie fields before Location processing, and recomputes state for the new
URI. Caller Cookie/Cookie2 fields are rejected instead of ambiguously merged;
cross-origin Authorization and client identities still follow the existing
redirect policy, while Cookie state remains host/domain/path scoped. The same
absolute deadline continues through pool admission, DNS/TCP/TLS or QUIC,
stale retry, every redirect, and the final response. Real H1 coverage proves
an unsafe cross-site POST withholds Lax state, the 302 rewrite to GET makes it
eligible on the next reused connection, an intermediate cookie is applied,
and a later cookie is retained for the third request. H2 coverage verifies the
derived field reaches the peer with HPACK Never Indexed. A two-origin H1 test
proves A's host-only Cookie and Authorization do not reach B while B's cookie
is stored only for B.

## Current feature comparison

The native vail-backed TCP transports now negotiate TLS 1.2 and TLS 1.3 with
an explicit version policy. TLS 1.2 is limited to ECDHE+AEAD, requires Extended
Master Secret and secure-renegotiation signaling, and is covered by HTTP/1 and
HTTP/2 application round trips; QUIC/HTTP/3 remains TLS 1.3-only by protocol.
The versioned stream server emits RFC 8446's compatibility ChangeCipherSpec
between its cleartext ServerHello and encrypted TLS 1.3 flight. Modern
OpenSSL/rustls/Vail clients ignore it, while Zig 0.16's standard TLS client uses
it to activate pending handshake keys; HTTP/1 graceful shutdown, response-head
timeout, and CONNECT-tunnel tests cover that cross-stack boundary.
TLS 1.2 client-certificate selection honors CertificateRequest certificate
types, signature algorithms, and acceptable CA distinguished names; P-521 is
advertised by compatible servers, while a client with no suitable identity
sends the required empty Certificate message instead of aborting locally.
`zig build interop-tls12-client-auth-openssl -Doptimize=ReleaseSafe` verifies
both branches against an independent OpenSSL server: a matching CA receives
the configured certificate, while an unmatched CA completes optional mTLS
without one. Servers validate the client's CertificateVerify algorithm against
the same list emitted in CertificateRequest.
The corresponding `interop-tls13-client-auth-openssl` gate applies the same
matching/unmatched CA selection check to TLS 1.3; its parser retains the
CertificateRequest CA vector instead of treating it as syntax-only data and
ignores unknown extensions while rejecting duplicate types across the complete
16-bit namespace without an arbitrary count ceiling and preserving strict
validation of known ones. Repeated entries inside TLS 1.2/1.3 ClientHello and
TLS 1.3 CertificateRequest signature-algorithm vectors remain acceptable as RFC
5246 and RFC 8446 permit. A present certificate-authorities extension must
contain at least one non-empty DistinguishedName; omitting it expresses no CA
restriction. TLS 1.3 OID filters are available to servers and constrain client
leaf selection for the RFC-defined Key Usage and Extended Key Usage OIDs;
duplicate recognized OIDs, malformed recognized values, and
anyExtendedKeyUsage requests are rejected, while unrecognized OIDs are ignored.
The standard empty status-request signal is retained for client-certificate
selection; non-empty forms and recognized extensions placed illegally in
CertificateRequest are rejected, while genuinely unknown extensions remain
forward-compatible. Client identities can attach a leaf or per-entry OCSP
staple; the client sends it only after that request, and the server rejects an
unsolicited response while forwarding requested responses to its trust verifier.
The server preflights every CertificateRequest field and nested vector length
before emitting ServerHello, so invalid authentication configuration cannot
leave a partial flight. Initial-handshake CertificateRequest messages must carry
an empty request context in both client and server paths.
The same stream layer exposes RFC 5077 TLS 1.2 stateless tickets and explicit
resumption status. HTTP/1 and HTTP/2 pools keep separate bounded TLS 1.2 and
TLS 1.3 identity-and-port scoped ticket caches: each concurrent handshake
receives an owned clone, new tickets replace old state securely, expired
entries are pruned before dialing, and zero cache capacity explicitly disables
retention. HTTP/1 keeps its standard-library TLS path by default and selects
the versioned Vail path with `client_pool.Options.vail_tls`; HTTP/2 already uses
that versioned path.
`zig build interop-tls12-ticket-openssl -Doptimize=ReleaseSafe` verifies both
directions at a process boundary: OpenSSL resumes a ticket issued by the netz
server, and the netz HTTP/1 client resumes a ticket issued by `openssl
s_server` before completing another request.
The versioned stream API also supports RFC 8446 TLS 1.3 PSK-DHE resumption.
Clients retain the newest authenticated post-handshake NewSessionTicket with
its resumption secret, server identity, ALPN, cipher hash and ticket age;
ticket extension parsing covers the complete 16-bit namespace, rejects
duplicates, recognized misplaced extensions and the RFC-forbidden 65,535-byte
extension vector, while ignoring genuinely unknown extensions;
the stream-TLS codec preserves the server's exact RFC 8446
`max_early_data_size`, including finite and zero values, rather than imposing
QUIC's sentinel rule;
zero-lifetime tickets are consumed and discarded without replacing an existing
cache entry or failing the established HTTP connection; client caches, PSK age
validation and server keyrings all reject a ticket at the exact advertised
lifetime boundary rather than one unit later; an otherwise valid PSK may resume
under another cipher suite using the same transcript hash, but 0-RTT is rejected
unless the ticket's original cipher suite and ALPN context both match;
servers issue a fresh stateless ticket after full and resumed handshakes and
fall back to certificate authentication when an opaque ticket is invalid.
The version-specific and unified HTTP pools collect those post-handshake
tickets after response traffic and automatically resume after idle eviction or
non-reusable connection retirement. The unified cache additionally keys
entries by negotiated ALPN so tickets for `h2`, `http/1.1`, and legacy no-ALPN
HTTP/1 cannot replace one another; forced-retirement tests cover TLS 1.2 and
TLS 1.3 independently.
`zig build interop-tls13-ticket-openssl -Doptimize=ReleaseSafe` verifies both
endpoint-role directions against OpenSSL, including an HTTP/1 request after
the resumed handshake. The existing TLS 1.2 gate remains separate.

The shared `http.Client`/`http.Pool` layer now fills the product-level boundary that Hyper
deliberately leaves to hyper-util/reqwest: it opens TCP once, offers
`h2,http/1.1` in one certificate-verified handshake, inspects the authenticated
ALPN result, and transfers the same TLS connection into the selected netz H1
or H2 state machine. Cleartext selection remains explicit because there is no
ALPN signal. Common owned responses retain their concrete protocol while
exposing status, body and case-insensitive header lookup; common requests map
fields through fixed stack storage with exact overflow allocation. Redirects
can move from H1 to H2 across origins under one deadline and the existing
credential, body replay, downgrade and client-identity rules. A dedicated
Hyper/rustls process gate independently selects only `http/1.1` and only `h2`;
netz sends two URI requests through the authority-keyed negotiated pool in
each arm, verifies one initial miss plus one idle reuse and one live connection,
and reports the zio/Hyper-Tokio runtime identities. The same pool applies one
absolute deadline across FIFO admission, DNS/TCP, TLS, H2 SETTINGS, stale
idempotent retry and the complete response; its total bound includes idle,
leased and connecting sockets. Per-origin/global idle limits, true global LRU,
monotonic expiration, allocation-free FIFO anti-barging and close wakeups share
the already-audited pool primitives rather than creating a third approximate
implementation. Local TLS coverage also follows a pooled redirect from an
already-negotiated H1 origin to an already-negotiated H2 origin without opening
either connection again.
With explicit QUIC/TLS options, that pool now also consumes authenticated
H1/H2 Alt-Svc advertisements and publishes H3 responses through the same owned
protocol/status/header/body surface. A real H2-to-H3 regression requires one
TCP discovery request followed by two requests on one QUIC connection. A
separate silent-UDP regression proves one unchanged deadline spans the H3
attempt and H1 fallback, repeated advertisements preserve failure backoff, and
POST is never replayed after an ambiguous H3 failure while GET may safely
fallback. H3 remains opt-in so the unified layer never invents a weaker
certificate policy when the caller configured only the TCP TLS backend. The
exclusive and unified H3 pools now also consume RFC 9412 for safe idle
connection coalescing: another HTTPS origin must be explicitly present in the
peer Origin Set and the retained authenticated leaf must cover its DNS name or
exact IP subjectAltName. A public-key pin alone is not treated as hostname
authority, and resumed connections without a retained certificate fail closed
for cross-origin reuse. The connection's initial origin key remains stable
while a coalesced lease separately owns its request origin, so per-origin idle
limits, SETTINGS observation, and later release do not silently rebind the
authenticated connection. A 421 response removes the request origin before
release; the original origin remains reusable, while another attempt to the
excluded origin creates a new connection unless a later ORIGIN frame re-adds
it. One real H3 matrix proves matching-certificate reuse, certificate-mismatch
isolation, 421 exclusion, original-origin recovery, and an early-capable
cross-origin idle hit that remains 1-RTT. A separate unified test performs H2
Alt-Svc discovery for two different HTTPS origins and requires both H3 requests
to complete through one QUIC accept. Its optional early-data policy likewise
stays above Hyper's scope: netz requires
origin-scoped remembered H3 SETTINGS plus an origin+ALPN ticket, uses 0-RTT
only for newly created safe-method connections, keeps idle reuse on 1-RTT,
supports per-request opt-out, and reports TLS rejection or 425 retry through
the common owned response. Cross-origin redirects are excluded. H3
NewSessionTicket CRYPTO is collected opportunistically while response traffic
is already being pumped, with bounded reassembly and no extra wait for servers
that send no ticket. Its
exclusive QUIC backend retains separate explicit total/idle caps from the TCP
pool, while the unified owner now also supplies one move-stable cross-transport
budget. Opt-in `max_total_connections` counts TCP and QUIC idle entries, leases,
and in-progress connection attempts together; zero preserves the existing
independent-backend limits. Both backends reserve only for a genuinely new
connection, transfer the reservation across same-backend idle displacement,
and release it on connector failure, non-reusable completion, idle eviction,
expiry, or close. A shared allocation-free FIFO carries the original absolute
deadline, pool close wakes both local and global waiters, and
`totalConnectionCount` / `totalWaitingCount` expose exact aggregate state. A
new H3 connection that finds the budget full may additionally retire the oldest
idle TCP entry and atomically reuse its capacity; a later TCP origin can
symmetrically retire the oldest idle H3 entry. Reclaim callbacks run without the
budget mutex, and the TCP-to-H3 direction drops the TCP mutex before checking
that it still owns the shared FIFO head, avoiding a cross-pool lock cycle or
late-caller barging. A real TLS/QUIC regression holds the sole budget slot in
the discovery TCP connection, migrates the next Alt-Svc request to H3, then
migrates back to a second TLS/TCP origin under the same cap of one. Each stage
verifies the inactive backend count is zero, the active/aggregate counts are
one, and failure backoff remains clean. Independent H3-pool coverage verifies
ordinary FIFO waiter cleanup when no reclaimable peer entry exists.
Cross-origin pooled redirects now also isolate caller-provided resumption
inputs rather than relying only on cache keys: TCP acquisition clears explicit
TLS 1.2/1.3 tickets, while Alt-Svc H3 requires a redirect-aware connector and
the default implementation clears QUIC resumption sessions/server IDs,
address-validation tokens, early data, deterministic random/key inputs and
client identity unless policy explicitly allows it. Custom H3 connectors fail
closed when they omit that hook.

| Area | netz | hyper |
| --- | --- | --- |
| Unified H1/H2 client and pool selection | One TLS connection offers `h2,http/1.1`, adopts the authenticated transport into the selected runtime, exposes explicit cleartext prior knowledge, common requests/responses, whole-operation deadlines and cross-protocol redirects; the bounded authority pool retains that negotiated connection, provides FIFO capacity waits, LRU/idle lifecycle, stale-idempotent retry, and origin/ALPN-isolated TLS tickets; independent Hyper/rustls ALPN arms verify one pool miss plus one reuse on one connection | Core `client::conn` intentionally exposes separate low-level H1/H2 handshakes and delegates connecting/pooling to hyper-util or higher-level clients |
| HTTP/1 client/server | Backend-neutral `std.Io`, native TLS 1.3 client/server, persistent/pipelined serving, bounded concurrent TCP/Unix/TLS listeners, long-running supervisors with cancellation plus accept/connection error policy, configurable DNS/TCP connect, TLS handshake, and caller-owned absolute per-request-head deadlines over TCP/TLS, stateful fixed/chunked writers, client/server Expect/100-continue, observable bounded informational responses, and callback-streaming fixed/chunked/close-delimited readers. A caller-owned request deadline preserves a partial head for an explicit later retry, while configured Slowloris protection retains its fail-closed connection policy. Aggregate request/response transport errors retire the connection after validation but before any possible reuse, including automatic 100, CONNECT/Upgrade, and coalesced or borrowed response batches; deterministic preflight failures remain retryable. Successful CONNECT and generic Upgrade handoffs permanently exit HTTP framing on both endpoint roles, so a pool closes the handed-off socket instead of returning it to idle reuse. Forward-proxy APIs add persistent absolute-form HTTP requests and deadline-bounded HTTPS CONNECT plus origin TLS without leaking proxy headers into the tunnel. One-shot URI clients add bounded RFC 3986 redirects, method/body replay policy, cross-origin credential isolation, downgrade protection and one whole-chain deadline for direct or proxy routes. A thread-safe bounded HTTP/HTTPS client pool reuses eligible idle connections per scheme/authority, exposes exclusive leases for streaming APIs, caps the combined idle/leased/connecting population, reports that live count, and offers relative/absolute FIFO capacity waits with wakeups on release, failure, eviction and close. It also enforces a monotonic idle timeout, evicts least-recently-used idle entries, discards non-reusable responses, and retries a stale reused connection once only for idempotent methods. Certificate-verified HTTPS interop with Hyper is exercised in both endpoint roles; installed curl 8.5.0 also verifies the production server over cleartext and certificate-verified TLS with exact request/response and persistent reuse checks | Async runtime integration, mature ecosystem and generic Body polling; its server header-read timeout has equivalent absolute per-head semantics |
| HTTP/1 strictness | Case-sensitive RFC token methods, including allocation-free borrowed extension methods and registered QUERY safety/idempotency; Host/authority, TE/CL, CONNECT/HEAD/status body semantics, trailers, 100-continue only after complete request-head/framing validation, ordered 1xx observation and bounded interim chains | Mature RFC behavior and broad production use |
| HTTP/2 | Prior-knowledge TCP/Unix client/server, h2c Upgrade, and native TLS 1.3 client/server with mandatory `h2` ALPN, optional/required client authentication, and separate resolved-address plus TLS-host/authority connection; configurable DNS/TCP connect budgets; symmetric single-connection `serveConnection` helpers plus bounded concurrent and long-running supervised TCP/Unix/TLS serving; one-shot h2c/TLS URI clients with bounded RFC 3986 redirects, method/DATA/trailer replay policy, cross-origin credential isolation, downgrade protection, final-URI metadata and one whole-chain deadline; an authority-keyed, total/idle-bounded exclusive connection pool for cleartext and verified TLS that reuses HPACK state, offers FIFO timeout/deadline capacity waits, retries a stale reused socket once only for idempotent methods, discards GOAWAY, active-stream and push-capable connections, and multiplexes same-origin URI batches through one lease with caller-order response correlation plus full-duplex round-robin body uploads and terminal request trailers; a single-owner `SharedDispatcher` plus cloneable bounded `SharedSender` handles coalesce bodyless, body-bearing, and trailer-bearing commands with independent deadlines, stopping/resetting only expired stream cursors and committing trailers only for survivors without racing HPACK or the frame reader; HPACK, bounded ordered informational callbacks, push, priorities, fixed or opt-in BDP-adaptive receive flow control, graceful GOAWAY draining, public Last-Stream-ID retry classification, tunnels/RFC 8441, explicit absolute-deadline PING round trips, and single-reader inactivity-aware keep-alive cycles with active/idle policy; certificate-verified TLS interop with Hyper/h2 is exercised in both endpoint roles, including redirects, 1xx, push, and push opt-out. Separate curl 8.5.0/nghttp2 1.59.0 and nghttp2 1.70.0 clients verify h2c/TLS requests, response headers/bodies, distinct streams on one connection, certificate trust, and TLS ALPN | Tokio h2 integration and production client/server, including cloneable send handles, automatic BDP-adaptive receive flow control and background keep-alive interval/timeout/idle policy |
| HTTP/1 direct pipeline sample | 0.711-0.752 us/request pinned | 0.836-0.866 us/request pinned |
| HTTP/1 fixed 1-MiB duplex | 268.72-270.10 us/op pinned | 288.61-293.14 us/op pinned |
| HTTP/1 chunked 1-MiB duplex | 284.04-286.06 us/op pinned | 414.64-417.45 us/op pinned |

With server push disabled, a structurally valid peer PUSH_PROMISE is a
connection-level RFC 9113 protocol error in every aggregate, streaming, and
batch response path. Netz emits `GOAWAY(PROTOCOL_ERROR, "push-disabled")`,
returns the existing `InvalidFrame` API error, and prevents the connection from
being reused. The real h2c regression observes the exact wire error.

HTTP/1 method parsing and writing now follow RFC 9110 section 9.1's complete,
case-sensitive `method = token` grammar instead of rejecting every method
outside a fixed enum. Registered methods retain tagged fast paths, including
QUERY's safe/idempotent classification, while extension methods borrow their
wire or caller storage and remain conservatively unsafe and non-idempotent.
Malformed tokens are rejected before output, and lowercase spellings such as
`head` remain extensions rather than accidentally receiving HEAD response-body
semantics. Unit and real TCP client/server tests cover the full token alphabet,
invalid bytes, exact serialization, and end-to-end PURGE handling, matching
Hyper's `Method::from_bytes` capability without adding parse-time allocation.
The bidirectional Hyper process gate sends PURGE in both directions over
cleartext and certificate-verified TLS, verifies the exact case-sensitive
method and target at the independent peer, sends it on an already reused
netz-client connection, and continues with a later Expect exchange on the
Hyper-client connection.
The HTTP/1, HTTP/2, and HTTP/3 pool paths now derive safe/idempotent method
classification from one shared case-sensitive helper. In particular, QUERY is
eligible for the same single stale-connection retry as GET or PUT on every
HTTP version, while lowercase or unknown extension names remain ineligible.

The Hyper process gate now also establishes a dedicated persistent connection
for four URI-based requests through `http1.client_pool.Pool`, in both cleartext
and certificate-verified TLS modes. The final two requests are a 303 POST-to-GET
redirect chain. Hyper counts all four requests on that single accepted socket,
while netz verifies case-insensitive authority reuse, one followed redirect and
one idle pooled connection afterward. This is direct cross-process evidence for
pool redirect reuse rather than inference from standalone persistent Client
tests.
| HTTP/2 consecutive empty | 9.55-9.96 us/op pinned | 12.51-12.54 us/op pinned |
| HTTP/2 consecutive 10-byte POST | 10.09-10.38 us/op pinned, coalesced frame submission | 41.15-41.37 ms/op pinned, delayed-ACK cliff on this host |
| HTTP/2 consecutive 100-KiB POST | 23.52-23.57 us/op pinned, streaming receive | 37.24-38.68 us/op pinned |
| HTTP/2 parallel x10 empty | 26.35-26.60 us/batch pinned | 47.50-48.46 us/batch pinned |
| HTTP/2 parallel x10 × 100 × 10-KiB request chunks | 1.64-1.74 ms/batch pinned | 3.36-3.40 ms/batch pinned |
| HTTP/2 parallel x10 × 1-MiB responses | 1.663-1.671 ms/batch pinned | 2.957-3.035 ms/batch pinned |
| HTTP/2 parallel x10 × 1-MiB responses, 8-KiB stream window | 7.367-7.447 ms/batch pinned | 10.192-10.379 ms/batch pinned |

Both bounded client pools now treat idle sockets as reclaimable rather than as
permanent occupants of the global connection budget. If an acquisition for a
new authority reaches `max_connections` while another authority has idle
capacity, the least-recently-used idle socket is closed and its accounting slot
is transferred directly to the new connection attempt. Checked-out leases are
never evicted, and a genuinely all-leased/all-connecting pool still returns or
waits on `ConnectionLimitReached`. Cross-authority TCP regressions for HTTP/1
and HTTP/2 set total and idle capacity to one, proving the second origin
connects, the first socket observes EOF, and the live count never exceeds one.
Capacity waits use a FIFO queue with shared ownership of nodes allocated only
when a caller actually blocks on capacity. New acquisitions cannot barge ahead
of blocked callers. Timeout/cancellation retires the caller's cursor without
waiting for the pool mutex; the next queue access removes abandoned nodes and
preserves the successor's turn. A shared retry epoch also prompts sleepers to
recheck ownership when departure races a capacity notification. Real TCP tests
hold the sole slot, enqueue two waiters in a known order, and prove that they
acquire in that order.
HTTP/1, HTTP/2, ordinary HTTP/3 and dispatcher-shared HTTP/3 leases also make
`release` and `discard` idempotent on the same handle. Ownership is marked
inactive before returning or destroying the connection, so repeated cleanup
cannot duplicate an idle entry, close an already transferred socket, decrement
capacity twice, or remove a reused dispatcher route. Real pool tests cover both
release-then-discard and discard-then-release while checking idle, leased,
connection and route counts. As with other Zig resource handles, callers must
not explicitly copy an active lease.
HTTP/1 pooled one-shot requests also expose an end-to-end absolute deadline: a
single timestamp spans FIFO capacity waiting, a new DNS/TCP/TLS connection when
needed, stale-idempotent retry, and the complete response. HTTP/2 pooled
one-shot requests expose the same contract through TLS and SETTINGS bootstrap;
both pools provide relative-timeout wrappers that convert once at API entry.
HTTP/2 pooled URI batches now reuse that same admission and deadline contract:
they reject mixed origins and invalid request trailers before I/O, stage common
request counts and targets on the stack, submit every initial HEADERS block
before reading, and return responses in caller order even when the peer
completes streams in reverse order. Body-bearing batches use the runtime's
full-duplex pump: upload DATA advances round-robin, WINDOW_UPDATE resumes exact
unsent suffixes, and an early sibling response is retained while another upload
remains flow blocked. Optional terminal request trailers use a second staged
HPACK transaction: an early reset cannot commit an unsent dynamic-table entry,
while a complete trailer write advances the encoder exactly once.
`SharedDispatcher` owns the next layer: one caller-scheduled driver exclusively
owns the pool and frame reader while cloneable send handles enqueue bounded
commands. Commands with distinct deadlines now coalesce through the per-stream
result observer; capacity admission expires only elapsed members, and an
admitted timeout completes its stack command after stream-local CANCEL while a
later sibling continues. Each command can select owned aggregation or a
callback-streaming final head and DATA path that transfers only owned terminal
headers, trailers, and the exact byte count. Streaming callbacks execute on the
sole driver under the existing borrowed-reader guard; callback rejection
restores charged connection credit, cancels only that stream, and leaves later
siblings and the pooled connection usable. Canceling a producer task marks its
stack command under the dispatcher mutex and sets a reusable `std.Io.Event`.
The driver uses `std.Io.Select` to race that event against both FIFO pool
admission and the sole frame read. If the event and read complete together it
drains the select and processes the frame first, so cancellation cannot consume
and lose a peer frame; a truly canceled cleartext or TLS incremental read keeps
its partial prefix for the next call. Event reset and a second cancellation are
serialized under the same mutex, preventing a lost wake without fixed polling
or a cross-thread `Future.cancel`. The full-duplex scheduler stops an expired
or actively canceled body cursor before releasing borrowed caller storage,
keeps round-robin WINDOW_UPDATE progress for siblings, and encodes terminal
trailers one surviving stream at a time so a canceled trailer cannot mutate
live HPACK state.
Real regressions cover independently bounded bodyless requests, a partial-
response timeout, a 32-KiB flow-blocked upload timeout whose 32-KiB sibling and
trailers complete, three differently bounded shared body/trailer uploads in one
batch, a four-command streaming batch where callback rejection and a partial-
body deadline each receive target-only CANCEL while two 64-KiB siblings plus a
later ordinary request finish, an active cancellation with no peer response
bytes while a sibling and reuse complete, and cancellation while the only pool
connection remains leased. The full-duplex regression uses 4-KiB stream
windows; a companion reset regression reuses the connection after an unsent
trailer transaction is discarded. The Hyper h2c/TLS gate covers fifteen
requests on one connection: three explicit batch requests, three independent
body-bearing aggregate shared senders, three 64-KiB streaming shared senders,
an actively canceled Shared request plus its gated sibling, and the redirect
chain. Both transports require the active cancellation to complete well before
its five-second request deadline, then validate sibling and connection reuse.
The dedicated `http2_shared_consecutive_x1_empty` benchmark isolates the
default active-cancellation cost with one persistent h2c connection, 1,000
warmups, and 2,000 sequential empty responses. An initial fifteen-pair CPU-0
AB/BA comparison of `96710d24` against the first cancellation implementation
measured a 1.2709x paired-median latency ratio. Letting the pool take a matching
idle lease before arming its admission Select, using the lighter Select async
tasks for frame/event readiness, and skipping cross-origin endpoint
materialization for a one-request URI batch reduced the final fixed-binary
result to 11,513 versus 12,338 ns/request by medians; the paired median was
1.0697x, with the candidate slower in all fifteen pairs. The
baseline/candidate binary SHA-256
values were
`3edb561b1fb2895a5351581c0e937942ef71157f9cd4c35c25368b95484c6f4d`
and
`7ea508c911a7ac37edd1e50b1994eee1e5601b233122958e4b4bca897eef33d4`.
Counting-allocator controls reduced measured calls from four to three per
request and requested bytes from 1,298,000 to 1,286,000 across 2,000 requests;
peak live bytes stayed within 176 bytes. The remaining roughly 0.83-us
worst-shape cost buys default task cancellation while blocked in admission or
frame read; direct pool/connection APIs retain their non-dispatcher fast paths.
This is an explicit lifecycle/latency tradeoff, not a general HTTP/2 throughput
regression claim.
The following URI-preparation audit found that a common batch parsed each URI
once for origin/target sizing and then again to write the final `:path`, after
already parsing the first URI for scheme selection. Batches of at most sixteen
now retain borrowed `std.Uri` views in caller-stack storage, so every member is
parsed once during preparation; larger batches retain the allocation-neutral
fallback and still reuse the first parse during validation. Parsed URI
acquisition methods carry that already validated first origin through idle,
deadline, and cancellation-aware pool admission without retaining it beyond
the call; string APIs remain wrappers, and endpoint/userinfo/port/IPv6 checks
are unchanged. The cancellation Select itself is unchanged. Pool idle/LRU
timestamps now also share zio's awake-clock snapshot for one
event-loop scan; foreign `std.Io` backends retain ordinary clock reads, and
request deadlines remain fresh, independent absolute timestamps. Twenty CPU-0
fixed-binary pairs of the same 1,000-warmup/2,000-request SharedSender shape
reduced the paired latency median to 0.970066 (-2.993%, 20/20 wins) and process
instructions to 0.939518
(-6.048%, 20/20). Baseline/candidate SHA-256 values were
`3d2636d58637653d5f33465886a18ba418a1c8b3f2403c89faf26bd77943e310`
and
`2f71569cb25a849b5bc2c6cbe72356e884cb9cfbd1e65a2284b7b70d7214a7fb`;
the candidate's total static size was 104 bytes smaller. In matched zero-loss
profiles, `Uri.parse` moved from 3.54% to 0.99%, `clock_gettime` from 16.81% to
15.46%, and the baseline pool release/admission clock branches disappeared;
approximate sampled event count moved from 5,174,996,464 to 4,917,766,464
(-4.971%). Both binaries retained exactly 6,000 measured
allocator calls, 1,286,000 requested bytes, 71,946 live bytes, and 140,592 peak
bytes. Debug client-pool/shared-sender gates passed 60/60 and 48/48,
the parsed-admission regression passed 43/43, ReleaseFast shared-sender passed
48/48, and the complete bidirectional Hyper
h2c/TLS pool, cancellation, redirect, trailers, reuse, KeyUpdate and GOAWAY
matrix passed.
The pool adapter preserves stack-first URI target preparation, maps compacted
active requests back to their original command indices, and retries capacity
admission after expiring only the earliest deadline. This carries the low-level
per-stream deadline/result boundary through `SharedSender` without deep-copying
ordinary request metadata or weakening borrowed command lifetime safety.
The exclusive authenticated HTTP/3 pool now exposes the same ordinary,
detailed, timeout and absolute-deadline redirect family as its one-shot URI
client. Each intermediate response is complete before its lease is released,
so same-origin 303 reuses the QPACK/QUIC connection while cross-origin 307
retains method/body and isolates credentials, trailers, mTLS identity and
origin-bound default-connector state. The quic-go v1/v2 gate requires its two
pooled redirect requests to share one connection.
The dispatcher-shared HTTP/3 pool keeps its single UDP receive owner instead of
adding a blocking request wrapper. Its redirect transaction consumes only
events matching the current connection handle and request stream, replays
bounded body slices through the nonblocking send surface, drains every
intermediate response, and leaves unrelated response/push/unrouted events
untouched. Same- and cross-origin TLS tests cover lease release/reacquisition,
credential isolation and final idle routing; the same quic-go gate requires
this third two-request redirect to use one shared-endpoint connection.
Multi-address HTTP/3 connects may additionally set
`HandshakeClientOptions.address_attempt_timeout`. Each resolved UDP route gets
a fresh QUIC/TLS phase budget, but the original caller/`connect_timeout`
timestamp remains the hard upper bound across all fallbacks. Owning clients,
ordinary pools, and dispatcher-shared pools use the same rule. Silent-first
tests complete through the next address, including a shared-endpoint 0-RTT
attempt whose possible early packet forces the ordinary fallback to report
`rejected` and replay safely over 1-RTT.
Owning clients, the ordinary pool, and the dispatcher-shared pool can opt into
`address_connect_policy = .happy_eyeballs`. They stable-interleave eligible
IPv6/IPv4 routes, start independent QUIC handshakes with the configured
stagger, and bound concurrency. Owning connectors use
`alternate_local_address`; shared pools own primary plus
`migration_local_address`, and the unified HTTP pool exposes that bind through
`PoolHttp3Options`. The sole shared receive loop routes long-header packets
from both sockets into per-attempt CID inboxes and promotes a winner on either
endpoint. Only the first attempt can consume resumption or send 0-RTT. A later
winner therefore reports early data rejected and replays the safe request once
over 1-RTT. Loser teardown unregisters and closes its inbox before joining the
worker, so cancellation does not wait for the per-address timeout.
It now also exposes explicit Alt-Svc acquisition without changing that reader
ownership: only the advertised DNS/UDP target changes, while SNI, certificate
policy, request authority, pool key, and automatic resumption/ticket collection
stay scoped to the URI origin. Exact-origin idle hits remain preferred;
cross-origin candidates require both peer ORIGIN authorization and retained
leaf DNS/IP coverage. A coalesced lease separately owns its request origin and
applies 421 before release, discarding the connection if that exclusion cannot
be recorded. A real shared-endpoint matrix verifies origin-keyed ticket capture,
same-handle coalescing, certificate-mismatch isolation, original-origin reuse
after 421, and a fresh connection for the excluded origin.
HTTP/3 CONNECT Datagram associations also expose an opt-in
`discardOnConnectionClose` policy. A QUIC connection terminal signal then frees
queued application payloads and becomes the effective terminal reason, including
after an earlier stream FIN. The default retains the explicit FIFO queue-drain
contract. Scoped-association and caller-buffer regressions verify both policies
on the same registry and late policy activation after a terminal signal.
Direct HTTP/3 CONNECT DATAGRAM single and batch sends now service the existing
HTTP/3 receive visitor during pacing waits, using the earlier pacing wake or
caller deadline. A received connection close or `STOP_SENDING` stops the next
application submission; ordinary single sends still expose congestion without
reading UDP. Both endpoint roles retain sibling DATAGRAMs and detached CONNECT
DATA for their owners. Feedback in a send wait is one attempt: QPACK congestion,
pacing, or flow-control backpressure preserves the unsent instruction prefix
without hiding received termination or extending the caller's budget. The
next receive or pacing wake resumes pending feedback. Protected-UDP regressions
cover ordinary/bounded single and batch sends, timer-only wakeup, explicit
timeout, close diagnostics, feedback recovery without new peer traffic,
sibling isolation, and an exact partial-batch prefix at `STOP_SENDING`.
WebTransport now supplies only session-control maintenance to
this shared controller, so both protocols use the same pacing-wait policy.
Owning CONNECT DATAGRAM receives and detached CONNECT progress also share a
receive pump that attempts pending QPACK feedback one packet at a time. Pacing,
congestion, and flow-control backpressure retain the unsent instruction prefix
while allowing fresh owned and caller-buffer payloads to return. Earlier
feedback pacing wakes keep the same caller deadline and resume partial decoder
stream writes without requiring another peer packet. A receive batch reports
its exact delivered prefix before timeout, and an undersized buffer retains the
payload for retry. Tests exercise both endpoint roles, ordinary and bounded
receives, attached client associations, fresh encoder instructions beside a
DATAGRAM, sibling payloads and detached DATA, and a direct delivery before a
following connection close. Feedback is skipped after terminal connection
state, so it cannot overwrite that already fulfilled receive result.

RFC 9298 CONNECT-UDP now has typed HTTP/1.1, HTTP/2, and HTTP/3 surfaces above
the existing generic Upgrade, Extended CONNECT, HTTP Datagram, and Capsule
APIs. `http3.connect_udp` holds the version-independent protocol model,
validates targets, and expands the standards-defined default MASQUE URI
Template, including DNS/IPv4
targets, percent-encoded IPv6 colons and ports 1-65535; custom deployment URI
Templates compile through the RFC 9298-permitted Level-3 subset: simple,
form-query and query-continuation expansion with additional scalar variables.
Reserved, fragment, label, path-segment, path-parameter, prefix and explode
forms fail at configuration time. Client expansion is caller-buffered and
zero-write on insufficient capacity; HTTP/1.1 additionally expands the complete
absolute URI used by its proxy-form GET. Server applications retain reverse
route matching and pass the selected target to the typed accept API. HTTP/2
and HTTP/3 require `:protocol = connect-udp`, empty message content, a
successful 2xx response, and `Capsule-Protocol: ?1`; HTTP/1.1 requires the RFC
9298 GET/Host/Connection/Upgrade fields plus a validated 101 and does not send
Capsule bytes optimistically. Context Datagram framing exposes generic 62-bit
extension IDs while every typed Session sends and receives Context ID 0 and
enforces the 65,527-byte UDP limit. HTTP/3 uses QUIC DATAGRAM and aborts
malformed input with H3_MESSAGE_ERROR. HTTP/2 and HTTP/1.1 share an incremental
RFC 9297 DATAGRAM Capsule stream that crosses arbitrary DATA/TCP fragments,
skips unknown capsules and contexts, retains incomplete input across deadlines,
and bounds it before resetting the H2 stream or aborting the H1 connection.
Timed sends retain exact committed progress so the same borrowed payload can
resume without duplicating a prefix. Real HTTP/1.1 and HTTP/2 regressions cover
bidirectional payloads, fragmentation, unknown extensions, timeout resumption,
and strict Capsule negotiation; the authenticated HTTP/3 exchange additionally
proves SETTINGS ordering, default and custom-template expansion, and two
independent Sessions. An independent Hyper process matrix now drives both
HTTP/1.1 and HTTP/2 CONNECT-UDP over cleartext and TLS in both directions,
checking SETTINGS_ENABLE_CONNECT_PROTOCOL, unknown capsules/contexts,
fragmented capsules and exact 513/777-byte payloads. A fresh 2026-11-01 run
passed every role/transport combination; see
`docs/evidence/connect_udp_hyper/2026-11-01.json`. The independent h3/quinn
HTTP/3 matrix also passed both directions with SETTINGS_DATAGRAM,
SETTINGS_ENABLE_CONNECT_PROTOCOL, unknown Context IDs, proxied UDP and exact
513/777-byte payloads; see `docs/evidence/connect_udp_h3/2026-11-01.json`.
RFC 9484 CONNECT-IP now has a shared transport-neutral core at
`http3.connect_ip`. It validates wildcard, DNS, IPv4-prefix, IPv6-prefix and
Internet Protocol Number request scopes; supports the default and configured
Level-3 MASQUE URI Templates; validates Extended CONNECT responses; frames
Context ID 0 IP packets; and provides allocation-free ADDRESS_ASSIGN,
ADDRESS_REQUEST and ROUTE_ADVERTISEMENT Capsule codecs. Prefix host bits,
nonzero/per-Capsule-unique emitted Request IDs, route ordering, same-protocol
overlap and protocol-zero cross-protocol overlap are checked before writers
touch caller storage. Its allocation-free IP inspector validates exact IPv4
header/total lengths and IPv6 payload lengths, extracts both endpoint
addresses, walks Hop-by-Hop, Routing, Fragment, Authentication, and Destination
Options headers, and recognizes encrypted ESP as an opaque boundary.
Non-initial fragments or ESP packets that cannot expose the final protocol
remain explicitly unresolved instead of being misclassified. It also provides
IPv4-checksum-aware TTL and IPv6 Hop Limit decrement helpers. Typed encrypted
HTTP/1.1 Upgrade and HTTP/2 Extended
CONNECT Sessions now carry configuration and IP packets through one ordered
Capsule event stream. HTTP/3 keeps the reliable CONNECT DATA reader attached
for configuration Capsules while the same Session routes Context ID 0 packets
through QUIC DATAGRAM; association registration and stream detachment are
separate states so neither plane steals the other. Real TLS H1/H2 and
authenticated H3 regressions cover bidirectional configuration, IP packets,
opposite-plane receive ordering, malformed-Capsule reset, and both FINs.
Shared HTTP/3 endpoints retain one UDP reader: dispatcher-bound servers use
one-attempt CONNECT-IP acceptance, configuration/DATAGRAM polls and sends, then
feed the stream's outer `.finished` event back through `observePeerFinished`.
Blocking helpers still reject dispatcher ownership instead of racing the
endpoint reader. A real endpoint regression exchanges both planes and both
FINs exclusively through these nonblocking APIs.
Applications that exchange dynamic configuration can bind a per-tunnel
`ConfigurationState`. It bounds local/peer Request ID histories, assigned
prefixes and advertised routes in both directions; stages every local
ADDRESS_REQUEST, ADDRESS_ASSIGN, and ROUTE_ADVERTISEMENT but commits its IDs or
snapshot only after the complete Capsule reaches the transport; and validates
nonzero local assignment IDs against requests received from the peer. Peer
snapshots apply transactionally, empty snapshots withdraw prior state, and
unknown response IDs plus protocol-zero route overlap fail closed. Symmetric
source-prefix and destination/protocol queries cover packets originated by
either endpoint. `localPacketAllowed` and `peerPacketAllowed` apply those
snapshots directly to structurally parsed packets; unresolved protocols are
accepted only by protocol-zero routes. H1/H2 payload-only reads still validate
and apply skipped configuration Capsules, so an API choice cannot bypass RFC
state, while local allocation failure leaves the Capsule unconsumed and
retryable without falsely
resetting the stream as a peer violation. This state remains separate from OS
TUN/routing policy and is optional for deployments with wholly out-of-band
configuration.
Request scopes can now classify a parsed packet as allowed, denied, requiring
DNS resolution, or requiring fragment reassembly. Literal IPv4/IPv6 prefixes
match the packet destination directly; `ipproto` uses the extension-aware final
protocol while retaining RFC 9484's ICMP exception. Reg-name scopes accept an
authoritative caller-owned address set rather than performing hidden DNS, and
unresolved fragment/ESP protocols never silently satisfy a protocol-specific
scope.
`zig build interop-connect-ip-h3 -Doptimize=ReleaseFast` is an offline-locked
bidirectional h3/Quinn process gate that independently uses
`Protocol::CONNECT_IP`, its own Capsule/varint codec, and Quinn DATAGRAMs. Both
role pairings exchange ADDRESS_REQUEST/ADDRESS_ASSIGN, ROUTE_ADVERTISEMENT plus
an empty withdrawal, structurally valid 20-byte IPv4 packets in both
directions, delivery acknowledgments, request FIN and response FIN without
treating QUIC connection close as stream completion. Each Netz role checks the
actual packet source, destination, and extracted protocol against the live
bidirectional assignment/route snapshots before the packets cross the process
boundary. The request itself uses the restricted
`203.0.113.0%2F24`/TCP scope in both endpoint directions, and each Netz role
proves the client-originated packet satisfies that parsed scope.
The Capsule Session also has caller-buffer receive variants matching the H3
DATAGRAM surface. A short output leaves the complete datagram pending for a
larger retry, while warmed reads avoid the owning API's per-payload allocation.
An offline-locked process gate uses the audited `~/Work/hyper` checkout as an
independent HTTP stack and Capsule codec. All eight HTTP/1.1/HTTP/2, client/
server, cleartext/TLS combinations exchange 513- and 777-byte payloads, cross
multi-byte QUIC-varint and fragmented-stream boundaries, skip unknown Capsule
types and Context IDs, validate H2 ENABLE_CONNECT_PROTOCOL, and keep HTTP/1.1's
legacy-compatible optional ALPN distinct from mandatory H2 ALPN.
An additional offline-locked process gate uses `~/Work/h3` with Quinn and its
independent RFC 9297 codec. Both endpoint roles negotiate H3 DATAGRAM and
Extended CONNECT, skip unknown Context ID 2, exchange 513/777-byte Context ID 0
payloads through real UDP targets, and synchronize request/response FIN after
unreliable delivery is application-acknowledged.
Above the Capsule Sessions, `http3.connect_udp.relay` provides one shared,
policy-neutral UDP forwarding loop for H1 and H2. Applications still resolve
and authorize the target and retain ownership of the bound UDP socket and
Session. The relay filters packets from any other source, preserves empty
datagrams, exposes saturating directional/drop statistics, supports bounded
target-side UDP buffers with explicit truncation drop-or-fail policy, and
returns typed peer-close, cancellation, absolute-deadline, or datagram-limit
reasons. Its cancel-safe select settles the losing Session/UDP read before a
flow-controlled H2 write, preventing two owners from racing the H2 reader.
Real H1 and H2 loopback UDP echo tests cover bidirectional payloads, empty UDP,
spoofed-source drops, truncation policy, half-close, external cancellation,
deadline expiry, and continued Session use after canceled reads.
H3 typed Sessions expose the same caller-buffer API, but their blocking receive
owns QUIC endpoint progress; the blocking relay therefore returns
`DispatcherRequired` instead of racing a second socket owner. The h3/Quinn gate
uses explicit single-owner H3 progress around its real UDP proxy exchange.
Production shared-endpoint servers can instead use
`http3.runtime.ConnectUdpDispatcherRelay`. It keeps `EndpointServer` as the
only QUIC UDP reader while racing that dispatcher with one application-approved
UDP socket per association. Stable relay state is keyed by connection handle
plus CONNECT stream ID; active relays and pending close events are bounded,
target-to-Session backpressure uses a bounded FIFO, and per-relay budgets plus
a rotating start cursor prevent a busy target from monopolizing a pump turn.
The relay rejects unexpected UDP sources, counts truncation/backpressure drops,
keeps target resolution and authorization in the application, and exposes
explicit FIN, reset, and connection-close results. A real one-connection test
drives two CONNECT-UDP streams and two UDP echo targets with queued interleaved
traffic, an unknown Context ID, request cancellation, response FIN, exact byte
counters, and no second QUIC socket reader.
The authenticated H3 client now also provides the execution primitive needed
by a cloneable request sender: one connection accepts an owned-response batch
whose members retain independent awake-clock deadlines and optional active
cancellation. Responses map back to original request indices even when the
server completes them in reverse order. Deadline expiry or producer
cancellation emits H3_REQUEST_CANCELLED only for that stream; a longer-deadline
sibling continues and the connection remains reusable. The cancellation event
races the sole response wait and preserves a response that completes on the
same handoff. A real TLS/QUIC regression combines POST body/trailers, reversed
responses, a deadline cancel, an actively woken cancel, exact server-observed
codes, sibling completion, and final reuse.
The exclusive H3 pool now carries this primitive through same-origin URI and
Alt-Svc preparation, expired-member compaction, original-index mapping,
SETTINGS observation, 421 processing and lease lifecycle. A bounded
`HandshakeClientPoolSharedDispatcher` then exposes cloneable senders while one
driver remains the sole pool/connection reader. Compatible queued commands
coalesce into one H3 batch; producer timeout or task cancellation wakes that
driver and converges target-stream cancellation before borrowed stack command
storage is released. Real tests queue four producers before driver start,
require one connection plus reversed-response correlation, reuse it for a
later Alt-Svc command, then run a two-producer batch where the short member is
canceled and the sibling completes.

Both protocol `Limits` now also expose a TCP connect timeout used by literal-IP,
hostname, URI, Unix-socket and pooled connection paths. Host resolution and all
address attempts share one awake-clock deadline; a concurrently completed but
unselected socket is closed. HTTP/1 direct-address, hostname, Unix, standard TLS
and vail TLS constructors additionally accept a caller-owned absolute deadline.
HTTP/1 TLS servers expose matching post-accept timeout/deadline forms for the
complete TLS handshake, including already accepted streams; configured TLS
handshake limits remain stricter.
The standard-library TLS client initializer and low-level complete-request /
request-aware-response stream adapters likewise expose relative-timeout and
absolute-deadline pairs, allowing protocol upgrade adapters to choose either
budget form without duplicating timestamp conversion.
The shared TCP `AddressConnectPolicy` keeps ordered sequential fallback as the
default. Opt-in Happy Eyeballs stable-interleaves IPv6/IPv4 results, starts the
first address immediately, defaults to a 250-ms stagger and two concurrent
attempts, and advances immediately after a retryable path failure. System and
application resolvers use the same policy. One caller/connect deadline bounds
the complete race; external cancellation joins every attempt, fatal resource
errors fail fast, and any successful unselected socket is closed. The ordered
path remains allocation-free.
HTTP/2 direct-address, hostname, Unix and TLS constructors expose the same
contract through the complete SETTINGS bootstrap. TLS paths preserve the outer
deadline across DNS/TCP and TLS while all paths retain stricter phase limits.
HTTP/2 TLS servers expose matching post-accept timeout/deadline forms spanning
TLS 1.3, ALPN validation, and the HTTP/2 preface/SETTINGS bootstrap.
Cleartext TCP and Unix-domain HTTP/2 servers expose the same post-accept
timeout/deadline contract for their complete preface/SETTINGS bootstrap; TCP
also accepts an already-dispatched stream under either a relative timeout or a
caller timestamp. TLS already-accepted streams expose the same pair across TLS,
ALPN validation, and HTTP/2 bootstrap.
Both protocol constructors also provide relative-timeout wrappers that convert
the end-to-end budget once at entry.
Ordinary timeout-based APIs remain separate from HTTP
response/preface handshake budgets, and failed pool connects continue to return
their reserved capacity slot.

Native HTTP/1 vail TLS client and server connections expose their authenticated
peer chain, negotiated ALPN/cipher suite/hash, RFC 8446 exporter, explicit
KeyUpdate and update counters. They also expose explicit TLS write-half close
and authenticated peer-close state. The record stream maps a valid
`close_notify` to byte-stream EOF, keeps fatal or malformed alerts as errors,
and distinguishes transport EOF before a record from a partially received TLS
record. Receiving `close_notify` does not disable the local write direction, so
servers can finish an HTTP response and send their reciprocal notification.
The client keeps the standard-library HTTPS
path as its compatibility default and offers `connectVailTlsHost` /
`requestUriVailTls` when those advanced features are required. CONNECT/Upgrade
tunnels preserve the vail connection and KeyUpdate access after the HTTP parser
hands off the encrypted byte stream. The Hyper HTTP/1 process gate now runs its
HTTPS client direction through that vail path: rustls sends a real reciprocal
KeyUpdate before the response, netz verifies the server chain and negotiation
metadata, responds exactly once, and completes the remaining HTTP/1 scenarios.
`VailTlsClientOptions` also exposes `stapled_ocsp` and `request_ocsp`.
Status requests default on for RFC 7633 Must-Staple compatibility; `.require`
rejects missing, expired, malformed, unknown, revoked, or incorrectly signed
staples. An OpenSSL TLS 1.3 process gate completes a real HTTP request only for
a signed `good` response and proves missing/revoked responses fail before any
HTTP bytes are sent. A fresh 2026-11-01 `interop-http1-ocsp` run passed the
OpenSSL TLS 1.2 and TLS 1.3 good/missing/revoked matrix; see
`docs/evidence/http1_ocsp/2026-11-01.json`.

RFC 9218 scheduling now selects urgency and the lowest-ID exclusive
non-incremental stream in one candidate scan rather than two. The priority-aware
10-stream/1-MiB/8-KiB-window benchmark measured 7.79–7.96 ms/batch and
1.26–1.28 GiB/s across three CPU-0 runs; the immediately preceding two-scan
sample was 8.03 ms/batch. HTTP/2 and HTTP/3 both carry replacement-order tests.

HTTP/1 CONNECT and Upgrade tunnels now expose timeout and absolute-deadline
reads across cleartext, standard-library TLS, and vail TLS transports. Bytes
that the HTTP parser read past the switching response/request are returned
before validating or arming the timeout, while later TLS record reads retain
one absolute caller budget. A regression covers buffered upgrade bytes, a
silent-peer timeout, and successful reuse of the same tunnel afterward.
Complete aggregate HTTP/1 client requests and streaming request writers also
expose response timeout/deadline methods. Their deadline spans informational
heads, the final head, fixed/chunked/close-delimited body, and trailers; a
configured response-head timeout is still enforced when it expires earlier.
Both the complete-request and split request-writer forms can retain ordered
informational callbacks under that same timeout/deadline budget. Their
callback-streaming counterparts provide the same combinations while retaining
the borrowed-body and final-head callbacks.
Because HTTP/1 cannot cancel one exchange independently, timeout marks the
connection unusable so pools cannot replay against ambiguous leftover bytes.
CONNECT and generic Upgrade opening handshakes now expose matching timeout and
absolute-deadline entry points. One budget spans the complete request write,
every informational response, and the final switching or rejection entity.
Deadline writes preserve header/body ownership unless callers selected the
existing flatten strategy, then use prefix-tracked TCP/TLS writes; any transport
failure retires the HTTP connection because a TLS sequence number or arbitrary
wire prefix may already be committed. Real-socket tests cover a silent peer,
a 103 response that cannot renew the Upgrade budget, kernel send backpressure,
successful bounded cleartext handoff, and buffered upgraded-protocol suffixes;
the bidirectional Hyper process gate covers CONNECT/Upgrade over cleartext and
certificate-verified TLS.
One-shot HTTP and HTTPS URI helpers additionally accept an end-to-end absolute
deadline spanning DNS/TCP, standard or vail TLS, request emission, and the same
complete response boundary, while retaining every stricter phase timeout.
Relative-timeout wrappers convert their budget once at the one-shot API entry.
The reusable low-level TCP stream adapters now expose the same timeout/deadline
pair for buffered requests and request-aware responses. One deadline covers
the complete head/body/trailer sequence while bytes already read for the next
pipelined exchange remain in caller-owned storage. Both buffered and
unbuffered request-aware response adapters retain informational-response
callbacks on their bounded variants without granting the final response a new
budget after each 1xx head.
Complete aggregate client requests reserve the same generation-tagged exchange
slot as streaming writers before any transport write and retain it through all
informational heads, the final head, body, and trailers. An informational
callback therefore cannot reenter the same HTTP/1 client and interleave a
second request into the active response; it receives `ConnectionBusy`. Pure
local request-validation failures still roll back to an idle reusable client,
transport or response failures remain terminal, and a complete keep-alive
response releases the slot for the next request. A persistent-connection
regression observes 103, rejects callback reentry before another wire write,
then completes a second request on the same socket.

HTTP/2 aggregate and callback-streaming client requests now expose relative-
timeout and absolute-deadline forms on both complete requests and split
request/response flows. One deadline covers the complete response, including
permitted connection-control traffic and fragmented header blocks, without
renewal. Aggregate and callback-streaming complete-request, split-response, and
streaming-request writer variants can retain ordered informational-response
callbacks under that same budget, so a 1xx response cannot grant extra time to
the final response head or body.
All callbacks that borrow HTTP/2 decoder or DATA-frame storage now execute
under an explicit single-reader guard. They may still open or write independent
streams, preserving normal HTTP/2 multiplexing, but a recursive aggregate,
streaming, batch, tunnel, PING, or control read fails before advancing the
shared frame reader. Stream-reset and abandonment operations that would release
the callback's outer lifecycle are rejected under the same guard.
A two-stream regression sends both requests first, tries to read and reset the
sibling from stream 1's 103 callback, observes `UnexpectedFrame` for both, then
completes both responses in order after the outer callback returns.
Handshake-backed and preconfigured-key HTTP/3 clients apply the equivalent
single-owner rule while aggregate response, whichever-ready, and pushed 1xx
callbacks run. Recursive response, push, control, or CONNECT-DATAGRAM reads
return the local `ConcurrentRead` error before consuming buffered state or UDP;
one-attempt send-only operations remain available. State-destructive request or
push cancellation is rejected in the same callback scope, preventing an outer
aggregate from releasing its own lifecycle or push storage while decoding a
borrowed head. Real handshake, protected two-response, and protected push
regressions verify the outer message and untouched sibling still complete after
rejected reentry.
The bodyless aggregate, callback-streaming bodyless, and flow-control-
preflighted body-bearing batch APIs also expose timeout/deadline pairs,
including their informational-observer forms. Relative budgets are converted
once before request staging, and the same absolute deadline spans all
interleaved control frames, final heads, continuations, DATA, trailers, and
PUSH_PROMISE continuation blocks; completion of one member never renews the
remaining batch. Deadline validation precedes stream-ID, HPACK, flow-control,
and socket mutation. The write side retains the transport's blocking contract,
so the deadline bounds response aggregation or callback delivery rather than
interrupting a socket syscall already in progress. A transport read timeout
after submission sends one best-effort reset batch for only the unfinished
streams, releases all local stream state, and retires the connection from
reuse. A callback that independently returns `error.Timeout` remains an
application rejection and therefore cancels its batch without poisoning the
otherwise synchronized connection. A partial HEADERS or DATA transport write
is fail-closed because its visible wire prefix cannot be rolled back safely.
Aggregate and incremental HTTP/3 response decoders also accept PUSH_PROMISE
before, between, or after response frames, including after trailers, while
continuing to reject PUSH_PROMISE on request and push streams.
Body-bearing batches can now select callback-streaming responses as well as
owned aggregation. The new `requestBodyBatchStreaming*` family reuses the same
transactional HPACK staging, request DATA batching, duplex flow-control pump,
1xx correlation, cleanup, and deadline-aware response state machine; it retains
only owned response headers/trailers and a byte count while delivering DATA.
In three alternating CPU-0 paired runs of an internal ten-stream shape with
exactly 1 MiB in each direction, callback streaming took 3.422-3.540 ms/batch
versus 6.744-7.020 ms/batch for aggregation. Its measured peak live memory was
155,557 bytes versus 10,640,263 bytes, and it eliminated all fifty
1-MiB response allocations across five measured batches. This is a
same-runtime API comparison, not an external Hyper ratio.
The bounded callback-streaming APIs also have final-head variants for complete
requests, split response reads, and `RequestWriter`. They invoke the final-head
callback after every observed 1xx head and before the first DATA slice, while
the original absolute deadline continues through body and trailers. A callback
that returns `error.Timeout` is treated as an application rejection: it cancels
only that stream and does not poison an otherwise reusable connection.
A timeout sends RST_STREAM(CANCEL) best-effort and marks the connection
unusable because discarded HPACK/body state cannot safely be reconstructed;
client pools consequently discard that lease. Netz also exposes
one-shot HTTP/HTTPS URI deadline helpers that preserve that same absolute
timestamp across DNS/TCP, TLS, SETTINGS bootstrap, and the complete response;
matching relative-timeout wrappers convert once before any network work.
Discarded-response cleanup uses `Limits.terminal_cleanup_timeout`, defaulting
to 10 ms of additional transport-wait budget. Connection-credit return and
best-effort CANCEL share one absolute cleanup deadline after read Timeout;
zero skips those transport writes while still retiring local ownership. OOM
before expiry retains the earlier operation deadline, and a failed or partial
refund prevents any later reset write. TCP and pinned TLS 1.2/1.3 tests observe
the credit return and CANCEL after partial response bodies. TLS 1.3 KeyUpdate
replies also respect bounded read/write budgets and retain exact ciphertext
across timeout or executor failure before committing the next write epoch.
h2c Upgrade one-shot and existing-stream helpers provide the same timeout and
absolute-deadline forms: one caller budget spans TCP when applicable, the
HTTP/1.1 101 response, HTTP/2 SETTINGS bootstrap, and the complete stream-1
response without renewal, while stricter connect and handshake limits remain
in force. The upgrade request may carry a fixed-length or chunked body plus
trailers; the server returns those complete HTTP/1.1 bytes as the already
half-closed HTTP/2 stream 1 request, matching RFC 7540 section 3.2 semantics.
Server-side `acceptUpgradeWithTimeout` and `acceptUpgradeWithDeadline` apply
one outer budget after TCP accept through the complete Upgrade request and the
HTTP/2 SETTINGS exchange rather than granting a fresh timeout after 101.
HTTP/2 Extended CONNECT now exposes matching request/response timeout and
absolute-deadline forms. The client bounds actual opening HEADERS/CONTINUATION
output, then preserves the same budget across informational or
connection-control frames, fragmented
HPACK, and the final successful response head; timeout cancels the stream and
makes discarded aggregate state ineligible for pooled reuse. The server reader
carries one deadline through the complete request header block and preserves a
partially received frame for retry when no stream has yet been admitted.
Client attempt variants also preserve a final non-2xx status, owned response
headers, bounded DATA body, and final trailers instead of collapsing
authentication, redirect, and retry policy into `InvalidStatus`. Rejected
streams are fully drained and retired so the same HTTP/2 connection remains
available for a later sibling request; body overflow cancels only that stream,
and the compatibility methods still drain the rejection before requiring a 2xx
tunnel. The server's matching rejection helper uses ordinary HTTP/2 response
framing and derives Content-Length from the supplied body.
Server `acceptExtendedConnectWithTimeout`/`WithDeadline` and
`rejectExtendedConnectWithTimeout`/`WithDeadline` apply that budget to response
output. `rejectExtendedConnectWithBodyWithTimeout`/`WithDeadline` additionally
cover DATA, flow-control waits and trailers. Shared ordinary, duplex and
slice-based DATA writers now bound actual TCP/TLS submissions as well as credit
waits, including empty END_STREAM frames. Field-block output is staged in
`runtime/headers/output.zig` before any submission; allocation failure leaves
the live HPACK encoder unchanged. DATA framing lives in
`runtime/flow/output.zig`. A failed submitted frame or incomplete field block
still forbids connection reuse, as RFC 9113 section 4.3 requires contiguous
HEADERS/CONTINUATION. Aggregate response credit refunds, CONNECT timeout
cleanup and RFC 8441 pending-admission destruction share the original deadline
instead of starting unbounded WINDOW_UPDATE or reset output.
The RFC 9220 adapter now applies the same rejection-entity contract over
HTTP/3: attempt values retain bounded DATA and trailers, reject oversized
declared Content-Length before body allocation, skip informational heads, and
fully drain compatibility failures. Its server-side `rejectWithBody` uses the
paced aggregate writer so flow-control recovery, generated Content-Length, and
trailers share normal HTTP/3 response semantics. A caller-owned H3 session is
restored after a complete rejection and remains usable for sibling requests; a
limit failure cancels only the offending CONNECT stream. Caller-owned server
sessions are likewise restored after an explicit rejection or an abandoned
pending decision; the latter reports only that CONNECT's cancellation before a
sibling request proceeds.
Aggregate and callback-streaming server request readers now provide the same
relative-timeout and absolute-deadline forms across initial headers, DATA,
trailers, interleaved connection control, and queued complete sibling requests.
The head-callback streaming form has matching bounded variants so applications
can initialize a decoder without granting the body a fresh budget. A timeout
before any request stream is admitted retains partial frame-reader bytes for a
later retry. Once HEADERS admits a stream, both readers send
RST_STREAM(CANCEL), retire its flow-control and priority state, cancel any
admitted sibling requests made unreachable by the failure, and fail the
connection closed because stack-owned HPACK/body progress cannot be safely
reconstructed.
All public HTTP/1 and HTTP/2 request/response and pool deadline entry points
reject timestamps outside the awake-clock domain before parsing, writing, or
reserving pool capacity, matching the constructor deadline contract.

Buffered HTTP/1 aggregate input now reserves storage before each head/body
socket read, then commits only its returned byte count. Allocation failure
therefore cannot consume bytes without retaining them. Complete messages
detached before request/response metadata decoding are restored ahead of their
pipeline suffix on decoder OOM; restoration reuses the existing allocation or
read-ahead capacity and cannot itself allocate. Direct buffered APIs and
connection request readers can retry empty/fixed/chunked/folded requests with
exact body, trailers and following-request order. Real TLS 1.2/1.3 tests cover
16-KiB bodies crossing record boundaries. Direct buffered response tests cover
chunked trailer allocation and following-response order. The plain buffered
request wrapper also now forwards both optional deadline/context arguments to
its shared reader. Complete client exchanges and callback-streaming failures
retain their existing connection-retirement policy.

EOF-delimited aggregate bodies use the same reserve-before-read boundary.
Below the body limit, each returned prefix is committed directly into owned
input; an OOM leaves subsequent transport bytes unread and the saved body
available to an explicit buffered-reader retry. At the exact limit, a single
stack byte distinguishes EOF from overflow without allocating or retaining
the excess byte. Zero-length and maximum word-sized limits keep the same
behavior. Focused tests verify repeated OOM, unchanged absolute deadlines
across local read interruptions, buffered HTTP/1 and opt-in HTTP/0.9 responses,
and 20-KiB bodies over native TLS 1.2/1.3 and standard TLS 1.3. Authenticated
TLS EOF requirements and high-level client/pool retirement remain unchanged.

Connection-owned request reads retain a successful automatic `100 Continue`
across body allocation failure, request metadata OOM and canceled body reads.
The interim response commits only after its whole write succeeds, so an
ambiguous partial write still retires the connection. Retrying the retained
request, including a switch to callback streaming or borrowed batch reads,
does not replay the response. Successful decoding or nonempty batch consumption
clears the marker for the next request; zero-byte batch consumption preserves
it. A complete request rejected by semantic decoding also clears its consumed
marker. Tests cover fixed, chunked and folded heads, repeated allocation failure,
exact subsequent Expect responses and final-response order over TCP and native
TLS 1.2/1.3. The marker fits the existing Connection alignment padding. Raw
stream helpers remain operation-scoped; retryable Expect exchanges should use
the connection-owned reader so their interim-response state remains available.
Netz also exposes
`Connection.pingWithTimeout(data, timeout)` and
`Connection.pingWithDeadline(data, deadline)` for a bounded HTTP/2
liveness round trip and `KeepAlive.run(connection)` for repeatable scheduled
keep-alive cycles. Passive PING, GOAWAY, RST_STREAM, WINDOW_UPDATE, and RFC
9218 PRIORITY_UPDATE readers now provide both timeout and absolute-deadline
variants, and HTTP/2 tunnels
provide `readWithTimeout` alongside `readWithDeadline`. A tunnel read holds the
connection's single frame-reader lease only for that call; if it encounters a
sibling response, it preserves the complete frame or fragmented HPACK block in
wire order and returns `ResponseAvailable` so the owning response reader can
consume it without loss. The keep-alive driver
waits until a full interval of peer receive inactivity, supports Hyper-shaped
active-stream versus `while_idle` policy, and
then requires the matching ACK within a separate timeout. Both use awake-clock
absolute deadlines: stale ACKs and interleaved SETTINGS, PING, WINDOW_UPDATE,
PRIORITY, GOAWAY, and extension control traffic cannot renew the ACK budget.
Interleaved application frames are retained in wire order for the next request/
response reader. `Limits.max_pending_ping_frames` bounds that queue; the frame
that reaches the cap remains recoverable even though the probe returns
`MessageTooLarge`. Local cleartext tests cover silent-peer timeout, stale-ACK
and control-frame pressure, receive-activity rescheduling, idle skip/opt-in,
active response preservation, request/response frame preservation, queue-cap
preservation, partial-frame timeout recovery, one-budget control-frame waits,
and tunnel timeout recovery; native TLS tests cover both direct PING and
scheduled idle keep-alive. Unlike Hyper's continuously polled background
connection driver,
the blocking netz driver deliberately runs one cycle at a time and must be the
sole frame reader; applications repeat it from their owning event loop.

Peer-provided RFC 8336 ORIGIN and RFC 7838 ALTSVC metadata are also bounded for
the lifetime of each HTTP/2 connection. `Limits.max_peer_origins` and
`Limits.max_alternative_services` default to 256; duplicate origins consume no
new capacity, and an existing ALTSVC key may still be replaced at capacity.
Additional unique advisory entries are ignored without closing the connection.
Focused state and wire tests verify that retained counts and capacities stop
growing while later PING traffic remains usable. Their list/index pairs are
now allocated independently on first use rather than embedded in every
connection. The speculative HPACK decoder used only while synchronizing a
two-phase graceful shutdown and the second HPACK encoder used only for
transactional batch writes are likewise allocated on first use. Server-push
reservation queues and indexes now use the same lazy ownership model; clients
that advertise `SETTINGS_ENABLE_PUSH=0` and servers that never initiate push do
not allocate it. Inbound SETTINGS validation follows RFC 9113's role asymmetry:
clients accept a server's explicit `SETTINGS_ENABLE_PUSH=0` but reject `1`,
while servers accept either valid client value. Initial and established
SETTINGS paths now emit a connection-level GOAWAY before failing: an oversized
`SETTINGS_INITIAL_WINDOW_SIZE` uses `FLOW_CONTROL_ERROR`, while invalid boolean,
frame-size, role, and irreversible extension values use `PROTOCOL_ERROR`. RFC
9218 update and idle-reservation indexes are also retained only after the first
priority operation; the ordinary stream lifecycle takes a null-state fast path.
Complete HTTP/2 frame borrows now retain one retry span when copying into
independent ownership cannot allocate. Owned, duplex, PING/keep-alive and
direct-response handoffs use the same frame-reader transaction, so the failed
frame remains ahead of later buffered or socket data. A replay keeps its
original activity timestamp instead of renewing keep-alive merely because
local allocation is retried. The retry span adds 16 bytes to a 64-bit
connection and owns no additional heap buffer. Queued owning frames exposed
through borrowed reads transfer their original owner without another copy;
direct copy retries also retire the retry span once ownership succeeds.
Tests include repeated OOM, coalesced frames,
real TCP/FIN and an application frame encountered while waiting for PING ACK.
Server aggregate, streaming, and batch request readers now retire connection
reuse when an internal allocation failure discards admitted headers, body,
trailers, or an unfinished HPACK section. Their DATA credit is returned before
stream windows are removed, and queued sibling requests are canceled and freed.
Complete siblings transfer header ownership before enqueueing, so a failed
queue allocation releases fields exactly once. Terminal cancellation uses
stack-encoded RST_STREAM without allocating reset history; a failed cancellation
or credit-refund write prevents later cleanup frames from extending a partial prefix.
Frame-buffer allocation failure before consuming HEADERS preserves input for retry,
while an application's streaming callback returning OutOfMemory retains the
existing stream-local rejection policy. Exhaustive allocator faults cover
bounded and unbounded readers, declared and growing bodies, padded DATA,
fragmented headers, trailers, sibling handoff, real TCP input, exact cancellation
frames, connection-credit refunds, and partial reset writes.
Single client aggregate and streaming responses, including Extended CONNECT
attempts, now apply the same terminal policy to internal allocation failure.
Direct response readers reject reuse after a discarded message instead of
consuming later buffered HEADERS. Terminal cancellation requires no reset-history
allocation, and DATA refunds stop after a failed cleanup write. Extended CONNECT
rejection aggregation tracks the whole operation's unreleased DATA credit,
including padding, so failure after a later body or trailer allocation restores
the earlier accepted payload as well. Application callbacks returning OutOfMemory
retain stream-local cancellation when cleanup succeeds; failed refunds or resets
retire reuse while returning the original callback error. Fault tests cover
bounded and unbounded readers, informational responses, dynamic-table entries,
TCP input, accepted and rejected CONNECT, head/DATA/FIN callbacks, and partial
refund/reset writes.
Response trailers are decoded before a short body is rejected, preserving
their HPACK dynamic-table updates for subsequent streams. Both aggregate and
Extended CONNECT rejection readers follow the existing streaming order;
fragmented trailer tests reference the newly inserted dynamic entry from a
healthy response after the first stream's Content-Length failure.
Single-response HEAD/204/304 drains now refund pure-padding DATA immediately
because no application body slice exists to release its flow-controlled bytes.
Nonfinal padding returns connection and stream credit; final padding returns
connection credit without reopening the ended receive half. Forbidden trailers
still complete HPACK decoding before stream rejection, and a complete peer reset
remains reusable in streaming readers. The drain lives in
`runtime/response/forbidden_body.zig` with fault tests for output allocation,
compression/CONTINUATION errors, and partially written refunds. Wire assertions
check exact WINDOW_UPDATE and RST_STREAM values, while four-byte-window TCP and
TLS 1.2/1.3 tests require a real refund before the peer can send the final DATA;
later responses reference the rejected trailers' dynamic-table entries.
The same decode-before-rejection rule now applies to aggregate, callback,
body-upload, and independent-deadline response batches. Their shared trailer
reader completes HPACK before checking forbidden-body or END_STREAM semantics,
so valid dynamic entries remain usable by a healthy sibling after rejection.
Complete field-count/list-size failures retain stream-level limits and shared
table synchronization; decode OOM retires reuse. Independent batch teardown
also sends the classified connection GOAWAY for compression or CONTINUATION
errors. Buffered and real-TCP tests cover HEAD/204/304, both END_STREAM states,
fragmented trailers, exact reset/GOAWAY codes, output limits, allocation faults,
and bounded/unbounded readers across all eight batch forms.
Successful DATA processing now returns padding overhead across request,
response, batch, independent-deadline, duplex, tunnel, and push readers. The
whole wire payload is charged before validation; only a successful content
delivery or retention commits padding release, preserving full-payload refunds
when message validation, allocation, or callbacks fail. Pad Length itself is
included even when its value is zero. A shared capacity plan merges padding
release with low-watermark refills into one WINDOW_UPDATE submission, retaining
only content credit and avoiding redundant grants. END_STREAM never recreates
a receive window or grants new stream credit. Adaptive growth reserves room for
pending padding refunds near the protocol window maximum. Bounded readers carry
their deadline through the new refund, and failed writes retire the stream and
stop later cleanup output. Tests cover all response/request receive forms,
pushes, exact wire increments, maximum padding, shifted request-batch credit,
adaptive growth, partial writes, and four-byte-window TCP/TLS 1.2/1.3 exchanges.
Buffered pushes now record the connection DATA credit they still own. Peer
reset, message/trailer rejection, receive quota failure, and explicit push
cancellation return that held credit before removing stream windows; only the
offending current DATA payload is added to its historical refund. A committed
whole-connection refill clears every push's credit through a generation marker,
and active aggregate/streaming or independent-deadline parent readers observe
that marker before their own failure refunds. Adaptive grants and padding
returns retain their distinct accounting. Complete pushed responses remain
readable after a late reset or failed cleanup write. Cancellation reserves reset
history before refunding, so pre-write OOM preserves promise ownership and credit;
partial refund/reset writes retire reuse and stop subsequent cleanup output.
Coalesced-frame and real TCP/TLS 1.2/1.3 tests cover failed and completed siblings,
parent-triggered and push-triggered refills, exact peer-side window restoration,
reset/quota/trailer/cancel paths, allocation faults, and partial writes.
Late DATA on a completed push uses the same refund and reset failure rules:
it returns only the current frame's flow-controlled payload, preserves the
committed response and its earlier content credit, and sends STREAM_CLOSED
when cleanup succeeds. Partial refund/reset writes, including errors reported
as peer close, stop all subsequent cleanup bytes. Fault-injected prefix tests
retain both complete pushed responses after failure, and TCP/TLS 1.2/1.3 tests
verify the late-frame refund, exact reset code, and following request reuse.
The shared control, WINDOW_UPDATE, and reset writers also refuse output after
an indeterminate cleanup prefix, including automatic replies to a PING already
buffered behind that late DATA frame.
The public `SettingsIterator` prevalidates a borrowed SETTINGS payload without
allocating descriptors. Established connections use it for setting updates,
while owned parsing retains its existing result type. The peer policy lives
in `runtime/settings/apply.zig`; duplicate values preserve wire order, unknown
identifiers remain ignorable, and initial/irreversible extension policies and
GOAWAY classifications still apply. Invalid scalar values are rejected before
any setting is applied, including under an allocator that fails immediately.
On 64-bit targets the earlier lazy-state changes reduced
`runtime.Connection` from 2,496 to 1,840 bytes: 80 bytes from peer metadata,
112 bytes after alignment from the cold decoder, 160 bytes from batch staging,
160 bytes from push state, 112 bytes after alignment from priority state, and
32 bytes after alignment from tag-free pending frame/header slots. Client and
server duplex streams also drop from 128 to 120 bytes and from 216 to 208 bytes
respectively.
Layout, disabled-limit, ownership-transfer, retry, and exhaustive
allocation-failure tests cover these boundaries; this is fixed-state evidence,
not a throughput claim.

Inbound HPACK decoding now enforces `Limits.max_header_list_size` while walking
the compressed block rather than after materializing every header. Static,
dynamic and Huffman-backed fields are charged using RFC 9113's uncompressed
`name + value + 32` accounting before allocating application-visible output.
The two `usize` limits emitted as `SETTINGS_HEADER_TABLE_SIZE` and
`SETTINGS_MAX_HEADER_LIST_SIZE` must fit the protocol's 32-bit setting value;
connection and listener construction now rejects larger values instead of
silently advertising `2^32-1` while enforcing a different local policy. The
maximum representable value is preserved exactly in the encoded SETTINGS.
HPACK prefix-integer decoding likewise accepts the complete `u64` range. Its
final high-order group uses checked shifting and addition, while unterminated
or wider encodings return `IntegerOverflow` instead of truncating high bits or
relying on a build-mode overflow trap. Boundary tests round-trip `u64::max`
and reject both terminal and continuing over-width inputs.
After the limit is crossed, the decoder still consumes and validates the rest
of the block and applies incremental-indexing updates, keeping the connection's
compression context synchronized for later streams without retaining oversized
output. Failing-allocator tests cover the allocation-free non-indexed rejection
path, while a second block proves indexed state survives an oversized first
block. Incremental literals also interpret all six name-index bits correctly;
the high index bit is no longer confused with the Never Indexed marker from
the separate four-bit representation. HPACK dynamic-table entries and decoded
dynamic indexed fields now each keep name/value bytes in one contiguous
allocation; eviction, clear, clone and allocation-failure tests cover the
single-owner invariant while the public field slices remain unchanged. A
warmed-table regression verifies each additional insertion needs one string
allocation rather than two. Decoder tables additionally omit the encoder-only
name and exact-value hash indexes: inbound wire references are positional, so
maintaining those maps spent two probes and retained capacity without serving
a decode operation. The HPACK benchmark now obtains its monotonic clock from
zio and reports the backend explicitly; its historical numbers below predate
that migration. It reports encoder and decoder churn separately; three pinned
ReleaseFast runs measured 277-282 ns/insert with
reverse indexes and 46-50 ns/insert for the decoder's positional-only table.
Allocation, eviction, clone and failure-path tests verify the no-index
lifecycle while encoder lookup behavior remains unchanged.
Encoder eviction now reuses its lookup probe: `removeLatestIndexes` obtains the
key/value pointer with `getEntry` and deletes it with `removeByPtr` instead of
a `get` followed by a second hashed `remove`. The maps remain exact
string-keyed, so collisions cannot change lookup results. An eight-pair
fixed-binary interleaved comparison at 200,000 churn insertions measured
184.0 ns/insert baseline median (175-226) versus 158.0 ns/insert (152-166), a
14.1% reduction with the candidate winning every pair; the decoder-only
control stayed at 31.5 versus 32.0 ns/insert, as expected because decoders do
not maintain the indexes. The same change on the QPACK indexes measured
106.5 versus 101.5 ns/insert but won only 7/8 pairs with overlapping ranges,
so it was reverted and retained as negative evidence. The HTTP/2 root passed
1,014 tests and the bidirectional Hyper TLS interop gate passed. See
`docs/evidence/http2_hpack_eviction_probe_reuse/2026-12-08.json`.
Both encoder indexes now also cache the insertion-time name and exact hash in
the key struct and a parallel per-entry array; `hash()` returns the cached
value while `eql` still compares the borrowed bytes, so collisions cannot
change results. Eviction and compaction no longer rehash strings. Eight
interleaved fixed-binary pairs measured 151.5 ns/insert at `306a8440` versus
108.0 ns/insert, a 1.40x improvement with the candidate winning every pair;
the decoder-only control stayed at 29.0 versus 30.0 ns/insert. Combined with
the probe reuse, encoder churn fell from 184.0 to 108.0 ns/insert (1.70x). The
two embedded dynamic tables add 48 bytes to the connection owner budget
(1,696 to 1,744 in Debug/ReleaseSafe and 1,616 to 1,664 in ReleaseFast), now
documented by the runtime state test. The HTTP/2 root passed 1,014 tests, the
bidirectional Hyper TLS interop gate passed after the host settled, and the
RFC 8441 extended-CONNECT gate passed in direct and Hyper CONNECT proxy modes;
earlier interop attempts were terminated by the host swap guard under external
memory pressure. See `docs/evidence/http2_hpack_cached_hashes/2026-12-08.json`.
HPACK and QPACK now also share one canonical Huffman codec module. HPACK's
encoder writes compressed string bytes directly into its already-reserved
header-block output instead of allocating a temporary encoded slice and then
copying it. A warmed retained-scratch regression uses a failing allocator to
prove compressed never-indexed fields need no transient allocation. Three
pinned ReleaseFast HPACK runs measured 261-265 ns for stateful encode-only,
down from 316-319 ns immediately before this change.
HTTP/3 local SETTINGS validation also rejects every configured numeric value
that cannot be encoded as a 62-bit QUIC varint; the default
`max_field_section_size = u64::max` remains the intentional omitted-setting
sentinel. Handshake session construction applies this before binding or
connecting UDP and now consistently rejects a QPACK blocked-stream limit above
the runtime's concurrent request-stream capacity. Codec boundary tests cover
all six numeric SETTINGS fields and the maximum legal varint, with QPACK table
capacity additionally bounded by the platform's addressable `usize` range.
Incremental control-stream parsing now rejects known-invalid frame declarations
as soon as the type and payload-length varints complete: non-SETTINGS first
frames, duplicate SETTINGS, oversized SETTINGS, impossible single-varint
frames, forbidden DATA/HEADERS/PUSH_PROMISE, and empty or oversized
PRIORITY_UPDATE frames never wait for or retain a payload declared above the
connection's configured policy. Protected and handshake-backed clients and
servers expose `max_priority_update_payload_size`; its 256-byte default matches
quiche, zero rejects every nonempty update, and larger values remain subject to
the independent 64-KiB fragmented-control hard bound. A policy violation maps
to `H3_EXCESSIVE_LOAD` as RFC 9218 recommends, while an intrinsically empty
payload remains `H3_FRAME_ERROR`. The incremental parser enforces the limit as
soon as the length varint completes, and complete-frame calls share the same
check, so the 256-entry state cap cannot multiply attacker-selected payloads
into unbounded retained values. Raw codecs stay policy-neutral and can encode
or parse a larger value for endpoints that deliberately raise the connection
limit.
Request, response, push, and development-runtime message assemblers also
preflight HEADERS and PUSH_PROMISE once their frame header is contiguous. A
field-section frame whose declared wire length cannot fit the configured
`max_stream_buffer` fails immediately and its aggregate entry is discarded
without accumulating the remaining declared payload; DATA and unknown
extensions remain incrementally consumable. This exact ownership bound is
kept separate from the decoded `name + value + 32` SETTINGS limit instead of
using a heuristic encoded/decoded ratio that could reject legal inefficient
QPACK Huffman input.
Unknown control-stream extension frames now retain at most their two QUIC
varints (16 bytes) and discard the declared payload incrementally, including
payloads larger than the ordinary 64-KiB control buffer. A skip counter is part
of cloned control state, while a lightweight parser snapshot restores partial
headers and skip progress if a later frame in the same STREAM fragment fails.
Fragmented-header, allocation-disabled large-frame, batched semantic rollback,
and exhaustive allocation-failure tests preserve SETTINGS-first and known-frame
error behavior while satisfying HTTP/3's unknown-frame ignore requirement.
The explicit counter adds eight bytes to the three WebTransport session layouts
that embed this HTTP/3 control state; Debug and ReleaseFast size baselines lock
that cost, while the development client layout remains unchanged.
The runtime owning decode path first replaced per-field Huffman/dynamic output
allocations with a stack-staged byte sequence, a descriptor array and one
shared contiguous string block. Offset-based plans keep slices valid while
scratch grows, and bounded decode still consumes incremental-indexing fields
after an output limit so the connection table stays synchronized. Three pinned
runs measured that two-output-allocation stage at 1,246-1,253 ns for this
seven-field benchmark; the later single-allocation layout is described below.
HTTP/2 receive paths now decode the overwhelmingly common END_HEADERS block
directly from the buffered frame instead of first copying it into a temporary
ArrayList. Fragmented HEADERS and PUSH_PROMISE sequences retain one assembly
buffer per connection because each continuation read invalidates the previous
frame borrow; consecutive fragmented round trips verify stable capacity and
backing storage. A focused single-frame test verifies that this scratch remains
entirely unallocated. The full 2,958-test Netz suite, strict h2spec 147/147 run,
bidirectional Hyper h2c/TLS gate, and h2 Push/1xx gate remain green. Five
CPU-0 runs of the matched h2c matrix measured 9.555-9.920 us for consecutive
empty requests, 10.051-10.498 us for 10-byte requests, 22.744-22.921 us for
100-KiB requests, 25.630-25.815 us per ten-request empty batch, 1.658-1.707 ms
for the ten-stream request-body batch, and 1.685-1.703 ms for the ten-stream
1-MiB response batch. These are current regression ranges; the dated matched
Hyper comparison above remains the cross-stack evidence.
Aggregate request and response reads now also keep the complete common-case
wire frame borrowed through immediate HPACK decode/body copy, matching the
existing streaming response path. A queued application frame remains owned
until the iteration finishes, and fragmented HEADERS copy the first fragment
into connection-owned continuation scratch before advancing the frame reader.
Warmup-scoped h2c allocator telemetry attributes the removed copies exactly:
the empty exchange fell from six to four allocations per request, eliminating
one 19-byte request frame and one 11-byte response frame while retaining the
two owned HPACK allocations at each endpoint at that intermediate stage.
Existing CONTINUATION and interleaved-request tests cover borrowed lifetime and
the pending-frame owning fallback.
HPACK owned decode then coalesces each descriptor array and its contiguous
name/value bytes into one aligned allocation. `freeOwnedFields` detects that
layout while retaining compatibility with existing callers that provide a
separate `block_storage`. The same warmed empty exchange therefore fell again
from four allocations to two per request, one owned header block at each
endpoint, with unchanged cumulative bytes. Allocation-failure coverage and
pointer-layout assertions exercise the combined ownership contract; an
integration regression swaps in allocation-tracking allocators around the
second aggregate request and response read and requires exactly one HPACK
allocation on each side.
The public per-field `Hpack.Decoder.decodeBlock` and `decodeLiteralBlock`
entry points now retain each materialized field locally until its output-array
append succeeds. Truncated or malformed values, failed dynamic-table insertion,
and failed array growth release Huffman strings and dynamic-index copies as
well as earlier output fields. Compression-table entries keep their separate
ownership. The implementation lives in `http2/hpack/decode_fields.zig`, with
adjacent allocation-failure, all-prefix truncation, and table-lifetime tests
using an independent RFC 7541 Huffman vector. Parser fuzzing now covers these
two public entry points alongside the bounded contiguous-ownership decoder.
The focused HPACK suite passes 110 tests in Debug and ReleaseFast; both parser
seed/mutation tests pass in each build mode, and package reachability passes.
Known-length aggregate request bodies now reserve their validated
`Content-Length` exactly and transfer that buffer directly into `OwnedRequest`.
Previously a 10-byte POST grew to a 143-byte `ArrayList` allocation and then
allocated/copied the exact 10-byte result. Warmed h2c telemetry now reports
three allocations per exchange rather than four, and the integration
allocation regression first warms DATA flow-control storage before requiring
only the combined request-header block and exact body allocation on the server.
Known-length aggregate responses now use the same exact reservation and direct
ownership transfer. A dedicated 10-byte response scenario dropped from four to
three allocations per exchange and removed the same transient 143-byte growth
block; its warmed fixed-binary range was 10.006-10.363 us/op versus the captured
16.843-us pre-change sample. Client-side allocation regression permits only the
combined response-header block and exact body allocation after warmup.
Aggregate response batches now likewise consume ordinary frames through the
reusable borrowed reader rather than duplicating every response frame. The
parallel x10 empty workload removed 20,000 exact 11-byte allocations across
2,000 measured batches (80,000 to 60,000 total calls). A focused batch test
warms the connection, reads three responses through the aggregate state
machine, and permits only their three combined HPACK ownership blocks.
Transactional batch encoders now use a second connection-owned HPACK encoder
as reusable staging storage. Copying live state reuses dynamic-entry blocks,
both lookup-index tables and encoded scratch; a successful write swaps live and
staging encoders, while a validation/encoding failure leaves live state intact.
The warmed parallel x10 empty workload consequently fell from 60,000 to 40,000
allocations over 2,000 batches. Its exact-size telemetry contains only one
request and one response HPACK ownership block per exchange; encoder staging is
allocation-free. HPACK fail-first reuse and runtime rollback tests protect both
the allocation and transactional guarantees.
The single-stream streaming request path now borrows its initial HEADERS frame
as well as subsequent DATA. The 100-KiB POST telemetry dropped from 6,020 to
4,020 allocations over 2,000 requests by removing one exact 26-byte frame copy
per request; the two remaining steady-state allocations are the request and
response HPACK ownership blocks. The integration allocation test exercises the
same header-plus-streamed-DATA path after warmup.
The bidirectional Hyper process gate now exercises that boundary directly over
h2c and TLS. A netz client waits through an idle interval, receives Hyper/h2's
PING ACK, and completes another request on the same connection. In the reverse
direction Hyper enables its actual 25 ms background keep-alive with idle probes
using the harness's Tokio-backed implementation of Hyper's timer interface,
waits 100 ms, and then completes another request through the netz server. This
proves netz services external PINGs rather than relying only on local peers.
The same process gate now runs four URI requests through
`http2.client_pool.Pool` over both h2c and certificate-verified TLS. The final
two requests are a 303 POST-to-GET redirect chain; netz verifies the final body,
one followed redirect and one idle/total connection afterward, while the Hyper
process confirms that all four requests arrived on its single accepted
connection.
Single-stream cancellation and ordinary GOAWAY now use caller-buffer frame
encoders: the fixed 13-byte RST_STREAM always stays on the stack, and common
GOAWAY debug strings use a bounded 256-byte stack path with an exact heap
fallback only for larger diagnostics. The public helpers retain ArrayList
compatibility while wire-parity and short-buffer tests cover the direct form.
Late DATA, HEADERS, and duplicate RST_STREAM frames for locally reset streams
are ignored through a bounded, configurable `Limits.max_reset_stream_history`
FIFO with an O(1) membership index. The default retains up to 64 stream IDs
for at least `Limits.reset_stream_duration` (one second by default), while zero
capacity disables tolerance. Expired entries are reclaimed lazily without a
background timer; when the fixed capacity is full, a newer reset is left
untracked rather than evicting an older stream before its retention deadline.
Capacity is reserved before a RST_STREAM becomes visible, including batch
cancellation, so allocation failure cannot leave wire and local reset state
inconsistent.
Bounded reads now carry their original deadline through late reset-stream
HEADERS/CONTINUATION consumption and control-frame replies, including
connection-credit refunds. A canceled stream cannot extend a PING, response,
duplex, or push wait by withholding its continuation. If that deadline loses
a stack-owned partial HPACK block, the parent becomes unusable instead of
accepting later frames with ambiguous compression state. Duplex/push ingress
consumes continuations from its existing transport owner rather than recursively
entering an ordinary reader or replaying older queued sibling frames. Real-TCP
tests cover timed-out PING/response/duplex reads and completed late headers whose
dynamic entries remain usable by a following response on the same connection.
Ignored late HEADERS now decode through HPACK's discard path, which applies
dynamic-table updates without allocating application field output. Their
decoded field-count and list-size limits no longer interrupt unrelated PINGs;
compressed assembly bounds and malformed HPACK still fail. Every unrecoverable
discard error, including allocation failure and a broken CONTINUATION sequence,
retires connection reuse. Already decoded queued fields are freed once, and
partial deferred sections finish without reapplying dynamic entries. Focused
fault tests cover those failures, both deferred states, zero output allocation,
and a terminal assembly overflow that preserves the following dynamic index.
When a valid peer request exceeds the advertised local concurrent-stream
limit, every server request reader now consumes and decodes its complete HPACK
field section, sends `RST_STREAM(REFUSED_STREAM)`, and continues serving the
connection instead of surfacing a connection-fatal flow-control error. The
refused stream advances the observed stream-ID cursor without entering active,
window, response, priority, callback, or pending-request state. Fragmented
HEADERS coverage proves that dynamic-table mutations survive refusal and can be
referenced by a later request after capacity is released; late DATA, trailers,
and duplicate resets use the same bounded reset-history policy described above.
Once a capacity-refused section is completely decoded, request field-value and
Content-Length validation errors send `RST_STREAM(PROTOCOL_ERROR)` for that
stream. Complete field-count, header-list, and terminal continuation-limit
rejections retain `REFUSED_STREAM`; their HPACK updates are already synchronized.
Those stream-local outcomes do not terminate an aggregate, streaming, batch,
duplex, or Extended CONNECT accept loop, and do not overwrite a sibling's error
state. Fault tests keep one request active, reject the excess stream, then use
its dynamic entries in the next healthy request and verify the exact reset on
the wire. Compression corruption, allocation failure and unfinished assembly
overflow still prevent connection reuse.
Remotely reset requests waiting in the server's pending-accept queue are
tracked separately through `Limits.max_pending_accept_reset_streams`, matching
Rust h2's defense against reset-after-HEADERS churn that no longer counts
toward stream concurrency. Once a peer reset for a queued request is consumed,
netz immediately frees that request's owned headers/body/trailers, leaves a
small tombstone in accept order so later accepts cannot surface the canceled
stream, and decrements the accounting only when the application drains past
that queue position. The default bound is 20. Exceeding it sends
`GOAWAY(ENHANCE_YOUR_CALM, "too_many_resets")`, marks the connection locally
unusable, and drops any remaining queued accepts rather than retaining
unbounded queued-cancel memory. Focused regressions cover queued sibling
cancellation during aggregate, single-request streaming, and batch-streaming
request reads, unrelated queue integrity, tombstone slot reuse without
allocation, and the exact GOAWAY code and debug string on overflow.
The remaining fixed control helpers expose the same allocation-free boundary:
PING encodes its complete 17-byte frame and WINDOW_UPDATE its complete 13-byte
frame into exact caller-owned arrays. Their compatibility writers still grow
the destination only once and encode directly into its final storage, while
wire-parity tests and the zero-window-increment rejection cover the new API.
The runtime already wrote these two frame types as a stack header plus borrowed
payload, so it deliberately keeps that scatter/gather path rather than copying
them into a second contiguous buffer. A pinned full h2c benchmark after this
API addition measured 10.120 us for consecutive empty requests, 22.990 us for
100-KiB requests, and 27.482 us per ten-request empty batch; these are a
regression sample, not a claim that this helper-only addition accelerates the
runtime. h2spec strict remains 147/147, and the bidirectional Hyper h2c/TLS
keep-alive, cancellation and GOAWAY gate remains green.

HTTP/1 clients can now adopt a caller-connected SOCKS5 tunnel directly for
cleartext requests or perform the origin TLS handshake under the caller's
existing absolute deadline. The TLS adoption API copies the origin authority,
retains the origin host for certificate verification, and owns stream cleanup
on every validation or handshake failure. The independent Python gate sends
remote-DNS SOCKS CONNECT requests and completes both HTTP and certificate- and
hostname-verified HTTPS without exposing the proxy authority in Host or TLS
identity.

The lower-level HTTP/2 surface now exposes this TCP route independently of the
unified client. `http2.socks5_runtime.Client` performs SOCKS5 CONNECT with
proxy-side destination DNS, then transfers the raw tunnel into
`runtime.Client.adoptTlsStream{,WithTimeout,WithDeadline}`. The same
three-form family covers `adoptPriorKnowledgeStream*` and
`adoptNegotiatedTls*`; a non-positive relative timeout is rejected before
ownership transfer, matching `adoptTlsStreamWithTimeout`. The SOCKS error set
stays in the composition module instead of widening core Connection state. Host
validation and origin-authority allocation happen before proxy I/O; the exact
awake deadline then spans proxy connection/authentication/CONNECT, TLS
certificate and hostname verification, mandatory `h2` ALPN, preface and peer
SETTINGS. The existing Python gate now requires a fifth domain-form tunnel for
this direct API and returns an independent `h2-direct-socks` response. Evidence
is recorded in `docs/evidence/http2_socks5_proxy/2026-10-31.json`.

The unified HTTP client and bounded connection pool now take the same fixed
SOCKS5 route. Cleartext HTTP/1, cleartext HTTP/2 prior knowledge, and HTTPS
ALPN negotiation all run on the returned tunnel; redirect hops open new
remote-DNS tunnels while pooled requests to one authority reuse the negotiated
connection. Cross-origin credential and TLS-ticket policy remains in the shared
redirect engine. A Python peer gate verifies a two-origin HTTP/1 redirect with
Authorization stripping, certificate-verified TLS 1.3 selecting HTTP/2, and
two pooled HTTP/1 requests over exactly one SOCKS tunnel. The same unified Pool
now composes this route with HTTP/3 through RFC 1928 UDP ASSOCIATE with a
control-connection-owned lifetime, IPv4/IPv6/domain
datagram framing, explicit fragment rejection, wildcard relay normalization,
caller-buffer sends/receives, relay-source validation, and an independent
Python UDP relay gate. `quic.runtime.Endpoint.fromSocks5Association` now moves
that association into the existing QUIC socket owner, preserves exact batch
prefix progress, restores each relayed source address, keeps the TCP control
stream alive, and explicitly disables destination-path ECN plus GSO/GRO rather
than applying relay-hop metadata to QUIC. Existing caller-owned
`HandshakeClient.connectFrom` and WebTransport endpoint-client surfaces can use
this endpoint without a second UDP reader. The default H3 pool connector now
opens one association per exclusive QUIC connection, keeps origin and Alt-Svc
DNS at the proxy, preserves SNI/`:authority`, carries the request deadline over
proxy setup plus QUIC/TLS, and falls back from optional 0-RTT through the same
route rather than bypassing it. A Python/quic-go process gate proves HTTPS
discovery followed by certificate-verified H3 over the proxy. A fresh
2026-11-01 SOCKS5 run passed the HTTP matrix with one redirect, cleartext
HTTP/1, cleartext HTTP/2, direct h2, TLS 1.3 hostname verification, five tunnels
and two pooled requests over one tunnel, and the UDP ASSOCIATE matrix with
RFC 1929 authentication, wildcard relay normalization, fragment rejection,
control lifetime and QUIC ECN/GSO/GRO fallback; see
`docs/evidence/http_socks5/2026-11-01.json` and
`docs/evidence/socks5_udp/2026-11-01.json`. Shared-H3
mode now initializes that association lazily on the first H3 request, so Pool
construction and TCP fallback remain free of proxy network side effects. Its
bounded `max_socks5_shared_routes` registry assigns stable per-domain logical
peers; outbound packets retain proxy DNS, while the CID dispatcher restores the
right logical source only after it has identified the pending or established
connection. Each route also bounds its real DNS source aliases: pending
handshakes register authenticated-by-CID initial sources, established traffic
restores only those aliases, and a new IPv4/IPv6 tuple remains visible to QUIC
preferred-address/path validation. Because the UDP socket addresses only the
SOCKS relay, one endpoint can encapsulate targets from either IP family without
binding a second local socket. A real QUIC gate now carries an IPv6 advertised
preferred address through an IPv4 relay, preserves the first sequence-1 packet
across server handshake promotion, completes path validation, switches the
server's local endpoint, and exchanges a post-migration PING over that same
association. Route references belong to the acquisition and
transfer to its established entry; cancellation, failed handshakes, racing
losers, idle eviction, and Pool close release them only after CID unregister
and connection teardown. A failure test times out two different hostnames
through a one-route endpoint and proves each failed pending route is reclaimed.
The process gate uses a two-route limit while rotating through three remote-only
origins and four QUIC connections over one association: creating C evicts A,
then reconnecting A evicts B, proving churn reuses capacity without confusing
identical relay source IP/port tuples or crossing TLS/`:authority` state.

## Idle HTTP/2 client input progress

`Connection.pumpClientWith{Timeout,Deadline}` now permits one connection owner
to advance input before any stream handle exists. It uses the same retained
frame routing, HPACK ordering and control handling as the duplex owner, while
applying the original caller deadline to both input and control replies. The
existing `pumpClientDuplexWithDeadline` still requires a registered handle.

Focused regressions consume SETTINGS that change stream capacity from zero to
one, open the next stream only after capacity returns, retain queued input on
an expired operation, and resume after a read timeout. The independent gRPC
HTTP/2 peer also restores a zero-capacity connection before its next Health
Watch starts and requires that recovery to send no PING probes.

The idle/health gate passed 173/173 tests, the existing duplex-owner gate
passed 161/161, and the independent HTTP/2 gate passed 8/8 build steps. Evidence
is recorded in `docs/evidence/grpc_ordinary_health_gate/2026-11-02-restart.json`.

## Remaining evidence

HTTP/1 public response persistence metadata now shares the runtime's framing
policy. Borrowed/owned heads, complete response images and streaming metadata
report EOF-delimited entities, 101 responses and successful CONNECT responses
as non-reusable for HTTP, even when Connection requests keep-alive. HEAD and
204/304 remain persistent when their connection fields allow it. A complete
undelimited response image now exposes every body byte through EOF, matching
the response-head parser's `close_delimited` framing instead of relying on a
runtime-only correction. Incremental callers use response-head parsing until
EOF proves the full image. The shared policy lives in
`src/http1/response_framing.zig`; codec and streaming tests check exact body and
handoff boundaries, with real TCP checks for client retirement. The Hyper gate
also emits unknown-length HTTP/1.0 bodies over cleartext and rustls, and verifies
aggregate/streaming metadata and refusal of subsequent HTTP requests. Existing
CONNECT and Upgrade gates continue to exchange buffered tunnel bytes.

The shared `fuzz-parsers` target exercises strict borrowed and owned HTTP/1
request/response parsing and chunked decoding; HTTP/2 frame envelopes, known
payload shapes, SETTINGS, HPACK blocks, and Huffman input; and HTTP/3 frames,
control streams, messages, SETTINGS, QPACK instructions, and bounded field
blocks. Inputs are capped at 64 KiB and owned results are leak-checked. Default
tests replay structured seeds and deterministic mutations; Zig's `--fuzz` mode
adds coverage-guided search. The companion `fuzz-stateful` target drives
bounded HTTP/1 incremental and pipelined message sequences, HTTP/2 flow-window
and HPACK dynamic-table transitions, and HTTP/3 split control frames and QPACK
table transitions. It found and now guards an HPACK compaction bug in which
duplicate-name lookup keys could outlive their backing entry. Live socket
scheduling is additionally covered for HTTP/1 by `fuzz-http1-connection`: each
bounded input runs through the production loopback TCP client/server and checks
persistent reuse, complete and streaming fixed/chunked request bodies, chunked
response trailers, HEAD body suppression, and request/response-selected close
boundaries against an independent operation model. The sibling
`fuzz-http1-tls-connection` target carries that state model over authenticated
TLS 1.3, checks `http/1.1` ALPN and cipher metadata, and mutates bidirectional
traffic-key updates across persistent and rotated connections. The dedicated
`fuzz-http2-connection` target covers real h2c connection state: ordinary
and streaming bodies, request trailers, reversed two-stream response batches,
PING, RST_STREAM cancellation, GOAWAY and connection rotation. The sibling
`fuzz-http2-tls-connection` target carries the same state model over
authenticated TLS 1.3, checks mandatory `h2` ALPN and cipher metadata, and
mutates bidirectional traffic-key updates between HTTP/2 operations. The
dedicated `fuzz-http3-connection` target covers authenticated QUIC/TLS HTTP/3
connection state: complete and streaming bodies, request and response trailers,
reversed multiplexed responses, cancellation, HEAD body suppression, and
terminal two-phase GOAWAY. Fresh 2026-11-01 runs passed
`fuzz-http1-tls-connection`, `fuzz-http2-tls-connection` and
`fuzz-http3-connection` at 3/3 each; see
`docs/evidence/live_fuzz/2026-11-01.json`.

The persistent server now treats peer EOF at an empty request
boundary as orderly retirement instead of a connection failure. A client may
send one or more complete HTTP/1 requests, shut down its write half, and still
receive every response; `serve` then returns the completed request count and
`serveUntil` reuses its worker without notifying the connection-error observer.
This does not relax request framing: a partial head, short Content-Length body,
or unterminated chunked body still fails with `ConnectionClosed`, and public
`serveOne` retains its existing empty-EOF error contract. Native TLS now has
the same HTTP boundary behavior without weakening record authentication:
authenticated `close_notify` is EOF, bare transport EOF is eligible for the
empty-request-boundary exception only, and a partial TLS record or fatal alert
remains an error. Close-delimited HTTPS response bodies complete only on
`close_notify`; a bare EOF fails with `UnexpectedEof`. Real TLS tests cover a
complete request followed by client close-notify, partial request head/fixed
body/chunked body followed by close-notify, idle raw EOF, and a one-byte TLS
record prefix followed by EOF. Record-level tests additionally cover fatal and
malformed alerts, `user_canceled` followed by `close_notify`, header/payload
truncation, and authenticated application data delivered before later
truncation.
Server limits now also expose Hyper-style `keep_alive = false` for the
connection-owning `serve*` helpers. It overrides an application-supplied
`Connection: keep-alive`, writes `Connection: close`, completes the current
response, and retires without dispatching an already buffered pipeline suffix.
Direct `readRequest`/`writeResponse` users retain explicit lifecycle control,
and the default remains persistent.
Connection-owning HTTP/1 serve helpers also reject a handler's non-final
100/102/103-style informational result. They emit one 500 response with
Connection: close, retire the connection, and return InvalidResponse instead
of reading another request while a conforming client is still waiting for the
final response. This matches Hyper's single-response service boundary; direct
writeResponse remains available for applications that explicitly send
informational heads followed by a final response.
HTTP/2 high-level handler boundaries apply the same final-response invariant
without sacrificing multiplexing: `serveOne`, same-connection concurrent
batches, and listener-level `serveConcurrent` replace any handler-returned
100-199 response with a bodyless final 500, then return or record
`InvalidStatus`. The affected stream terminates normally on the wire, siblings
and later requests remain usable, and direct `writeInformationalResponse`
continues to emit explicit 1xx heads before a separate final response. HTTP/3
development `serveConcurrent` and authenticated `serveOne` use the same
500-plus-`InvalidStatus` rule, while `sendResponseWithInformational` and
`InformationalResponse` retain explicit interim-response behavior.
Connection-owning HTTP/2 server APIs now also reflect request-read protocol
failures on the wire before returning the original local error. Malformed HPACK
emits `GOAWAY(COMPRESSION_ERROR)`, while a broken HEADERS/CONTINUATION sequence
emits `GOAWAY(PROTOCOL_ERROR)`. Direct `readRequest` remains write-free for
callers that own connection policy. The HPACK decoder records whether a shared
`BufferTooShort` came from malformed input or only the configured output-field
limit, preserving the public error contract without misclassifying resource
policy as compression failure. Real h2c tests cover `serveOne` and
`serveConcurrent`, exact GOAWAY codes, original server-side errors, and zero
handler invocation. Once a request stream has been admitted, malformed request
headers, pseudo-header omissions, negotiated Extended CONNECT violations, and
Content-Length mismatches instead receive `RST_STREAM(PROTOCOL_ERROR)`; the
server returns the original local error and can continue serving a sibling
stream on the same connection. Direct request readers retain explicit wire
policy.
HTTP/2 TCP, Unix, TLS, and h2c-upgrade listener `acceptWithTimeout`/
`acceptWithDeadline` calls now apply one absolute budget from the start of
socket acceptance through protocol bootstrap. The accept/timer race explicitly
closes any socket completed after timeout, so periodic idle-listener work and
shutdown checks cannot leak descriptors or wait indefinitely.
HTTP/1 TLS listener bounded accept uses the same shared race helper, extending
its existing TLS-handshake deadline to cover idle socket acceptance as well.
Client aggregate and streaming response readers now apply the symmetric rule:
malformed response fields, status, or Content-Length reset only the affected
stream with `PROTOCOL_ERROR`; configured response-size overflow uses
`ENHANCE_YOUR_CALM`; malformed HPACK or a broken CONTINUATION chain remains a
connection-level GOAWAY. RFC 9412 ORIGIN and the registered WebTransport stream
frame type are rejected when misplaced on request/response message streams by
both aggregate and incremental readers; the runtime emits
`H3_FRAME_UNEXPECTED`, while genuinely unknown extension frames remain
ignorable. Batch readers send the precise reset for the offending
member and `CANCEL` for other unfinished members in one write, while completed
and peer-reset members are left untouched. Too many informational responses
use `ENHANCE_YOUR_CALM`; an unterminated continuation flood is likewise a
connection error because the next frame boundary cannot be recovered. Rejected
DATA restores its already-consumed connection receive credit before stream
cleanup. Real h2c tests cover aggregate, streaming, and batch response paths,
sibling reuse, and connection-error precedence.
Response DATA length is now checked before retention, borrowed callbacks, or
duplex events. A declared Content-Length is enforced as an upper bound even
without END_STREAM, and a short final DATA frame is rejected before delivery.
Aggregate, streaming, ordinary batch, independently-deadlined batch, duplex,
and Extended CONNECT rejection readers share the checked growth rule with
push buffering; HEAD/304 representation lengths keep their existing semantics.
Classified stream errors on bounded callback reads retain their stream-local
reset policy without entering timeout cleanup. Rejected padded DATA returns
its full charged connection payload, and independent batch cleanup records
only the net credit still held after processing, preventing a second refund.
Real h2c regressions cover both length violations across these reader paths,
zero delivery of rejected content, exact credit accounting, healthy sibling
completion, and subsequent connection reuse. Direct duplex readers continue
to leave reset policy to their caller, and CONNECT rejection retains its
existing cancellation policy.
Request DATA now uses the same checked content-growth rule before aggregation,
borrowed callbacks, or duplex events. Both padded and unpadded aggregate paths
charge flow control before validation and return the rejected frame's complete
payload credit. Length overruns fail immediately without waiting for
END_STREAM; short final DATA and configured body-limit overflow are rejected
before application delivery. Valid content delivered by earlier DATA remains
observable under the ordinary streaming contract. Connection-owning server
reads reset size-policy failures with ENHANCE_YOUR_CALM, and streaming request
batch cleanup resets the invalid DATA member with its precise protocol or
policy code while cancelling the remaining members. Direct readers retain
caller-owned reset policy. Real h2c regressions cover aggregation, padded
fallback, callbacks, batches, duplex events, and serveOne, including cumulative
overruns, zero invalid-content delivery, exact rejected-DATA credit, no handler
invocation, and subsequent connection reuse.
Independent response batches now distinguish adaptive connection-window growth
from returned DATA credit. DATA receive reports the connection increment that
was actually advertised during its adaptive grant; batch accounting removes
that increment before recording held payload credit. A logical target increase
that omits a WINDOW_UPDATE near the protocol maximum reports zero granted
credit. This preserves existing per-stream credit across growth and returns it
exactly when a malformed response, callback rejection, or deadline terminates
the stream. Real h2c aggregate and streaming regressions trigger deferred
SETTINGS during padded DATA and exercise a subsequent Content-Length overrun,
per-stream expiration, and callback rejection. They verify exact connection
credit, healthy sibling completion, and later reuse.
Server streaming request batches now apply precise wire errors to initial
heads and trailers as well as DATA. The failing admitted stream is reset even
when header validation prevented initialization of its output slot; remaining
response halves receive CANCEL. Invalid fields or lengths use PROTOCOL_ERROR,
resource limits use ENHANCE_YOUR_CALM, and frames on a completed request use
STREAM_CLOSED. Valid requests beyond this API's result capacity or CONNECT
lifetime support are refused with REFUSED_STREAM. Callback rejection remains
CANCEL even when the callback returns InvalidContentLength or Timeout.
Rejected HEADERS sections are still HPACK-decoded before message-state checks,
preserving shared table state for later streams. HPACK failure, invalid
CONTINUATION ordering, and unterminated continuation floods emit one connection
GOAWAY before owned batch state is released. Real h2c regressions cover these cases, exact reset
and GOAWAY codes, rejected-DATA credit, local stream release, synchronized HPACK
reuse, and original application errors.
Completed HEADERS and PUSH_PROMISE sections that cross continuation-count or
compressed assembly-byte limits now finish HPACK validation without retaining
application fields before reporting the stream resource error. The collector
retains at most one terminal frame beyond its assembly bound; an unfinished
over-limit section still terminates the connection. Normal, duplex, deferred,
and pushed header collection use the same completion rule. Rejected promises
receive REFUSED_STREAM while their parent continues; rejected pushed responses
retain their own terminal error. Repeated duplex observation of a rejected
complete block cannot reapply its dynamic-table updates. Real h2c regressions
verify aggregate, callback, server, duplex, and push recovery, indexed fields on
later requests, and compressed-byte overflow. HPACK discard validates malformed
input and releases temporary storage for entries above the stack scratch size,
including every allocation-failure boundary.
Peer HTTP/3 unidirectional-stream classification also waits when a reordered
FIN arrives before offset zero instead of treating the temporarily unavailable
type as malformed. A complete zero-byte stream declares no critical type and
is retired as an unknown extension stream, while a complete truncated varint
still fails with `InvalidStreamType`. Symmetric client/server routing
regressions run with one peer unidirectional stream of credit and then process
an empty stream, an ordinary unknown stream, a reset stream, and a fourth
stream in sequence, proving each terminal case removes its QPACK classifier
state and returns transport `MAX_STREAMS` credit.

1. Add a cancellation-race benchmark that combines reset timing with the
   priority-aware flow scheduler. **Completed:** `bench-http2-flow --priority
   --cancel-after=8` opens ten 1-MiB responses behind 8-KiB stream/65,535-byte
   connection windows, processes eight priority-scheduled DATA callbacks, then
   cancels all unfinished members. The client now writes every RST_STREAM in
   one batch instead of one transport write per stream and drops their retained
   send/receive-window entries. Unlike generic half-close cleanup, this happens
   only at RST_STREAM, where both directions are terminal. Five CPU-0 runs took
   230.4-241.2 us from request submission through server observation of the
   reset batch. One `--stats` run
   used 293 allocations and 1,287,988 peak live bytes. Hyper/h2 has no RFC 9218
   scheduler, so that priority benchmark remains internal timing evidence.
   `zig build bench-http2-cancel-hyper -Doptimize=ReleaseFast` adds a distinct
   cross-client comparison against one fixed, pinned Hyper server. Each of five
   alternating samples uses one persistent h2c connection for twenty warmups
   and 1,000 measured batches. A batch opens a 128-KiB response and a concurrent
   sibling, consumes exactly the 8-KiB stream window, cancels the first body,
   and completes the 16-KiB sibling only after Hyper has dropped its incomplete
   response body upon observing stream cancellation; a final request proves
   connection reuse. The existing reverse-direction interoperability gate
   separately decodes and requires the exact `RST_STREAM(CANCEL)` error code.
   Repeated long five-sample runs measured netz at 132.2-153.6 us/batch by
   median and Hyper at 143.3-200.2 us/batch, a 1.044-1.433x advantage for netz
   in this shape. Short 100-batch exploratory medians ranged from a 0.939x
   regression to a 1.229x advantage and are treated as scheduler noise rather
   than folded into the claim. The netz explicit allocator peak was
   203,352-203,385 bytes
   versus Hyper's process-wide Rust requested-byte peak of 144,750 bytes; those
   allocator scopes differ and are reported without a ratio. Client process
   MaxRSS medians were 11,264-12,288 KiB for netz and 11,264 KiB for Hyper under
   BusyBox `time`, so no RSS advantage is claimed. The strict checker verifies
   every client result, all 1,020 server-observed cancellations and 1,020
   sibling completions per sample, timing arithmetic, reuse, allocation
   arithmetic, RSS source, binary hashes,
   CPU assignment, Cargo lock, and Hyper revision `084473f7`. This is a focused
   same-server cancellation/recovery result, not a general HTTP/2 throughput
   claim.
2. Run the new `bench-http2-flow --stats` allocator telemetry on the full
   netz/Hyper comparison matrix. **Completed for the primary constrained-window
   shape:** both harnesses now report allocation calls, realloc/remap calls,
   cumulative bytes, live bytes, peak live bytes and common size buckets from
   thread-safe process-wide allocator wrappers. The Hyper wrapper delegates to
   `System` and records requested sizes without recursively allocating;
   `tools/bench_hyper_http2_flow.sh` enables it only when passed `--stats`.
   The netz benchmark reports allocation
   calls, cumulative allocated/freed bytes, live bytes, peak live bytes and
   size buckets through a shared thread-safe benchmark allocator; a two-stream
   64-KiB/8-KiB-window smoke observed 293 allocations and 288,461 peak live
   bytes. The Hyper harness now has matching process-wide allocation, free,
   realloc, cumulative-byte, live-byte, peak and size-bucket instrumentation;
   ratios below therefore bind only these equal workload/process scopes.
   On the full 10-stream/1-MiB/8-KiB-window shape, call-stack sampling showed
   WINDOW_UPDATE flow pumping allocating one 13-byte OwnedFrame per control
   frame. The server now consumes those frames directly from retained reader
   storage. Three CPU-0 runs used exactly 1,910 allocations versus 12,948 before
   (85.2% fewer), while peak live bytes stayed 1,286,109 because the eliminated
   frames were transient. Stable runs measured 7.20-7.23 ms/batch; one noisy
   10.81-ms sample is retained as variance rather than folded into a speed
   ratio. Exact-size allocation reporting remains available for the next audit.
   Owned decoded header blocks now place every name/value string in one shared
   allocation rather than two allocations per field. The same full flow shape
   used exactly 1,488 allocations versus 1,910 before (22.1% fewer) across
   three runs; stable samples were 7.08-7.10 ms/batch and peak live memory
   remained about 1.29 MB. Push-promise ownership uses the same block-aware
   deinitializer, and tests cover both ordinary and pushed headers.
   Three matched CPU-0 runs of the documented 10-stream/1-MiB/8-KiB-window,
   five-warmup/twenty-iteration shape were repeated on 2026-08-27. Netz took
   7.433-7.458 ms/batch (7.448 ms median) versus Hyper's 10.096-10.126 ms
   (10.122 ms median), a 1.36x median throughput advantage. Both sides verified
   the identical 262,144,000-byte checksum. Netz used exactly 1,606 allocation
   calls, 1,569,363 cumulative allocated bytes and 1,288,070 peak live bytes;
   Hyper used 54,086-54,224 allocation calls, 11,664-11,760 reallocations,
   298,232,879-299,587,537 cumulative allocated bytes and 1,346,882-1,346,885
   peak live bytes. Against the median Hyper run, netz therefore used 97.0%
   fewer allocation calls, 99.5% fewer cumulative requested bytes and 4.4%
   less peak live memory. These process-wide counters include runtime setup and
   warmup in both implementations and are a matched workload result, not a
   universal allocator or RSS claim.
   A current-state three-pair AB/BA refresh on 2026-10-18 used the same
   10-stream/1-MiB/8-KiB-window shape with two warmups and five measured
   batches per process. Every arm verified checksum 73,400,320. Netz measured
   7.415-8.166 ms/batch versus Hyper's 11.884-12.048 ms, with a 1.581x paired
   median latency advantage. Netz used exactly 222 allocation calls, 1,263,071
   cumulative bytes and 1,204,818 peak bytes in every sample; Hyper used
   15,575-15,799 calls, 87,793,118-89,223,473 cumulative bytes and
   1,347,102-1,355,358 peak bytes. Against the median Hyper allocation sample,
   that is 98.59% fewer calls, 98.57% fewer cumulative requested bytes and
   11.10% lower peak. The short refresh confirms current behavior but does not
   replace the longer twenty-iteration result above.
   The refresh's exact-size report showed seventy 408-byte allocations. A
   conditional breakpoint on the fixed ReleaseFast binary traced every one to
   `Hpack.decodeBlockOwnedWithDynamicTable` under the server's
   `Connection.readRequest`; seventy is exactly seven total batches times ten
   requests. This is the decoder's single combined field-descriptor/string
   ownership block retained by each concurrent `OwnedRequest`, not a second
   transient header copy. Removing it safely therefore requires an explicit
   caller-storage/lifetime API; borrowing the connection's reused decode buffer
   would trade away concurrent-request correctness for a misleading allocation
   count.
3. Keep the external h2spec gate current. The h2c adapter passes all 147 tests
   in h2spec v2.6.0 strict server mode (`H2SPEC=/absolute/path/to/h2spec zig
   build interop-http2-h2spec -Doptimize=ReleaseFast`); a fresh 2026-11-01 run
   passed 147/147 over h2c, TLS 1.3 and TLS 1.2, recorded in
   `docs/evidence/http2_h2spec/2026-11-01.json`.
   The gate now supplies `--strict` itself and parses h2spec's summary so an
   empty selection, skipped case, or failed case cannot be mistaken for a
   successful conformance run. It rejects any binary that does not report
   v2.6.0. Its optional locked mode additionally requires the clean upstream
   commit `70ac2294010887f48b18e2d64f5cccd48421fad1`, official Go 1.22.2
   linux-arm64 archive SHA-256
   `36e720b2d564980c162a48c7e97da2e407dfcc4239e1e58d98082dfa2486a0c1`,
   injected exact version string, and h2spec binary SHA-256
   `e9c8ab68ca035b3acc8c94ef4858a2965a6c021065a050997ce5e65e4440af0a`.
   A direct `go build` of the same source omits upstream's ldflags and reports
   `2.0.0 ((Unknown))`; its bytes match the formerly suspected old temporary
   binary, proving that version text reflected build metadata rather than stale
   test code. The long-lived adapter obtains `std.Io`
   from zio and schedules accepted connections in a `std.Io.Group`, with no
   detached OS-thread fallback; its readiness line identifies
   `server_io=zio-std-io`. This covers the external h2c wire checks.
   On 2026-12-07 the gate was rerun on aarch64 macOS with a Go 1.24.13 build of
   the same locked source. It exposed and now covers two RFC 9113 5.3.1 gaps:
   self-dependent HEADERS were served as ordinary requests, and self-dependent
   PRIORITY frames were ignored. Priority parsing validates the dependency in
   both the legacy-signal and RFC 9218-ignored modes; an open stream receives
   `RST_STREAM(PROTOCOL_ERROR)`, an idle PRIORITY stream fails the connection,
   and the request reader maps the error to a stream reset. The rerun passes
   147/147 over h2c, TLS 1.3 and TLS 1.2; the full HTTP/2 test root passes
   1014/1014 and the grouped bounded fuzz replay exits 0. The published v2.6.0
   darwin/amd64
   binary is built with Go 1.12.7 and cannot run the TLS arms (TLS 1.3 is
   opt-in and its TLS 1.2 ClientHello omits `extended_master_secret`), so the
   evidence records the source build. The runner also uses a bash 3.2-safe
   empty-array expansion. See `docs/evidence/http2_h2spec/2026-12-07.json`.
   On 2026-12-08 both Hyper process gates were rerun on aarch64 macOS with
   Hyper 1.11.0 (tag `v1.11.0`, commit `67ace64`) cloned under `~/Work/hyper`.
   `interop-http1-hyper` passed both directions over cleartext and TLS,
   including bodies/trailers, 103/102, Expect/100, 417, CONNECT, Upgrade,
   redirect, pooled reuse, graceful drain, and trailer rejection. The legacy
   HTTP/1.0 `/eof` case was removed from both fixtures because netz supports
   HTTP/1.1 only; close-delimited response handling remains covered by the
   in-repo HTTP/1 runtime tests. `interop-http2-hyper-client` passed both
   directions over h2c and TLS, including trailers, keep-alive, concurrent
   handlers, flow-blocked cancellation with a surviving sibling, GOAWAY drain,
   pooled multiplexing/batch/streaming senders, redirects and rustls
   KeyUpdate. After the final GOAWAY, the fixture accepts
   `ConnectionGoAway`, `ConnectionResetByPeer`, or `ConnectionClosed` for the
   refused request because Hyper may close the socket first. The unified pool
   gate also passed: Hyper h1 with ALPN `http/1.1` and h2 with ALPN `h2`, two
   requests on one reusable connection per protocol, plus the shared H2
   seven-request batch with a canceled first request, late sibling, surviving
   second request and later reuse. See
   `docs/evidence/http1_hyper/2026-12-08.json`,
   `docs/evidence/http2_hyper/2026-12-08.json`, and
   `docs/evidence/http_unified_hyper/2026-12-08.json`.
   On 2026-10-16,
   `zig build interop-http-external-clients -Doptimize=ReleaseFast` ran
   installed curl 8.5.0 (libcurl/OpenSSL/nghttp2 1.59.0) against netz
   HTTP/1.1 and HTTP/2 servers over cleartext and certificate-verified TLS, and
   nghttp2 1.68.1 against HTTP/2 over both transports. Each arm verifies two
   exact requests and responses on one connection; the HTTP/2 arms require
   distinct odd stream IDs, and nghttp TLS must report ALPN `h2`. The nghttp2
   arms additionally open both POST streams before either response, send and
   server-validate a complete 19-byte body plus terminal request trailer on
   each, and require the two response bodies plus route-specific trailers in
   terminal HEADERS carrying END_STREAM. The server consumes that round-robin
   DATA through netz's batch-streaming request API rather than constraining the
   external peer to serial requests. Curl 8.5's command-line client has no
   request-trailer option, so the same gate also drives the installed
   libcurl 8.5.0 shared library through its stable C ABI. Over cleartext and
   certificate-verified HTTP/1.1 it uses `CURLOPT_READFUNCTION` plus
   `CURLOPT_TRAILERFUNCTION` to send one declared chunked request trailer;
   netz validates the exact body/trailer, returns route-specific chunked
   response trailers, and libcurl verifies their `CURLH_TRAILER` origin through
   `curl_easy_header`. A second GET on the same easy handle observes its own
   trailer and `CURLINFO_NUM_CONNECTS=0`, proving reuse. Libcurl 8.5 does not
   invoke its trailer callback for HTTP/2 DATA and does not expose received H2
   trailing HEADERS through that API, so the gate deliberately does not claim
   libcurl H2 trailer coverage; the independent nghttp2 arms provide both
   directions there. The same command now reverses the role
   against nghttpd 1.68.1 over h2c and certificate-verified TLS. Netz opens
   POST streams 1 and 3 together, round-robins their 47 aggregate body bytes in
   five-byte contributions, declares and sends a distinct terminal request
   trailer on each, validates nghttpd's two echo bodies plus response trailers,
   then completes a static-file GET on stream 5. Nghttpd's independent verbose
   transcript verifies the exact method/path/scheme/header/trailer fields,
   terminal END_STREAM HEADERS, and one connection; the TLS arm additionally
   requires `h2` ALPN. This broadens real client and server coverage beyond
   Hyper without claiming exhaustive peer behavior. A fresh 2026-11-01 run
   passed the complete matrix with curl/libcurl 8.5.0 (nghttp2 1.59.0) and
   nghttp/nghttpd 1.70.0 over cleartext and certificate-verified TLS. The
   harness now waits for nghttpd readiness through the Linux kernel LISTEN
   table instead of its removed `IPv4: listen` line, so the readiness check
   cannot add a spurious connection to nghttpd's one-connection transcript.
   Logs and tool identities are in
   `docs/evidence/http_external_clients/2026-11-01.json`. On 2026-12-07 the
   same gate passed on aarch64 macOS with curl/libcurl 8.7.1 (nghttp2 1.68.1)
   and nghttp/nghttpd 1.68.1. The peer accepts the audited libcurl 8.5.0 ABI
   or newer, honors `NETZ_LIBCURL`, and compiles a fixed-arity shim on AArch64
   because ctypes cannot pass the variadic `curl_easy_setopt`/
   `curl_easy_getinfo` argument under AAPCS; the transcript records the
   selected ABI and exact library version. See
   `docs/evidence/http_external_clients/2026-12-07.json`. A separate unified
   pool gate drives the same audited Hyper fixture for both protocols: a fresh
   2026-11-01 run selected Hyper `h1` with ALPN `http/1.1` and `h2` with ALPN
   `h2`, completing two requests on one reusable connection per protocol while
   retaining the admission/queued/failed-retirement/completed-return isolation
   and collector/setup-cache/close-deadline contracts; see
   `docs/evidence/http_unified_hyper/2026-11-01.json`. The native
   TLS 1.3 HTTP/2 runtime separately has an end-to-end encrypted request test
   that verifies `h2` ALPN and the transport-derived `https` pseudo-header,
   plus no-common-ALPN rejection and required-client-certificate tests; verified
   peer chains are exposed on accepted server connections, and the vail-backed
   HTTP/2 client retains and exposes the authenticated server chain. Both vail
   TLS endpoint roles expose RFC 8446 exporter keying material for channel
   binding and typed `negotiatedCipherSuite()` /
   `negotiatedAlpn()` / `negotiatedTranscriptHash()` metadata for authentication policy and
   diagnostics. `updateTrafficKeys(request_peer_update)` sends RFC 8446
   KeyUpdate under the current epoch, rotates afterward, transparently handles
   fragmented peer updates, performs requested reciprocal updates, and exposes
   sent/received counters; the encrypted HTTP/2 test exchanges a request after
   both directions rotate. The bidirectional Hyper TLS gate independently uses
   rustls's production `refresh_traffic_keys()` API in each peer direction,
   requires netz to observe/respond exactly once, and continues HTTP/2 traffic
   on the rotated epochs. Passing `--tls` to
   the same h2spec command runs all 147 strict cases through TLS 1.3 and
   negotiated `h2` when h2spec is built with a current Go TLS stack that offers
   an X25519 key share. This was reconfirmed 147/147 on 2026-10-16 by building
   the unchanged upstream v2.6.0 commit `70ac2294` with Go 1.22.2. The old
   release binary reports Go 1.12.7 and fails its first TLS case before the H2
   preface; an OpenSSL control against the same netz listener negotiated TLS
   1.3, `TLS_AES_128_GCM_SHA256`, and ALPN `h2`, isolating that failure to the
   obsolete external ClientHello rather than the HTTP/2 or TLS server path.
   After the zio migration, h2c, TLS 1.3, and forced TLS 1.2 strict suites were
   rerun against that locked source/toolchain identity; each completed 147/147
   with zero skipped and zero failed cases. A fresh 2026-11-01 build of the
   same locked commit with Go 1.24.13 repeated 147/147 for h2c, TLS 1.3 and
   forced TLS 1.2; the logs and binary/source identity are in
   `docs/evidence/http2_h2spec/2026-11-01.json`. Passing `--tls12` runs the same
   strict HTTP/2 cases
   through the RFC 7540 TLS 1.2 profile with mandatory `h2` ALPN instead of
   relying on the peer's highest-version choice.
   Bidirectional interoperability now has a separate process boundary rather
   than being inferred from those h2spec server-only results:
   `zig build interop-http2-hyper-client -Doptimize=ReleaseFast` builds a
   one-shot server from the audited `~/Work/hyper` checkout and drives it with
   a netz client. Both netz endpoint roles use zio behind `std.Io`, while the
   Hyper fixture uses its Tokio current-thread executor; the terminal records
   and runner assertions bind them as `zio-std-io` and `hyper-tokio`. Hyper
   verifies the POST method, query-bearing path, request
   header, body, and request trailer; netz verifies Hyper's 201 status, response
   header, two DATA frames joined into `hyper-response`, and terminal response
   trailer. The same gate then reverses the roles: an audited Hyper client sends
   two DATA frames joined into `hyper-request` plus a terminal trailer to a netz
   server, which verifies the complete request and uses its stateful response
   writer to send two DATA contributions plus a terminal trailer. Hyper verifies
   that response. Both cancellation halves now advertise an 8-KiB stream
   receive window and the standard 65,535-byte connection window, open the
   cancel target and a sibling concurrently, and declare a 128-KiB target
   response. The receiver consumes exactly 8 KiB, proving that the response is
   unfinished and has exhausted its stream credit, then sends
   `RST_STREAM(CANCEL)`. The sender does not release a 16-KiB sibling response
   until it observes that exact cancellation; the sibling then completes on
   the same HTTP/2 connection. Hyper's server body-drop signal verifies the
   netz-client direction, while the netz server verifies Hyper's reset code.
   The netz client additionally discards DATA already in flight for its locally
   reset stream, restoring the shared credit so those bytes cannot be mistaken
   for or starve the concurrent sibling; the callback-error path likewise
   restores the triggering DATA's charged connection credit before
   cancellation. A deterministic buffered-frame regression also forces that
   cleanup WINDOW_UPDATE to fail with a terminal peer-close error after the
   late DATA and sibling response have arrived together. The client ignores
   only `SocketUnconnected`/`ConnectionResetByPeer` in this reset-cleanup path,
   restores the rolled-back local connection credit, and still returns the
   complete sibling response with exact final window accounting; ordinary
   capacity-release write failures remain observable. The gate builds the
   locked Rust harness offline after its
   crates are cached and fails on either process or
   any exact value mismatch. The same command now repeats the complete
   bidirectional request/trailer and concurrent cancellation scenarios over
   TLS 1.3: the netz client validates the fixture certificate and both sides
   require ALPN `h2`. This is direct encrypted Hyper interoperability rather
   than an inference from local TLS tests. The matrix also exercises graceful
   shutdown in both directions. Hyper starts its recommended two-phase GOAWAY
   while stream 7 is active; netz answers the synchronization PING, drains that
   stream through the narrowed boundary, and refuses to open stream 9. On a
   fresh reverse connection, netz sends `GOAWAY(last_stream_id=7, NO_ERROR)`,
   completes stream 7, and Hyper refuses a subsequent request. Both cases run
   over h2c and certificate-verified TLS, so this is peer-visible draining
   evidence rather than inference from local GOAWAY tests. A fresh 2026-11-01
   run passed all nine endpoint, proxy, pool, redirect, keep-alive,
   cancellation, KeyUpdate and GOAWAY transcripts in both directions; see
   `docs/evidence/http2_hyper/2026-11-01.json`. A separate fresh 2026-11-01
   `interop-http2-h2-push` run passed server push and ordered 103/102
   informational responses with final 200 in both endpoint roles over h2c and
   certificate-verified TLS against the audited rust-h2 fixture; see
   `docs/evidence/http2_h2_push/2026-11-01.json`.
   The connection API also exposes Hyper/h2-style two-phase graceful shutdown:
   `gracefulShutdown`, `gracefulShutdownWithTimeout`, and
   `gracefulShutdownWithDeadline` first send `GOAWAY(2^31-1, NO_ERROR)`, wait
   for the exact fixed shutdown-PING acknowledgement while preserving
   interleaved application frames, and then narrow GOAWAY to the highest
   validated and admitted peer stream. If a lower local GOAWAY already exists,
   it remains the upper bound rather than being widened. A bounded wait keeps
   its original awake-clock deadline and an ACK-read timeout can be retried
   without resending either the first GOAWAY or the PING. One absolute deadline
   now covers both GOAWAY writes, the synchronization PING write, peer PING ACK
   writes encountered while waiting, and the matching ACK read over TCP or TLS.
   A write timeout is terminal because an unknown frame or TLS-record prefix may
   have reached the peer, while an ACK-read timeout remains resumable. A real
   TCP backpressure regression fills the kernel send queue and proves the first
   GOAWAY write times out without committing shutdown state. Callers must give
   shutdown exclusive frame-reader access.
   `zig build interop-http2-h2-push -Doptimize=ReleaseFast` adds direct
   server-push evidence with Hyper's audited low-level h2 dependency, because
   Hyper's high-level client intentionally sends SETTINGS_ENABLE_PUSH=0. In
   the enabled direction, the h2 server promises stream 2 from request stream
   1; netz validates the complete promised GET pseudo-header set, consumes the
   independent 200 response and exact CSS body, and also completes the parent
   response. In the reverse direction, the h2 client disables push and netz
   must reject `promisePush` before returning the normal 204 parent response.
   Both scenarios run over h2c and certificate-verified TLS. The netz endpoint
   is identified as `zio-std-io`; this direct h2 crate peer is identified as
   `rust-h2-tokio`, rather than being mislabeled as the high-level Hyper API.
   The same gate now
   also exchanges ordered 103 Early Hints and 102 Processing heads before a
   200 response in both directions. Netz exposes borrowed informational-head
   callbacks on aggregate and streaming request APIs, caps each chain with
   `Limits.max_informational_responses`, and applies that bound even to legacy
   skip-only and pushed-response paths. Multiplexed aggregate, body-bearing and
   streaming batches additionally report request index and stream ID, with
   interleaved local tests proving correlation and per-stream bounds. The h2
   client explicitly polls its
   informational queue and checks both statuses; netz checks both statuses and
   their distinct headers.
4. **Completed:** combine the bidirectional process-boundary cancellation
   cases with constrained flow-control windows and concurrent streams. The
   gate described above verifies exact CANCEL codes, target-only termination,
   connection-credit recovery, and sibling completion in both directions. This
   remains a focused loopback interoperability case rather than a
   whole-library superiority claim.
5. RFC 8441 server application frames now submit the stack-resident WebSocket
   header and borrowed application payload through a two-slice HTTP/2 tunnel
   write. The tunnel treats both slices as one flow-controlled byte sequence,
   allowing DATA frame and window boundaries to cross the join without a
   payload-sized concatenation. A constrained 8-KiB stream-window test sends
   more than 16 KiB, forcing repeated WINDOW_UPDATE and client masking cycles,
   and confirms that the H2 WebSocket adapter
   retains no frame scratch after sending in either direction; client masking
   uses a bounded 16-KiB stack buffer. `H2Connection.sendBinaryParts` retains
   one RFC 6455 message across both caller slices, and the underlying tunnel's
   slice writer permits HTTP/2 DATA frames to cross either logical join. The
   existing bidirectional Hyper RFC 8441
   process gate remains the external interoperability check. Its netz endpoint
   now obtains `std.Io` from zio, and the runner binds the peer identities as
   `zio-std-io` and `hyper-tokio`. Five CPU-0 4-KiB
   echo samples after adding H2 two-part writes measured 30.987-32.321
   us/roundtrip (31.394 us mean, 31.072 us median, 1.63% relative standard
   deviation); this overlaps the prior range and is not presented as
   a latency improvement. The full
   2,958-test Netz suite, 147-case h2spec strict gate, and bidirectional Hyper h2c/TLS
   request, cancellation, keep-alive and GOAWAY matrix remain green.
   Compressed fragmented RFC 8441 messages now use the same tunnel sequence:
   server fragments remain borrowed, common client batches use fixed stack
   storage, and oversized client fragments stream through bounded masking
   chunks. This removes the H2 adapter's final payload-sized send-frame buffer
   without giving up the common 16-frame coalescing behavior. Five CPU-0 runs
   of that 4-KiB/16-fragment compressed workload measured 37.032-38.500
   us/roundtrip (37.651 us mean, 37.372 us median, 1.55% relative standard
   deviation). A 64-KiB bidirectional regression forces the oversized masking
   fallback and disables the connection allocator after warmup on both peers.
   Uncompressed fragmentation uses the same bounded batching strategy, with a
   40-KiB bidirectional regression crossing the masking boundary.
   RFC 8441's mutually exclusive resumable application message, Ping, and Close
   transactions now share one 296-byte tagged union. Automatic Pong/Close stays
   independent because the receive owner can queue it behind an older
   application write. Removing the obsolete Zig-flate receive window after
   the Vort migration reduces each 64-bit `H2Connection` from 2,000 to 1,568
   bytes (21.6%) without narrowing payload, cursor, or control state. A layout
   assertion plus the existing partial-DATA, queued-auto-Pong,
   close-FIN, and fatal-reset regressions guard the new representation. The
   bidirectional Hyper h2c/TLS RFC 8441 gate was reconfirmed after this change
   on 2026-10-02, including fragmented text, Ping/Pong, bounded Close, TLS
   metadata, and traffic-key update coverage.
   HTTP/1 WebSocket application sends now expose the same single-frame
   timeout/deadline surface as RFC 8441. TCP reports an exact RFC 6455 wire
   prefix, while standard and vail TLS retain a partially submitted ciphertext
   record and expose only its fully committed plaintext prefix. Same-slice
   retries preserve the client mask, frame header, and compressed output;
   unrelated reads, sends, and TLS KeyUpdate calls fail with
   `WriteInProgress` until the frame completes.
   HTTP/1 bounded Ping and Close now share that retained-wire discipline. They
   encode once, resume only the uncommitted suffix, reject mismatched Ping or
   Close retries and prevent every other frame/read/KeyUpdate from crossing the
   pending control frame. `close_sent` is published only after full transport
   commit. Deterministic TCP and standard-WSS regressions split both control
   frames across real transport writes, reconstruct the exact masked wire image,
   and verify that the peer parses a single Ping or Close.
   RFC 8441 and RFC 9220 Close retries now enforce the same caller contract:
   while a retained Close is incomplete, a second `closeWith*` call must carry
   the original code/reason. A mismatch returns `WriteInProgress` without
   advancing the H2 flow-control cursor or emitting another H3 packet.
   Their `close_sent` flag is now published only after the complete Close frame
   and stream FIN commit; ordinary sends, receives, and TLS/QUIC key updates
   uniformly return `WriteInProgress` while that retained control frame exists.
   Bounded Ping has the same invariant and accepts a same-payload retry through
   either `pingWith*` or `continuePing*`; mismatched retries do not advance the
   H2/H3 transport cursor.
   Arbitrary multi-slice single-frame sends now have one native H1/H2/H3 A/B
   gate as well. It compares an explicit caller-side join with direct
   `sendBinarySlices` under the same uncompressed 4-KiB/eight-part persistent
   echo shape at both endpoints. The runner pins one CPU, alternates execution
   order, takes five-sample medians, and strictly verifies the protocol,
   transport, workload, logical bytes, checksum, and completion records. The
   The first 2026-09-09 CPU-0 run exposed ratios of 1.506 for H1, 1.017 for
   H2, and 1.382 for H3. Routing H1 through the existing POSIX wide-iovec
   writer and grouping H3 borrowed ranges into packet-sized DATA contributions
   reduced a subsequent final-code five-sample run to 1.008, 1.002, and 1.022
   respectively. H3's cursor commits only after a successful send, preserving
   retry semantics without a payload-sized join. This establishes reproducible
   API-shape and optimization evidence, not an external-library or equal-wire
   claim; no ratio is used as a gate threshold.

Authenticated HTTP/3 client and server request cancellation now expose
`cancelRequestWithTimeout`/`cancelRequestWithDeadline`, and the server adds
matching `rejectRequestWithTimeout`/`rejectRequestWithDeadline` with
H3_REQUEST_REJECTED. One absolute awake-clock timestamp bounds the complete
RESET_STREAM plus STOP_SENDING output: every blocked turn repeats the same
one-attempt atomic submission dispatcher owners use while servicing only this
connection's receive/timer owner, so pacing, congestion, and flow-control
backpressure never sleep past the caller's budget. Deadline and clock-domain
validation precede every state change; a timeout leaves request lifecycle
ownership, both QUIC stream halves, and the connection itself untouched and
fully retryable, while a successful attempt commits QPACK stream cancellation,
local/peer stream release, pending-failure retirement, and stream-ID reuse
exactly once. Dispatcher-bound sessions keep `InvalidDispatcherState` and an
active client callback reader keeps `ConcurrentRead`; zero-length timeouts fail
before any attempt. Real authenticated loopback regressions cover paced
timeout-then-retry in both endpoint roles, rejection with H3_REQUEST_REJECTED,
foreign-clock and zero-budget rejection, and both ownership guards without
mutating the request.

Server rejection cleanup after a non-success Extended CONNECT response now
shares the caller's budget: `finishRejectedRequest` adds
`finishRejectedRequestWithTimeout`/`finishRejectedRequestWithDeadline`, and
its STOP_SENDING, returned receive credit and QPACK decoder feedback all run
under one absolute awake-clock timestamp. Validation, dispatcher ownership
and stream existence are checked before any output; a timeout leaves the
request lifecycle, streaming reader credit and receive half untouched for an
identical retry, while success commits STOP_SENDING with
H3_REQUEST_CANCELLED without emitting a RESET_STREAM. WebSocket-over-HTTP/3
and WebTransport CONNECT rejection paths now thread their existing handshake
deadline through this cleanup instead of dropping it between the error
response and the request-direction retirement. Authenticated loopback tests
cover paced timeout-then-retry, zero and foreign-clock budgets, the
dispatcher guard and unknown-stream rejection.

## HTTP/2 numeric endpoint authority

`http2.runtime.Client.connect`, `connectWithTimeout` and `connectWithDeadline`
retain a connection-owned numeric `:authority` for later requests. IPv4 uses
`address:port`, IPv6 uses `[address]:port`, and IPv6 socket interface/flow
metadata is omitted from the HTTP origin. The default scheme is `http`.
This also makes owning gRPC calls through an IP-address channel valid when
their per-call authority is omitted.

For the IP constructor's implicit default, an explicit request authority takes
precedence, followed by a caller-provided Host field. Aggregate, incremental,
batch, duplex and CONNECT writers use the same resolution policy. A request
override leaves the connection default available for later requests.
URI, hostname, TLS and adopted-stream authorities retain their existing origin
binding; conflicting Host fields are rejected before request output. The
connection's `resolveRequestAuthorityFromHeaders` helper exposes this exact
selection to protocol adapters. RFC 8441 CookieJar requests use it before
selecting cookies, so a virtual Host cannot receive the numeric endpoint's
cookies while its own origin cookies remain available.

Numeric authority preparation shares the captured connect deadline. Expiry
during allocation returns Timeout before socket creation, and constructor
failure releases the authority alongside its owned connection resources. URI
and pooled connections replace authority by allocating the new value before
freeing the previous value. OOM retains the prior value for cleanup; a
replacement that borrows the old value is also safe.

IPv4/IPv6 loopback tests cover all three TCP constructors, explicit overrides,
Host translation, streamed requests, two-stream batches and subsequent reuse.
Deterministic clock/allocator probes expire the connect budget during authority
preparation and require zero network calls. A post-TCP allocation fault checks
socket retirement and balanced allocation ownership. Additional tests cover
URI pool origin binding and RFC 8441 virtual-host cookie isolation. The
independent `interop-grpc-response` gate now omits netz's per-call authority and
requires the Node HTTP/2 peer to receive the exact connected endpoint in all
63 native RPCs on one connection. The runner additionally covers nine native
RPCs with scheme-normalized Host/authority pairs.

## Shared request authority syntax and comparison

HTTP/2 and HTTP/3 request validation share `http.authority`'s allocation-free
URI host/port parser and scheme-based comparison. Host and :authority retain
their original wire values while equality accounts for case-insensitive host
names, HTTP/HTTPS default and empty ports, leading zeroes in numeric ports,
percent-encoded unreserved host bytes, and equivalent IPv6 forms. Generic
schemes receive no invented default port; classic CONNECT requires an explicit
numeric port and compares its Host without assuming HTTP or HTTPS defaults.

The parser validates reg-name percent triplets, bounded port arithmetic,
bracketed IPv6/IPvFuture syntax, IPv6 compression and dotted IPv4 final words.
Invalid brackets, multiple compression gaps, invalid embedded IPv4, userinfo,
URI delimiters and invalid host octets fail before forwarding. Reserved
percent escapes remain distinct from their literal delimiters. IPv6 addresses
are compared as sixteen bytes without DNS lookup or socket interface metadata.
The bounded IPv6 parser also accepts valid mapped hexadecimal forms that Zig
0.16's special IPv4-mapping parse path rejects.

Codec tests cover HTTP/2 fields and HTTP/3 aggregate/owned-head decode as well
as producer validation. TCP and protected QUIC message tests reject malformed
authority on its stream, preserve HPACK/QPACK state, then admit a normalized
healthy sibling. The parser fuzz corpus now includes authority pairs and
IPv6 literals. The independent grpc-js/Node HTTP/2 runner adds default-port,
percent-host and IPv6 normalization cases across all native gRPC client APIs.

## Complete HTTP/2 request output deadlines

Complete aggregate and callback-response request APIs now carry one absolute
awake-clock deadline through request preparation, HEADERS/CONTINUATION, the
combined HEADERS plus first DATA burst, subsequent DATA flow-control waits,
request trailers, and response reads. The complete-request owner lives under
`http2/runtime/request/complete.zig`; bounded output preserves the existing
small-body batching path.

An expired upload after a complete head sends CANCEL under the configured
terminal cleanup budget and retires the discarded request state. An
indeterminate partial frame terminates further writes without appending a
cleanup frame. Both paths release local stream and flow-window ownership.
Pre-output allocation failure leaves the channel reusable, and expired or
non-awake deadlines fail before consuming a stream ID or modifying HPACK.

Real TCP tests independently block opening headers, the combined first burst,
separate DATA, and trailers on aggregate and callback APIs. A one-byte stream
window then proves upload timeout and exact CANCEL after the committed prefix.
Unary gRPC tests cover both ordinary and explicit-retry calls. The opening
header regression was also run against the prior implementation: a 30 ms
deadline returned only after the fixture closed its unread peer at 500 ms,
with `ConnectionResetByPeer` instead of Timeout.

## Complete requests with early responses

Aggregate and callback-response complete requests now suspend their upload
when the flow-control pump receives response frames, then use the same reader
to advance response parsing and the exact unsent body suffix. The pending
upload lives under `http2/runtime/request/upload.zig` and borrows the caller's
body and trailers until the complete request call returns. Informational 1xx
and an early final response head preserve upload progress; only a completed
response makes the remaining upload unnecessary.

At response END_STREAM, an unfinished upload is canceled as a stream operation
instead of emitting a short DATA FIN that contradicts Content-Length. The
response remains available even if cancellation fails; the existing terminal
cleanup budget bounds that write and failed output retires connection reuse.
A zero cleanup budget performs no transport write and retires the unfinished
owner locally. Committed first-burst DATA retains its flow credit across an
early-response pause instead of being refunded as an unsent burst.

RFC 9113 section 8.1 permits a server NO_ERROR reset after a complete response;
the response is preserved and late reset input cannot affect a subsequent
request. A reset before response completion still reports StreamReset. A
callback reader that receives this reset while waiting for upload credit now
retains the same stream-local cleanup and reuse behavior as a direct reset.
Callback rejection also cancels an unfinished upload when the rejected head or
DATA already carries END_STREAM. Its connection-credit refund and CANCEL share
one terminal deadline, preserving the callback error and forbidding a second
write after a partial refund. Tests cover subsequent reuse and blocked cleanup.
Real single-slot TCP tests cover aggregate and callback APIs, bounded and
unbounded calls, request trailers, 1xx plus early final heads, early body
completion, server resets, exact body delivery, and subsequent channel reuse.
The early-terminal regression also fails against the prior implementation
with ResponseAvailable.

Resetting a request that occupied all peer-advertised concurrent stream slots
now records an admission synchronization requirement. The next complete,
incremental, or batch request sends a uniquely identified PING and awaits its
ACK before committing new request headers, using that next operation's original
deadline. The completed response does not wait on this synchronization. This
also covers Node 26.10's deferred stream-map removal during a receive batch,
which can otherwise reject the next HEADERS with ENHANCE_YOUR_CALM even when
CANCEL preceded it on TCP. A silent-peer regression proves expiry before
reserving another stream; the independent Node gate verifies direct native
reuse with one concurrent slot.

## Batch request output under deadlines

Complete batch request APIs now carry their captured deadline through staged
HEADERS, multi-stream DATA bursts and request trailers. Per-stream variants
use the earliest active member deadline for a shared output operation. The
submission helper under `http2/runtime/request/batch_output.zig` retains
application-byte commitment and the no-deadline vectored-write path.

A zero-progress HEADERS timeout can remove expired members and rebuild the
remaining HPACK blocks from live encoder state without sending a reset for an
unopened peer stream. A zero-progress DATA timeout rewinds that round's body
cursors and returns exactly its reserved connection/stream credit before
canceling expired members and advancing later-deadline siblings. Shared-budget
calls also restore unused stream IDs when no HEADERS reached the transport.

Partial output closes connection reuse, reports every unfinished independent
member, and forbids later cleanup frames. TLS record state participates in the
decision: zero committed application bytes are insufficient when TLS retains
an uncommitted ciphertext record. Expired-member refunds and batch CANCEL writes use
a finite cleanup deadline, with zero-budget transport opt-out. Tests cover
blocked TCP and real TLS 1.2/1.3 HEADERS/DATA, zero-progress recovery, exact later
stream delivery, HPACK rollback, per-member error reporting and local window
ownership after failure. The opening regression fails against the prior
implementation with ConnectionResetByPeer after its 500 ms rescue instead of
the requested 30 ms Timeout.

## Owned client stream termination

`RequestWriter` cancellation/destruction and `ClientDuplexStream` reset or
early-response upload completion now share the finite terminal cleanup policy
under `http2/runtime/stream/termination.zig`. Successful resets keep sibling
streams reusable. Timeout, partial output, OOM before reset-history reservation,
and the zero-budget opt-out all release local stream ownership, priority state,
and both flow-control windows; failed output blocks subsequent terminal writes
and destructor retries. Dropping an incomplete consumed HEADERS/CONTINUATION
context or an HPACK decode interrupted by OOM retires reuse, while completely
decoded oversized HPACK blocks retain the existing stream-local reset behavior.

An early-response FIN is submitted without waiting on already buffered sibling
response events. Its failure cannot replace the committed response status, and
an unfinished Content-Length entity uses CANCEL rather than a short FIN. Real
TCP and pinned TLS 1.2/1.3 regressions exercise blocked output and ownership
retirement; injected failures cover partial writes, zero cleanup budget,
allocation failure, and the absence of later cleanup writes.

The broader HTTP/2 gate also refreshes the connection layout assertion for the
16-byte frame-reader retry span introduced by `e40e429c`; this termination work
adds no per-connection fields. The earlier batch-reset partial-write fixture now
uses a real socket and retains the executor's userdata when overriding netWrite,
so bounded submission can safely schedule and join its write task.
The upload-flow-control wire probe carries one bounded peer-read deadline and
an explicit successful-cleanup budget. Its TCP rescue shuts down both directions
before closing the descriptor, so an absent CANCEL cannot strand a blocked read.
Upload Timeout now always selects the independent cleanup deadline, including
transports that report timeout before the exact awake timestamp due to timer
granularity. OOM still retains the earlier operation deadline. A deterministic
submission-hook regression verifies both budgets without relying on poll timing.

The same ownership policy now applies to `ResponseWriter`,
`ServerDuplexStream`, and public peer-request abandonment. Default terminal
output is bounded by `terminal_cleanup_timeout`; local request credit,
priority state, response semantics, and send/receive windows are released on
every terminal output failure. A duplex owner cannot abandon an incomplete
consumed request trailer block while keeping HPACK reuse.

Reader-scoped cancellation remains permitted at its own callback frame
boundary. Parser discard uses an allocation-free terminal reset after reuse
is retired, while failed output or retained TLS ciphertext stops subsequent
cleanup. Pending-accept overflow captures one deadline for all queued resets,
and already inactive materialized requests retire without touching transport
or the I/O clock. Regression coverage includes TCP blocking, partial resets,
zero cleanup budget, OOM, gRPC duplex wrappers, sibling completion, and real
authenticated TLS 1.2/1.3 server records.

## Discarded request and CONNECT cleanup budgets

Aggregate, streaming and batch request-reader failures now capture a single
terminal cleanup deadline for held connection-credit refunds and all required
RST_STREAM frames, including already queued sibling requests. Timeout selects
a fresh bounded cleanup budget; OOM and application rejection keep an earlier
live operation deadline. A captured deadline is never renewed between refund
and reset, and zero cleanup budget skips transport output while restoring local
credit and releasing parser, flow-control and request ownership.

Failed WINDOW_UPDATE and control-frame output prevents a later CANCEL/GOAWAY
from extending an indeterminate byte-stream prefix. Application errors remain
unchanged, including callback rejection after a partially written refund.
The existing known-peer-close exception still restores late-reset credit and
allows complete buffered sibling responses to drain; other output failures
retain the terminal-write guard.
Recorded serve-read GOAWAY and stream-error cleanup also use bounded output. CONNECT
abandonment, tunnel reset and abort follow the same finite default policy, and
an explicit absolute abort deadline remains expired instead of being renewed.
TCP regressions cover stalled cancellation, zero-output cleanup, exact local
credit, partial refund/reset handling and both endpoint roles.

## HTTP/2 bootstrap output deadlines

HTTP/2 connection establishment now applies the same absolute handshake
budget to output as to input. Cleartext and TLS clients write the connection
preface, SETTINGS and initial connection WINDOW_UPDATE under that budget;
servers write their initial SETTINGS, optional WINDOW_UPDATE and SETTINGS ACK
under it as well. The final client SETTINGS ACK retains the original deadline
instead of beginning another output interval. A peer that completes the read
side of TLS or HTTP/2 setup and then stops reading therefore cannot strand
`connect` or `accept` beyond the configured or caller-owned deadline.

h2c Upgrade carries the same rule across both protocols. Its HTTP/1.1 request
or 101 response uses one absolute HTTP/1 phase budget, then legacy calls begin
a fresh configured budget for binary preface/SETTINGS exchange. Explicit
deadline calls retain and cap the original timestamp across TCP acceptance,
HTTP/1 input and output, and the complete HTTP/2 bootstrap without renewal.
The low-level HTTP/1 stream helpers expose matching request/response
`WithDeadline` and `WithTimeout` forms so adapters do not need an unbounded
write between bounded reads.

Real-socket regressions block exactly the first cleartext preface/SETTINGS,
the h2c Upgrade request/101 response, and the first TLS application record for
both TLS 1.2 and 1.3. Every path returns Timeout before a 500 ms rescue, proves
the in-flight write was cancelled, and covers client and server ownership.


## Multiple client duplex streams under one owner

`RequestWriter.beginDuplex` now permits several client duplex handles on one
HTTP/2 connection. One caller serially drives all of them; ordinary aggregate
and callback response readers stay excluded until the duplex handles retire.
Each handle releases its registration once, so moving or deinitializing a
completed handle cannot release a sibling's ownership. `activeClientDuplexCount` reports the
remaining live handles.

A shared ingress path decodes every response HEADERS block in wire order and
retains its decoded fields for the addressed stream. Stream reads first take
that stream's queued frames, preserving independent HEADERS, DATA and trailers
without replaying HPACK updates. Partial HEADERS remain in connection-owned
state across timeout and reads of another handle. CONTINUATION payloads join
the bounded header block without occupying one deferred-frame slot each.
Canceling an unrelated stream preserves that assembly; canceling the stream
whose incomplete block is being assembled retires connection reuse. Complete
HPACK blocks rejected only for decoded output limits remain stream scoped.
Flow-control waits retain sibling sections through the same deferred decoder.

The tests cover cross-stream dynamic references, alternating DATA, terminal
and destructor isolation, queued canceled-stream compression state, timeout
and continuation resumption, allocation-free registration, output-limit isolation, and
flow-control stalls. A real gRPC h2c gate additionally interleaves a gzip Health
Watch and a deflate business RPC on one connection, completes the business RPC,
then receives another health update and cancels just Watch.

## Initial HTTP pool mutex admission

The HTTP/1.1, HTTP/2, owning HTTP/3 and negotiated TCP pools acquire their first
ownership mutex under the caller's original awake-clock deadline. Shared
TCP/HTTP3 budget admission also retains that bound. Timeout or cancellation
while that mutex belongs to another operation returns before inspecting idle
connections, registering a FIFO waiter or reserving a connection. Spurious
wakes retain the same absolute bound. A waiter that never registered skips its
cleanup lock, including the negotiated pool's unused shared TCP/HTTP3 budget
waiter; notification does not change membership, which remains caller-owned.

Adjacent pool tests exercise acquisition and complete-request APIs with both
relative and absolute bounds, timeout and cancellation, a pre-existing FIFO
head, and contended unused shared-budget cleanup. The virtual clock generates
two spurious wakes before expiry and checks each wait uses the original bound.
The independent Hyper/rustls process gate holds the negotiated pool's mutex
after the first response, requires a 10 ms request to time out while the lock
stays held, then completes the second request over the same authenticated
HTTP/1.1 or HTTP/2 connection. Hyper must receive exactly two requests on one
connection. The gate also checks reuse and idle-lookup counters across its
additional lease and failed admission attempts.

The initial TCP mutex regression is recorded in
`docs/evidence/http_pool_admission/2026-10-28.json`. The following lifetime
section extends its ownership contract to already-registered capacity waits.

## HTTP pool waiter lifetime

The HTTP/1.1, HTTP/2, owning HTTP/3 and negotiated TCP capacity queues, plus the
shared TCP/HTTP3 budget, retain their own reference to each waiting node.
Registration allocates one node only after capacity or an older FIFO waiter
prevents acquisition. Immediate capacity claims and connection reuse allocate
no waiting node. Successful admission retires both node references; timeout and
cancellation publish abandonment and retire the caller's reference immediately.
The list reference keeps delayed notification independent of caller stack
storage. Queue access, notification, close and final destruction prune abandoned
nodes. Admission guards release their mutex even when node allocation fails.

Departure increments a shared retry epoch without acquiring the pool mutex.
Sleeping callers may retry, and the mutex-protected FIFO check remains the
authority for claiming capacity. This covers a departure that races the owner's
last notification: the next live waiter still has a wake to recheck ownership.
Spurious wakes retain the original deadline. Tests cover notifier retention,
head/middle abandonment, retry hints, FIFO order, allocation failure and retry.

The pool regressions cover 80 already-queued timeout/cancellation cases across
acquisition and complete-request relative/absolute APIs, including shared-budget
waiting. Each caller returns while its cleanup mutex remains occupied and the
original leased reservation remains intact; counter and close paths later retire
the abandoned node. Another 32 cases cover initial mutex admission in all four
pools, and four cover shared-budget admission with and without reclamation.
Allocation-failure sweeps verify TCP pool admission ownership and capacity,
with targeted budget checks for reservation failure followed by successful retry.

The Hyper/rustls gate additionally leases the sole authenticated connection,
starts a 10 ms capacity wait and occupies the pool mutex from FIFO sleep through
timeout. It observes the returned error while the queue still retains exactly
one reference to the abandoned node, then retires that node and completes the
next request over the original HTTP/1.1 or HTTP/2 connection. Each server still
receives exactly two requests on one connection. Pool statistics also include
the extra lease acquisition and the failed idle lookup during capacity waiting.

Successful lease return and subsequent transport/ticket/reclamation cleanup
have separate ownership-lock boundaries to audit. The waiter evidence establishes
capacity-waiter departure; the following reservation section covers setup failure
and final HTTP/3 connection admission. The waiter snapshot is recorded in
`docs/evidence/http_pool_waiter_lifetime/2026-10-29.json`.

## HTTP connection reservation retirement

Failed HTTP/1.1, HTTP/2, owning HTTP/3 and negotiated TCP connection attempts now
publish retirement receipts after their resources are gone. The caller retains
its original Timeout, Canceled or NetworkUnreachable result while a pool or shared
TCP/HTTP3 budget mutex is occupied. The receipt stores only an atomic count;
resource release allocates no node and starts no background task. The next owner
folds receipts into its live count before checking capacity, reporting counters,
reclaiming an idle reservation or closing the pool. An available mutex folds the
count immediately. Shared-budget reuse/reclamation feedback also avoids waiting
for that mutex and prompts the FIFO head to retry.

A release may arrive after admission observed full capacity but before its new
node captures the retry epoch, or before a notified head rearms its cursor. Each
failed admission folds receipts again after enqueue/rearm while it still owns
the mutex. This prevents a retirement hint from being consumed before the new
wait actually begins. Tests inject release during node allocation and during old
head pruning, then verify the new head is notified before any counter getter can
repair a missed receipt. Four concurrent publishers also retire 4096 slots while
another owner collects; every receipt is applied once.

Owning HTTP/3 connection setup retains the original deadline through the last
mutex acquisition that publishes its lease. If that step expires, the completed
client is destroyed once before its reservation is retired. The same order
applies when Pool close races a completed connect. The previous closed branch
explicitly destroyed the client and then ran its destruction errdefer again;
the common error cleanup now owns both destruction and retirement. A counting
client model checks one destruction, zero leaked leases/slots, and destruction
before shared-budget release.

The failed-connection tests cover 96 TCP pool cases across the four relative/
absolute acquisition and complete-request APIs, three original errors, local/
shared accounting contention and counter/close collection. Six owning HTTP/3
cases verify both accounting mutexes without creating a transport after failure.
Additional cases cover the last admission deadline and close/connect race.

The Hyper/rustls process gate preserves its authenticated connection while an
injected connect for another origin returns NetworkUnreachable with the pool
mutex occupied. The failed slot's receipt remains pending until that owner
releases the lock; the shared budget has already returned to one live connection.
The next request still reuses the original HTTP/1.1 or HTTP/2 TLS connection, and
each server receives exactly two requests on one connection. The extra failed
origin contributes one idle-lookup miss. The quic-go SOCKS5 pool gate continues to
verify three origins, four QUIC connection lifetimes, a two-route limit and one
shared UDP association. Evidence is recorded in
`docs/evidence/http_pool_retirement/2026-10-29.json`.

## Completed HTTP connection returns

HTTP/1.1, HTTP/2, the negotiated TCP pool and owning HTTP/3 leases preallocate
a return node when establishing a new connection. The node follows the
connection through idle storage and each subsequent lease. A completed lease
publishes its owned connection/key to a concurrent return queue and sends a FIFO
retry hint without acquiring the pool or ticket-cache mutex, allocating memory
or starting a task. Duplicate release/discard calls on the inactive handle do
not publish again. Connection counts continue to include pending returns, so a
concurrent cache miss cannot create sockets beyond the total budget.

Each return records its monotonic timestamp before publication, so collector
delay does not renew the connection's idle age. The next acquisition,
idle/counter query, reclamation or explicit close collects
returned connections in publication order. It applies the existing reuse policy,
ticket retention and per-origin/global idle limits. The same persistent node is
retained when the connection is reused and destroyed when its transport is
retired. Admission also collects after enqueue/rearm so a return that races the
capacity check remains visible before a waiter sleeps. This preserves the prior
FIFO claim rules; publication hints grant no connection ownership by themselves.

Pool close stops new publications and waits for already-admitted publishers,
whose permit covers only atomic publication. It then destroys queued and idle
connections. A later release retains its own connection, skips TLS close_notify
output and retires socket/node/key/accounting once. The owning HTTP/3 pool folds
late returned lease counts together with connection-retirement receipts. Public
closeWithoutCloseNotify helpers expose the terminal no-output cleanup to the
HTTP/1.1, HTTP/2 and negotiated transports; ordinary explicit runtime close
retains its existing shutdown policy.

Real TCP regressions reproduce the old completed-response return lock wait and
now verify complete bodies return with that mutex still occupied, followed by
two requests on one connection. Eight TLS cases additionally occupy either the
pool mutex or TLS 1.3 ticket-cache mutex while responding, then verify reuse.
Four late TLS lease cases close the pool before the response and count network
writes across repeated release/discard, proving no shutdown output is emitted.
Owning HTTP/3 tests check persistent return-node reuse, late-close retirement and
client destruction counts. Concurrent queue tests match every accepted return
to exactly one close-owned node. Allocation failure before return-node creation
releases its connection reservation without making a network connection.

The Hyper/rustls gate completes its first HTTP/1.1 or HTTP/2 TLS request through
a previously acquired lease while the pool mutex stays occupied, publishes the
return, then runs the original admission/queued-timeout/failure-retirement
checks and completes the second request on the same authenticated connection.
The quic-go SOCKS5 gate continues its shared-endpoint route-churn and reuse
checks. Snapshot evidence is recorded in
`docs/evidence/http_completed_returns/2026-10-29.json`.

The original completed-return snapshot establishes timely departure of a
completed lease. The collector section below extends that contract to a later
deadline-bound acquisition. Unbounded getters and explicit pool close retain
their synchronous policy. No queued-return throughput benchmark is claimed.

## HTTP return collector deadlines

HTTP/1.1, HTTP/2 and negotiated TCP acquisition carry the caller's original
awake-clock deadline into returned-connection collection. The collector acquires
the TLS 1.3 cache mutex before taking an authenticated ticket from the connection.
Timeout or cancellation therefore leaves that ticket in connection-owned storage,
releases the pool mutex and retains the current node plus its unprocessed
successors. The return queue keeps this detached list under the pool's ownership
mutex and processes it ahead of newer publications on the next collection. Pool
close also drains the retained list exactly once. No retry node is allocated.

Each collector validates the same deadline before consuming a node, including
the owning HTTP/3 collector. HTTP/1.1 and HTTP/2 share the ticket-admission helper
and the existing cache store/removal policy under an acquired cache lock. A
timeout before cache admission neither drops a healthy transport nor reserves a
new connection. A later successful collector stores the exact ticket and makes
the same connection eligible for reuse. Acquisition rechecks the deadline after
collection before claiming idle ownership.

Bounded TCP collection, idle pruning and displacement retire discarded TLS
transports without extra close_notify output. This prevents a full peer output
buffer or another write owner from delaying an already-terminal resource's
accounting release. Unbounded collection and explicit close retain the existing
TLS shutdown policy. The negotiated idle pool temporarily selects its no-output
drop callback only while the owning mutex is held; it restores the callback
before unlocking.

Eight TLS regressions cover timeout/cancellation across HTTP/1.1, HTTP/2 and
both negotiated protocol choices. Servers actually issue TLS 1.3 tickets. If H2
bootstrap already cached its ticket, the test transfers that same authenticated
ticket back to pending connection storage while it owns the cache mutex. Each
bounded collector returns with the cache mutex still occupied, the pool mutex
released, the original return node retained and the exact ticket allocation
unchanged. After unlock, the ticket is cached and a second request reuses the
same authenticated connection. Four additional TLS cases count writes while a
bounded collector's zero-idle policy retires its returned connection. The queue
tests verify retained batch order alongside later publications and close.

The Hyper/rustls process gate holds the TLS 1.3 cache mutex after the first
response has returned its lease. A 10 ms acquisition returns Timeout and leaves
one live connection in the retained return list. After cache unlock, the original
admission, queued-timeout and failed-reservation checks still run, and the server
receives the second request on the same HTTP/1.1 or HTTP/2 connection. The
quic-go SOCKS5 pool gate retains its three-origin, four-connection route-churn
checks. Current evidence is recorded in
`docs/evidence/http_return_collector/2026-10-29.json`.

The collector snapshot proves bounded collection and terminal retirement.
New TLS connection setup is covered by the section below. Unbounded getters
and explicit pool close retain separate lock/deadline boundaries.

## HTTP TLS setup ticket deadlines

New HTTP/1.1, HTTP/2 and negotiated TCP connections retain their caller's
original awake-clock deadline while cloning TLS 1.2/1.3 session tickets.
Both origin-only and exact-ALPN clone APIs acquire the cache mutex under that
bound. If allocation consumes the remainder of the budget, the clone is
destroyed before returning Timeout and the cached ticket's LRU state remains
unchanged. Negotiated protocol fallback passes the same timestamp through each
ALPN lookup instead of renewing the budget.

Post-handshake ticket capture and stale-entry invalidation use a shared setup
helper. It acquires only the negotiated TLS version's cache before transferring
a connection-owned ticket. Timeout/cancellation leaves that ticket owned by the
connection and leaves any old entry intact. A successful retry transfers it once;
a non-resumed handshake without a new ticket performs the existing invalidation
under the same cache lock. New-connection errors retire the transport without
close_notify output when a caller deadline is present, then release the return
node, cloned tickets, origin/authority data and connection reservations. The
final lease-publication check also rejects a deadline spent during metadata
allocation.

Forty-eight pre-connect cases cover two TLS versions, three pools, acquisition
and complete-request relative/absolute APIs, and timeout/cancellation. Each
returns before releasing the occupied ticket-cache mutex, makes no network
connection and restores local/shared connection counts to zero. Owned-ticket
tests cover eight storage retries, four canceled invalidations and four clone
allocations that expire the budget; they verify exact ticket storage retention,
one transfer on retry, cache ownership and an unchanged access clock on timeout.
Existing real TLS ticket-resumption pool tests continue to verify TLS 1.2 and
TLS 1.3 connection retirement and reuse.

The Hyper/rustls process gate separately occupies the TLS 1.2 and TLS 1.3 cache
mutexes before attempts to establish another origin. Each 10 ms acquisition
times out, preserves the original authenticated idle connection and returns the
new local/shared reservation. The second HTTP/1.1 or HTTP/2 request still uses
the first connection; each server receives exactly two requests on one socket.
The two failed setup attempts contribute two additional idle-lookup misses.
The quic-go SOCKS5 gate continues its three-origin shared-endpoint checks.
Evidence is recorded in `docs/evidence/http_tls_setup_tickets/2026-10-29.json`.

These checks establish the TLS setup cache budget and failure ownership.
The close contract below adds explicit deadlines to pool shutdown. Unbounded
observation APIs retain their synchronous policy.

## Resumable HTTP pool close

HTTP/1.1, HTTP/2, owning HTTP/3 and the unified pool expose closeWithDeadline and
closeWithTimeout. One awake-clock budget covers ownership admission, in-flight
return publication, idle/returned transport shutdown and cache cleanup. A failed
initial mutex admission leaves the pool open. After closing begins, new
acquisitions are rejected and FIFO waiters wake even if later cleanup times out
or is canceled. Unprocessed return nodes remain on the pool-owned deferred list,
and unprocessed idle entries/caches remain owned by their module. Another close
call or deinit completes the remainder; repeated completed close is harmless.
The caller still returns outstanding leases and finishes acquisitions before
destroying the pool object.
Closed acquisitions check the stop state before invoking a return collector, so
a retained TLS connection and an occupied cache lock cannot delay rejection.

TLS 1.2/1.3 close_notify has deadline-aware writer admission and record output.
TLS 1.3 first responds to an owed KeyUpdate under that same budget. Timeout or
cancellation before writer admission leaves record state intact. Partial alert
output consumes its nonce once, marks the record stream failed and prevents a
retry from reusing its encryption epoch. Pool shutdown releases the terminal
transport even when alert output could not finish, and mirrors that destruction
in its local/shared accounting before returning the deadline error. Standard
library HTTP/1 TLS flushes its already-encrypted alert through bounded socket
output. No destructor retries unbounded TLS shutdown after a bounded attempt.
The existing HTTP/2 terminal TLS cleanup helper also uses the new writer-bound
method; its earlier outer timer could not interrupt an uncancelable writer lock.

The unified H3 backend serializes close and initialization, marks its stop
state atomically, stops both request dispatchers and waits for driver completion
under the caller budget before freeing single-reader endpoint routes. It keeps
the heap-owned driver events/futures on an interrupted close; deinit joins the
futures before freeing the backend. The initialization mutex is released before
driver completion waiting. Partial unified close also prevents the H3 request
path from bypassing the pool's closed state. A connection attempt started before
close rechecks ownership at final publication, before ticket saving, and cannot
publish a new lease or repopulate shutdown ticket caches after close.

The close tests cover pool, publisher, ticket and shared-budget contention with
relative/absolute bounds and timeout/cancellation, followed by successful retry.
H3 tests exercise six backend cleanup locks, owning-pool admission, retained
publishers and checked-out leases, live initialized driver shutdown and repeated
close. Socket-backed TLS tests check authenticated alert EOF, owed
KeyUpdate ordering, writer-lock interruption and partial ciphertext nonce use.
Four real TLS pool cases block alert output, then verify the connection is
retired once and a close retry emits no further alert. Public package tests
exercise the new close API through all three TCP pool exports.

Two old-state regressions are independently reproduced from the previous
revision: late connection publication after completed Pool.close, and an
uncancelable writer wait in HTTP/2 terminal TLS cleanup. The current Hyper/rustls
H1/H2 and quic-go SOCKS5 H3 process gates complete their earlier request/reuse
checks, then invoke bounded close twice and verify zero live connections. The
H3 gate uses one shared UDP association and two live QUIC routes before close.
Evidence is recorded in `docs/evidence/http_pool_close/2026-10-29.json`.

Plain close and observation calls keep their unbounded ownership-admission
policy. The bounded close APIs provide an explicit interruption and retry
contract; a timed-out close retains its pool object until cleanup is completed.

## TLS HTTP/2 through HTTP CONNECT proxies

HTTP/2 clients now compose the existing strict HTTP/1.1 CONNECT tunnel with
origin TLS and HTTP/2 bootstrap through `HttpConnectProxy` and
`connectTlsHostViaProxy{,WithTimeout,WithDeadline}`. The proxy URI, proxy-only
headers and HTTP/1 resource limits remain distinct from origin HTTP/2 limits.
The proxy resolves the CONNECT authority, but origin TLS identity/SNI and
HTTP/2 `:authority` retain the caller's host and port. Proxy credentials are
not present in the tunneled HTTP/2 request.

The absolute-deadline form validates its awake clock before network admission
and carries that same timestamp through proxy resolution/TCP, CONNECT request
and response, certificate verification, mandatory `h2` ALPN, preface and peer
SETTINGS. Timeout conversion occurs once at API entry. Validation and authority
allocation precede proxy I/O; allocation failure releases owned metadata
without opening a socket. Once CONNECT succeeds, the TLS/HTTP2 constructor owns
the raw stream on every return path.

The independent process gate uses Hyper `084473f7` in both proxy and origin
roles. Hyper validates the CONNECT authority and proxy credential, forwards
the raw TLS stream, and rejects any leaked `Proxy-Authorization` at the HTTP/2
origin. Netz then completes TLS KeyUpdate, request/trailers, keepalive,
flow-control cancellation with a healthy sibling, and graceful GOAWAY through
that tunnel. The local regression independently checks exact origin scheme and
authority plus transaction-safe timeout/OOM rejection. Evidence is recorded in
`docs/evidence/http2_hyper_connect_proxy/2026-10-31.json`.

The broad gate also exposed a stale compact-layout guard from the initial
HTTP/2 WebTransport SETTINGS work. Four 28-byte current/acknowledged snapshots
had been embedded in every Connection, including peers that never negotiate
WebTransport. They now live behind one lazy pointer, as push and priority state
already do. Debug/ReleaseFast Connection size falls from 2176/2096 to
2080/2000 bytes; the remaining 48-byte increase over the older guard is the
public initial `Limits.webtransport` value. Ordinary SETTINGS allocate nothing,
while a peer WebTransport setting or local quota update creates and reuses one
owned snapshot state. Failed validation remains allocation-free and failed
output leaves submitted/acknowledged quotas unchanged.


## Extended CONNECT rejection and later admission

A complete HTTP/2 Extended CONNECT rejection now ends its still-open request
half with RST_STREAM(NO_ERROR), as permitted by RFC 9113 section 8.1. The
response status, body and trailers are sent through END_STREAM before that
reset. Reset-history capacity is reserved before response output; one original
deadline covers the entity and final reset. Late DATA is discarded with its
connection credit restored, and late request trailers are decoded for HPACK
order before their fields are discarded. A later CONNECT can therefore be
admitted on the same connection.

The independent WebTransport HTTP/2 Python client reproduced the previous
UnexpectedFrame after a 429 rejection with optimistic request DATA. Its current
bidirectional gate checks the complete rejected entity, exact NO_ERROR reset,
and succeeding accepted Session. An adjacent HTTP/2 regression also covers
late DATA FIN and late HPACK trailers whose dynamic entry is referenced by the
next CONNECT. The same rejection primitive serves RFC 8441 WebSocket and
HTTP/2 WebTransport. Evidence is recorded in
`docs/evidence/webtransport_h2_python/2026-10-31.json`.

The focused Extended CONNECT, HTTP2 WebTransport and RFC 8441 test bundle
passes 201/201 in Debug and ReleaseFast. The independent Python peer gate
passes both directions in both modes.


## RFC 9530 content and representation digests

The shared `http.digest` module now parses and generates Content-Digest,
Repr-Digest and their Want preference fields with native SHA-256/SHA-512.
All three HTTP versions expose explicit response verification; the unified
response and redirected-response wrappers preserve that contract. Content
verification includes Content-Encoding bytes after transfer decoding, while
representation verification requires the caller's complete selected data for
HEAD/range semantics. Headers and trailers merge in RFC 8941 Dictionary order,
with final duplicate values validated against the RFC 9530 schema. Parsing
uses fixed 64-member storage and a total matching-field byte bound; streaming
hashing has an explicit byte quota and one-shot finish.

The independent Python HTTPS peer checks generated digests and preferences
through pinned http-sfv, and produces hashlib digests for compressed responses,
chunked/H2 trailers and streamed content. Four failure cases preserve their
typed errors, then the same connection handles a succeeding checked POST.
Scope and reproduction are documented in `docs/http_digest.md`; evidence is
recorded in `docs/evidence/http_digest/2026-10-31.json`.

The focused HTTP digest tests pass 150/150 in Debug and ReleaseFast. Both
independent HTTPS peer runs verify all 16 requests.


## HTTP/3 digest interoperability and paced-body flow control

The independent RFC9530 digest matrix now covers actual HTTP/3 QUIC/TLS with
quic-go 0.59.0 in both endpoint roles and both QUIC versions. The fixed-window
32-request transcript checks content-coded bytes, trailers, streamed hashes,
HEAD/206 representation scope, conflicting digests and later connection reuse.
It exposed a paced response whose oversized atomic DATA transaction partially
reached the peer before flow control blocked its suffix. The common blocking
sender now sizes complete DATA contributions against current path, stream,
connection and congestion budgets, preserving exact progress at a framing
boundary. Deadline failure leaves a sent prefix owned and the connection usable.
The same helper coordinates request, response and pushed-body owners, while
all transport/routing cancellation checks remain in those owners. Scope and
reproduction are in `docs/http_digest.md`; evidence is in
`docs/evidence/http_digest_h3/2026-10-31.json`.

The focused paced-body regression bundle passes 147/147 in Debug and
ReleaseFast. Each independent quic-go matrix verifies all 32 requests.


## Sliced DATA sends under current credit

The HTTP3 PartsPaced request/response methods now reuse the common paced
writer's current-credit planning. The staged descriptor cursor can span slice
boundaries without joining plaintext; flow control, congestion and MTU limit
the complete DATA contribution before submission. Both bounded and unbounded
entry points preserve exact committed prefixes and keep the owner-specific
cancellation/receive routing hooks. A fixed-window quic-go matrix now transfers
10-KiB sliced request and response bodies with digest trailers in both endpoint
roles, using QUIC v1 and v2, then checks connection reuse. The old 38e65294
implementation fails the same matrix with partial-http3-send after flow blocks
a multi-packet sliced contribution. Evidence is recorded in
`docs/evidence/http3_paced_parts/2026-10-31.json`.

The sliced-body regression bundle passes 147/147 in Debug and ReleaseFast.
Each independent HTTP3 matrix verifies all 36 requests.

## Complete HTTP/3 requests under flow control

Native HandshakeClient complete sends now preflight the complete request, then
send HEADERS, borrowed DATA and trailers with exact committed cursors under
one caller-owned deadline. Initial and trailing field sections can themselves
cross the flow window. A partial-send timeout cancels and retires only the
request owner, preserving independent sibling requests. Zero-byte failures
retain the existing retryable reservation and QPACK behavior.

The [complete request gate](http3_complete_requests.md) strengthens the pinned
quic-go digest transcript with a 9-KiB complete POST, plus exact-size assertions
and connection reuse in both roles and QUIC v1/v2. Native tests cover larger
HEADERS and trailers, complete upload byte equality, both deadline modes,
empty-body trailers, pre-admission rejection, and scoped timeout cleanup in
each send phase. Detailed evidence is recorded in
`docs/evidence/http3_complete_requests/2026-11-01.json`.

Debug and ReleaseFast HTTP/3 regression gates each pass 991/991, public-package
checks pass 26/26, and each independent quic-go gate completes 36 requests.

## Complete HTTP/3 response ownership and field-section flow control

Native complete server responses now share one flow-aware send path across
ordinary, paced and informational entry points. It preflights all field sections
and complete body semantics before output, sends borrowed DATA and field-section
fragments under one deadline, and retires only the failed request after a partial
send. Refused cancellation stays owned for packet/send-progress retry and blocks
final drain until it completes. The previous aggregate response timeout closed
the entire connection.

The [complete response gate](http3_complete_responses.md) checks exact large
informational/final/trailing fields, body bytes, scoped timeout cleanup, deferred
cancellation and sibling reuse. The independent quic-go digest transcript checks
5-KiB field values in both directions and QUIC versions. Debug and ReleaseFast
HTTP/3 regression gates each pass 1000/1000, the full Debug library suite passes
6145/6145, public-package checks pass 26/26, and each independent quic-go gate
completes 36 requests. Detailed verification is recorded in
`docs/evidence/http3_complete_responses/2026-11-01.json`.

Aggregate paced server push now shares the same scoped cleanup: a timeout after
the heads resets only the affected push or parent stream, preserves the
connection and any completed sibling response, and returns the original error.
The protected runtime uses the same scoped push/parent cleanup through a
non-blocking one-packet reset attempt; the non-paced one-packet path retains
its separate contract. The push regressions are recorded in
`docs/evidence/http3_push_timeout/2026-11-01.json`.
