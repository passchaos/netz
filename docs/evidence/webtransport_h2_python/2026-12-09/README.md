# WebTransport over HTTP/2 draft-15 recheck (2026-12-09)

## Command

```
zig build interop-webtransport-h2-python -Doptimize=ReleaseFast -- \
  --report docs/evidence/webtransport_h2_python/2026-12-09/report.json
```

Base revision `62564af7`, aarch64 macOS, Zig 0.16.0, `uv`-resolved
hyper-h2 4.3.0 / hpack 4.1.0 / hyperframe 6.1.0, OpenSSL certificate-verified
TLS 1.3 with ALPN `h2`.

## Result

The independent Python draft-15 peer passes in both directions: rejected
optimistic request 429 with reset, five client and four server CONNECT
requests, virtual bidirectional and unidirectional streams, DATAGRAM,
credit resume, reset 42 with reliable-size 6, STOP 0xffffffff, unknown
capsule and PADDING handling, capsule fragmentation across HTTP/2 DATA
frames, drain, close 17, invalid-reset scoping and reuse after error.
Endpoint client queue/ownership and listener admission checks also pass.

The full structured report, including the driver digest and source hashes,
is [report.json](report.json); the raw runner output is [gate.log](gate.log).

This recheck covers the shared HPACK Huffman decode optimization: the peer
uses hyper-h2 for HTTP/2 stream state, HPACK and flow control, so the
bidirectional transcript also exercises the changed decoder against an
independent implementation.
