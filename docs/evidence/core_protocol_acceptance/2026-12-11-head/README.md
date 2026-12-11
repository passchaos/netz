# Six protocol roots — 2026-12-11 (HEAD)

Base revision: `9a8b1c2d2`, Zig 0.16.0, macOS aarch64.

This run re-validates the complete tree after the 2026-12-11 repository
identity migration and the HTTP/2 WebTransport close and application-protocol
work. The six focused roots were built and run in sequence:

```sh
zig build test-http1 -j4 --summary all
zig build test-http2 -j4 --summary all
zig build test-http3 -j4 --summary all
zig build test-quic -j4 --summary all
zig build test-websocket -j4 --summary all
zig build test-webtransport -j4 --summary all
```

| Root | Result | Guard peak |
| --- | --- | --- |
| HTTP/1.1 | 512 passed (512) | 3,910 MiB |
| HTTP/2 | 1,014 passed (1,014) | 4,552 MiB |
| HTTP/3 | 1,013 passed, 4 skipped (1,017) | 4,066 MiB |
| QUIC | 1,206 passed, 26 skipped (1,232) | 3,750 MiB |
| WebSocket | 575 passed, 1 skipped (576) | 4,342 MiB |
| WebTransport | 807 passed, 2 skipped (809) | 181 MiB |

All six steps returned rc=0 with zero failures. The WebTransport count
includes the tunnel CLOSE auto-ack and duplex peer-CLOSE regressions and the
endpoint application-protocol assertions recorded in
`docs/evidence/protocol_roots/2026-12-11/README.md`. The low WebTransport
guard peak reflects cache reuse from the immediately preceding examples gate.
The HTTP/1 coalesced-head regression now also drives the server-side
`startResponse` + `flushHead` path; the HTTP/1 root still reports 512 passed.

## Linux x86_64 rerun

The same six roots also pass natively on the Linux x86_64 host (Zig 0.16.0,
remote Ubuntu) at `323350428`:

| Root | Result | MaxRSS |
| --- | --- | --- |
| HTTP/1.1 | 512 passed (512) | 57 MB |
| HTTP/2 | 1,023 passed (1,023) | 76 MB |
| HTTP/3 | 1,017 passed (1,017) | 79 MB |
| QUIC | 1,230 passed, 2 skipped (1,232) | 1 GB |
| WebSocket | 576 passed (576) | 87 MB |
| WebTransport | 809 passed (809) | 88 MB |

All six steps returned rc=0. The Linux counts include platform-specific tests
that macOS skips, such as the AF_PACKET capture cases. The updated HTTP/1
coalesced-head regression, including the server-side `flushHead` path, was
also rerun on this host at `0c8c32432` and returned rc=0. After the listener
gained connection-wide key-update forwarding, the WebTransport root was rerun
on this host at `80336b2aa`: 809 passed (809), rc=0.

## Recheck at 005ba3242

After the listener gained connection-wide key-update forwarding and the
examples gate was rerun, the same six roots were rerun on macOS aarch64 at
`005ba3242`: HTTP/1.1 512, HTTP/2 1014, HTTP/3 1013 + 4 skipped, QUIC 1206 +
26 skipped, WebSocket 575 + 1 skipped, WebTransport 807 + 2 skipped. All six
steps returned rc=0.

