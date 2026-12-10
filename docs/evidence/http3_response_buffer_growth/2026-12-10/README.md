# HTTP/3 buffered response buffer growth (adopted)

Date: 2026-12-10. Host: Linux x86_64 (shared validation host), Zig 0.16.0,
ReleaseFast. Candidate: `cd9a1f71`
`perf(http3): reserve the buffered response bound once past the initial
window`. Baseline: `0b5cf411`.

## What changed

The HTTP/3 buffered response Set grows each stream's `RecvState` buffer from
zero to the whole message (up to `max_stream_buffer`, about 4.2 MiB for the
benchmark's 4-MiB bodies) with geometric reallocations, copying the
accumulated prefix several times. `RecvState` now supports
`initWithEagerGrowth`: once a stream exceeds 64 KiB, the buffer reserves the
configured bound in one precise allocation. The buffered response Set opts
in; the transport, QPACK and streaming readers keep geometric growth.

The first attempt used precise 2x growth for every reader and broke
`QUIC endpoint dispatcher visits warmed routed packets without allocation`:
geometric growth leaves spare capacity that the warmed routing path relies
on to stay allocation-free. The final version keeps the original growth for
non-eager readers and only the buffered response Set reserves the bound.

## Profile evidence

The download client profile attributed about 4.4% of client CPU to
`RecvState.insert` realloc copies (ArrayList growth to the full-body bound),
plus about 1% to bitmap growth.

## Method

Fixed ReleaseFast binaries: baseline `0b5cf411`, candidate `cd9a1f71`.
`--bench --netz-only`, one warmup and three samples per invocation, 4 MiB per
stream, 1-MiB stream window, ABBA x2 pinned to CPUs 28-30. Values are
per-invocation medians of `logical_MiB_s`.

## Results

| shape | baseline invocation medians | candidate invocation medians |
| --- | --- | --- |
| download 4 streams | 165.4, 162.4, 163.6, 160.2 | 171.9, 177.3, 171.2, 171.8 |
| download 1 stream (control) | 189.6, 187.5, 190.1, 188.7 | 189.1, 188.8, 188.2, 185.5 |
| upload 4 streams (control) | 187.9, 185.0, 187.8, 180.4 | 186.9, 188.6, 192.0, 187.8 |
| upload 1 stream (control) | 185.5, 186.4, 193.7, 187.6 | 187.8, 191.0, 177.1, 176.7 |

- Download 4 streams: every candidate invocation median (171.2-177.3)
  beats every baseline median (160.2-165.4); median of medians 171.9 versus
  163.0 (+5.4%). This is the shape that uses the buffered response Set.
- Download 1 stream: unchanged within noise, as expected: the streaming
  slice path does not use the buffered Set.
- Upload controls: within host noise; the server's request-body path does
  not use the buffered response Set.

## Verification

- macOS aarch64: the full QUIC root passes (exit 0), including the warmed
  dispatcher allocation test after the spare-capacity fix, and the HTTP/3
  root passes (exit 0).
- Linux x86_64: `interop-http3-quic-go` passes both roles over QUIC v1 and
  v2.

## Decision

Adopted. The buffered response path no longer copies the accumulated prefix
through several growth steps, and every non-buffered reader keeps its
previous growth and allocation behavior.
