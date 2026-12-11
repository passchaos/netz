# Examples compile gate — 2026-12-11 (189 specs)

Base revision: `7f208d0f0`, Zig 0.16.0, macOS aarch64.

```sh
zig build examples -j4 --summary failures
```

Result: **rc=0, 0 compilation errors**, 1652.49 seconds real (27 minutes 32
seconds inside the guard), guard peak 11,900 MiB.

The step covers all 189 specs in `build/examples.zig` (137 `run-*` examples
and 52 `bench-*` benchmarks). The build graph gained one spec, so this gate
recompiled the full example set.

Additions since the 188-spec gate:

- `run-http1-flush-head` — starts a chunked HTTP/1 response, calls
  `ResponseWriter.flushHead()` before writing any body, and reads the exchange
  through `RequestWriter.readResponseStreamingWithHead` so the head callback
  fires before the body callback.

`zig build verify-examples-index` reports 189 specs across 12 README sections
at this revision, and `zig build run-http1-flush-head` prints
`HTTP/1 flushHead ok: head=200 body=body-after-head`.

Cross-platform check: the example was also run on the Linux x86_64 host at
`c19144b4c` (Zig 0.16.0, remote Ubuntu). It printed the same line and returned
rc=0.

The example's `consume` callback now rejects any body byte that arrives before
the head callback (`error.HeadBeforeBody`), so the scoped run also locks the
head-before-body ordering. The Linux rerun at `3721eb7c7` also returned rc=0.

## Re-run at c69a5601b

After the listener gained connection-wide key-update forwarding and its example
was updated, the same gate command was rerun at `c69a5601b`: **rc=0, 0
compilation errors**, 1570.62 seconds real (26 minutes 10 seconds inside the
guard), guard peak 12,672 MiB. The step still covers all 189 specs; the full
example set was rebuilt.

The listener example was later extended with a virtual-stream echo; its scoped
macOS and Linux runs are recorded in
[the 188-spec evidence](../head-188/README.md). At `5139656f0`,
`zig build verify-examples-index` still reports 189 specs across 12 README
sections, and a local link/anchor audit reports zero missing targets.

## Re-run at 9797392b0

After the listener example gained the DATAGRAM + virtual-stream echo and the
listener key-update tests were extended, the same gate command was rerun at
`9797392b0`: **rc=0, 0 compilation errors**, 1528.31 seconds real (25 minutes
28 seconds inside the guard), guard peak 11,742 MiB. The step still covers all
189 specs; the full example set was rebuilt.
