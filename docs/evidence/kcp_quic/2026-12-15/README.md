# KCP / QUIC verification and measured comparison

Native KCP implementation source: `93db06000` on `main`.
Official ikcp reference: `b1a7a2101dcbb96017681a500d6b82bbe5a88766`.
Benchmark source hashes and runtime provenance are in [results.json](matrix/results.json).
The benchmark files were measured from the working tree and are committed with
this evidence; their recorded hashes identify the exact measured source.

Fixed ReleaseFast binary SHA-256:
`7214c444212a9c1f2425e898d1f21b81d7ce43ed5963062adc29bcc08ebb72bb`.

[Method, results and scope](../../../benchmarks/kcp-quic.md) explain the
plaintext KCP / encrypted established-QUIC comparison, the loaded host,
receive windows, congestion choices and application-delivery timing.

Commands:

```sh
zig build build-kcp-quic-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/benchmark.py zig-out/bin/netz-kcp-quic-bench \
  --pairs=8 --output=docs/evidence/kcp_quic/2026-12-15/matrix
python3 tools/interop/kcp/check_results.py \
  docs/evidence/kcp_quic/2026-12-15/matrix/results.json \
  zig-out/bin/netz-kcp-quic-bench
zig build test-kcp interop-kcp -Doptimize=Debug
zig build test-kcp interop-kcp -Doptimize=ReleaseFast
zig build test-kcp-compile -Dtarget=x86_64-windows-gnu -Doptimize=ReleaseFast
zig build test-lib -Dtest-filter=kcp -Doptimize=Debug
zig build test-quic -Doptimize=Debug
```

[matrix-audit.json](matrix-audit.json) verifies all 224 trials and 28 rows,
eight paired rounds, original peer log equality, payload checksums and source /
binary hashes. [matrix.log](matrix.log) preserves trial order and results.
The `matrix/` directory retains both original process logs for every trial,
CPU/RSS observations, UDP traffic counters and relay losses. The checker also
rejected deliberately changed checksums, missing pairs and incorrect medians
in a separate smoke verification.

KCP Debug/ReleaseFast tests verify 13 native cases plus four official C
interoperation cases. [test-kcp-debug.log](test-kcp-debug.log) and
[test-kcp-windows.log](test-kcp-windows.log) record current-source verification.
[test-lib-kcp.log](test-lib-kcp.log) records discovery through the library root.
The public package compiled successfully; the benchmark exercises the public
`netz.kcp` entry point directly.

[test-kcp-release.log](test-kcp-release.log) records all 17 passing ReleaseFast
KCP tests. [test-quic-debug.log](test-quic-debug.log) records 1230 passing QUIC
regression tests and two Windows-only skips. The optional ReleaseFast version of that large
regression suite spent over 12 minutes in compilation and was stopped after
Debug passed the same full suite; its termination output is retained in
[test-quic-release-compile-stopped.log](test-quic-release-compile-stopped.log).
All 224 performance trials ran the fixed ReleaseFast binary, independently
of the regression build. No other process was interrupted.

[benchmark-command-smoke.log](benchmark-command-smoke.log) verifies the
`zig build bench-kcp-quic` command with a reduced loopback matrix; the broader
28-trial functional smoke additionally passed the independent checker.

Later benchmark refactors and ACK APIs change the current benchmark sources. To audit this historical matrix, use the original `cf978897d` source snapshot via the checker's `--source-revision=cf978897d` option and the recorded fixed binary. The original working-session binary was preserved as `zig-out/bin/netz-kcp-quic-baseline`; it is not a portable committed artifact.
