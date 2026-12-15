# Native N256 FEC CPU profile after indexed timers

The fixed netz-kcp-timers-final candidate performs 300 requests per connection,
1024 bytes, 256 shared connections and FEC 10+3 at the default 5 ms partial
age. Both directions verify all 78643200 bytes and complete their receipts.
Client/server CPUs 7/8, one executor. perf cycles:u at 199 Hz with DWARF stacks
records each side. These timings and aggregate perf-process resource values
are instrumented and are not benchmark ranking evidence. The qualification
matrix and direct native pairs are separate.

Lossless compressed raw data, exact binary/source manifest, commands, checksums,
logs, raw hashes and flat reports are retained. Original uncompressed data is
also retained locally under zig-out/kcp-timers-profile-raw/. The prior baseline
profile used 100 requests; this longer profile identifies remaining steady-state
costs and must not imply an identical-duration percentage comparison.
