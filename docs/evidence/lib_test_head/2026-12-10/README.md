# Full library test suite at `f33636d0` (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, Debug test
build. Revision `f33636d0`, the first full library run after the HTTP/1
head/body coalescing became the default (`3e2ef023`) and the head-read
prefetch (`fe7fa226`).

## Result

`zig build test-lib -j1` ran the full library suite. Two tests failed:

- `automatic LRS peer source-limit/sotw/source-b` - `error=Canceled
  phase=accepting`
- `automatic LRS peer source-limit/delta/source-b` - `error=Canceled
  phase=accepting`

Both are the known gRPC LRS host-load flake family (the 2026-12-09/10 runs
recorded the same tests failing with `Timeout phase=reports` under load and
passing filtered). A filtered rerun,
`zig build test-lib -Dtest-filter="automatic LRS peer source-limit"`,
exited 0 with no failure output. No other test failed; the runner reports
every failure, so the remaining suite passed.

Logs: [full.log](full.log), [lrs-filtered.log](lrs-filtered.log).

## Conclusion

The HTTP/1 default coalescing and head-read prefetch did not introduce a
library regression. The only failures are the pre-existing LRS host-load
flakes, confirmed green in isolation.
