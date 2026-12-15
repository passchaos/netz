# Preserved failed baseline launch

All 448 attempted transfers failed to launch because the fixed binary copies
lost executable mode. Raw taskset logs contain Permission denied; the original
cleanup additionally masked that error as No child processes. No protocol
workload ran and no timing qualifies as performance evidence.

The fixed binary bytes/hashes are unchanged. Executable modes are restored;
the runner now rejects nonexecutable inputs before starting the matrix, and
cleanup preserves the original peer failure. Two real subprocess regressions
cover the cleanup race and input preflight. Re-run evidence goes in a new
production-baseline-v2 directory; this original failed matrix is retained.
