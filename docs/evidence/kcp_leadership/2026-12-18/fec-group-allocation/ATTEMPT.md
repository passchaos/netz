# Rejected attempt: receiver full-group capacity hint

The first receiver capacity experiment reserved the complete group shard set
from the first observed data shard to avoid a parity-time reallocation. On the
deferred partial-group N256 workload, partial groups dominate and never need
the parity capacity, so RSS worsened (N256/FEC1024 shared 36,786 → 38,368 KiB,
isolated 59,514 → 60,958 KiB; N256/FEC64 shared 30,812 → 30,874 KiB). Reverted.

Exact source patch is recorded in `netz-kcp-group-alloc-scaling.manifest.json`
(`runtime_patch`); fixed binaries were `ac6487f4...` (production) and
`d754fa13...` (scaling). Raw targeted results remain under `targeted-n256/`.
