# Rejected intermediate: receiver per-shard plus lazy encoder storage

Combining receiver per-shard storage with lazy encoder storage improved
N256/FEC1024 RSS further (shared 36,782 → 34,584 KiB; isolated 59,470 → 56,840
KiB) and N256/FEC64 shared RSS (30,918 → 22,400 KiB), but primary N256/FEC1024
shared throughput lost at `0.9673` (`0.928–0.999`) and followup tails were
unfavorable; not adopted. The accepted checkpoint keeps lazy encoder storage
with the original compact receiver groups.

Exact source patch is recorded in `netz-kcp-compact-storage-scaling.manifest.json`
(`runtime_patch`); fixed binaries were `c5133919...` (production) and
`017d85c1...` (scaling). Raw targeted results remain under `targeted-n256/` and
`targeted-n256-followup/`.
