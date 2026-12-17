# Rejected intermediate: receiver per-shard storage only

Receiver shards were allocated individually at their actual received length.
N256/FEC1024 RSS improved about 3% (16-pair shared 36,788 → 35,476 KiB), but
isolated 64-byte throughput followup crossed at `0.9694` (`0.946–1.000`) with
higher CPU median (`0.7734 → 0.7980` s); not adopted alone.

Exact source patch is recorded in `netz-kcp-group-storage-scaling.manifest.json`
(`runtime_patch`); fixed binaries were `db99a4a1...` (production) and
`ad29b12a...` (scaling). Raw targeted results remain under `targeted-n256/` and
`targeted-n256-followup/`.
