# Rejected intermediate: compact header with 48-bit byte-wise access

The first compact-header candidate used 17-byte headers with explicit 48-bit
read/write operations and decoded every staged packet in the datagram fast
path. Wire wins were 32/32 in native scaling, but throughput had 11 losses,
CPU 9 losses and p50 13 losses (many 2-5% on shared 64-byte rows); mixed old/new
compatibility passed 64 transfers. Superseded by packed 64-bit header access
and the restored OOB fast path.

Exact patch is in `netz-kcp-compact-header-scaling.manifest.json`
(`runtime_patch`); binaries were `b9b65c06...` / `429ec6fc...`. Native scaling
results remain under `native/`, mixed compatibility under `mixed/`.
