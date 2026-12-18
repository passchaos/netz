# Rejected intermediate: packed compact header with full staged decode

Packed 64-bit compact header encoding reduced native throughput/CPU losses
versus the u48 candidate, but the datagram reader still decoded every staged
packet before checking the OOB kind. Followup p64 sixteen-pair runs retained
shared-endpoint throughput/CPU losses; the accepted candidate restores the
kind fast path and preserves the same wire gains.

Exact patch is in `netz-kcp-compact-header-scaling.manifest.json`
(`runtime_patch`); binaries were `9d8f7763...` / `8bcadc99...`. Native scaling
and p64 followup results remain under `native/`, `followup-p64/`.
