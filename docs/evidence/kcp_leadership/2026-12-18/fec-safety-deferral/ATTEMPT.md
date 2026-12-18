# Rejected intermediate: retention-safe deferral without variance gate

Replacing the `rtt_variance > max_group_age_ms` deferral gate with a retention
safety check allowed startup high-variance groups to defer when retention
remained safe. Diagnostic RTT20 echo packet-kind counts showed no consistent
wire improvement over nearest rounding alone (p64 client data_fec 94 same,
server 97 versus 94; p1024 client 95 versus 98, server 97 versus 98) and the
change was reverted before full qualification.

Exact patch is in `netz-kcp-safety-deferral-scaling.manifest.json`
(`runtime_patch`); binaries were `325a1a05...` / `e6344f0b...`. The release test
log is preserved under `logs/release-tests.log`.
