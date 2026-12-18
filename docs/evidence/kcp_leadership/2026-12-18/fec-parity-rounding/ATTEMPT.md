# Rejected intermediate: nearest-rounding without unacknowledged-record guard

Partial clean groups changed proportional parity from ceiling to nearest rounding.
This reduced RTT20 echo wire (p64 `1.1068` `1.097–1.115`, p1024 `1.1612`
`1.150–1.203`) but burst3 echo p99 regressed: p64 `0.7943` (`0.660–0.895`),
p1024 `0.7224` (`0.547–0.935`). A qualified clean report could still apply the
reduced limit to a group with multiple unacknowledged records, leaving too little
parity to recover burst losses. The accepted candidate adds the at-most-one
unacknowledged-record guard to both deferred and qualified adaptive paths.

Exact patch is in `netz-kcp-parity-rounding-scaling.manifest.json`
(`runtime_patch`); binaries were `cc12624d...` / `0c735550...`. Raw echo results
remain under `echo/` and native scaling under `native/`.
