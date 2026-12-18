# Control-layout diagnostic

To separate compact-header runtime cost from binary layout/codegen changes, the
candidate source was built with the three client `connect_ack` marker payloads
temporarily replaced by empty payloads. That control negotiates only legacy v1
headers (wire ratio 1.0000) while retaining the same compact-header code and
struct changes. It reproduces similar shared-endpoint p64 and bulk CPU/throughput
medians versus the parity-guard baseline, so the retained small CPU/throughput
costs are attributed to code layout/codegen rather than compact packet handling.

Control binaries (not stored in the repository):
- `zig-out/bin/netz-kcp-compact-control-scaling` SHA256
  `7ab918b9acde4a4404e4666c285d0e4c1d4e9a63ce5f0861f6ffaa555ec514da`
- `zig-out/bin/netz-kcp-compact-control-production` SHA256
  `1d5579aded61158514f599f0ffe8a4c6abaf40c7fea01c5539830d1c89038dd1`

Raw control comparison results and resource assessments are in this directory.
