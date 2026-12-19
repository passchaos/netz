# Production KCP connection scaling

`native.zig` and `reference/main.go` run byte-verified concurrent request/echo
over native shared endpoints, native isolated client endpoints and the stock
pinned kcp-go public API. Every server uses one shared listener. Go clients
use one UDP socket per connection; the isolated native shape matches that.
The shared native shape additionally exercises endpoint routing and concurrency.

Build and run from the package root:

```sh
zig build build-kcp-scaling-peer -Doptimize=ReleaseFast
python3 tools/interop/kcp/production/build_reference.py /tmp/netz-kcp-go-reference \
  --sources tools/interop/kcp/scaling/reference \
  --build-dir zig-out/kcp-go-scaling-build --output zig-out/bin/kcp-go-scaling-peer
python3 tools/interop/kcp/scaling/run.py zig-out/bin/netz-kcp-scaling-peer \
  zig-out/bin/kcp-go-scaling-peer --output zig-out/kcp-scaling-new --cpus 7 8
python3 tools/interop/kcp/scaling/check.py zig-out/kcp-scaling-new/results.json --qualification
```

Choose two distinct CPUs in the controller's allowed affinity set. Each peer
runs on one recorded CPU. Default counts are 1/8/64/256, payloads 64/1024 bytes,
FEC off/on, 100 requests per connection and eight alternating rounds per shape.
AES-256-GCM, stream mode, congestion enabled, MTU 1280, windows 256, 10 ms
interval and immediate ACK match. Native handshake and partial-FEC behavior
differ from Go as documented by the production comparator.

The client starts timing after all ready echoes and stops after all server
receipts verify the payloads, lengths and checksums. The final receipt ACK and
close are outside the throughput timer. Both peers allow a 500 ms drain; CPU
and peak RSS include startup/close/drain. Native performs authenticated close;
Go does not provide the same reliable close protocol. Every failure and raw
log stays in the output directory; the runner refuses to overwrite results.

Schema 2 reads each peer's `/proc/<pid>/status` VmHWM only after checking
`/proc/<pid>/exe`. This reports the child's address-space peak rather than the
controller's inherited RSS. `wait4` CPU and raw RSS remain recorded. Schema 1
baselines remain valid for throughput/CPU, but their wait4 RSS must not rank
memory. A focused test with a 64 MiB controller measured a 1796 KiB sleep
process while wait4 reported 77184 KiB. The resource smoke has twelve verified
transfers, without enough rounds to establish ranking evidence.

The baseline at `docs/evidence/kcp_leadership/2026-12-16/scaling-baseline/`
contains 384 verified trials and the preserved fixed-binary profile. It exposes
a substantial native shared-endpoint gap at 256 FEC connections. Industry
leadership remains an open goal.

`compare_native.py` alternates fixed baseline/candidate binaries on the same
shared-endpoint workload, without a Go process. It preserves each binary's
manifest and the runner sources, every peer log, checksum, receipt, CPU and
process-specific peak RSS. Use `check_native.py --qualification` to verify all
requested pairs and at least eight full rounds. A targeted count/payload matrix
establishes gains only in those rows; the full stock-Go matrix still governs
production scaling qualification.

`--native-fec-policy GROUP_MS RETAINED_MS MIN_DATA GAP_MS` selects the native
initial 10+3 protection policy for FEC cases. Every native connection verifies
its inherited settings before READY; each process emits one raw policy record
with its verified connection count. Schema 3 checks those records and raw
completed receipts independently, including disabled FEC. Go remains unmodified.
Rows also record total sent UDP bytes from both peers per client application
byte, including setup/drain. Controlled environment variables are removed for
default/Go/non-FEC trials, so ambient policy cannot alter qualification.

`--native-startup INITIAL_WINDOW SLOW_START_THRESHOLD` selects the explicit
native congestion startup policy (stock Go retains its standard 1/2). The
runner strips ambient `NETZ_KCP_INITIAL_CWND`/`NETZ_KCP_INITIAL_SSTHRESH` and
records the requested policy plus actual per-peer receipts, where each process
verifies every established connection and reports its verified connection
count. The independent checker validates those raw records against the request
and rejects forged startup metadata or unexpected stock-Go receipts.

`compare_native.py --baseline-fec-policy ... --candidate-fec-policy ...` can
compare two policies on the same fixed executable. Preserve their differences:
native defaults protect partial groups at 5 ms; a 500/500/10/500 experiment
generates parity only on complete groups. Go uses a 500 ms final-packet gap,
group-distance retention and FEC for all ARQ output including ACKs. Native pure
ACKs have AEAD without FEC in these fixtures. Longer ages reduce partial recovery
service and increase retention; throughput alone does not justify a new default.


Benchmark peers default to `broadcast` notification. Build with
`-Dkcp-per-connection-notify=true` to select the explicit `per_connection` policy;
keep a separate fixed executable and manifest for each build. Every native
 process reports its actual notification policy, and connections verify their
 endpoint settings before READY. `instance-wake-boundary/check_notifications.py`
 checks those raw process records against the fixed manifest, in addition to
 the owning independent byte/completion checker. Notification mode is a local
 scheduler setting and does not change Go or wire protection. Preserve its
 throughput/tail/CPU/memory tradeoffs and all original service conditions.
