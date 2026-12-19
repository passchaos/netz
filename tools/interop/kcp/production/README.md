# Production UDP comparison

The native adapter and the pinned stock kcp-go implementation run the same
byte-verified echo and bulk workload over separate real UDP processes. Bulk
completion is timed at the sender only after receiving the receiver's verified
length/checksum receipt. Connection setup and close/barrier drain are untimed.

Build in the repository root:

```sh
zig build build-kcp-native-peer -Doptimize=ReleaseFast
# Use a clean checkout of github.com/xtaci/kcp-go at the exact pinned commit.
python3 tools/interop/kcp/production/build_reference.py /tmp/netz-kcp-go-reference
python3 tools/interop/kcp/production/run.py zig-out/bin/netz-kcp-native-peer zig-out/bin/kcp-go-peer --output zig-out/kcp-production-baseline
python3 tools/interop/kcp/production/check.py zig-out/kcp-production-baseline/results.json --qualification
```

The builder requires clean `f7d332cad5a5abc5ded9bc02f89f81803ffff866` and
records its tree hash, dependency/module lock, Go version and binary hash. The
adapter's go.mod uses a major-version placeholder; the builder replaces it with
that verified local source checkout. This prevents accidental upstream changes
and leaves the reference source unmodified. Stock UDP batching stays enabled;
a wrapper around PacketConn would disable its optimized path, so traffic comes
from native kcp-go SNMP. Sent bytes are actual UDP bytes. Received bytes add
28 AEAD bytes per authenticated packet to the plaintext SNMP count and are
explicitly labeled as inferred, excluding rejected datagrams.

Both request UDP MTU 1280, send/receive windows 256, immediate ACKs, stream mode,
10 ms ARQ interval, nodelay 1 and fast resend 2. The default matrix includes
congestion on/off, FEC off/on (10+3), loopback, RTT 20 ms and RTT 20 ms with 1%
seeded independent loss. Native encapsulation has a 44-byte crypto header/tag
and 11-byte FEC header, while kcp-go uses 28 and 8 bytes respectively. Native
also authenticates an ephemeral handshake and tracks replay/key epochs; kcp-go
uses the PSK directly with random nonces. Sustained AES-256-GCM is compared;
these different security/close semantics must not be presented as equivalent.

At least eight alternating rounds are used, on fixed client/server/relay CPUs.
Fixed native copies can carry a `.manifest.json` with their source revision,
KCP source hashes and binary hash; the runner validates it so later source
changes cannot be attributed to an older binary. Preserve executable mode when
copying binaries. Nonexecutable inputs are rejected before starting any trials.

All raw logs and failures are preserved; a new/empty output directory is
required. The checker reconstructs requested coverage, verifies both checksums
and sender completion, and recomputes paired ratios/bootstrap uncertainty.
`--quick --pairs 1` is a smoke test and is refused as qualification. CPU/RSS
are process-lifetime resources including setup and drain, rather than isolated
steady-state samples. Native allocation counting, concurrent-session scaling,
bandwidth/contention/burst-loss, complete platform and security/functionality
qualification still belong to the full acceptance gate.

To attribute before/after gains directly, preserve executable native copies and
their `.manifest.json`, then run `compare_native.py old new --pairs 8 --output
<new-directory>` and `check_native.py <new-directory>/results.json`. It keeps
version-specific raw logs and compares the same four 4 MiB profiles in alternating
rounds. This separates optimization gains from shared-host changes in the
kcp-go comparison.

Additional conditions are `rtt20_rate10` (shared 10 Mbit/s, 80 KiB drop-tail),
`rtt20_burst3` (three consecutive drops per 100, seeded phase), and
`rtt20_reorder5` (up to 5 ms seeded extra delay). `relay_test.py` validates them
on real UDP. `--cpus client server relay` sets three distinct available CPUs;
separate matrices can use disjoint sets, with identities preserved in results.
Do not discard throttled/slow/failed cases. The independent checker verifies
the requested matrix, rather than declaring global industry leadership.

`--write-rate <bytes/s> --write-burst <bytes>` applies the same application-byte
token bucket settings to both connections before the untimed READY exchange.
Zero rate disables it; zero burst selects one second of credit. The common
comparison range is a positive `uint32` rate and a positive `int64` burst.
Native admission checks credit before ARQ enqueue; pinned stock kcp-go uses its
public `SetBucket` and waits after enqueue. This scheduling difference is
recorded and must remain explicit. Native atomic messages also require a burst
large enough for the whole message; this benchmark uses streams.

`--native-startup INITIAL_WINDOW SLOW_START_THRESHOLD` selects the explicit
native congestion startup policy (stock Go retains its standard 1/2). Every
native connection verifies its inherited startup before READY and each peer
emits a raw policy record; the independent checker matches those records to
the request and rejects forged or unexpected stock-Go receipts. This allows a
matched-startup comparison with stock Go without changing the default 1/2.

Pinned `juju/ratelimit v1.0.2` documents up to 1% rate quantization error in
`NewBucketWithRate`. For example, requesting 1048576 bytes/s selects one byte
every 953 ns, or about 1049317.943 bytes/s (+0.07076%). Native uses exact integer
nanosecond credit. Keep the same requested settings and disclose the resulting
precision difference; a cap-limited throughput difference is not a comparison
of unrestricted protocol capacity.

Each peer logs its requested rate, effective burst and policy. The runner and independent
checker match these raw records to the request, verify bytes/completion, and
check native completed bulk against burst plus elapsed rate credit. Rate-limited
results do not establish unrestricted throughput leadership. Process-lifetime
CPU comes from `wait4`; RSS comes from sampled `/proc/<pid>/status` VmHWM only
after `/proc/<pid>/exe` matches the fixed peer binary. Missing peer RSS samples
fail the run, and inherited controller `ru_maxrss` is retained only as raw data.

`--native-fec-policy GROUP_MS RETAINED_MS MIN_DATA GAP_MS` configures the native
initial FEC policy before the first application packet. Raw policy reports and
the actual connection's getter must match the request; the independent checker
also matches raw receipts. The settings apply only to native FEC cases. A
500/500/10/500 experiment emits full-group parity, retaining a bounded native
500 ms receiver age. Stock Go uses a 500 ms final-packet gap and group-distance
retention without an elapsed age. Go includes pure ACKs in FEC, while native
fixtures keep their AEAD and exclude them from FEC. Preserve all of these
differences, measured losses and latency/resource tradeoffs in comparisons.


Benchmark peers default to `broadcast` notification. Build with
`-Dkcp-per-connection-notify=true` to select the explicit `per_connection` policy;
keep a separate fixed executable and manifest for each build. Every native
 process reports its actual notification policy, and connections verify their
 endpoint settings before READY. `instance-wake-boundary/check_notifications.py`
 checks those raw process records against the fixed manifest, in addition to
 the owning independent byte/completion checker. Notification mode is a local
 scheduler setting and does not change Go or wire protection. Preserve its
 throughput/tail/CPU/memory tradeoffs and all original service conditions.

## Unreliable datagram (OOB) comparison

`production/oob/run.py` compares authenticated native and pinned stock kcp-go
unreliable OOB bursts over real UDP. The pinned adapter must be rebuilt from the
same clean reference checkout so its `oob` mode and FEC OOB handler are present.
The runner sets native `NETZ_KCP_DATAGRAM_CAPABILITY=1` and explicitly configures
`NETZ_KCP_DATAGRAM_QUEUE=2048` and `NETZ_KCP_DATAGRAM_QUEUE_BYTES=4194304`
(production defaults remain 32/65536); Go requires FEC and retains its 2048
sender backlog. Both peers use FEC 10+3, congestion enabled, immediate ACK,
MTU 1280 and 256-segment windows. Payloads 64, 1024 and common maximum 1240 are
tested across loopback, RTT 20 ms, 1% loss, shared 10 Mbit/s, burst3 and
reorder5 with eight alternating pairs.

```sh
python3 tools/interop/kcp/production/build_reference.py /tmp/netz-kcp-go-reference --output zig-out/bin/kcp-go-oob-peer
zig build build-kcp-native-peer -Doptimize=ReleaseFast
python3 tools/interop/kcp/production/oob/run.py zig-out/bin/netz-kcp-native-peer zig-out/bin/kcp-go-oob-peer --pairs 8 --output zig-out/kcp-oob-comparison
python3 tools/interop/kcp/production/oob/check.py zig-out/kcp-oob-comparison/results.json
python3 tools/interop/kcp/production/oob/check_test.py zig-out/kcp-oob-comparison/results.json
```

The checker independently validates raw logs, delivered bitmaps/checksums,
native/Go capacity (1247 versus 1240 bytes at MTU 1280), queue configuration,
FEC policy, resource observations, relay profiles, pairing and paired summary.
A stream-side poll now dispatches the whole non-blocked OOB batch into owned
queues, preventing active-reader batch eviction while the reader is between
calls.
