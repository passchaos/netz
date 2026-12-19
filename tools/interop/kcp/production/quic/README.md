# Authenticated KCP runtime versus QUIC

This uses the existing native KCP runtime peer and the existing encrypted QUIC
peer with the same byte-verified application workload. Both enable congestion
control and use 1280-byte UDP packets. KCP is tested with FEC off and 10+3 FEC
with the default protection policy. It uses 256-segment windows, immediate
ACKs and its current RTT-aware recovery. QUIC uses one reliable bidirectional
STREAM, CUBIC/pacing and 321536-byte flow-control windows.

KCP performs a PSK/X25519 authenticated handshake and uses AES-256-GCM records;
QUIC uses AES-128-GCM, header protection and pre-established directional test
keys. The QUIC fixture excludes TLS/certificate verification. READY, key setup
and connection setup are outside application timing. These profiles have
different ACK, congestion, framing and FEC policies. They do not establish
equivalent security or congestion fairness.

Bulk ends after the receiver verifies all numbered bytes and sends its
byte-count/checksum receipt. Echo verifies the request and response. Warmup is
excluded from application latency. CPU, sampled peak RSS and UDP traffic cover
the full process/session, including native close and its 500ms receive drain;
QUIC only flushes pending ACKs at termination. This difference is retained.
The observer runs on an additional CPU and samples each peer's own address-space
high-water mark every 0.5ms. Missing samples fail qualification and preserve the
completed trial inside the failure record.

Build and run eight alternating rounds on three fixed CPUs:

```sh
zig build build-kcp-native-peer build-kcp-quic-bench -Doptimize=ReleaseFast
python3 tools/interop/kcp/production/quic/run.py \
  zig-out/bin/netz-kcp-native-peer zig-out/bin/netz-kcp-quic-bench \
  --cpus 9 10 11 --pairs 8 --output zig-out/kcp-runtime-quic
python3 tools/interop/kcp/production/quic/check.py \
  zig-out/kcp-runtime-quic/results.json
python3 tools/interop/kcp/production/quic/check_test.py \
  zig-out/kcp-runtime-quic/results.json
```

The default covers loopback, 20ms RTT, seeded 1% loss, a 10Mbit/s shared
bottleneck, three-record burst loss and up to 5ms reordering. Use
`--conditions loopback rtt20 rtt20_loss1` for the common three-link comparison.
The output directory must be new; failed attempts and partial results are
retained. `--quick --pairs 1` gives a functional smoke; check it with
`--min-pairs 1`. Smoke does not establish performance.

The checker verifies exact requested coverage, original client/server logs,
numbered byte checksums, actual FEC configuration, binary/source fingerprints,
receiver completion rates, process resources and paired summaries. Ratios
greater than one favor KCP for every metric; seeded paired bootstrap intervals
crossing one are reported as uncertain. Eight rounds on a shared host are
observations of these profiles, not stable capacity estimates or proof of
industry leadership.
