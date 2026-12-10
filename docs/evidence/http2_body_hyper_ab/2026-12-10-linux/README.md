# HTTP/2 body vs Hyper - Linux capture-backed wire accounting (2026-12-10)

Host: Linux x86_64 (shared validation host), Zig 0.16.0, ReleaseFast,
revision `04fbc34e`. Both binaries were rebuilt from the tree; the Hyper
fixture is the checked-in `tools/hyper_http2_flow` crate (Hyper 1.11.0),
built with `cargo build --release --offline --locked`.

## Workload and method

Same shape as the interleaved A/B: one persistent h2c connection, POST
`/body` with a fixed body and a response of the same size, 20 warmup and
20,000 measured exchanges, pinned to CPUs 0-1. Kernel loopback capture
(`tcpdump -i lo -s 96`, TCP) around each run; wire bytes are the original
packet lengths including the loopback Ethernet header.

## Results

Payload per direction: 328,007,680 bytes (20,020 x 16,384).

| implementation | client-to-server packets / wire bytes | server-to-client packets / wire bytes |
| --- | --- | --- |
| netz | 39,981 / 330,915,308 | 39,979 / 330,775,276 |
| Hyper | 80,027 / 334,000,423 | 60,020 / 332,523,523 |

- netz moves 0.92% / 0.53% fewer wire bytes than Hyper for the same payload,
  so the ~2.1x latency lead is not from moving fewer bytes.
- netz uses about half the client-to-server packets (39,981 versus 80,027)
  for the same payload.
- Same-run ns/round-trip: netz 17,759 versus Hyper 37,207 (sequential, not
  interleaved; the interleaved A/B remains the adoption evidence).

## Conclusion

The HTTP/2 16-KiB lead holds with the same application payload and slightly
fewer netz wire bytes; the advantage is per-exchange latency and packet
count, not a smaller transfer.
