# Retained unfavorable single-packet candidate

This intermediate candidate routes one-packet sendMany calls through the original
sendFrom path, but still batches the systematic data and parity of small writes.
All 256 transfers and 16 eight-round rows complete and verify bytes. It is not the
qualified final implementation. Fixed binaries/source manifests and every raw log
remain in results.json.

N1/1024/FEC regresses from 32.987 to 23.552 MiB/s, paired 0.749,
CI [0.665, 0.918]. N1/1024/no-FEC has paired 0.989,
CI [0.983, 0.999]. These unfavorable results must not be discarded.
The next prompt candidate bypasses output coalescing for small single-peer writes
while retaining large-transfer/multi-peer batching; see udp-batch-prompt-pairs.
