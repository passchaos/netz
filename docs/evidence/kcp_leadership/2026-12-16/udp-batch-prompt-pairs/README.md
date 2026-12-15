# Prompt systematic output: complete native scaling pairs

Fixed generation-layout baseline `ad780f7d1` versus the UDP batch prompt
candidate. Eight alternating rounds, CPUs 7/8, N=1/8/64/256, payload=64/1024,
FEC off/on, shared endpoints, 100 verified request/response messages per peer.
All 256 transfers and all 16 paired rows pass the independent qualification
checker. Full binary/source manifests and raw per-peer logs are in results.json.

Single-connection rows have median paired ratios 1.002-1.015; their intervals
cross parity. These rows do not prove gains. The severe previous N1/1024/FEC
regression is absent in this complete run: 32.555 versus 32.669 MiB/s,
paired ratio 1.008, CI [0.991, 1.017]. All slow/outlier samples are retained.

N64 gains 1.120-1.242 and N256 gains 1.131-1.211; all eight rows win 8/8 with
intervals above parity. N256/1024/FEC is 17.035 to 19.094 MiB/s, ratio 1.131,
CI [1.114, 1.195], CPU 2.939 to 2.589 seconds. N8/64 rows prove gains;
N8/1024 intervals cross parity. Batch counters in raw native logs show receive
stages actually reach 32 messages. These are dispatch/output-group counters,
not independent syscall traces.

The fixed timing build predates three test-only additions for prompt systematic
output and portable/batch-size transport. Those additions change no production
path; final Debug/ReleaseFast/platform re-verification is recorded separately.
The separate 4 MiB bulk comparison now verifies all 64 transfers, four gains
1.265-1.341 with intervals above parity. Full stock-Go also verifies 384
transfers and 29/32 throughput intervals above parity; N256 FEC and isolated
endpoint tail gaps remain. See the sibling prompt-bulk-pairs/prompt-scaling
evidence directories.
The full industry-leading goal remains active, including the unfavorable default
high-N partial-FEC rows and rate/security/resource/platform gates.
