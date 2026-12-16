# Verified current FEC CPU profile

Fixed complete lazy-padding binary, N256 shared endpoints, 300 verified
request/response messages of 1024 bytes, FEC 10+3 with the original 5 ms deadline,
CPUs 7/8. Both directions verify 78643200 bytes and their exact checksums.
This is an instrumented diagnostic profile, not timing qualification.

Client/server have 701/697 cycles:u samples and zero lost samples. Complete
commands, fixed binary/source manifest, peer logs and instrumented resources
remain in results.json. Lossless .perf.data.gz files match the recorded raw
SHA256 hashes; original local .data files are archived under zig-out/kcp-fec-padding-profile/.
Decompress the committed lossless archives to inspect the original capture.

Merged symbol summaries show compiler_rt.memset at 1.44% client / 0.87% server.
Clock reads are 23.07% / 21.01%. Client clock ancestry includes lockBefore
(read/poll) and validateDeadline (poll). AES counter processing is also prominent.
The earlier indexed-timer profile had ~13% memset, but uses a different binary;
its percentages are historical context, not a paired timing comparison.

Next investigate repeated readiness/clock admission work while preserving fresh
absolute deadlines, cancellation, receive ownership, stale-instance protection
and full service/resource gates. This profile does not complete industry leadership.
