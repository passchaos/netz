# Exploratory attempts before qualification

These files preserve available exploratory artifacts from this session. `/tmp`
helpers reuse some log names, so the saved quick-trial logs cover only their last
recorded run and are not a complete paired qualification. Final acceptance uses
the separately preserved eight/sixteen-pair matrices outside this directory.

The two-arm socket Select experiment passed 316 Debug and 320 ReleaseFast/C tests,
but N256/1024 shared FEC longer four-pair trials had throughput medians 48.75 vs
48.61 MiB/s, CPU 4.85 vs 4.86 s and p99 9.26 vs 8.47 ms. Its scaling SHA256 was
1415997827669db1629905d77b61e9ffdf0b01a4bc1c0b0ae3752d18e3497a79.
It was reverted. Perf annotation shows that the hot
`Io.concurrent.TypeErased.start` symbol includes the benchmark server's inlined
payload fill/checksum loop; it does not establish Select task-start overhead.
The 19.23% symbol samples in the retained candidate profile are diagnostic only.

Earlier shared direct-wait and pure-ACK FEC experiments were reverted: shared
N8/p64/FEC0 throughput fell about 14% and N64 about 6.7%, while pure-ACK protection
increased RTT20 echo wire from about 8.3 to 10.9 and burst3 from 9.8 to 11.7 bytes
per application byte. Those observations are historical exploratory results,
not full qualification. Their raw files are unavailable in this snapshot.

Removing Peer.pending was rejected after tests found that partial stream reads
and several deterministic readiness fixtures use it. That allocation and all
runtime changes from the attempt were restored. The first memory test run had
306/316 passes, 3 failures and 7 crashes (two read failures, seven pending-buffer
fixture bounds crashes and one old encoder-storage-size assertion). After
restoring Peer.pending and updating the legitimate storage expectation,
316/316 passed; the final two storage/coding regressions bring this to 318.

The first qualification driver invocation used the evidence directory as cwd
and exited 2 for each relative script path before transferring data. Its
launcher artifacts were removed earlier in the session. Subsequent runs use the
repository root; this note preserves the failure and its cause.

Malloc-preload measurements are single-thread diagnostics and include tracker
perturbation; live peak fell from about 11.39 MB to 10.11 MB per peer for
N256/1024/FEC. No lifetime peak or absolute capacity claim is based on them.
The fixed-binary process-specific RSS matrices govern the adopted result.
