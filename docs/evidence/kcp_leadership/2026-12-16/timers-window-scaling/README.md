# Final indexed timer stock kcp-go scaling qualification

384 byte-verified transfers, 32 paired rows, zero failures. Eight alternating rounds; all original counts/payloads/FEC and shared/isolated/native/Go shapes. CPUs 7/8, one executor. Final fixed candidate netz-kcp-timers-window-scaling contains only the recorded indexed timer/progress/window-flush patch at 1ec23f35b. Stock Go is the pinned f7d332cad5a5abc5ded9bc02f89f81803ffff866 with -buildvcs=false.

| N | Payload | FEC | Native shared MiB/s | Go MiB/s | Paired ratio | 95% interval | Native p99 ms | Go p99 ms | Native CPU s | Go CPU s | Native/Go peak RSS KiB |
|---:|---:|:---:|---:|---:|---:|---|---:|---:|---:|---:|---|
| 1 | 64 | off | 2.829 | 1.749 | 1.617 | 1.053-1.650 | 0.022 | 0.059 | 0.007 | 0.010 | 7034/11478 |
| 1 | 64 | on | 2.786 | 1.429 | 1.952 | 1.781-1.978 | 0.025 | 0.083 | 0.008 | 0.010 | 7088/11768 |
| 1 | 1024 | off | 33.843 | 21.255 | 1.598 | 1.565-1.648 | 0.030 | 0.065 | 0.009 | 0.011 | 7032/11488 |
| 1 | 1024 | on | 31.841 | 17.606 | 1.820 | 1.731-1.859 | 0.038 | 0.107 | 0.009 | 0.012 | 7106/11766 |
| 8 | 64 | off | 5.511 | 3.726 | 1.486 | 1.470-1.500 | 0.132 | 0.201 | 0.022 | 0.030 | 7304/13170 |
| 8 | 64 | on | 4.557 | 3.062 | 1.482 | 1.467-1.499 | 0.192 | 0.275 | 0.025 | 0.036 | 7900/14598 |
| 8 | 1024 | off | 61.754 | 47.813 | 1.293 | 1.278-1.312 | 0.189 | 0.230 | 0.029 | 0.037 | 7364/13230 |
| 8 | 1024 | on | 53.531 | 38.669 | 1.383 | 1.373-1.396 | 0.258 | 0.338 | 0.033 | 0.045 | 7920/14570 |
| 64 | 64 | off | 5.958 | 3.512 | 1.689 | 1.677-1.700 | 0.925 | 1.671 | 0.136 | 0.205 | 9264/23408 |
| 64 | 64 | on | 4.279 | 2.944 | 1.456 | 1.391-1.470 | 1.488 | 2.325 | 0.188 | 0.257 | 13782/32026 |
| 64 | 1024 | off | 66.756 | 45.595 | 1.461 | 1.448-1.467 | 1.115 | 2.041 | 0.192 | 0.259 | 9660/23686 |
| 64 | 1024 | on | 44.441 | 35.202 | 1.223 | 1.161-1.293 | 2.949 | 2.894 | 0.280 | 0.336 | 14164/32182 |
| 256 | 64 | off | 3.587 | 2.554 | 1.434 | 1.339-1.511 | 4.978 | 9.272 | 0.924 | 1.045 | 16246/55432 |
| 256 | 64 | on | 1.133 | 2.142 | 0.527 | 0.516-0.565 | 14.929 | 11.308 | 2.773 | 1.291 | 34112/86454 |
| 256 | 1024 | off | 43.786 | 33.456 | 1.309 | 1.245-1.350 | 6.631 | 12.347 | 1.194 | 1.300 | 17614/56760 |
| 256 | 1024 | on | 16.319 | 27.772 | 0.586 | 0.581-0.592 | 16.637 | 14.261 | 3.058 | 1.596 | 35430/87684 |

28/32 shared/isolated rows have intervals above parity. All shared N1/N8/N64 rows and N256 without FEC win. N256 FEC in both native shapes remains a failing gate: shared 1024-byte throughput is 16.319 vs 27.772 MiB/s, ratio 0.586; 64-byte ratio is 0.527. Shared 1024-byte CPU is 3.058 vs 1.596 s, while process-specific peak RSS is 35430 vs 87684 KiB.

Native partial FEC seals at 5 ms and retains all configured parity; Go uses its stock 500 ms/full-group policy. At high N, short groups amplify bytes and packets. The earlier identical-policy native pairs isolate implementation gains; do not weaken the protection policy or hide default-profile failures. Root goal remains open.

Timings require every server receipt and byte identity. CPU and sum of per-process peak VmHWM include startup/close/drain. Every raw log and unfavorable attempt is preserved. Wire/security/ACK/FEC differences are documented by the production comparator. Shared-host load limits absolute capacity claims.

Validation: python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-16/timers-window-scaling/results.json --qualification

Measured frozen binaries precede the final duplicate-ID creation guard; that independent safety guard receives separate verification. Fixed measured hashes remain unchanged.
