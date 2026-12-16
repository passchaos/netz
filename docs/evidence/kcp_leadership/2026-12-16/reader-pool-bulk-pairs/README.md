# Initial receive-pool candidate: retained 4 MiB pairs

All 64 fixed alternating transfers / four rows pass independent completed-byte
qualification. All raw logs, slow attempts and exact source/binary manifests
remain in results.json. This intermediate candidate is not promoted.

| Profile | Paired ratio | 95% interval |
|---|---:|---|
| native_cc | 0.990577 | 0.958174-0.995388 |
| native_fec_cc | 0.999854 | 0.996668-1.002835 |
| native_fec_immediate | 1.012607 | 0.999061-1.021080 |
| native_immediate | 0.999009 | 0.992547-1.011201 |

No-FEC/congestion has ratio 0.990577, CI [0.958174, 0.995388], a significant
regression. Other intervals cross parity. The later layout candidate needs its
own qualification; these unfavorable original results remain preserved.
