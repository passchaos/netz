# Initial receive-pool candidate: retained native matrix

All 256 fixed alternating transfers / 16 rows pass byte/completion/resource
qualification against pushed FEC baseline 5fff5f042. All raw logs and exact
source/binary manifests are retained. This is the first pool candidate; a later
layout candidate is separate and must be requalified.

| N | Payload | FEC | Paired ratio | 95% interval |
|---:|---:|---|---:|---|
| 1 | 64 | False | 1.000099 | 0.992625-1.008853 |
| 1 | 64 | True | 1.004547 | 0.985861-1.022617 |
| 1 | 1024 | False | 0.996212 | 0.991415-1.030224 |
| 1 | 1024 | True | 0.992914 | 0.970468-1.022461 |
| 8 | 64 | False | 1.003702 | 0.998684-1.014835 |
| 8 | 64 | True | 0.999414 | 0.990295-1.030257 |
| 8 | 1024 | False | 1.001196 | 0.994075-1.003532 |
| 8 | 1024 | True | 0.996669 | 0.987902-1.009913 |
| 64 | 64 | False | 1.003691 | 0.995774-1.010601 |
| 64 | 64 | True | 1.000559 | 0.992990-1.013326 |
| 64 | 1024 | False | 1.007438 | 1.000823-1.045839 |
| 64 | 1024 | True | 1.001192 | 0.995976-1.002096 |
| 256 | 64 | False | 0.997219 | 0.986569-1.007965 |
| 256 | 64 | True | 0.999265 | 0.995249-0.999861 |
| 256 | 1024 | False | 1.001516 | 0.995994-1.005471 |
| 256 | 1024 | True | 1.007268 | 0.937370-1.022081 |

N256/64/FEC has ratio 0.999265, CI [0.995249, 0.999861], a small but
statistically significant regression. It is not discarded or called parity.
Most other intervals cross parity; N64/1024/no-FEC shows a small gain.
The next candidate preserves the original linear arrays/offsets, separates the
extra message-only slot, and removes the mode branch from linear dispatch loops.
Industry leadership and this functional checkpoint remain incomplete.
