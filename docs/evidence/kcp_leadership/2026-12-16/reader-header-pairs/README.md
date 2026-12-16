# Reader-state storage header: complete native pairs

Fixed pushed FEC baseline 5fff5f042, eight alternating rounds, CPUs 7/8,
shared endpoints, N1/8/64/256, payload 64/1024, FEC off/on. All 256 transfers
and 16 rows pass independent completion/checksum/resource qualification.
Every raw log, source/binary hash, outlier and resource observation is retained.

| N | Payload | FEC | Paired ratio | 95% interval |
|---:|---:|---|---:|---|
| 1 | 64 | False | 0.998076 | 0.986936-1.004905 |
| 1 | 64 | True | 1.006459 | 0.994116-1.023136 |
| 1 | 1024 | False | 0.992544 | 0.970544-1.040022 |
| 1 | 1024 | True | 0.998664 | 0.985190-1.013030 |
| 8 | 64 | False | 0.999394 | 0.979981-1.028582 |
| 8 | 64 | True | 0.995254 | 0.890304-1.013387 |
| 8 | 1024 | False | 1.007581 | 0.991165-1.020121 |
| 8 | 1024 | True | 1.001228 | 0.986222-1.010673 |
| 64 | 64 | False | 1.012664 | 0.995260-1.014919 |
| 64 | 64 | True | 0.997353 | 0.988081-1.019957 |
| 64 | 1024 | False | 0.999040 | 0.979150-1.010434 |
| 64 | 1024 | True | 1.001048 | 0.994267-1.011431 |
| 256 | 64 | False | 1.000357 | 0.988384-1.008120 |
| 256 | 64 | True | 0.998544 | 0.990663-1.013470 |
| 256 | 1024 | False | 1.009257 | 1.001283-1.041935 |
| 256 | 1024 | True | 1.002753 | 0.966956-1.006507 |

No row demonstrates a statistically significant regression. Most intervals cross
parity and do not establish a strict no-regression bound. N256/1024/no-FEC shows
a small gain. The initial and layout-only regressions remain in separate sibling
directories; they are not relabeled. Full four-profile 4 MiB also completes all
64 transfers with crossing intervals. The stock-Go and all remaining original
industry-leading acceptance gates are still open.
