# Confirmed reliable and control record sending

The runtime baseline is `3d2cdde3b46d0c4c10d8278b23897eb7c48313ba` on
`kcp-notification-policy`. The previous direct path only covered OOB. With OOB
negotiated, ordinary ARQ, FEC ARQ and graceful-close window/control records
still attempted optional confirmation allocation when TX was already confirmed
and the record fit its packet/byte budgets.

Three real UDP regressions reproduce that problem in the unchanged runtime:
receive an authenticated remote update while the confirmation allocator fails,
then keep that allocator failing and write reliable data or perform graceful
close. A dropped encrypted probe ensures the close test is testing control
output rather than a fresh ping's required reply. All three fail OutOfMemory;
the original Debug run passes 215/218. The initial test compile failure is also
preserved separately from these runtime failures.

The candidate has one direct record-send path. Negotiated OOB enters optional
confirmation handling only for a pending/due TX update or a pong retaining a
nonzero receive epoch. Context.seal still checks all nonce and packet/byte
limits. The previous prepare/reserve/seal/cache/arm/output/retry sequence is
extracted into key_updates/output.zig, leaving Peer.send as the dispatcher and
direct output. Fresh-pong retention, identical ciphertext retries, bounded
reply traffic, original deadlines and exact instance boundaries remain.

Current benchmarks can enable negotiated datagrams while still using reliable
ARQ with `NETZ_KCP_DATAGRAM_CAPABILITY=1`. Native and scaling peers check the
authenticated connection's actual maxDatagramSize before data; each successful
role emits one actual capability record. Native additionally reports whether
it uses the OOB API. Both runtimes use the same updated driver files and pinned
dependencies. `capability_check.py` independently reads every actual raw flag
after the ordinary byte/resource checker passes, preventing a missing, repeated
or wrong-capability run from being accepted as this qualification.

The complete industry-leading KCP goal remains active. This change must retain
all fixed source/binary/dependency identities, every negative or partial trial,
quality/lifecycle/security checks and the commit/pull/reverify/push sequence.
Default notification costs, full service/reference comparisons, FEC efficiency,
automatic scheduling, adaptation/pacing and remaining resource gates continue
to require the original full acceptance evidence.

## Retained candidates and final checkpoint

The first candidate passes 218 Debug and 222 ReleaseFast/official C tests and
all 320 primary transfers, but has measured costs: default immediate bulk
0.99198 (0.96231–0.99841), isolated N64/no-FEC p99 0.91827 (0.74826–0.97142)
and CPU 0.98575 (0.98112–0.99384), plus two RSS rows. Its complete fixed sources,
code patch, raw logs, resources and manifests remain in the original directories
and v1-summary.json. It was not selected as a performance candidate.

The second candidate retains the explicit original non-OOB branch and keeps
key_updates/output.send noinline. Peer.send is now 344 compiled bytes versus
1200 in the first candidate; optional output is a separate 1040-byte function.
Context.seal remains 3212 bytes. Actual Owner/Peer/Encoder remain 848/4960/176
with all 73 original offsets. This is measured code layout, not an assumed
cause of a particular benchmark result.

Final verification passes 218 Debug and 218 ReleaseFast KCP plus four current
official C interop tests, 222 total, and the public encrypted FEC echo. All 320
final primary transfers pass independently: 64 default bulk, 64 reliable bulk
with datagrams negotiated, 128 shared/isolated N64/N256 capability scaling,
and 64 OOB echoes. Every actual capability record is checked from raw logs;
missing, repeated and wrong flags are rejected by preserved forgery checks.
The 320 initial transfers are also retained, making 640 primary transfers here.

| Second candidate profile | Candidate/baseline throughput | Paired 95% interval |
|---|---:|---|
| bulk-default: native_cc | 1.00620 | 0.97202–1.01701 |
| bulk-default: native_fec_cc | 1.00166 | 0.99930–1.01079 |
| bulk-default: native_fec_immediate | 1.00735 | 0.99923–1.01540 |
| bulk-default: native_immediate | 1.00489 | 0.98644–1.01019 |
| bulk-capability: native_cc | 1.00654 | 0.99280–1.01841 |
| bulk-capability: native_fec_cc | 1.00177 | 0.98694–1.01165 |
| bulk-capability: native_fec_immediate | 1.00059 | 0.97578–1.00321 |
| bulk-capability: native_immediate | 1.00915 | 1.00124–1.02987 |
| N64 no-FEC native_isolated | 1.00182 | 0.99225–1.03731 |
| N64 no-FEC native_shared | 1.00251 | 0.93149–1.01672 |
| N64 FEC native_isolated | 1.00925 | 0.99965–1.01174 |
| N64 FEC native_shared | 1.01189 | 0.99964–1.02185 |
| N256 no-FEC native_isolated | 0.99552 | 0.99055–1.01138 |
| N256 no-FEC native_shared | 0.99648 | 0.97462–1.01372 |
| N256 FEC native_isolated | 0.99243 | 0.93815–1.00302 |
| N256 FEC native_shared | 0.99094 | 0.98466–1.01027 |

All default and scaling throughput intervals cross parity. Capability bulk
immediate has a scoped gain, 1.00915 (1.00124–1.02987); its other three
intervals cross parity. The first default and isolated p99/CPU losses are not
confirmed by the second dataset; this is not a strict no-regression bound.

| OOB echo | Baseline/candidate p50 | Paired 95% interval |
|---|---:|---|
| 64 no-FEC | 1.00735 | 1.00044–1.01100 |
| 64 FEC | 0.99453 | 0.99083–1.00417 |
| 1024 no-FEC | 0.99709 | 0.98877–1.00349 |
| 1024 FEC | 0.99732 | 0.97813–0.99996 |

OOB 64/no-FEC p50 has a gain, 1.00735 (1.00044–1.01100). OOB 1024/FEC
p50 still has a small measured cost, 0.99732 (0.97813–0.99996). All OOB p99,
CPU and RSS intervals cross parity and wire bytes match. Keep the p50 cost.

Scaling retains small measured costs: shared N64/FEC RSS ratio 0.99765
(0.99607–0.99974), isolated N256/FEC RSS 0.99511 (0.99045–0.99923), and
isolated N256/no-FEC wire ratio 0.99943 (0.99880–0.99999). There are also
small gains in isolated N64/no-FEC RSS and shared N64/FEC wire efficiency.
All scaling p50/p99 and CPU intervals cross parity. Full resource medians,
ratios and intervals remain in v2-scaling-capability-resources.json.

Every raw attempt and intermediate failure stays retained. Both runtime versions
use matching updated drivers and exact dependency revisions. Host load and
process-lifetime setup/drain resources constrain interpretation; no isolated
steady-state CPU or universal capacity claim is made. The complete original
KCP leadership objective remains active, including default notification, full
reference/service/resource comparisons, FEC efficiency and adaptation/pacing.
