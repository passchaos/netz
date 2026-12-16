# Retained layout-only receive-pool candidate

All 256 fixed transfers / 16 rows pass byte/completion/resource qualification.
Raw logs, exact source/binary manifests and every unfavorable attempt remain
in results.json. This candidate is not promoted.

Restoring linear arrays alone leaves statistically significant regressions:
- N1/64/FEC=True: paired 0.978266, CI [0.969587, 0.986296].
- N256/1024/FEC=True: paired 0.993820, CI [0.990010, 0.997275].

A compile-time layout diagnostic records Peer size 4976 versus baseline 4960,
with session/keys offsets unchanged. Reader metadata is subsequently moved into
a header in the existing datagram-slot allocation, preserving Queue/Peer types
and avoiding a data-only peer allocation-size change. That new candidate requires
its own functional and fixed-binary qualification. Keep all original gates open.
