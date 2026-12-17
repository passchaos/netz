# Rejected ACK-deadline cap experiment

Exploratory change: cap the deferred partial-group ACK age at
`max(max_group_age_ms, 10 ms)` instead of
`smoothed_rtt + 2*variance + max_group_age_ms`. This was intended to reduce
impaired-link parity delay while preserving low-RTT batching.

Exploratory fixed binaries (not qualified):
- production `89461ebc9634eb6576bd3954b3a028d6eec66a9c53e59c4b1dd0b74a94fff5f1`
- scaling `75743afa515d6e54c38c2faab8542bc9a1f1a1dcbcfc95a543551c1249e999a0`

Quick eight-pair echo checks against the shared-subscription baseline retained
significant burst3 p99 losses (`0.474` p64, `0.518` p1024), while clean RTT20
wire and CPU gave back part of the deferred-checkpoint gains; the quick
scaling check crossed parity. The experiment was reverted without changing the
qualified `a22513c2e` checkpoint. Raw quick results are preserved here.
