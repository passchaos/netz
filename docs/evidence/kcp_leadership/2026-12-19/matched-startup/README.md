# Matched-startup reference comparison

The stock-Go and QUIC comparisons now support an explicit native congestion
startup policy of 1/2, matching stock kcp-go's standard initial window and
slow-start threshold. The scaling harness validates the requested startup and
each peer's actual per-connection receipt with its connection count; production
and QUIC checkers validate the same raw receipts. Ambient startup environment
variables are stripped before every trial. This records a matched-startup
configuration comparison without changing the default 1/2 policy.

## Tooling verification

`python-tests.log` records 4/4 congestion startup receipt tests and 7/7
scaling policy/checker tests, including forged startup metadata, raw receipt
mismatch, verified connection count, and stock-Go receipt rejection. The
scaling smoke run verified native startup 1/2 on both peer roles with
`verified_connections` matching the connection count while stock Go reported no
startup receipt. All three full matrices pass independent checkers and raw
receipt audits: production 416 transfers/832 raw receipts, scaling 384/768 and
QUIC 312/624 (1112 transfers, 2224 receipts total). The fixed images are the
qualified production `5af2fb0f...`, scaling `006e4563...` and QUIC
`4f8f80be...` images from the pacing overhead checkpoint.

## Results

### Production stock-Go matched startup (1/2 vs 1/2)

`production/` completes 416 transfers with zero failures at load 19-26.
Throughput is 7 wins/1 loss/4 crossing, CPU and RSS 26/26 wins, p50 11/0/3,
p99 3/0/11 and wire 10 wins/12 losses/4 crossing. Bulk ratios (native/Go):
loopback 2.084 [1.745,2.354] plain and 1.964 [1.743,2.041] FEC; RTT20 1.010
[0.992,1.026] crossing plain and 0.977 [0.960,0.985] FEC loss; burst3 1.040
crossing plain and 1.314 FEC win; loss1 0.969 crossing plain and 1.317 FEC
win; rate10 1.175/1.190 wins; reorder5 1.168/1.955 wins.

### Scaling stock-Go matched startup (1/2 vs 1/2)

`scaling/` completes 384 transfers at load 19-31 with throughput 30 wins/0
losses/2 crossing, p50 32/32 wins, p99 22/0/10, CPU/RSS 32/32 wins and wire
16 wins/16 losses. N256 shared plain/FEC throughput is 1.947 [1.628,2.163]/
1.845 [1.517,1.888], p50 1.988/1.964, p99 2.092/1.662, CPU 1.671/1.612 and
RSS 2.709/2.576 versus stock Go.

### QUIC matched startup (1/2)

`quic/` completes 312 transfers at load 19-26 with native startup 1/2 and
default pacing disabled. Loopback bulk wins 2.452 plain and 1.822 FEC, and
reorder5 wins 1.099/2.116; RTT20 0.343/0.330, burst3 0.365/0.501, loss1
0.335/0.529 crossing and rate10 0.678/0.574 lose. Throughput counts are 2
wins/4 losses for plain and 2/3/1 for FEC; CPU 8/4/1 and 8/5/0, while QUIC
retains all 26 RSS and 25/26 wire rows. This confirms the earlier tuned
startup and pacing gains are not matched-startup defaults.

## Retained costs and next steps

Matched startup retains the production RTT20 FEC loss (0.977) and 12 stock-Go
wire losses; scaling retains the 16/16 wire split; QUIC matched startup still
loses RTT20/burst3/loss1/rate10 and all RSS/wire rows. The standard 1/2
startup remains the default and no tuned default is promoted. The complete
strongest-KCP goal remains active: next close the matched-startup QUIC
impaired-link and wire gaps, enabled-pacing CPU/tail costs, bottleneck
adaptation, FEC-off wire and the remaining security/lifecycle/parser/resource/
current-platform gates in [ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

The functional commit was pulled, reverified after pull with all Python
tooling tests, independent production/scaling/QUIC checkers, raw receipt
audits and Debug KCP tests, and pushed; `postpull-receipts.json` and
`publication.json` record the complete receipt.
