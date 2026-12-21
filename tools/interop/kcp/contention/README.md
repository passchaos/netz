# Shared bottleneck comparison

The fixture compares authenticated native KCP with a fixed QUIC peer over
real localhost UDP. Both directions of both flows use one FIFO 10 Mbit/s
serializer with 10 ms propagation per direction and a shared 80 KiB
queue. The queue limit counts bytes waiting for actual UDP forwarding.
Each peer transfers and verifies 2 MiB in 32 KiB writes. The four peers
and relay are pinned to five worker CPUs, with a separate controller CPU.

Run from the repository root with fixed production peer paths.

```sh
suite=tools/interop/kcp/contention
taskset -c 2,4,5,6,7,8 python3 "$suite/run.py" "$native" "$quic" \
  --pairs 8 --output zig-out/contention
python3 "$suite/check.py" zig-out/contention/results.json
```

Each pair runs plain and FEC KCP with default-disabled pacing and with
derived pacing enabled. It also runs two QUIC peers against each other.
Even pairs reverse the previous execution order. Use `--candidate` to
pair an additional native image with its baseline. Use `--solo` for
one-flow controls, or `--head-start-ms 500` to start the competing QUIC
process first. `--native-lead-ms 65` starts native KCP earlier on mixed
rows to compensate for measured differences in connection setup and the
peer fixture's ready exchange. The two-QUIC control keeps its usual launch
order. Use `--profiles` to repeat a subset of the transport policies.
The audit reports first large-datagram offsets at relay ingress and
at the start of serialization, plus the actual serialization overlap.

`relay.json` contains monotonic nanosecond ingress, serialization end
and actual forwarding time per datagram. The audit independently replays
queue admission and verifies forwarded deadlines, source image hashes,
peer completion, checksums and requested policies. The overlap is the
intersection of both flows' ranges of forward datagrams at least 1,000
bytes long. Forward share counts serialized bytes in that interval and
its second half, including transport headers and parity. Full-transfer
goodput uses receiver-verified bytes divided by the client's elapsed time.
Compact ACK gap statistics use native reverse records identified by their
wire header and extent.

Use `--duplex` to give each direction its own 10 Mbit/s FIFO serializer.
Both directions still use the 10 ms propagation delay and share the
80 KiB admission limit. Forward overlap and utilization then refer to
the forward serializer. The audit validates that both directions can
serialize concurrently and replays queued bytes in actual forwarding order.
Use `--pacing-rate BYTES_PER_SECOND` to limit the wire rate of the paced
native rows. By default these rows use the derived rate.

## Changing bandwidth and matching KCP peers

Use `--competitor matched` to give the second flow the first flow's
protocol and pacing policy. With `--candidate`, only the first flow
changes binary, so the competing peer remains a fixed reference. Matching
flows with no deliberate lead exchange CPU assignments and client launch
order on even pairs.
Use `--bytes` to extend each transfer.

With `--step`, the first large forward datagram from each flow sets the
schedule's origin. The relay starts at 10 Mbit/s, drops to 5 Mbit/s after
400 ms, rises to 15 Mbit/s after 900 ms, and returns to 10 Mbit/s after
1,400 ms. A packet already in serialization continues at the new rate
for its remaining bytes. The queue limit and propagation delay apply
throughout.

The audit replays each step boundary from ingress receipts and checks
serialization by integrating service across the scheduled rates. For
each phase within the measured overlap, it reports utilization, forward
byte shares, queue wait p95 and drops. Recovery time tracks the start of
the first two complete consecutive 50 ms intervals at or above 90%
utilization. A phase without such evidence reports no recovery time.
Paired results also verify the second flow's completion throughput and
the shared-link time from the first large forward serialization to the
last, including after either flow finishes.

```sh
taskset -c 2,4,5,6,7,8 python3 "$suite/run.py" "$native" "$quic" \
  --competitor matched --step --profiles plain-paced fec-paced \
  --output zig-out/contention-step
python3 "$suite/check.py" zig-out/contention-step/results.json
python3 "$suite/link_test.py"
```
