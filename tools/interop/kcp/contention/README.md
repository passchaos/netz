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
