# Congestion startup

`CongestionStartup` chooses the first congestion window and the initial
slow-start threshold in segments. The standard values remain one and two.
The core API applies the policy before the first `update`:

```zig
var session = try netz.kcp.Session.init(allocator, id, .{}, output);
defer session.deinit();
try session.setCongestionStartup(.{
    .initial_window = 10,
    .slow_start_threshold = 64,
});
```

Runtime endpoints inherit `Options.congestion_startup` on every connected and
accepted peer, before protocol timers start. An explicit policy is local and
does not alter handshake parameters or the KCP wire format.

```zig
var endpoint = try netz.kcp.runtime.Endpoint.bind(allocator, io, address, .{
    .psk = psk,
    .congestion_startup = .{ .initial_window = 10, .slow_start_threshold = 64 },
});
defer endpoint.deinit();
```

The first window must be 1..send_window and the threshold must be at least two.
Invalid input returns `InvalidCongestionStartup`. Core changes after the first
update return `CongestionStartupBusy`; failed changes preserve queues, buffers
and congestion credit. Applying a valid policy allocates no storage. Local send
and remote receive windows continue to bound transmitted data. Fast loss and
timeout recovery retain the existing reductions, rather than resetting to the
configured startup window. With congestion control disabled, output still uses
flow-control windows.

The benchmark peers read `NETZ_KCP_INITIAL_CWND` and
`NETZ_KCP_INITIAL_SSTHRESH`. Both fields are verified on actual newly connected
peers and reported before the untimed READY exchange. The six-link QUIC runner
accepts `--native-startup 10 64`; records retain policy, exact binaries, all
byte receipts and unsuccessful trials. These settings require measured
qualification before default selection.

The complete KCP functionality/performance objective remains indexed in
[ACCEPTANCE.md](ACCEPTANCE.md).
