const std = @import("std");
const builtin = @import("builtin");
const netz = @import("netz");
const CountingAllocator = @import("support").counting_allocator
    .CountingAllocator;

// Match ~/Work/quicz/examples/quic_bench_hs.zig by default: each sample uses
// a fresh real TLS 1.3 handshake, a 64 MiB aggregate upload, and CUBIC.
const default_iterations: usize = 5;
const default_transfer_bytes: usize = 64 * 1024 * 1024;
const default_streams: usize = 1;
const default_echo_iterations: usize = 5000;
const echo_payload_bytes: usize = 1024;
const default_stream_churn_iterations: usize = 100_000;
const default_lifecycle_churn_iterations: usize = 4096;
const default_lifecycle_batch: usize = 8;
const default_reset_every: usize = 2;
const stream_churn_credit: u64 = 1_048_576;
const default_connections: usize = 4;
const max_connections: usize = 64;
const default_loss_transfer_bytes: usize = 4 * 1024 * 1024;
const max_streams: usize = 64;
const max_datagram_size: usize = 8900;
const stream_payload_size: usize = max_datagram_size - 128;
// Keep the benchmark close to quicz's ordinary UDP path. GSO/GRO have their
// own netz benchmark; disabling them here avoids turning raw STREAM comparison
// into a test of experimental coalesced receive behavior.
const max_packet_batch_size: usize = netz.quic.one_rtt.max_batch_packets;
const flow_control_floor: u64 = 256 * 1024 * 1024;
const transfer_timeout_ns: u64 = 30 * std.time.ns_per_s;
const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const benchmark_server_key_bytes = [32]u8{
    0x9b, 0xce, 0xc3, 0x15, 0x18, 0x9b, 0x65, 0xee,
    0x7a, 0xe0, 0xd7, 0x1d, 0xec, 0x0d, 0x1c, 0xa6,
    0xb3, 0xf4, 0x67, 0x72, 0x4e, 0x0c, 0x8e, 0x14,
    0xd4, 0x6a, 0xa2, 0xd2, 0x69, 0xd1, 0xa9, 0xae,
};
const benchmark_server_public = [65]u8{
    0x04, 0x6a, 0x96, 0x1e, 0x4a, 0x09, 0x85, 0x77,
    0xd5, 0x2e, 0xa2, 0x86, 0x11, 0x86, 0xda, 0xe0,
    0x6b, 0xd3, 0x69, 0x39, 0x6d, 0x44, 0x4a, 0xc0,
    0x95, 0x12, 0xf7, 0xfb, 0xfc, 0x8a, 0xb6, 0x62,
    0xb8, 0xb2, 0xd1, 0x3e, 0x9f, 0x36, 0xed, 0x52,
    0xb2, 0x41, 0xd8, 0xdd, 0x24, 0x16, 0x6f, 0xd8,
    0x1d, 0x0b, 0xae, 0xcb, 0x12, 0x88, 0x86, 0xc7,
    0xda, 0x00, 0xd1, 0x63, 0x6d, 0x47, 0xe8, 0xa7,
    0xdf,
};

fn makeBenchmarkServerKey() !EcdsaP256Sha256.KeyPair {
    // P-256 public-key derivation is expensive but the benchmark identity is
    // immutable. Materialize the KeyPair once per process so each iteration
    // measures a fresh TLS signature, not redundant long-term key loading.
    const secret = try EcdsaP256Sha256.SecretKey.fromBytes(
        benchmark_server_key_bytes,
    );
    return EcdsaP256Sha256.KeyPair.fromSecretKey(secret);
}

const Mode = enum { upload, handshake, echo, stream_churn, lifecycle_churn, aggregate, loss, reorder, corrupt };

pub fn main(init: std.process.Init) !void {
    var config = try parseArgs(init, std.heap.smp_allocator);
    const server_key = try makeBenchmarkServerKey();
    var prepared_certificates: [3]netz.quic.tls.certificate_compression.Prepared =
        undefined;
    var prepared_count: usize = 0;
    defer for (prepared_certificates[0..prepared_count]) |*prepared| {
        prepared.deinit();
    };
    var prepared_views: [3]netz.quic.tls.certificate_compression.PreparedView =
        undefined;
    if (config.prepare_certificate_compression) {
        // Prepare every RFC 8879 representation once per process so the
        // handshake benchmark measures the connection path rather than
        // re-running a compressor for every fresh connection. Covering all
        // default server algorithms keeps the client's offered order from
        // falling back to on-demand preparation.
        var certificate_message: std.ArrayList(u8) = .empty;
        defer certificate_message.deinit(std.heap.smp_allocator);
        try netz.quic.tls.auth.writeCertificate(
            &certificate_message,
            std.heap.smp_allocator,
            &.{&benchmark_server_public},
        );
        const Prepared = netz.quic.tls.certificate_compression.Prepared;
        prepared_certificates[prepared_count] = try Prepared.initZlib(
            std.heap.smp_allocator,
            certificate_message.items,
            .amortized,
        );
        prepared_count += 1;
        prepared_certificates[prepared_count] = try Prepared.initBrotli(
            std.heap.smp_allocator,
            certificate_message.items,
            .amortized,
        );
        prepared_count += 1;
        prepared_certificates[prepared_count] = try Prepared.initZstd(
            std.heap.smp_allocator,
            certificate_message.items,
            .amortized,
        );
        prepared_count += 1;
        for (prepared_certificates[0..prepared_count], 0..) |*prepared, index| {
            prepared_views[index] = prepared.view();
        }
        config.prepared_certificate_compression =
            prepared_views[0..prepared_count];
    }
    var backend = try netz.runtime.Backend.init(std.heap.smp_allocator);
    defer backend.deinit();
    const io = backend.io();
    std.debug.print(
        "QUIC handshake/stream benchmark runtime: io_backend=zio-std-io\n",
        .{},
    );
    if (config.mode == .aggregate) {
        try runAggregateBenchmark(
            std.heap.smp_allocator,
            io,
            config,
            server_key,
        );
        return;
    }
    if (config.mode == .loss or config.mode == .reorder or
        config.mode == .corrupt)
    {
        try runLossBenchmark(
            std.heap.smp_allocator,
            io,
            config,
            server_key,
        );
        return;
    }
    var counting = CountingAllocator.init(std.heap.smp_allocator);
    counting.capture_threshold = config.capture_large;
    const allocator = if (config.stats)
        counting.allocator()
    else
        std.heap.smp_allocator;

    if (config.mode == .handshake) {
        try runHandshakeBenchmark(allocator, io, config, server_key);
        if (config.stats) counting.snapshot().print();
        return;
    }
    if (config.mode == .echo) {
        try runEchoBenchmark(allocator, io, config, server_key);
        if (config.stats) counting.snapshot().print();
        return;
    }
    if (config.mode == .stream_churn) {
        try runStreamChurnBenchmark(allocator, io, config, server_key);
        if (config.stats) counting.snapshot().print();
        return;
    }
    if (config.mode == .lifecycle_churn) {
        try runLifecycleChurnBenchmark(allocator, io, config, server_key);
        if (config.stats) counting.snapshot().print();
        return;
    }
    const samples = try allocator.alloc(f64, config.iterations);
    defer allocator.free(samples);

    var aggregate_stats: AggregateStats = .{};
    for (samples, 0..) |*sample, iteration| {
        const result = try runIteration(
            allocator,
            io,
            config,
            iteration,
            server_key,
        );
        sample.* = mibPerSecond(config.transfer_bytes, result.elapsed_ns);
        aggregate_stats.add(result.client_stats, result.payload_bytes_received);
        if (config.verbose) {
            std.debug.print(
                "  [iter {d}] {d:.2} MiB/s, packets={d}, lost={d}, gso={}\n",
                .{
                    iteration,
                    sample.*,
                    result.client_stats.packets_sent,
                    result.client_stats.packets_lost,
                    result.gso_enabled,
                },
            );
        }
    }

    const summary = summarize(samples);
    std.debug.print(
        \\QUIC real-handshake STREAM upload benchmark
        \\  streams: {d}
        \\  iterations: {d}
        \\  transfer bytes/iteration: {d}
        \\  stream payload bytes/packet: {d}
        \\  mean MiB/s: {d:.2}
        \\  stddev MiB/s: {d:.2}
        \\  stddev percent: {d:.2}
        \\  packets sent: {d}
        \\  packets lost: {d}
        \\  payload bytes received: {d}
        \\
    , .{
        config.streams,
        config.iterations,
        config.transfer_bytes,
        stream_payload_size,
        summary.mean,
        summary.stddev,
        if (summary.mean == 0) 0 else summary.stddev * 100.0 / summary.mean,
        aggregate_stats.packets_sent,
        aggregate_stats.packets_lost,
        aggregate_stats.payload_bytes_received,
    });
    if (config.stats) counting.snapshot().print();
}

const Config = struct {
    mode: Mode = .upload,
    iterations: usize = default_iterations,
    transfer_bytes: usize = default_transfer_bytes,
    streams: usize = default_streams,
    batch_packets: usize = 1,
    verbose: bool = false,
    enable_hystart: bool = true,
    enable_pacing: bool = true,
    stats: bool = false,
    connections: usize = default_connections,
    loss_pct: u8 = 0,
    rtt_us: u64 = 0,
    reorder_every: usize = 0,
    corrupt_every: usize = 0,
    reset_every: usize = default_reset_every,
    verify_server: bool = true,
    /// When non-zero, record the caller return address of every allocation at
    /// least this large so `--stats` can attribute large per-connection
    /// allocations to call sites.
    capture_large: usize = std.math.maxInt(usize),
    prepare_certificate_compression: bool = true,
    prepared_certificate_compression: []const netz.quic.tls.certificate_compression.PreparedView = &.{},
};

const IterationResult = struct {
    elapsed_ns: u64,
    client_stats: netz.quic.one_rtt.ConnectionStats,
    gso_enabled: bool,
    payload_bytes_received: usize,
    loss_considered: usize = 0,
    loss_dropped: usize = 0,
    reorder_considered: usize = 0,
    reorder_held: usize = 0,
    corrupt_considered: usize = 0,
    corrupted: usize = 0,
    reverse_loss_considered: usize = 0,
    reverse_loss_dropped: usize = 0,
    reverse_reorder_considered: usize = 0,
    reverse_reorder_held: usize = 0,
    server_packets_lost: u64 = 0,
    lifecycle_fin_count: usize = 0,
    lifecycle_reset_count: usize = 0,
    lifecycle_last_stream_id: u64 = 0,
    lifecycle_checksum: u64 = 0,
};

const Summary = struct {
    mean: f64,
    stddev: f64,
};

const AggregateStats = struct {
    packets_sent: u64 = 0,
    packets_lost: u64 = 0,
    payload_bytes_received: usize = 0,

    fn add(
        self: *AggregateStats,
        stats: netz.quic.one_rtt.ConnectionStats,
        payload_bytes_received: usize,
    ) void {
        self.packets_sent +|= stats.packets_sent;
        self.packets_lost +|= stats.packets_lost;
        self.payload_bytes_received +|= payload_bytes_received;
    }
};

const LossState = struct {
    enabled: std.atomic.Value(bool) = .init(false),
    state: std.atomic.Value(u64) = .init(0x1234_5678),
    dropped: std.atomic.Value(usize) = .init(0),
    considered: std.atomic.Value(usize) = .init(0),
    drop_pct: u8,
    half_rtt_us: u64,
    io: std.Io,

    fn shouldDrop(context: *anyopaque, _: []const u8) bool {
        const self: *LossState = @ptrCast(@alignCast(context));
        if (!self.enabled.load(.acquire)) return false;
        if (self.half_rtt_us != 0) {
            // Match quicz's loss workload: delay client-to-server delivery by
            // half of the configured RTT with a monotonic busy wait. Sleeping
            // at 50 us would mostly measure scheduler granularity instead.
            const delay_ns = std.math.mul(
                u64,
                self.half_rtt_us,
                std.time.ns_per_us,
            ) catch std.math.maxInt(u64);
            const deadline = nowNs(self.io) +| delay_ns;
            while (nowNs(self.io) < deadline) std.atomic.spinLoopHint();
        }
        _ = self.considered.fetchAdd(1, .monotonic);
        var current = self.state.load(.monotonic);
        while (true) {
            var next = current;
            next ^= next << 13;
            next ^= next >> 7;
            next ^= next << 17;
            if (self.state.cmpxchgWeak(
                current,
                next,
                .monotonic,
                .monotonic,
            )) |observed| {
                current = observed;
                continue;
            }
            if (next % 100 >= self.drop_pct) return false;
            _ = self.dropped.fetchAdd(1, .monotonic);
            return true;
        }
    }
};

const ReorderState = struct {
    enabled: std.atomic.Value(bool) = .init(false),
    considered: std.atomic.Value(usize) = .init(0),
    held: std.atomic.Value(usize) = .init(0),
    every: usize,

    fn shouldHold(context: *anyopaque, _: []const u8) bool {
        const self: *ReorderState = @ptrCast(@alignCast(context));
        if (!self.enabled.load(.acquire)) return false;
        const index = self.considered.fetchAdd(1, .monotonic) + 1;
        if (index % self.every != 0) return false;
        _ = self.held.fetchAdd(1, .monotonic);
        return true;
    }
};

const CorruptState = struct {
    enabled: std.atomic.Value(bool) = .init(false),
    considered: std.atomic.Value(usize) = .init(0),
    corrupted: std.atomic.Value(usize) = .init(0),
    every: usize,

    fn corrupt(context: *anyopaque, bytes: []u8) bool {
        const self: *CorruptState = @ptrCast(@alignCast(context));
        if (!self.enabled.load(.acquire)) return false;
        const index = self.considered.fetchAdd(1, .monotonic) + 1;
        if (index % self.every != 0) return false;
        // Flip authenticated ciphertext rather than invariant routing bits so
        // the peer reaches AEAD verification and drops the packet normally.
        bytes[bytes.len - 1] ^= 0x01;
        _ = self.corrupted.fetchAdd(1, .monotonic);
        return true;
    }
};

fn runIteration(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    iteration: usize,
    server_key: EcdsaP256Sha256.KeyPair,
) !IterationResult {
    const transport_parameters = transferTransportParameters(config);
    var loss_state = LossState{
        .drop_pct = config.loss_pct,
        .half_rtt_us = config.rtt_us / 2,
        .io = io,
    };
    var reverse_loss_state = LossState{
        .state = .init(0x9abc_def0),
        .drop_pct = config.loss_pct,
        .half_rtt_us = config.rtt_us / 2,
        .io = io,
    };
    var reorder_state = ReorderState{ .every = config.reorder_every };
    var reverse_reorder_state = ReorderState{ .every = config.reorder_every };
    var corrupt_state = CorruptState{ .every = config.corrupt_every };
    const endpoint_limits: netz.quic.runtime.Limits = .{
        .max_datagram_size = max_datagram_size,
        .max_frames_per_datagram = 32,
        .socket_receive_buffer_bytes = 16 * 1024 * 1024,
        .enable_gso_send = false,
        .enable_gro_receive = false,
    };
    const lifecycle_loss = config.mode == .lifecycle_churn and
        config.loss_pct != 0;
    const lifecycle_reorder = config.mode == .lifecycle_churn and
        config.reorder_every != 0;
    var server_endpoint_limits = endpoint_limits;
    var client_endpoint_limits = endpoint_limits;
    if (config.mode == .loss or lifecycle_loss) {
        client_endpoint_limits.send_interceptor = .{
            .context = &loss_state,
            .should_drop = LossState.shouldDrop,
        };
    }
    if (lifecycle_loss) {
        server_endpoint_limits.send_interceptor = .{
            .context = &reverse_loss_state,
            .should_drop = LossState.shouldDrop,
        };
    }
    if (config.mode == .reorder or lifecycle_reorder) {
        client_endpoint_limits.send_interceptor = .{
            .context = &reorder_state,
            .should_hold = ReorderState.shouldHold,
        };
    }
    if (lifecycle_reorder) {
        server_endpoint_limits.send_interceptor = .{
            .context = &reverse_reorder_state,
            .should_hold = ReorderState.shouldHold,
        };
    }
    if (config.mode == .corrupt) client_endpoint_limits.send_interceptor = .{
        .context = &corrupt_state,
        .corrupt = CorruptState.corrupt,
    };
    const one_rtt_config: netz.quic.handshake.OneRttConfig = .{
        .max_datagram_size = max_datagram_size,
        // The benchmark pins this datagram size; the default-on DPLPMTUD
        // would otherwise replace it with the probe ceiling.
        .enable_pmtud = false,
        .congestion_algorithm = .cubic,
        .enable_hystart = config.enable_hystart,
        .enable_pacing = config.enable_pacing,
        .receive_window = flow_control_floor,
        .max_receive_window = flow_control_floor,
        .stream_receive_window = flow_control_floor,
        .max_stream_receive_window = flow_control_floor,
    };

    var server_endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server_endpoint_limits,
    );
    defer server_endpoint.deinit();
    var client_endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        client_endpoint_limits,
    );
    defer client_endpoint.deinit();

    var server_cid = [_]u8{ 0x51, 0x52, 0x53, 0x54 };
    server_cid[0] +%= @truncate(iteration);

    const Shared = struct {
        endpoint: *netz.quic.runtime.Endpoint,
        server_cid: []const u8,
        transport_parameters: netz.quic.TransportParameters,
        one_rtt_config: netz.quic.handshake.OneRttConfig,
        transfer_bytes: usize,
        streams: usize,
        batch_packets: usize,
        ready: *std.atomic.Value(bool),
        finished: *std.atomic.Value(bool),
        failed: *std.atomic.Value(bool),
        cancelled: *std.atomic.Value(bool),
        bytes_received: *std.atomic.Value(usize),
        verbose: bool,
        handshake_only: bool,
        local_peer_mode: bool,
        echo_connection: *?netz.quic.handshake.EstablishedConnection,
        server_key: EcdsaP256Sha256.KeyPair,
        prepared_certificate_compression: []const netz.quic.tls.certificate_compression.PreparedView,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
                shared.failed.store(true, .release);
                if (shared.verbose) {
                    std.debug.print("  server error: {}\n", .{err});
                }
            };
        }

        fn runFallible(shared: *@This()) !void {
            var established = try netz.quic.handshake.accept(
                shared.endpoint,
                .{
                    .local_connection_id = shared.server_cid,
                    .alpn_protocol = "netz-quic-bench",
                    .local_transport_parameters = shared.transport_parameters,
                    .initial_one_rtt_config = shared.one_rtt_config,
                    .random = [_]u8{0x61} ** 32,
                    .x25519_secret_key = [_]u8{0x62} ** 32,
                    .key_exchange_groups = &.{.x25519},
                    .cipher_suites = &.{.aes_128_gcm_sha256},
                    // Exercise the authenticated TLS 1.3 path just like the
                    // quicz handshake workload: send Certificate and create
                    // a P-256 CertificateVerify signature on every sample.
                    .identity = .{
                        .certificate_chain = &.{&benchmark_server_public},
                        .signer = .{ .ecdsa_p256_sha256 = .{
                            .key_pair = shared.server_key,
                        } },
                    },
                    .prepared_certificate_compression = shared.prepared_certificate_compression,
                    .max_crypto_buffer = 64 * 1024,
                },
            );
            if (shared.local_peer_mode) {
                // Transfer ownership to the benchmark thread. This mirrors
                // quicz's sequential post-handshake loop so echo latency does
                // not include one executor handoff per half round trip.
                shared.echo_connection.* = established;
                shared.ready.store(true, .release);
                return;
            }
            defer established.deinit();
            shared.ready.store(true, .release);
            if (shared.handshake_only) {
                shared.finished.store(true, .release);
                return;
            }
            var packets_since_ack: usize = 0;
            while (shared.bytes_received.load(.acquire) <
                shared.transfer_bytes)
            {
                if (shared.cancelled.load(.acquire)) return;
                var packet = established.connection.receivePacketTimeout(
                    progressPollTimeout(),
                ) catch |err| switch (err) {
                    error.Timeout => continue,
                    // Undecryptable 1-RTT packets are discarded by QUIC. The
                    // deterministic corruption mode deliberately exercises
                    // this path; recovery will retransmit their STREAM data.
                    error.AuthenticationFailed => continue,
                    else => return err,
                };
                packet.deinit(shared.endpoint.allocator);
                packets_since_ack += 1;
                if (packets_since_ack >= shared.batch_packets) {
                    try established.connection.sendAck(0);
                    packets_since_ack = 0;
                }
                try drainReceivedStreams(
                    &established.connection,
                    shared.streams,
                    shared.bytes_received,
                );
            }
            if (packets_since_ack != 0) {
                try established.connection.sendAck(0);
            }
            for (0..shared.streams) |stream_index| {
                if (!established.connection.receivedStreamComplete(
                    streamId(stream_index),
                )) return error.IncompleteStream;
            }
            shared.finished.store(true, .release);
        }
    };

    var ready = std.atomic.Value(bool).init(false);
    var finished = std.atomic.Value(bool).init(false);
    var failed = std.atomic.Value(bool).init(false);
    var cancelled = std.atomic.Value(bool).init(false);
    var bytes_received = std.atomic.Value(usize).init(0);
    var echo_connection: ?netz.quic.handshake.EstablishedConnection = null;
    var shared = Shared{
        .endpoint = &server_endpoint,
        .server_cid = &server_cid,
        .transport_parameters = transport_parameters,
        .one_rtt_config = one_rtt_config,
        .transfer_bytes = config.transfer_bytes,
        .streams = config.streams,
        .batch_packets = config.batch_packets,
        .ready = &ready,
        .finished = &finished,
        .failed = &failed,
        .cancelled = &cancelled,
        .bytes_received = &bytes_received,
        .verbose = config.verbose,
        .handshake_only = config.mode == .handshake or
            config.mode == .stream_churn,
        .local_peer_mode = config.mode == .echo or
            config.mode == .lifecycle_churn,
        .echo_connection = &echo_connection,
        .server_key = server_key,
        .prepared_certificate_compression = config.prepared_certificate_compression,
    };
    // Use the benchmark's existing I/O executor rather than creating and
    // destroying an OS thread for every fresh connection. `concurrent` still
    // guarantees the blocking accept has an execution resource before the
    // client starts, so it cannot be deferred behind connect.
    var server_future = try std.Io.concurrent(io, Shared.run, .{&shared});
    var joined = false;
    defer if (!joined) {
        cancelled.store(true, .release);
        // Wake the server's blocking UDP receive on a failed client path.
        // The malformed packet is local-only and causes the worker to return;
        // its error is secondary to the client error already being unwound.
        client_endpoint.sendBytes(
            server_endpoint.address(),
            &.{0},
        ) catch {};
        server_future.await(io);
    };

    var original_dcid: [8]u8 = undefined;
    var client_cid: [8]u8 = undefined;
    try std.Io.randomSecure(io, &original_dcid);
    try std.Io.randomSecure(io, &client_cid);
    // Keep the latency sample focused on the live TLS/QUIC exchange. Endpoint
    // construction and connection teardown remain inside the outer rate timer,
    // matching quicz's split between handshake latency and new-connection rate.
    const handshake_started_ns = nowNs(io);
    var established = try netz.quic.handshake.connect(
        &client_endpoint,
        server_endpoint.address(),
        .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .alpn_protocols = &.{"netz-quic-bench"},
            // quicz's reference benchmark negotiates X25519 and
            // TLS_AES_128_GCM_SHA256. Pinning both avoids accidentally timing
            // netz's default post-quantum hybrid offer in this comparison.
            .key_exchange_groups = &.{.x25519},
            .cipher_suites = &.{.aes_128_gcm_sha256},
            // The default measures CertificateVerify validation against a
            // pinned key. `--skip-server-verification` retains the server's
            // Certificate and fresh signature but aligns client work with the
            // audited quicz benchmark's `skip_cert_verify = true` mode.
            .server_auth = if (config.verify_server) .{
                .pinned_ecdsa_p256_public_key = benchmark_server_public,
            } else null,
            .local_transport_parameters = transport_parameters,
            .initial_one_rtt_config = one_rtt_config,
            .max_crypto_buffer = 64 * 1024,
            .handshake_recovery = .{
                .initial_pto_ms = 250,
                .max_pto_ms = 2000,
                .max_retries = 4,
                .max_duration_ms = 10_000,
            },
        },
    );
    defer established.deinit();

    while (!ready.load(.acquire)) {
        if (failed.load(.acquire)) return shared.err orelse error.ServerFailed;
        try std.Io.sleep(io, .fromMicroseconds(1), .awake);
    }
    if (config.mode == .handshake) {
        const elapsed_ns = nowNs(io) -| handshake_started_ns;
        server_future.await(io);
        joined = true;
        if (shared.err) |err| return err;
        return .{
            .elapsed_ns = elapsed_ns,
            .client_stats = established.connection.stats(),
            .gso_enabled = client_endpoint.gsoSendEnabled(),
            .payload_bytes_received = 0,
        };
    }
    if (config.mode == .stream_churn) {
        const result = try measureStreamChurn(
            &established.connection,
            config.iterations,
        );
        server_future.await(io);
        joined = true;
        if (shared.err) |err| return err;
        return .{
            .elapsed_ns = result.elapsed_ns,
            .client_stats = established.connection.stats(),
            .gso_enabled = client_endpoint.gsoSendEnabled(),
            .payload_bytes_received = result.opened,
        };
    }
    if (config.mode == .echo or config.mode == .lifecycle_churn) {
        server_future.await(io);
        joined = true;
        if (shared.err) |err| return err;
        var server_established = echo_connection orelse
            return error.ServerFailed;
        defer server_established.deinit();
        if (config.mode == .lifecycle_churn) {
            if (lifecycle_loss) {
                loss_state.enabled.store(true, .release);
                reverse_loss_state.enabled.store(true, .release);
            }
            if (lifecycle_reorder) {
                reorder_state.enabled.store(true, .release);
                reverse_reorder_state.enabled.store(true, .release);
            }
            const result = try runLifecycleChurnRounds(
                &established.connection,
                &server_established.connection,
                config,
                if (lifecycle_reorder) &reorder_state else null,
                if (lifecycle_reorder) &reverse_reorder_state else null,
            );
            const client_stats = established.connection.stats();
            const server_stats = server_established.connection.stats();
            return .{
                .elapsed_ns = result.elapsed_ns,
                .client_stats = client_stats,
                .gso_enabled = client_endpoint.gsoSendEnabled(),
                .payload_bytes_received = result.streams_completed,
                .loss_considered = loss_state.considered.load(.monotonic),
                .loss_dropped = loss_state.dropped.load(.monotonic),
                .reorder_considered = reorder_state.considered.load(.monotonic),
                .reorder_held = reorder_state.held.load(.monotonic),
                .reverse_loss_considered = reverse_loss_state.considered.load(.monotonic),
                .reverse_loss_dropped = reverse_loss_state.dropped.load(.monotonic),
                .reverse_reorder_considered = reverse_reorder_state.considered.load(.monotonic),
                .reverse_reorder_held = reverse_reorder_state.held.load(.monotonic),
                .server_packets_lost = server_stats.packets_lost,
                .lifecycle_fin_count = result.fin_count,
                .lifecycle_reset_count = result.reset_count,
                .lifecycle_last_stream_id = result.last_stream_id,
                .lifecycle_checksum = result.checksum,
            };
        }
        const result = try runEchoRounds(
            allocator,
            &established.connection,
            &server_established.connection,
            config.iterations,
        );
        return .{
            .elapsed_ns = result.elapsed_ns,
            .client_stats = established.connection.stats(),
            .gso_enabled = client_endpoint.gsoSendEnabled(),
            .payload_bytes_received = result.payload_bytes_received,
        };
    }

    const started_ns = nowNs(io);
    if (config.mode == .loss) loss_state.enabled.store(true, .release);
    if (config.mode == .reorder) reorder_state.enabled.store(true, .release);
    if (config.mode == .corrupt) corrupt_state.enabled.store(true, .release);
    const deadline_ns = started_ns +| transfer_timeout_ns;
    try sendTransfer(
        &established.connection,
        config,
        &failed,
        &shared.err,
        deadline_ns,
    );
    try waitForReceiver(
        &established.connection,
        &finished,
        &failed,
        &shared.err,
        deadline_ns,
    );
    const elapsed_ns = nowNs(io) -| started_ns;

    cancelled.store(true, .release);
    server_future.await(io);
    joined = true;
    if (shared.err) |err| return err;
    const received = bytes_received.load(.acquire);
    if (received != config.transfer_bytes) return error.InvalidTransferSize;

    return .{
        .elapsed_ns = elapsed_ns,
        .client_stats = established.connection.stats(),
        .gso_enabled = client_endpoint.gsoSendEnabled(),
        .payload_bytes_received = received,
        .loss_considered = loss_state.considered.load(.monotonic),
        .loss_dropped = loss_state.dropped.load(.monotonic),
        .reorder_considered = reorder_state.considered.load(.monotonic),
        .reorder_held = reorder_state.held.load(.monotonic),
        .corrupt_considered = corrupt_state.considered.load(.monotonic),
        .corrupted = corrupt_state.corrupted.load(.monotonic),
    };
}

fn drainReceivedStreams(
    connection: *netz.quic.one_rtt.Connection,
    streams: usize,
    total_received: *std.atomic.Value(usize),
) !void {
    for (0..streams) |stream_index| {
        const available = connection.availableReceivedStream(
            streamId(stream_index),
        ) orelse continue;
        const count = available.len;
        if (count == 0) continue;
        try connection.releaseReceivedCapacity(
            streamId(stream_index),
            count,
        );
        _ = total_received.fetchAdd(count, .release);
    }
}

const EchoResult = struct {
    elapsed_ns: u64,
    payload_bytes_received: usize,
};

fn runEchoRounds(
    allocator: std.mem.Allocator,
    client: *netz.quic.one_rtt.Connection,
    server: *netz.quic.one_rtt.Connection,
    iterations: usize,
) !EchoResult {
    const latencies = try allocator.alloc(u64, iterations);
    defer allocator.free(latencies);
    var payload: [echo_payload_bytes]u8 = @splat('E');
    const benchmark_started = nowNs(client.endpoint.io);
    for (latencies, 0..) |*latency, iteration| {
        const offset = std.math.mul(
            u64,
            iteration,
            echo_payload_bytes,
        ) catch return error.InvalidEchoPayload;
        const started = nowNs(client.endpoint.io);
        const frame = netz.quic.Frame{ .stream = .{
            .stream_id = 0,
            .offset = offset,
            .data = &payload,
            .fin = false,
        } };
        if (iteration == 0) {
            try client.send(&.{frame});
        } else {
            // Each request carries the ACK for the preceding response, just
            // as the server response carries the ACK for this request.
            try client.sendWithPendingAck(&.{frame}, 0);
        }
        try server.servicePacket();
        const request = server.availableReceivedStream(0) orelse
            return error.MissingEchoPayload;
        if (request.len != echo_payload_bytes or
            !std.mem.eql(u8, request, &payload))
        {
            return error.InvalidEchoPayload;
        }
        try server.sendWithPendingAck(&.{.{ .stream = .{
            .stream_id = 0,
            .offset = offset,
            .data = request,
            .fin = false,
        } }}, 0);
        try server.releaseReceivedCapacity(0, request.len);

        try client.servicePacket();
        const echoed = client.availableReceivedStream(0) orelse
            return error.MissingEchoPayload;
        if (echoed.len != echo_payload_bytes or
            !std.mem.eql(u8, echoed, &payload))
        {
            return error.InvalidEchoPayload;
        }
        latency.* = nowNs(client.endpoint.io) -| started;
        try client.releaseReceivedCapacity(0, echoed.len);
    }
    const elapsed = nowNs(client.endpoint.io) -| benchmark_started;
    std.mem.sort(u64, latencies, {}, lessThanU64);
    const roundtrips_per_second: f64 = if (elapsed == 0)
        0.0
    else
        @as(f64, @floatFromInt(iterations)) *
            @as(f64, @floatFromInt(std.time.ns_per_s)) /
            @as(f64, @floatFromInt(elapsed));
    const verified = std.math.mul(
        usize,
        iterations,
        echo_payload_bytes,
    ) catch return error.InvalidEchoPayload;
    std.debug.print(
        "QUIC real TLS 1.3 STREAM echo benchmark\n" ++
            "  iterations: {d}\n" ++
            "  payload bytes/roundtrip: {d}\n" ++
            "  roundtrips/s: {d:.1}\n" ++
            "  p50 ns: {d}\n" ++
            "  p99 ns: {d}\n" ++
            "  p99.9 ns: {d}\n" ++
            "  payload bytes verified: {d}\n",
        .{
            iterations,
            echo_payload_bytes,
            roundtrips_per_second,
            percentile(latencies, 50, 100),
            percentile(latencies, 99, 100),
            percentile(latencies, 999, 1000),
            verified,
        },
    );
    return .{
        .elapsed_ns = elapsed,
        .payload_bytes_received = verified,
    };
}

const StreamChurnResult = struct { elapsed_ns: u64, opened: usize };

const LifecycleChurnResult = struct {
    elapsed_ns: u64,
    streams_completed: usize,
    fin_count: usize,
    reset_count: usize,
    last_stream_id: u64,
    checksum: u64,
};

fn runLifecycleChurnRounds(
    client: *netz.quic.one_rtt.Connection,
    server: *netz.quic.one_rtt.Connection,
    config: Config,
    client_reorder: ?*ReorderState,
    server_reorder: ?*ReorderState,
) !LifecycleChurnResult {
    var stream_ids: [max_streams]u64 = undefined;
    var expected_reset: [max_streams]bool = undefined;
    var completed: usize = 0;
    var fin_count: usize = 0;
    var reset_count: usize = 0;
    var checksum: u64 = 0;
    var last_stream_id: u64 = 0;
    const started = nowNs(client.endpoint.io);
    const deadline = std.Io.Clock.Timestamp.fromNow(
        client.endpoint.io,
        .{
            .clock = .awake,
            .raw = .fromNanoseconds(transfer_timeout_ns),
        },
    );

    while (completed < config.iterations) {
        const batch_count = @min(
            config.streams,
            config.iterations - completed,
        );
        for (0..batch_count) |index| {
            const ordinal = completed + index;
            const stream_id = try client.openStream();
            stream_ids[index] = stream_id;
            last_stream_id = stream_id;
            expected_reset[index] = (ordinal + 1) % config.reset_every == 0;
            if (expected_reset[index]) {
                try client.resetStream(stream_id, lifecycleResetCode(ordinal));
                reset_count += 1;
            } else {
                const payload = [_]u8{@truncate(ordinal)};
                try client.send(&.{.{ .stream = .{
                    .stream_id = stream_id,
                    .data = &payload,
                    .fin = true,
                } }});
                fin_count += 1;
            }
        }

        var server_terminal: u64 = 0;
        var client_terminal: u64 = 0;
        var server_released = false;
        var client_acked_terminal = false;
        const expected_limit = @as(u64, @intCast(config.streams)) +
            @as(u64, @intCast(completed + batch_count));
        while (@popCount(client_terminal) < batch_count or
            client.peer_max_streams_bidi < expected_limit)
        {
            try drainLifecycleServerEvents(
                server,
                stream_ids[0..batch_count],
                expected_reset[0..batch_count],
                completed,
                &server_terminal,
            );
            if (!server_released and
                @popCount(server_terminal) == batch_count)
            {
                try server.sendAck(0);
                const released = try server.releaseCompletedPeerStreams(
                    stream_ids[0..batch_count],
                );
                if (released.streams_released > batch_count) {
                    return error.InvalidLifecycleStream;
                }
                server_released = true;
            }
            try drainLifecycleClientEvents(
                client,
                stream_ids[0..batch_count],
                expected_reset[0..batch_count],
                completed,
                &client_terminal,
                &checksum,
            );
            if (!client_acked_terminal and
                @popCount(client_terminal) == batch_count)
            {
                // A peer-initiated bidirectional stream frees concurrency only
                // after its response FIN/RESET is acknowledged. One cumulative
                // ACK lets the server's deferred release emit MAX_STREAMS.
                try client.sendAck(0);
                client_acked_terminal = true;
            }
            if (@popCount(client_terminal) == batch_count and
                client.peer_max_streams_bidi >= expected_limit)
            {
                break;
            }
            // Keep the phase's expected receiver first while waiting on both
            // endpoint sockets and both timer sets. This lets reverse ACKs
            // advance immediately without adding a periodic polling quantum.
            if (@popCount(server_terminal) < batch_count) {
                try serviceLifecycleConnection(
                    server,
                    client,
                    deadline,
                    config.verbose,
                );
            } else {
                try serviceLifecycleConnection(
                    client,
                    server,
                    deadline,
                    config.verbose,
                );
            }
        }
        completed += batch_count;
    }
    if (client_reorder) |state| state.enabled.store(false, .release);
    if (server_reorder) |state| state.enabled.store(false, .release);
    if (client_reorder != null or server_reorder != null) {
        try client.send(&.{.{ .ping = {} }});
        try server.send(&.{.{ .ping = {} }});
    }

    const elapsed = nowNs(client.endpoint.io) -| started;
    const streams_per_second: f64 = if (elapsed == 0)
        0.0
    else
        @as(f64, @floatFromInt(completed)) *
            @as(f64, @floatFromInt(std.time.ns_per_s)) /
            @as(f64, @floatFromInt(elapsed));
    std.debug.print(
        "QUIC real TLS 1.3 on-wire stream lifecycle benchmark\n" ++
            "  streams completed: {d}\n" ++
            "  FIN streams: {d}\n" ++
            "  reset streams: {d}\n" ++
            "  lifecycle batch: {d}\n" ++
            "  elapsed ns: {d}\n" ++
            "  streams/s: {d:.0}\n" ++
            "  last stream id: {d}\n" ++
            "  checksum: {d}\n",
        .{
            completed,
            fin_count,
            reset_count,
            config.streams,
            elapsed,
            streams_per_second,
            last_stream_id,
            checksum,
        },
    );
    return .{
        .elapsed_ns = elapsed,
        .streams_completed = completed,
        .fin_count = fin_count,
        .reset_count = reset_count,
        .last_stream_id = last_stream_id,
        .checksum = checksum,
    };
}

fn serviceLifecycleConnection(
    receiver: *netz.quic.one_rtt.Connection,
    timer_peer: *netz.quic.one_rtt.Connection,
    deadline: std.Io.Clock.Timestamp,
    verbose: bool,
) !void {
    const io = receiver.endpoint.io;
    const now = std.Io.Clock.Timestamp.now(io, .awake);
    if (timestampReached(now, deadline)) {
        return error.BenchmarkTimeout;
    }

    const now_ns = nowNs(io);
    if (try serviceLifecyclePendingPacket(receiver)) return;
    if (try serviceLifecyclePendingPacket(timer_peer)) return;
    const receiver_timer_blocked = try serviceDueLifecycleTimers(
        receiver,
        now_ns,
    );
    const peer_timer_blocked = try serviceDueLifecycleTimers(
        timer_peer,
        now_ns,
    );

    var receive_deadline = deadline;
    if (!receiver_timer_blocked) if (lifecycleTimerTimestamp(receiver)) |candidate| {
        if (timestampBefore(candidate, receive_deadline)) {
            receive_deadline = candidate;
        }
    };
    if (!peer_timer_blocked) if (lifecycleTimerTimestamp(timer_peer)) |candidate| {
        if (timestampBefore(candidate, receive_deadline)) {
            receive_deadline = candidate;
        }
    };

    // Both endpoints own independent UDP sockets and timer sets. A single
    // readiness wait covers either socket under the earliest of both transport
    // timers and the application deadline. No periodic poll tick or losing-task
    // thread remains after the first datagram completes.
    const ready = try waitForLifecycleSockets(
        receiver,
        timer_peer,
        receive_deadline,
    );
    if (ready.first) try serviceLifecyclePacket(receiver);
    if (ready.second) try serviceLifecyclePacket(timer_peer);
    if (!ready.first and !ready.second) {
        const after = std.Io.Clock.Timestamp.now(io, .awake);
        if (timestampReached(after, deadline)) {
            printLifecycleTimeout(verbose, receiver, timer_peer);
            return error.BenchmarkTimeout;
        }
        const after_ns = nowNs(io);
        _ = try serviceDueLifecycleTimers(receiver, after_ns);
        _ = try serviceDueLifecycleTimers(timer_peer, after_ns);
    }
}

fn serviceLifecyclePendingPacket(
    connection: *netz.quic.one_rtt.Connection,
) !bool {
    var packet = (try connection.receivePendingPacket()) orelse return false;
    defer packet.deinit(connection.endpoint.allocator);
    _ = try connection.retransmitPacketThresholdLosses(
        netz.quic.one_rtt.max_batch_packets,
    );
    _ = connection.sendAckForPacketsIfNeeded((&packet)[0..1]) catch {};
    return true;
}

const LifecycleReady = struct { first: bool = false, second: bool = false };

fn waitForLifecycleSockets(
    first_connection: *netz.quic.one_rtt.Connection,
    second_connection: *netz.quic.one_rtt.Connection,
    deadline: std.Io.Clock.Timestamp,
) !LifecycleReady {
    if (comptime builtin.os.tag == .windows or builtin.os.tag == .wasi) {
        return waitForLifecycleSocketsConcurrent(
            first_connection,
            second_connection,
            deadline,
        );
    }
    const first = first_connection.endpoint;
    const second = second_connection.endpoint;
    var descriptors = [_]std.posix.pollfd{
        .{
            .fd = first.socket.handle,
            .events = std.posix.POLL.IN | std.posix.POLL.ERR,
            .revents = 0,
        },
        .{
            .fd = second.socket.handle,
            .events = std.posix.POLL.IN | std.posix.POLL.ERR,
            .revents = 0,
        },
    };
    const ready = while (true) {
        const remaining = std.Io.Clock.Timestamp.now(
            first.io,
            .awake,
        ).durationTo(deadline).raw.nanoseconds;
        if (remaining <= 0) break 0;
        const milliseconds = @divTrunc(
            remaining + (std.time.ns_per_ms - 1),
            std.time.ns_per_ms,
        );
        break try std.posix.poll(
            &descriptors,
            @intCast(@min(milliseconds, std.math.maxInt(i32))),
        );
    };
    if (ready == 0) return .{};
    return .{
        .first = descriptors[0].revents != 0,
        .second = descriptors[1].revents != 0,
    };
}

fn waitForLifecycleSocketsConcurrent(
    first: *netz.quic.one_rtt.Connection,
    second: *netz.quic.one_rtt.Connection,
    deadline: std.Io.Clock.Timestamp,
) !LifecycleReady {
    const Result = union(enum) { first: ?anyerror, second: ?anyerror };
    var result_buffer: [2]Result = undefined;
    var select: std.Io.Select(Result) = .init(
        first.endpoint.io,
        &result_buffer,
    );
    defer select.cancelDiscard();
    try select.concurrent(
        .first,
        serviceLifecycleEndpointUntil,
        .{ first, deadline },
    );
    try select.concurrent(
        .second,
        serviceLifecycleEndpointUntil,
        .{ second, deadline },
    );
    return switch (try select.await()) {
        .first => |maybe_err| if (maybe_err) |err| switch (err) {
            error.Timeout => .{},
            else => return err,
        } else .{ .first = true },
        .second => |maybe_err| if (maybe_err) |err| switch (err) {
            error.Timeout => .{},
            else => return err,
        } else .{ .second = true },
    };
}

fn serviceLifecycleEndpointUntil(
    connection: *netz.quic.one_rtt.Connection,
    deadline: std.Io.Clock.Timestamp,
) ?anyerror {
    const endpoint = connection.endpoint;
    var bytes = endpoint.receiveBytesWithDeadline(deadline) catch |err|
        return err;
    defer bytes.deinit(endpoint.allocator);
    connection.preloadReceivedDatagram(
        bytes.from,
        bytes.bytes,
        bytes.ecn,
    ) catch |err| return err;
    return null;
}

fn serviceLifecyclePacket(
    connection: *netz.quic.one_rtt.Connection,
) !void {
    try connection.visitPacketAt(
        nowNs(connection.endpoint.io),
        connection,
        acknowledgeLifecyclePacket,
    );
}

fn acknowledgeLifecyclePacket(
    connection: *netz.quic.one_rtt.Connection,
    packet: netz.quic.one_rtt.ReceivedPacketView,
) !void {
    _ = try connection.retransmitPacketThresholdLosses(
        netz.quic.one_rtt.max_batch_packets,
    );
    _ = connection.sendAckForPacketIfNeeded(
        packet.packet_number,
        packet.frames,
    ) catch {};
}

fn serviceDueLifecycleTimers(
    connection: *netz.quic.one_rtt.Connection,
    now_ns: u64,
) !bool {
    while (connection.nextTimerDeadline()) |timer| {
        if (timer.deadline_ns > now_ns) return false;
        _ = connection.serviceNextTimerAt(now_ns) catch |err| switch (err) {
            // Congestion can advance only after a receive, so do not let the
            // already-due timer turn the two-socket wait into a busy loop.
            error.CongestionLimited => return true,
            // Pacing is time-based. A short fault-path-only delay preserves a
            // future retry without reintroducing the old 1 ms clean-path tick.
            error.PacingLimited => {
                try std.Io.sleep(
                    connection.endpoint.io,
                    .fromMicroseconds(10),
                    .awake,
                );
                return false;
            },
            else => return err,
        };
    }
    return false;
}

fn lifecycleTimerTimestamp(
    connection: *const netz.quic.one_rtt.Connection,
) ?std.Io.Clock.Timestamp {
    const timer = connection.nextTimerDeadline() orelse return null;
    return .{
        .clock = .awake,
        .raw = .fromNanoseconds(
            std.math.cast(i96, timer.deadline_ns) orelse
                std.math.maxInt(i96),
        ),
    };
}

fn timestampBefore(
    lhs: std.Io.Clock.Timestamp,
    rhs: std.Io.Clock.Timestamp,
) bool {
    return lhs.durationTo(rhs).raw.nanoseconds > 0;
}

fn printLifecycleTimeout(
    verbose: bool,
    receiver: *const netz.quic.one_rtt.Connection,
    timer_peer: *const netz.quic.one_rtt.Connection,
) void {
    if (!verbose) return;
    std.debug.print(
        "  lifecycle timeout: receiver_timer={any}, peer_timer={any}, receiver_stats={any}, peer_stats={any}\n",
        .{
            receiver.nextTimerDeadline(),
            timer_peer.nextTimerDeadline(),
            receiver.stats(),
            timer_peer.stats(),
        },
    );
}

fn timestampReached(
    now: std.Io.Clock.Timestamp,
    deadline: std.Io.Clock.Timestamp,
) bool {
    return now.durationTo(deadline).raw.nanoseconds <= 0;
}

fn drainLifecycleServerEvents(
    server: *netz.quic.one_rtt.Connection,
    stream_ids: []const u64,
    expected_reset: []const bool,
    completed: usize,
    terminal: *u64,
) !void {
    var payload: [1]u8 = undefined;
    for (stream_ids, 0..) |stream_id, index| {
        const bit = @as(u64, 1) << @intCast(index);
        if ((terminal.* & bit) != 0) continue;
        const event = (try server.pollStreamId(
            @intCast(stream_id),
            &payload,
        )) orelse continue;
        switch (event) {
            .data => |data| {
                if (expected_reset[index] or !data.fin or data.bytes != 1 or
                    payload[0] != @as(u8, @truncate(completed + index)))
                {
                    return error.InvalidLifecycleStream;
                }
                try server.send(&.{.{ .stream = .{
                    .stream_id = stream_id,
                    .data = payload[0..1],
                    .fin = true,
                } }});
            },
            .reset => |reset| {
                if (!expected_reset[index] or reset.final_size != 0 or
                    reset.application_error_code !=
                        lifecycleResetCode(completed + index))
                {
                    return error.InvalidLifecycleStream;
                }
                try server.resetStream(
                    stream_id,
                    reset.application_error_code,
                );
            },
        }
        terminal.* |= bit;
    }
}

fn drainLifecycleClientEvents(
    client: *netz.quic.one_rtt.Connection,
    stream_ids: []const u64,
    expected_reset: []const bool,
    completed: usize,
    terminal: *u64,
    checksum: *u64,
) !void {
    var payload: [1]u8 = undefined;
    for (stream_ids, 0..) |stream_id, index| {
        const bit = @as(u64, 1) << @intCast(index);
        if ((terminal.* & bit) != 0) continue;
        const event = (try client.pollStreamId(
            @intCast(stream_id),
            &payload,
        )) orelse continue;
        switch (event) {
            .data => |data| {
                if (expected_reset[index] or !data.fin or data.bytes != 1 or
                    payload[0] != @as(u8, @truncate(completed + index)))
                {
                    return error.InvalidLifecycleStream;
                }
                checksum.* +%= payload[0];
            },
            .reset => |reset| {
                if (!expected_reset[index] or reset.final_size != 0 or
                    reset.application_error_code !=
                        lifecycleResetCode(completed + index))
                {
                    return error.InvalidLifecycleStream;
                }
                checksum.* +%= reset.application_error_code;
            },
        }
        terminal.* |= bit;
    }
}

fn lifecycleBatchIndex(stream_ids: []const u64, target: u64) ?usize {
    for (stream_ids, 0..) |stream_id, index| {
        if (stream_id == target) return index;
    }
    return null;
}

fn lifecycleResetCode(ordinal: usize) u64 {
    return 0x40 + @as(u64, @intCast(ordinal % 32));
}

fn measureStreamChurn(
    connection: *netz.quic.one_rtt.Connection,
    iterations: usize,
) !StreamChurnResult {
    var checksum: u64 = 0;
    const started = nowNs(connection.endpoint.io);
    for (0..iterations) |_| {
        const stream_id = try connection.openStream();
        checksum +%= stream_id;
        // Keep every state transition observable to the optimizer, matching
        // benchmark harness black-box semantics rather than timing a folded
        // arithmetic series.
        std.mem.doNotOptimizeAway(stream_id);
    }
    const elapsed = nowNs(connection.endpoint.io) -| started;
    std.mem.doNotOptimizeAway(checksum);
    const streams_per_second: f64 = if (elapsed == 0)
        0.0
    else
        @as(f64, @floatFromInt(iterations)) *
            @as(f64, @floatFromInt(std.time.ns_per_s)) /
            @as(f64, @floatFromInt(elapsed));
    std.debug.print(
        "QUIC real TLS 1.3 stream open benchmark\n" ++
            "  streams opened: {d}\n" ++
            "  elapsed ns: {d}\n" ++
            "  streams/s: {d:.0}\n" ++
            "  last stream id: {d}\n" ++
            "  checksum: {d}\n",
        .{
            iterations,
            elapsed,
            streams_per_second,
            (iterations - 1) * 4,
            checksum,
        },
    );
    return .{ .elapsed_ns = elapsed, .opened = iterations };
}

fn sendTransfer(
    connection: *netz.quic.one_rtt.Connection,
    config: Config,
    server_failed: *std.atomic.Value(bool),
    server_err: *?anyerror,
    deadline_ns: u64,
) !void {
    var payload: [stream_payload_size]u8 = undefined;
    @memset(&payload, 'S');
    var sent: [max_streams]usize = @splat(0);
    var frame_storage: [max_packet_batch_size][1]netz.quic.Frame = undefined;
    var packets: [max_packet_batch_size][]const netz.quic.Frame = undefined;
    var packet_streams: [max_packet_batch_size]usize = undefined;
    var packet_lengths: [max_packet_batch_size]usize = undefined;
    var next_stream: usize = 0;
    var total_sent: usize = 0;

    while (total_sent < config.transfer_bytes) {
        if (nowNs(connection.endpoint.io) >= deadline_ns) {
            return error.BenchmarkTimeout;
        }
        if (server_failed.load(.acquire)) {
            return server_err.* orelse error.ServerFailed;
        }

        var packet_count: usize = 0;
        var simulated_sent = sent;
        var simulated_total = total_sent;
        var stream_cursor = next_stream;
        while (packet_count < config.batch_packets and
            simulated_total < config.transfer_bytes)
        {
            const stream_index = nextPendingStream(
                config,
                &simulated_sent,
                stream_cursor,
            ) orelse break;
            const target = bytesForStream(
                config.transfer_bytes,
                config.streams,
                stream_index,
            );
            const count = @min(
                payload.len,
                target - simulated_sent[stream_index],
            );
            const end = simulated_sent[stream_index] + count;
            frame_storage[packet_count][0] = .{ .stream = .{
                .stream_id = streamId(stream_index),
                .offset = simulated_sent[stream_index],
                .data = payload[0..count],
                .fin = end == target,
            } };
            packets[packet_count] = &frame_storage[packet_count];
            packet_streams[packet_count] = stream_index;
            packet_lengths[packet_count] = count;
            simulated_sent[stream_index] = end;
            simulated_total += count;
            stream_cursor = (stream_index + 1) % config.streams;
            packet_count += 1;
        }
        if (packet_count == 0) return error.InvalidTransferSize;

        const result = connection.sendManyProgressAt(
            packets[0..packet_count],
            nowNs(connection.endpoint.io),
        ) catch |err| switch (err) {
            error.CongestionLimited, error.FlowControlBlocked => {
                try receiveClientProgress(
                    connection,
                    server_failed,
                    server_err,
                    deadline_ns,
                );
                continue;
            },
            // The transport's pacing deadline is private; wait for a short
            // scheduling quantum and retry rather than turning normal pacing
            // backpressure into a benchmark failure.
            error.PacingLimited => {
                try std.Io.sleep(
                    connection.endpoint.io,
                    .fromMicroseconds(10),
                    .awake,
                );
                continue;
            },
            else => return err,
        };
        if (result.send_error) |err| return err;
        if (result.sent_count != result.protected_count or
            result.sent_count == 0)
        {
            return error.PartialDatagramSend;
        }
        for (0..result.sent_count) |packet_index| {
            const stream_index = packet_streams[packet_index];
            sent[stream_index] += packet_lengths[packet_index];
            total_sent += packet_lengths[packet_index];
            next_stream = (stream_index + 1) % config.streams;
        }
        // Both endpoints run in this process. Yield once per sendmmsg batch so
        // the receiver can drain loopback before a large CUBIC window fills the
        // host's sysctl-capped UDP queue. Real deployments naturally get this
        // scheduling boundary from their event loop or network RTT.
        try std.Io.sleep(
            connection.endpoint.io,
            .fromMicroseconds(1),
            .awake,
        );
    }
}

fn receiveClientProgress(
    connection: *netz.quic.one_rtt.Connection,
    server_failed: *std.atomic.Value(bool),
    server_err: *?anyerror,
    deadline_ns: u64,
) !void {
    while (true) {
        if (server_failed.load(.acquire)) {
            return server_err.* orelse error.ServerFailed;
        }
        if (nowNs(connection.endpoint.io) >= deadline_ns) {
            return error.BenchmarkTimeout;
        }
        var packet = connection.receivePacketTimeout(
            progressPollTimeout(),
        ) catch |err| switch (err) {
            error.Timeout => {
                _ = connection.serviceNextTimerAt(
                    nowNs(connection.endpoint.io),
                ) catch |timer_err| switch (timer_err) {
                    error.CongestionLimited => {},
                    error.PacingLimited => {},
                    else => return timer_err,
                };
                continue;
            },
            else => return err,
        };
        packet.deinit(connection.endpoint.allocator);
        _ = try connection.retransmitPacketThresholdLosses(
            netz.quic.one_rtt.max_batch_packets,
        );
        return;
    }
}

fn waitForReceiver(
    connection: *netz.quic.one_rtt.Connection,
    finished: *std.atomic.Value(bool),
    server_failed: *std.atomic.Value(bool),
    server_err: *?anyerror,
    deadline_ns: u64,
) !void {
    while (!finished.load(.acquire)) {
        try receiveClientProgress(
            connection,
            server_failed,
            server_err,
            deadline_ns,
        );
    }
}

fn nextPendingStream(
    config: Config,
    sent: *const [max_streams]usize,
    start: usize,
) ?usize {
    for (0..config.streams) |delta| {
        const index = (start + delta) % config.streams;
        if (sent[index] < bytesForStream(
            config.transfer_bytes,
            config.streams,
            index,
        )) return index;
    }
    return null;
}

fn streamId(index: usize) u64 {
    return @as(u64, @intCast(index)) * 4;
}

fn bytesForStream(total: usize, streams: usize, index: usize) usize {
    const base = total / streams;
    const remainder = total % streams;
    return base + if (index < remainder) @as(usize, 1) else 0;
}

fn transferTransportParameters(config: Config) netz.quic.TransportParameters {
    var params = netz.quic.practical_transport_parameters;
    const transfer_u64 = std.math.cast(u64, config.transfer_bytes) orelse
        netz.quic.varint.max_value;
    const desired = transfer_u64 +| 1024 * 1024;
    const credit = @min(
        @max(flow_control_floor, desired),
        netz.quic.varint.max_value,
    );
    params.initial_max_data = credit;
    params.initial_max_stream_data_bidi_local = credit;
    params.initial_max_stream_data_bidi_remote = credit;
    params.initial_max_stream_data_uni = credit;
    params.initial_max_streams_bidi = switch (config.mode) {
        .stream_churn => stream_churn_credit,
        .lifecycle_churn => config.streams,
        else => max_streams,
    };
    params.initial_max_streams_uni = max_streams;
    params.max_udp_payload_size = max_datagram_size;
    return params;
}

fn parseArgs(
    init: std.process.Init,
    allocator: std.mem.Allocator,
) !Config {
    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        allocator,
    );
    defer args.deinit();
    _ = args.next();

    var config: Config = .{};
    var iterations_set = false;
    var streams_set = false;
    var loss_pct_set = false;
    var rtt_us_set = false;
    var reorder_every_set = false;
    var corrupt_every_set = false;
    var reset_every_set = false;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--mode=upload")) {
            config.mode = .upload;
        } else if (std.mem.eql(u8, arg, "--mode=handshake")) {
            config.mode = .handshake;
        } else if (std.mem.eql(u8, arg, "--mode=echo")) {
            config.mode = .echo;
        } else if (std.mem.eql(u8, arg, "--mode=stream-churn")) {
            config.mode = .stream_churn;
        } else if (std.mem.eql(u8, arg, "--mode=lifecycle-churn")) {
            config.mode = .lifecycle_churn;
        } else if (std.mem.eql(u8, arg, "--mode=aggregate")) {
            config.mode = .aggregate;
        } else if (std.mem.eql(u8, arg, "--mode=loss")) {
            config.mode = .loss;
        } else if (std.mem.eql(u8, arg, "--mode=reorder")) {
            config.mode = .reorder;
        } else if (std.mem.eql(u8, arg, "--mode=corrupt")) {
            config.mode = .corrupt;
        } else if (std.mem.startsWith(u8, arg, "--iterations=")) {
            config.iterations = try parsePositiveUsize(
                arg["--iterations=".len..],
            );
            iterations_set = true;
        } else if (std.mem.startsWith(u8, arg, "--transfer-bytes=")) {
            config.transfer_bytes = try parsePositiveUsize(
                arg["--transfer-bytes=".len..],
            );
        } else if (std.mem.startsWith(u8, arg, "--streams=")) {
            config.streams = try parsePositiveUsize(
                arg["--streams=".len..],
            );
            streams_set = true;
        } else if (std.mem.startsWith(u8, arg, "--batch-packets=")) {
            config.batch_packets = try parsePositiveUsize(
                arg["--batch-packets=".len..],
            );
        } else if (std.mem.startsWith(u8, arg, "--connections=")) {
            config.connections = try parsePositiveUsize(
                arg["--connections=".len..],
            );
        } else if (std.mem.startsWith(u8, arg, "--loss-pct=")) {
            config.loss_pct = try std.fmt.parseInt(
                u8,
                arg["--loss-pct=".len..],
                10,
            );
            loss_pct_set = true;
        } else if (std.mem.startsWith(u8, arg, "--rtt-us=")) {
            config.rtt_us = try std.fmt.parseInt(
                u64,
                arg["--rtt-us=".len..],
                10,
            );
            rtt_us_set = true;
        } else if (std.mem.startsWith(u8, arg, "--reorder-every=")) {
            config.reorder_every = try parsePositiveUsize(
                arg["--reorder-every=".len..],
            );
            reorder_every_set = true;
        } else if (std.mem.startsWith(u8, arg, "--corrupt-every=")) {
            config.corrupt_every = try parsePositiveUsize(
                arg["--corrupt-every=".len..],
            );
            corrupt_every_set = true;
        } else if (std.mem.startsWith(u8, arg, "--reset-every=")) {
            config.reset_every = try parsePositiveUsize(
                arg["--reset-every=".len..],
            );
            reset_every_set = true;
        } else if (std.mem.eql(u8, arg, "--verbose")) {
            config.verbose = true;
        } else if (std.mem.eql(u8, arg, "--stats")) {
            config.stats = true;
        } else if (std.mem.startsWith(u8, arg, "--capture-large=")) {
            config.capture_large = try parsePositiveUsize(
                arg["--capture-large=".len..],
            );
        } else if (std.mem.eql(u8, arg, "--no-prepared-compression")) {
            config.prepare_certificate_compression = false;
        } else if (std.mem.eql(u8, arg, "--disable-hystart")) {
            config.enable_hystart = false;
        } else if (std.mem.eql(u8, arg, "--disable-pacing")) {
            config.enable_pacing = false;
        } else if (std.mem.eql(
            u8,
            arg,
            "--skip-server-verification",
        )) {
            config.verify_server = false;
        } else {
            return error.InvalidArgument;
        }
    }
    if (config.mode == .echo and !iterations_set) {
        config.iterations = default_echo_iterations;
    }
    if (config.mode == .stream_churn and !iterations_set) {
        config.iterations = default_stream_churn_iterations;
    }
    if (config.mode == .lifecycle_churn and !iterations_set) {
        config.iterations = default_lifecycle_churn_iterations;
    }
    if (config.mode == .lifecycle_churn and !streams_set) {
        config.streams = default_lifecycle_batch;
    }
    if ((config.mode == .loss or config.mode == .reorder or
        config.mode == .corrupt) and
        config.transfer_bytes == default_transfer_bytes)
    {
        config.transfer_bytes = default_loss_transfer_bytes;
    }
    if (config.mode == .echo) config.transfer_bytes =
        config.iterations *| echo_payload_bytes;
    if (config.mode == .stream_churn and
        config.iterations > stream_churn_credit)
    {
        return error.InvalidArgument;
    }
    if (config.streams > max_streams or
        config.connections > max_connections or
        config.loss_pct > 100 or
        config.batch_packets > max_packet_batch_size or
        config.streams > config.transfer_bytes)
    {
        return error.InvalidArgument;
    }
    if (config.mode == .lifecycle_churn and config.reset_every == 0) {
        return error.InvalidArgument;
    }
    if (config.mode == .lifecycle_churn and
        @as(u128, config.iterations) + config.streams >
            netz.quic.max_stream_count)
    {
        return error.InvalidArgument;
    }
    const lifecycle = config.mode == .lifecycle_churn;
    if (loss_pct_set and config.mode != .loss and !lifecycle) {
        return error.InvalidArgument;
    }
    if (rtt_us_set and
        ((config.mode != .loss and !lifecycle) or config.loss_pct == 0))
    {
        return error.InvalidArgument;
    }
    if (reorder_every_set and config.mode != .reorder and !lifecycle) {
        return error.InvalidArgument;
    }
    if (corrupt_every_set and config.mode != .corrupt) {
        return error.InvalidArgument;
    }
    if (reset_every_set and !lifecycle) return error.InvalidArgument;
    if (lifecycle and config.loss_pct != 0 and
        config.reorder_every != 0)
    {
        return error.InvalidArgument;
    }
    if (config.mode == .reorder and config.reorder_every < 2) {
        return error.InvalidArgument;
    }
    if (lifecycle and config.reorder_every == 1) {
        return error.InvalidArgument;
    }
    if (config.mode == .corrupt and config.corrupt_every < 2) {
        return error.InvalidArgument;
    }
    return config;
}

fn runEchoBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
) !void {
    const result = try runIteration(
        allocator,
        io,
        config,
        0,
        server_key,
    );
    const expected = std.math.mul(
        usize,
        config.iterations,
        echo_payload_bytes,
    ) catch return error.InvalidEchoPayload;
    if (result.payload_bytes_received != expected) {
        return error.InvalidEchoPayload;
    }
}

fn runStreamChurnBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
) !void {
    const result = try runIteration(
        allocator,
        io,
        config,
        0,
        server_key,
    );
    if (result.payload_bytes_received != config.iterations) {
        return error.InvalidStreamCount;
    }
}

fn runLifecycleChurnBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
) !void {
    const result = try runIteration(
        allocator,
        io,
        config,
        0,
        server_key,
    );
    if (result.payload_bytes_received != config.iterations) {
        return error.InvalidStreamCount;
    }
    const expected_resets = config.iterations / config.reset_every;
    const expected_fins = config.iterations - expected_resets;
    const expected_last_stream_id =
        (@as(u64, @intCast(config.iterations)) - 1) * 4;
    const expected_checksum = lifecycleExpectedChecksum(config);
    if (result.lifecycle_fin_count != expected_fins or
        result.lifecycle_reset_count != expected_resets or
        result.lifecycle_last_stream_id != expected_last_stream_id or
        result.lifecycle_checksum != expected_checksum)
    {
        return error.InvalidLifecycleResult;
    }
    if (config.loss_pct != 0 and
        (result.loss_considered == 0 or
            result.reverse_loss_considered == 0 or
            result.loss_dropped != lifecycleExpectedLossDrops(
                0x1234_5678,
                result.loss_considered,
                config.loss_pct,
            ) or
            result.reverse_loss_dropped != lifecycleExpectedLossDrops(
                0x9abc_def0,
                result.reverse_loss_considered,
                config.loss_pct,
            )))
    {
        return error.MissingLifecycleLoss;
    }
    if (config.reorder_every != 0 and
        (result.reorder_considered == 0 or
            result.reverse_reorder_considered == 0 or
            result.reorder_held !=
                result.reorder_considered / config.reorder_every or
            result.reverse_reorder_held !=
                result.reverse_reorder_considered / config.reorder_every))
    {
        return error.MissingLifecycleReorder;
    }
    std.debug.print(
        "  loss percent: {d}\n" ++
            "  reorder every: {d}\n" ++
            "  configured RTT us: {d}\n" ++
            "  client datagrams considered/dropped/held: {d}/{d}/{d}\n" ++
            "  server datagrams considered/dropped/held: {d}/{d}/{d}\n" ++
            "  client/server transport packets lost: {d}/{d}\n" ++
            "  lifecycle result verified: true\n",
        .{
            config.loss_pct,
            config.reorder_every,
            config.rtt_us,
            result.loss_considered +| result.reorder_considered,
            result.loss_dropped,
            result.reorder_held,
            result.reverse_loss_considered +|
                result.reverse_reorder_considered,
            result.reverse_loss_dropped,
            result.reverse_reorder_held,
            result.client_stats.packets_lost,
            result.server_packets_lost,
        },
    );
}

fn lifecycleExpectedChecksum(config: Config) u64 {
    var checksum: u64 = 0;
    for (0..config.iterations) |ordinal| {
        if ((ordinal + 1) % config.reset_every == 0) {
            checksum +%= lifecycleResetCode(ordinal);
        } else {
            checksum +%= @as(u8, @truncate(ordinal));
        }
    }
    return checksum;
}

fn lifecycleExpectedLossDrops(seed: u64, considered: usize, pct: u8) usize {
    var state = seed;
    var dropped: usize = 0;
    for (0..considered) |_| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        dropped += @intFromBool(state % 100 < pct);
    }
    return dropped;
}

fn runAggregateBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
) !void {
    const results = try allocator.alloc(
        AggregateWorkerResult,
        config.connections,
    );
    defer allocator.free(results);
    @memset(results, .{});

    var workers: std.Io.Group = .init;
    defer workers.cancel(io);
    // Match quicz's reference shape: zio task scheduling, real handshakes,
    // transfers, and teardown all live inside the aggregate timer. No start
    // barrier hides setup cost from the reported throughput.
    const benchmark_started = nowNs(io);
    for (results, 0..) |*result, index| {
        try workers.concurrent(
            io,
            aggregateWorker,
            .{AggregateWorkerContext{
                .io = io,
                .index = index,
                .config = config,
                .server_key = server_key,
                .result = result,
            }},
        );
    }
    try workers.await(io);
    const elapsed = nowNs(io) -| benchmark_started;

    var total_received: usize = 0;
    var total_allocations: usize = 0;
    var total_allocated_bytes: usize = 0;
    var peak_live_bytes: usize = 0;
    for (results) |result| {
        if (result.err) |err| return err;
        if (result.bytes_received != config.transfer_bytes) {
            return error.InvalidTransferSize;
        }
        total_received +|= result.bytes_received;
        total_allocations +|= result.alloc_count;
        total_allocated_bytes +|= result.total_allocated;
        peak_live_bytes +|= result.peak_bytes;
    }
    const expected = std.math.mul(
        usize,
        config.connections,
        config.transfer_bytes,
    ) catch return error.InvalidTransferSize;
    if (total_received != expected) return error.InvalidTransferSize;
    std.debug.print(
        "QUIC real TLS 1.3 aggregate connection benchmark\n" ++
            "  connections: {d}\n" ++
            "  transfer bytes/connection: {d}\n" ++
            "  total payload bytes: {d}\n" ++
            "  elapsed ns: {d}\n" ++
            "  aggregate MiB/s: {d:.2}\n" ++
            "  allocator stats enabled: {}\n" ++
            "  allocation calls: {d}\n" ++
            "  cumulative allocated bytes: {d}\n" ++
            "  summed worker peak bytes: {d}\n",
        .{
            config.connections,
            config.transfer_bytes,
            total_received,
            elapsed,
            mibPerSecond(total_received, elapsed),
            config.stats,
            total_allocations,
            total_allocated_bytes,
            peak_live_bytes,
        },
    );
}

fn runLossBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
) !void {
    var counting = CountingAllocator.init(allocator);
    counting.capture_threshold = config.capture_large;
    const selected = if (config.stats) counting.allocator() else allocator;
    const result = try runIteration(
        selected,
        io,
        config,
        0,
        server_key,
    );
    if (result.payload_bytes_received != config.transfer_bytes) {
        return error.InvalidTransferSize;
    }
    std.debug.print(
        "QUIC real TLS 1.3 network-fault benchmark\n" ++
            "  mode: {s}\n" ++
            "  loss percent: {d}\n" ++
            "  reorder every: {d}\n" ++
            "  configured RTT us: {d}\n" ++
            "  transfer bytes: {d}\n" ++
            "  elapsed ns: {d}\n" ++
            "  MiB/s: {d:.2}\n" ++
            "  datagrams considered: {d}\n" ++
            "  datagrams dropped: {d}\n" ++
            "  reorder datagrams considered: {d}\n" ++
            "  datagrams held: {d}\n" ++
            "  corrupt every: {d}\n" ++
            "  corruption datagrams considered: {d}\n" ++
            "  datagrams corrupted: {d}\n" ++
            "  transport packets lost: {d}\n" ++
            "  payload bytes verified: {d}\n",
        .{
            @tagName(config.mode),
            config.loss_pct,
            config.reorder_every,
            config.rtt_us,
            config.transfer_bytes,
            result.elapsed_ns,
            mibPerSecond(config.transfer_bytes, result.elapsed_ns),
            result.loss_considered,
            result.loss_dropped,
            result.reorder_considered,
            result.reorder_held,
            config.corrupt_every,
            result.corrupt_considered,
            result.corrupted,
            result.client_stats.packets_lost,
            result.payload_bytes_received,
        },
    );
    if (config.stats) counting.snapshot().print();
}

const AggregateWorkerResult = struct {
    bytes_received: usize = 0,
    alloc_count: usize = 0,
    total_allocated: usize = 0,
    peak_bytes: usize = 0,
    err: ?anyerror = null,
};

const AggregateWorkerContext = struct {
    io: std.Io,
    index: usize,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
    result: *AggregateWorkerResult,
};

fn aggregateWorker(context: AggregateWorkerContext) void {
    aggregateWorkerFallible(context) catch |err| {
        context.result.err = err;
    };
}

fn aggregateWorkerFallible(context: AggregateWorkerContext) !void {
    var counting = CountingAllocator.init(std.heap.smp_allocator);
    counting.capture_threshold = context.config.capture_large;
    const allocator = if (context.config.stats)
        counting.allocator()
    else
        std.heap.smp_allocator;
    var worker_config = context.config;
    worker_config.mode = .upload;
    worker_config.iterations = 1;
    worker_config.streams = 1;
    const result = try runIteration(
        allocator,
        context.io,
        worker_config,
        context.index,
        context.server_key,
    );
    context.result.bytes_received = result.payload_bytes_received;
    if (context.config.stats) {
        const snapshot = counting.snapshot();
        context.result.alloc_count = snapshot.alloc_count;
        context.result.total_allocated = snapshot.total_allocated;
        context.result.peak_bytes = snapshot.peak_bytes;
        if (snapshot.current_bytes != 0) return error.MemoryLeak;
    }
}

fn runHandshakeBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    config: Config,
    server_key: EcdsaP256Sha256.KeyPair,
) !void {
    const latencies = try allocator.alloc(u64, config.iterations);
    defer allocator.free(latencies);
    const started = nowNs(io);
    for (latencies, 0..) |*latency, iteration| {
        const result = try runIteration(
            allocator,
            io,
            config,
            iteration,
            server_key,
        );
        latency.* = result.elapsed_ns;
        if (config.verbose) {
            std.debug.print(
                "  [iter {d}] {d} ns\n",
                .{ iteration, latency.* },
            );
        }
    }
    const elapsed = nowNs(io) -| started;
    std.mem.sort(u64, latencies, {}, lessThanU64);
    const connections_per_second: f64 = if (elapsed == 0)
        0.0
    else
        @as(f64, @floatFromInt(config.iterations)) *
            @as(f64, @floatFromInt(std.time.ns_per_s)) /
            @as(f64, @floatFromInt(elapsed));
    std.debug.print("QUIC real TLS 1.3 handshake benchmark\n" ++
        "  server verification: {s}\n" ++
        "  iterations: {d}\n" ++
        "  total elapsed ns: {d}\n" ++
        "  connections/s: {d:.1}\n" ++
        "  p50 ns: {d}\n" ++
        "  p99 ns: {d}\n" ++
        "  p99.9 ns: {d}\n", .{
        if (config.verify_server) "pinned P-256 CertificateVerify" else "skipped (quicz-aligned)",
        config.iterations,
        elapsed,
        connections_per_second,
        percentile(latencies, 50, 100),
        percentile(latencies, 99, 100),
        percentile(latencies, 999, 1000),
    });
}

fn percentile(
    sorted: []const u64,
    numerator: usize,
    denominator: usize,
) u64 {
    std.debug.assert(sorted.len != 0);
    std.debug.assert(denominator != 0 and numerator <= denominator);
    // quicz selects sorted[len * percentile / 100]. Using the same zero-based
    // convention makes the reported tails directly comparable rather than
    // introducing a one-sample shift for the 200-iteration latency workload.
    const scaled_index =
        @as(u128, sorted.len) * @as(u128, numerator) / denominator;
    const index: usize = @intCast(@min(
        scaled_index,
        @as(u128, sorted.len - 1),
    ));
    return sorted[index];
}

fn lessThanU64(_: void, a: u64, b: u64) bool {
    return a < b;
}

fn parsePositiveUsize(raw: []const u8) !usize {
    const value = try std.fmt.parseInt(usize, raw, 10);
    if (value == 0) return error.InvalidArgument;
    return value;
}

fn summarize(samples: []const f64) Summary {
    var mean: f64 = 0;
    for (samples) |sample| mean += sample;
    mean /= @floatFromInt(samples.len);

    var variance: f64 = 0;
    for (samples) |sample| {
        const delta = sample - mean;
        variance += delta * delta;
    }
    variance /= @floatFromInt(samples.len);
    return .{ .mean = mean, .stddev = @sqrt(variance) };
}

fn mibPerSecond(bytes: usize, elapsed_ns: u64) f64 {
    if (elapsed_ns == 0) return 0;
    const mib = @as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0);
    const seconds =
        @as(f64, @floatFromInt(elapsed_ns)) /
        @as(f64, @floatFromInt(std.time.ns_per_s));
    return mib / seconds;
}

fn progressPollTimeout() std.Io.Timeout {
    return .{ .duration = .{
        .clock = .awake,
        .raw = .fromMilliseconds(1),
    } };
}

fn nowNs(io: std.Io) u64 {
    const timestamp = std.Io.Clock.awake.now(io).nanoseconds;
    if (timestamp <= 0) return 0;
    return std.math.cast(u64, timestamp) orelse std.math.maxInt(u64);
}
