const std = @import("std");
const netz = @import("netz");

const batch_size: usize = 32;
const payload_size: usize = 1024;
// Mirror HTTP/3 DATA packetization, where a framing prefix and borrowed body
// ranges can produce several adjacent STREAM descriptors for the same stream.
const default_stream_fragments_per_packet: usize = 1;
const max_stream_fragments_per_packet: usize = 16;
const default_warmup_iterations: usize = 100;
const default_measured_iterations: usize = 1_000;
const default_datagram_payload_bytes: usize = 256;
const max_datagram_payload_bytes: usize = 1024;

const Scenario = enum { stream, datagram };

pub fn main(init: std.process.Init) !void {
    const allocator = std.heap.smp_allocator;
    const options = try parseOptions(
        init,
        allocator,
    );
    const stream_fragments_per_packet = options.stream_fragments_per_packet;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var receiver = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 1400 },
    );
    defer receiver.deinit();
    var sequential_sender = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 1400 },
    );
    defer sequential_sender.deinit();
    var batch_sender = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 1400 },
    );
    defer batch_sender.deinit();

    const keys = netz.quic.protection.deriveAes128Keys(
        [_]u8{0xd5} ** netz.quic.protection.secret_len,
    );
    const destination_connection_id = [_]u8{ 0xba, 0x7c, 0x11, 0x01 };
    var payload: [payload_size]u8 = undefined;
    for (&payload, 0..) |*byte, index| byte.* = @truncate(index);

    if (options.scenario == .datagram) {
        return runDatagramBenchmark(
            io,
            &receiver,
            &sequential_sender,
            &batch_sender,
            options,
        );
    }

    var frame_storage: [batch_size][max_stream_fragments_per_packet]netz.quic.Frame = undefined;
    var packets: [batch_size][]const netz.quic.Frame = undefined;
    for (&frame_storage, &packets, 0..) |*packet_frames, *packet, index| {
        const fragment_size = payload.len / stream_fragments_per_packet;
        for (packet_frames[0..stream_fragments_per_packet], 0..) |*frame, fragment_index| {
            const start = fragment_index * fragment_size;
            const end = if (fragment_index + 1 == stream_fragments_per_packet)
                payload.len
            else
                start + fragment_size;
            frame.* = .{ .stream = .{
                .stream_id = 0,
                .offset = index * payload.len + start,
                .data = payload[start..end],
            } };
        }
        packet.* = packet_frames[0..stream_fragments_per_packet];
    }

    var sequential = try netz.quic.one_rtt.Connection.init(
        &sequential_sender,
        .{
            .peer = receiver.address(),
            .receive_keys = keys,
            .send_keys = keys,
            .local_connection_id = &destination_connection_id,
            .peer_connection_id = &destination_connection_id,
            .initial_send_max_streams_bidi = std.math.maxInt(u60),
            .enable_pacing = false,
        },
    );
    defer sequential.deinit();
    var batched = try netz.quic.one_rtt.Connection.init(
        &batch_sender,
        .{
            .peer = receiver.address(),
            .receive_keys = keys,
            .send_keys = keys,
            .local_connection_id = &destination_connection_id,
            .peer_connection_id = &destination_connection_id,
            .initial_send_max_streams_bidi = std.math.maxInt(u60),
            .enable_pacing = false,
        },
    );
    defer batched.deinit();
    // This sender-only benchmark intentionally does not process ACKs. Remove
    // cwnd as the limiting variable so measurements isolate state bookkeeping,
    // packet protection, and socket batching.
    sequential.path0.congestion.congestion_window = std.math.maxInt(usize);
    batched.path0.congestion.congestion_window = std.math.maxInt(usize);
    try runSequential(
        &sequential,
        &packets,
        options.warmup_iterations,
        options.send_timeout_ms,
    );
    try runBatch(
        &batched,
        &packets,
        options.warmup_iterations,
        options.send_timeout_ms,
    );

    const sequential_started = nowNs(io);
    try runSequential(
        &sequential,
        &packets,
        options.measured_iterations,
        options.send_timeout_ms,
    );
    const sequential_ns = nowNs(io) -| sequential_started;

    const batch_started = nowNs(io);
    try runBatch(
        &batched,
        &packets,
        options.measured_iterations,
        options.send_timeout_ms,
    );
    const batch_ns = nowNs(io) -| batch_started;

    const total_packets = options.measured_iterations * batch_size;
    const ratio_x100 = ratioTimes100(sequential_ns, batch_ns);
    std.debug.print(
        \\QUIC 1-RTT send benchmark
        \\  io backend: zio-std-io
        \\  finite send deadline: {}
        \\  iterations: {d}, packets/batch: {d}, STREAM descriptors/packet: {d}, payload bytes/packet: {d}
        \\  stateful batch GSO available after run: {}
        \\  stateful sequential: {d} ns/batch, {d} ns/packet
        \\  stateful batched:    {d} ns/batch, {d} ns/packet
        \\  stateful batch relative packet throughput: {d}.{d:0>2}x
        \\  total packets/path: {d}
        \\
    , .{
        options.send_timeout_ms != null,
        options.measured_iterations,
        batch_size,
        stream_fragments_per_packet,
        payload_size,
        batch_sender.gsoSendEnabled(),
        sequential_ns / options.measured_iterations,
        sequential_ns / total_packets,
        batch_ns / options.measured_iterations,
        batch_ns / total_packets,
        ratio_x100 / 100,
        ratio_x100 % 100,
        total_packets,
    });
}

fn runDatagramBenchmark(
    io: std.Io,
    receiver: *netz.quic.runtime.Endpoint,
    sequential_sender: *netz.quic.runtime.Endpoint,
    batch_sender: *netz.quic.runtime.Endpoint,
    options: Options,
) !void {
    const keys = netz.quic.protection.deriveAes128Keys(
        [_]u8{0xd6} ** netz.quic.protection.secret_len,
    );
    const destination_connection_id = [_]u8{ 0xba, 0x7c, 0x11, 0x02 };
    var payload_storage: [batch_size][max_datagram_payload_bytes]u8 = undefined;
    var payloads: [batch_size][]const u8 = undefined;
    for (&payload_storage, &payloads, 0..) |*storage, *payload, index| {
        const bytes = storage[0..options.datagram_payload_bytes];
        for (bytes, 0..) |*byte, offset| byte.* = @truncate(index + offset);
        payload.* = bytes;
    }
    var sequential = try netz.quic.one_rtt.Connection.init(
        sequential_sender,
        .{
            .peer = receiver.address(),
            .receive_keys = keys,
            .send_keys = keys,
            .local_connection_id = &destination_connection_id,
            .peer_connection_id = &destination_connection_id,
            .peer_max_datagram_frame_size = 65_535,
            .max_frames_per_packet = 1,
            .enable_pacing = false,
        },
    );
    defer sequential.deinit();
    var batched = try netz.quic.one_rtt.Connection.init(
        batch_sender,
        .{
            .peer = receiver.address(),
            .receive_keys = keys,
            .send_keys = keys,
            .local_connection_id = &destination_connection_id,
            .peer_connection_id = &destination_connection_id,
            .peer_max_datagram_frame_size = 65_535,
            .max_frames_per_packet = batch_size,
            .enable_pacing = false,
        },
    );
    defer batched.deinit();
    sequential.path0.congestion.congestion_window = std.math.maxInt(usize);
    batched.path0.congestion.congestion_window = std.math.maxInt(usize);

    try runDatagramSequential(
        &sequential,
        &payloads,
        options.warmup_iterations,
    );
    try runDatagramBatch(
        &batched,
        &payloads,
        options.warmup_iterations,
    );
    const sequential_packet_start =
        netz.quic.one_rtt.testing.nextPacketNumber(&sequential);
    const batch_packet_start =
        netz.quic.one_rtt.testing.nextPacketNumber(&batched);
    const sequential_started = nowNs(io);
    try runDatagramSequential(
        &sequential,
        &payloads,
        options.measured_iterations,
    );
    const sequential_ns = nowNs(io) -| sequential_started;
    const batch_started = nowNs(io);
    try runDatagramBatch(
        &batched,
        &payloads,
        options.measured_iterations,
    );
    const batch_ns = nowNs(io) -| batch_started;
    const total_payloads = options.measured_iterations * batch_size;
    const sequential_packets =
        netz.quic.one_rtt.testing.nextPacketNumber(&sequential) -
        sequential_packet_start;
    const batch_packets = netz.quic.one_rtt.testing.nextPacketNumber(&batched) -
        batch_packet_start;
    const ratio_x100 = ratioTimes100(sequential_ns, batch_ns);
    std.debug.print(
        \\QUIC 1-RTT DATAGRAM send benchmark
        \\  io backend: zio-std-io
        \\  iterations: {d}, DATAGRAM payloads/batch: {d}, payload bytes/DATAGRAM: {d}
        \\  stateful batch GSO available after run: {}
        \\  stateful sequential: {d} ns/batch, {d} ns/payload, packets={d}
        \\  stateful packed:     {d} ns/batch, {d} ns/payload, packets={d}
        \\  stateful packed relative payload throughput: {d}.{d:0>2}x
        \\  total payloads/path: {d}
        \\
    , .{
        options.measured_iterations,
        batch_size,
        options.datagram_payload_bytes,
        batch_sender.gsoSendEnabled(),
        sequential_ns / options.measured_iterations,
        sequential_ns / total_payloads,
        sequential_packets,
        batch_ns / options.measured_iterations,
        batch_ns / total_payloads,
        batch_packets,
        ratio_x100 / 100,
        ratio_x100 % 100,
        total_payloads,
    });
}

fn runDatagramSequential(
    connection: *netz.quic.one_rtt.Connection,
    payloads: []const []const u8,
    iterations: usize,
) !void {
    for (0..iterations) |_| {
        for (payloads) |payload| try connection.sendDatagram(payload);
    }
}

fn runDatagramBatch(
    connection: *netz.quic.one_rtt.Connection,
    payloads: []const []const u8,
    iterations: usize,
) !void {
    for (0..iterations) |_| {
        var committed: usize = 0;
        try connection.sendDatagrams(payloads, &committed);
        if (committed != payloads.len) return error.IncompleteDatagramBatch;
    }
}

fn runSequential(
    connection: *netz.quic.one_rtt.Connection,
    packets: []const []const netz.quic.Frame,
    iterations: usize,
    send_timeout_ms: ?i64,
) !void {
    // The receiver is intentionally not drained: this benchmark isolates
    // protection, allocation, and sender syscall overhead. UDP queue overflow
    // can drop loopback datagrams without changing sender-side work.
    for (0..iterations) |_| {
        for (packets) |frames| {
            if (send_timeout_ms) |milliseconds| {
                try connection.sendWithDeadline(frames, .fromNow(connection.endpoint.io, .{ .clock = .awake, .raw = .fromMilliseconds(milliseconds) }));
            } else try connection.send(frames);
        }
    }
}

fn runBatch(
    connection: *netz.quic.one_rtt.Connection,
    packets: []const []const netz.quic.Frame,
    iterations: usize,
    send_timeout_ms: ?i64,
) !void {
    for (0..iterations) |_| {
        if (send_timeout_ms) |milliseconds| {
            var progress: netz.quic.one_rtt.ConnectionBatchSendResult = .{ .sent_count = 0, .protected_count = 0 };
            try connection.sendManyProgressWithDeadline(packets, &progress, .fromNow(connection.endpoint.io, .{ .clock = .awake, .raw = .fromMilliseconds(milliseconds) }));
            if (progress.sent_count != packets.len) return error.IncompletePacketBatch;
        } else try connection.sendMany(packets);
    }
}

fn ratioTimes100(numerator: u64, denominator: u64) u64 {
    if (denominator == 0) return 0;
    return (numerator *| 100) / denominator;
}

const Options = struct {
    scenario: Scenario = .stream,
    stream_fragments_per_packet: usize = default_stream_fragments_per_packet,
    datagram_payload_bytes: usize = default_datagram_payload_bytes,
    warmup_iterations: usize = default_warmup_iterations,
    measured_iterations: usize = default_measured_iterations,
    send_timeout_ms: ?i64 = null,
};

fn parseOptions(
    init: std.process.Init,
    allocator: std.mem.Allocator,
) !Options {
    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        allocator,
    );
    defer args.deinit();
    _ = args.next();
    var options: Options = .{};
    while (args.next()) |arg| {
        if (std.mem.startsWith(u8, arg, "--send-timeout-ms=")) {
            options.send_timeout_ms = try std.fmt.parseInt(i64, arg["--send-timeout-ms=".len..], 10);
        } else if (std.mem.startsWith(u8, arg, "--scenario=")) {
            options.scenario = std.meta.stringToEnum(
                Scenario,
                arg["--scenario=".len..],
            ) orelse return error.InvalidArgument;
        } else if (std.mem.startsWith(u8, arg, "--stream-fragments=")) {
            options.stream_fragments_per_packet = try std.fmt.parseInt(
                usize,
                arg["--stream-fragments=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--datagram-payload-bytes=")) {
            options.datagram_payload_bytes = try std.fmt.parseInt(
                usize,
                arg["--datagram-payload-bytes=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--warmup=")) {
            options.warmup_iterations = try std.fmt.parseInt(
                usize,
                arg["--warmup=".len..],
                10,
            );
        } else if (std.mem.startsWith(u8, arg, "--iterations=")) {
            options.measured_iterations = try std.fmt.parseInt(
                usize,
                arg["--iterations=".len..],
                10,
            );
        } else return error.InvalidArgument;
    }
    if (options.stream_fragments_per_packet == 0 or
        options.stream_fragments_per_packet > max_stream_fragments_per_packet or
        options.datagram_payload_bytes < 1 or
        options.datagram_payload_bytes > max_datagram_payload_bytes or
        options.measured_iterations == 0)
    {
        return error.InvalidArgument;
    }
    if (options.send_timeout_ms) |milliseconds| {
        if (milliseconds <= 0 or options.scenario != .stream) return error.InvalidArgument;
    }
    return options;
}

fn nowNs(io: std.Io) u64 {
    const timestamp = std.Io.Clock.awake.now(io).nanoseconds;
    if (timestamp <= 0) return 0;
    return std.math.cast(u64, timestamp) orelse std.math.maxInt(u64);
}
