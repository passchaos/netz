//! KCP / encrypted QUIC established-connection application measurements.
const std = @import("std");
const netz = @import("netz");
const transport = @import("transport.zig");
const Mode = enum { echo, bulk };
pub fn main(init: std.process.Init) !void {
    return run(init, transport);
}

pub fn run(init: std.process.Init, comptime implementation: type) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 10) return error.InvalidArgument;
    const server = std.mem.eql(u8, args[1], "server");
    if (!server and !std.mem.eql(u8, args[1], "client")) return error.InvalidArgument;
    const protocol = std.meta.stringToEnum(implementation.Protocol, args[2]) orelse return error.InvalidArgument;
    const own_port = try std.fmt.parseInt(u16, args[3], 10);
    const peer_port = try std.fmt.parseInt(u16, args[4], 10);
    const mode = std.meta.stringToEnum(Mode, args[5]) orelse return error.InvalidArgument;
    const iterations = try std.fmt.parseInt(usize, args[6], 10);
    const warmup = try std.fmt.parseInt(usize, args[7], 10);
    const payload_size = try std.fmt.parseInt(usize, args[8], 10);
    const total = try std.fmt.parseInt(usize, args[9], 10);
    const interval_ms = if (init.environ_map.get("NETZ_KCP_ECHO_INTERVAL_MS")) |value| try std.fmt.parseInt(u16, value, 10) else 0;
    if (interval_ms > 1000 or (mode != .echo and interval_ms != 0)) return error.InvalidArgument;
    std.debug.print("{{\"echo_interval_ms\":{d}}}\n", .{interval_ms});
    if (iterations == 0 or iterations > 100000 or warmup > 10000 or payload_size == 0 or payload_size > 32768 or total == 0 or total > 1024 * 1024 * 1024) return error.InvalidArgument;
    const allocator = std.heap.c_allocator;
    var backend = try netz.runtime.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var traffic: netz.quic.runtime.SocketTrafficCounters = .{};
    var endpoint = if (comptime @hasDecl(implementation, "bindEndpoint"))
        try implementation.bindEndpoint(allocator, io, own_port, protocol)
    else
        try netz.quic.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(own_port) }, .{
            .max_datagram_size = implementation.mtu,
            .enable_gso_send = false,
            .enable_gro_receive = false,
            .socket_traffic_counters = &traffic,
        });
    defer endpoint.deinit();
    var peer: implementation.Transport = undefined;
    try peer.init(&endpoint, .{ .ip4 = .loopback(peer_port) }, protocol, server);
    defer peer.deinit();
    const payload = try allocator.alloc(u8, payload_size);
    defer allocator.free(payload);
    const out = try allocator.alloc(u8, payload_size);
    defer allocator.free(out);
    for (payload, 0..) |*b, i| b.* = @truncate(i * 17 + 3);
    // Untimed READY exchange brings both processes into the application phase.
    if (server) {
        var ready: [1]u8 = undefined;
        try peer.read(&ready);
        if (ready[0] != 0x55) return error.InvalidReady;
        try peer.write(&ready);
    } else {
        try peer.write(&.{0x55});
        var ready: [1]u8 = undefined;
        try peer.read(&ready);
        if (ready[0] != 0x55) return error.InvalidReady;
    }
    const samples = try allocator.alloc(u64, iterations);
    defer allocator.free(samples);
    var checksum: u64 = 0;
    var elapsed_ns: u64 = 0;
    if (mode == .echo) {
        for (0..iterations + warmup) |i| {
            if (payload.len >= 8) std.mem.writeInt(u64, payload[0..8], i, .little);
            const started = implementation.nowNs(io);
            if (server) {
                try peer.read(out);
                if (!std.mem.eql(u8, payload, out)) return error.PayloadMismatch;
                try peer.write(out);
            } else {
                try peer.write(payload);
                try peer.read(out);
                if (!std.mem.eql(u8, payload, out)) return error.PayloadMismatch;
            }
            const elapsed = implementation.nowNs(io) - started;
            if (i >= warmup) {
                samples[i - warmup] = elapsed;
                elapsed_ns += elapsed;
                for (out) |b| checksum += b;
            }
            if (!server and interval_ms > 0) {
                if (comptime @hasDecl(implementation.Transport, "idle"))
                    try peer.idle(.fromMilliseconds(interval_ms))
                else
                    try std.Io.sleep(io, .fromMilliseconds(interval_ms), .awake);
            }
        }
        // Ensure last echo reaches the client before terminating the server.
        if (server) {
            var done: [1]u8 = undefined;
            try peer.read(&done);
            if (done[0] != 0x7f) return error.InvalidDone;
        } else try peer.write(&.{0x7f});
    } else {
        const started = implementation.nowNs(io);
        var processed: usize = 0;
        while (processed < total) {
            if (payload.len >= 8) std.mem.writeInt(u64, payload[0..8], processed, .little);
            const count = @min(payload_size, total - processed);
            if (server) {
                try peer.read(out[0..count]);
                if (!std.mem.eql(u8, payload[0..count], out[0..count])) return error.PayloadMismatch;
            } else try peer.write(payload[0..count]);
            for (payload[0..count]) |b| checksum += b;
            processed += count;
        }
        var receipt: [16]u8 = undefined;
        if (server) {
            std.mem.writeInt(u64, receipt[0..8], total, .little);
            std.mem.writeInt(u64, receipt[8..16], checksum, .little);
            try peer.write(&receipt);
            var ack: [1]u8 = undefined;
            try peer.read(&ack);
            if (ack[0] != 0x7f) return error.InvalidDone;
        } else {
            try peer.read(&receipt);
            if (std.mem.readInt(u64, receipt[0..8], .little) != total or std.mem.readInt(u64, receipt[8..16], .little) != checksum) return error.InvalidReceipt;
            elapsed_ns = implementation.nowNs(io) - started;
            try peer.write(&.{0x7f});
        }
    }
    try peer.drain();
    if (mode == .echo) std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const stats = if (comptime @hasDecl(implementation, "traffic")) implementation.traffic(&endpoint) else traffic.stats();
    const retransmits = peer.retransmissions();
    std.debug.print("{{\"protocol\":\"{s}\",\"role\":\"{s}\",\"mode\":\"{s}\",\"iterations\":{d},\"warmup\":{d},\"payload_bytes\":{d},\"total_bytes\":{d},\"checksum\":{d},\"elapsed_ns\":{d},\"p50_ns\":{d},\"p99_ns\":{d},\"sent_bytes\":{d},\"sent_datagrams\":{d},\"received_bytes\":{d},\"received_datagrams\":{d},\"kcp_retransmits\":{d}}}\n", .{
        @tagName(protocol),       if (server) "server" else "client", @tagName(mode),                                          iterations,                                                            warmup,           payload_size,         if (mode == .bulk) total else iterations * payload_size,
        checksum,                 elapsed_ns,                         if (mode == .echo) samples[(iterations - 1) / 2] else 0, if (mode == .echo) samples[((iterations * 99 + 99) / 100) - 1] else 0, stats.sent_bytes, stats.sent_datagrams, stats.received_bytes,
        stats.received_datagrams, retransmits,
    });
}
