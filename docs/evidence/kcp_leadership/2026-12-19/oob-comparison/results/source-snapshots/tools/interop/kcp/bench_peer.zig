//! KCP / encrypted QUIC established-connection application measurements.
const std = @import("std");
const netz = @import("netz");
const transport = @import("transport.zig");
const oob = @import("oob.zig");
const Mode = enum { echo, bulk, oob };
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
    if (mode == .oob and (warmup != 0 or iterations > oob.max_count or payload_size < 8 or total != iterations * payload_size)) return error.InvalidArgument;
    const allocator = std.heap.c_allocator;
    const executors: u8 = if (mode == .oob and server) 2 else 1;
    var backend = try netz.runtime.Backend.initWithExecutors(allocator, executors);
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
    const max_oob = if (mode == .oob) peer.maxOobSize() else 0;
    if (mode == .oob) {
        if (max_oob == 0) return error.DatagramsUnsupported;
        if (payload_size > max_oob) return error.DatagramTooLarge;
    }
    const payload = try allocator.alloc(u8, payload_size);
    defer allocator.free(payload);
    const out = try allocator.alloc(u8, payload_size);
    defer allocator.free(out);
    for (payload, 0..) |*b, i| b.* = @truncate(i * 17 + 3);
    var oob_collector: ?oob.Collector = null;
    defer if (oob_collector) |*collector| collector.deinit();
    var oob_future: ?std.Io.Future(anyerror!void) = null;
    defer if (oob_future) |*future| future.cancel(io) catch {};
    if (mode == .oob and server) {
        oob_collector = try oob.Collector.init(allocator, io, iterations, payload_size);
        const OobReader = struct {
            fn run(collector: *oob.Collector, peer_ptr: *implementation.Transport) anyerror!void {
                collector.readerLoop(peer_ptr);
            }
        };
        oob_future = try std.Io.concurrent(io, OobReader.run, .{ &oob_collector.?, &peer });
    }
    // Untimed READY exchange brings both processes into the application phase.
    if (server) {
        var ready: [1]u8 = undefined;
        if (mode == .oob) try peer.readReliable(&ready) else try peer.read(&ready);
        if (ready[0] != 0x55) return error.InvalidReady;
        if (mode == .oob) try peer.writeReliable(&ready) else try peer.write(&ready);
    } else {
        if (mode == .oob) try peer.writeReliable(&.{0x55}) else try peer.write(&.{0x55});
        var ready: [1]u8 = undefined;
        if (mode == .oob) try peer.readReliable(&ready) else try peer.read(&ready);
        if (ready[0] != 0x55) return error.InvalidReady;
    }
    const samples = try allocator.alloc(u64, iterations);
    defer allocator.free(samples);
    var checksum: u64 = 0;
    var elapsed_ns: u64 = 0;
    var oob_bitmap: ?[]u8 = null;
    defer if (oob_bitmap) |bitmap| allocator.free(bitmap);
    var oob_snapshot: oob.Snapshot = .{ .delivered = 0, .duplicates = 0, .checksum = 0 };
    var oob_send_ns: u64 = 0;
    var oob_max: usize = 0;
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
    } else if (mode == .bulk) {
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
    } else {
        const count = iterations;
        const bitmap_len = oob.bitmapBytes(count);
        const sent_checksum = oob.totalChecksum(count, payload_size);
        oob_max = max_oob;
        if (server) {
            var done: [1]u8 = undefined;
            try peer.readReliable(&done);
            if (done[0] != oob.done_marker) return error.InvalidDone;
            const done_ns = oob.nowNs(io);
            try oob_collector.?.waitDrain(done_ns);
            oob_collector.?.stop.store(true, .release);
            const bitmap = try allocator.alloc(u8, bitmap_len);
            errdefer allocator.free(bitmap);
            oob_snapshot = try oob_collector.?.snapshot(bitmap);
            oob_bitmap = bitmap;
            const receipt_storage = try allocator.alloc(u8, 24 + bitmap_len);
            defer allocator.free(receipt_storage);
            const receipt = try oob.encodeReceipt(receipt_storage, count, oob_snapshot, bitmap);
            try peer.writeReliable(receipt);
            var ack: [1]u8 = undefined;
            try peer.readReliable(&ack);
            if (ack[0] != oob.ack_marker) return error.InvalidAck;
            if (oob_future) |*future| {
                try future.await(io);
                oob_future = null;
            }
            if (oob_collector.?.failure) |err| return err;
        } else {
            const started = oob.nowNs(io);
            for (0..count) |index| {
                oob.fillPayload(payload, index);
                try peer.sendOob(payload);
            }
            oob_send_ns = oob.nowNs(io) - started;
            try peer.writeReliable(&.{oob.done_marker});
            const receipt_storage = try allocator.alloc(u8, 24 + bitmap_len);
            defer allocator.free(receipt_storage);
            try peer.readReliable(receipt_storage);
            const snapshot = try oob.decodeReceipt(receipt_storage, count);
            const bitmap = try allocator.alloc(u8, bitmap_len);
            errdefer allocator.free(bitmap);
            @memcpy(bitmap, receipt_storage[24..]);
            if (snapshot.checksum != oob.deliveredChecksum(bitmap, count, payload_size)) return error.InvalidReceiptChecksum;
            oob_snapshot = snapshot;
            oob_bitmap = bitmap;
            elapsed_ns = oob.nowNs(io) - started;
            try peer.writeReliable(&.{oob.ack_marker});
        }
        checksum = sent_checksum;
    }
    try peer.drain();
    if (mode == .echo) std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const stats = if (comptime @hasDecl(implementation, "traffic")) implementation.traffic(&endpoint) else traffic.stats();
    const retransmits = peer.retransmissions();
    const p50_ns: u64 = if (mode == .echo) samples[(iterations - 1) / 2] else 0;
    const p99_ns: u64 = if (mode == .echo) samples[((iterations * 99 + 99) / 100) - 1] else 0;
    const total_bytes: usize = if (mode == .bulk) total else iterations * payload_size;
    if (mode == .oob) {
        std.debug.print("{{\"protocol\":\"{s}\",\"role\":\"{s}\",\"mode\":\"{s}\",\"iterations\":{d},\"warmup\":{d},\"payload_bytes\":{d},\"total_bytes\":{d},\"checksum\":{d},\"elapsed_ns\":{d},\"p50_ns\":{d},\"p99_ns\":{d},\"sent_bytes\":{d},\"sent_datagrams\":{d},\"received_bytes\":{d},\"received_datagrams\":{d},\"kcp_retransmits\":{d},\"oob\":{{\"count\":{d},\"payload_bytes\":{d},\"max_payload_bytes\":{d},\"delivered\":{d},\"duplicates\":{d},\"bitmap\":\"{x}\",\"delivered_checksum\":{d},\"quiet_window_ms\":{d},\"send_ns\":{d}}}}}\n", .{
            @tagName(protocol),                      if (server) "server" else "client", @tagName(mode), iterations, warmup, payload_size, total_bytes,
            checksum,                                elapsed_ns,                      p50_ns,         p99_ns,     stats.sent_bytes, stats.sent_datagrams, stats.received_bytes,
            stats.received_datagrams,                retransmits,                     iterations,     payload_size, oob_max, oob_snapshot.delivered, oob_snapshot.duplicates,
            oob_bitmap.?,                            oob_snapshot.checksum,           oob.quiet_window_ms, oob_send_ns,
        });
    } else {
        std.debug.print("{{\"protocol\":\"{s}\",\"role\":\"{s}\",\"mode\":\"{s}\",\"iterations\":{d},\"warmup\":{d},\"payload_bytes\":{d},\"total_bytes\":{d},\"checksum\":{d},\"elapsed_ns\":{d},\"p50_ns\":{d},\"p99_ns\":{d},\"sent_bytes\":{d},\"sent_datagrams\":{d},\"received_bytes\":{d},\"received_datagrams\":{d},\"kcp_retransmits\":{d}}}\n", .{
            @tagName(protocol), if (server) "server" else "client", @tagName(mode), iterations, warmup, payload_size, total_bytes,
            checksum,           elapsed_ns,                         p50_ns,         p99_ns,     stats.sent_bytes, stats.sent_datagrams, stats.received_bytes,
            stats.received_datagrams, retransmits,
        });
    }
}
