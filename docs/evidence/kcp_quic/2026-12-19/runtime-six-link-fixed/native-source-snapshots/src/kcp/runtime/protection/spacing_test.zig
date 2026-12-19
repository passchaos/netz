//! Real UDP timer output must separate the first recovery parity from its tail.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");

const Count = struct {
    var base: *const std.Io.VTable = undefined;
    var fec_packets: usize = 0;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        for (messages) |m| {
            if (crypto.wire.Header.decode(m.data_ptr[0..m.data_len])) |h| {
                if (h.kind == .data_fec) fec_packets += 1;
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};

test "authenticated runtime retains prompt parity and spaces the remaining recovery record" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options = support.options(true, false, false);
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    Count.base = io.vtable;
    Count.fec_packets = 0;
    var table = io.vtable.*;
    table.netSend = Count.send;
    endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    p.session.rtt_sampled = true;
    p.session.smoothed_rtt = 20;
    @import("../../fec/policy.zig").state(p.encoder.?.frame).link = .{ .clean = 32, .last_ack_at = @truncate(endpoint.impl.operation_now_ms) };
    @import("../../fec/policy.zig").state(p.encoder.?.frame).feedback = .{ .reported = true, .probe_at = @truncate(endpoint.impl.operation_now_ms) };
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = p.encoder.?.first_at.?;
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try p.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(u32, @truncate(first + 25)), p.encoder.?.check(@truncate(first + 5)).?);
    try p.tick(first + 24);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try p.tick(first + 25);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), p.encoder.?.count);
}
test "cold authenticated runtime retains full prompt redundancy despite a sampled long RTT" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options = support.options(true, false, false);
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    Count.base = io.vtable;
    Count.fec_packets = 0;
    var table = io.vtable.*;
    table.netSend = Count.send;
    endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    p.session.rtt_sampled = true;
    p.session.smoothed_rtt = 20;
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = p.encoder.?.first_at.?;
    try p.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expect(p.encoder.?.check(@truncate(first + 5)) == null);
}

const Drop = struct {
    var base: *const std.Io.VTable = undefined;
    var fec_packets: usize = 0;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        for (messages, 0..) |m, i| {
            if (crypto.wire.Header.decode(m.data_ptr[0..m.data_len])) |h| {
                if (h.kind == .data_fec) {
                    fec_packets += 1;
                    if (fec_packets <= 2) continue;
                }
            } else |_| {}
            const result = base.netSend(userdata, handle, messages[i..][0..1], flags);
            if (result[0] != null or result[1] != 1) return .{ result[0], i + result[1] };
        }
        return .{ null, messages.len };
    }
};
fn untilAcknowledged(endpoint: *support.runtime.Endpoint, connection: support.runtime.Connection) !void {
    const deadline = @import("../types.zig").deadline(endpoint.impl.io, .fromSeconds(1));
    while (true) {
        const pending = blk: {
            var guard = endpoint.impl.lock();
            defer guard.unlock();
            const p = try endpoint.impl.peerInstance(connection.id, connection.instance);
            break :blk p.session.pendingSend();
        };
        if (pending == 0) return;
        _ = try endpoint.poll(deadline);
    }
}
test "live UDP deferred parity recovers erased data and prompt parity at long and short RTT without ARQ retry" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    for ([_]u32{ 20, 2 }) |rtt| {
        var options = support.options(true, false, false);
        options.parameters.ack_threshold = 1;
        options.parameters.ack_delay_ms = 0;
        var pair = try support.Pair.init(io, options);
        defer pair.deinit();
        const p = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        p.session.rtt_sampled = true;
        p.session.smoothed_rtt = rtt;
        p.session.rtt_variance = 0;
        p.session.rx_rto = 30;
        @import("../../fec/policy.zig").state(p.encoder.?.frame).link = .{ .clean = 32, .last_ack_at = @truncate(pair.client.impl.operation_now_ms) };
        @import("../../fec/policy.zig").state(p.encoder.?.frame).feedback = .{ .reported = true, .probe_at = @truncate(pair.client.impl.operation_now_ms) };
        Drop.base = io.vtable;
        Drop.fec_packets = 0;
        var table = io.vtable.*;
        table.netSend = Drop.send;
        pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
        _ = try pair.outgoing.sendWithTimeout("recovered", .fromSeconds(1));
        var pumping = try std.Io.concurrent(io, untilAcknowledged, .{ &pair.client, pair.outgoing });
        errdefer pumping.cancel(io) catch {};
        var bytes: [9]u8 = undefined;
        try support.read(&pair.incoming, &bytes);
        try pumping.await(io);
        try std.testing.expectEqualStrings("recovered", &bytes);
        try std.testing.expectEqual(@as(usize, 3), Drop.fec_packets);
        try std.testing.expectEqual(@as(u64, 0), p.session.stats.timeout_retransmits);
        try std.testing.expectEqual(@as(u64, 0), p.session.stats.fast_retransmits);
        const receiver = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
        try std.testing.expectEqual(@as(u64, 1), receiver.decoder.?.stats.recovered);
        try std.testing.expectEqual(@as(usize, 0), receiver.decoder.?.retained_bytes);
    }
}
