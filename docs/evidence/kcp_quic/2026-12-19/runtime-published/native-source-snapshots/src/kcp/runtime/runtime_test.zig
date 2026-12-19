const std = @import("std");
const net_runtime = @import("../../runtime.zig");
const runtime = @import("mod.zig");
const psk = [_]u8{0x42} ** 32;
fn server(endpoint: *runtime.Endpoint, fec: bool) !void {
    _ = fec;
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(5));
    defer conn.abort();
    var bytes: [256]u8 = undefined;
    const n = try conn.readWithTimeout(&bytes, .fromSeconds(5));
    if (n == 0) return error.EmptyData;
    _ = try conn.sendWithTimeout(bytes[0..n], .fromSeconds(5));
    const until = std.Io.Clock.Timestamp.fromNow(endpoint.impl.io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    while (true) {
        if (try endpoint.poll(until)) |event| {
            switch (event) {
                .closed => return,
                else => {},
            }
        }
    }
}
test "real UDP authenticated connect echo and close with and without FEC" {
    const allocator = std.testing.allocator;
    var backend = try net_runtime.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    inline for (.{ false, true }) |fec| {
        const params = @import("../handshake/mod.zig").wire.Parameters{ .fec_data = if (fec) 3 else 0, .fec_parity = if (fec) 2 else 0 };
        var listener = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = params });
        defer listener.deinit();
        var client = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = params });
        defer client.deinit();
        var future = try std.Io.concurrent(io, server, .{ &listener, fec });
        defer future.cancel(io) catch {};
        var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
        defer conn.abort();
        const message = "authenticated KCP UDP";
        _ = try conn.sendWithTimeout(message, .fromSeconds(5));
        var output: [message.len]u8 = undefined;
        var used: usize = 0;
        while (used < output.len) used += try conn.readWithTimeout(output[used..], .fromSeconds(5));
        try std.testing.expectEqualStrings(message, &output);
        try conn.closeWithTimeout(.fromSeconds(5));
        try future.await(io);
        try std.testing.expect(listener.stats().accepted > 0);
    }
}

fn bulkServer(endpoint: *runtime.Endpoint, total: usize) !void {
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(5));
    defer conn.abort();
    var bytes: [4096]u8 = undefined;
    var received: usize = 0;
    while (received < total) {
        const count = try conn.readWithTimeout(bytes[0..@min(bytes.len, total - received)], .fromSeconds(5));
        if (count == 0) return error.EarlyEof;
        for (bytes[0..count], 0..) |byte, index| try std.testing.expectEqual(@as(u8, @truncate(received + index)), byte);
        received += count;
    }
    var receipt: [8]u8 = undefined;
    std.mem.writeInt(u64, &receipt, received, .little);
    _ = try conn.sendWithTimeout(&receipt, .fromSeconds(5));
    const until = std.Io.Clock.Timestamp.fromNow(endpoint.impl.io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    while (true) {
        if (try endpoint.poll(until)) |event| {
            switch (event) {
                .closed => return,
                else => {},
            }
        }
    }
}
test "UDP streaming preserves large writes with a one-segment queue" {
    const allocator = std.testing.allocator;
    var backend = try net_runtime.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .congestion_control = false });
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_send_segments = 1, .congestion_control = false });
    defer client.deinit();
    const total = 32768;
    var future = try std.Io.concurrent(io, bulkServer, .{ &listener, total });
    defer future.cancel(io) catch {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer conn.abort();
    var bytes: [total]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = @truncate(i);
    var committed: usize = 0;
    try conn.writeWithDeadline(&bytes, &committed, .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) }));
    try std.testing.expectEqual(@as(usize, total), committed);
    var receipt: [8]u8 = undefined;
    var used: usize = 0;
    while (used < receipt.len) used += try conn.readWithTimeout(receipt[used..], .fromSeconds(5));
    try std.testing.expectEqual(@as(u64, total), std.mem.readInt(u64, &receipt, .little));
    try conn.closeWithTimeout(.fromSeconds(5));
    try future.await(io);
}
fn rejectServer(endpoint: *runtime.Endpoint) !void {
    const deadline = std.Io.Clock.Timestamp.fromNow(endpoint.impl.io, .{ .clock = .awake, .raw = .fromMilliseconds(250) });
    while (true) {
        _ = endpoint.poll(deadline) catch |err| switch (err) {
            error.Timeout => return,
            else => return err,
        };
    }
}
test "wrong PSK cannot allocate a server connection and client deadline expires" {
    const allocator = std.testing.allocator;
    var backend = try net_runtime.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = [_]u8{0x43} ** 32 });
    defer client.deinit();
    var future = try std.Io.concurrent(io, rejectServer, .{&listener});
    defer future.cancel(io) catch {};
    try std.testing.expectError(error.Timeout, client.connectWithTimeout(listener.address(), .fromMilliseconds(100)));
    try future.await(io);
    try std.testing.expectEqual(@as(usize, 0), listener.impl.peers.count());
    try std.testing.expect(listener.stats().invalid_packets > 0);
}

test "remote close cannot discard queued local application bytes" {
    const allocator = std.testing.allocator;
    var backend = try net_runtime.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var peer: @import("peer.zig").Peer = undefined;
    try peer.init(endpoint.impl, 42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    defer peer.deinit();
    try peer.session.send("pending");
    peer.tx_bytes = 7;
    peer.remote_final = 0;
    try std.testing.expect(!try peer.finishRemote());
    try std.testing.expectEqual(@as(usize, 1), peer.session.pendingSend());
    try std.testing.expectEqual(@import("types.zig").Status.active, peer.status);
}
