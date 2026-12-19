const std = @import("std");
const runtime = @import("mod.zig");
const net_runtime = @import("../../runtime.zig");
const Queue = @import("datagrams.zig").Queue;
const psk = [_]u8{0x42} ** 32;
test "owned datagrams obey count bytes and FIFO bounds including empty messages" {
    var queue = try Queue.init(std.testing.allocator, 2, 5);
    defer queue.deinit();
    try std.testing.expect(try queue.push("abc"));
    try std.testing.expect(!try queue.push("def"));
    try std.testing.expect(try queue.push("de"));
    try std.testing.expect(!try queue.push(""));
    try std.testing.expectEqualStrings("abc", queue.peek().?);
    queue.pop();
    try std.testing.expect(try queue.push(""));
    try std.testing.expectEqualStrings("de", queue.peek().?);
    queue.pop();
    try std.testing.expectEqual(@as(usize, 0), queue.peek().?.len);
    queue.pop();
    try std.testing.expectEqual(@as(usize, 0), queue.len);
    try std.testing.expectEqual(@as(usize, 0), queue.bytes);
}
fn allocateQueue(allocator: std.mem.Allocator) !void {
    var queue = try Queue.init(allocator, 2, 128);
    defer queue.deinit();
    _ = try queue.push("first");
    _ = try queue.push("second");
}
test "every datagram queue allocation failure releases ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocateQueue, .{});
}
fn accept(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(5));
}
fn echo(endpoint: *runtime.Endpoint) anyerror!void {
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(5));
    defer conn.abort();
    var message: [128]u8 = undefined;
    for (0..2) |_| {
        const len = try conn.readDatagramWithTimeout(&message, .fromSeconds(5));
        try conn.sendDatagramWithTimeout(message[0..len], .fromSeconds(5));
    }
    _ = try conn.sendWithTimeout("ok", .fromSeconds(5));
    try conn.closeWithTimeout(.fromSeconds(5));
}
fn readStream(conn: *runtime.Connection) anyerror!void {
    var receipt: [2]u8 = undefined;
    var used: usize = 0;
    while (used < receipt.len) {
        const n = try conn.readWithTimeout(receipt[used..], .fromSeconds(5));
        if (n == 0) return error.EarlyEof;
        used += n;
    }
    try std.testing.expectEqualStrings("ok", &receipt);
}
test "negotiated encrypted datagrams overlap blocked stream reads with and without FEC" {
    inline for (.{ false, true }) |fec| {
        var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 2);
        defer backend.deinit();
        const io = backend.io();
        const options: runtime.Options = .{ .psk = psk, .parameters = .{ .datagrams = true, .fec_data = if (fec) 3 else 0, .fec_parity = if (fec) 2 else 0 } };
        var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer listener.deinit();
        var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer client.deinit();
        var server = try std.Io.concurrent(io, echo, .{&listener});
        defer server.cancel(io) catch {};
        var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
        defer conn.abort();
        try std.testing.expectEqual(@as(usize, 1280 - 33), conn.maxDatagramSize());
        var oversized: [1280 - 33 + 1]u8 = @splat(1);
        try std.testing.expectError(error.DatagramTooLarge, conn.sendDatagramWithTimeout(&oversized, .fromSeconds(1)));
        var reader = try std.Io.concurrent(io, readStream, .{&conn});
        defer reader.cancel(io) catch {};
        try conn.sendDatagramWithTimeout("out of band", .fromSeconds(5));
        try conn.sendDatagramWithTimeout("", .fromSeconds(5));
        var short: [1]u8 = undefined;
        try std.testing.expectError(error.BufferTooSmall, conn.readDatagramWithTimeout(&short, .fromSeconds(5)));
        var message: [128]u8 = undefined;
        const n = try conn.readDatagramWithTimeout(&message, .fromSeconds(5));
        try std.testing.expectEqualStrings("out of band", message[0..n]);
        try std.testing.expectEqual(@as(usize, 0), try conn.readDatagramWithTimeout(&.{}, .fromSeconds(5)));
        try reader.await(io);
        try conn.closeWithTimeout(.fromSeconds(5));
        try server.await(io);
        try std.testing.expectEqual(@as(u64, 2), client.stats().received_oob);
        try std.testing.expectEqual(@as(u64, 2), listener.stats().received_oob);
        try std.testing.expectEqual(@as(u64, 0), listener.stats().dropped_oob);
    }
}
test "optional datagrams stay disabled unless both authenticated peers support them" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = .{ .datagrams = true } });
    defer client.deinit();
    var accepted = try std.Io.concurrent(io, accept, .{&listener});
    defer if (accepted.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer conn.abort();
    var server_conn = try accepted.await(io);
    defer server_conn.abort();
    try std.testing.expectEqual(@as(usize, 0), conn.maxDatagramSize());
    try std.testing.expectEqual(@as(usize, 0), server_conn.maxDatagramSize());
    try std.testing.expectError(error.DatagramsUnsupported, conn.sendDatagramWithTimeout("x", .fromSeconds(1)));
}
test "compact datagrams use the full authenticated wire capacity with FEC on and off" {
    inline for (.{ false, true }) |fec| {
        var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 2);
        defer backend.deinit();
        const io = backend.io();
        const options: runtime.Options = .{ .psk = psk, .parameters = .{ .datagrams = true, .fec_data = if (fec) 3 else 0, .fec_parity = if (fec) 2 else 0 } };
        var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer listener.deinit();
        var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer client.deinit();
        var server = try std.Io.concurrent(io, echoOne, .{&listener});
        defer server.cancel(io) catch {};
        var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
        defer conn.abort();
        try std.testing.expectEqual(@as(usize, 1280 - 33), conn.maxDatagramSize());
        const payload = [_]u8{0x5c} ** (1280 - 33);
        const before = client.stats().sent_bytes;
        try conn.sendDatagramWithTimeout(&payload, .fromSeconds(5));
        try std.testing.expectEqual(before + 1280, client.stats().sent_bytes);
        var echoed: [1280]u8 = undefined;
        const n = try conn.readDatagramWithTimeout(&echoed, .fromSeconds(5));
        try std.testing.expectEqual(payload.len, n);
        try std.testing.expectEqualSlices(u8, &payload, echoed[0..n]);
        try conn.closeWithTimeout(.fromSeconds(5));
        try server.await(io);
    }
}
fn echoOne(endpoint: *runtime.Endpoint) anyerror!void {
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(5));
    defer conn.abort();
    var message: [1280]u8 = undefined;
    const len = try conn.readDatagramWithTimeout(&message, .fromSeconds(5));
    try std.testing.expectEqual(@as(usize, 1280 - 33), len);
    try conn.sendDatagramWithTimeout(message[0..len], .fromSeconds(5));
    try conn.closeWithTimeout(.fromSeconds(5));
}
test "datagram capacity follows negotiated compact or legacy authenticated header format" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const parameters: @import("../handshake/mod.zig").wire.Parameters = .{ .datagrams = true };
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = parameters });
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, false);
    try std.testing.expectEqual(@as(usize, 1280 - 44), @import("datagrams.zig").capacity(peer));
    peer.keys.compact_tx = true;
    try std.testing.expectEqual(@as(usize, 1280 - 33), @import("datagrams.zig").capacity(peer));
    peer.keys.connection_id = @import("../crypto/wire.zig").connection_id_limit;
    try std.testing.expectEqual(@as(usize, 1280 - 44), @import("datagrams.zig").capacity(peer));
}
test "tampered replayed and overflowing encrypted datagrams never enter application queue" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options: runtime.Options = .{ .psk = psk, .parameters = .{ .datagrams = true }, .max_queued_datagrams = 1, .max_queued_datagram_bytes = 16 };
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var accepted = try std.Io.concurrent(io, accept, .{&listener});
    defer if (accepted.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer conn.abort();
    var server_conn = try accepted.await(io);
    defer server_conn.abort();
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    const received_target = listener.stats().received_datagrams + 4;
    {
        var guard = try client.impl.lockBefore(deadline);
        defer guard.unlock();
        const peer = try client.impl.peer(conn.id);
        const packet = try peer.keys.seal(peer.out, .oob, "valid");
        var bad: [1280]u8 = undefined;
        @memcpy(bad[0..packet.len], packet);
        bad[packet.len - 1] ^= 1;
        try client.impl.send(listener.address(), bad[0..packet.len]);
        try client.impl.send(listener.address(), packet);
        try client.impl.send(listener.address(), packet);
    }
    try conn.sendDatagramWithTimeout("overflow", .fromSeconds(5));
    while (listener.stats().received_datagrams < received_target) _ = try listener.poll(deadline);
    var out: [16]u8 = undefined;
    const n = try server_conn.readDatagramWithTimeout(&out, .fromSeconds(5));
    try std.testing.expectEqualStrings("valid", out[0..n]);
    try std.testing.expectEqual(@as(u64, 1), listener.stats().received_oob);
    try std.testing.expectEqual(@as(u64, 1), listener.stats().dropped_oob);
    try std.testing.expectEqual(@as(u64, 2), listener.stats().authentication_failures);
    try std.testing.expectError(error.Timeout, server_conn.readDatagramWithTimeout(&out, .fromMilliseconds(10)));
}

test "active datagram reader with one queue slot preserves a kernel batch" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options: runtime.Options = .{ .psk = psk, .parameters = .{ .datagrams = true }, .max_queued_datagrams = 1 };
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var accepted = try std.Io.concurrent(io, accept, .{&listener});
    defer if (accepted.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer conn.abort();
    var server_conn = try accepted.await(io);
    defer server_conn.abort();
    for ([_][]const u8{ "one", "two", "three" }) |message| try conn.sendDatagramWithTimeout(message, .fromSeconds(1));
    var buffer: [16]u8 = undefined;
    for ([_][]const u8{ "one", "two", "three" }) |message| {
        const count = try server_conn.readDatagramWithTimeout(&buffer, .fromSeconds(1));
        try std.testing.expectEqualStrings(message, buffer[0..count]);
    }
    try std.testing.expectEqual(@as(u64, 3), listener.stats().received_oob);
    try std.testing.expectEqual(@as(u64, 0), listener.stats().dropped_oob);
}

fn allocatePeer(allocator: std.mem.Allocator, io: std.Io) !void {
    const parameters: @import("../handshake/mod.zig").wire.Parameters = .{ .datagrams = true, .fec_data = 3, .fec_parity = 2 };
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = parameters });
    defer endpoint.deinit();
    _ = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, false);
}
test "encrypted peer datagram FEC initialization frees every allocation failure" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocatePeer, .{backend.io()});
}
