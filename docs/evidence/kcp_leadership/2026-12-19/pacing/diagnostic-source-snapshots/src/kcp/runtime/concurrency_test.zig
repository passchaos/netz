//! Real-socket concurrency and ownership regressions, including multiple CPUs.
const std = @import("std");
const runtime = @import("mod.zig");
const net_runtime = @import("../../runtime.zig");
const psk = [_]u8{0x42} ** 32;
const connections = 8;
const transfer_size = 16 * 1024;
const VoidFuture = std.Io.Future(anyerror!void);
fn echo(conn_value: runtime.Connection) anyerror!void {
    var conn = conn_value;
    defer conn.abort();
    var data: [transfer_size]u8 = undefined;
    var received: usize = 0;
    while (received < data.len) {
        const n = try conn.readWithTimeout(data[received..], .fromSeconds(10));
        if (n == 0) return error.EarlyEof;
        received += n;
    }
    _ = try conn.sendWithTimeout(&data, .fromSeconds(10));
    try conn.closeWithTimeout(.fromSeconds(10));
}
fn manyServer(endpoint: *runtime.Endpoint) anyerror!void {
    var futures: [connections]VoidFuture = undefined;
    var count: usize = 0;
    defer for (futures[0..count]) |*future| future.cancel(endpoint.impl.io) catch {};
    while (count < connections) : (count += 1) {
        var conn = try endpoint.acceptWithTimeout(.fromSeconds(10));
        futures[count] = std.Io.concurrent(endpoint.impl.io, echo, .{conn}) catch |err| {
            conn.abort();
            return err;
        };
    }
    for (&futures) |*future| try future.await(endpoint.impl.io);
}
fn manyClient(endpoint: *runtime.Endpoint, address: std.Io.net.IpAddress, index: u8) anyerror!void {
    var conn = try endpoint.connectWithTimeout(address, .fromSeconds(10));
    defer conn.abort();
    var data: [transfer_size]u8 = undefined;
    for (&data, 0..) |*b, offset| b.* = @as(u8, @truncate(offset)) +% index;
    _ = try conn.sendWithTimeout(&data, .fromSeconds(10));
    var output: [transfer_size]u8 = undefined;
    var received: usize = 0;
    while (received < output.len) {
        const n = try conn.readWithTimeout(output[received..], .fromSeconds(10));
        if (n == 0) return error.EarlyEof;
        received += n;
    }
    try std.testing.expectEqualSlices(u8, &data, &output);
    try conn.closeWithTimeout(.fromSeconds(10));
}
test "shared UDP endpoints preserve admissions and concurrent connections on one and four executors" {
    inline for (.{ 1, 4 }) |executors| {
        var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, executors);
        defer backend.deinit();
        const io = backend.io();
        const options: runtime.Options = .{ .psk = psk, .max_send_segments = 2, .send_window = 8, .congestion_control = false, .parameters = .{ .receive_window = 128, .fec_data = 3, .fec_parity = 2 } };
        var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer listener.deinit();
        var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer client.deinit();
        var server = try std.Io.concurrent(io, manyServer, .{&listener});
        defer server.cancel(io) catch {};
        var futures: [connections]VoidFuture = undefined;
        var count: usize = 0;
        defer for (futures[0..count]) |*future| future.cancel(io) catch {};
        while (count < futures.len) : (count += 1) futures[count] = try std.Io.concurrent(io, manyClient, .{ &client, listener.address(), @as(u8, @intCast(count)) });
        for (&futures) |*future| try future.await(io);
        try server.await(io);
        try std.testing.expectEqual(@as(u64, connections), listener.stats().accepted);
        try std.testing.expectEqual(@as(usize, 0), listener.impl.accepted.items.len);
        try std.testing.expectEqual(@as(usize, 0), client.impl.pending.count());
    }
}

fn accept(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(10));
}
fn readBlocked(conn: *runtime.Connection) anyerror!void {
    var byte: [1]u8 = undefined;
    _ = try conn.readWithTimeout(&byte, .fromSeconds(10));
}
fn awaitReceive(endpoint: *runtime.Endpoint) !void {
    const until = std.Io.Clock.Timestamp.fromNow(endpoint.impl.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (endpoint.impl.receive_mutex.tryLock()) {
        endpoint.impl.receive_mutex.unlock(endpoint.impl.io);
        if (std.Io.Clock.awake.now(endpoint.impl.io).nanoseconds >= until.raw.nanoseconds) return error.ReaderNeverStarted;
        try std.Io.sleep(endpoint.impl.io, .fromMilliseconds(1), .awake);
    }
}
test "abort wakes a blocked read and cancellation releases shared receive ownership" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer listener.deinit();
    var cancelled = try std.Io.concurrent(io, accept, .{&listener});
    defer if (cancelled.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    try awaitReceive(&listener);
    try std.testing.expectError(error.Canceled, cancelled.cancel(io));
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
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
    var reader = try std.Io.concurrent(io, readBlocked, .{&conn});
    defer reader.cancel(io) catch {};
    try awaitReceive(&client);
    conn.abort();
    try std.testing.expectError(error.ConnectionClosed, reader.await(io));
}
test "shutdown wakes accept and concurrent pending connect without dangling client state" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var accepting = try std.Io.concurrent(io, accept, .{&endpoint});
    defer if (accepting.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    try awaitReceive(&endpoint);
    var blackhole = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer blackhole.deinit();
    const Connect = struct {
        fn run(ep: *runtime.Endpoint, address: std.Io.net.IpAddress) anyerror!runtime.Connection {
            return ep.connectWithTimeout(address, .fromSeconds(10));
        }
    };
    var connecting = try std.Io.concurrent(io, Connect.run, .{ &endpoint, blackhole.address() });
    defer if (connecting.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    const until = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        var guard = endpoint.impl.lock();
        const pending = endpoint.impl.pending.count();
        guard.unlock();
        if (pending == 1) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= until.raw.nanoseconds) return error.ConnectNeverStarted;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
    endpoint.shutdown();
    endpoint.shutdown();
    try std.testing.expectError(error.EndpointClosed, connecting.await(io));
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.pending.count());
    try std.testing.expectError(error.EndpointClosed, accepting.await(io));
    try std.testing.expectError(error.EndpointClosed, endpoint.connectWithTimeout(.{ .ip4 = .loopback(1) }, .fromSeconds(1)));
}

const messages = 12;
fn writeMessages(conn: *runtime.Connection, writer: u8) anyerror!void {
    for (0..messages) |sequence| {
        var message: [512]u8 = @splat(writer);
        message[1] = @intCast(sequence);
        const n = conn.sendWithTimeout(&message, .fromSeconds(10)) catch |err| {
            var guard = conn.owner.lock();
            defer guard.unlock();
            const p = conn.owner.peers.get(conn.id);
            std.debug.print("writer {d} sequence {d}: {s}; generation={d} peer={any}\n", .{ writer, sequence, @errorName(err), conn.owner.generation, if (p) |peer| peer.status else null });
            return err;
        };
        try std.testing.expectEqual(message.len, n);
    }
}
fn messageServer(endpoint: *runtime.Endpoint) anyerror!void {
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(10));
    defer conn.abort();
    var seen: [2][messages]bool = @splat(@splat(false));
    for (0..2 * messages) |_| {
        var message: [512]u8 = undefined;
        try std.testing.expectEqual(message.len, try conn.readWithTimeout(&message, .fromSeconds(10)));
        try std.testing.expect(message[0] < 2 and message[1] < messages);
        try std.testing.expect(!seen[message[0]][message[1]]);
        seen[message[0]][message[1]] = true;
        for (message[2..]) |b| try std.testing.expectEqual(message[0], b);
    }
    _ = try conn.sendWithTimeout("!", .fromSeconds(10));
    try conn.closeWithTimeout(.fromSeconds(10));
}
fn readReceipt(conn: *runtime.Connection) anyerror!void {
    var receipt: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try conn.readWithTimeout(&receipt, .fromSeconds(10)));
    try std.testing.expectEqual(@as(u8, '!'), receipt[0]);
}
test "one connection supports blocked reader and two concurrent atomic message writers" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 4);
    defer backend.deinit();
    const io = backend.io();
    const options: runtime.Options = .{ .psk = psk, .parameters = .{ .stream = false }, .max_send_segments = 1, .congestion_control = false };
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var server = try std.Io.concurrent(io, messageServer, .{&listener});
    defer server.cancel(io) catch {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(10));
    defer conn.abort();
    var reader = try std.Io.concurrent(io, readReceipt, .{&conn});
    defer reader.cancel(io) catch {};
    try awaitReceive(&client);
    var first = try std.Io.concurrent(io, writeMessages, .{ &conn, @as(u8, 0) });
    defer first.cancel(io) catch {};
    var second = try std.Io.concurrent(io, writeMessages, .{ &conn, @as(u8, 1) });
    defer second.cancel(io) catch {};
    try first.await(io);
    try second.await(io);
    try reader.await(io);
    try conn.closeWithTimeout(.fromSeconds(10));
    try server.await(io);
}

test "application-owned endpoint pump services ACK timers while connection callers are idle" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer client.deinit();
    var server_pump = try std.Io.concurrent(io, runtime.Endpoint.run, .{&listener});
    defer server_pump.cancel(io) catch {};
    var client_pump = try std.Io.concurrent(io, runtime.Endpoint.run, .{&client});
    defer client_pump.cancel(io) catch {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer conn.abort();
    var server_conn = try listener.acceptWithTimeout(.fromSeconds(5));
    defer server_conn.abort();
    _ = try conn.sendWithTimeout("timers without application polling", .fromSeconds(5));
    const until = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        var guard = client.impl.lock();
        const pending = (try client.impl.peer(conn.id)).session.pendingSend();
        guard.unlock();
        if (pending == 0) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= until.raw.nanoseconds) return error.AckNotServiced;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
    var message: [64]u8 = undefined;
    const n = try server_conn.readWithTimeout(&message, .fromSeconds(5));
    try std.testing.expectEqualStrings("timers without application polling", message[0..n]);
    client.shutdown();
    listener.shutdown();
    try client_pump.await(io);
    try server_pump.await(io);
}
