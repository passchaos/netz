const std = @import("std");
const runtime = @import("mod.zig");
const net_runtime = @import("../../runtime.zig");
const crypto = @import("../crypto/mod.zig");
const psk = [_]u8{0x42} ** 32;
const DropPong = struct {
    var base: *const std.Io.VTable = undefined;
    var remaining: usize = 0;
    var dropped: usize = 0;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (remaining > 0 and messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .pong) {
                    remaining -= 1;
                    dropped += 1;
                    return .{ null, 1 };
                }
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};
fn echo(endpoint: *runtime.Endpoint) anyerror!void {
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(3));
    defer conn.abort();
    var bytes: [64]u8 = undefined;
    const len = try conn.readWithTimeout(&bytes, .fromSeconds(3));
    _ = try conn.sendWithTimeout(bytes[0..len], .fromSeconds(3));
    try conn.closeWithTimeout(.fromSeconds(3));
}
fn verify(conn: *runtime.Connection) !void {
    const message = "handshake retry";
    _ = try conn.sendWithTimeout(message, .fromSeconds(3));
    var bytes: [message.len]u8 = undefined;
    var used: usize = 0;
    while (used < bytes.len) used += try conn.readWithTimeout(bytes[used..], .fromSeconds(3));
    try std.testing.expectEqualStrings(message, &bytes);
    try conn.closeWithTimeout(.fromSeconds(3));
}
fn connect(endpoint: *runtime.Endpoint, address: std.Io.net.IpAddress) anyerror!runtime.Connection {
    return endpoint.connectWithTimeout(address, .fromSeconds(3));
}
test "lost first encrypted confirmation retries without duplicate admission" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer client.deinit();
    DropPong.base = io.vtable;
    DropPong.remaining = 1;
    DropPong.dropped = 0;
    var table = io.vtable.*;
    table.netSend = DropPong.send;
    listener.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    var server = try std.Io.concurrent(io, echo, .{&listener});
    defer server.cancel(io) catch {};
    var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(3));
    defer conn.abort();
    try verify(&conn);
    try server.await(io);
    try std.testing.expectEqual(@as(usize, 1), DropPong.dropped);
    try std.testing.expectEqual(@as(u64, 1), listener.stats().accepted);
}
test "server restart during provisional connect refreshes handshake keys within deadline" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    var listener_alive = true;
    defer if (listener_alive) listener.deinit();
    const address = listener.address();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer client.deinit();
    DropPong.base = io.vtable;
    DropPong.remaining = 100;
    DropPong.dropped = 0;
    var table = io.vtable.*;
    table.netSend = DropPong.send;
    listener.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    var pending = try std.Io.concurrent(io, connect, .{ &client, address });
    defer if (pending.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var admitted = try listener.acceptWithTimeout(.fromSeconds(3));
    const old_nonce = (try listener.impl.peer(admitted.id)).accepted[104..136].*;
    admitted.abort();
    listener.deinit();
    listener_alive = false;
    var restarted = try runtime.Endpoint.bind(std.testing.allocator, io, address, .{ .psk = psk });
    defer restarted.deinit();
    var server = try std.Io.concurrent(io, echo, .{&restarted});
    defer server.cancel(io) catch {};
    var conn = try pending.await(io);
    defer conn.abort();
    const new_nonce = (try restarted.impl.peer(conn.id)).accepted[104..136].*;
    try std.testing.expect(!std.mem.eql(u8, &old_nonce, &new_nonce));
    try verify(&conn);
    try server.await(io);
    try std.testing.expectEqual(@as(u64, 1), restarted.stats().accepted);
    try std.testing.expectEqual(@as(usize, 0), client.impl.pending.count());
}
