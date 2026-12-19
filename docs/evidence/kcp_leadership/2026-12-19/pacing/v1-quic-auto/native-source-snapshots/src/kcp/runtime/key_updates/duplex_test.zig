//! Simultaneous update loss must not consume both directions' reply budgets.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");

const Hooks = struct {
    var base: *const std.Io.VTable = undefined;
    var numbers: [2]?u64 = .{ null, null };
    var retried: [2]std.atomic.Value(bool) = .{ .init(false), .init(false) };
    fn send(comptime index: usize, userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .ping and header.epoch == 1) {
                    if (numbers[index]) |number| {
                        if (number == header.packet_number) retried[index].store(true, .release);
                    } else numbers[index] = header.packet_number;
                }
                if (header.kind == .pong and header.seen_epoch == 1 and
                    (!retried[0].load(.acquire) or !retried[1].load(.acquire))) return .{ null, 1 };
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
    fn client(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        return send(0, userdata, handle, messages, flags);
    }
    fn server(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        return send(1, userdata, handle, messages, flags);
    }
};

fn transfer(conn: *support.runtime.Connection) anyerror!void {
    for (1..5) |i| {
        try conn.sendDatagramWithTimeout(&.{@as(u8, @intCast(i))}, .fromSeconds(3));
        var bytes: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try conn.readDatagramWithTimeout(&bytes, .fromSeconds(3)));
        try std.testing.expectEqual(@as(u8, @intCast(i)), bytes[0]);
    }
}

test "simultaneous OOB updates recover after both confirmation budgets are exhausted" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(false, true, true));
    defer pair.deinit();
    Hooks.base = io.vtable;
    Hooks.numbers = .{ null, null };
    for (&Hooks.retried) |*value| value.store(false, .release);
    var client_table = io.vtable.*;
    client_table.netSend = Hooks.client;
    var server_table = io.vtable.*;
    server_table.netSend = Hooks.server;
    pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &client_table };
    pair.server.impl.socket.io = .{ .userdata = io.userdata, .vtable = &server_table };
    for ([_]*support.runtime.Connection{ &pair.outgoing, &pair.incoming }) |conn| {
        var guard = conn.owner.lock();
        defer guard.unlock();
        const peer = try conn.owner.peerInstance(conn.id, conn.instance);
        peer.keys.limits.packets = 4;
        peer.keys.epoch_packets = 4;
    }
    // Both initial probes carry seen_epoch=0 before either side receives data.
    try pair.outgoing.sendDatagramWithTimeout(&.{0}, .fromSeconds(1));
    try pair.incoming.sendDatagramWithTimeout(&.{0}, .fromSeconds(1));
    var client_pump = try std.Io.concurrent(io, support.runtime.Endpoint.run, .{&pair.client});
    defer client_pump.cancel(io) catch {};
    var server_pump = try std.Io.concurrent(io, support.runtime.Endpoint.run, .{&pair.server});
    defer server_pump.cancel(io) catch {};
    var first: [1]u8 = undefined;
    _ = try pair.outgoing.readDatagramWithTimeout(&first, .fromSeconds(1));
    _ = try pair.incoming.readDatagramWithTimeout(&first, .fromSeconds(1));
    var outgoing = try std.Io.concurrent(io, transfer, .{&pair.outgoing});
    defer outgoing.cancel(io) catch {};
    var incoming = try std.Io.concurrent(io, transfer, .{&pair.incoming});
    defer incoming.cancel(io) catch {};
    try outgoing.await(io);
    try incoming.await(io);
    try std.testing.expect(Hooks.retried[0].load(.acquire) and Hooks.retried[1].load(.acquire));
    try std.testing.expectEqual(@as(u64, 5), pair.client.stats().received_oob);
    try std.testing.expectEqual(@as(u64, 5), pair.server.stats().received_oob);
}
