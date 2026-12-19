//! Real UDP key confirmation loss must not permanently stop unidirectional OOB.
const std = @import("std");
const support = @import("rates/test_support.zig");
const runtime = support.runtime;
const crypto = @import("../crypto/mod.zig");
const Hooks = struct {
    var base: *const std.Io.VTable = undefined;
    var retry_seen: std.atomic.Value(bool) = .init(false);
    var dropped: std.atomic.Value(u32) = .init(0);
    var first: [crypto.wire.overhead]u8 = undefined;
    var first_len: usize = 0;
    var first_number: ?u64 = null;
    var same_ciphertext: bool = true;
    fn sendClient(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .ping and header.epoch == 1 and bytes.len == crypto.wire.overheadFor(header.compact)) {
                    if (first_number) |number| {
                        if (number == header.packet_number) {
                            same_ciphertext = same_ciphertext and first_len == bytes.len and std.mem.eql(u8, first[0..first_len], bytes);
                            retry_seen.store(true, .release);
                        }
                    } else {
                        first_number = header.packet_number;
                        first_len = bytes.len;
                        @memcpy(first[0..bytes.len], bytes);
                    }
                }
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
    fn sendServer(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .pong and header.seen_epoch == 1 and !retry_seen.load(.acquire)) {
                    _ = dropped.fetchAdd(1, .monotonic);
                    return .{ null, 1 };
                }
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};
fn readMessages(conn: *runtime.Connection) anyerror!void {
    for (0..8) |i| {
        var bytes: [1]u8 = undefined;
        const n = try conn.readDatagramWithTimeout(&bytes, .fromSeconds(3));
        try std.testing.expectEqual(@as(usize, 1), n);
        try std.testing.expectEqual(@as(u8, @intCast(i)), bytes[0]);
    }
}
test "OOB key updates retry lost confirmations without new nonces or duplicate delivery" {
    for ([_]u8{ 1, 4 }) |executors| {
        var backend = try support.Backend.initWithExecutors(support.allocator, executors);
        defer backend.deinit();
        const io = backend.io();
        var pair = try support.Pair.init(io, support.options(false, true, true));
        defer pair.deinit();
        Hooks.base = io.vtable;
        Hooks.retry_seen.store(false, .release);
        Hooks.dropped.store(0, .release);
        Hooks.first_number = null;
        Hooks.same_ciphertext = true;
        var client_table = io.vtable.*;
        client_table.netSend = Hooks.sendClient;
        var server_table = io.vtable.*;
        server_table.netSend = Hooks.sendServer;
        pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &client_table };
        pair.server.impl.socket.io = .{ .userdata = io.userdata, .vtable = &server_table };
        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            peer.keys.limits.packets = 4;
            peer.keys.epoch_packets = 4;
        }
        var client_pump = try std.Io.concurrent(io, runtime.Endpoint.run, .{&pair.client});
        defer client_pump.cancel(io) catch {};
        var server_pump = try std.Io.concurrent(io, runtime.Endpoint.run, .{&pair.server});
        defer server_pump.cancel(io) catch {};
        var reading = try std.Io.concurrent(io, readMessages, .{&pair.incoming});
        defer reading.cancel(io) catch {};
        for (0..8) |i| pair.outgoing.sendDatagramWithTimeout(&.{@as(u8, @intCast(i))}, .fromSeconds(3)) catch |err| {
            std.debug.print("OOB message {d}: {s}; dropped confirmations={d}\n", .{ i, @errorName(err), Hooks.dropped.load(.acquire) });
            return err;
        };
        try reading.await(io);
        try std.testing.expect(Hooks.retry_seen.load(.acquire) and Hooks.same_ciphertext);
        try std.testing.expect(Hooks.dropped.load(.acquire) >= 2);
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        try std.testing.expect(peer.keys.tx.epoch >= 2);
        try std.testing.expectEqual(@as(u64, 8), pair.server.stats().received_oob);
    }
}
