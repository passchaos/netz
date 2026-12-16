//! Confirmed reliable and close records do not depend on optional probe storage.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");

const DropProbe = struct {
    var base: *const std.Io.VTable = undefined;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .ping) return .{ null, 1 };
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};

fn updateRemote(pair: *support.Pair) !void {
    var guard = pair.server.impl.lock();
    defer guard.unlock();
    const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
    peer.keys.epoch_packets = peer.keys.limits.packets;
    guard.unlock();
    try pair.incoming.sendDatagramWithTimeout("remote update", .fromSeconds(1));
}

fn run(fec: bool, closing: bool) !void {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(fec, true, true));
    defer pair.deinit();
    DropProbe.base = io.vtable;
    var table = io.vtable.*;
    table.netSend = DropProbe.send;
    pair.server.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    try updateRemote(&pair);
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const queue = &sender.datagrams.?;
    const original = queue.allocator;
    defer queue.allocator = original;
    var failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = 0 });
    queue.allocator = failing.allocator();
    var bytes: [32]u8 = undefined;
    try std.testing.expectError(error.OutOfMemory, pair.outgoing.readDatagramWithTimeout(&bytes, .fromSeconds(1)));
    try std.testing.expectEqual(@as(u32, 1), sender.keys.rx.epoch);
    try std.testing.expectEqual(sender.keys.tx.epoch, sender.keys.confirmed_tx_epoch);
    try std.testing.expect(queue.readerState().key_probe == null);
    failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = 0 });
    queue.allocator = failing.allocator();
    if (closing) {
        var pump = try std.Io.concurrent(io, support.runtime.Endpoint.run, .{&pair.server});
        defer pump.cancel(io) catch {};
        const result = pair.outgoing.closeWithTimeout(.fromSeconds(1));
        queue.allocator = original;
        try result;
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        try std.testing.expect(peer.status == .draining);
        try std.testing.expect(peer.close_ack);
    } else {
        var committed: usize = 0;
        const result = pair.outgoing.writeWithDeadline("reliable", &committed, @import("../types.zig").deadline(io, .fromSeconds(1)));
        queue.allocator = original;
        try result;
        try std.testing.expectEqual(@as(usize, 8), committed);
        try support.read(&pair.incoming, bytes[0..8]);
        try std.testing.expectEqualStrings("reliable", bytes[0..8]);
    }
    try std.testing.expect(queue.readerState().key_probe == null);
}

test "confirmed ARQ write survives receive confirmation allocation failure" {
    try run(false, false);
}
test "confirmed FEC ARQ write survives receive confirmation allocation failure" {
    try run(true, false);
}
test "confirmed graceful close survives receive confirmation allocation failure" {
    try run(false, true);
}
