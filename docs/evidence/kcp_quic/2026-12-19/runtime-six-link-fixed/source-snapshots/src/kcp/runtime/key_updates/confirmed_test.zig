//! Already-confirmed OOB output does not need optional confirmation storage.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");

test "confirmed OOB send survives optional cache allocation pressure after receive key update" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, true));
    defer pair.deinit();
    {
        var client_guard = pair.client.impl.lock();
        defer client_guard.unlock();
        var server_guard = pair.server.impl.lock();
        defer server_guard.unlock();
        const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const receiver = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
        try sender.keys.updateKeys();
        try receiver.keys.updateKeys();
        var packet: [crypto.wire.overhead]u8 = undefined;
        _ = try receiver.keys.open(pair.server.impl.plain, try sender.keys.seal(&packet, .pong, &.{}));
        _ = try sender.keys.open(pair.client.impl.plain, try receiver.keys.seal(&packet, .pong, &.{}));
        try std.testing.expectEqual(@as(u16, 1), sender.keys.rx.epoch);
        try std.testing.expectEqual(sender.keys.tx.epoch, sender.keys.confirmed_tx_epoch);
        try std.testing.expect(sender.datagrams.?.readerState().key_probe == null);
    }
    // No owned pumps run; this peer remains stable throughout the send.
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    var failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = 0 });
    const original = sender.datagrams.?.allocator;
    sender.datagrams.?.allocator = failing.allocator();
    const number = sender.keys.next_packet_number;
    const result = pair.outgoing.sendDatagramWithTimeout("confirmed", .fromSeconds(1));
    sender.datagrams.?.allocator = original;
    try result;
    try std.testing.expect(sender.datagrams.?.readerState().key_probe == null);
    try std.testing.expectEqual(number + 1, sender.keys.next_packet_number);
    try std.testing.expectEqual(@as(u64, 1), pair.client.stats().sent_oob);
    var bytes: [16]u8 = undefined;
    const count = try pair.incoming.readDatagramWithTimeout(&bytes, .fromSeconds(1));
    try std.testing.expectEqualStrings("confirmed", bytes[0..count]);
}

test "public OOB send recovers after receive update confirmation allocation fails" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, true));
    defer pair.deinit();
    {
        var guard = pair.server.impl.lock();
        defer guard.unlock();
        const receiver = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
        receiver.keys.epoch_packets = receiver.keys.limits.packets;
    }
    try pair.incoming.sendDatagramWithTimeout("remote update", .fromSeconds(1));
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const queue = &sender.datagrams.?;
    const original = queue.allocator;
    defer queue.allocator = original;
    var failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = 0 });
    queue.allocator = failing.allocator();
    var bytes: [32]u8 = undefined;
    try std.testing.expectError(error.OutOfMemory, pair.outgoing.readDatagramWithTimeout(&bytes, .fromSeconds(1)));
    try std.testing.expectEqual(@as(u16, 1), sender.keys.rx.epoch);
    try std.testing.expectEqual(@as(u16, 0), sender.keys.tx.epoch);
    try std.testing.expectEqual(sender.keys.tx.epoch, sender.keys.confirmed_tx_epoch);
    try std.testing.expect(queue.readerState().key_probe == null);
    // Keep confirmation allocation unavailable for the following public send.
    failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = 0 });
    queue.allocator = failing.allocator();
    const result = pair.outgoing.sendDatagramWithTimeout("still sending", .fromSeconds(1));
    queue.allocator = original;
    try result;
    try std.testing.expect(queue.readerState().key_probe == null);
    const count = try pair.incoming.readDatagramWithTimeout(&bytes, .fromSeconds(1));
    try std.testing.expectEqualStrings("still sending", bytes[0..count]);
    try std.testing.expectEqual(@as(u64, 1), pair.client.stats().sent_oob);
    try std.testing.expectEqual(@as(u64, 1), pair.server.stats().received_oob);
}
