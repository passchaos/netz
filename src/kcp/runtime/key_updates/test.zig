//! Confirmation traffic stays bounded and owns no application state.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const updates = @import("mod.zig");
const crypto = @import("../../crypto/mod.zig");

test "authenticated duplicate probes are rate limited without receive state changes" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, true));
    defer pair.deinit();
    var client_guard = pair.client.impl.lock();
    defer client_guard.unlock();
    var server_guard = pair.server.impl.lock();
    defer server_guard.unlock();
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const receiver = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
    try sender.keys.updateKeys();
    var packet: [crypto.wire.overhead]u8 = undefined;
    const sealed = try sender.keys.seal(&packet, .ping, &.{});
    _ = try receiver.keys.open(pair.server.impl.plain, sealed);
    const replay = receiver.keys.replay;
    const rx = receiver.keys.rx.epoch;
    const confirmed = receiver.keys.confirmed_tx_epoch;
    const last_rx = receiver.last_rx;
    const sent = pair.server.impl.stats.sent_datagrams;
    pair.server.impl.operation_now_ms = 1000;
    try std.testing.expect(try updates.replay(receiver, sealed));
    for (0..64) |_| try std.testing.expect(!try updates.replay(receiver, sealed));
    pair.server.impl.operation_now_ms = 1099;
    try std.testing.expect(!try updates.replay(receiver, sealed));
    pair.server.impl.operation_now_ms = 1100;
    var forged: [crypto.wire.overhead]u8 = undefined;
    @memcpy(forged[0..sealed.len], sealed);
    forged[sealed.len - 1] ^= 1;
    try std.testing.expect(!try updates.replay(receiver, forged[0..sealed.len]));
    try std.testing.expectEqual(@as(u64, 1), receiver.keys.authentication_failures);
    try std.testing.expectEqual(@as(u64, 1000), receiver.datagrams.?.readerState().last_probe_reply_ms);
    try std.testing.expect(try updates.replay(receiver, sealed));
    try std.testing.expectEqual(sent + 2, pair.server.impl.stats.sent_datagrams);
    try std.testing.expectEqualDeep(replay, receiver.keys.replay);
    try std.testing.expectEqual(rx, receiver.keys.rx.epoch);
    try std.testing.expectEqual(confirmed, receiver.keys.confirmed_tx_epoch);
    try std.testing.expectEqual(last_rx, receiver.last_rx);
    try std.testing.expectEqual(@as(usize, 0), receiver.datagrams.?.len);
    receiver.status = .draining;
    pair.server.impl.operation_now_ms = 1200;
    try std.testing.expect(!try updates.replay(receiver, sealed));
    try std.testing.expectEqual(sent + 2, pair.server.impl.stats.sent_datagrams);
}

test "lazy confirmation allocation failure preserves queued messages and key counters" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, true));
    defer pair.deinit();
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const queue = &sender.datagrams.?;
    try std.testing.expect(try queue.push("retained"));
    sender.keys.epoch_packets = sender.keys.limits.packets;
    const number = sender.keys.next_packet_number;
    const epoch = sender.keys.tx.epoch;
    var failing = std.testing.FailingAllocator.init(support.allocator, .{ .fail_index = 0 });
    const original = queue.allocator;
    queue.allocator = failing.allocator();
    const result = pair.outgoing.sendDatagramWithTimeout("pending", .fromSeconds(1));
    queue.allocator = original;
    try std.testing.expectError(error.OutOfMemory, result);
    try std.testing.expect(queue.readerState().key_probe == null);
    try std.testing.expectEqualStrings("retained", queue.peek().?);
    try std.testing.expectEqual(number, sender.keys.next_packet_number);
    try std.testing.expectEqual(epoch, sender.keys.tx.epoch);
    try std.testing.expectEqual(@as(u64, 0), pair.client.stats().sent_oob);
    try pair.outgoing.sendDatagramWithTimeout("pending", .fromSeconds(1));
    var bytes: [16]u8 = undefined;
    const count = try pair.incoming.readDatagramWithTimeout(&bytes, .fromSeconds(1));
    try std.testing.expectEqualStrings("pending", bytes[0..count]);
    try std.testing.expect(queue.readerState().key_probe != null);
    // Pair destruction also releases the successfully allocated lazy probe.
}

test "unconfirmed application traffic reserves a reply and retries its ciphertext after exhaustion" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, true));
    defer pair.deinit();
    const receiver = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
    receiver.keys.limits.packets = 4;
    receiver.keys.epoch_packets = 4;
    try pair.incoming.sendDatagramWithTimeout("first", .fromSeconds(1));
    try pair.incoming.sendDatagramWithTimeout("second", .fromSeconds(1));
    var guard = pair.server.impl.lock();
    defer guard.unlock();
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    try sender.keys.updateKeys();
    var probe: [crypto.wire.overhead]u8 = undefined;
    const sealed_probe = try sender.keys.seal(&probe, .ping, &.{});
    const number = receiver.keys.next_packet_number;
    try std.testing.expectError(error.KeyUpdatePending, receiver.send(.oob, "reserved"));
    try std.testing.expectEqual(number, receiver.keys.next_packet_number);
    _ = try receiver.keys.open(pair.server.impl.plain, sealed_probe);
    try receiver.send(.pong, &.{});
    try std.testing.expectEqual(@as(u64, 4), receiver.keys.epoch_packets);
    const reply = receiver.datagrams.?.readerState().key_probe.?;
    const exhausted = receiver.keys.next_packet_number;
    pair.server.impl.operation_now_ms += 100;
    try std.testing.expect(try updates.replay(receiver, sealed_probe));
    try std.testing.expectEqual(exhausted, receiver.keys.next_packet_number);
    try std.testing.expectEqualSlices(u8, reply.reply_packet[0..reply.reply_len], updates.cachedReply(receiver).?);
}

const FailedProbe = struct {
    var base: *const std.Io.VTable = undefined;
    var attempts: usize = 0;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .ping) {
                    attempts += 1;
                    return .{ error.SystemResources, 0 };
                }
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};

test "failed auxiliary probe preserves successful OOB output and bounded retry deadline" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(false, true, true));
    defer pair.deinit();
    FailedProbe.base = io.vtable;
    FailedProbe.attempts = 0;
    var table = io.vtable.*;
    table.netSend = FailedProbe.send;
    pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    const sender = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    sender.keys.epoch_packets = sender.keys.limits.packets;
    try pair.outgoing.sendDatagramWithTimeout("once", .fromSeconds(1));
    try std.testing.expectEqual(@as(u64, 1), pair.client.stats().sent_oob);
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const probe = sender.datagrams.?.readerState().key_probe.?;
    const number = sender.keys.next_packet_number;
    const due = probe.last_sent_ms + updates.interval_ms;
    try std.testing.expectEqual(@as(usize, 1), FailedProbe.attempts);
    try std.testing.expectEqual(due, updates.next(sender, due - 1).?);
    try updates.tick(sender, due - 1);
    try std.testing.expectEqual(@as(usize, 1), FailedProbe.attempts);
    try std.testing.expectError(error.SystemResources, updates.tick(sender, due));
    try std.testing.expectEqual(@as(usize, 2), FailedProbe.attempts);
    try std.testing.expectEqualSlices(u8, probe.packet[0..probe.packet_len], sender.datagrams.?.readerState().key_probe.?.packet[0..probe.packet_len]);
    try std.testing.expectEqual(number, sender.keys.next_packet_number);
    try std.testing.expectEqual(due + updates.interval_ms, updates.next(sender, due).?);
    guard.unlock();
    var bytes: [8]u8 = undefined;
    const count = try pair.incoming.readDatagramWithTimeout(&bytes, .fromSeconds(1));
    try std.testing.expectEqualStrings("once", bytes[0..count]);
    try std.testing.expectEqual(@as(u64, 1), pair.server.stats().received_oob);
}
