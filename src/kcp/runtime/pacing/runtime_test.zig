//! Drive real encrypted UDP, paced FEC, key changes and peer-local cancellation.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const types = @import("../types.zig");
const pacing = @import("mod.zig");
const crypto = @import("../../crypto/mod.zig");
const Transfer = struct {
    connection: *support.runtime.Connection,
    payload: []const u8,
    pub fn run(self: *Transfer) anyerror!void {
        var writer: support.Write = .{ .connection = self.connection, .bytes = self.payload };
        try writer.run();
        if (writer.committed != self.payload.len) return error.PartialWrite;
        var receipt: [1]u8 = undefined;
        try support.read(self.connection, &receipt);
        if (receipt[0] != 0x55) return error.BadReceipt;
    }
};
test "pacing delivers encrypted bulk and FEC across key updates within its wire budget" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |fec| {
        var options = support.options(fec, true, true);
        options.congestion_control = true;
        options.congestion_startup = .{ .initial_window = 10, .slow_start_threshold = 128 };
        options.pacing = .{ .enabled = true, .max_bytes_per_second = 1_250_000 };
        var pair = try support.Pair.init(backend.io(), options);
        defer pair.deinit();
        var initial: u64 = 0;
        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            peer.keys.limits.packets = 8;
            initial = peer.pacer.?.charged_bytes;
        }
        const payload = [_]u8{17} ** 65_536;
        var transfer: Transfer = .{ .connection = &pair.outgoing, .payload = &payload };
        const started = types.nowNs(backend.io());
        var task = try std.Io.concurrent(backend.io(), Transfer.run, .{&transfer});
        errdefer task.cancel(backend.io()) catch {};
        var received: [payload.len]u8 = undefined;
        try support.read(&pair.incoming, &received);
        try std.testing.expectEqualSlices(u8, &payload, &received);
        try std.testing.expectEqual(@as(usize, 1), try pair.incoming.sendWithTimeout(&.{0x55}, .fromSeconds(5)));
        try task.await(backend.io());
        const finished = types.nowNs(backend.io());
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const paced = peer.pacer.?;
        try std.testing.expect(paced.sent > 10);
        try std.testing.expect(paced.peak <= options.pacing.queue_packets);
        const sent = @as(u128, paced.charged_bytes - initial) * std.time.ns_per_s;
        const allowed = @as(u128, options.pacing.burst_packets) * peer.out.len * std.time.ns_per_s + @as(u128, options.pacing.max_bytes_per_second) * (finished - started);
        try std.testing.expect(sent <= allowed);
        try std.testing.expect(peer.keys.tx.epoch > 0);
    }
}
test "pacing abort releases queued data and another peer still completes" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.congestion_control = true;
    options.congestion_startup = .{ .initial_window = 128, .slow_start_threshold = 128 };
    options.pacing = .{ .enabled = true, .max_bytes_per_second = 64_000 };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    const payload = [_]u8{17} ** 65_536;
    var transfer: Transfer = .{ .connection = &pair.outgoing, .payload = &payload };
    var task = try std.Io.concurrent(backend.io(), Transfer.run, .{&transfer});
    errdefer task.cancel(backend.io()) catch {};
    const until = types.nowNs(backend.io()) + std.time.ns_per_s;
    while (true) {
        var guard = pair.client.impl.lock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const queued = peer.pacer.?.count > 0;
        guard.unlock();
        if (queued) break;
        if (types.nowNs(backend.io()) >= until) return error.NoQueuedPacingData;
        try std.Io.sleep(backend.io(), .fromMilliseconds(1), .awake);
    }
    var another = try pair.add();
    defer another.outgoing.abort();
    defer another.incoming.abort();
    try std.testing.expectEqual(@as(usize, 4), try another.outgoing.sendWithTimeout("live", .fromSeconds(5)));
    var output: [4]u8 = undefined;
    try support.read(&another.incoming, &output);
    try std.testing.expectEqualStrings("live", &output);
    pair.outgoing.abort();
    try std.testing.expectError(error.ConnectionClosed, task.await(backend.io()));
}

const FailedData = struct {
    var base: *const std.Io.VTable = undefined;
    var failures: usize = 0;
    var attempts: usize = 0;

    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .data) {
                    attempts += 1;
                    if (failures > 0) {
                        failures -= 1;
                        return .{ error.SystemResources, 0 };
                    }
                }
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};

test "pacing retries failed encrypted output without charging or copying plaintext again" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.pacing = .{ .enabled = true, .max_bytes_per_second = 64_000 };
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    FailedData.base = io.vtable;
    FailedData.failures = 2;
    FailedData.attempts = 0;
    var table = io.vtable.*;
    table.netSend = FailedData.send;
    pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const state = peer.pacer.?;
        const credits = state.actual.credits;
        const first_nonce = peer.keys.next_packet_number;
        try peer.session.send("once");
        try pacing.flush(peer);
        try std.testing.expectEqual(@as(usize, 1), state.count);
        try std.testing.expectEqual(@as(u64, 0), state.charged_bytes);
        try std.testing.expectEqual(credits, state.actual.credits);
        try std.testing.expectEqual(first_nonce + 1, peer.keys.next_packet_number);
        @memset(peer.session.packet_buffer, 99);
        try std.testing.expectError(error.SystemResources, pacing.drain(peer));
        try std.testing.expectEqual(@as(usize, 1), state.count);
        try std.testing.expectEqual(@as(u64, 0), state.sent);
        try std.testing.expectEqual(credits, state.actual.credits);
        try std.testing.expectEqual(first_nonce + 2, peer.keys.next_packet_number);
        const entry = state.entries[state.head];
        try pacing.drain(peer);
        try std.testing.expectEqual(@as(usize, 0), state.count);
        try std.testing.expectEqual(@as(u64, 1), state.sent);
        try std.testing.expectEqual(@as(u64, entry.cost), state.charged_bytes);
        try std.testing.expectEqual(first_nonce + 3, peer.keys.next_packet_number);
        try std.testing.expectEqual(@as(usize, 3), FailedData.attempts);
    }
    var received: [4]u8 = undefined;
    try support.read(&pair.incoming, &received);
    try std.testing.expectEqualStrings("once", &received);
}

test "pacing preserves FEC delivery proof when protected ACK output defers" {
    const wire = @import("../../wire.zig");
    const policy = @import("../../fec/policy.zig");
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, true, false);
    options.fec_protect_acks = true;
    options.parameters.ack_threshold = 1;
    options.pacing = .{ .enabled = true, .max_bytes_per_second = 64_000 };
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    try peer.session.send("outbound");
    try pacing.flush(peer);
    try std.testing.expectEqual(@as(u32, 1), peer.session.send_next);
    const state = peer.pacer.?;
    state.plan.credits = 0;
    state.plan.last_ns = types.nowNs(io) + std.time.ns_per_s;
    var bytes: [wire.overhead + 1]u8 = undefined;
    (wire.Header{ .conv = @truncate(peer.timer.id), .command = .push, .window = 128, .timestamp = peer.session.current, .sequence = 0, .unacknowledged = 1, .length = 1 }).encode(bytes[0..wire.overhead]);
    bytes[wire.overhead] = 17;
    _ = try peer.input(.{ .header = .{ .kind = .data, .connection_id = peer.timer.id, .epoch = 0, .packet_number = 0, .seen_epoch = 0 }, .bytes = &bytes, .key_updated = false });
    try std.testing.expectEqual(@as(u32, 1), peer.session.send_una);
    try std.testing.expect(peer.session.acks.items.len > 0);
    try std.testing.expect(state.blocked_ns > 0);
    try std.testing.expectEqual(@as(?u32, 1), policy.state(peer.encoder.?.frame).acknowledged.prefix);
}

test "pacing stale retransmission wake does not keep an idle UDP peer armed" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.idle_timeout_ms = 0;
    options.pacing = .{ .enabled = true };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const now_ns = types.nowNs(backend.io());
    peer.pacer.?.blocked_ns = now_ns - 1;
    try peer.tick(now_ns / std.time.ns_per_ms);
    try std.testing.expectEqual(@as(u64, 0), peer.pacer.?.blocked_ns);
    try std.testing.expectEqual(std.math.maxInt(u64), peer.next(now_ns / std.time.ns_per_ms));
}

test "pacing queue deadline retains submillisecond socket scheduling" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.idle_timeout_ms = 0;
    options.pacing = .{ .enabled = true };
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const now = types.nowNs(io);
    const due = (now / std.time.ns_per_ms + 2) * std.time.ns_per_ms + 100_000;
    const state = peer.pacer.?;
    try state.push(.data, "queued", null, 100, now);
    state.entries[state.head].ready_ns = due;
    peer.rescheduleAfterTick(now / std.time.ns_per_ms);
    try std.testing.expectEqual(due, @import("../pump.zig").timerDeadlineNs(pair.client.impl).?);
}

test "pacing keeps plain window probes outside the reliable-data budget" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.pacing = .{ .enabled = true, .max_bytes_per_second = 64_000 };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const state = peer.pacer.?;
    state.plan.credits = 0;
    state.plan.last_ns = types.nowNs(backend.io()) + std.time.ns_per_s;
    peer.session.probe = 2;
    const before = pair.client.impl.stats.sent_datagrams;
    try pacing.flush(peer);
    try std.testing.expectEqual(@as(u2, 0), peer.session.probe);
    try std.testing.expect(pair.client.impl.stats.sent_datagrams > before);
    try std.testing.expectEqual(@as(usize, 0), state.count);
    try std.testing.expectEqual(@as(u64, 0), state.sent);
}

test "pacing full data queue does not block standalone receive-window control" {
    const wire = @import("../../wire.zig");
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.pacing.enabled = true;
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    try pair.awaitCompactAcks();
    {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const state = peer.pacer.?;
        const now = types.nowNs(io);
        var bytes: [wire.overhead + 4]u8 = undefined;
        @memcpy(bytes[wire.overhead..], "held");
        for (0..options.pacing.queue_packets) |sequence| {
            (wire.Header{ .conv = @truncate(peer.timer.id), .command = .push, .window = 128, .sequence = @intCast(sequence), .length = 4 }).encode(bytes[0..wire.overhead]);
            try state.push(.data, &bytes, null, bytes.len + crypto.wire.overhead, now);
        }
        const before = peer.owner.stats.sent_datagrams;
        peer.session.probe = 2;
        try pacing.flush(peer);
        try std.testing.expectEqual(@as(u2, 0), peer.session.probe);
        try std.testing.expectEqual(before + 1, peer.owner.stats.sent_datagrams);
        try std.testing.expectEqual(@as(usize, options.pacing.queue_packets), state.count);
        try std.testing.expectEqual(@as(u64, 0), state.charged_bytes);
    }
    var packet: [1280]u8 = undefined;
    const received = pair.server.impl.socket.receiveWake(&packet, types.deadline(io, .fromSeconds(1)), &pair.server.impl.wake);
    if (received.failure) |err| return err;
    const receiver = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
    const opened = try receiver.keys.open(pair.server.impl.plain, (received.packet orelse return error.MissingControl).data);
    try std.testing.expectEqual(wire.Command.window_tell, (try wire.Header.decode(opened.bytes)).command);
}
test "pacing derived rate uses a bounded submillisecond RTT floor" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.congestion_control = true;
    options.pacing = .{ .enabled = true };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const state = peer.pacer.?;
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 0;
    peer.session.minimum_rtt_ms = 0;
    peer.session.cwnd = 2;
    const expected: u64 = @intCast(@min(@as(u128, 2) * peer.out.len * std.time.ns_per_s * 5 / (@as(u128, 100 * std.time.ns_per_us) * 4), std.math.maxInt(u64)));
    _ = pacing.hooks.allow(peer, 0, 0);
    try std.testing.expectEqual(expected, state.plan.config.bytes_per_second);
    try std.testing.expect(state.rate_cached);
    // A single 1 ms sample cannot hide a proven sub-millisecond path.
    peer.session.smoothed_rtt = 1;
    peer.session.cwnd = 3;
    const raised: u64 = @intCast(@min(@as(u128, 3) * peer.out.len * std.time.ns_per_s * 5 / (@as(u128, 100 * std.time.ns_per_us) * 4), std.math.maxInt(u64)));
    _ = pacing.hooks.allow(peer, 0, 0);
    try std.testing.expectEqual(raised, state.plan.config.bytes_per_second);
    // Millisecond-quantized loopback can keep both minimum and smoothed at 1 ms.
    peer.session.minimum_rtt_ms = 1;
    _ = pacing.hooks.allow(peer, 0, 0);
    try std.testing.expectEqual(raised, state.plan.config.bytes_per_second);
    peer.session.minimum_rtt_ms = 20;
    peer.session.smoothed_rtt = 20;
    const measured: u64 = @intCast(@min(@as(u128, 3) * peer.out.len * std.time.ns_per_s * 5 / (@as(u128, 20) * std.time.ns_per_ms * 4), std.math.maxInt(u64)));
    _ = pacing.hooks.allow(peer, 0, 0);
    try std.testing.expectEqual(measured, state.plan.config.bytes_per_second);
}
test "pacing derived rate accounts for configured FEC parity" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(true, true, false);
    options.congestion_control = true;
    options.pacing = .{ .enabled = true };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const state = peer.pacer.?;
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 20;
    peer.session.minimum_rtt_ms = 20;
    peer.session.cwnd = 3;
    const effective: u128 = (3 * (3 + 2) + 2) / 3;
    const expected: u64 = @intCast(@min(effective * peer.out.len * std.time.ns_per_s * 5 / (@as(u128, 20) * std.time.ns_per_ms * 4), std.math.maxInt(u64)));
    _ = pacing.hooks.allow(peer, 0, 0);
    try std.testing.expectEqual(expected, state.plan.config.bytes_per_second);
}
test "pacing immediate reliable output leaves queue storage unallocated" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.pacing = .{ .enabled = true, .max_bytes_per_second = 10_000_000 };
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    var writer: support.Write = .{ .connection = &pair.outgoing, .bytes = "fast" };
    try writer.run();
    try std.testing.expectEqual(@as(usize, 4), writer.committed);
    var received: [4]u8 = undefined;
    try support.read(&pair.incoming, &received);
    try std.testing.expectEqualStrings("fast", &received);
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const state = peer.pacer.?;
    try std.testing.expectEqual(@as(usize, 0), state.count);
    try std.testing.expectEqual(@as(usize, 0), state.bytes.len);
    try std.testing.expectEqual(@as(usize, 0), state.entries.len);
    try std.testing.expectEqual(@as(usize, 0), state.peak);
    try std.testing.expect(state.sent > 0);
    try std.testing.expect(state.charged_bytes > 0);
}
test "pacing admission fast path uses full credit and falls back to bounded permit" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.pacing = .{ .enabled = true };
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    var guard = pair.client.impl.lock();
    defer guard.unlock();
    const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
    const state = peer.pacer.?;
    const full = @as(u128, state.plan.config.burst_bytes) * std.time.ns_per_s;
    state.plan.credits = full;
    try std.testing.expect(pacing.hooks.allow(peer, 0, 0));
    try std.testing.expectEqual(full, state.plan.credits);
    state.plan.credits = 0;
    state.plan.last_ns = types.nowNs(io) + std.time.ns_per_s;
    try std.testing.expect(!pacing.hooks.allow(peer, 0, 0));
    try std.testing.expect(state.blocked_ns > 0);
}
