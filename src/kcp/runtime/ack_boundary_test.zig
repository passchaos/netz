//! Authenticated UDP ACKs retain the core's receipt and estimate boundaries.
const std = @import("std");
const support = @import("rates/test_support.zig");
const types = @import("types.zig");
const wire = @import("../wire.zig");
test "runtime early retry options reach each initialized peer without wire negotiation" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |fec_enabled| {
        try std.testing.expect(support.options(fec_enabled, false, false).early_retransmit);
        for ([_]bool{ false, true }) |enabled| {
            var options = support.options(fec_enabled, false, false);
            options.early_retransmit = enabled;
            var endpoint = try support.runtime.Endpoint.bind(support.allocator, backend.io(), .{ .ip4 = .loopback(0) }, options);
            defer endpoint.deinit();
            const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
            try std.testing.expectEqual(enabled, peer.session.config.early_retransmit);
            try std.testing.expectEqual(@as(u16, if (fec_enabled) 10 else 0), peer.session.config.reorder_grace_ms);
        }
    }
}
const Estimate = struct {
    sampled: bool,
    rtt: u32,
    variance: u32,
    minimum: u16,
    rto: u32,
    fn get(pair: *support.Pair) !@This() {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        return .{ .sampled = peer.session.rtt_sampled, .rtt = peer.session.smoothed_rtt, .variance = peer.session.rtt_variance, .minimum = peer.session.minimum_rtt_ms, .rto = peer.session.rx_rto };
    }
};
fn inject(pair: *support.Pair, sequence: u32, una: u32, timestamp: u32) !u64 {
    var guard = try pair.server.impl.lockBefore(types.deadline(pair.server.impl.io, .fromSeconds(1)));
    defer guard.unlock();
    const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
    var bytes: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = @truncate(pair.outgoing.id), .command = .ack, .window = peer.local.receive_window, .sequence = sequence, .unacknowledged = una, .timestamp = timestamp }).encode(&bytes);
    const number = peer.keys.next_packet_number;
    try peer.send(.data, &bytes);
    return number;
}
fn processed(pair: *support.Pair, number: u64) !void {
    const deadline = types.deadline(pair.client.impl.io, .fromSeconds(1));
    while (true) {
        const seen = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk peer.keys.replay.seen(number);
        };
        if (seen) return;
        _ = try pair.client.poll(deadline);
    }
}
fn acknowledged(pair: *support.Pair) !void {
    const deadline = types.deadline(pair.client.impl.io, .fromSeconds(1));
    while (true) {
        const done = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk peer.session.pendingSend() == 0;
        };
        if (done) return;
        _ = try pair.client.poll(deadline);
    }
}
test "authenticated UDP unmatched duplicate and impossible ACKs preserve estimates and data" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    for ([_]bool{ false, true }) |fec| {
        var options = support.options(fec, false, false);
        options.parameters.ack_threshold = 1;
        options.parameters.ack_delay_ms = 0;
        if (fec) options.fec_policy.max_group_age_ms = 50;
        var pair = try support.Pair.init(io, options);
        defer pair.deinit();
        const cold = try Estimate.get(&pair);
        try processed(&pair, try inject(&pair, 123, 0, @truncate(types.nowNs(io) / std.time.ns_per_ms)));
        try std.testing.expectEqualDeep(cold, try Estimate.get(&pair));
        _ = try pair.outgoing.sendWithTimeout("acked", .fromSeconds(1));
        const timestamp = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk peer.session.send_buffer.items[0].timestamp;
        };
        var bytes: [5]u8 = undefined;
        try support.read(&pair.incoming, &bytes);
        try acknowledged(&pair);
        try std.testing.expectEqualStrings("acked", &bytes);
        const valid = try Estimate.get(&pair);
        try std.testing.expect(valid.sampled);
        try std.Io.sleep(io, .fromMilliseconds(5), .awake);
        try processed(&pair, try inject(&pair, 0, 0, timestamp));
        try std.testing.expectEqualDeep(valid, try Estimate.get(&pair));
        _ = try pair.outgoing.sendWithTimeout("keep", .fromSeconds(1));
        try processed(&pair, try inject(&pair, 1, 3, timestamp));
        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            try std.testing.expectEqual(@as(usize, 1), peer.session.pendingSend());
            try std.testing.expectEqualStrings("keep", peer.session.send_buffer.items[0].data);
        }
        try std.testing.expectEqualDeep(valid, try Estimate.get(&pair));
        var kept: [4]u8 = undefined;
        try support.read(&pair.incoming, &kept);
        try acknowledged(&pair);
        try std.testing.expectEqualStrings("keep", &kept);
    }
}
