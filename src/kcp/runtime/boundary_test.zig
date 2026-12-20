//! Authenticated parser boundaries and combined resource-allocation recovery.
const std = @import("std");
const support = @import("rates/test_support.zig");
const runtime = support.runtime;
const wire = @import("../wire.zig");
const crypto = @import("../crypto/mod.zig");

fn waitReceived(endpoint: *runtime.Endpoint, count: u64) !void {
    const deadline = @import("types.zig").deadline(endpoint.impl.io, .fromSeconds(2));
    while (endpoint.stats().received_datagrams < count) {
        _ = try endpoint.impl.poll(deadline);
    }
}

fn injectInvalid(pair: *support.Pair, kind: crypto.wire.Kind, bytes: []const u8) !void {
    const before = pair.server.stats();
    {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        try peer.send(kind, bytes);
    }
    try waitReceived(&pair.server, before.received_datagrams + 1);
    const after = pair.server.stats();
    try std.testing.expectEqual(before.received_datagrams + 1, after.received_datagrams);
    try std.testing.expectEqual(before.invalid_packets + 1, after.invalid_packets);
    try std.testing.expectEqual(before.authentication_failures, after.authentication_failures);
}

fn injectRaw(pair: *support.Pair, bytes: []const u8) !void {
    const before = pair.server.stats();
    const deadline = @import("types.zig").deadline(pair.client.impl.io, .fromSeconds(2));
    try pair.client.impl.socket.send(pair.server.address(), bytes, deadline);
    try waitReceived(&pair.server, before.received_datagrams + 1);
    const after = pair.server.stats();
    try std.testing.expectEqual(before.invalid_packets + 1, after.invalid_packets);
    try std.testing.expectEqual(before.authentication_failures, after.authentication_failures);
}

test "authenticated malformed records preserve connection state and delivery" {
    for ([_]bool{ false, true }) |protected| {
        var backend = try support.Backend.initWithExecutors(support.allocator, 1);
        defer backend.deinit();
        var pair = try support.Pair.init(backend.io(), support.options(protected, true, false));
        defer pair.deinit();
        try pair.awaitCompactAcks();
        const conv: u32 = @truncate(pair.outgoing.id);

        try injectInvalid(&pair, .data, &.{ 1, 2, 3 });
        var header: [wire.overhead]u8 = undefined;
        (wire.Header{ .conv = conv, .command = .push, .window = 128 }).encode(&header);
        header[4] = 99;
        try injectInvalid(&pair, .data, &header);
        (wire.Header{ .conv = conv, .command = .push, .window = 128, .length = 1 }).encode(&header);
        try injectInvalid(&pair, .data, &header);
        (wire.Header{ .conv = conv, .command = .push, .window = 128, .fragment = 128 }).encode(&header);
        try injectInvalid(&pair, .data, &header);
        (wire.Header{ .conv = conv, .command = .ack, .window = 128, .unacknowledged = 1 }).encode(&header);
        try injectInvalid(&pair, .data, &header);
        try injectInvalid(&pair, .close, &.{0});
        try injectInvalid(&pair, .data_fec, &.{ 1, 2, 3 });

        var oversized: [1281]u8 = @splat(0);
        (crypto.wire.Header{ .kind = .data, .connection_id = pair.outgoing.id, .epoch = 0, .packet_number = 0, .seen_epoch = 0 }).encode(oversized[0..crypto.wire.size]);
        try injectRaw(&pair, &oversized);
        try injectRaw(&pair, &.{ 'N', 'K', 1, 0x80, 0 });

        try std.testing.expectEqual(@as(usize, 1), pair.server.impl.peers.count());
        var out: [2]u8 = undefined;
        _ = try pair.outgoing.sendWithTimeout("ok", .fromSeconds(2));
        try support.read(&pair.incoming, &out);
        try std.testing.expectEqualStrings("ok", &out);
        _ = try pair.incoming.sendWithTimeout("hi", .fromSeconds(2));
        try support.read(&pair.outgoing, &out);
        try std.testing.expectEqualStrings("hi", &out);
    }
}

fn allocationEndpoint(allocator: std.mem.Allocator, io: std.Io) !void {
    var options = support.options(true, true, true);
    options.notification_policy = .per_connection;
    options.max_connections = 2;
    options.max_pending = 1;
    options.max_draining = 1;
    options.pacing = .{ .enabled = true, .burst_packets = 8, .queue_packets = 16 };
    options.idle_timeout_ms = 0;
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const first = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    _ = try endpoint.impl.create(43, endpoint.address(), options.psk, [_]u8{3} ** 32, [_]u8{4} ** 32, options.parameters, options.parameters, true);
    try first.session.send("held");
}

test "combined FEC datagram pacing endpoint releases every allocation failure" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    try std.testing.checkAllAllocationFailures(support.allocator, allocationEndpoint, .{backend.io()});
}
