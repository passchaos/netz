//! New peers negotiate compact authenticated headers without breaking legacy peers.
const std = @import("std");
const support = @import("rates/test_support.zig");
const crypto = @import("../crypto/mod.zig");
const capability = @import("capability.zig");
const mtu = @import("mtu.zig");

test "initial FEC confirmation retains pre-compact u32 epoch routing values" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const remote = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer remote.close(io);
    for ([_]bool{ false, true }) |datagrams| {
        const options = support.options(true, true, datagrams);
        var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer endpoint.deinit();
        const peer = try endpoint.impl.create(42, remote.address, options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
        try capability.send(peer, .connect_ack);
        var packet: [1280]u8 = undefined;
        const initial = (try remote.receive(io, &packet)).data;
        const header = try crypto.wire.Header.decode(initial);
        try std.testing.expect(!header.compact and !header.mtu_capacity);
        // The actual pre-compact parser reads the whole u32 and rejects a
        // value above its current transmit epoch before authentication.
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, initial[24..28], .little));
        var receiver = try crypto.Context.init(options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, options.parameters.suite, .server, .{});
        defer receiver.deinit();
        var plain: [64]u8 = undefined;
        const opened = try receiver.open(&plain, initial);
        try std.testing.expectEqualSlices(u8, &capability.marker, opened.bytes);
    }
}

test "connected peers negotiate compact outbound headers on both directions" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protected| {
        var pair = try support.Pair.init(backend.io(), support.options(protected, true, false));
        defer pair.deinit();
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        try std.testing.expect(peer.keys.compact_tx);
        try std.testing.expect(peer.keys.connection_id < crypto.wire.connection_id_limit);
        var packet: [128]u8 = undefined;
        const bytes = try peer.keys.seal(&packet, .data, "compact");
        try std.testing.expectEqual(crypto.wire.compact_overhead + "compact".len, bytes.len);
        const header = try crypto.wire.Header.decode(bytes);
        try std.testing.expect(header.compact);
        try std.testing.expectEqual(crypto.wire.Kind.data, header.kind);
        try std.testing.expectEqual(peer.keys.connection_id, header.connection_id);
        const limits = mtu.budget(peer.local, peer.remote);
        try std.testing.expectEqual(@as(u32, limits.capacity), peer.session.config.mtu);
    }
}
fn fullPayload(io: std.Io, protected: bool, server_first: bool) !void {
    var pair = try support.Pair.init(io, support.options(protected, true, false));
    defer pair.deinit();
    var length: usize = undefined;
    {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const limits = mtu.budget(peer.local, peer.remote);
        try std.testing.expectEqual(@as(u32, limits.capacity), peer.session.config.mtu);
        length = peer.session.mss() * 4;
    }
    const payload = try support.allocator.alloc(u8, length);
    defer support.allocator.free(payload);
    const received = try support.allocator.alloc(u8, length);
    defer support.allocator.free(received);
    for (payload, 0..) |*b, i| b.* = @truncate(i * 17 + 3);
    const first = if (server_first) &pair.incoming else &pair.outgoing;
    const second = if (server_first) &pair.outgoing else &pair.incoming;
    var writer: support.Write = .{ .connection = first, .bytes = payload };
    var task = try std.Io.concurrent(io, support.Write.run, .{&writer});
    errdefer _ = task.cancel(io) catch {};
    try support.read(second, received);
    try task.await(io);
    try std.testing.expectEqual(length, writer.committed);
    try std.testing.expectEqualSlices(u8, payload, received);
    writer = .{ .connection = second, .bytes = payload };
    task = try std.Io.concurrent(io, support.Write.run, .{&writer});
    try support.read(first, received);
    try task.await(io);
    try std.testing.expectEqual(length, writer.committed);
    try std.testing.expectEqualSlices(u8, payload, received);
    var guard = pair.server.impl.lock();
    defer guard.unlock();
    const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
    try std.testing.expectEqual(@as(u32, mtu.budget(peer.local, peer.remote).capacity), peer.session.config.mtu);
    try std.testing.expect(peer.ackFeatures().compact_ack_tx);
}

test "full negotiated ARQ payload transfers in both directions with either initiator and FEC" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protected| {
        for ([_]bool{ false, true }) |server_first| try fullPayload(backend.io(), protected, server_first);
    }
}

test "capability marker is exact and legacy empty connect_ack is not compact" {
    try std.testing.expect(capability.isMarker(&capability.marker));
    try std.testing.expect(!capability.isMarker(&.{}));
    try std.testing.expect(!capability.isMarker("NKCAP"));
}
