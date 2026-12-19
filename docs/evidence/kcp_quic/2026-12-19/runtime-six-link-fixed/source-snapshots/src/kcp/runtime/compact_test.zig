//! New peers negotiate compact authenticated headers without breaking legacy peers.
const std = @import("std");
const support = @import("rates/test_support.zig");
const crypto = @import("../crypto/mod.zig");
const capability = @import("capability.zig");
const mtu = @import("mtu.zig");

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
test "full negotiated ARQ payload transfers on real UDP with and without FEC" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protected| {
        var pair = try support.Pair.init(backend.io(), support.options(protected, true, false));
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
        var writer: support.Write = .{ .connection = &pair.outgoing, .bytes = payload };
        var task = try std.Io.concurrent(backend.io(), support.Write.run, .{&writer});
        errdefer _ = task.cancel(backend.io()) catch {};
        try support.read(&pair.incoming, received);
        try task.await(backend.io());
        try std.testing.expectEqual(length, writer.committed);
        try std.testing.expectEqualSlices(u8, payload, received);
    }
}

test "capability marker is exact and legacy empty connect_ack is not compact" {
    try std.testing.expect(capability.isMarker(&capability.marker));
    try std.testing.expect(!capability.isMarker(&.{}));
    try std.testing.expect(!capability.isMarker("NKCAP"));
}
