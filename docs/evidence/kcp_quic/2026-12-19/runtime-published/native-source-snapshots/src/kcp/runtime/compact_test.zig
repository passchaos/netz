//! New peers negotiate compact authenticated headers without breaking legacy peers.
const std = @import("std");
const support = @import("rates/test_support.zig");
const crypto = @import("../crypto/mod.zig");
const capability = @import("capability.zig");

test "connected peers negotiate compact outbound headers on both directions" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var pair = try support.Pair.init(backend.io(), support.options(false, true, false));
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
}

test "capability marker is exact and legacy empty connect_ack is not compact" {
    try std.testing.expect(capability.isMarker(&capability.marker));
    try std.testing.expect(!capability.isMarker(&.{}));
    try std.testing.expect(!capability.isMarker("NKCAP"));
}
