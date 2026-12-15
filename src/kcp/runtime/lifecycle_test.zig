//! Authenticated close metadata must validate before exposing EOF or discard.
const std = @import("std");
const net_runtime = @import("../../runtime.zig");
const runtime = @import("mod.zig");
const Peer = @import("peer.zig").Peer;
const crypto = @import("../crypto/mod.zig");
const psk = [_]u8{0x42} ** 32;
test "invalid authenticated close reason preserves remote final and application state" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var peer: Peer = undefined;
    try peer.init(endpoint.impl, 42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    defer peer.deinit();
    try peer.session.send("pending");
    peer.tx_bytes = 7;
    var close: [9]u8 = @splat(0);
    close[8] = 255;
    const header: crypto.wire.Header = .{ .kind = .close, .connection_id = 42, .epoch = 0, .packet_number = 0, .seen_epoch = 0 };
    try std.testing.expectError(error.InvalidPacket, peer.input(.{ .header = header, .bytes = &close, .key_updated = false }));
    try std.testing.expectEqual(@as(?u64, null), peer.remote_final);
    try std.testing.expectEqual(@import("types.zig").CloseReason.graceful, peer.reason);
    try std.testing.expectEqual(@import("types.zig").Status.active, peer.status);
    try std.testing.expectEqual(@as(usize, 1), peer.session.pendingSend());
    close[8] = 0;
    _ = try peer.input(.{ .header = header, .bytes = &close, .key_updated = false });
    try std.testing.expectEqual(@as(?u64, 0), peer.remote_final);
    try std.testing.expectEqual(@import("types.zig").Status.active, peer.status);
}
test "authenticated abort is a connection error rather than a graceful EOF" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var close: [9]u8 = @splat(0);
    close[8] = 1;
    _ = try peer.input(.{ .header = .{ .kind = .close, .connection_id = 42, .epoch = 0, .packet_number = 0, .seen_epoch = 0 }, .bytes = &close, .key_updated = false });
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42 };
    var out: [1]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, conn.readWithTimeout(&out, .fromSeconds(1)));
}
