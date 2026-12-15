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
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    var out: [1]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, conn.readWithTimeout(&out, .fromSeconds(1)));
}

fn pendingConnect(endpoint: *runtime.Endpoint, address: std.Io.net.IpAddress) anyerror!runtime.Connection {
    return endpoint.connectWithTimeout(address, .fromSeconds(5));
}
test "cancelled client handshake frees pending admission and configured timeout caps caller budget" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_connections = 2, .max_pending = 1, .handshake_timeout_ms = 200 });
    defer endpoint.deinit();
    var blackhole = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer blackhole.deinit();
    var first = try std.Io.concurrent(io, pendingConnect, .{ &endpoint, blackhole.address() });
    defer if (first.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    const limit = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    while (true) {
        var guard = endpoint.impl.lock();
        const count = endpoint.impl.pending.count();
        guard.unlock();
        if (count == 1) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= limit.raw.nanoseconds) return error.HandshakeNeverStarted;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
    try std.testing.expectError(error.PendingLimit, endpoint.connectWithTimeout(blackhole.address(), .fromSeconds(1)));
    try std.testing.expectError(error.Canceled, first.cancel(io));
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.pending.count());
    const started = std.Io.Clock.awake.now(io);
    try std.testing.expectError(error.Timeout, endpoint.connectWithTimeout(blackhole.address(), .fromSeconds(5)));
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started.nanoseconds < 3 * std.time.ns_per_s);
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.pending.count());
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.peers.count());
}

fn allocationBind(allocator: std.mem.Allocator, io: std.Io) !void {
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
}
test "UDP endpoint initialization releases every allocator failure point" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationBind, .{backend.io()});
}

fn inputStream(peer: *Peer, sequence: u32, bytes: []const u8) !void {
    const wire = @import("../wire.zig");
    var packet: [wire.overhead + 32]u8 = undefined;
    (wire.Header{ .conv = @truncate(peer.timer.id), .command = .push, .window = 256, .sequence = sequence, .length = @intCast(bytes.len) }).encode(packet[0..wire.overhead]);
    @memcpy(packet[wire.overhead..][0..bytes.len], bytes);
    try peer.session.inputAt(packet[0 .. wire.overhead + bytes.len], 100);
}
test "stream reads preserve prefixes empty ARQ segments and expired deadline state" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    try inputStream(peer, 0, "");
    try inputStream(peer, 1, "abcdef");
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    var prefix: [2]u8 = undefined;
    try std.testing.expectEqual(prefix.len, try conn.readWithTimeout(&prefix, .fromSeconds(1)));
    try std.testing.expectEqualStrings("ab", &prefix);
    var remainder: [32]u8 = @splat(0xaa);
    const n = try conn.readWithTimeout(&remainder, .fromSeconds(1));
    try std.testing.expectEqualStrings("cdef", remainder[0..n]);
    try inputStream(peer, 2, "ghijkl");
    @memset(&remainder, 0xaa);
    const expired: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = std.Io.Clock.awake.now(io).nanoseconds - 1 } };
    try std.testing.expectError(error.Timeout, conn.readWithDeadline(&remainder, expired));
    for (remainder) |byte| try std.testing.expectEqual(@as(u8, 0xaa), byte);
    try std.testing.expectEqual(@as(?usize, 6), peer.session.peekSize());
    try std.testing.expectEqual(@as(u64, 6), peer.rx_bytes);
    const last = try conn.readWithTimeout(&remainder, .fromSeconds(1));
    try std.testing.expectEqualStrings("ghijkl", remainder[0..last]);
    try std.testing.expectEqual(@as(u64, 12), peer.rx_bytes);
}
