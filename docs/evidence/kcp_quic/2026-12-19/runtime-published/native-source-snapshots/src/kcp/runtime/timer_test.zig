//! Endpoint timer suspension, timeout cleanup and retained-peer bounds.
const std = @import("std");
const runtime = @import("mod.zig");
const backend = @import("../../runtime.zig");
const Impl = @import("owner.zig").Impl;
const Peer = @import("peer.zig").Peer;
const psk = [_]u8{0x42} ** 32;
fn create(owner: *Impl, id: u64, server: bool) !*Peer {
    return owner.create(id, .{ .ip4 = .loopback(12345) }, psk, [_]u8{1} ** 32, [_]u8{2} ** 32, owner.options.parameters, owner.options.parameters, server);
}

test "512 idle peers without timeouts perform no periodic timer visits" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .idle_timeout_ms = 0, .max_connections = 512 });
    defer endpoint.deinit();
    for (1..513) |id| _ = try create(endpoint.impl, id, false);
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(10) });
    try std.testing.expectError(error.Timeout, endpoint.poll(deadline));
    try std.testing.expectEqual(@as(u64, 0), endpoint.stats().timer_visits);
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.timers.len);
    try std.testing.expectEqual(@as(usize, 512), endpoint.impl.peers.count());
}

test "indexed pending and active timeouts enter draining then release the peer" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    for ([_]bool{ true, false }) |server| {
        var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .handshake_timeout_ms = 10, .idle_timeout_ms = 10, .drain_timeout_ms = 10 });
        defer endpoint.deinit();
        _ = try create(endpoint.impl, 42, server);
        const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
        var closed = false;
        while (!closed) {
            if (try endpoint.poll(deadline)) |event| switch (event) {
                .closed => |value| {
                    try std.testing.expectEqual(@as(u64, 42), value.id);
                    try std.testing.expectEqual(@import("types.zig").CloseReason.idle, value.reason);
                    closed = true;
                },
                else => return error.UnexpectedEvent,
            };
        }
        while (endpoint.impl.peers.count() != 0) _ = try endpoint.poll(deadline);
        try std.testing.expectEqual(@as(u64, 2), endpoint.stats().timer_visits);
        try std.testing.expectEqual(@as(usize, 0), endpoint.impl.timers.len);
    }
}

test "aborted timed peer leaves no stale timer and retained peer creation is bounded" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_connections = 1, .max_pending = 1, .max_draining = 0, .idle_timeout_ms = 10 });
    defer endpoint.deinit();
    _ = try create(endpoint.impl, 42, false);
    _ = try create(endpoint.impl, 43, false);
    try std.testing.expectError(error.ConnectionLimit, create(endpoint.impl, 44, false));
    var first: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    var second: runtime.Connection = .{ .owner = endpoint.impl, .id = 43, .instance = (try endpoint.impl.peer(43)).instance };
    first.abort();
    second.abort();
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(20) });
    try std.testing.expectError(error.Timeout, endpoint.poll(deadline));
    try std.testing.expectEqual(@as(u64, 0), endpoint.stats().timer_visits);
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.timers.len);
}

test "continued state progress cannot postpone an already due FEC group" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    const remote = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer remote.close(io);
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .idle_timeout_ms = 0, .parameters = .{ .fec_data = 3, .fec_parity = 2 } });
    defer endpoint.deinit();
    const peer = try create(endpoint.impl, 42, false);
    peer.address = remote.address;
    const started = peer.started;
    try peer.encoder.?.push("pending data", @truncate(started));
    peer.reschedule(started);
    const due = started + peer.encoder.?.config.max_group_age_ms;
    try std.testing.expectEqual(due, endpoint.impl.timers.first().?.at);
    // Simulate receive/application progress at and after the deadline. The
    // receive owner's next tick must still be able to pop the overdue group.
    peer.reschedule(due);
    try std.testing.expect(endpoint.impl.timers.first().?.at <= due);
    peer.reschedule(due + 1);
    try std.testing.expect(endpoint.impl.timers.popDue(due + 1) != null);
}

test "queuing behind a full window still flushes a due retransmission" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    const remote = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer remote.close(io);
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .idle_timeout_ms = 0, .congestion_control = false });
    defer endpoint.deinit();
    const p = try create(endpoint.impl, 42, false);
    p.address = remote.address;
    p.session.remote_window = 1;
    try p.session.send("one");
    try p.session.flush();
    const crypto = @import("../crypto/mod.zig");
    var receiver = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, p.local.suite, .server, .{});
    defer receiver.deinit();
    var packet: [1280]u8 = undefined;
    var plain: [1280]u8 = undefined;
    _ = try receiver.open(&plain, (try remote.receive(io, &packet)).data);
    const now = @import("types.zig").nowNs(io) / std.time.ns_per_ms;
    // Keep the periodic flush in the future while the existing segment is due.
    p.session.flush_at = @truncate(now + 1000);
    p.session.send_buffer.items[0].resend_at = @truncate(now - 1);
    p.reschedule(now);
    var conn: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = (try endpoint.impl.peer(42)).instance };
    try std.testing.expectEqual(@as(usize, 3), try conn.sendWithTimeout("two", .fromSeconds(1)));
    const received = try receiver.open(&plain, (try remote.receive(io, &packet)).data);
    const h = try @import("../wire.zig").Header.decode(received.bytes);
    try std.testing.expectEqual(@as(u32, 0), h.sequence);
    try std.testing.expectEqualStrings("one", received.bytes[24..]);
    try std.testing.expectEqual(@as(u64, 1), p.session.stats.timeout_retransmits);
}

test "duplicate admission preserves the existing peer and its timer" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io_backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    const peer = try create(endpoint.impl, 42, false);
    try std.testing.expectError(error.ConnectionIdCollision, create(endpoint.impl, 42, true));
    try std.testing.expectEqual(peer, try endpoint.impl.peer(42));
    try std.testing.expectEqual(@as(usize, 1), endpoint.impl.peers.count());
    try std.testing.expectEqual(@as(usize, 1), endpoint.impl.timers.len);
    try std.testing.expectEqual(&peer.timer, endpoint.impl.timers.first().?);
}
