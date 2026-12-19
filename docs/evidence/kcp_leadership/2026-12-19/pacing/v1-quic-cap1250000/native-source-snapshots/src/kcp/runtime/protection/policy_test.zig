const std = @import("std");
const support = @import("../rates/test_support.zig");
const runtime = @import("../mod.zig");
const types = @import("../types.zig");
const hs = @import("../../handshake/mod.zig");
const fec = @import("../../fec/mod.zig");
const allocator = std.testing.allocator;
const Capture = struct {
    packets: std.ArrayList([]u8) = .empty,
    fn emit(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        const copy = try allocator.dupe(u8, bytes);
        errdefer allocator.free(copy);
        try self.packets.append(allocator, copy);
    }
    fn deinit(self: *Capture) void {
        for (self.packets.items) |p| allocator.free(p);
        self.packets.deinit(allocator);
    }
};
fn discard(_: ?*anyopaque, _: []const u8, _: bool) !void {}
fn fecParameters() hs.wire.Parameters {
    return .{ .fec_data = 3, .fec_parity = 2 };
}
fn fecOptions() runtime.Options {
    return .{ .psk = [_]u8{0x42} ** 32, .parameters = .{ .fec_data = 3, .fec_parity = 2 }, .congestion_control = false };
}
fn nowMs(io: std.Io) u64 {
    return @as(u64, @intCast(types.nowNs(io))) / std.time.ns_per_ms;
}

test "runtime FEC policy roundtrip validates bounds and preserves prior settings on error" {
    var backend = try support.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, fecOptions());
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, fecParameters(), fecParameters(), false);
    var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    try std.testing.expectEqual(runtime.FecPolicy{}, try connection.fecPolicy());
    const custom: runtime.FecPolicy = .{ .max_group_age_ms = 50, .max_retained_age_ms = 200, .min_parity_data_shards = 3, .skip_parity_gap_ms = 25 };
    try connection.setFecPolicy(custom);
    try std.testing.expectEqual(custom, try connection.fecPolicy());
    try std.testing.expectEqual(@as(u32, 50), p.encoder.?.config.max_group_age_ms);
    try std.testing.expectEqual(@as(u8, 3), p.encoder.?.parityPolicy().min_parity_data_shards);
    try std.testing.expectEqual(@as(u32, 25), p.encoder.?.parityPolicy().skip_parity_gap_ms);
    try std.testing.expectEqual(@as(u32, 200), p.decoder.?.config.max_age_ms);
    const invalid = [_]runtime.FecPolicy{
        .{ .max_group_age_ms = 0 },
        .{ .max_group_age_ms = 60001 },
        .{ .max_retained_age_ms = 0 },
        .{ .max_retained_age_ms = 60001 },
        .{ .min_parity_data_shards = 0 },
        .{ .min_parity_data_shards = 4 },
        .{ .skip_parity_gap_ms = 60001 },
    };
    for (invalid) |policy| {
        try std.testing.expectError(error.InvalidFecPolicy, connection.setFecPolicy(policy));
        try std.testing.expectEqual(custom, try connection.fecPolicy());
    }
}

test "runtime FEC policy rejects non-FEC, stale, closed and reused instances" {
    var backend = try support.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var plain = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer plain.deinit();
    const plain_peer = try plain.impl.create(7, plain.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, false);
    var plain_connection: runtime.Connection = .{ .owner = plain.impl, .id = 7, .instance = plain_peer.instance };
    try std.testing.expectError(error.FecDisabled, plain_connection.fecPolicy());
    try std.testing.expectError(error.FecDisabled, plain_connection.setFecPolicy(.{}));

    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, fecOptions());
    defer endpoint.deinit();
    const original = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, fecParameters(), fecParameters(), false);
    var stale: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = original.instance };
    try stale.setFecPolicy(.{ .max_group_age_ms = 30 });
    stale.abort();
    try std.testing.expectError(error.ConnectionClosed, stale.fecPolicy());
    try std.testing.expectError(error.ConnectionClosed, stale.setFecPolicy(.{}));
    const replacement = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, fecParameters(), fecParameters(), false);
    var current: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = replacement.instance };
    try std.testing.expectEqual(runtime.FecPolicy{}, try current.fecPolicy());
    try std.testing.expectError(error.ConnectionClosed, stale.setFecPolicy(.{ .max_group_age_ms = 10 }));
    try current.setFecPolicy(.{ .max_group_age_ms = 10 });
    endpoint.shutdown();
    try std.testing.expectError(error.EndpointClosed, current.fecPolicy());
    try std.testing.expectError(error.EndpointClosed, current.setFecPolicy(.{}));
}

test "runtime FEC policy settings remain independent per connection instance" {
    var backend = try support.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, fecOptions());
    defer endpoint.deinit();
    const first = try endpoint.impl.create(1, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, fecParameters(), fecParameters(), false);
    const second = try endpoint.impl.create(2, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, fecParameters(), fecParameters(), false);
    var a: runtime.Connection = .{ .owner = endpoint.impl, .id = 1, .instance = first.instance };
    var b: runtime.Connection = .{ .owner = endpoint.impl, .id = 2, .instance = second.instance };
    const policy_a: runtime.FecPolicy = .{ .max_group_age_ms = 10, .max_retained_age_ms = 20, .min_parity_data_shards = 2, .skip_parity_gap_ms = 5 };
    const policy_b: runtime.FecPolicy = .{ .max_group_age_ms = 30, .max_retained_age_ms = 40, .min_parity_data_shards = 3, .skip_parity_gap_ms = 0 };
    try a.setFecPolicy(policy_a);
    try b.setFecPolicy(policy_b);
    try std.testing.expectEqual(policy_a, try a.fecPolicy());
    try std.testing.expectEqual(policy_b, try b.fecPolicy());
    a.abort();
    try std.testing.expectEqual(policy_b, try b.fecPolicy());
}

test "runtime FEC policy changes reschedule pending encoder and decoder deadlines" {
    var backend = try support.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, fecOptions());
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, fecParameters(), fecParameters(), false);
    var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    const pushed_at = nowMs(io);
    const pushed32: u32 = @truncate(pushed_at);
    try p.encoder.?.push("policy-timer", pushed32);
    p.reschedule(pushed_at);
    const after_push = nowMs(io);
    try std.testing.expect(p.timer.at >= pushed_at + 4 and p.timer.at <= after_push + 6);
    try connection.setFecPolicy(.{ .max_group_age_ms = 50 });
    const after_50 = nowMs(io);
    try std.testing.expect(p.timer.at >= pushed_at + 48 and p.timer.at <= after_50 + 52);
    const deadline_50 = p.timer.at;
    try connection.setFecPolicy(.{ .max_group_age_ms = 500 });
    const after_500 = nowMs(io);
    try std.testing.expect(p.timer.at > deadline_50);
    try std.testing.expect(p.timer.at >= pushed_at + 498 and p.timer.at <= after_500 + 502);
    try connection.setFecPolicy(.{ .max_group_age_ms = 50 });
    try std.testing.expect(p.timer.at < deadline_50 + 500);
    try std.testing.expect(p.timer.at >= pushed_at + 48 and p.timer.at <= nowMs(io) + 52);
    try p.encoder.?.update(pushed32 +% 50);
    try std.testing.expectEqual(@as(u32, 1), p.encoder.?.group);
    try std.testing.expectEqual(@as(usize, 0), p.encoder.?.count);

    var capture: Capture = .{};
    defer capture.deinit();
    var standalone = try fec.Encoder.init(allocator, .{ .data_shards = 3, .parity_shards = 2, .max_payload = 64 }, .{ .context = &capture, .send = Capture.emit });
    defer standalone.deinit();
    try standalone.push("decode-timer", 0);
    const decode_at = nowMs(io);
    const decode32: u32 = @truncate(decode_at);
    _ = try p.decoder.?.push(capture.packets.items[0], decode32, .{ .receive = discard });
    try std.testing.expectEqual(@as(usize, 1), p.decoder.?.groups.items.len);
    try connection.setFecPolicy(.{ .max_retained_age_ms = 20 });
    try std.testing.expectEqual(@as(u32, 20), p.decoder.?.config.max_age_ms);
    try std.testing.expect(p.timer.at >= decode_at + 18 and p.timer.at <= nowMs(io) + 22);
    const retention_20 = p.timer.at;
    try connection.setFecPolicy(.{ .max_retained_age_ms = 200 });
    try std.testing.expect(p.timer.at > retention_20);
    try std.testing.expect(p.timer.at >= decode_at + 198 and p.timer.at <= nowMs(io) + 202);
    p.decoder.?.expire(decode32 +% 20);
    try std.testing.expectEqual(@as(usize, 1), p.decoder.?.groups.items.len);
    try connection.setFecPolicy(.{ .max_retained_age_ms = 20 });
    p.decoder.?.expire(decode32 +% 20);
    try std.testing.expectEqual(@as(usize, 0), p.decoder.?.groups.items.len);
    try std.testing.expectEqual(@as(u64, 1), p.decoder.?.stats.expired_groups);
}

test "runtime FEC policy applies to live UDP directions and delivers full and partial groups" {
    var backend = try support.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var pair = try support.Pair.init(io, support.options(true, false, false));
    defer pair.deinit();
    const outgoing_policy: runtime.FecPolicy = .{ .max_group_age_ms = 100, .max_retained_age_ms = 200, .min_parity_data_shards = 3, .skip_parity_gap_ms = 0 };
    const incoming_policy: runtime.FecPolicy = .{ .max_group_age_ms = 10, .max_retained_age_ms = 300, .min_parity_data_shards = 2, .skip_parity_gap_ms = 5 };
    try pair.outgoing.setFecPolicy(outgoing_policy);
    try pair.incoming.setFecPolicy(incoming_policy);
    try std.testing.expectEqual(outgoing_policy, try pair.outgoing.fecPolicy());
    try std.testing.expectEqual(incoming_policy, try pair.incoming.fecPolicy());
    const outbound = [_][]const u8{ "alpha", "bravo", "charlie" };
    var out: [32]u8 = undefined;
    for (outbound) |message| {
        try std.testing.expectEqual(message.len, try pair.outgoing.sendWithTimeout(message, .fromSeconds(1)));
        try support.read(&pair.incoming, out[0..message.len]);
        try std.testing.expectEqualStrings(message, out[0..message.len]);
    }
    try std.testing.expectEqual(@as(usize, 1), try pair.incoming.sendWithTimeout("x", .fromSeconds(1)));
    try support.read(&pair.outgoing, out[0..1]);
    try std.testing.expectEqualStrings("x", out[0..1]);
}

test "runtime FEC policy changes encrypted UDP parity without delaying systematic data" {
    var backend = try support.Backend.initWithExecutors(allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const psk = [_]u8{0x42} ** 32;
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, fecOptions());
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, fecParameters(), fecParameters(), false);
    var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    const crypto = @import("../../crypto/mod.zig");
    var receiver = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, .aes_256_gcm, .server, .{});
    defer receiver.deinit();
    try connection.setFecPolicy(.{ .max_group_age_ms = 60000, .min_parity_data_shards = 3 });
    try std.testing.expectEqual(@as(usize, 1), try connection.sendWithTimeout("a", .fromSeconds(1)));
    var idle: std.Io.Event = .unset;
    var received = endpoint.impl.socket.receiveWake(endpoint.impl.rx, types.deadline(io, .fromSeconds(1)), &idle);
    const opened = try receiver.open(endpoint.impl.plain, received.packet.?.data);
    try std.testing.expectEqual(crypto.wire.Kind.data_fec, opened.header.kind);
    try std.testing.expectEqual(@as(u8, 0), (try fec.packet.Header.decode(opened.bytes)).index);
    // Sealing below threshold emits no parity. The next group still has a new ID.
    try p.encoder.?.finish();
    received = endpoint.impl.socket.receiveWake(endpoint.impl.rx, types.deadline(io, .fromMilliseconds(1)), &idle);
    try std.testing.expect(received.packet == null);
    for ([_][]const u8{ "b", "c", "d" }) |message| {
        _ = try connection.sendWithTimeout(message, .fromSeconds(1));
    }
    var seen: [5]bool = @splat(false);
    for (0..5) |_| {
        received = endpoint.impl.socket.receiveWake(endpoint.impl.rx, types.deadline(io, .fromSeconds(1)), &idle);
        const next = try receiver.open(endpoint.impl.plain, received.packet.?.data);
        try std.testing.expectEqual(crypto.wire.Kind.data_fec, next.header.kind);
        const header = try fec.packet.Header.decode(next.bytes);
        try std.testing.expectEqual(@as(u32, 1), header.group);
        try std.testing.expect(!seen[header.index]);
        seen[header.index] = true;
        if (header.index >= 3) try std.testing.expectEqual(@as(u8, 3), header.real_data);
    }
    try std.testing.expectEqualSlices(bool, &@as([5]bool, @splat(true)), &seen);
}
