const std = @import("std");
const runtime = @import("../mod.zig");
const initial = @import("initial.zig");
const settings = @import("settings.zig");
const support = @import("../rates/test_support.zig");
const a = std.testing.allocator;
const psk = [_]u8{0x42} ** 32;
const Policy = @import("parameters.zig").Policy;
const custom: Policy = .{ .max_group_age_ms = 50, .max_retained_age_ms = 200, .min_parity_data_shards = 3, .skip_parity_gap_ms = 25 };
fn options(policy: Policy) runtime.Options {
    return .{ .psk = psk, .parameters = .{ .fec_data = 3, .fec_parity = 2 }, .fec_policy = policy, .congestion_control = false };
}

test "initial FEC option validates disabled profiles and every policy bound" {
    try (runtime.Options{ .psk = psk }).validate();
    try options(custom).validate();
    try std.testing.expectError(error.FecDisabled, (runtime.Options{ .psk = psk, .fec_policy = .{ .max_group_age_ms = 50 } }).validate());
    for ([_]Policy{
        .{ .max_group_age_ms = 0 },       .{ .max_group_age_ms = 60001 },
        .{ .max_retained_age_ms = 0 },    .{ .max_retained_age_ms = 60001 },
        .{ .min_parity_data_shards = 0 }, .{ .min_parity_data_shards = 4 },
        .{ .skip_parity_gap_ms = 60001 },
    }) |invalid| try std.testing.expectError(error.InvalidFecPolicy, options(invalid).validate());
    try options(.{ .max_group_age_ms = 60000, .max_retained_age_ms = 60000, .min_parity_data_shards = 3, .skip_parity_gap_ms = 60000 }).validate();
}

test "initial FEC tail survives maximum packet writes and disabled buffers have no policy" {
    for ([_]usize{ 0, 1, 2, 31, 1280, 65507 }) |capacity| {
        const packet = try initial.init(a, capacity, true, custom);
        defer initial.deinit(a, packet, true);
        @memset(packet, 0xee);
        try std.testing.expectEqual(capacity, packet.len);
        try std.testing.expectEqual(custom, initial.get(packet, true));
        const disabled = try initial.init(a, capacity, false, .{});
        defer initial.deinit(a, disabled, false);
        @memset(disabled, 0xaa);
        try std.testing.expectEqual(Policy{}, initial.get(disabled, false));
    }
    try std.testing.expectError(error.Overflow, initial.init(a, std.math.maxInt(usize), true, custom));
}

test "shared activation preserves packet and policy with bounded indexed storage" {
    for ([_]usize{ 0, 1, 7, 8, 31, 1280, 1281 }) |capacity| {
        for ([_]bool{ false, true }) |protected| {
            const packet = try initial.init(a, capacity, protected, custom);
            defer initial.deinit(a, packet, protected);
            @memset(packet, 0x5a);
            const activated = try initial.activate(a, packet, protected, 5);
            defer initial.deinitActive(a, activated, protected);
            try std.testing.expectEqualSlices(u8, packet, activated);
            try std.testing.expectEqual(initial.get(packet, protected), initial.get(activated, protected));
            const entries = initial.registry(activated, protected);
            try std.testing.expectEqual(@as(usize, 16), entries.buckets.len);
            @memset(activated, 0xa5);
            try std.testing.expectEqual(@as(usize, 16), entries.buckets.len);
            for (entries.buckets) |bucket| try std.testing.expect(bucket == null);
            try std.testing.expectError(error.Overflow, initial.activate(a, packet, protected, std.math.maxInt(usize)));
        }
    }
}
fn activationFailure(allocator: std.mem.Allocator, io: std.Io) !void {
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_connections = 2, .max_pending = 1, .max_draining = 1, .notification_policy = .per_connection });
    defer endpoint.deinit();
    const owner = endpoint.impl;
    const first = try owner.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, owner.options.parameters, owner.options.parameters, false);
    try first.session.send("held");
    const old = owner.plain.ptr;
    _ = owner.create(43, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, owner.options.parameters, owner.options.parameters, false) catch |err| {
        try std.testing.expect(owner.plain.ptr == old and owner.peers.get(42).? == first);
        try std.testing.expectEqual(@as(u64, 2), owner.next_instance);
        try std.testing.expectEqual(@as(usize, 1), owner.peers.count());
        try std.testing.expectEqual(@as(usize, 1), first.session.pendingSend());
        return err;
    };
    try std.testing.expect(owner.plain.ptr != old and owner.peers.get(42).? == first);
    try std.testing.expectEqual(@as(usize, 1), first.session.pendingSend());
    try std.testing.expectEqual(@as(usize, owner.options.parameters.mtu), first.out.len);
    try std.testing.expectEqual(@as(usize, 8), owner.waiters().buckets.len);
}
test "every shared activation allocation failure preserves existing peer and mono storage" {
    var backend = try support.Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    try std.testing.checkAllAllocationFailures(a, activationFailure, .{backend.io()});
}

test "broadcast notification default retains original storage across multiple instances" {
    var backend = try support.Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    var endpoint = try runtime.Endpoint.bind(a, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    try std.testing.expectEqual(runtime.NotificationPolicy.broadcast, endpoint.impl.options.notification_policy);
    const old = endpoint.impl.plain.ptr;
    const first = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    _ = try endpoint.impl.create(43, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, endpoint.impl.options.parameters, endpoint.impl.options.parameters, false);
    try std.testing.expectEqual(@as(u64, 3), endpoint.impl.next_instance);
    try std.testing.expect(!@import("../waiters/signals.zig").enabled(endpoint.impl));
    try std.testing.expect(old == endpoint.impl.plain.ptr and endpoint.impl.peers.get(42).? == first);
    var guard = endpoint.impl.lock();
    defer guard.unlock();
    endpoint.impl.progress.store(std.math.maxInt(u32), .release);
    endpoint.impl.changedPeer(first);
    try std.testing.expectEqual(@as(u32, 0), endpoint.impl.progress.load(.acquire));
}

test "high-fanout broadcast endpoints allocate shared subscriptions at bind" {
    var backend = try support.Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    const threshold = @import("../owner.zig").subscription_threshold;
    var high = try runtime.Endpoint.bind(a, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_connections = threshold + 1, .max_pending = 1, .max_draining = 1 });
    defer high.deinit();
    try std.testing.expect(@import("../waiters/signals.zig").enabled(high.impl));
    try std.testing.expect(high.impl.waiters().buckets.len > 0);
    var low = try runtime.Endpoint.bind(a, backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_connections = threshold, .max_pending = 1, .max_draining = 1 });
    defer low.deinit();
    try std.testing.expect(!@import("../waiters/signals.zig").enabled(low.impl));
}
fn highFanoutAllocation(allocator: std.mem.Allocator, io: std.Io) !void {
    const threshold = @import("../owner.zig").subscription_threshold;
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .max_connections = threshold + 1, .max_pending = 1, .max_draining = 1 });
    defer endpoint.deinit();
    try std.testing.expect(@import("../waiters/signals.zig").enabled(endpoint.impl));
}
test "high-fanout broadcast bind releases every allocation failure point" {
    var backend = try support.Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    try std.testing.checkAllAllocationFailures(a, highFanoutAllocation, .{backend.io()});
}
test "runtime settings copy preserves every option except separately owned FEC policy" {
    var configuration = options(custom);
    configuration.max_connections = 8;
    configuration.max_pending = 4;
    configuration.max_draining = 9;
    configuration.handshake_timeout_ms = 91;
    configuration.udp_batch_size = 7;
    const copied = settings.copy(configuration);
    inline for (std.meta.fields(@TypeOf(copied))) |field| {
        try std.testing.expectEqualDeep(@field(configuration, field.name), @field(copied, field.name));
    }
    try std.testing.expectEqual(std.meta.fields(runtime.Options).len - 1, std.meta.fields(@TypeOf(copied)).len);
    try std.testing.expect(!@hasField(@TypeOf(copied), "fec_policy"));
}

test "initial FEC policy precedes first peer data and survives per-instance overrides and reuse" {
    var backend = try support.Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    var endpoint = try runtime.Endpoint.bind(a, backend.io(), .{ .ip4 = .loopback(0) }, options(custom));
    defer endpoint.deinit();
    try std.testing.expectEqual(custom, endpoint.impl.initialFecPolicy());
    for ([_]bool{ false, true }) |server| {
        const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options(custom).parameters, options(custom).parameters, server);
        var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
        try std.testing.expectEqual(custom, try connection.fecPolicy());
        try std.testing.expectEqual(@as(u32, 50), p.encoder.?.config.max_group_age_ms);
        try std.testing.expectEqual(@as(u32, 200), p.decoder.?.config.max_age_ms);
        try p.encoder.?.push("first-packet", 100);
        try std.testing.expectEqual(@as(?u32, 150), p.encoder.?.check(100));
        try connection.setFecPolicy(.{});
        try std.testing.expectEqual(Policy{}, try connection.fecPolicy());
        try std.testing.expectEqual(custom, endpoint.impl.initialFecPolicy());
        connection.abort();
    }
}

fn accept(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(5));
}
test "negotiated UDP connections inherit independent client and listener FEC policies" {
    var backend = try support.Backend.initWithExecutors(a, 2);
    defer backend.deinit();
    const io = backend.io();
    const client_policy: Policy = .{ .max_group_age_ms = 50, .max_retained_age_ms = 200, .min_parity_data_shards = 3, .skip_parity_gap_ms = 25 };
    const server_policy: Policy = .{ .max_group_age_ms = 10, .max_retained_age_ms = 300, .min_parity_data_shards = 2, .skip_parity_gap_ms = 5 };
    var listener = try runtime.Endpoint.bind(a, io, .{ .ip4 = .loopback(0) }, options(server_policy));
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(a, io, .{ .ip4 = .loopback(0) }, options(client_policy));
    defer client.deinit();
    var accepting = try std.Io.concurrent(io, accept, .{&listener});
    defer if (accepting.cancel(io)) |conn| {
        var c = conn;
        c.abort();
    } else |_| {};
    var outgoing = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
    defer outgoing.abort();
    var incoming = try accepting.await(io);
    defer incoming.abort();
    try std.testing.expectEqual(client_policy, try outgoing.fecPolicy());
    try std.testing.expectEqual(server_policy, try incoming.fecPolicy());
    for ([_][]const u8{ "alpha", "bravo", "charlie" }) |message| {
        _ = try outgoing.sendWithTimeout(message, .fromSeconds(1));
        var out: [32]u8 = undefined;
        try support.read(&incoming, out[0..message.len]);
        try std.testing.expectEqualStrings(message, out[0..message.len]);
        _ = try incoming.sendWithTimeout(message, .fromSeconds(1));
        try support.read(&outgoing, out[0..message.len]);
        try std.testing.expectEqualStrings(message, out[0..message.len]);
    }
    try std.testing.expectEqual(client_policy, client.impl.initialFecPolicy());
    try std.testing.expectEqual(server_policy, listener.impl.initialFecPolicy());
}

fn allocateEndpoint(allocator: std.mem.Allocator, io: std.Io) !void {
    var endpoint = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, options(custom));
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options(custom).parameters, options(custom).parameters, false);
    try std.testing.expectEqual(custom, endpoint.impl.initialFecPolicy());
    try std.testing.expectEqual(@as(u32, 50), p.encoder.?.config.max_group_age_ms);
}
test "initial FEC endpoint and peer creation release every allocation failure point" {
    var backend = try support.Backend.initWithExecutors(a, 1);
    defer backend.deinit();
    try std.testing.checkAllAllocationFailures(a, allocateEndpoint, .{backend.io()});
}
