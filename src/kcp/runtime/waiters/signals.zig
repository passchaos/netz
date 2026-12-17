//! Interest bit and progress counter share the internal futex word. Every
//! mutation runs under endpoint state; packet, generation and byte counters
//! retain their full widths. Empty-interest notifications avoid tail loads.
const std = @import("std");
const Impl = @import("../owner.zig").Impl;
const Peer = @import("../peer.zig").Peer;
const registry = @import("registry.zig");
const subscription_threshold = @import("../owner.zig").subscription_threshold;
const interest: u32 = 1;
pub const Change = union(enum) { all, peer: *Peer, handoff, publish };

/// Shared-mode storage is active for explicit per-connection endpoints after
/// the second retained instance and for high-fanout broadcast endpoints.
pub inline fn enabled(owner: *Impl) bool {
    if (owner.options.notification_policy == .per_connection) return owner.next_instance > 2;
    return owner.options.max_connections > subscription_threshold;
}
pub fn enable(owner: *Impl) void {
    // Round upward, never backward: a global waiter can be between unlock and
    // futex registration. Clearing an odd bit could restore its old value.
    if (owner.progress.load(.monotonic) & interest != 0) _ = owner.progress.fetchAdd(1, .release);
    owner.io.futexWake(u32, &owner.progress.raw, std.math.maxInt(u32));
    owner.wake.set(owner.io);
    owner.signalDirectWake();
}
pub inline fn has(owner: *Impl) bool {
    return enabled(owner) and owner.progress.load(.monotonic) & interest != 0;
}
fn refresh(owner: *Impl, entries: *registry.Registry) void {
    const before = owner.progress.load(.monotonic);
    const after = (before & ~interest) | @as(u32, @intFromBool(entries.first != null));
    if (before != after) owner.progress.store(after, .release);
}
pub fn subscribe(owner: *Impl, peer: *Peer, node: *registry.Node) void {
    owner.waiters().insert(.{ .id = peer.timer.id, .instance = peer.instance }, node);
    _ = owner.progress.fetchOr(interest, .release);
}
pub fn unsubscribe(owner: *Impl, node: *registry.Node) void {
    const entries = owner.waiters();
    entries.remove(node);
    refresh(owner, entries);
}
pub fn mark(owner: *Impl, peer: *Peer) void {
    if (has(owner)) owner.waiters().changed(.{ .id = peer.timer.id, .instance = peer.instance });
}
/// Cleanup passes receive ownership without creating a global state change.
pub fn handoff(owner: *Impl) void {
    if (!has(owner)) return;
    const entries = owner.waiters();
    entries.handoff();
    entries.publish(owner.io);
    refresh(owner, entries);
}
fn notifyInterested(owner: *Impl, change: Change) void {
    const entries = owner.waiters();
    switch (change) {
        .all => entries.all(),
        .peer => |peer| {
            entries.changed(.{ .id = peer.timer.id, .instance = peer.instance });
            // Application progress can leave reception unowned. Pass one
            // waiting operation the socket while its peers consume/send data.
            if (owner.receive_mutex.state.load(.acquire) == .unlocked) entries.handoff();
        },
        .handoff => entries.handoff(),
        .publish => {},
    }
    entries.publish(owner.io);
    refresh(owner, entries);
}
pub inline fn notify(owner: *Impl, change: Change) void {
    if (!enabled(owner)) {
        _ = owner.progress.fetchAdd(1, .release);
        owner.io.futexWake(u32, &owner.progress.raw, std.math.maxInt(u32));
        owner.wake.set(owner.io);
        owner.signalDirectWake();
        return;
    }
    if (has(owner)) @call(.never_inline, notifyInterested, .{ owner, change });
    // Adding two preserves interest through unsigned wrap. A notification
    // always wakes the global futex; interest-only updates carry no data event.
    _ = owner.progress.fetchAdd(2, .release);
    owner.io.futexWake(u32, &owner.progress.raw, std.math.maxInt(u32));
    owner.wake.set(owner.io);
    owner.signalDirectWake();
}

test "progress wrap preserves interest until publication and does not create phantom subscribers" {
    const support = @import("../rates/test_support.zig");
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.notification_policy = .per_connection;
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, backend.io(), .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const owner = endpoint.impl;
    const psk = [_]u8{0x42} ** 32;
    const first = try owner.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, owner.options.parameters, owner.options.parameters, false);
    const second = try owner.create(43, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, owner.options.parameters, owner.options.parameters, false);
    var guard = owner.lock();
    defer guard.unlock();
    try std.testing.expect(owner.receive_mutex.tryLock());
    defer owner.receive_mutex.unlock(owner.io);
    owner.progress.store(std.math.maxInt(u32) - 1, .release);
    owner.changedPeer(first);
    try std.testing.expectEqual(@as(u32, 0), owner.progress.load(.acquire));
    try std.testing.expect(!has(owner));
    var node: registry.Node = .{};
    owner.progress.store(std.math.maxInt(u32) - 1, .release);
    subscribe(owner, first, &node);
    try std.testing.expect(has(owner));
    owner.changedPeer(second);
    try std.testing.expectEqual(@as(u32, 1), owner.progress.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), node.progress.load(.acquire));
    owner.changedPeer(first);
    try std.testing.expectEqual(@as(u32, 2), owner.progress.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), node.progress.load(.acquire));
    try std.testing.expect(!has(owner));
    unsubscribe(owner, &node);
    try std.testing.expect(owner.waiters().first == null);
}

test "single-peer reuse cannot restore a global waiter's pre-removal progress value" {
    const support = @import("../rates/test_support.zig");
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.notification_policy = .per_connection;
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const owner = endpoint.impl;
    const psk = [_]u8{0x42} ** 32;
    _ = try owner.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, owner.options.parameters, owner.options.parameters, false);
    var guard = owner.lock();
    defer guard.unlock();
    try std.testing.expect(!enabled(owner));
    owner.progress.store(std.math.maxInt(u32), .release);
    owner.changed();
    try std.testing.expectEqual(@as(u32, 0), owner.progress.load(.acquire));
    try std.testing.expect(!has(owner));
    const observed: u32 = 8;
    owner.progress.store(observed, .release);
    owner.remove(42);
    _ = try owner.create(42, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, owner.options.parameters, owner.options.parameters, false);
    try std.testing.expect(enabled(owner) and !has(owner));
    try std.testing.expectEqual(@as(u32, observed + 2), owner.progress.load(.acquire));
    guard.unlock();
    const until = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    try io.futexWaitTimeout(u32, &owner.progress.raw, observed, .{ .deadline = until });
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds < until.raw.nanoseconds);
}

test "peer progress hands an unowned receiver to one waiter and keeps owned reception isolated" {
    const support = @import("../rates/test_support.zig");
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    for ([_]bool{ false, true }) |owned| {
        var options = support.options(false, true, false);
        options.notification_policy = .per_connection;
        var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
        defer endpoint.deinit();
        const owner = endpoint.impl;
        const psk = [_]u8{0x42} ** 32;
        const first = try owner.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, owner.options.parameters, owner.options.parameters, false);
        const second = try owner.create(43, endpoint.address(), psk, [_]u8{3} ** 32, [_]u8{4} ** 32, owner.options.parameters, owner.options.parameters, false);
        const third = try owner.create(44, endpoint.address(), psk, [_]u8{5} ** 32, [_]u8{6} ** 32, owner.options.parameters, owner.options.parameters, false);
        var guard = owner.lock();
        defer guard.unlock();
        if (owned) try std.testing.expect(owner.receive_mutex.tryLock());
        defer if (owned) owner.receive_mutex.unlock(io);
        var nodes: [3]registry.Node = @splat(.{});
        subscribe(owner, second, &nodes[0]);
        subscribe(owner, first, &nodes[1]);
        subscribe(owner, third, &nodes[2]);
        owner.changedPeer(first);
        try std.testing.expectEqual(@as(u32, 1), nodes[1].progress.load(.acquire));
        try std.testing.expectEqual(@as(u32, if (owned) 0 else 1), nodes[0].progress.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0), nodes[2].progress.load(.acquire));
        for (&nodes) |*node| unsubscribe(owner, node);
        try std.testing.expect(!has(owner));
    }
}

test "both public notification policies deliver encrypted FEC data on shared endpoints" {
    const support = @import("../rates/test_support.zig");
    const runtime = support.runtime;
    const Reader = struct {
        fn run(connection: *runtime.Connection, bytes: []u8) anyerror!void {
            try support.read(connection, bytes);
        }
    };
    for ([_]u8{ 1, 4 }) |executors| {
        var backend = try support.Backend.initWithExecutors(support.allocator, executors);
        defer backend.deinit();
        const io = backend.io();
        for ([_]runtime.NotificationPolicy{ .broadcast, .per_connection }) |policy| {
            var options = support.options(true, true, true);
            options.notification_policy = policy;
            var pair = try support.Pair.init(io, options);
            defer pair.deinit();
            var second = try pair.add();
            defer second.outgoing.abort();
            defer second.incoming.abort();
            try std.testing.expectEqual(policy, pair.client.impl.options.notification_policy);
            try std.testing.expectEqual(policy, pair.server.impl.options.notification_policy);
            var first_bytes: [5]u8 = undefined;
            var second_bytes: [5]u8 = undefined;
            var first_read = try std.Io.concurrent(io, Reader.run, .{ &pair.incoming, &first_bytes });
            defer first_read.cancel(io) catch {};
            var second_read = try std.Io.concurrent(io, Reader.run, .{ &second.incoming, &second_bytes });
            defer second_read.cancel(io) catch {};
            _ = try pair.outgoing.sendWithTimeout("alpha", .fromSeconds(5));
            _ = try second.outgoing.sendWithTimeout("bravo", .fromSeconds(5));
            try first_read.await(io);
            try second_read.await(io);
            try std.testing.expectEqualStrings("alpha", &first_bytes);
            try std.testing.expectEqualStrings("bravo", &second_bytes);
        }
    }
}
