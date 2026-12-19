//! Reconnect, draining-capacity recycling and idle-timeout cleanup gates.
const std = @import("std");
const support = @import("rates/test_support.zig");
const runtime = support.runtime;
const types = @import("types.zig");

fn pollEmpty(endpoint: *runtime.Endpoint) !void {
    const until = types.deadline(endpoint.impl.io, .fromSeconds(2));
    while (true) {
        var guard = endpoint.impl.lock();
        const peers = endpoint.impl.peers.count();
        const timers = endpoint.impl.timers.len;
        guard.unlock();
        if (peers == 0 and timers == 0) return;
        if (types.nowNs(endpoint.impl.io) >= until.raw.nanoseconds) return error.PeerNotReleased;
        _ = try endpoint.impl.poll(until);
    }
}

fn exchange(pair: *support.Pair) !void {
    _ = try pair.outgoing.sendWithTimeout("live", .fromSeconds(2));
    var out: [4]u8 = undefined;
    try support.read(&pair.incoming, &out);
    try std.testing.expectEqualStrings("live", &out);
    _ = try pair.incoming.sendWithTimeout("back", .fromSeconds(2));
    try support.read(&pair.outgoing, &out);
    try std.testing.expectEqualStrings("back", &out);
}

fn readEof(connection: *runtime.Connection) anyerror!void {
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try connection.readWithTimeout(&byte, .fromSeconds(2)));
}

test "graceful close drains and permits a fresh connection with a new instance" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 2);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.max_connections = 1;
    options.max_pending = 1;
    options.max_draining = 1;
    options.drain_timeout_ms = 1000;
    options.idle_timeout_ms = 0;
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    const old_instance = pair.outgoing.instance;
    try exchange(&pair);
    var reader = try std.Io.concurrent(backend.io(), readEof, .{&pair.incoming});
    try pair.outgoing.closeWithTimeout(.fromSeconds(2));
    try reader.await(backend.io());
    var stale = pair.outgoing;
    try std.testing.expectError(error.ConnectionClosed, stale.sendWithTimeout("stale", .fromMilliseconds(20)));
    {
        var guard = pair.server.impl.lock();
        defer guard.unlock();
        try std.testing.expectEqual(@as(usize, 1), pair.server.impl.peers.count());
        try std.testing.expectEqual(@as(usize, 1), pair.server.impl.counts().draining);
    }
    var accepted = try std.Io.concurrent(backend.io(), acceptOne, .{&pair.server});
    defer if (accepted.cancel(backend.io())) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var next = try pair.client.connectWithTimeout(pair.server.address(), .fromSeconds(2));
    defer next.abort();
    var incoming = try accepted.await(backend.io());
    defer incoming.abort();
    try std.testing.expect(next.instance != old_instance);
    {
        var guard = pair.server.impl.lock();
        defer guard.unlock();
        try std.testing.expectEqual(@as(usize, 2), pair.server.impl.peers.count());
    }
    _ = try next.sendWithTimeout("fresh", .fromSeconds(2));
    var out: [5]u8 = undefined;
    try support.read(&incoming, &out);
    try std.testing.expectEqualStrings("fresh", &out);
}

fn acceptOne(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(2));
}

test "zero draining capacity rejects until the old peer expires then reconnects" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 2);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.max_connections = 1;
    options.max_pending = 1;
    options.max_draining = 0;
    options.drain_timeout_ms = 20;
    options.idle_timeout_ms = 0;
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    try exchange(&pair);
    var reader = try std.Io.concurrent(backend.io(), readEof, .{&pair.incoming});
    try pair.outgoing.closeWithTimeout(.fromSeconds(2));
    try reader.await(backend.io());
    var rejected = try std.Io.concurrent(backend.io(), acceptOne, .{&pair.server});
    var rejected_live = true;
    defer if (rejected_live) {
        if (rejected.cancel(backend.io())) |value| {
            var conn = value;
            conn.abort();
        } else |_| {}
    };
    try std.testing.expectError(error.ServerRejected, pair.client.connectWithTimeout(pair.server.address(), .fromSeconds(2)));
    try std.testing.expectError(error.Canceled, rejected.cancel(backend.io()));
    rejected_live = false;
    try pollEmpty(&pair.server);
    try pollEmpty(&pair.client);
    var accepted = try std.Io.concurrent(backend.io(), acceptOne, .{&pair.server});
    defer if (accepted.cancel(backend.io())) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var next = try pair.client.connectWithTimeout(pair.server.address(), .fromSeconds(2));
    defer next.abort();
    var incoming = try accepted.await(backend.io());
    defer incoming.abort();
    _ = try next.sendWithTimeout("again", .fromSeconds(2));
    var out: [5]u8 = undefined;
    try support.read(&incoming, &out);
    try std.testing.expectEqualStrings("again", &out);
}

test "idle timeout releases timers and peers before reconnect" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 2);
    defer backend.deinit();
    var options = support.options(false, true, false);
    options.max_connections = 1;
    options.max_pending = 1;
    options.max_draining = 1;
    options.idle_timeout_ms = 20;
    options.drain_timeout_ms = 10;
    var pair = try support.Pair.init(backend.io(), options);
    defer pair.deinit();
    try exchange(&pair);
    try pollEmpty(&pair.server);
    try pollEmpty(&pair.client);
    try std.testing.expectError(error.ConnectionClosed, pair.outgoing.sendWithTimeout("expired", .fromMilliseconds(20)));
    var accepted = try std.Io.concurrent(backend.io(), acceptOne, .{&pair.server});
    defer if (accepted.cancel(backend.io())) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    var next = try pair.client.connectWithTimeout(pair.server.address(), .fromSeconds(2));
    defer next.abort();
    var incoming = try accepted.await(backend.io());
    defer incoming.abort();
    _ = try next.sendWithTimeout("renewed", .fromSeconds(2));
    var out: [7]u8 = undefined;
    try support.read(&incoming, &out);
    try std.testing.expectEqualStrings("renewed", &out);
}
