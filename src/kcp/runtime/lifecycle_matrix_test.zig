//! Multi-peer lifecycle matrix across FEC and notification policies.
const std = @import("std");
const support = @import("rates/test_support.zig");
const runtime = support.runtime;
const types = @import("types.zig");

fn acceptConn(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(5));
}

fn readEof(conn: *runtime.Connection) anyerror!void {
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try conn.readWithTimeout(&byte, .fromSeconds(2)));
}

fn exchangePair(client: *runtime.Connection, server: *runtime.Connection, message: []const u8) !void {
    var out: [64]u8 = undefined;
    _ = try client.sendWithTimeout(message, .fromSeconds(2));
    try support.read(server, out[0..message.len]);
    try std.testing.expectEqualStrings(message, out[0..message.len]);
    _ = try server.sendWithTimeout(message, .fromSeconds(2));
    try support.read(client, out[0..message.len]);
    try std.testing.expectEqualStrings(message, out[0..message.len]);
}

fn closePair(client: *runtime.Connection, server: *runtime.Connection) !void {
    var reader = try std.Io.concurrent(client.owner.io, readEof, .{server});
    defer reader.cancel(client.owner.io) catch {};
    try client.closeWithTimeout(.fromSeconds(2));
    try reader.await(client.owner.io);
}

fn empty(endpoint: *runtime.Endpoint) bool {
    var guard = endpoint.impl.lock();
    defer guard.unlock();
    return endpoint.impl.peers.count() == 0 and endpoint.impl.timers.len == 0 and
        endpoint.impl.pending.count() == 0 and endpoint.impl.accepted.items.len == 0;
}

fn pollEmpty(endpoint: *runtime.Endpoint) !void {
    const io = endpoint.impl.io;
    const until = types.nowNs(io) + 2 * std.time.ns_per_s;
    while (!empty(endpoint)) {
        if (types.nowNs(io) >= until) return error.StateNotReleased;
        _ = endpoint.impl.poll(types.deadline(io, .fromMilliseconds(5))) catch |err| switch (err) {
            error.Timeout => {},
            else => return err,
        };
    }
}

fn pollPairEmpty(client: *runtime.Endpoint, server: *runtime.Endpoint) !void {
    const io = client.impl.io;
    const until = types.nowNs(io) + 2 * std.time.ns_per_s;
    while (!empty(client) or !empty(server)) {
        if (types.nowNs(io) >= until) return error.StateNotReleased;
        _ = client.impl.poll(types.deadline(io, .fromMilliseconds(5))) catch |err| switch (err) {
            error.Timeout => {},
            else => return err,
        };
        _ = server.impl.poll(types.deadline(io, .fromMilliseconds(5))) catch |err| switch (err) {
            error.Timeout => {},
            else => return err,
        };
    }
}

fn matrixOptions(fec: bool, policy: runtime.NotificationPolicy) runtime.Options {
    var options = support.options(fec, true, false);
    options.notification_policy = policy;
    options.parameters.ack_threshold = 1;
    options.parameters.ack_delay_ms = 0;
    options.max_connections = 4;
    options.max_pending = 4;
    options.max_draining = 8;
    options.drain_timeout_ms = 30;
    options.idle_timeout_ms = 0;
    return options;
}

test "multi-peer reconnect and draining matrix covers FEC and notification policies" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    inline for (.{ false, true }) |fec| {
        inline for (.{ runtime.NotificationPolicy.broadcast, runtime.NotificationPolicy.per_connection }) |policy| {
            const options = matrixOptions(fec, policy);
            var listener = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
            defer listener.deinit();
            var client = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
            defer client.deinit();
            var clients: [4]runtime.Connection = undefined;
            var servers: [4]runtime.Connection = undefined;
            for (0..4) |index| {
                var accepting = try std.Io.concurrent(io, acceptConn, .{&listener});
                errdefer if (accepting.cancel(io)) |value| {
                    var conn = value;
                    conn.abort();
                } else |_| {};
                clients[index] = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
                servers[index] = try accepting.await(io);
                var message: [16]u8 = undefined;
                const text = try std.fmt.bufPrint(&message, "peer-{d}", .{index});
                try exchangePair(&clients[index], &servers[index], text);
            }
            for (0..4) |index| try closePair(&clients[index], &servers[index]);
            {
                var guard = listener.impl.lock();
                defer guard.unlock();
                try std.testing.expectEqual(@as(usize, 4), listener.impl.peers.count());
                try std.testing.expectEqual(@as(usize, 4), listener.impl.counts().draining);
            }
            var accepting = try std.Io.concurrent(io, acceptConn, .{&listener});
            errdefer if (accepting.cancel(io)) |value| {
                var conn = value;
                conn.abort();
            } else |_| {};
            var fresh = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
            defer fresh.abort();
            var fresh_server = try accepting.await(io);
            defer fresh_server.abort();
            try exchangePair(&fresh, &fresh_server, "fresh-during-drain");
            try closePair(&fresh, &fresh_server);
            try pollPairEmpty(&client, &listener);
            try std.testing.expectEqual(@as(u64, 5), listener.stats().accepted);
            try std.testing.expectEqual(@as(usize, 0), client.impl.peers.count());
        }
    }
}

test "multi-peer idle-timeout cleanup matrix covers FEC and notification policies" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 2);
    defer backend.deinit();
    const io = backend.io();
    inline for (.{ false, true }) |fec| {
        inline for (.{ runtime.NotificationPolicy.broadcast, runtime.NotificationPolicy.per_connection }) |policy| {
            var options = matrixOptions(fec, policy);
            options.idle_timeout_ms = 20;
            options.drain_timeout_ms = 10;
            var listener = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
            defer listener.deinit();
            var client = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
            defer client.deinit();
            var clients: [2]runtime.Connection = undefined;
            var servers: [2]runtime.Connection = undefined;
            for (0..2) |index| {
                var accepting = try std.Io.concurrent(io, acceptConn, .{&listener});
                errdefer if (accepting.cancel(io)) |value| {
                    var conn = value;
                    conn.abort();
                } else |_| {};
                clients[index] = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
                servers[index] = try accepting.await(io);
                var message: [16]u8 = undefined;
                const text = try std.fmt.bufPrint(&message, "idle-{d}", .{index});
                try exchangePair(&clients[index], &servers[index], text);
            }
            try pollPairEmpty(&client, &listener);
            var stale = clients[0];
            var committed: usize = 0;
            try std.testing.expectError(error.ConnectionClosed, stale.writeWithDeadline("stale", &committed, types.deadline(io, .fromSeconds(1))));
            try std.testing.expectEqual(@as(usize, 0), committed);
        }
    }
}
