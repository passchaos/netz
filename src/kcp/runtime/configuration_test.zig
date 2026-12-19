//! Live configuration, backpressure and committed-prefix pressure gates.
const std = @import("std");
const support = @import("rates/test_support.zig");
const mtu = @import("mtu.zig");
const types = @import("types.zig");

test "live authenticated UDP configuration changes preserve partial reads and counters" {
    for ([_]bool{ false, true }) |protected| {
        var backend = try support.Backend.initWithExecutors(support.allocator, 1);
        defer backend.deinit();
        const io = backend.io();
        var pair = try support.Pair.init(io, support.options(protected, true, false));
        defer pair.deinit();
        const message = "abcdefghijklmnopqrstuvwxyz";
        _ = try pair.outgoing.sendWithTimeout(message, .fromSeconds(2));
        var prefix: [5]u8 = undefined;
        try support.read(&pair.incoming, &prefix);
        try std.testing.expectEqualStrings("abcde", &prefix);
        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            const limits = mtu.budget(peer.local, peer.remote);
            try peer.session.setMtuWithinCapacity(limits.legacy);
            try peer.session.setMtuWithinCapacity(limits.capacity);
            try peer.session.setWindows(64, 128);
            try peer.session.setWindows(64, 256);
            try peer.session.setTiming(1, 10, 2, false);
            try peer.session.setMinimumRto(100);
            try peer.session.setMinimumRto(30);
            try peer.session.setAckPolicy(1, 0, true);
        }
        var rest: [21]u8 = undefined;
        try support.read(&pair.incoming, &rest);
        try std.testing.expectEqualStrings("fghijklmnopqrstuvwxyz", &rest);
        {
            var guard = pair.server.impl.lock();
            defer guard.unlock();
            const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
            const limits = mtu.budget(peer.local, peer.remote);
            try peer.session.setMtuWithinCapacity(limits.legacy);
            try peer.session.setMtuWithinCapacity(limits.capacity);
            try peer.session.setWindows(64, 128);
            try peer.session.setWindows(64, 256);
            try peer.session.setTiming(1, 10, 2, false);
            try peer.session.setMinimumRto(100);
            try peer.session.setAckPolicy(16, 1, true);
        }
        _ = try pair.outgoing.sendWithTimeout("client-after-config", .fromSeconds(2));
        var out: [32]u8 = undefined;
        try support.read(&pair.incoming, out[0.."client-after-config".len]);
        try std.testing.expectEqualStrings("client-after-config", out[0.."client-after-config".len]);
        _ = try pair.incoming.sendWithTimeout("server-after-config", .fromSeconds(2));
        try support.read(&pair.outgoing, out[0.."server-after-config".len]);
        try std.testing.expectEqualStrings("server-after-config", out[0.."server-after-config".len]);
        const client_stats = pair.client.stats();
        try std.testing.expect(client_stats.sent_datagrams > 0 and client_stats.received_datagrams > 0);
        try std.testing.expect(client_stats.sent_bytes > 0 and client_stats.received_bytes > 0);
        const server_stats = pair.server.stats();
        try std.testing.expect(server_stats.sent_datagrams > 0 and server_stats.received_datagrams > 0);
        {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            try std.testing.expectEqual(@as(?u32, 30), peer.session.config.minimum_rto_ms);
            try std.testing.expectEqual(@as(u16, 64), peer.session.config.send_window);
            try std.testing.expectEqual(@as(u16, 256), peer.session.config.receive_window);
            try std.testing.expectEqual(@as(u16, 1), peer.session.config.ack_flush_threshold);
            try std.testing.expectEqual(@as(u32, 0), peer.session.config.ack_max_delay_ms);
        }
    }
}

test "backpressure deadline preserves committed prefix and resumes" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(false, true, false);
    options.max_send_segments = 1;
    options.send_window = 8;
    options.congestion_control = false;
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    const mss = blk: {
        var guard = pair.client.impl.lock();
        defer guard.unlock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        break :blk peer.session.mss();
    };
    const payload = [_]u8{0x5a} ** 4096;
    var committed: usize = 0;
    try std.testing.expectError(error.Timeout, pair.outgoing.writeWithDeadline(&payload, &committed, types.deadline(io, .fromMilliseconds(20))));
    try std.testing.expectEqual(@as(usize, mss), committed);
    var first: [2048]u8 = undefined;
    try support.read(&pair.incoming, first[0..mss]);
    try std.testing.expectEqualSlices(u8, payload[0..mss], first[0..mss]);
    const Resume = struct {
        connection: *support.runtime.Connection,
        bytes: []const u8,
        committed: *usize,
        fn run(self: *@This()) anyerror!void {
            try self.connection.writeWithDeadline(self.bytes, self.committed, types.deadline(self.connection.owner.io, .fromSeconds(5)));
        }
    };
    var remaining: usize = 0;
    var writer_state: Resume = .{ .connection = &pair.outgoing, .bytes = payload[mss..], .committed = &remaining };
    var task = try std.Io.concurrent(io, Resume.run, .{&writer_state});
    defer task.cancel(io) catch {};
    var rest: [4096]u8 = undefined;
    try support.read(&pair.incoming, rest[0 .. payload.len - mss]);
    try task.await(io);
    try std.testing.expectEqual(payload.len - mss, remaining);
    try std.testing.expectEqualSlices(u8, payload[mss..], rest[0 .. payload.len - mss]);
}

const BackpressureWrite = struct {
    connection: *support.runtime.Connection,
    bytes: []const u8,
    committed: usize = 0,
    fn run(self: *@This()) anyerror!void {
        try self.connection.writeWithDeadline(self.bytes, &self.committed, types.deadline(self.connection.owner.io, .fromSeconds(5)));
    }
};

test "backpressure waits preserve committed prefix across cancel abort shutdown and remote close" {
    for (0..4) |mode| {
        var backend = try support.Backend.initWithExecutors(support.allocator, 2);
        defer backend.deinit();
        const io = backend.io();
        var options = support.options(false, true, false);
        options.max_send_segments = 1;
        options.send_window = 8;
        options.congestion_control = false;
        var pair = try support.Pair.init(io, options);
        defer pair.deinit();
        const mss = blk: {
            var guard = pair.client.impl.lock();
            defer guard.unlock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            break :blk peer.session.mss();
        };
        const payload = [_]u8{0x6b} ** 4096;
        var writing: BackpressureWrite = .{ .connection = &pair.outgoing, .bytes = &payload };
        var task = try std.Io.concurrent(io, BackpressureWrite.run, .{&writing});
        defer task.cancel(io) catch {};
        const until = types.deadline(io, .fromSeconds(2));
        while (true) {
            var guard = pair.client.impl.lock();
            const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
            const queued = peer.session.pendingSend() == 1 and writing.committed == mss;
            guard.unlock();
            if (queued) break;
            if (types.nowNs(io) >= until.raw.nanoseconds) return error.WriteNeverQueued;
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        switch (mode) {
            0 => try std.testing.expectError(error.Canceled, task.cancel(io)),
            1 => {
                pair.outgoing.abort();
                try std.testing.expectError(error.ConnectionClosed, task.await(io));
            },
            2 => {
                pair.client.shutdown();
                try std.testing.expectError(error.EndpointClosed, task.await(io));
            },
            else => {
                {
                    var guard = pair.server.impl.lock();
                    defer guard.unlock();
                    const peer = try pair.server.impl.peerInstance(pair.incoming.id, pair.incoming.instance);
                    try peer.closing(.aborted);
                }
                try std.testing.expectError(error.ConnectionClosed, task.await(io));
            },
        }
        try std.testing.expectEqual(@as(usize, mss), writing.committed);
    }
}
