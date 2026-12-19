//! Inherit the configured startup on both sides of real authenticated UDP.
const std = @import("std");
const support = @import("rates/test_support.zig");

test "congestion startup validates endpoint options before allocation" {
    var options = support.options(false, true, false);
    try options.validate();
    try std.testing.expectEqual(@as(u16, 1), options.congestion_startup.initial_window);
    try std.testing.expectEqual(@as(u16, 2), options.congestion_startup.slow_start_threshold);
    options.send_window = 4;
    options.congestion_startup.initial_window = 10;
    try std.testing.expectError(error.InvalidCongestionStartup, options.validate());
    options.congestion_startup.initial_window = 1;
    options.congestion_startup.slow_start_threshold = 1;
    try std.testing.expectError(error.InvalidCongestionStartup, options.validate());
}

test "congestion startup is inherited by connected and accepted peers with FEC on or off" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protected| {
        var options = support.options(protected, true, false);
        options.congestion_control = true;
        options.congestion_startup = .{ .initial_window = 10, .slow_start_threshold = 64 };
        var pair = try support.Pair.init(backend.io(), options);
        defer pair.deinit();
        for ([_]support.runtime.Connection{ pair.outgoing, pair.incoming }) |connection| {
            var guard = connection.owner.lock();
            defer guard.unlock();
            const peer = try connection.owner.peerInstance(connection.id, connection.instance);
            try std.testing.expectEqual(@as(u32, 10), peer.session.cwnd);
            try std.testing.expectEqual(@as(u32, 64), peer.session.ssthresh);
            try std.testing.expectEqual(@as(u64, 10) * peer.session.mss(), peer.session.increment);
        }
        const payload = [_]u8{17} ** 2048;
        var writer: support.Write = .{ .connection = &pair.outgoing, .bytes = &payload };
        var task = try std.Io.concurrent(backend.io(), support.Write.run, .{&writer});
        errdefer task.cancel(backend.io()) catch {};
        var received: [payload.len]u8 = undefined;
        try support.read(&pair.incoming, &received);
        try task.await(backend.io());
        try std.testing.expectEqual(payload.len, writer.committed);
        try std.testing.expectEqualSlices(u8, &payload, &received);
    }
}
