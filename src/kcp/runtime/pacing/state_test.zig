//! Exercise owned reservations, actual-send limits and bounded clock handling.
const std = @import("std");
const State = @import("state.zig").State;

test "pacing owns queued plaintext and preserves FIFO scheduling" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4 }, 100, 1000, 0);
    defer state.deinit();
    var bytes = [_]u8{17} ** 64;
    try state.push(.data, &bytes, null, 100, 0);
    bytes[0] = 99;
    try state.push(.data_fec, "parity", null, 100, 0);
    try state.push(.data, "later", null, 100, 0);
    try std.testing.expectEqual(@as(u8, 17), state.bytes[0]);
    try std.testing.expectEqual(@as(u64, 100_000_000), state.entries[2].ready_ns);
    state.consume(100, state.actual.last_ns);
    try state.push(.data, "wrapped", null, 100, 0);
    try std.testing.expectEqual(@as(u64, 200_000_000), state.earliest(0));
    try std.testing.expect(!state.permit(2, 0, 1_000_000));
    try std.testing.expect(state.blocked_ns > 0);
}
test "pacing actual budget prevents a stalled queue from producing catch-up bursts" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 8 }, 100, 1000, 0);
    defer state.deinit();
    for (0..6) |_| try state.push(.data, "packet", null, 100, 0);
    const resumed: u64 = 1_000_000_000;
    for (0..2) |_| {
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, resumed).bytes);
        state.actual.commit(100);
    }
    const wait = state.actual.peek(100, resumed);
    try std.testing.expectEqual(@as(usize, 0), wait.bytes);
    try std.testing.expectEqual(@as(?u64, resumed + 100_000_000), wait.ready_ns);
}
test "pacing validates FEC reservation and lazy allocation failures release storage" {
    const Config = @import("config.zig").Config;
    try (Config{ .enabled = true }).validate(3);
    try std.testing.expectError(error.InvalidPacingPolicy, (Config{ .enabled = true, .burst_packets = 7 }).validate(3));
    try std.testing.expectError(error.InvalidPacingPolicy, (Config{ .enabled = false, .max_bytes_per_second = 1 }).validate(0));
    for ([_]usize{ 0, 1 }) |fail_index| {
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_index });
        var state = try State.init(failing.allocator(), .{ .enabled = true }, 1280, 1000, 0);
        try std.testing.expectEqual(@as(usize, 0), state.bytes.len);
        try std.testing.expectEqual(@as(usize, 0), state.entries.len);
        try std.testing.expectError(error.OutOfMemory, state.push(.data, "queued", null, 100, 0));
        try std.testing.expectEqual(@as(usize, 0), state.count);
        state.deinit();
        try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
}
test "pacing lazy storage compacts and releases after draining" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 4, .queue_packets = 16 }, 64, 100_000, 0);
    defer state.deinit();
    try std.testing.expectEqual(@as(usize, 0), state.bytes.len);
    var payload: [40]u8 = undefined;
    for (0..4) |i| {
        @memset(&payload, @intCast(0x10 + i));
        try state.push(.data, &payload, null, 50, 0);
    }
    try std.testing.expectEqual(@as(usize, 4), state.count);
    try std.testing.expect(state.bytes.len >= 160);
    try std.testing.expectEqual(@as(u8, 0x10), state.bytes[0]);
    state.consume(50, state.actual.last_ns);
    state.consume(50, state.actual.last_ns);
    try std.testing.expectEqual(@as(usize, 80), state.bytes_head);
    for (4..12) |i| {
        @memset(&payload, @intCast(0x10 + i));
        try state.push(.data, &payload, null, 50, 0);
    }
    try std.testing.expectEqual(@as(usize, 10), state.count);
    for (0..10) |i| {
        const entry = state.entries[(state.head + i) % state.entries.len];
        const expected: u8 = @intCast(0x12 + i);
        try std.testing.expectEqual(expected, state.bytes[@as(usize, entry.offset)]);
    }
    try std.testing.expect(state.bytes.len <= 16 * 64);
    while (state.count > 0) state.consume(50, state.actual.last_ns);
    try std.testing.expectEqual(@as(usize, 0), state.bytes.len);
    try std.testing.expectEqual(@as(usize, 0), state.entries.len);
}
test "pacing direct admission reserves both budgets without queue storage" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4 }, 100, 1000, 0);
    defer state.deinit();
    try std.testing.expect(state.directReady(100, 0));
    state.commitDirect(100, 0);
    try std.testing.expectEqual(@as(usize, 0), state.bytes.len);
    try std.testing.expectEqual(@as(usize, 0), state.entries.len);
    try std.testing.expectEqual(@as(u64, 1), state.sent);
    try std.testing.expectEqual(@as(u64, 100), state.charged_bytes);
    try std.testing.expect(state.directReady(100, 0));
    state.commitDirect(100, 0);
    try std.testing.expect(!state.directReady(100, 0));
    state.mirrored = false;
    state.plan.credits = @as(u128, state.plan.config.burst_bytes) * std.time.ns_per_s;
    state.actual.credits = 0;
    try std.testing.expect(!state.directReady(100, 0));
}
test "pacing mirrored direct path keeps both budgets identical" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4 }, 100, 1000, 0);
    defer state.deinit();
    try std.testing.expect(state.mirrored);
    try std.testing.expect(state.directReady(100, 0));
    try std.testing.expectEqual(state.plan.credits, state.actual.credits);
    try std.testing.expectEqual(state.plan.last_ns, state.actual.last_ns);
    state.commitDirect(100, 0);
    try std.testing.expectEqual(state.plan.credits, state.actual.credits);
    try std.testing.expectEqual(state.plan.last_ns, state.actual.last_ns);
    try std.testing.expect(state.directReady(100, 100_000_000));
    state.commitDirect(100, 100_000_000);
    try std.testing.expectEqual(state.plan.credits, state.actual.credits);
    try std.testing.expectEqual(state.plan.last_ns, state.actual.last_ns);
    try std.testing.expect(state.directReady(100, 100_000_000));
    state.commitDirect(100, 100_000_000);
    try std.testing.expect(!state.directReady(100, 100_000_000));
}
test "pacing drained queue keeps the stricter stalled-socket budget" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4 }, 100, 1000, 0);
    defer state.deinit();
    for (0..3) |_| try state.push(.data, "packet", null, 100, 0);
    try std.testing.expect(!state.mirrored);
    // The queue stalled for a full second and releases its two-packet burst.
    const resumed: u64 = 1_000_000_000;
    for (0..2) |_| {
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, resumed).bytes);
        state.actual.commit(100);
        state.actual.last_ns = @max(state.actual.last_ns, resumed);
        state.consume(100, state.actual.last_ns);
    }
    try std.testing.expectEqual(@as(usize, 0), state.actual.peek(100, resumed).bytes);
    const later = resumed + 100_000_000;
    try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, later).bytes);
    state.actual.commit(100);
    state.actual.last_ns = @max(state.actual.last_ns, later);
    state.consume(100, state.actual.last_ns);
    try std.testing.expect(state.mirrored);
    try std.testing.expectEqual(state.plan.credits, state.actual.credits);
    try std.testing.expectEqual(state.plan.last_ns, state.actual.last_ns);
    // The drained merge retains the post-send clock instead of replaying the
    // stall interval as an immediate catch-up burst.
    try std.testing.expect(!state.directReady(100, later));
    try std.testing.expect(state.directReady(100, later + 100_000_000));
}
test "pacing accepted wire reservations survive derived-rate decreases" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .max_bytes_per_second = 1_250_000, .burst_packets = 2, .queue_packets = 4 }, 100, 1_250_000, 0);
    defer state.deinit();
    for (0..4) |_| try state.push(.data, "packet", null, 100, 0);
    for (0..2) |_| {
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, 0).bytes);
        state.actual.commit(100);
        state.consume(100, state.actual.last_ns);
    }
    state.rate(1000, 0);
    try std.testing.expectEqual(@as(u64, 1000), state.plan.config.bytes_per_second);
    try std.testing.expect(!state.permit(1, 0, 1_000_000));
    for ([_]u64{ 80_000, 160_000 }) |at| {
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, at).bytes);
        state.actual.commit(100);
        state.consume(100, state.actual.last_ns);
        state.rate(1000, at);
    }
    try std.testing.expectEqual(@as(u64, 1000), state.actual.config.bytes_per_second);
    try std.testing.expectEqual(@as(usize, 0), state.actual.peek(100, 160_000).bytes);
}

test "pacing rate changes preserve credit earned before the change" {
    for ([_]u64{ 1000, 10000 }) |initial_rate| {
        var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 10, .queue_packets = 16 }, 100, initial_rate, 0);
        defer state.deinit();
        try std.testing.expect(state.directReady(1000, 0));
        state.commitDirect(1000, 0);
        const changed_at: u64 = 50_000_000;
        const earned: usize = @intCast(initial_rate / 20);
        state.rate(if (initial_rate == 1000) 10000 else 1000, changed_at);
        try std.testing.expect(!state.directReady(earned + 1, changed_at));
        try std.testing.expect(state.directReady(earned, changed_at));
    }
}

test "pacing rate changes retain future reservations and the accepted head rate" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4 }, 100, 1000, 0);
    defer state.deinit();
    for (0..4) |_| try state.push(.data, "packet", null, 100, 0);
    const reserved_until = state.plan.last_ns;
    const ready = state.entries[3].ready_ns;
    state.rate(500, 50_000_000);
    try std.testing.expectEqual(@as(u64, 200_000_000), reserved_until);
    try std.testing.expectEqual(reserved_until, state.plan.last_ns);
    try std.testing.expectEqual(@as(u128, 0), state.plan.credits);
    try std.testing.expectEqual(ready, state.entries[3].ready_ns);
    try std.testing.expectEqual(@as(u64, 1000), state.actual.config.bytes_per_second);
    try std.testing.expectEqual(@as(u64, 50_000_000), state.actual.last_ns);
    try std.testing.expect(!state.permit(1, 50_000_000, 1_000_000));
}

test "pacing queue drain retains earned credit without crediting blocked output" {
    for ([_]u64{ 1000, 100 }) |rate| {
        var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4, .max_queue_delay_ms = 100 }, 100, 1000, 0);
        defer state.deinit();
        for (0..3) |_| try state.push(.data, "packet", null, 100, 0);
        for (0..2) |_| {
            try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, 0).bytes);
            state.actual.commit(100);
            state.consume(100, state.actual.last_ns);
        }
        state.rate(rate, 0);
        const started: u64 = 250_000_000;
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, started).bytes);
        state.actual.commit(100);
        const finished = started + std.time.ns_per_s;
        state.actual.last_ns = finished;
        state.consume(100, started);
        const retained: usize = if (rate == 1000) 100 else 15;
        try std.testing.expect(state.directReady(retained, finished));
        state.commitDirect(retained, finished);
        try std.testing.expect(!state.directReady(1, finished));
        const next = finished + std.time.ns_per_s / rate;
        try std.testing.expect(!state.directReady(1, next - 1));
        try std.testing.expect(state.directReady(1, next));
    }
}
