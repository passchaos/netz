//! Exercise owned reservations, actual-send limits and bounded clock handling.
const std = @import("std");
const State = @import("state.zig").State;

test "pacing owns queued plaintext and preserves FIFO scheduling" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 4 }, 100, 1000, 0);
    defer state.deinit(std.testing.allocator);
    var bytes = [_]u8{17} ** 64;
    try state.push(.data, &bytes, null, 100, 0);
    bytes[0] = 99;
    try state.push(.data_fec, "parity", null, 100, 0);
    try state.push(.data, "later", null, 100, 0);
    try std.testing.expectEqual(@as(u8, 17), state.bytes[0]);
    try std.testing.expectEqual(@as(u64, 100_000_000), state.entries[2].ready_ns);
    state.consume(100);
    try state.push(.data, "wrapped", null, 100, 0);
    try std.testing.expectEqual(@as(u64, 200_000_000), state.earliest(0));
    try std.testing.expect(!state.permit(2, 0, 1_000_000));
    try std.testing.expect(state.blocked_ns > 0);
}
test "pacing actual budget prevents a stalled queue from producing catch-up bursts" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .burst_packets = 2, .queue_packets = 8 }, 100, 1000, 0);
    defer state.deinit(std.testing.allocator);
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
test "pacing validates FEC reservation and allocation failure releases both buffers" {
    const Config = @import("config.zig").Config;
    try (Config{ .enabled = true }).validate(3);
    try std.testing.expectError(error.InvalidPacingPolicy, (Config{ .enabled = true, .burst_packets = 7 }).validate(3));
    try std.testing.expectError(error.InvalidPacingPolicy, (Config{ .enabled = false, .max_bytes_per_second = 1 }).validate(0));
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, State.init(failing.allocator(), .{ .enabled = true }, 1280, 1000, 0));
    try std.testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
}

test "pacing accepted wire reservations survive derived-rate decreases" {
    var state = try State.init(std.testing.allocator, .{ .enabled = true, .max_bytes_per_second = 1_250_000, .burst_packets = 2, .queue_packets = 4 }, 100, 1_250_000, 0);
    defer state.deinit(std.testing.allocator);
    for (0..4) |_| try state.push(.data, "packet", null, 100, 0);
    for (0..2) |_| {
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, 0).bytes);
        state.actual.commit(100);
        state.consume(100);
    }
    state.rate(1000);
    try std.testing.expectEqual(@as(u64, 1000), state.plan.config.bytes_per_second);
    try std.testing.expect(!state.permit(1, 0, 1_000_000));
    for ([_]u64{ 80_000, 160_000 }) |at| {
        try std.testing.expectEqual(@as(usize, 100), state.actual.peek(100, at).bytes);
        state.actual.commit(100);
        state.consume(100);
        state.rate(1000);
    }
    try std.testing.expectEqual(@as(u64, 1000), state.actual.config.bytes_per_second);
    try std.testing.expectEqual(@as(usize, 0), state.actual.peek(100, 160_000).bytes);
}
