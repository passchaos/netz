//! Focused native direct-wait, local wake filtering and timeout regressions.
const std = @import("std");
const builtin = @import("builtin");
const Backend = @import("../../runtime.zig").Backend;
const Socket = @import("socket.zig").Socket;
const WaitState = @import("socket_wait.zig").WaitState;
const Stage = @import("udp/receive.zig").Stage;

test "direct receive wait drains batches, preserves timeout and filters local wake datagrams" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var receiver = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer receiver.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const wait_state = (try WaitState.init(std.testing.allocator, io, receiver.raw.handle, receiver.raw.address, 64)).?;
    defer wait_state.deinit();
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    for ([_][]const u8{ "one", "two", "three" }) |bytes| try sender.send(receiver.raw.address, bytes, deadline);
    var storage: [4 * 64]u8 = undefined;
    var stage = Stage.init(&storage, 64, 4);
    var event: std.Io.Event = .unset;
    try std.testing.expect(receiver.receiveManyWakeState(&stage, deadline, &event, wait_state));
    try std.testing.expectEqual(@as(usize, 3), stage.count);
    for ([_][]const u8{ "one", "two", "three" }, 0..) |expected, i| {
        try std.testing.expectEqualStrings(expected, stage.messages[i].data);
    }
    stage.cursor = stage.count;
    stage.clear();
    const short = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(5) });
    try std.testing.expect(!receiver.receiveManyWakeState(&stage, short, &event, wait_state));
    try std.testing.expectEqual(error.Timeout, stage.failure.?);
    stage.failure = null;
    // A local empty datagram is an activity wake, not a packet.
    wait_state.beginWait();
    wait_state.wake();
    wait_state.endWait();
    try std.testing.expect(!receiver.receiveManyWakeState(&stage, deadline, &event, wait_state));
    try std.testing.expect(stage.failure == null);
    try std.testing.expectEqual(@as(usize, 0), stage.count);
    try sender.send(receiver.raw.address, "after", deadline);
    try std.testing.expect(receiver.receiveManyWakeState(&stage, deadline, &event, wait_state));
    try std.testing.expectEqual(@as(usize, 1), stage.count);
    try std.testing.expectEqualStrings("after", stage.messages[0].data);
}

test "local wake interrupts a blocked direct receive without losing the next packet" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var receiver = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer receiver.deinit();
    var sender = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer sender.deinit();
    const wait_state = (try WaitState.init(std.testing.allocator, io, receiver.raw.handle, receiver.raw.address, 64)).?;
    defer wait_state.deinit();
    var storage: [2 * 64]u8 = undefined;
    var stage = Stage.init(&storage, 64, 2);
    var event: std.Io.Event = .unset;
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    const Waker = struct {
        fn run(io_inner: std.Io, state: *WaitState, wake_event: *std.Io.Event) anyerror!void {
            try std.Io.sleep(io_inner, .fromMilliseconds(20), .awake);
            wake_event.set(io_inner);
            state.wake();
        }
    };
    wait_state.beginWait();
    var future = try std.Io.concurrent(io, Waker.run, .{ io, wait_state, &event });
    const started = std.Io.Clock.awake.now(io);
    const ready = receiver.receiveManyWakeState(&stage, deadline, &event, wait_state);
    const elapsed = std.Io.Clock.awake.now(io).nanoseconds - started.nanoseconds;
    wait_state.endWait();
    try future.await(io);
    try std.testing.expect(!ready);
    try std.testing.expect(stage.failure == null);
    try std.testing.expect(elapsed < std.time.ns_per_s / 2);
    event.reset();
    try sender.send(receiver.raw.address, "kept", deadline);
    try std.testing.expect(receiver.receiveManyWakeState(&stage, deadline, &event, wait_state));
    try std.testing.expectEqualStrings("kept", stage.messages[0].data);
}
