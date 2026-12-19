const std = @import("std");
const State = @import("feedback.zig").State;
test "reordered records fill gaps while persistent holes report the worst run" {
    var state: State = .{};
    for (0..10) |i| state.receive(i);
    state.receive(12);
    state.receive(13);
    state.receive(11);
    state.receive(10);
    for (14..80) |i| state.receive(i);
    try std.testing.expectEqual(@as(u64, 79), state.highest_received);
    try std.testing.expectEqual(@as(u8, 0), state.query(1).?);
    for (80..90) |i| state.receive(i);
    state.receive(92);
    state.receive(93);
    state.receive(94);
    for (96..131) |i| state.receive(i);
    try std.testing.expectEqual(@as(u8, 2), state.query(2).?);
    state.receive(90);
    state.receive(91);
    state.receive(95);
    try std.testing.expectEqual(@as(u8, 2), state.query(2).?);
    try std.testing.expectEqual(@as(u8, 0), state.query(3).?);
    try std.testing.expect(state.query(1) == null);
    try std.testing.expectEqual(@as(u8, 0), state.query(3).?);
}
test "recent in-flight holes inside the reorder guard are not reported" {
    var state: State = .{};
    for (0..41) |i| state.receive(i);
    state.receive(43);
    try std.testing.expectEqual(@as(u8, 1), state.query(1).?);
    state.receive(41);
    state.receive(42);
    for (44..80) |i| state.receive(i);
    try std.testing.expectEqual(@as(u8, 0), state.query(2).?);
}
test "unfilled recent holes are reported after aging past the reorder guard" {
    var state: State = .{};
    for (0..41) |i| state.receive(i);
    state.receive(42);
    try std.testing.expectEqual(@as(u8, 0), state.query(1).?);
    for (43..71) |i| state.receive(i);
    try std.testing.expectEqual(@as(u8, 1), state.query(2).?);
}
test "a burst crossing the reorder guard still reports multiple missing records" {
    var state: State = .{};
    for (0..41) |i| state.receive(i);
    state.receive(44);
    try std.testing.expectEqual(@as(u8, 2), state.query(1).?);
}
test "holes older than the reorder guard are reported" {
    var state: State = .{};
    for (0..41) |i| state.receive(i);
    state.receive(42);
    for (43..65) |i| state.receive(i);
    try std.testing.expectEqual(@as(u8, 1), state.query(1).?);
}
test "feedback requires a sent matching query and cannot downgrade a burst report" {
    var state: State = .{};
    try std.testing.expect(!state.report(0, 0, 100));
    state.start(32, 100);
    const id = state.sent_query;
    try std.testing.expect(!state.report(id, 0, 100));
    try std.testing.expectEqual(id, state.attempt(100, 30).?);
    try std.testing.expect(!state.report(id + 1, 0, 110));
    try std.testing.expect(state.report(id, 0, 110));
    try std.testing.expect(state.ready(32, 110));
    try std.testing.expect(state.ready(63, 110));
    try std.testing.expect(!state.ready(64, 110));
    try std.testing.expect(!state.ready(31, 110));
    try std.testing.expect(!state.ready(32, 1101));
    try std.testing.expect(state.report(id, 3, 120));
    try std.testing.expect(state.report(id, 0, 121));
    try std.testing.expectEqual(@as(u8, 3), state.remote_gap);
    try std.testing.expect(!state.ready(32, 121));
    state.start(64, 200);
    const next = state.attempt(200, 30).?;
    try std.testing.expect(!state.report(id, 0, 210));
    try std.testing.expect(state.report(next, 0, 210));
    try std.testing.expect(state.ready(64, 210));
}
test "partial report freshness retains bounded age and single-gap tolerance" {
    var state: State = .{};
    state.start(0, 0);
    const id = state.sent_query;
    try std.testing.expectEqual(id, state.attempt(0, 30).?);
    try std.testing.expect(state.report(id, 0, 0));
    try std.testing.expect(!state.ready(64, 20));
    try std.testing.expect(state.partialReady(64, 20));
    try std.testing.expect(state.partialReady(1000, 1000));
    try std.testing.expect(!state.partialReady(64, 1001));
    state.remote_gap = 1;
    try std.testing.expect(state.partialReady(64, 20));
    state.remote_gap = 2;
    try std.testing.expect(!state.partialReady(64, 20));
}
test "clean report survives a pending refresh until age or retransmission" {
    var state: State = .{};
    state.start(0, 0);
    var id = state.sent_query;
    try std.testing.expectEqual(id, state.attempt(0, 30).?);
    try std.testing.expect(state.report(id, 0, 0));
    state.start(64, 20);
    try std.testing.expect(!state.ready(64, 20));
    try std.testing.expect(state.partialReady(64, 20));
    try std.testing.expect(!state.partialReady(64, 1001));
    state.invalidate();
    try std.testing.expect(!state.partialReady(64, 20));
    state.start(64, 30);
    id = state.sent_query;
    try std.testing.expectEqual(id, state.attempt(30, 30).?);
    try std.testing.expect(state.report(id, 2, 40));
    try std.testing.expect(!state.partialReady(64, 40));
}
test "three feedback attempts suspend retries and clock/query wrap preserve bounds" {
    var state: State = .{};
    state.sent_query = std.math.maxInt(u32);
    state.start(std.math.maxInt(u32) - 3, std.math.maxInt(u32) - 10);
    const id = state.attempt(std.math.maxInt(u32) - 10, 30).?;
    try std.testing.expectEqual(@as(u32, 0), id);
    try std.testing.expect(state.attempt(18, 30) == null);
    try std.testing.expectEqual(id, state.attempt(19, 30).?);
    try std.testing.expectEqual(id, state.attempt(49, 30).?);
    try std.testing.expect(state.attempt(79, 30) == null);
    try std.testing.expect(!state.pending);
    try std.testing.expect(!state.allowed(1078));
    try std.testing.expect(state.allowed(1079));
    try std.testing.expect(state.report(id, 0, 80));
    try std.testing.expect(state.ready(2, 80));
    for (0..41) |i| {
        if (i == 20 or i == 21) continue;
        state.receive(i);
    }
    state.queried_any = true;
    state.received_query = std.math.maxInt(u32);
    try std.testing.expectEqual(@as(u8, 2), state.query(0).?);
}
