const std = @import("std");
const State = @import("partial.zig").State;
test "partial qualification requires 32 fresh progress advances" {
    var state: State = .{ .enabled = true };
    for (0..31) |i| state.progress(@intCast(i));
    try std.testing.expect(!state.qualified(31));
    state.progress(31);
    try std.testing.expect(state.qualified(31));
    try std.testing.expect(!state.qualified(1032));
    state.reset();
    try std.testing.expect(!state.qualified(31));
}
test "partial qualification clears on stale progress and clock wrap" {
    var state: State = .{ .enabled = true };
    for (0..32) |i| state.progress(@intCast(i));
    try std.testing.expect(state.qualified(31));
    state.progress(1032);
    try std.testing.expectEqual(@as(u8, 1), state.clean);
    try std.testing.expect(!state.qualified(1032));
    for (0..31) |_| state.progress(1032);
    try std.testing.expect(state.qualified(1032));
    try std.testing.expect(!state.qualified(1031));
    state.reset();
    for (0..32) |_| state.progress(std.math.maxInt(u32) - 5);
    try std.testing.expect(state.qualified(5));
    state.progress(10);
    try std.testing.expectEqual(@as(u8, 32), state.clean);
    try std.testing.expect(!state.qualified(1011));
}
test "disabled partial qualification never activates" {
    var state: State = .{};
    for (0..32) |i| state.progress(@intCast(i));
    try std.testing.expect(!state.qualified(31));
}
