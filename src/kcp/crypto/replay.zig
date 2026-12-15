//! Fixed-memory replay window; marking follows successful authentication.
const std = @import("std");
pub const window_bits = 8192;
pub const Filter = struct {
    words: [window_bits / 64]u64 = @splat(0),
    last: ?u64 = null,
    pub fn seen(self: *const Filter, counter: u64) bool {
        const last = self.last orelse return false;
        if (counter > last) return false;
        if (last - counter >= window_bits) return true;
        const bit: usize = @intCast(counter % window_bits);
        return self.words[bit / 64] & (@as(u64, 1) << @intCast(bit % 64)) != 0;
    }
    pub fn mark(self: *Filter, counter: u64) bool {
        if (self.seen(counter)) return false;
        if (self.last) |last| {
            if (counter > last) {
                const distance = counter - last;
                if (distance >= window_bits) @memset(&self.words, 0) else {
                    for (0..@as(usize, @intCast(distance))) |offset| {
                        const bit: usize = @intCast((last + 1 + offset) % window_bits);
                        self.words[bit / 64] &= ~(@as(u64, 1) << @intCast(bit % 64));
                    }
                }
                self.last = counter;
            }
        } else self.last = counter;
        const bit: usize = @intCast(counter % window_bits);
        self.words[bit / 64] |= @as(u64, 1) << @intCast(bit % 64);
        return true;
    }
};
test "replay window accepts gaps and reordered counters once" {
    var filter: Filter = .{};
    try std.testing.expect(filter.mark(0));
    try std.testing.expect(filter.mark(5));
    try std.testing.expect(filter.mark(3));
    try std.testing.expect(!filter.mark(3));
    try std.testing.expect(filter.mark(window_bits + 10));
    try std.testing.expect(filter.seen(5));
    try std.testing.expect(filter.mark(window_bits + 9));
}
test "counter boundary cannot overflow replay advancement" {
    var filter: Filter = .{};
    try std.testing.expect(filter.mark(std.math.maxInt(u64) - 2));
    try std.testing.expect(filter.mark(std.math.maxInt(u64)));
    try std.testing.expect(filter.mark(std.math.maxInt(u64) - 1));
    try std.testing.expect(!filter.mark(std.math.maxInt(u64)));
}
