//! Receive-owner staging. Undispatched kernel packets remain owned by the endpoint.
const std = @import("std");
const types = @import("types.zig");
pub const Stage = struct {
    buffers: [types.max_batch][]u8 = undefined,
    messages: [types.max_batch]std.Io.net.IncomingMessage = undefined,
    controls: [types.max_batch][64]u8 align(8) = undefined,
    sources: [types.max_batch]?types.Source = undefined,
    capacity: usize,
    count: usize = 0,
    cursor: usize = 0,
    failure: ?anyerror = null,
    should_yield: bool = false,
    pub fn init(data: []u8, stride: usize, count: usize) Stage {
        std.debug.assert(count > 1 and count <= types.max_batch and data.len >= count * stride);
        var self: Stage = .{ .capacity = count };
        for (self.buffers[0..count], 0..) |*buffer, i| buffer.* = data[i * stride ..][0..stride];
        return self;
    }
    pub fn pending(self: *const Stage) bool {
        return self.cursor < self.count;
    }
    pub fn clear(self: *Stage) void {
        std.debug.assert(!self.pending());
        self.count = 0;
        self.cursor = 0;
        self.should_yield = false;
    }
};
