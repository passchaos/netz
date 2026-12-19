//! Parity controls and timestamp history live after the borrowed output frame.
const std = @import("std");
pub const ParityPolicy = struct {
    min_parity_data_shards: u8 = 1,
    skip_parity_gap_ms: u32 = 0,
    pub fn validate(self: ParityPolicy, data_shards: u8) !void {
        if (self.min_parity_data_shards == 0 or self.min_parity_data_shards > data_shards or
            self.skip_parity_gap_ms > 60000) return error.InvalidFecPolicy;
    }
};

// Preserve the existing encoder and enclosing peer layout. The input Config
// accepts parity controls, while these established settings retain their types.
pub const Settings = struct {
    data_shards: u8,
    parity_shards: u8,
    max_payload: u16,
    max_group_age_ms: u32,
};
pub const State = struct {
    policy: ParityPolicy,
    last_push_at: u32 = 0,
    last_gap_ms: u32 = 0,
    acknowledged: @import("acknowledged.zig").State = .{},
    parity_limit: u8 = 0,
    tail_at: ?u32 align(1) = null,
    defer_at: ?u32 align(1) = null,
    link: @import("parity/link.zig").State align(1) = .{},
    feedback: @import("parity/feedback.zig").State align(1) = .{},
    partial: @import("parity/partial.zig").State align(1) = .{},
};

pub fn state(frame: []u8) *align(1) State {
    return std.mem.bytesAsValue(State, frame[frame.len - @sizeOf(State) ..]);
}
