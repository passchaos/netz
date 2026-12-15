//! Bounded ACK batching with independent deadlines and an ACK-only fast path.
const wire = @import("wire.zig");
const Writer = @import("output.zig").Writer;

pub fn reset(k: anytype) void {
    k.acks.clearRetainingCapacity();
    k.ack_due_at = null;
    k.reordered_input = false;
}
pub fn due(k: anytype, now_ms: u32) bool {
    return if (k.ack_due_at) |deadline| wire.diff(now_ms, deadline) >= 0 else false;
}
pub fn afterInput(k: anytype) !void {
    if (k.acks.items.len == 0) {
        k.ack_due_at = null;
        return;
    }
    if ((k.config.ack_flush_threshold > 0 and k.acks.items.len >= k.config.ack_flush_threshold) or
        (k.config.ack_on_reorder and k.reordered_input))
    {
        k.ack_due_at = k.current;
        try flush(k);
    } else if (k.config.ack_max_delay_ms > 0 and k.ack_due_at == null) {
        k.ack_due_at = k.current +% k.config.ack_max_delay_ms;
    }
}
pub fn flush(k: anytype) !void {
    if (k.acks.items.len == 0) {
        k.ack_due_at = null;
        return;
    }
    var writer: Writer = .{};
    const header: wire.Header = .{ .conv = k.conv, .command = .ack, .window = k.unusedWindow(), .unacknowledged = k.receive_next };
    for (k.acks.items) |item| {
        var h = header;
        h.sequence = item.sequence;
        h.timestamp = item.timestamp;
        try writer.append(k, h, &.{});
    }
    try writer.emit(k);
    reset(k);
}
