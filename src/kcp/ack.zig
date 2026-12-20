//! Bounded ACK batching with independent deadlines and an ACK-only fast path.
const wire = @import("wire.zig");
const Writer = @import("output.zig").Writer;

pub fn reset(k: anytype) void {
    k.acks.clearRetainingCapacity();
    k.ack_due_at = null;
    k.ack_first_at = null;
    k.reordered_input = false;
}
pub fn due(k: anytype, now_ms: u32) bool {
    return if (k.ack_due_at) |deadline| wire.diff(now_ms, deadline) >= 0 else false;
}
pub fn schedule(k: anytype) void {
    if (k.acks.items.len == 0) {
        k.ack_due_at = null;
        k.ack_first_at = null;
        return;
    }
    if (k.ack_first_at == null) k.ack_first_at = k.current;
    if ((k.config.ack_flush_threshold > 0 and k.acks.items.len >= k.config.ack_flush_threshold) or
        (k.config.ack_on_reorder and k.reordered_input))
    {
        k.ack_due_at = k.current;
    } else if (k.config.ack_max_delay_ms > 0) {
        const deadline = k.ack_first_at.? +% k.config.ack_max_delay_ms;
        if (k.ack_due_at == null or wire.diff(deadline, k.ack_due_at.?) < 0) k.ack_due_at = deadline;
    }
}
pub fn afterInput(k: anytype) !void {
    schedule(k);
    if (due(k, k.current)) try flush(k);
}

/// Record each ACK's arrival cursor in both regular and ACK-only flushes.
pub fn appendPending(k: anytype, writer: *Writer, header: wire.Header) !void {
    for (k.acks.items) |item| {
        var h = header;
        h.sequence = item.sequence;
        h.timestamp = item.timestamp;
        if (item.unacknowledged) |una| h.unacknowledged = una;
        try writer.append(k, h, &.{});
    }
}

pub fn flush(k: anytype) !void {
    if (k.acks.items.len == 0) {
        k.ack_due_at = null;
        k.ack_first_at = null;
        return;
    }
    var writer: Writer = .{};
    const header: wire.Header = .{ .conv = k.conv, .command = .ack, .window = k.unusedWindow(), .unacknowledged = k.receive_next };
    try appendPending(k, &writer, header);
    try writer.emit(k);
    reset(k);
}
