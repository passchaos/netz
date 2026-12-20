//! Match ACKs before cumulative retirement, keeping sent-prefix bounds exact.
const wire = @import("../wire.zig");
const state = @import("../state.zig");
const recovery = @import("../congestion/recovery.zig");
const adaptive = @import("../congestion/adaptive.zig");
test {
    _ = @import("ack_test.zig");
}
pub fn transmittedEnd(k: anytype) u32 {
    var end = k.send_buffer.items.len;
    while (end > 0 and k.send_buffer.items[end - 1].transmissions == 0) end -= 1;
    return if (end == k.send_buffer.items.len) k.send_next else k.send_buffer.items[end].sequence;
}
const Receipt = struct {
    prefix: usize = 0,
    index: ?usize = null,
    signal: bool = false,
};
fn observe(k: anytype, header: wire.Header, end: u32) Receipt {
    var receipt: Receipt = .{ .signal = header.command == .ack and
        wire.diff(header.sequence, k.send_una) >= 0 and wire.diff(header.sequence, end) < 0 };
    for (k.send_buffer.items, 0..) |segment, i| {
        const before_una = wire.diff(header.unacknowledged, segment.sequence) > 0;
        if (before_una) receipt.prefix += 1;
        if (receipt.signal and segment.sequence == header.sequence and segment.transmissions > 0) receipt.index = i;
        if (!before_una and (!receipt.signal or wire.diff(header.sequence, segment.sequence) <= 0)) break;
    }
    return receipt;
}
pub const Progress = struct {
    signal: bool,
    sample: ?recovery.Sample = null,
};

pub fn apply(k: anytype, header: wire.Header, end: u32) Progress {
    const receipt = observe(k, header, end);
    var progress: Progress = .{ .signal = receipt.signal };
    var prefix = receipt.prefix;
    if (receipt.index) |index| {
        const rtt = wire.diff(k.current, header.timestamp);
        if (rtt >= 0) {
            if (k.send_buffer.items[index].transmissions > 1)
                adaptive.observeRetryEcho(k, header.sequence, header.timestamp, k.send_buffer.items[index].timestamp);
            state.updateRtt(k, @intCast(rtt));
            progress.sample = .{ .sequence = header.sequence, .milliseconds = @intCast(rtt) };
        }
        if (index == prefix) {
            // Retire the adjacent selective ACK with the cumulative prefix.
            prefix += 1;
        } else if (index > prefix) {
            k.allocator.free(k.send_buffer.orderedRemove(index).data);
        }
    }
    if (prefix > 0) {
        state.discard(&k.send_buffer, k.allocator, prefix);
        state.shrink(k);
    }
    return progress;
}
