//! Sender state sampled by the isolated capped-link fixture.
const std = @import("std");
const wire = @import("../wire.zig");
const loss = @import("../flush/loss.zig");
const Sample = struct {
    event: []const u8,
    values: [15]i64,
};
var samples: [16384]Sample = undefined;
var count: usize = 0;
var overflow: usize = 0;

pub fn capture(session: anytype, event: []const u8) void {
    if (!session.config.congestion_control or session.pendingSend() == 0 and std.mem.eql(u8, event, "flush")) return;
    if (count == samples.len) {
        overflow += 1;
        return;
    }
    const window = @min(session.cwnd, session.config.send_window, session.remote_window);
    const buffer = session.send_buffer.items;
    const retry_delay: i64 = if (buffer.len == 0 or buffer[0].transmissions == 0) -2147483649 else blk: {
        const snapshot = loss.Snapshot.init(session);
        var retry = snapshot.timeout(&buffer[0]);
        if (snapshot.deadline(&buffer[0], loss.canEarly(session))) |gap| {
            if (wire.diff(gap, retry) < 0) retry = gap;
        }
        break :blk wire.diff(retry, session.current);
    };
    samples[count] = .{ .event = event, .values = .{
        session.current, session.send_una, session.send_next, window, session.cwnd,
        session.ssthresh, @intCast(session.send_queue.items.len), @intCast(buffer.len),
        session.minimum_rtt_ms, session.smoothed_rtt, session.rx_rto, retry_delay,
        @intCast(session.stats.segments_sent), @intCast(session.stats.timeout_retransmits),
        @intCast(session.stats.fast_retransmits),
    } };
    count += 1;
}

pub fn dump() void {
    std.debug.print("CCWINDOW count={d} overflow={d}\n", .{ count, overflow });
    for (samples[0..count]) |sample| {
        std.debug.print("CCWINDOW {s} {any}\n", .{ sample.event, sample.values });
    }
}
