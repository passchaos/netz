//! Trace the stable sender state at runtime transitions in an isolated build.
const std = @import("std");
const times = @import("types.zig");
const adaptive = @import("../congestion/adaptive.zig");
const Event = enum { queue, ack, input, drain, tick, flush };
const Sample = struct { event: Event, numbers: [17]u64 };
var samples: [32768]Sample = undefined;
var count: usize = 0;
var overflow: usize = 0;

pub fn input(peer: anytype, before: u32) void {
    capture(peer, if (before == peer.session.send_una) .input else .ack);
}

pub fn capture(peer: anytype, event: Event) void {
    if (peer.server) return;
    if (count == samples.len) {
        overflow += 1;
        return;
    }
    const session = &peer.session;
    const sent_end = @import("../receive/ack.zig").transmittedEnd(session);
    const window = @min(session.cwnd, session.config.send_window, session.remote_window);
    const pacer = peer.pacer;
    const paced = if (pacer) |p| p.count else 0;
    const ready = if (paced == 0) 0 else pacer.?.entries[pacer.?.head].ready_ns;
    samples[count] = .{ .event = event, .numbers = .{
        times.nowNs(peer.owner.io), session.cwnd, window, session.send_una,
        session.send_next, sent_end, session.send_queue.items.len, session.send_buffer.items.len,
        paced, if (pacer) |p| p.blocked_ns else 0, ready,
        session.minimum_rtt_ms, session.smoothed_rtt, session.rx_rto,
        session.stats.timeout_retransmits, session.stats.fast_retransmits,
        @intFromBool(adaptive.state(session).probing),
    } };
    count += 1;
}

pub fn dump() void {
    std.debug.print("SENDSTATE count={d} overflow={d}\n", .{ count, overflow });
    for (samples[0..count]) |sample| std.debug.print("SENDSTATE {s} {any}\n", .{ @tagName(sample.event), sample.numbers });
}
