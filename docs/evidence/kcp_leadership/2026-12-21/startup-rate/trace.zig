//! Buffer diagnostic pacing samples until the benchmark connection closes.
const std = @import("std");
const adaptive = @import("../../congestion/adaptive.zig");

const Event = enum { rate, direct, drain, input };
const Sample = struct { event: Event, fields: [16]u64 };
var samples: [8192]Sample = undefined;
var count: usize = 0;
var overflow: usize = 0;

pub fn record(peer: anytype, event: Event, now: u64, cost: usize) void {
    if (peer.server) return;
    if (count == samples.len) {
        overflow += 1;
        return;
    }
    const session = &peer.session;
    const state = peer.pacer.?;
    samples[count] = .{ .event = event, .fields = .{
        now,                                           cost,                               session.cwnd,                         session.minimum_rtt_ms, session.smoothed_rtt,              session.rx_rto,
        @intFromBool(adaptive.state(session).probing), state.plan.config.bytes_per_second, state.actual.config.bytes_per_second, state.count,            session.stats.timeout_retransmits, session.stats.fast_retransmits,
        session.send_una,                              session.send_next,                  session.pendingSend(),                session.current,
    } };
    count += 1;
}

pub fn dump() void {
    std.debug.print("PACE count={d} overflow={d}\n", .{ count, overflow });
    for (samples[0..count]) |sample|
        std.debug.print("PACE {s} {any}\n", .{ @tagName(sample.event), sample.fields });
}
