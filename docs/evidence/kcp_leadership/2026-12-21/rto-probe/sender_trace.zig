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

const Retry = struct { kind: u8, now: u64, seq: u32, previous: u32, echoed: u32, count: u32 };
var retries: [4096]Retry = undefined;
var retry_count: usize = 0;

fn retry(kind: u8, context: ?*anyopaque, segment: @import("../state.zig").Segment, at: u32) void {
    const peer: *@import("peer.zig").Peer = @ptrCast(@alignCast(context.?));
    if (peer.server or retry_count == retries.len) return;
    retries[retry_count] = .{ .kind = kind, .now = times.nowNs(peer.owner.io), .seq = segment.sequence,
        .previous = segment.timestamp, .echoed = at, .count = segment.transmissions };
    retry_count += 1;
}

pub fn ackRetry(context: ?*anyopaque, segment: @import("../state.zig").Segment, timestamp: u32) void {
    retry(1, context, segment, timestamp);
}

pub fn timeout(context: ?*anyopaque, segment: @import("../state.zig").Segment, timestamp: u32) void {
    retry(0, context, segment, timestamp);
}

pub fn dump() void {
    for (retries[0..retry_count]) |s| std.debug.print("TIMEOUT_TRACE {d} {d} {d} {d} {d} {d}\n", .{ s.kind, s.now, s.seq, s.previous, s.echoed, s.count });
    std.debug.print("SENDSTATE count={d} overflow={d}\n", .{ count, overflow });
    for (samples[0..count]) |sample| std.debug.print("SENDSTATE {s} {any}\n", .{ @tagName(sample.event), sample.numbers });
}
