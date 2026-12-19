//! Separate indexed nanosecond deadlines for optional paced output.
const std = @import("std");
const timers = @import("../timer_queue.zig");

pub fn initOwner(owner: anytype) !void {
    if (owner.pacing_timers != null) return;
    const queue = try owner.allocator.create(timers.Queue);
    errdefer owner.allocator.destroy(queue);
    queue.* = try timers.Queue.init(owner.allocator, owner.timers.storage.len);
    owner.pacing_timers = queue;
}
pub fn deinitOwner(owner: anytype) void {
    if (owner.pacing_timers) |queue| {
        queue.deinit(owner.allocator);
        owner.allocator.destroy(queue);
        owner.pacing_timers = null;
    }
}
pub fn remove(peer: anytype) void {
    const state = peer.pacer orelse return;
    if (peer.owner.pacing_timers) |queue| queue.remove(&state.timer);
}
pub fn schedule(peer: anytype) void {
    const state = peer.pacer orelse return;
    const queue = peer.owner.pacing_timers.?;
    if (peer.status == .draining) return queue.remove(&state.timer);
    if (state.count == 0 and state.blocked_ns == 0) {
        if (state.timer.index != std.math.maxInt(usize)) queue.remove(&state.timer);
        return;
    }
    const due = @import("mod.zig").readyNs(peer) orelse return queue.set(&state.timer, std.math.maxInt(u64));
    const now_ns = @import("../types.zig").nowNs(peer.owner.io);
    queue.set(&state.timer, @max(due, now_ns +| 1));
}
pub fn nextNs(owner: anytype) ?u64 {
    const queue = owner.pacing_timers orelse return null;
    return if (queue.first()) |timer| timer.at else null;
}
pub fn popDue(owner: anytype, now_ns: u64) ?*timers.Node {
    const queue = owner.pacing_timers orelse return null;
    return queue.popDue(now_ns);
}
