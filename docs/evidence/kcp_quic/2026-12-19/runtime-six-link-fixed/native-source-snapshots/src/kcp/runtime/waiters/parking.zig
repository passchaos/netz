//! A subscription owns no Peer pointer while state is unlocked.
const std = @import("std");
const Impl = @import("../owner.zig").Impl;
const Guard = @import("../../../internal/mutex_guard.zig").Guard;
const registry = @import("registry.zig");
const signals = @import("signals.zig");

pub fn park(owner: *Impl, target: registry.Target, guard: *Guard, deadline: std.Io.Clock.Timestamp) !void {
    const peer = owner.peerInstance(target.id, target.instance) catch |err| {
        guard.unlock();
        return err;
    };
    var node: registry.Node = .{};
    signals.subscribe(owner, peer, &node);
    guard.unlock();
    defer {
        // Uncancelable cleanup follows every normal/timeout/cancellation return.
        // Peer removal detaches the node before freeing its instance.
        var cleanup = owner.lock();
        defer cleanup.unlock();
        signals.unsubscribe(owner, &node);
        if (owner.receive_mutex.state.load(.acquire) == .unlocked) {
            signals.handoff(owner);
        }
    }
    try owner.io.futexWaitTimeout(u32, &node.progress.raw, 0, .{ .deadline = deadline });
}
