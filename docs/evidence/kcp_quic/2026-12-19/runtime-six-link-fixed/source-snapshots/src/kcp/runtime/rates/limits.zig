//! Instance-owned application rate limits; endpoint state protects every bucket access.
const std = @import("std");
const Connection = @import("../connection.zig").Connection;
const Impl = @import("../owner.zig").Impl;
const Peer = @import("../peer.zig").Peer;
const rate = @import("bucket.zig");
const types = @import("../types.zig");
pub const Store = struct {
    entries: std.AutoHashMap(u64, rate.Bucket),
    pub fn init(allocator: std.mem.Allocator) Store {
        return .{ .entries = std.AutoHashMap(u64, rate.Bucket).init(allocator) };
    }
    pub fn deinit(self: *Store) void {
        self.entries.deinit();
    }
};
pub const Result = struct { queued: bool, ready_ns: ?u64 = null };

pub fn remove(owner: *Impl, instance: u64) void {
    const store = owner.write_rates orelse return;
    _ = store.entries.remove(instance);
    if (store.entries.count() == 0) {
        store.deinit();
        owner.allocator.destroy(store);
        owner.write_rates = null;
    }
}
pub fn set(connection: *Connection, config: rate.Config) !void {
    try config.validate();
    const owner = connection.owner;
    var guard = owner.lock();
    defer guard.unlock();
    if (owner.closed) return error.EndpointClosed;
    const p = try owner.peerInstance(connection.id, connection.instance);
    if (config.bytes_per_second == 0) {
        remove(owner, p.instance);
        owner.changedPeer(p);
        return;
    }
    const bucket = try rate.Bucket.init(config, types.nowNs(owner.io));
    if (owner.write_rates) |store| {
        if (store.entries.getPtr(p.instance)) |existing| existing.* = bucket else try store.entries.put(p.instance, bucket);
    } else {
        const store = try owner.allocator.create(Store);
        errdefer owner.allocator.destroy(store);
        store.* = .init(owner.allocator);
        errdefer store.deinit();
        try store.entries.put(p.instance, bucket);
        owner.write_rates = store;
    }
    owner.changedPeer(p);
}
pub fn get(connection: *Connection) !rate.Config {
    const owner = connection.owner;
    var guard = owner.lock();
    defer guard.unlock();
    if (owner.closed) return error.EndpointClosed;
    const p = try owner.peerInstance(connection.id, connection.instance);
    const store = owner.write_rates orelse return .{};
    const bucket = store.entries.get(p.instance) orelse return .{};
    return bucket.config;
}

/// Called under endpoint state. The bucket pointer never survives unlocked polling.
pub fn submit(connection: *Connection, bytes: []const u8, committed: *usize, p: *Peer, comptime enqueue: anytype) anyerror!Result {
    const store = connection.owner.write_rates orelse return .{ .queued = try enqueue(connection, bytes, committed, p) };
    const bucket = store.entries.getPtr(p.instance) orelse return .{ .queued = try enqueue(connection, bytes, committed, p) };
    if (p.status != .active or p.remote_final != null) return error.ConnectionClosed;
    if (!p.local.stream and bytes.len > bucket.config.burst_bytes) return error.RateBurstTooSmall;
    var desired = bytes.len - committed.*;
    if (p.local.stream) {
        const slots = connection.owner.options.max_send_segments -| p.session.pendingSend();
        const tail = if (p.session.send_queue.items.len > 0) p.session.mss() - p.session.send_queue.items[p.session.send_queue.items.len - 1].data.len else 0;
        const capacity = @min(slots, 32) * p.session.mss() + tail;
        if (capacity == 0) return .{ .queued = try enqueue(connection, bytes, committed, p) };
        desired = @min(desired, capacity);
    }
    const decision = bucket.peek(desired, types.nowNs(connection.owner.io));
    if (decision.ready_ns) |ready| return .{ .queued = false, .ready_ns = ready };
    const before = committed.*;
    defer bucket.commit(committed.* - before);
    const end = before + decision.bytes;
    return .{ .queued = try enqueue(connection, bytes[0..end], committed, p) };
}
