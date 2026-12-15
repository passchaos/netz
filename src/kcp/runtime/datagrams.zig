//! Bounded owned datagram queue. Payloads outlive the shared decrypt buffer.
const std = @import("std");
const Connection = @import("connection.zig").Connection;
const Peer = @import("peer.zig").Peer;
const crypto = @import("../crypto/mod.zig");
pub const Queue = struct {
    allocator: std.mem.Allocator,
    slots: []?[]u8,
    max_bytes: usize,
    bytes: usize = 0,
    head: usize = 0,
    len: usize = 0,
    pub fn init(allocator: std.mem.Allocator, count: usize, max_bytes: usize) !Queue {
        if (count == 0 or max_bytes == 0) return error.InvalidDatagramLimits;
        const slots = try allocator.alloc(?[]u8, count);
        @memset(slots, null);
        return .{ .allocator = allocator, .slots = slots, .max_bytes = max_bytes };
    }
    pub fn deinit(self: *Queue) void {
        while (self.peek()) |_| self.pop();
        self.allocator.free(self.slots);
        self.* = undefined;
    }
    pub fn push(self: *Queue, bytes: []const u8) !bool {
        if (self.len == self.slots.len or bytes.len > self.max_bytes - self.bytes) return false;
        const copy = try self.allocator.dupe(u8, bytes);
        self.slots[(self.head + self.len) % self.slots.len] = copy;
        self.len += 1;
        self.bytes += bytes.len;
        return true;
    }
    pub fn peek(self: *Queue) ?[]const u8 {
        if (self.len == 0) return null;
        return self.slots[self.head].?;
    }
    pub fn pop(self: *Queue) void {
        const bytes = self.slots[self.head].?;
        self.bytes -= bytes.len;
        self.allocator.free(bytes);
        self.slots[self.head] = null;
        self.head = (self.head + 1) % self.slots.len;
        self.len -= 1;
    }
};
pub fn capacity(peer: *Peer) usize {
    if (!peer.local.datagrams or !peer.remote.datagrams) return 0;
    return @min(peer.local.mtu, peer.remote.mtu) - crypto.wire.overhead;
}
pub fn maximum(conn: Connection) usize {
    var guard = conn.owner.lock();
    defer guard.unlock();
    const p = conn.owner.peerInstance(conn.id, conn.instance) catch return 0;
    return capacity(p);
}
pub fn send(conn: *Connection, bytes: []const u8, deadline: std.Io.Clock.Timestamp) !void {
    var guard = try conn.owner.lockBefore(deadline);
    defer guard.unlock();
    const p = try conn.owner.peerInstance(conn.id, conn.instance);
    const max = capacity(p);
    if (max == 0) return error.DatagramsUnsupported;
    if (bytes.len > max) return error.DatagramTooLarge;
    if (p.status != .active or p.remote_final != null) return error.ConnectionClosed;
    try p.send(.oob, bytes);
    conn.owner.stats.sent_oob += 1;
    conn.owner.changed();
}
pub fn receive(conn: *Connection, out: []u8, deadline: std.Io.Clock.Timestamp) !usize {
    while (true) {
        var guard = try conn.owner.lockBefore(deadline);
        const generation = conn.owner.generation;
        {
            defer guard.unlock();
            const p = try conn.owner.peerInstance(conn.id, conn.instance);
            if (capacity(p) == 0) return error.DatagramsUnsupported;
            const q = &p.datagrams.?;
            if (q.peek()) |bytes| {
                if (out.len < bytes.len) return error.BufferTooSmall;
                const len = bytes.len;
                @memcpy(out[0..len], bytes);
                q.pop();
                conn.owner.changed();
                return len;
            }
            if (p.status == .draining) return error.ConnectionClosed;
        }
        _ = try conn.owner.pollDatagramAfter(deadline, generation, conn.id);
    }
}
