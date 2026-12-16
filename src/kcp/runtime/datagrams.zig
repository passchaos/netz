//! Bounded owned datagram queue. Payloads outlive the shared decrypt buffer.
const std = @import("std");
const Connection = @import("connection.zig").Connection;
const Peer = @import("peer.zig").Peer;
const crypto = @import("../crypto/mod.zig");
pub const ReaderState = struct { waiters: u32 = 0, seen: bool = false };
pub const Queue = struct {
    allocator: std.mem.Allocator,
    slots: []?[]u8,
    max_bytes: usize,
    bytes: usize = 0,
    head: usize = 0,
    len: usize = 0,
    pub fn init(allocator: std.mem.Allocator, count: usize, max_bytes: usize) !Queue {
        if (count == 0 or count == std.math.maxInt(usize) or max_bytes == 0) return error.InvalidDatagramLimits;
        // Reader metadata occupies one storage element before the application
        // slots, so neither Queue nor data-only Peer layout grows.
        const storage = try allocator.alloc(?[]u8, count + 1);
        @memset(storage, null);
        var queue: Queue = .{ .allocator = allocator, .slots = storage[1..], .max_bytes = max_bytes };
        queue.readerState().* = .{};
        return queue;
    }
    pub fn readerState(self: *Queue) *ReaderState {
        comptime std.debug.assert(@sizeOf(ReaderState) <= @sizeOf(?[]u8));
        return @ptrCast(@alignCast(self.slots.ptr - 1));
    }
    pub fn deinit(self: *Queue) void {
        while (self.peek()) |_| self.pop();
        self.allocator.free((self.slots.ptr - 1)[0 .. self.slots.len + 1]);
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
    conn.owner.changedPeer(p);
}
pub fn receive(conn: *Connection, out: []u8, deadline: std.Io.Clock.Timestamp) !usize {
    var registered = false;
    defer if (registered) {
        var guard = conn.owner.lock();
        defer guard.unlock();
        if (conn.owner.peers.get(conn.id)) |p| {
            if (p.instance == conn.instance) {
                const readers = p.datagrams.?.readerState();
                std.debug.assert(readers.waiters > 0);
                readers.waiters -= 1;
                conn.owner.changedPeer(p);
            }
        }
    };
    while (true) {
        var guard = try conn.owner.lockBefore(deadline);
        defer guard.unlock();
        const generation = conn.owner.generation;
        {
            const p = try conn.owner.peerInstance(conn.id, conn.instance);
            if (capacity(p) == 0) return error.DatagramsUnsupported;
            const q = &p.datagrams.?;
            const readers = q.readerState();
            readers.seen = true;
            if (q.peek()) |bytes| {
                if (out.len < bytes.len) return error.BufferTooSmall;
                const len = bytes.len;
                @memcpy(out[0..len], bytes);
                q.pop();
                if (registered) {
                    readers.waiters -= 1;
                    registered = false;
                }
                conn.owner.changedPeer(p);
                return len;
            }
            if (p.status == .draining) return error.ConnectionClosed;
            if (!registered) {
                if (readers.waiters == std.math.maxInt(u32)) return error.TooManyDatagramReaders;
                readers.waiters += 1;
                registered = true;
            }
        }
        _ = try conn.owner.pollAdmitted(&guard, deadline, generation, conn.id, .{ .id = conn.id, .instance = conn.instance });
    }
}
