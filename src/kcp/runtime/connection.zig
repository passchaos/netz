//! Borrowed connection handle; the endpoint owner outlives its handles.
const std = @import("std");
const Impl = @import("endpoint.zig").Impl;
const Peer = @import("peer.zig").Peer;
const types = @import("types.zig");
pub const Connection = struct {
    owner: *Impl,
    id: u64,
    fn begin(self: *Connection, deadline: std.Io.Clock.Timestamp) !*Peer {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        if (types.nowNs(self.owner.io) >= deadline.raw.nanoseconds) return error.Timeout;
        self.owner.operation_deadline = deadline;
        return self.owner.peer(self.id);
    }
    /// Exact queued prefix is returned through committed on every path, including
    /// cancellation and output failures. Retry only bytes[committed..].
    pub fn writeWithDeadline(self: *Connection, bytes: []const u8, committed: *usize, deadline: std.Io.Clock.Timestamp) !void {
        committed.* = 0;
        _ = try self.begin(deadline);
        if (!(try self.owner.peer(self.id)).local.stream) {
            while (true) {
                const p = try self.begin(deadline);
                if (p.status != .active or p.remote_final != null) return error.ConnectionClosed;
                try p.session.update(@truncate(types.nowNs(self.owner.io) / std.time.ns_per_ms));
                p.session.send(bytes) catch |err| switch (err) {
                    error.SendQueueFull => {
                        _ = try self.owner.poll(deadline);
                        continue;
                    },
                    else => return err,
                };
                p.tx_bytes += bytes.len;
                committed.* = bytes.len;
                try p.session.flush();
                return;
            }
        }
        while (committed.* < bytes.len) {
            const p = try self.begin(deadline);
            if (p.status != .active or p.remote_final != null) return error.ConnectionClosed;
            const slots = self.owner.options.max_send_segments -| p.session.pendingSend();
            const tail = if (p.session.send_queue.items.len > 0) p.session.mss() - p.session.send_queue.items[p.session.send_queue.items.len - 1].data.len else 0;
            const available = @min(slots, 32) * p.session.mss() + tail;
            if (available == 0) {
                _ = try self.owner.poll(deadline);
                continue;
            }
            const count = @min(bytes.len - committed.*, available);
            try p.session.update(@truncate(types.nowNs(self.owner.io) / std.time.ns_per_ms));
            try p.session.send(bytes[committed.*..][0..count]);
            p.tx_bytes += count;
            committed.* += count;
            try p.session.flush();
        }
    }
    /// Like stream I/O, a queued prefix can be returned after partial progress.
    /// Use writeWithDeadline when the error alongside that prefix is required.
    pub fn sendWithDeadline(self: *Connection, bytes: []const u8, deadline: std.Io.Clock.Timestamp) !usize {
        var committed: usize = 0;
        self.writeWithDeadline(bytes, &committed, deadline) catch |err| {
            if (committed != 0) return committed;
            return err;
        };
        return committed;
    }
    pub fn sendWithTimeout(self: *Connection, bytes: []const u8, timeout: std.Io.Duration) !usize {
        return self.sendWithDeadline(bytes, types.deadline(self.owner.io, timeout));
    }
    pub fn readWithDeadline(self: *Connection, out: []u8, deadline: std.Io.Clock.Timestamp) !usize {
        if (out.len == 0) return 0;
        while (true) {
            const p = try self.begin(deadline);
            if (p.start < p.end) {
                const count = @min(out.len, p.end - p.start);
                @memcpy(out[0..count], p.pending[p.start..][0..count]);
                p.start += count;
                return count;
            }
            if (p.session.peekSize() != null) {
                if (!p.local.stream) {
                    const n = try p.session.recv(out);
                    p.rx_bytes += n;
                    return n;
                }
                p.end = try p.session.recv(p.pending);
                p.start = 0;
                p.rx_bytes += p.end;
                continue;
            }
            if (p.remote_final != null and p.rx_bytes >= p.remote_final.?) return 0;
            if (p.status == .draining) return error.ConnectionClosed;
            _ = try self.owner.poll(deadline);
        }
    }
    pub fn readWithTimeout(self: *Connection, out: []u8, timeout: std.Io.Duration) !usize {
        return self.readWithDeadline(out, types.deadline(self.owner.io, timeout));
    }
    pub fn closeWithDeadline(self: *Connection, deadline: std.Io.Clock.Timestamp) !void {
        while (true) {
            const p = try self.begin(deadline);
            if (p.status == .draining) return;
            p.start = p.end;
            while (p.session.peekSize()) |size| {
                if (size <= p.pending.len) {
                    p.rx_bytes += try p.session.recv(p.pending);
                } else {
                    const scratch = try self.owner.allocator.alloc(u8, size);
                    defer self.owner.allocator.free(scratch);
                    p.rx_bytes += try p.session.recv(scratch);
                }
            }
            if (!p.local_closing and p.session.pendingSend() == 0) try p.closing(.graceful);
            _ = try self.owner.poll(deadline);
        }
    }
    pub fn closeWithTimeout(self: *Connection, timeout: std.Io.Duration) !void {
        return self.closeWithDeadline(types.deadline(self.owner.io, timeout));
    }
    pub fn abort(self: *Connection) void {
        self.owner.remove(self.id);
    }
};
