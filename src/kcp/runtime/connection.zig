//! Borrowed concurrent connection handle. Reads and writes overlap; callers in
//! the same direction serialize without holding a Peer pointer across poll.
const std = @import("std");
const Impl = @import("owner.zig").Impl;
const Peer = @import("peer.zig").Peer;
const types = @import("types.zig");
const Direction = enum { read, write };
pub const Connection = struct {
    owner: *Impl,
    id: u64,
    instance: u64,
    fn acquire(self: *Connection, direction: Direction, deadline: std.Io.Clock.Timestamp) !void {
        while (true) {
            var guard = try self.owner.lockBefore(deadline);
            const p = self.owner.peerInstance(self.id, self.instance) catch |err| {
                guard.unlock();
                return err;
            };
            const busy = switch (direction) {
                .read => &p.read_busy,
                .write => &p.write_busy,
            };
            if (!busy.*) {
                busy.* = true;
                guard.unlock();
                return;
            }
            const generation = self.owner.generation;
            guard.unlock();
            _ = try self.owner.pollAfter(deadline, generation);
        }
    }
    fn release(self: *Connection, direction: Direction) void {
        var guard = self.owner.lock();
        defer guard.unlock();
        if (self.owner.peers.get(self.id)) |p| {
            if (p.instance != self.instance) return;
            switch (direction) {
                .read => p.read_busy = false,
                .write => p.write_busy = false,
            }
        }
        self.owner.changed();
    }
    fn flushQueued(self: *Connection, p: *Peer) !void {
        const s = &p.session;
        var window = @min(s.config.send_window, s.remote_window);
        if (s.config.congestion_control) window = @min(window, s.cwnd);
        // ACK input has already refilled a full send window. A newly queued
        // stream tail does not justify another scan of every in-flight segment.
        // Control and due protocol work retain immediate flush behavior.
        if (@import("../wire.zig").diff(s.send_next, s.send_una +% window) < 0 or
            s.acks.items.len > 0 or s.probe != 0 or p.timer.at <= self.owner.operation_now_ms)
            try s.flush();
    }
    fn queue(self: *Connection, bytes: []const u8, committed: *usize, p: *Peer) !bool {
        // Keep prompt single-message systematic output before FEC parity work.
        // Large transfers and multi-peer endpoints still coalesce their output.
        if (self.owner.peers.count() == 1 and bytes.len <= p.session.mss() and p.session.pendingSend() <= 1)
            return self.queueWork(bytes, committed, p);
        return self.owner.withOutput(queueWork, .{ self, bytes, committed, p });
    }
    fn queueWork(self: *Connection, bytes: []const u8, committed: *usize, p: *Peer) anyerror!bool {
        if (p.status != .active or p.remote_final != null) return error.ConnectionClosed;
        if (!p.local.stream) {
            defer p.reschedule(self.owner.operation_now_ms);
            try p.session.update(@truncate(self.owner.operation_now_ms));
            p.session.send(bytes) catch |err| switch (err) {
                error.SendQueueFull => return false,
                else => return err,
            };
            p.tx_bytes += bytes.len;
            committed.* = bytes.len;
            self.owner.changed();
            try self.flushQueued(p);
            return true;
        }
        const slots = self.owner.options.max_send_segments -| p.session.pendingSend();
        const tail = if (p.session.send_queue.items.len > 0) p.session.mss() - p.session.send_queue.items[p.session.send_queue.items.len - 1].data.len else 0;
        const available = @min(slots, 32) * p.session.mss() + tail;
        if (available == 0) return false;
        defer p.reschedule(self.owner.operation_now_ms);
        const count = @min(bytes.len - committed.*, available);
        try p.session.update(@truncate(self.owner.operation_now_ms));
        try p.session.send(bytes[committed.*..][0..count]);
        p.tx_bytes += count;
        committed.* += count;
        self.owner.changed();
        try self.flushQueued(p);
        return true;
    }
    /// Exact queued prefix on every path, including cancellation and output
    /// failures. Retry only bytes[committed..]. A message queues atomically.
    pub fn writeWithDeadline(self: *Connection, bytes: []const u8, committed: *usize, deadline: std.Io.Clock.Timestamp) !void {
        committed.* = 0;
        try self.acquire(.write, deadline);
        defer self.release(.write);
        while (true) {
            var guard = try self.owner.lockBefore(deadline);
            const generation = self.owner.generation;
            const queued = queued: {
                defer guard.unlock();
                const p = try self.owner.peerInstance(self.id, self.instance);
                if (p.local.stream and committed.* == bytes.len) return;
                break :queued try @import("rates/mod.zig").submit(self, bytes, committed, p, queue);
            };
            if (queued.queued) {
                if (committed.* == bytes.len) return;
            } else {
                var wait_deadline = deadline;
                if (queued.ready_ns) |ready| wait_deadline.raw.nanoseconds = @min(deadline.raw.nanoseconds, @as(@TypeOf(deadline.raw.nanoseconds), ready));
                _ = self.owner.pollAfter(wait_deadline, generation) catch |err| {
                    if (err == error.Timeout and wait_deadline.raw.nanoseconds < deadline.raw.nanoseconds) continue;
                    return err;
                };
            }
        }
    }
    /// Limit accepted application bytes; zero disables. A zero burst selects
    /// one second of credit. Protocol/FEC/retransmission/OOB traffic is excluded.
    pub fn setWriteRateLimit(self: *Connection, config: @import("rates/mod.zig").Config) !void {
        return @import("rates/mod.zig").set(self, config);
    }
    pub fn writeRateLimit(self: *Connection) !@import("rates/mod.zig").Config {
        return @import("rates/mod.zig").get(self);
    }
    /// Return a queued prefix after partial progress. writeWithDeadline also
    /// exposes the error that followed that progress.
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
        try self.acquire(.read, deadline);
        defer self.release(.read);
        while (true) {
            var guard = try self.owner.lockBefore(deadline);
            const generation = self.owner.generation;
            {
                defer guard.unlock();
                const p = try self.owner.peerInstance(self.id, self.instance);
                if (p.start < p.end) {
                    defer p.reschedule(self.owner.operation_now_ms);
                    const count = @min(out.len, p.end - p.start);
                    @memcpy(out[0..count], p.pending[p.start..][0..count]);
                    p.start += count;
                    self.owner.changed();
                    return count;
                }
                if (p.session.peekSize()) |size| {
                    defer p.reschedule(self.owner.operation_now_ms);
                    if (!p.local.stream or out.len >= size) {
                        const n = try p.session.recv(out);
                        p.rx_bytes += n;
                        self.owner.changed();
                        if (n > 0 or !p.local.stream) return n;
                        continue;
                    }
                    p.end = try p.session.recv(p.pending);
                    p.start = 0;
                    p.rx_bytes += p.end;
                    self.owner.changed();
                    const count = @min(out.len, p.end);
                    @memcpy(out[0..count], p.pending[0..count]);
                    p.start = count;
                    return count;
                }
                if (p.reason == .graceful and p.remote_final != null and p.rx_bytes >= p.remote_final.?) return 0;
                if (p.status == .draining) return error.ConnectionClosed;
            }
            _ = try self.owner.pollAfter(deadline, generation);
        }
    }
    pub fn readWithTimeout(self: *Connection, out: []u8, timeout: std.Io.Duration) !usize {
        return self.readWithDeadline(out, types.deadline(self.owner.io, timeout));
    }
    pub fn closeWithDeadline(self: *Connection, deadline: std.Io.Clock.Timestamp) !void {
        try self.acquire(.write, deadline);
        defer self.release(.write);
        while (true) {
            var guard = try self.owner.lockBefore(deadline);
            var generation: u64 = undefined;
            {
                defer guard.unlock();
                const p = try self.owner.peerInstance(self.id, self.instance);
                if (p.status == .draining) return;
                defer p.reschedule(self.owner.operation_now_ms);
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
                self.owner.changed();
                generation = self.owner.generation;
            }
            _ = try self.owner.pollAfter(deadline, generation);
        }
    }
    pub fn closeWithTimeout(self: *Connection, timeout: std.Io.Duration) !void {
        return self.closeWithDeadline(types.deadline(self.owner.io, timeout));
    }
    pub fn localAddress(self: Connection) !std.Io.net.IpAddress {
        var guard = self.owner.lock();
        defer guard.unlock();
        const p = try self.owner.peerInstance(self.id, self.instance);
        return if (p.local_source) |source| source.address else self.owner.socket.raw.address;
    }
    pub fn remoteAddress(self: Connection) !std.Io.net.IpAddress {
        var guard = self.owner.lock();
        defer guard.unlock();
        return (try self.owner.peerInstance(self.id, self.instance)).address;
    }
    /// Zero when the authenticated handshake did not enable datagrams.
    pub fn maxDatagramSize(self: Connection) usize {
        return @import("datagrams.zig").maximum(self);
    }
    /// Authenticated unreliable message: bypasses ARQ and FEC. Empty is valid.
    pub fn sendDatagramWithDeadline(self: *Connection, bytes: []const u8, deadline: std.Io.Clock.Timestamp) !void {
        return @import("datagrams.zig").send(self, bytes, deadline);
    }
    pub fn sendDatagramWithTimeout(self: *Connection, bytes: []const u8, timeout: std.Io.Duration) !void {
        return self.sendDatagramWithDeadline(bytes, types.deadline(self.owner.io, timeout));
    }
    /// A short output buffer preserves the complete queued datagram.
    pub fn readDatagramWithDeadline(self: *Connection, out: []u8, deadline: std.Io.Clock.Timestamp) !usize {
        return @import("datagrams.zig").receive(self, out, deadline);
    }
    pub fn readDatagramWithTimeout(self: *Connection, out: []u8, timeout: std.Io.Duration) !usize {
        return self.readDatagramWithDeadline(out, types.deadline(self.owner.io, timeout));
    }
    pub fn abort(self: *Connection) void {
        var guard = self.owner.lock();
        defer guard.unlock();
        self.owner.removeInstance(self.id, self.instance);
    }
};
