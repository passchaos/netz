//! Reliable ordered messages over caller-provided datagram I/O.
const std = @import("std");
const wire = @import("wire.zig");
const state = @import("state.zig");
const receiver = @import("receive.zig");
const sender = @import("flush.zig");
const ack = @import("ack.zig");
const configure = @import("configure.zig");
const loss = @import("flush/loss.zig");
const congestion_startup = @import("congestion/startup.zig");
const adaptive = @import("congestion/adaptive.zig");
const packet_storage = @import("packet_storage.zig");
pub const Config = state.Config;
pub const Stats = state.Stats;
pub const Output = struct {
    pub const Pacing = struct {
        /// Called before any PUSH in a new packet changes transmission state.
        allow: *const fn (?*anyopaque, usize, u32) bool,
        /// Lower bound on actual send time; ACK timing excludes queued delay.
        earliest: *const fn (?*anyopaque, u32) u32,
    };
    context: ?*anyopaque = null,
    pacing: ?*const Pacing = null,
    /// The callback must consume/copy the borrowed datagram before returning.
    /// Do not re-enter this session. Failed output is recovered by retransmit;
    /// the caller should service update again after a transient I/O failure.
    send: *const fn (?*anyopaque, []const u8) anyerror!void,
};
pub const Session = struct {
    allocator: std.mem.Allocator,
    conv: u32,
    config: Config,
    output: Output,
    packet_buffer: []u8,
    send_queue: state.Queue = .empty,
    send_buffer: state.Queue = .empty,
    receive_queue: state.Queue = .empty,
    receive_buffer: state.Queue = .empty,
    acks: std.ArrayList(state.Ack) = .empty,
    ack_due_at: ?u32 = null,
    ack_first_at: ?u32 = null,
    reordered_input: bool = false,
    send_una: u32 = 0,
    send_next: u32 = 0,
    receive_next: u32 = 0,
    remote_window: u32 = 128,
    cwnd: u32 = 0,
    ssthresh: u32 = 2,
    increment: u64 = 0,
    current: u32 = 0,
    flush_at: u32 = 0,
    updated: bool = false,
    rx_rto: u32 = 200,
    smoothed_rtt: u32 = 0,
    rtt_sampled: bool = false,
    rtt_variance: u32 = 0,
    minimum_rtt_ms: u16 = 0,
    probe: u2 = 0,
    probe_wait: u32 = 0,
    probe_at: u32 = 0,
    dead: bool = false,
    stats: Stats = .{},

    pub fn init(allocator: std.mem.Allocator, conv: u32, config: Config, output: Output) !Session {
        try config.validate();
        const allocation = try allocator.alloc(u8, config.mtu + packet_storage.trailer_size);
        errdefer allocator.free(allocation);
        var session: Session = .{ .allocator = allocator, .conv = conv, .config = config, .output = output, .packet_buffer = allocation[0..config.mtu] };
        adaptive.init(&session);
        packet_storage.capabilities(session.packet_buffer).* = .{};
        return session;
    }
    pub fn deinit(self: *Session) void {
        state.release(&self.send_queue, self.allocator);
        state.release(&self.send_buffer, self.allocator);
        state.release(&self.receive_queue, self.allocator);
        state.release(&self.receive_buffer, self.allocator);
        self.acks.deinit(self.allocator);
        self.allocator.free(self.packet_buffer.ptr[0 .. self.packet_buffer.len + packet_storage.trailer_size]);
        self.* = undefined;
    }
    pub fn mss(self: *const Session) u32 {
        return self.config.mtu - wire.overhead;
    }
    pub fn pendingSend(self: *const Session) usize {
        return self.send_queue.items.len + self.send_buffer.items.len;
    }
    pub fn unusedWindow(self: *const Session) u16 {
        return @intCast(self.config.receive_window -| self.receive_queue.items.len);
    }

    pub fn setMtu(self: *Session, value: u32) !void {
        try configure.mtu(self, value);
    }
    /// Configure the first flight before the first update. Local and remote
    /// flow-control windows still bound output; loss recovery keeps its rules.
    pub fn setCongestionStartup(self: *Session, startup: congestion_startup.Startup) !void {
        try congestion_startup.apply(self, startup);
    }
    /// Change the packing limit within already owned packet storage. No
    /// allocation occurs; incompatible queued/in-flight fragments still reject.
    pub fn setMtuWithinCapacity(self: *Session, value: u32) !void {
        try configure.mtuWithinCapacity(self, value);
    }
    pub fn setWindows(self: *Session, send_window: u16, receive_window: u16) !void {
        try configure.windows(self, send_window, receive_window);
    }
    pub fn setTiming(self: *Session, nodelay: u2, interval_ms: u32, fast_resend: u32, congestion_control: bool) !void {
        try configure.timing(self, nodelay, interval_ms, fast_resend, congestion_control);
    }
    pub fn setMinimumRto(self: *Session, milliseconds: u32) !void {
        try configure.minimumRto(self, milliseconds);
    }
    pub fn setAckPolicy(self: *Session, threshold: u16, maximum_delay_ms: u32, on_reorder: bool) !void {
        try configure.ackPolicy(self, threshold, maximum_delay_ms, on_reorder);
    }
    pub fn setStreamMode(self: *Session, enabled: bool) !void {
        try configure.streamMode(self, enabled);
    }

    /// Copy an entire message atomically, preserving message boundaries unless
    /// stream mode is enabled. Backpressure is expressed in queued segments.
    pub fn send(self: *Session, bytes: []const u8) !void {
        if (self.dead) return error.DeadLink;
        const mss_bytes = self.mss();
        var extend: usize = 0;
        if (self.config.stream and self.send_queue.items.len > 0) {
            extend = @min(bytes.len, mss_bytes - self.send_queue.items[self.send_queue.items.len - 1].data.len);
        }
        const remaining = bytes.len - extend;
        const count = if (self.config.stream and remaining == 0) @as(usize, 0) else @max(1, std.math.divCeil(usize, remaining, mss_bytes) catch unreachable);
        if (count >= 128) return error.MessageTooLarge;
        if (count > self.config.max_send_segments -| self.pendingSend()) return error.SendQueueFull;
        var staged: state.Queue = .empty;
        defer state.release(&staged, self.allocator);
        try staged.ensureTotalCapacity(self.allocator, count);
        var replacement: ?[]u8 = null;
        defer if (replacement) |data| self.allocator.free(data);
        if (extend > 0) {
            const old = self.send_queue.items[self.send_queue.items.len - 1].data;
            const data = try self.allocator.alloc(u8, old.len + extend);
            replacement = data;
            @memcpy(data[0..old.len], old);
            @memcpy(data[old.len..], bytes[0..extend]);
        }
        var offset = extend;
        for (0..count) |i| {
            const len = @min(mss_bytes, bytes.len - offset);
            staged.appendAssumeCapacity(.{ .data = try self.allocator.dupe(u8, bytes[offset..][0..len]), .fragment = if (self.config.stream) 0 else @intCast(count - i - 1) });
            offset += len;
        }
        try self.send_queue.ensureUnusedCapacity(self.allocator, count);
        if (replacement) |data| {
            const last = &self.send_queue.items[self.send_queue.items.len - 1];
            self.allocator.free(last.data);
            last.data = data;
            replacement = null;
        }
        self.send_queue.appendSliceAssumeCapacity(staged.items);
        staged.clearRetainingCapacity();
    }
    /// Input one complete UDP payload; call update with a fresh clock first.
    pub fn input(self: *Session, packet: []const u8) !void {
        self.reordered_input = false;
        _ = try self.finishInput(receiver.input(self, packet), false);
    }
    /// Input with a fresh monotonic timestamp without flushing unrelated data.
    pub fn inputAt(self: *Session, packet: []const u8, now_ms: u32) !void {
        self.current = now_ms;
        try self.input(packet);
    }
    /// Input one datagram without emitting its due ACKs yet; the caller flushes
    /// them after a receive batch so multiple ACKs share one authenticated
    /// datagram while preserving per-ACK cumulative progress.
    pub fn inputDeferredWithProgress(self: *Session, packet: []const u8) !u32 {
        self.reordered_input = false;
        return self.finishInput(receiver.input(self, packet), true);
    }
    fn finishInput(self: *Session, result: anyerror!u32, defer_acks: bool) !u32 {
        const events = result catch |err| {
            ack.schedule(self);
            return err;
        };
        if (defer_acks) ack.schedule(self) else try ack.afterInput(self);
        return events;
    }
    /// Input a validated compact ACK record from the authenticated runtime.
    pub fn inputCompactAcksAt(self: *Session, batch: @import("receive/compact_acks.zig").Batch, now_ms: u32, defer_acks: bool) !u32 {
        self.current = now_ms;
        self.reordered_input = false;
        return self.finishInput(receiver.inputCompactAcks(self, batch), defer_acks);
    }
    pub fn inputDeferredAtWithProgress(self: *Session, packet: []const u8, now_ms: u32) !u32 {
        self.current = now_ms;
        return self.inputDeferredWithProgress(packet);
    }
    pub fn inputDeferred(self: *Session, packet: []const u8) !void {
        _ = try self.inputDeferredWithProgress(packet);
    }
    pub fn inputDeferredAt(self: *Session, packet: []const u8, now_ms: u32) !void {
        self.current = now_ms;
        try self.inputDeferred(packet);
    }
    /// Send only pending ACKs; never transmit data or advance retransmit state.
    pub fn flushAcks(self: *Session) !void {
        try ack.flush(self);
    }
    /// Flush deferred ACKs only when their configured threshold or deadline is
    /// due, preserving batch/delay ACK policy across a receive batch.
    pub fn flushDueAcks(self: *Session, now_ms: u32) !void {
        if (ack.due(self, now_ms)) try ack.flush(self);
    }
    /// Size of the next complete message (or next segment in stream mode).
    pub fn peekSize(self: *const Session) ?usize {
        if (self.receive_queue.items.len == 0) return null;
        const first = self.receive_queue.items[0];
        if (self.receive_queue.items.len < @as(usize, first.fragment) + 1) return null;
        var size: usize = 0;
        for (self.receive_queue.items) |s| {
            size += s.data.len;
            if (s.fragment == 0) return size;
        }
        return null;
    }
    /// Too-small output leaves the message queued; empty messages return zero.
    pub fn recv(self: *Session, out: []u8) !usize {
        const size = self.peekSize() orelse return error.WouldBlock;
        if (out.len < size) return error.BufferTooSmall;
        // Reserve only the space that buffered segments could occupy after
        // consuming this message. A large advertised window does not justify
        // allocating the whole window for a single small receive.
        var consumed: usize = 0;
        for (self.receive_queue.items) |segment| {
            consumed += 1;
            if (segment.fragment == 0) break;
        }
        const remaining = self.receive_queue.items.len - consumed;
        const promote_count = @min(self.receive_buffer.items.len, self.config.receive_window -| remaining);
        try self.receive_queue.ensureTotalCapacity(self.allocator, remaining + promote_count);
        const recover = self.receive_queue.items.len >= self.config.receive_window;
        var copied: usize = 0;
        var count: usize = 0;
        for (self.receive_queue.items) |s| {
            @memcpy(out[copied..][0..s.data.len], s.data);
            copied += s.data.len;
            count += 1;
            if (s.fragment == 0) break;
        }
        state.discard(&self.receive_queue, self.allocator, count);
        try state.promote(self);
        if (recover and self.receive_queue.items.len < self.config.receive_window) self.probe |= 2;
        return copied;
    }
    /// Milliseconds from a monotonic clock, truncated to u32; wraps safely.
    pub fn update(self: *Session, now_ms: u32) !void {
        self.current = now_ms;
        if (!self.updated) {
            self.updated = true;
            self.flush_at = now_ms;
        }
        var delta = wire.diff(now_ms, self.flush_at);
        if (delta >= 10000 or delta < -10000) {
            self.flush_at = now_ms;
            delta = 0;
        }
        if (delta >= 0) {
            self.flush_at +%= self.config.interval_ms;
            if (wire.diff(now_ms, self.flush_at) >= 0) self.flush_at = now_ms +% self.config.interval_ms;
            try self.flush();
        } else if (loss.due(self, now_ms)) {
            try self.flush();
        } else if (ack.due(self, now_ms)) {
            try self.flushAcks();
        }
    }
    /// Force immediate ACK/data output using the last update timestamp.
    pub fn flush(self: *Session) !void {
        try sender.flush(self);
    }
    /// Next update deadline, provided no send/input occurs in the meantime.
    pub fn check(self: *const Session, now_ms: u32) u32 {
        if (!self.updated) return now_ms;
        var flush_at = self.flush_at;
        const delta = wire.diff(now_ms, flush_at);
        if (delta >= 10000 or delta < -10000) flush_at = now_ms;
        if (wire.diff(now_ms, flush_at) >= 0) return now_ms;
        var wait_ms: u32 = @min(self.config.interval_ms, @as(u32, @intCast(wire.diff(flush_at, now_ms))));
        if (self.ack_due_at) |deadline| {
            const wait = wire.diff(deadline, now_ms);
            if (wait <= 0) return now_ms;
            wait_ms = @min(wait_ms, @as(u32, @intCast(wait)));
        }
        if (self.send_buffer.items.len == 0) return now_ms +% wait_ms;
        const snapshot = loss.Snapshot.init(self);
        const spacing = adaptive.timeoutSpacing(self, now_ms);
        const allow_early = if (snapshot.gap_margin != null) loss.canEarly(self) else false;
        for (self.send_buffer.items) |*s| {
            const deadline = snapshot.timeout(s);
            const wait = wire.diff(if (spacing) |probe| probe.deadline(s, deadline) else deadline, now_ms);
            if (wait <= 0) return now_ms;
            wait_ms = @min(wait_ms, @as(u32, @intCast(wait)));
            if (snapshot.deadline(s, allow_early)) |at| {
                const gap_wait = wire.diff(at, now_ms);
                if (gap_wait <= 0) return now_ms;
                wait_ms = @min(wait_ms, @as(u32, @intCast(gap_wait)));
            }
        }
        return now_ms +% wait_ms;
    }
};
