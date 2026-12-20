//! Sole receive owner, wakeable timer scheduling and locked packet dispatch.
const std = @import("std");
const Impl = @import("owner.zig").Impl;
const types = @import("types.zig");
const crypto = @import("../crypto/mod.zig");
const admission = @import("admission.zig");
const Guard = @import("../../internal/mutex_guard.zig").Guard;
const waiters = @import("waiters/mod.zig");
const pacing_scheduler = @import("pacing/scheduler.zig");
const max_batch = @import("udp/types.zig").max_batch;

const AckBatch = struct {
    peers: [max_batch]*@import("peer.zig").Peer = undefined,
    count: usize = 0,
    fn add(self: *AckBatch, peer: *@import("peer.zig").Peer) void {
        for (self.peers[0..self.count]) |existing| if (existing == peer) return;
        if (self.count < self.peers.len) {
            self.peers[self.count] = peer;
            self.count += 1;
        }
    }
    fn flush(self: *AckBatch) !void {
        var first: ?anyerror = null;
        for (self.peers[0..self.count]) |peer| peer.flushDeferredAcks() catch |err| {
            if (first == null) first = err;
        };
        if (first) |err| return err;
    }
};

fn visit(self: *Impl, p: *@import("peer.zig").Peer, now: u64, event: *?types.Event) anyerror!void {
    self.stats.timer_visits += 1;
    if (p.status == .draining) {
        self.remove(p.timer.id);
        return;
    }
    defer p.rescheduleAfterTick(now);
    if ((p.status == .pending and now - p.started >= self.options.handshake_timeout_ms) or (self.options.idle_timeout_ms > 0 and now - p.last_rx >= self.options.idle_timeout_ms)) {
        p.reason = .idle;
        p.status = .draining;
        p.drain_until = now + self.options.drain_timeout_ms;
        self.changedPeer(p);
        if (event.* == null) event.* = .{ .closed = .{ .id = p.timer.id, .reason = .idle } };
        return;
    }
    try p.tick(now);
    if (try p.finishRemote()) {
        self.changedPeer(p);
        if (event.* == null) event.* = .{ .closed = .{ .id = p.timer.id, .reason = p.reason } };
    }
}

fn tick(self: *Impl, now: u64) anyerror!?types.Event {
    // Timer work has no received packet's destination. Peers use their saved
    // source, while unbound client handshakes use ordinary route selection.
    self.operation_source = null;
    try admission.tick(self, now);
    var event: ?types.Event = null;
    if (self.pacing_timers != null) {
        const now_ns = types.nowNs(self.io);
        while (pacing_scheduler.popDue(self, now_ns)) |timer| {
            try visit(self, self.peers.get(timer.id).?, now, &event);
        }
    }
    while (self.timers.popDue(now)) |timer| {
        try visit(self, self.peers.get(timer.id).?, now, &event);
    }
    return event;
}

fn invalid(err: anyerror) bool {
    return switch (err) {
        error.InvalidHandshake,
        error.InvalidParameters,
        error.AuthenticationFailed,
        error.InvalidCookie,
        error.CookieExpired,
        error.InvalidFecGroup,
        error.InvalidFecPacket,
        error.InvalidFecPayload,
        error.TruncatedFecPacket,
        error.ConversationMismatch,
        error.TruncatedPacket,
        error.AckQueueFull,
        error.InvalidPacket,
        error.UnsupportedPacket,
        error.InvalidDatagram,
        error.InvalidCommand,
        error.InvalidConversation,
        error.InvalidFragment,
        error.InvalidAcknowledgment,
        error.InvalidHeader,
        error.InvalidVersion,
        error.Replay,
        error.ReplayDetected,
        error.InvalidEpoch,
        error.InvalidLength,
        error.GroupConflict,
        error.InvalidShard,
        error.InvalidProfile,
        error.TooLarge,
        => true,
        else => false,
    };
}

fn dispatch(self: *Impl, packet: std.Io.net.IncomingMessage) anyerror!?types.Event {
    return dispatchMode(self, packet, false, null);
}
fn dispatchMode(self: *Impl, packet: std.Io.net.IncomingMessage, defer_acks: bool, batch: ?*AckBatch) anyerror!?types.Event {
    defer self.generation +%= 1;
    self.stats.received_datagrams += 1;
    self.stats.received_bytes += packet.data.len;
    if (packet.flags.trunc or packet.data.len < 4) {
        self.stats.invalid_packets += 1;
        return null;
    }
    if (packet.data[0] == 'N' and packet.data[1] == 'K' and packet.data[2] == 1 and packet.data[3] >= 0x80) {
        admission.handshakePacket(self, packet.data, packet.from, self.operation_now_ms) catch |err| {
            if (!invalid(err)) return err;
            self.stats.invalid_packets += 1;
        };
        return null;
    }
    const h = crypto.wire.Header.decode(packet.data) catch {
        self.stats.invalid_packets += 1;
        return null;
    };
    const p = self.peers.get(h.connection_id) orelse return null;
    if (!packet.from.eql(&p.address) or packet.data.len > p.local.mtu) {
        self.stats.invalid_packets += 1;
        return null;
    }
    if (p.local_source) |expected| {
        const actual = self.operation_source orelse {
            self.stats.invalid_packets += 1;
            return null;
        };
        if (!expected.eql(actual)) {
            self.stats.invalid_packets += 1;
            return null;
        }
    }
    const opened = p.keys.open(self.plain, packet.data) catch |err| {
        if (err == error.Replay and try @import("key_updates/mod.zig").replay(p, packet.data)) {
            p.reschedule(self.operation_now_ms);
            return null;
        }
        self.stats.authentication_failures += 1;
        return null;
    };
    @import("key_updates/mod.zig").acknowledge(p);
    defer @import("waiters/signals.zig").mark(self, p);
    defer p.reschedule(self.operation_now_ms);
    if (self.operation_source) |source| p.local_source = source;
    if (self.pending.get(p.timer.id)) |pending| {
        if (!p.server and pending.peer_instance == p.instance) pending.connected = true;
    }
    const was_pending = p.server and p.status == .pending;
    var input_ok = true;
    const result = if (defer_acks)
        p.inputDeferred(opened) catch |err| blk: {
            input_ok = false;
            if (was_pending and p.status == .active) self.admitted(p.timer.id);
            if (!invalid(err)) return err;
            self.stats.invalid_packets += 1;
            break :blk null;
        }
    else
        p.input(opened) catch |err| blk: {
            if (was_pending and p.status == .active) self.admitted(p.timer.id);
            if (!invalid(err)) return err;
            self.stats.invalid_packets += 1;
            break :blk null;
        };
    if (defer_acks and input_ok) batch.?.add(p);
    if (was_pending and p.status != .draining) {
        if (p.status == .pending) {
            p.status = .active;
            self.admitted(p.timer.id);
            try p.send(.pong, &.{});
        } else self.admitted(p.timer.id);
        return .{ .accepted = p.timer.id };
    }
    return result;
}

fn dispatchStage(self: *Impl, wanted_datagram: ?u64, failure: ?anyerror) anyerror!?types.Event {
    const stage = self.rx_stage.?;
    if (stage.cursor == 0 and stage.count > 0) {
        self.stats.received_batches += 1;
        self.stats.max_received_batch = @max(self.stats.max_received_batch, stage.count);
    }
    const now = self.operation_now_ms;
    var event: ?types.Event = null;
    var batch: AckBatch = .{};
    while (stage.cursor < stage.count) {
        const index = stage.cursor;
        stage.cursor += 1;
        self.operation_now_ms = now;
        self.operation_source = stage.sources[index];
        const received = dispatchMode(self, stage.messages[index], true, &batch) catch |err| {
            batch.flush() catch {};
            return err;
        };
        event = event orelse received;
        if (failure == null and wanted_datagram != null) {
            if (received) |value| switch (value) {
                .datagram => |id| if (id == wanted_datagram.?) break,
                else => {},
            };
        }
    }
    try batch.flush();
    return event;
}

pub fn poll(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: ?u64, wanted_datagram: ?u64) !?types.Event {
    return pollImpl(self, deadline, observed, wanted_datagram, true, false, {}, false, {});
}
pub fn timerDeadlineNs(self: *const Impl) ?u64 {
    const ordinary = if (self.timers.first()) |timer| timer.at *| std.time.ns_per_ms else std.math.maxInt(u64);
    const paced = pacing_scheduler.nextNs(self) orelse std.math.maxInt(u64);
    const at = @min(ordinary, paced);
    return if (at == std.math.maxInt(u64)) null else at;
}
/// A normal progress wake may already be expired. These callers immediately
/// reenter lockBefore with their original deadline before inspecting peer state.
pub fn pollForOperation(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: u64, wanted_datagram: ?u64) !?types.Event {
    return pollImpl(self, deadline, observed, wanted_datagram, false, false, {}, false, {});
}
pub fn pollForConnection(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: u64, wanted_datagram: ?u64, target: waiters.Target) !?types.Event {
    return pollImpl(self, deadline, observed, wanted_datagram, false, false, {}, true, target);
}
/// State remained continuously held after original deadline admission.
pub fn pollAdmitted(self: *Impl, guard: *Guard, deadline: std.Io.Clock.Timestamp, observed: u64, wanted_datagram: ?u64) !?types.Event {
    std.debug.assert(std.meta.eql(deadline, self.operation_deadline));
    defer std.debug.assert(!guard.active);
    return pollImpl(self, deadline, observed, wanted_datagram, false, true, guard, false, {});
}
pub fn pollAdmittedForConnection(self: *Impl, guard: *Guard, deadline: std.Io.Clock.Timestamp, observed: u64, wanted_datagram: ?u64, target: waiters.Target) !?types.Event {
    std.debug.assert(std.meta.eql(deadline, self.operation_deadline));
    defer std.debug.assert(!guard.active);
    return pollImpl(self, deadline, observed, wanted_datagram, false, true, guard, true, target);
}
fn pollImpl(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: ?u64, wanted_datagram: ?u64, comptime check_after_wait: bool, comptime admitted: bool, initial: if (admitted) *Guard else void, comptime scoped: bool, target: if (scoped) waiters.Target else void) !?types.Event {
    var guard: Guard = if (admitted) initial.* else try self.lockBefore(deadline);
    std.debug.assert(guard.active and guard.mutex == &self.state_mutex);
    // Consume the caller's ownership once. The pump keeps its ordinary local
    // guard across I/O; the caller cannot accidentally unlock it on return.
    if (admitted) initial.active = false;
    const generation = observed orelse self.generation;
    if (generation != self.generation) {
        guard.unlock();
        return null;
    }
    // Wait for state progress, not a potentially long receive lock. A receiver
    // may already have delivered this caller's data while continuing to wait
    // for a different connection; all state waiters must recheck immediately.
    if (!self.receive_mutex.tryLock()) {
        if (scoped and @import("waiters/signals.zig").enabled(self)) {
            try waiters.park(self, target, &guard, deadline);
            return null;
        }
        const progress = self.progress.load(.acquire);
        guard.unlock();
        try self.io.futexWaitTimeout(u32, &self.progress.raw, progress, .{ .deadline = deadline });
        if (check_after_wait) try self.validateDeadline(deadline);
        return null;
    }
    defer {
        self.receive_mutex.unlock(self.io);
        var release_guard = self.lock();
        defer release_guard.unlock();
        self.receiveReleased();
    }
    self.wake.reset();
    self.operation_source = null;
    const event = self.withOutput(tick, .{ self, self.operation_now_ms }) catch |err| {
        guard.unlock();
        return err;
    };
    if (event != null or generation != self.generation) {
        guard.unlock();
        return event;
    }
    if (self.rx_stage) |stage| if (stage.pool.enabled) @import("udp/reader_dispatch.zig").prepare(self, stage);
    const ns = types.nowNs(self.io);
    var next_ns: u64 = @intCast(deadline.raw.nanoseconds);
    if (timerDeadlineNs(self)) |at| next_ns = @min(next_ns, at);
    var clients = self.pending.valueIterator();
    while (clients.next()) |p| {
        if (p.*.connected or p.*.failure != null) continue;
        next_ns = @min(next_ns, @as(u64, @intCast(p.*.deadline.raw.nanoseconds)));
        next_ns = @min(next_ns, (p.*.last_sent + 100) *| std.time.ns_per_ms);
    }
    if (next_ns <= ns) {
        const paced = pacing_scheduler.nextNs(self);
        const retry_ns: u64 = if (paced != null and paced.? <= ns) 1 else std.time.ns_per_ms;
        next_ns = @min(@as(u64, @intCast(deadline.raw.nanoseconds)), ns +| retry_ns);
    }
    const wait_state: ?*@import("socket_wait.zig").WaitState = if (self.rx_stage) |stage| stage.wait else null;
    const direct_wait = wait_state != null and !wait_state.?.disabled and self.peers.count() + self.pending.count() <= 1;
    if (direct_wait) wait_state.?.beginWait();
    guard.unlock();
    const receive_deadline: std.Io.Clock.Timestamp = .{ .clock = .awake, .raw = .{ .nanoseconds = next_ns } };
    var received: @import("socket.zig").Socket.Received = .{};
    const stage_ready = if (self.rx_stage) |stage|
        self.socket.receiveManyWakeState(stage, receive_deadline, &self.wake, if (direct_wait) wait_state else null)
    else ready: {
        received = self.socket.receiveWake(self.rx, receive_deadline, &self.wake);
        break :ready false;
    };
    // Preserve a packet that completed alongside cancellation. Its state is
    // committed under an uncancelable lock before returning the caller error.
    guard = self.lock();
    if (direct_wait) wait_state.?.endWait();
    defer guard.unlock();
    if (self.closed) return error.EndpointClosed;
    self.operation_deadline = deadline;
    self.operation_now_ms = types.nowNs(self.io) / std.time.ns_per_ms;
    const failure = if (self.rx_stage) |stage| stage.failure else received.failure;
    var should_yield = received.should_yield;
    const result = if (self.rx_stage) |stage| result: {
        stage.failure = null;
        defer if (!stage.pending()) {
            should_yield = should_yield or stage.should_yield;
            stage.clear();
        };
        if (stage.pool.enabled) {
            if (stage.pool.new_count > 0) {
                self.stats.received_batches += 1;
                self.stats.max_received_batch = @max(self.stats.max_received_batch, stage.pool.new_count);
            }
            defer stage.pool.clearNew();
            const readers = @import("udp/reader_dispatch.zig");
            break :result if (stage_ready)
                try self.withInputProgress(readers.process, .{ self, stage, wanted_datagram, failure, &should_yield, @as(readers.Dispatch, dispatch) })
            else
                null;
        }
        break :result if (stage_ready) try self.withInputProgress(dispatchStage, .{ self, wanted_datagram, failure }) else null;
    } else result: {
        self.operation_source = received.local_source;
        break :result if (received.packet) |packet| try self.withInputProgress(dispatch, .{ self, packet }) else null;
    };
    if (failure) |err| {
        if (err != error.Timeout or types.nowNs(self.io) >= deadline.raw.nanoseconds) return err;
    }
    const completed = result orelse completed: {
        self.operation_now_ms = types.nowNs(self.io) / std.time.ns_per_ms;
        break :completed try self.withOutput(tick, .{ self, self.operation_now_ms });
    };
    if (should_yield) {
        // State progress is committed and visible before yielding. Other peers
        // can read/write/abort while the receive buffer stays exclusively owned.
        guard.unlock();
        try std.Io.sleep(self.io, .zero, .awake);
        if (self.rx_stage) |stage| stage.should_yield = false;
    }
    return completed;
}
