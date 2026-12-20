//! Stable per-connection ARQ, FEC and cryptographic state.
const std = @import("std");
const Impl = @import("owner.zig").Impl;
const core = @import("../session.zig");
const crypto = @import("../crypto/mod.zig");
const fec = @import("../fec/mod.zig");
const hs = @import("../handshake/mod.zig");
const types = @import("types.zig");
const datagram = @import("datagrams.zig");
const key_updates = @import("key_updates/mod.zig");
const capability = @import("capability.zig");
const compact_ack = @import("compact_ack.zig");
const packet_storage = @import("../packet_storage.zig");
const mtu_budget = @import("mtu.zig");
const pacing = @import("pacing/mod.zig");
const Recovery = struct {
    peer: *Peer,
    defer_acks: bool,
    fn deliver(context: ?*anyopaque, bytes: []const u8, _: bool) !void {
        const self: *@This() = @ptrCast(@alignCast(context.?));
        try self.peer.inputArqMode(bytes, self.defer_acks);
    }
};
pub const Peer = struct {
    owner: *Impl,
    instance: u64,
    timer: @import("timer_queue.zig").Node,
    address: std.Io.net.IpAddress,
    local_source: ?@import("source_info.zig").Info = null,
    session: core.Session,
    keys: crypto.Context,
    encoder: ?fec.Encoder = null,
    decoder: ?fec.Decoder = null,
    datagrams: ?datagram.Queue = null,
    pacer: ?*pacing.State = null,
    out: []u8,
    pending: []u8,
    start: usize = 0,
    end: usize = 0,
    status: types.Status,
    read_busy: bool = false,
    write_busy: bool = false,
    local: hs.wire.Parameters,
    remote: hs.wire.Parameters,
    hello: [92]u8 = @splat(0),
    accepted: [hs.wire.accepted_size]u8 = @splat(0),
    server: bool,
    started: u64,
    last_rx: u64,
    drain_until: u64 = 0,
    tx_bytes: u64 = 0,
    rx_bytes: u64 = 0,
    remote_final: ?u64 = null,
    local_closing: bool = false,
    last_close: u64 = 0,
    close_ack: bool = false,
    reason: types.CloseReason = .graceful,
    pub fn init(self: *Peer, owner: *Impl, id: u64, address: std.Io.net.IpAddress, master: [32]u8, client_nonce: [32]u8, server_nonce: [32]u8, local: hs.wire.Parameters, remote: hs.wire.Parameters, server: bool) !void {
        const allocator = owner.allocator;
        const mtu = @min(local.mtu, remote.mtu);
        const budgets = mtu_budget.budget(local, remote);
        const arq_mtu = budgets.capacity;
        const out = try allocator.alloc(u8, mtu);
        errdefer allocator.free(out);
        const pending = try allocator.alloc(u8, arq_mtu);
        errdefer allocator.free(pending);
        var keys = try crypto.Context.init(master, client_nonce, server_nonce, id, local.suite, if (server) .server else .client, .{});
        errdefer keys.deinit();
        var session = try core.Session.init(allocator, @truncate(id), .{ .mtu = arq_mtu, .send_window = owner.options.send_window, .receive_window = local.receive_window, .stream = local.stream, .interval_ms = 10, .nodelay = 1, .fast_resend = 2, .congestion_control = owner.options.congestion_control, .max_send_segments = owner.options.max_send_segments, .ack_flush_threshold = local.ack_threshold, .ack_max_delay_ms = local.ack_delay_ms, .ack_on_reorder = true, .early_retransmit = owner.options.early_retransmit, .reorder_grace_ms = if (local.fec_data > 0) 10 else 0 }, .{ .context = self, .send = arqOutput });
        errdefer session.deinit();
        try session.setMtuWithinCapacity(budgets.legacy);
        session.remote_window = remote.receive_window;
        try session.setCongestionStartup(owner.options.congestion_startup);
        const now = owner.operation_now_ms;
        self.* = .{ .owner = owner, .instance = owner.next_instance, .timer = .{ .id = id }, .address = address, .local_source = owner.operation_source, .session = session, .keys = keys, .out = out, .pending = pending, .status = if (server) .pending else .active, .local = local, .remote = remote, .server = server, .started = now, .last_rx = now };
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&self.keys));
        try pacing.init(self);
        errdefer pacing.deinit(self);
        if (self.pacer != null) self.session.output.pacing = &pacing.hooks;
        if (local.datagrams and remote.datagrams) self.datagrams = try datagram.Queue.init(allocator, owner.options.max_queued_datagrams, owner.options.max_queued_datagram_bytes);
        errdefer if (self.datagrams) |*q| q.deinit();
        if (local.fec_data > 0) {
            const prepared = owner.fec_codec orelse return error.InvalidFecConfig;
            const protection = owner.initialFecPolicy();
            self.encoder = try fec.Encoder.initShared(allocator, .{ .data_shards = local.fec_data, .parity_shards = local.fec_parity, .max_payload = arq_mtu, .max_group_age_ms = protection.max_group_age_ms, .min_parity_data_shards = protection.min_parity_data_shards, .skip_parity_gap_ms = protection.skip_parity_gap_ms, .adaptive_partial = true }, .{ .context = self, .send = fecOutput }, prepared);
            errdefer self.encoder.?.deinit();
            self.encoder.?.acknowledge(self.session.send_una);
            self.decoder = try fec.Decoder.initShared(allocator, .{ .max_payload = arq_mtu, .max_shards = @intCast(prepared.total()), .max_age_ms = protection.max_retained_age_ms }, prepared);
        }
        std.crypto.secureZero(u8, std.mem.asBytes(&keys));
        self.session.updated = true;
        self.session.current = @truncate(now);
        self.session.flush_at = @truncate(now + 10);
    }
    pub fn deinit(self: *Peer) void {
        pacing.deinit(self);
        self.session.deinit();
        self.keys.deinit();
        if (self.datagrams) |*q| q.deinit();
        if (self.decoder) |*d| d.deinit();
        if (self.encoder) |*e| e.deinit();
        self.owner.allocator.free(self.out);
        self.owner.allocator.free(self.pending);
    }
    pub fn ackFeatures(self: *Peer) *align(1) packet_storage.Capabilities {
        return packet_storage.capabilities(self.session.packet_buffer);
    }
    fn arqOutput(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Peer = @ptrCast(@alignCast(context.?));
        if (bytes.len > 4 and bytes[4] == @intFromEnum(@import("../wire.zig").Command.ack) and
            self.ackFeatures().compact_ack_tx and
            (self.encoder == null or !self.owner.options.fec_protect_acks) and
            try compact_ack.trySend(self, bytes)) return;
        if (self.encoder) |*e| {
            if (self.owner.options.fec_protect_acks or !ackOnly(bytes)) {
                try e.push(bytes, @truncate(self.owner.operation_now_ms));
                return;
            }
        }
        try self.send(.data, bytes);
    }
    fn ackOnly(bytes: []const u8) bool {
        const wire = @import("../wire.zig");
        if (bytes.len == 0) return false;
        var offset: usize = 0;
        while (offset < bytes.len) : (offset += wire.overhead) {
            const h = wire.Header.decode(bytes[offset..]) catch return false;
            if (h.command != .ack or h.length != 0) return false;
        }
        return true;
    }
    fn hasPush(bytes: []const u8) bool {
        const wire = @import("../wire.zig");
        var offset: usize = 0;
        while (offset < bytes.len) {
            const h = wire.Header.decode(bytes[offset..]) catch return true;
            if (h.command == .push or h.length > bytes.len - offset - wire.overhead) return true;
            offset += wire.overhead + h.length;
        }
        return false;
    }
    fn fecOutput(context: ?*anyopaque, bytes: []const u8) !void {
        const self: *Peer = @ptrCast(@alignCast(context.?));
        try self.send(.data_fec, bytes);
    }
    fn inputArq(self: *Peer, bytes: []const u8) !void {
        return self.inputArqMode(bytes, false);
    }
    fn inputArqMode(self: *Peer, bytes: []const u8, defer_acks: bool) !void {
        return @import("protection/mod.zig").inputArqMode(self, bytes, defer_acks);
    }
    noinline fn inputCompactAck(self: *Peer, bytes: []const u8, defer_acks: bool) !void {
        const features = self.ackFeatures();
        if (!features.compact_ack_offered and !features.compact_ack_tx) return error.UnsupportedPacket;
        const batch = try @import("../receive/compact_acks.zig").Batch.read(bytes, self.session.packet_buffer.len);
        try @import("protection/input.zig").inputCompactAcks(self, batch, defer_acks);
    }
    pub fn send(self: *Peer, kind: crypto.wire.Kind, bytes: []const u8) !void {
        if (self.pacer) |state| if (!state.draining and (kind == .data_fec or (kind == .data and hasPush(bytes)))) {
            return pacing.enqueue(self, kind, bytes);
        };
        return self.sendDirect(kind, bytes);
    }
    /// Immediate encryption and output for admitted paced records or control.
    pub fn sendDirect(self: *Peer, kind: crypto.wire.Kind, bytes: []const u8) !void {
        if (self.datagrams == null) {
            const packet = try self.keys.seal(self.out, kind, bytes);
            return self.owner.sendFrom(self.address, packet, self.local_source);
        }
        // Confirmed records within budget have no probe work. A pong for a
        // nonzero receive epoch still needs its authenticated reply retained.
        if (self.keys.tx.epoch > self.keys.confirmed_tx_epoch or
            self.keys.needsUpdate(bytes.len) or (kind == .pong and self.keys.rx.epoch != 0))
            return key_updates.send(self, kind, bytes);
        const packet = try self.keys.seal(self.out, kind, bytes);
        return self.owner.sendFrom(self.address, packet, self.local_source);
    }
    pub fn closing(self: *Peer, reason: types.CloseReason) !void {
        return self.owner.withOutput(closeWork, .{ self, reason });
    }
    fn closeWork(self: *Peer, reason: types.CloseReason) anyerror!void {
        defer self.reschedule(self.owner.operation_now_ms);
        var payload: [9]u8 = undefined;
        std.mem.writeInt(u64, payload[0..8], self.tx_bytes, .little);
        payload[8] = @intFromEnum(reason);
        self.local_closing = true;
        self.status = .closing;
        self.reason = reason;
        self.last_close = self.owner.operation_now_ms;
        self.owner.changedPeer(self);
        // Advertise cumulative receive progress even if the last standalone
        // ACK was lost. Window control retains FEC protection when enabled.
        self.session.probe |= 2;
        try pacing.flush(self);
        try self.send(.close, &payload);
    }
    pub fn finishRemote(self: *Peer) !bool {
        if (!self.remoteReady()) return false;
        const final = self.remote_final.?;
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u64, &payload, final, .little);
        try self.send(.close_ack, &payload);
        self.status = .draining;
        self.drain_until = self.owner.operation_now_ms + self.owner.options.drain_timeout_ms;
        return true;
    }
    pub fn input(self: *Peer, opened: crypto.Opened) !?types.Event {
        return self.inputMode(opened, false);
    }
    /// Receive input inside a multi-packet batch; due ACKs are emitted by the
    /// batch owner after all packets so they can share one authenticated record.
    pub fn inputDeferred(self: *Peer, opened: crypto.Opened) !?types.Event {
        return self.inputMode(opened, true);
    }
    fn inputMode(self: *Peer, opened: crypto.Opened, defer_acks: bool) !?types.Event {
        const now = self.owner.operation_now_ms;
        self.last_rx = now;
        if (self.pacer) |state| if (state.waiting_key and state.count > 0) pacing.inputProgress(self);
        // A new client's first ordinary compact record confirms its receive
        // capacity without an additional handshake packet or round trip.
        if (opened.header.compact and opened.header.mtu_capacity and !self.keys.capacity_tx) try mtu_budget.promote(self, true);
        @import("protection/mod.zig").feedback.received(self, opened.header.packet_number);
        if (opened.key_updated) try self.send(.pong, &.{});
        switch (opened.header.kind) {
            .data => {
                if (self.status != .draining) try self.inputArqMode(opened.bytes, defer_acks);
            },
            .compact_ack => {
                if (self.status != .draining) try self.inputCompactAck(opened.bytes, defer_acks);
            },
            .data_fec => {
                if (self.decoder == null) return error.InvalidPacket;
                if (self.status != .draining) {
                    var recovery: Recovery = .{ .peer = self, .defer_acks = defer_acks };
                    _ = try self.decoder.?.push(opened.bytes, @truncate(now), .{ .context = &recovery, .receive = Recovery.deliver });
                }
            },
            .connect_ack => {
                if (self.server and (self.status == .pending or self.status == .active)) {
                    const admitted = self.status == .pending;
                    const compact = capability.isMarker(opened.bytes);
                    if (compact) {
                        self.keys.compact_tx = true;
                        try mtu_budget.promote(self, opened.header.mtu_capacity);
                    }
                    self.status = .active;
                    // Every fresh authenticated retry needs confirmation: the
                    // first pong may have been lost after server admission.
                    if (compact) {
                        try capability.send(self, .pong);
                        capability.offerCompactAck(self);
                    } else try self.send(.pong, &.{});
                    if (admitted) return .{ .accepted = self.timer.id };
                }
            },
            .ping => if (!@import("protection/mod.zig").feedback.query(self, opened.bytes)) try self.send(.pong, &.{}),
            .pong => if (capability.isMarker(opened.bytes)) {
                self.keys.compact_tx = true;
                try mtu_budget.promote(self, opened.header.mtu_capacity);
            } else if (!capability.handleCompactAck(self, opened.bytes))
                @import("protection/mod.zig").feedback.report(self, opened.bytes, @truncate(now)),
            .close => {
                if (opened.bytes.len != 9) return error.InvalidPacket;
                const final = std.mem.readInt(u64, opened.bytes[0..8], .little);
                if (final < self.rx_bytes or (self.remote_final != null and self.remote_final.? != final)) return error.InvalidPacket;
                const reason: types.CloseReason = switch (opened.bytes[8]) {
                    0 => .graceful,
                    1 => .aborted,
                    2 => .idle,
                    3 => .protocol,
                    else => return error.InvalidPacket,
                };
                self.remote_final = final;
                self.reason = reason;
                if (self.reason != .graceful or try self.finishRemote()) {
                    self.status = .draining;
                    self.drain_until = now + self.owner.options.drain_timeout_ms;
                    return .{ .closed = .{ .id = self.timer.id, .reason = self.reason } };
                }
            },
            .close_ack => {
                if (opened.bytes.len != 8 or !self.local_closing or std.mem.readInt(u64, opened.bytes[0..8], .little) != self.tx_bytes) return error.InvalidPacket;
                self.close_ack = true;
                self.status = .draining;
                self.drain_until = now + self.owner.options.drain_timeout_ms;
                return .{ .closed = .{ .id = self.timer.id, .reason = self.reason } };
            },
            .oob => {
                const q = if (self.datagrams) |*q| q else return error.UnsupportedPacket;
                if (self.status != .active) return null;
                if (!try q.push(opened.bytes)) {
                    self.owner.stats.dropped_oob += 1;
                    return null;
                }
                self.owner.stats.received_oob += 1;
                return .{ .datagram = self.timer.id };
            },
        }
        if (self.status != .draining) {
            if (self.session.pendingSend() > 0 and self.session.acks.items.len == 0) try pacing.flush(self);
            if (self.session.peekSize() != null) return .{ .readable = self.timer.id };
        }
        return null;
    }
    /// Flush ACKs deferred across one receive batch, then emit any pending
    /// reliable data that was waiting for the ACK-only fast path.
    pub fn flushDeferredAcks(self: *Peer) !void {
        if (self.status == .draining) return;
        self.session.flushDueAcks(@truncate(self.owner.operation_now_ms)) catch |err| {
            if (err != error.PacingDeferred or self.pacer == null) return err;
        };
        if (self.session.pendingSend() > 0 and self.session.acks.items.len == 0) try pacing.flush(self);
    }
    pub fn tick(self: *Peer, now: u64) !void {
        if (self.status == .draining) return;
        try key_updates.tick(self, now);
        if (self.pacer) |state| if (state.count > 0 or state.blocked_ns > 0) pacing.drain(self) catch |err| {
            if (err != error.KeyUpdatePending) return err;
        };
        const active = self.session.pendingSend() > 0 or self.session.acks.items.len > 0 or self.session.remote_window == 0 or self.session.probe != 0;
        if (active) try pacing.update(self, now);
        @import("protection/mod.zig").feedback.tick(self, @truncate(now));
        if (self.encoder) |*e| @import("protection/mod.zig").updateParity(e, &self.session, &self.decoder.?, @truncate(now)) catch |err| {
            if (err != error.PacingDeferred or self.pacer == null) return err;
        };
        if (self.decoder) |*d| d.expire(@truncate(now));
        if (self.local_closing and now - self.last_close >= 100) try self.closing(self.reason);
    }
    pub fn next(self: *Peer, now: u64) u64 {
        if (self.status == .draining) return self.drain_until;
        var next_ms: u64 = std.math.maxInt(u64);
        if (self.status == .pending) next_ms = self.started + self.owner.options.handshake_timeout_ms;
        if (self.owner.options.idle_timeout_ms > 0) next_ms = @min(next_ms, self.last_rx + self.owner.options.idle_timeout_ms);
        if (@import("protection/mod.zig").feedback.next(self, now)) |at| next_ms = @min(next_ms, at);
        if (self.session.pendingSend() > 0 or self.session.acks.items.len > 0 or self.session.remote_window == 0 or self.session.probe != 0) {
            const n = self.session.check(@truncate(now));
            var core_ms = now + @as(u64, @intCast(@max(0, @import("../wire.zig").diff(n, @truncate(now)))));
            if (self.session.probe == 0 and self.session.remote_window != 0 and (self.session.acks.items.len == 0 or self.owner.options.fec_protect_acks)) {
                if (self.pacer) |state| {
                    if (state.blocked_ns > now * std.time.ns_per_ms) core_ms = @max(core_ms, (state.blocked_ns +| (std.time.ns_per_ms - 1)) / std.time.ns_per_ms);
                }
            }
            next_ms = @min(next_ms, core_ms);
        }
        if (self.encoder) |*e| {
            if (e.check(@truncate(now))) |n| {
                var at = now + @as(u64, @intCast(@max(0, @import("../wire.zig").diff(n, @truncate(now)))));
                if (self.pacer) |state| {
                    if (state.blocked_ns > now * std.time.ns_per_ms) at = @max(at, (state.blocked_ns +| (std.time.ns_per_ms - 1)) / std.time.ns_per_ms);
                }
                next_ms = @min(next_ms, at);
            }
        }
        if (self.decoder) |*d| {
            if (d.check(@truncate(now))) |n| next_ms = @min(next_ms, now + @as(u64, @intCast(@max(0, @import("../wire.zig").diff(n, @truncate(now))))));
        }
        if (self.local_closing) next_ms = @min(next_ms, self.last_close + 100);
        if (self.remoteReady()) next_ms = @min(next_ms, now);
        if (key_updates.next(self, now)) |at| next_ms = @min(next_ms, at);
        return next_ms;
    }
    fn remoteReady(self: *const Peer) bool {
        const final = self.remote_final orelse return false;
        return self.rx_bytes >= final and self.start == self.end and self.session.peekSize() == null and self.session.pendingSend() == 0;
    }
    /// State lock held. Keep an overdue deadline due while receive/application
    /// progress changes state; the receive owner must still service it.
    pub fn reschedule(self: *Peer, now: u64) void {
        self.owner.timers.set(&self.timer, self.next(now));
        if (self.pacer != null) pacing.schedule(self);
    }
    /// A serviced ARQ deadline that must wait for the next core interval is
    /// retried at millisecond precision without spinning the receive owner.
    pub fn rescheduleAfterTick(self: *Peer, now: u64) void {
        const at = self.next(now);
        self.owner.timers.set(&self.timer, if (at == std.math.maxInt(u64)) at else @max(at, now + 1));
        if (self.pacer != null) pacing.schedule(self);
    }
};
