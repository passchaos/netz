//! Concurrent authenticated UDP endpoint. Deinit follows shutdown and joining
//! all operations; borrowed connection handles cannot outlive the endpoint.
const std = @import("std");
const builtin = @import("builtin");
const WaitState = @import("socket_wait.zig").WaitState;
const Socket = @import("socket.zig").Socket;
const Peer = @import("peer.zig").Peer;
const types = @import("types.zig");
const hs = @import("../handshake/mod.zig");
const admission = @import("admission.zig");
const Connection = @import("connection.zig").Connection;
const initial = @import("protection/initial.zig");
const subscription_threshold = @import("owner.zig").subscription_threshold;
pub const Impl = @import("owner.zig").Impl;
pub const Endpoint = struct {
    impl: *Impl,
    pub fn bind(allocator: std.mem.Allocator, io: std.Io, local_address: std.Io.net.IpAddress, options: types.Options) !Endpoint {
        try options.validate();
        var fec_codec: ?@import("../fec/mod.zig").Codec = if (options.parameters.fec_data > 0)
            try @import("../fec/mod.zig").Codec.init(allocator, options.parameters.fec_data, options.parameters.fec_parity)
        else
            null;
        errdefer if (fec_codec) |*codec| codec.deinit();
        const impl = try allocator.create(Impl);
        errdefer allocator.destroy(impl);
        var socket = try Socket.bind(io, local_address, options.network_interface);
        errdefer socket.deinit();
        const capacity = @max(options.parameters.mtu, hs.wire.accepted_size);
        const batch_size: usize = if (socket.nativeIo()) options.udp_batch_size else 1;
        const receive_slots = if (options.parameters.datagrams) @max(batch_size + 1, 3) else batch_size;
        const rx = try allocator.alloc(u8, capacity * receive_slots);
        errdefer allocator.free(rx);
        const rx_stage = if (receive_slots > 1) try allocator.create(@import("udp/receive.zig").Stage) else null;
        errdefer if (rx_stage) |stage| allocator.destroy(stage);
        if (rx_stage) |stage| stage.* = if (options.parameters.datagrams)
            .initPool(rx, capacity, receive_slots, batch_size)
        else
            .init(rx, capacity, batch_size);
        var wait_state: ?*WaitState = null;
        if (comptime builtin.os.tag == .linux) {
            if (rx_stage != null and socket.nativeIo() and !socket.source_enabled and !options.parameters.datagrams and options.udp_batch_size > 1) {
                wait_state = try WaitState.init(allocator, io, socket.raw.handle, socket.raw.address, capacity);
                rx_stage.?.wait = wait_state;
            }
        }
        errdefer if (wait_state) |state| state.deinit();
        const tx_queue = if (batch_size > 1) try allocator.create(@import("udp/transmit.zig").Queue) else null;
        errdefer if (tx_queue) |queue| allocator.destroy(queue);
        if (tx_queue) |queue| queue.* = try .init(allocator, batch_size, @max(capacity, hs.wire.cookie_size));
        errdefer if (tx_queue) |queue| queue.deinit(allocator);
        var plain = try initial.init(allocator, capacity, options.parameters.fec_data > 0, options.fec_policy);
        var active_storage = false;
        errdefer if (active_storage) initial.deinitActive(allocator, plain, options.parameters.fec_data > 0) else initial.deinit(allocator, plain, options.parameters.fec_data > 0);
        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        try std.Io.randomSecure(io, &secret);
        var timers = try @import("timer_queue.zig").Queue.init(allocator, options.max_connections + options.max_draining + 1);
        errdefer timers.deinit(allocator);
        if (options.notification_policy == .broadcast and options.max_connections > subscription_threshold) {
            const active = try initial.activate(allocator, plain, options.parameters.fec_data > 0, timers.storage.len);
            initial.deinit(allocator, plain, options.parameters.fec_data > 0);
            plain = active;
            active_storage = true;
        }
        var accepted: std.ArrayList(u64) = .empty;
        try accepted.ensureTotalCapacity(allocator, options.max_connections + options.max_draining + 1);
        errdefer accepted.deinit(allocator);
        var pending = std.AutoHashMap(u64, *admission.ClientState).init(allocator);
        errdefer pending.deinit();
        try pending.ensureTotalCapacity(@intCast(options.max_pending));
        impl.* = .{ .allocator = allocator, .io = io, .options = @import("protection/settings.zig").copy(options), .socket = socket, .handshake = .{ .cookie_secret = secret }, .fec_codec = fec_codec, .peers = std.AutoHashMap(u64, *Peer).init(allocator), .pending = pending, .rx = rx, .plain = plain, .timers = timers, .accepted = accepted, .operation_deadline = types.deadline(io, .fromSeconds(1)), .rx_stage = rx_stage, .tx_queue = tx_queue };
        return .{ .impl = impl };
    }
    /// Wake all endpoint operations. Join them before calling deinit.
    pub fn shutdown(self: *Endpoint) void {
        var guard = self.impl.lock();
        defer guard.unlock();
        self.impl.closed = true;
        self.impl.changed();
    }
    pub fn deinit(self: *Endpoint) void {
        const p = self.impl;
        std.debug.assert(p.pending.count() == 0);
        var it = p.peers.valueIterator();
        while (it.next()) |entry| {
            entry.*.deinit();
            p.allocator.destroy(entry.*);
        }
        p.peers.deinit();
        @import("pacing/scheduler.zig").deinitOwner(p);
        if (p.write_rates) |store| {
            store.deinit();
            p.allocator.destroy(store);
        }
        if (p.fec_codec) |*codec| codec.deinit();
        p.pending.deinit();
        p.accepted.deinit(p.allocator);
        p.socket.deinit();
        p.handshake.deinit();
        p.allocator.free(p.rx);
        if (p.rx_stage) |stage| {
            if (stage.wait) |wait_state| {
                wait_state.deinit();
                stage.wait = null;
            }
            p.allocator.destroy(stage);
        }
        if (p.tx_queue) |queue| {
            queue.deinit(p.allocator);
            p.allocator.destroy(queue);
        }
        if (@import("waiters/signals.zig").enabled(p))
            initial.deinitActive(p.allocator, p.plain, p.options.parameters.fec_data > 0)
        else
            initial.deinit(p.allocator, p.plain, p.options.parameters.fec_data > 0);
        p.timers.deinit(p.allocator);
        std.crypto.secureZero(u8, &p.options.psk);
        p.allocator.destroy(p);
        self.* = undefined;
    }
    pub fn address(self: Endpoint) std.Io.net.IpAddress {
        return self.impl.socket.raw.address;
    }
    pub fn stats(self: Endpoint) types.Stats {
        var guard = self.impl.lock();
        defer guard.unlock();
        return self.impl.stats;
    }
    pub fn poll(self: *Endpoint, deadline: std.Io.Clock.Timestamp) !?types.Event {
        return self.impl.poll(deadline);
    }
    /// Optional application-owned pump. Run on a concurrent std.Io task when
    /// queued data/timers must progress while application operations are idle.
    /// shutdown wakes it; join its task before deinit.
    pub fn run(self: *Endpoint) anyerror!void {
        while (true) {
            _ = self.impl.poll(types.deadline(self.impl.io, .fromSeconds(3600))) catch |err| switch (err) {
                error.EndpointClosed => return,
                error.Timeout => continue,
                else => return err,
            };
        }
    }
    pub fn acceptWithDeadline(self: *Endpoint, deadline: std.Io.Clock.Timestamp) !Connection {
        while (true) {
            var guard = try self.impl.lockBefore(deadline);
            if (self.impl.accepted.items.len > 0) {
                const id = self.impl.accepted.orderedRemove(0);
                const instance = self.impl.peers.get(id).?.instance;
                guard.unlock();
                return .{ .owner = self.impl, .id = id, .instance = instance };
            }
            const generation = self.impl.generation;
            guard.unlock();
            _ = try self.impl.pollAfter(deadline, generation);
        }
    }
    pub fn acceptWithTimeout(self: *Endpoint, timeout: std.Io.Duration) !Connection {
        return self.acceptWithDeadline(types.deadline(self.impl.io, timeout));
    }
    pub fn connectWithDeadline(self: *Endpoint, remote_address: std.Io.net.IpAddress, deadline: std.Io.Clock.Timestamp) !Connection {
        return admission.connect(self.impl, remote_address, deadline);
    }
    pub fn connectWithTimeout(self: *Endpoint, remote_address: std.Io.net.IpAddress, timeout: std.Io.Duration) !Connection {
        return self.connectWithDeadline(remote_address, types.deadline(self.impl.io, timeout));
    }
};
