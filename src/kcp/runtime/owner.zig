//! Shared endpoint state. Peer pointers and output deadlines live under state_mutex.
const std = @import("std");
const Socket = @import("socket.zig").Socket;
const Peer = @import("peer.zig").Peer;
const types = @import("types.zig");
const hs = @import("../handshake/mod.zig");
const admission = @import("admission.zig");
const pump = @import("pump.zig");
const Guard = @import("../../internal/mutex_guard.zig").Guard;
const timers = @import("timer_queue.zig");
const udp = @import("udp/types.zig");
const signals = @import("waiters/signals.zig");
pub const Counts = struct { active: usize = 0, pending: usize = 0, draining: usize = 0 };
pub const Impl = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    options: @import("protection/settings.zig").Type(types.Options),
    socket: Socket,
    handshake: hs.Server,
    fec_codec: ?@import("../fec/mod.zig").Codec = null,
    peers: std.AutoHashMap(u64, *Peer),
    pending: std.AutoHashMap(u64, *admission.ClientState),
    accepted: std.ArrayList(u64),
    rx: []u8,
    plain: []u8,
    timers: timers.Queue,
    state_mutex: std.Io.Mutex = .init,
    receive_mutex: std.Io.Mutex = .init,
    wake: std.Io.Event = .unset,
    generation: u64 = 0,
    progress: std.atomic.Value(u32) = .init(0),
    closed: bool = false,
    operation_deadline: std.Io.Clock.Timestamp,
    operation_now_ms: u64 = 0,
    operation_source: ?@import("source_info.zig").Info = null,
    stats: types.Stats = .{},
    next_instance: u64 = 1,
    rx_stage: ?*@import("udp/receive.zig").Stage = null,
    tx_queue: ?*@import("udp/transmit.zig").Queue = null,
    output_depth: usize = 0,
    write_rates: ?*@import("rates/mod.zig").Store = null,
    pub inline fn waiters(self: *Impl) *@import("waiters/mod.zig").Registry {
        std.debug.assert(signals.enabled(self));
        return @import("protection/initial.zig").registry(self.plain, self.options.parameters.fec_data > 0);
    }

    pub fn initialFecPolicy(self: *const Impl) @import("protection/parameters.zig").Policy {
        return @import("protection/initial.zig").get(self.plain, self.options.parameters.fec_data > 0);
    }

    pub fn validateDeadline(self: *Impl, deadline: std.Io.Clock.Timestamp) !void {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        if (types.nowNs(self.io) >= deadline.raw.nanoseconds) return error.Timeout;
    }
    pub fn lockBefore(self: *Impl, deadline: std.Io.Clock.Timestamp) !Guard {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        // Uncontended admission needs one fresh clock read after acquisition.
        // The timed guard keeps the original budget on the contended path.
        var guard: Guard = if (self.state_mutex.tryLock())
            .{ .mutex = &self.state_mutex, .io = self.io }
        else
            try Guard.initBefore(&self.state_mutex, self.io, deadline);
        errdefer guard.unlock();
        const ns = types.nowNs(self.io);
        if (ns >= deadline.raw.nanoseconds) return error.Timeout;
        self.operation_now_ms = ns / std.time.ns_per_ms;
        if (self.closed) return error.EndpointClosed;
        self.operation_deadline = deadline;
        return guard;
    }
    pub fn lock(self: *Impl) Guard {
        return Guard.init(&self.state_mutex, self.io);
    }
    /// Caller holds state_mutex. Receive owner resets wake only after its last
    /// select has been joined, while holding both locks, so no reset races wait.
    pub fn changed(self: *Impl) void {
        self.generation +%= 1;
        if (self.options.notification_policy == .broadcast) self.notifyBroadcast() else signals.notify(self, .all);
    }
    pub inline fn changedPeer(self: *Impl, p: *Peer) void {
        if (self.options.notification_policy == .broadcast) return self.changed();
        self.generation +%= 1;
        signals.notify(self, .{ .peer = p });
    }
    pub fn receiveReleased(self: *Impl) void {
        if (self.options.notification_policy == .broadcast) return self.changed();
        self.generation +%= 1;
        signals.notify(self, .handoff);
    }
    fn notifyBroadcast(self: *Impl) void {
        _ = self.progress.fetchAdd(1, .release);
        self.io.futexWake(u32, &self.progress.raw, std.math.maxInt(u32));
        self.wake.set(self.io);
        self.signalDirectWake();
    }
    pub fn signalDirectWake(self: *Impl) void {
        if (self.rx_stage) |stage| if (stage.wait) |state| state.wake();
    }
    fn notify(self: *Impl) void {
        if (self.options.notification_policy == .broadcast) self.notifyBroadcast() else signals.notify(self, .publish);
    }
    pub fn send(self: *Impl, to: std.Io.net.IpAddress, bytes: []const u8) !void {
        return self.sendFrom(to, bytes, self.operation_source);
    }
    pub fn sendFrom(self: *Impl, to: std.Io.net.IpAddress, bytes: []const u8, source: ?@import("source_info.zig").Info) !void {
        if (self.output_depth > 0) {
            if (self.tx_queue) |queue| {
                if (queue.full()) try self.flushOutput();
                try queue.push(.{ .address = to, .bytes = bytes, .source = source });
                return;
            }
        }
        try self.flushOutput();
        try self.socket.sendFrom(to, bytes, source, self.operation_deadline);
        self.stats.sent_batches += 1;
        self.stats.sent_datagrams += 1;
        self.stats.sent_bytes += bytes.len;
    }
    pub fn flushOutput(self: *Impl) !void {
        const queue = self.tx_queue orelse return;
        var storage: [udp.max_batch]udp.Outgoing = undefined;
        while (queue.count > 0) {
            const packets = queue.view(&storage);
            const sent = try self.socket.sendMany(packets, self.operation_deadline);
            self.stats.sent_batches += 1;
            for (packets[0..sent]) |packet| {
                self.stats.sent_datagrams += 1;
                self.stats.sent_bytes += packet.bytes.len;
            }
            queue.consume(sent);
        }
    }
    /// Nested scopes share owned ciphertext, and every result flushes before
    /// returning. A failed flush retains its complete unsent suffix for retry.
    pub fn withOutput(self: *Impl, comptime call: anytype, args: anytype) @typeInfo(@TypeOf(call)).@"fn".return_type.? {
        if (self.tx_queue == null or !self.socket.nativeIo()) return @call(.auto, call, args);
        self.output_depth += 1;
        const result = @call(.auto, call, args);
        self.output_depth -= 1;
        if (self.output_depth == 0) self.flushOutput() catch |err| {
            if (result) |_| return err else |original| return original;
        };
        return result;
    }
    /// Incoming dispatch marks each packet's generation while state is held.
    /// Publish the complete batch after output flush, including error returns,
    /// before callers release state or yield with the receive buffer owned.
    pub fn withInputProgress(self: *Impl, comptime call: anytype, args: anytype) @typeInfo(@TypeOf(call)).@"fn".return_type.? {
        const before = self.generation;
        defer if (self.generation != before) self.notify();
        return self.withOutput(call, args);
    }
    pub fn peer(self: *Impl, id: u64) !*Peer {
        return self.peers.get(id) orelse error.ConnectionClosed;
    }
    pub fn peerInstance(self: *Impl, id: u64, instance: u64) !*Peer {
        const p = try self.peer(id);
        if (p.instance != instance) return error.ConnectionClosed;
        return p;
    }
    pub fn removeInstance(self: *Impl, id: u64, instance: u64) void {
        const p = self.peers.get(id) orelse return;
        if (p.instance == instance) self.remove(id);
    }
    pub fn remove(self: *Impl, id: u64) void {
        if (self.peers.fetchRemove(id)) |entry| {
            if (signals.enabled(self)) self.waiters().detach(.{ .id = id, .instance = entry.value.instance }, self.io);
            @import("rates/mod.zig").remove(self, entry.value.instance);
            self.timers.remove(&entry.value.timer);
            entry.value.deinit();
            self.allocator.destroy(entry.value);
            var i: usize = 0;
            while (i < self.accepted.items.len) {
                if (self.accepted.items[i] == id) _ = self.accepted.orderedRemove(i) else i += 1;
            }
            self.changed();
        }
    }
    pub fn counts(self: *Impl) Counts {
        var c: Counts = .{};
        var it = self.peers.valueIterator();
        while (it.next()) |p| switch (p.*.status) {
            .pending => c.pending += 1,
            .draining => c.draining += 1,
            else => c.active += 1,
        };
        return c;
    }
    pub fn occupied(self: *Impl) usize {
        const c = self.counts();
        var count = c.active + c.pending;
        var it = self.pending.valueIterator();
        while (it.next()) |p| if (p.*.peer_instance == null) {
            count += 1;
        };
        return count;
    }
    pub fn create(self: *Impl, id: u64, address: std.Io.net.IpAddress, master: [32]u8, nonce: [32]u8, server_nonce: [32]u8, local: hs.wire.Parameters, remote: hs.wire.Parameters, server: bool) !*Peer {
        // One wire ID must retain one peer and one indexed timer. In particular,
        // an accepted outgoing handshake cannot replace an admitted server peer.
        if (self.peers.contains(id)) return error.ConnectionIdCollision;
        if (self.next_instance == std.math.maxInt(u64)) return error.ConnectionInstanceExhausted;
        // Bound retained peers as well as active/pending admission. Repeated
        // local reconnects cannot grow draining storage without a limit.
        if (self.peers.count() >= self.timers.storage.len) return error.ConnectionLimit;
        self.operation_now_ms = types.nowNs(self.io) / std.time.ns_per_ms;
        const initial = @import("protection/initial.zig");
        const activated = if (self.options.notification_policy == .per_connection and self.next_instance == 2)
            try initial.activate(self.allocator, self.plain, self.options.parameters.fec_data > 0, self.timers.storage.len)
        else
            null;
        errdefer if (activated) |packet| initial.deinitActive(self.allocator, packet, self.options.parameters.fec_data > 0);
        const p = try self.allocator.create(Peer);
        errdefer self.allocator.destroy(p);
        try p.init(self, id, address, master, nonce, server_nonce, local, remote, server);
        errdefer p.deinit();
        try self.peers.put(id, p);
        if (activated) |packet| {
            initial.deinit(self.allocator, self.plain, self.options.parameters.fec_data > 0);
            self.plain = packet;
        }
        self.next_instance += 1;
        p.reschedule(self.operation_now_ms);
        if (self.options.notification_policy == .per_connection and self.next_instance == 3) signals.enable(self);
        return p;
    }
    pub fn admitted(self: *Impl, id: u64) void {
        self.accepted.appendAssumeCapacity(id);
        self.stats.accepted += 1;
        self.changed();
    }
    pub fn poll(self: *Impl, deadline: std.Io.Clock.Timestamp) !?types.Event {
        return self.pollAfter(deadline, null);
    }
    pub fn pollAfter(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: ?u64) !?types.Event {
        return pump.poll(self, deadline, observed, null);
    }
    pub fn pollDatagramAfter(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: u64, id: u64) !?types.Event {
        return pump.poll(self, deadline, observed, id);
    }
    /// Connection loops must perform fresh deadline/instance admission on the
    /// next iteration, including after a spurious or expired progress wake.
    pub fn pollOperationAfter(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: u64, datagram_id: ?u64) !?types.Event {
        return pump.pollForOperation(self, deadline, observed, datagram_id);
    }
    pub inline fn pollConnectionAfter(self: *Impl, deadline: std.Io.Clock.Timestamp, observed: u64, target: @import("waiters/mod.zig").Target, datagram_id: ?u64) !?types.Event {
        if (self.options.notification_policy == .broadcast) return pump.pollForOperation(self, deadline, observed, datagram_id);
        if (self.receive_mutex.state.load(.acquire) == .unlocked)
            return pump.pollForOperation(self, deadline, observed, datagram_id);
        return pump.pollForConnection(self, deadline, observed, datagram_id, target);
    }
    /// Consumes a matching active admission guard after nonblocking state-only
    /// inspection. Never use after allocation, I/O or any unlocked wait.
    pub inline fn pollAdmitted(self: *Impl, guard: *Guard, deadline: std.Io.Clock.Timestamp, observed: u64, datagram_id: ?u64, target: @import("waiters/mod.zig").Target) !?types.Event {
        // Uncontended socket polling keeps its established local admission
        // path. Under contention, the still-held state guard avoids repeating
        // admission just to park behind an existing receive owner.
        if (self.receive_mutex.state.load(.acquire) == .unlocked) {
            guard.unlock();
            return pump.pollForOperation(self, deadline, observed, datagram_id);
        }
        return if (self.options.notification_policy == .broadcast)
            pump.pollAdmitted(self, guard, deadline, observed, datagram_id)
        else
            pump.pollAdmittedForConnection(self, guard, deadline, observed, datagram_id, target);
    }
};
