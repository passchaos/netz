//! Single-owner UDP endpoint: authenticated admission, routing and ARQ timers.
//! Concurrent callers require the higher-level pump; this owner never borrows
//! peer state across an endpoint receive operation.
const std = @import("std");
const Socket = @import("socket.zig").Socket;
const Peer = @import("peer.zig").Peer;
const types = @import("types.zig");
const hs = @import("../handshake/mod.zig");
const crypto = @import("../crypto/mod.zig");
const Connection = @import("connection.zig").Connection;
const ClientState = struct { address: std.Io.net.IpAddress, client: hs.Client, id: u64, out: [hs.wire.cookie_size]u8, out_len: usize, has_peer: bool = false, connected: bool = false, last_sent: u64 = 0, cookie_at: u64 = 0, failure: ?anyerror = null };
const Counts = struct { active: usize = 0, pending: usize = 0, draining: usize = 0 };
pub const Impl = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    options: types.Options,
    socket: Socket,
    handshake: hs.Server,
    peers: std.AutoHashMap(u64, *Peer),
    rx: []u8,
    plain: []u8,
    expired: std.ArrayList(u64) = .empty,
    pending: ?*ClientState = null,
    operation_deadline: std.Io.Clock.Timestamp,
    stats: types.Stats = .{},
    pub fn send(self: *Impl, to: std.Io.net.IpAddress, bytes: []const u8) !void {
        try self.socket.send(to, bytes, self.operation_deadline);
        self.stats.sent_datagrams += 1;
        self.stats.sent_bytes += bytes.len;
    }
    pub fn peer(self: *Impl, id: u64) !*Peer {
        return self.peers.get(id) orelse error.ConnectionClosed;
    }
    pub fn remove(self: *Impl, id: u64) void {
        if (self.peers.fetchRemove(id)) |entry| {
            entry.value.deinit();
            self.allocator.destroy(entry.value);
        }
    }
    fn counts(self: *Impl) Counts {
        var c: Counts = .{};
        var it = self.peers.valueIterator();
        while (it.next()) |p| switch (p.*.status) {
            .pending => c.pending += 1,
            .draining => c.draining += 1,
            else => c.active += 1,
        };
        return c;
    }
    fn create(self: *Impl, id: u64, address: std.Io.net.IpAddress, master: [32]u8, nonce: [32]u8, server_nonce: [32]u8, local: hs.wire.Parameters, remote: hs.wire.Parameters, server: bool) !*Peer {
        const p = try self.allocator.create(Peer);
        errdefer self.allocator.destroy(p);
        try p.init(self, id, address, master, nonce, server_nonce, local, remote, server);
        errdefer p.deinit();
        try self.peers.put(id, p);
        return p;
    }
    fn reject(self: *Impl, bytes: []const u8, to: std.Io.net.IpAddress) !void {
        if (bytes.len < 48) return;
        var out: [81]u8 = undefined;
        @memcpy(out[0..48], bytes[0..48]);
        out[3] = @intFromEnum(hs.wire.Kind.rejected);
        out[48] = 1;
        hs.wire.sign(&out, self.options.psk);
        try self.send(to, &out);
        self.stats.rejected += 1;
    }
    fn handshakePacket(self: *Impl, bytes: []const u8, from: std.Io.net.IpAddress, now: u64) !void {
        const h = try hs.wire.Header.decode(bytes);
        if (h.key_id != self.options.key_id) return error.AuthenticationFailed;
        if (self.pending) |p| {
            if (h.connection_id == p.id and from.eql(&p.address)) switch (h.kind) {
                .cookie => {
                    const finished = try p.client.finish(bytes, self.options.psk);
                    p.out = finished;
                    p.out_len = finished.len;
                    p.cookie_at = now;
                    try self.send(from, p.out[0..p.out_len]);
                    p.last_sent = now;
                    return;
                },
                .accepted => {
                    var response = try p.client.accept(bytes, self.options.psk);
                    defer std.crypto.secureZero(u8, &response.master);
                    if (p.has_peer) {
                        const old = try self.peer(p.id);
                        if (bytes.len == old.accepted.len and std.mem.eql(u8, bytes, &old.accepted)) {
                            try old.send(.connect_ack, &.{});
                            return;
                        }
                        self.remove(p.id);
                        p.has_peer = false;
                    }
                    const created = try self.create(p.id, from, response.master, p.client.hello[16..48].*, response.server_nonce, p.client.parameters, response.parameters, false);
                    @memcpy(&created.accepted, bytes);
                    p.has_peer = true;
                    try created.send(.connect_ack, &.{});
                    p.last_sent = now;
                    return;
                },
                .rejected => {
                    if (bytes.len != 81 or !std.mem.eql(u8, bytes[4..48], p.client.hello[4..48])) return error.InvalidHandshake;
                    try hs.wire.verify(bytes, self.options.psk);
                    p.failure = error.ServerRejected;
                    return;
                },
                else => {},
            };
        }
        switch (h.kind) {
            .hello => {
                if (bytes.len != hs.wire.hello_size) return error.InvalidHandshake;
                try hs.wire.verify(bytes, self.options.psk);
                const client = try hs.wire.Parameters.decode(bytes[80..92]);
                var selected = self.options.parameters;
                selected.mtu = @min(selected.mtu, client.mtu);
                selected.stream = client.stream;
                if (selected.suite != client.suite or selected.fec_data != client.fec_data or selected.fec_parity != client.fec_parity) return error.InvalidParameters;
                const c = self.counts();
                if (c.active + c.pending >= self.options.max_connections or c.pending >= self.options.max_pending) {
                    try self.reject(bytes, from);
                    return;
                }
                const challenge = try self.handshake.challenge(bytes, from, @truncate(now / 5000), selected, self.options.psk);
                try self.send(from, &challenge);
            },
            .finish => {
                try self.handshake.validate(bytes, from, @truncate(now / 5000), self.options.psk);
                if (self.peers.get(h.connection_id)) |old| {
                    if (!from.eql(&old.address) or !std.mem.eql(u8, bytes[4..92], old.hello[4..92])) return error.InvalidHandshake;
                    try self.send(from, &old.accepted);
                    return;
                }
                const c = self.counts();
                if (c.active + c.pending >= self.options.max_connections or c.pending >= self.options.max_pending or c.draining > self.options.max_draining) {
                    try self.reject(bytes, from);
                    return;
                }
                var private: [32]u8 = undefined;
                defer std.crypto.secureZero(u8, &private);
                var nonce: [32]u8 = undefined;
                try std.Io.randomSecure(self.io, &private);
                try std.Io.randomSecure(self.io, &nonce);
                var accepted = try self.handshake.accept(bytes, from, @truncate(now / 5000), private, nonce, self.options.psk);
                defer std.crypto.secureZero(u8, &accepted.master);
                const p = try self.create(h.connection_id, from, accepted.master, bytes[16..48].*, accepted.server_nonce, accepted.server_parameters, accepted.client_parameters, true);
                @memcpy(&p.hello, bytes[0..92]);
                p.accepted = accepted.packet;
                try self.send(from, &p.accepted);
            },
            else => return error.InvalidHandshake,
        }
    }
    fn tick(self: *Impl, now: u64) !?types.Event {
        self.expired.clearRetainingCapacity();
        var event: ?types.Event = null;
        var it = self.peers.valueIterator();
        while (it.next()) |entry| {
            const p = entry.*;
            if (p.status == .draining) {
                if (now >= p.drain_until) self.expired.appendAssumeCapacity(p.id);
                continue;
            }
            if ((p.status == .pending and now - p.started >= self.options.handshake_timeout_ms) or (self.options.idle_timeout_ms > 0 and now - p.last_rx >= self.options.idle_timeout_ms)) {
                p.reason = .idle;
                p.status = .draining;
                p.drain_until = now + self.options.drain_timeout_ms;
                if (event == null) event = .{ .closed = .{ .id = p.id, .reason = .idle } };
                continue;
            }
            try p.tick(now);
            if (try p.finishRemote()) {
                if (event == null) event = .{ .closed = .{ .id = p.id, .reason = p.reason } };
            }
        }
        for (self.expired.items) |id| self.remove(id);
        return event;
    }
    pub fn poll(self: *Impl, deadline: std.Io.Clock.Timestamp) !?types.Event {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        self.operation_deadline = deadline;
        const ns = types.nowNs(self.io);
        if (ns >= deadline.raw.nanoseconds) return error.Timeout;
        const now = ns / std.time.ns_per_ms;
        if (try self.tick(now)) |event| return event;
        var next_ns: u64 = @intCast(deadline.raw.nanoseconds);
        var it = self.peers.valueIterator();
        while (it.next()) |p| next_ns = @min(next_ns, p.*.next(now) *| std.time.ns_per_ms);
        if (next_ns <= ns) next_ns = @min(@as(u64, @intCast(deadline.raw.nanoseconds)), ns + std.time.ns_per_ms);
        const packet = self.socket.receive(self.rx, .{ .clock = .awake, .raw = .{ .nanoseconds = next_ns } }) catch |err| switch (err) {
            error.Timeout => {
                if (types.nowNs(self.io) >= deadline.raw.nanoseconds) return error.Timeout;
                return try self.tick(types.nowNs(self.io) / std.time.ns_per_ms);
            },
            else => return err,
        };
        self.stats.received_datagrams += 1;
        self.stats.received_bytes += packet.data.len;
        if (packet.flags.trunc or packet.data.len < 4) {
            self.stats.invalid_packets += 1;
            return null;
        }
        if (packet.data[3] >= 0x80) {
            self.handshakePacket(packet.data, packet.from, types.nowNs(self.io) / std.time.ns_per_ms) catch {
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
        const opened = p.keys.open(self.plain, packet.data) catch {
            self.stats.authentication_failures += 1;
            return null;
        };
        if (self.pending) |pending| {
            if (pending.id == p.id and !p.server) pending.connected = true;
        }
        const was_pending = p.server and p.status == .pending;
        const result = p.input(opened) catch {
            self.stats.invalid_packets += 1;
            return null;
        };
        if (was_pending and p.status != .draining) {
            if (p.status == .pending) {
                p.status = .active;
                try p.send(.pong, &.{});
            }
            self.stats.accepted += 1;
            return .{ .accepted = p.id };
        }
        return result;
    }
};
pub const Endpoint = struct {
    impl: *Impl,
    pub fn bind(allocator: std.mem.Allocator, io: std.Io, remote_address: std.Io.net.IpAddress, options: types.Options) !Endpoint {
        try options.validate();
        const impl = try allocator.create(Impl);
        errdefer allocator.destroy(impl);
        var socket = try Socket.bind(io, remote_address, options.network_interface);
        errdefer socket.deinit();
        const capacity = @max(options.parameters.mtu, hs.wire.accepted_size);
        const rx = try allocator.alloc(u8, capacity);
        errdefer allocator.free(rx);
        const plain = try allocator.alloc(u8, capacity);
        errdefer allocator.free(plain);
        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        try std.Io.randomSecure(io, &secret);
        var expired: std.ArrayList(u64) = .empty;
        try expired.ensureTotalCapacity(allocator, options.max_connections + options.max_draining + 1);
        errdefer expired.deinit(allocator);
        impl.* = .{ .allocator = allocator, .io = io, .options = options, .socket = socket, .handshake = .{ .cookie_secret = secret }, .peers = std.AutoHashMap(u64, *Peer).init(allocator), .rx = rx, .plain = plain, .expired = expired, .operation_deadline = types.deadline(io, .fromSeconds(1)) };
        return .{ .impl = impl };
    }
    pub fn deinit(self: *Endpoint) void {
        const p = self.impl;
        var it = p.peers.valueIterator();
        while (it.next()) |entry| {
            entry.*.deinit();
            p.allocator.destroy(entry.*);
        }
        p.peers.deinit();
        p.socket.deinit();
        p.handshake.deinit();
        p.allocator.free(p.rx);
        p.allocator.free(p.plain);
        p.expired.deinit(p.allocator);
        std.crypto.secureZero(u8, &p.options.psk);
        p.allocator.destroy(p);
        self.* = undefined;
    }
    pub fn address(self: Endpoint) std.Io.net.IpAddress {
        return self.impl.socket.raw.address;
    }
    pub fn stats(self: Endpoint) types.Stats {
        return self.impl.stats;
    }
    pub fn poll(self: *Endpoint, deadline: std.Io.Clock.Timestamp) !?types.Event {
        return self.impl.poll(deadline);
    }
    pub fn acceptWithDeadline(self: *Endpoint, deadline: std.Io.Clock.Timestamp) !Connection {
        while (true) {
            if (try self.impl.poll(deadline)) |event| {
                switch (event) {
                    .accepted => |id| return .{ .owner = self.impl, .id = id },
                    else => {},
                }
            }
        }
    }
    pub fn acceptWithTimeout(self: *Endpoint, timeout: std.Io.Duration) !Connection {
        return self.acceptWithDeadline(types.deadline(self.impl.io, timeout));
    }
    pub fn connectWithDeadline(self: *Endpoint, remote_address: std.Io.net.IpAddress, deadline: std.Io.Clock.Timestamp) !Connection {
        const p = self.impl;
        if (p.pending != null) return error.ConnectBusy;
        if (p.counts().active >= p.options.max_connections) return error.ConnectionLimit;
        var private: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &private);
        var nonce: [32]u8 = undefined;
        var identifier: [8]u8 = undefined;
        try std.Io.randomSecure(p.io, &private);
        try std.Io.randomSecure(p.io, &nonce);
        try std.Io.randomSecure(p.io, &identifier);
        const id = std.mem.readInt(u64, &identifier, .little);
        var client = try hs.Client.init(private, nonce, id, p.options.key_id, p.options.parameters, p.options.psk);
        defer client.deinit();
        var pending: ClientState = .{ .address = remote_address, .client = client, .id = id, .out = undefined, .out_len = client.hello.len };
        @memcpy(pending.out[0..client.hello.len], &client.hello);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&pending));
        p.pending = &pending;
        defer p.pending = null;
        errdefer p.remove(id);
        p.operation_deadline = deadline;
        while (!pending.connected) {
            if (pending.failure) |err| return err;
            const now = types.nowNs(p.io) / std.time.ns_per_ms;
            if (pending.last_sent == 0 or now - pending.last_sent >= 100) {
                if (pending.has_peer) try (try p.peer(id)).send(.connect_ack, &.{}) else {
                    if (pending.cookie_at > 0 and now - pending.cookie_at >= 5000) {
                        @memcpy(pending.out[0..client.hello.len], &client.hello);
                        pending.out_len = client.hello.len;
                        pending.cookie_at = 0;
                    }
                    try p.send(remote_address, pending.out[0..pending.out_len]);
                }
                pending.last_sent = now;
            }
            const until = std.Io.Clock.Timestamp{ .clock = .awake, .raw = .{ .nanoseconds = @min(deadline.raw.nanoseconds, @as(i96, @intCast((pending.last_sent + 100) * std.time.ns_per_ms))) } };
            _ = p.poll(until) catch |err| switch (err) {
                error.Timeout => {
                    if (types.nowNs(p.io) >= deadline.raw.nanoseconds) return error.Timeout;
                    continue;
                },
                else => return err,
            };
        }
        return .{ .owner = p, .id = id };
    }
    pub fn connectWithTimeout(self: *Endpoint, remote_address: std.Io.net.IpAddress, timeout: std.Io.Duration) !Connection {
        return self.connectWithDeadline(remote_address, types.deadline(self.impl.io, timeout));
    }
};
