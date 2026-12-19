//! Stateless authenticated admission and bounded simultaneous client handshakes.
const std = @import("std");
const Impl = @import("owner.zig").Impl;
const Connection = @import("connection.zig").Connection;
const hs = @import("../handshake/mod.zig");
const types = @import("types.zig");
const capability = @import("capability.zig");
pub const ClientState = struct {
    address: std.Io.net.IpAddress,
    client: hs.Client,
    id: u64,
    out: [hs.wire.cookie_size]u8,
    out_len: usize,
    deadline: std.Io.Clock.Timestamp,
    peer_instance: ?u64 = null,
    connected: bool = false,
    last_sent: u64 = 0,
    cookie_at: u64 = 0,
    failure: ?anyerror = null,
};
pub fn reject(self: *Impl, bytes: []const u8, to: std.Io.net.IpAddress) !void {
    if (bytes.len < 48) return;
    var out: [81]u8 = undefined;
    @memcpy(out[0..48], bytes[0..48]);
    out[3] = @intFromEnum(hs.wire.Kind.rejected);
    out[48] = 1;
    hs.wire.sign(&out, self.options.psk);
    try self.send(to, &out);
    self.stats.rejected += 1;
}
pub fn handshakePacket(self: *Impl, bytes: []const u8, from: std.Io.net.IpAddress, now: u64) !void {
    const h = try hs.wire.Header.decode(bytes);
    if (h.key_id != self.options.key_id) return error.AuthenticationFailed;
    if (self.pending.get(h.connection_id)) |p| {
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
                if (p.peer_instance) |instance| {
                    const old = try self.peerInstance(p.id, instance);
                    if (bytes.len == old.accepted.len and std.mem.eql(u8, bytes, &old.accepted)) {
                        try old.send(.connect_ack, &capability.marker);
                        return;
                    }
                    self.removeInstance(p.id, instance);
                    p.peer_instance = null;
                }
                const created = try self.create(p.id, from, response.master, p.client.hello[16..48].*, response.server_nonce, p.client.parameters, response.parameters, false);
                @memcpy(&created.accepted, bytes);
                p.peer_instance = created.instance;
                try created.send(.connect_ack, &capability.marker);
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
    var server = self.handshake;
    defer server.deinit();
    if (self.operation_source) |source| server.cookie_secret = @import("source_info.zig").cookieSecret(self.handshake.cookie_secret, source);
    switch (h.kind) {
        .hello => {
            if (bytes.len != hs.wire.hello_size) return error.InvalidHandshake;
            try hs.wire.verify(bytes, self.options.psk);
            if (self.pending.contains(h.connection_id)) {
                try reject(self, bytes, from);
                return;
            }
            const client = try hs.wire.Parameters.decode(bytes[80..92]);
            var selected = self.options.parameters;
            selected.mtu = @min(selected.mtu, client.mtu);
            selected.stream = client.stream;
            selected.datagrams = selected.datagrams and client.datagrams;
            if (selected.suite != client.suite or selected.fec_data != client.fec_data or selected.fec_parity != client.fec_parity) return error.InvalidParameters;
            const c = self.counts();
            if (self.occupied() >= self.options.max_connections or c.pending + self.pending.count() >= self.options.max_pending) {
                try reject(self, bytes, from);
                return;
            }
            const challenge = try server.challenge(bytes, from, @truncate(now / 5000), selected, self.options.psk);
            try self.send(from, &challenge);
        },
        .finish => {
            try server.validate(bytes, from, @truncate(now / 5000), self.options.psk);
            if (self.pending.contains(h.connection_id)) {
                try reject(self, bytes, from);
                return;
            }
            if (self.peers.get(h.connection_id)) |old| {
                if (old.local_source) |expected| {
                    const actual = self.operation_source orelse return error.InvalidHandshake;
                    if (!expected.eql(actual)) return error.InvalidHandshake;
                }
                if (!from.eql(&old.address) or !std.mem.eql(u8, bytes[4..92], old.hello[4..92])) return error.InvalidHandshake;
                if (self.operation_source) |source| old.local_source = source;
                try self.send(from, &old.accepted);
                return;
            }
            const c = self.counts();
            if (self.occupied() >= self.options.max_connections or c.pending + self.pending.count() >= self.options.max_pending or c.draining > self.options.max_draining) {
                try reject(self, bytes, from);
                return;
            }
            var private: [32]u8 = undefined;
            defer std.crypto.secureZero(u8, &private);
            var nonce: [32]u8 = undefined;
            try std.Io.randomSecure(self.io, &private);
            try std.Io.randomSecure(self.io, &nonce);
            var accepted = try server.accept(bytes, from, @truncate(now / 5000), private, nonce, self.options.psk);
            defer std.crypto.secureZero(u8, &accepted.master);
            const p = try self.create(h.connection_id, from, accepted.master, bytes[16..48].*, accepted.server_nonce, accepted.server_parameters, accepted.client_parameters, true);
            @memcpy(&p.hello, bytes[0..92]);
            p.accepted = accepted.packet;
            try self.send(from, &p.accepted);
        },
        else => return error.InvalidHandshake,
    }
}

/// Caller holds the state lock; every receive owner services all handshakes.
pub fn tick(self: *Impl, now: u64) !void {
    var it = self.pending.valueIterator();
    while (it.next()) |entry| {
        const p = entry.*;
        if (p.connected or p.failure != null) continue;
        if (types.nowNs(self.io) >= p.deadline.raw.nanoseconds) {
            p.failure = error.Timeout;
            self.changed();
            continue;
        }
        if (p.last_sent != 0 and now - p.last_sent < 100) continue;
        if (p.peer_instance) |instance| {
            const peer = self.peerInstance(p.id, instance) catch |err| {
                p.failure = err;
                self.changed();
                continue;
            };
            if (now - p.cookie_at >= 500) {
                // A restarted server no longer has the provisional keys. A
                // fresh cookie/acceptance can replace the unexposed peer while
                // an unchanged acceptance keeps its existing nonce counter.
                try self.send(p.address, &p.client.hello);
                p.cookie_at = now;
            } else try peer.send(.connect_ack, &capability.marker);
        } else {
            if (p.cookie_at > 0 and now - p.cookie_at >= 5000) {
                @memcpy(p.out[0..p.client.hello.len], &p.client.hello);
                p.out_len = p.client.hello.len;
                p.cookie_at = 0;
            }
            try self.send(p.address, p.out[0..p.out_len]);
        }
        p.last_sent = now;
    }
}

pub fn connect(self: *Impl, address: std.Io.net.IpAddress, deadline: std.Io.Clock.Timestamp) !Connection {
    try self.validateDeadline(deadline);
    const handshake_deadline: std.Io.Clock.Timestamp = .{
        .clock = .awake,
        .raw = .{ .nanoseconds = @min(deadline.raw.nanoseconds, @as(i96, types.nowNs(self.io)) + @as(i96, self.options.handshake_timeout_ms) * std.time.ns_per_ms) },
    };
    var private: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &private);
    var nonce: [32]u8 = undefined;
    var identifier: [6]u8 = undefined;
    try std.Io.randomSecure(self.io, &private);
    try std.Io.randomSecure(self.io, &nonce);
    try std.Io.randomSecure(self.io, &identifier);
    const id: u64 = std.mem.readInt(u48, &identifier, .little);
    var client = try hs.Client.init(private, nonce, id, self.options.key_id, self.options.parameters, self.options.psk);
    defer client.deinit();
    var pending: ClientState = .{ .address = address, .client = client, .id = id, .out = undefined, .out_len = client.hello.len, .deadline = handshake_deadline };
    @memcpy(pending.out[0..client.hello.len], &client.hello);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pending));
    {
        var guard = try self.lockBefore(deadline);
        defer guard.unlock();
        if (self.occupied() >= self.options.max_connections) return error.ConnectionLimit;
        if (self.pending.count() + self.counts().pending >= self.options.max_pending) return error.PendingLimit;
        if (self.peers.contains(id) or self.pending.contains(id)) return error.ConnectionIdCollision;
        try self.pending.put(id, &pending);
        self.changed();
    }
    defer {
        var guard = self.lock();
        defer guard.unlock();
        _ = self.pending.remove(id);
        if (!pending.connected) {
            if (pending.peer_instance) |instance| self.removeInstance(id, instance);
        }
        self.changed();
    }
    while (true) {
        var guard = try self.lockBefore(deadline);
        if (pending.failure) |err| {
            guard.unlock();
            return err;
        }
        if (pending.connected) {
            const instance = pending.peer_instance orelse {
                guard.unlock();
                return error.ConnectionClosed;
            };
            guard.unlock();
            return .{ .owner = self, .id = id, .instance = instance };
        }
        const generation = self.generation;
        guard.unlock();
        _ = try self.pollAfter(deadline, generation);
    }
}
