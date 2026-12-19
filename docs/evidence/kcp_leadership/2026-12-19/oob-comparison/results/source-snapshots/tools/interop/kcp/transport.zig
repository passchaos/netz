//! Shared real UDP socket plumbing; all protocol work remains in netz.
const std = @import("std");
const netz = @import("netz");
pub const Protocol = enum { kcp, kcp_fast, kcp_turbo, quic };
pub const mtu = 1280;
pub const window = 256 * (mtu - 24);
pub const timeout_ms = 30000;
const client_cid = [_]u8{0x11} ** 8;
const server_cid = [_]u8{0x22} ** 8;
pub fn nowNs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}
pub const Transport = struct {
    endpoint: *netz.quic.runtime.Endpoint,
    peer: std.Io.net.IpAddress,
    native: ?netz.kcp.Session = null,
    quic: ?netz.quic.one_rtt.Connection = null,
    offset: u64 = 0,
    pending: [65507]u8 = undefined,
    pending_start: usize = 0,
    pending_end: usize = 0,
    pub fn init(self: *Transport, endpoint: *netz.quic.runtime.Endpoint, peer: std.Io.net.IpAddress, protocol: Protocol, server: bool) !void {
        self.* = .{ .endpoint = endpoint, .peer = peer };
        if (protocol == .quic) {
            // Distinct test-only directional keys; setup is excluded from timing.
            const client_keys = netz.quic.protection.deriveAes128Keys([_]u8{0x31} ** netz.quic.protection.secret_len);
            const server_keys = netz.quic.protection.deriveAes128Keys([_]u8{0x32} ** netz.quic.protection.secret_len);
            self.quic = try netz.quic.one_rtt.Connection.init(endpoint, .{
                .peer = peer,
                .send_keys = if (server) server_keys else client_keys,
                .receive_keys = if (server) client_keys else server_keys,
                .local_connection_id = if (server) &server_cid else &client_cid,
                .peer_connection_id = if (server) &client_cid else &server_cid,
                .local_endpoint = if (server) .server else .client,
                .initial_send_max_streams_bidi = 1,
                .initial_receive_max_streams_bidi = 1,
                .initial_send_max_data = window,
                .initial_receive_max_data = window,
                .receive_window = window,
                .initial_send_max_stream_data = window,
                .initial_receive_max_stream_data = window,
                .stream_receive_window = window,
                .max_datagram_size = mtu,
                .automatic_ecn_policy = .disabled,
            });
            if (!server) {
                if (try self.quic.?.openStream() != 0) return error.InvalidStream;
            }
        } else {
            self.native = try netz.kcp.Session.init(endpoint.allocator, 0x4b435001, .{
                .mtu = mtu,
                .send_window = 256,
                .receive_window = 256,
                .stream = true,
                .interval_ms = if (protocol == .kcp) 100 else 10,
                .nodelay = if (protocol == .kcp) 0 else 1,
                .fast_resend = if (protocol == .kcp) 0 else 2,
                .congestion_control = protocol != .kcp_turbo,
                .max_send_segments = 512,
            }, .{ .context = self, .send = emit });
        }
    }
    pub fn deinit(self: *Transport) void {
        if (self.native) |*s| s.deinit();
        if (self.quic) |*q| q.deinit();
    }
    fn emit(ctx: ?*anyopaque, packet: []const u8) !void {
        const self: *Transport = @ptrCast(@alignCast(ctx.?));
        try self.endpoint.sendBytes(self.peer, packet);
    }
    fn millis(self: *Transport) u32 {
        return @truncate(nowNs(self.endpoint.io) / std.time.ns_per_ms);
    }
    fn tick(self: *Transport) !void {
        if (self.native) |*s| try s.update(self.millis());
    }
    fn serviceKcp(self: *Transport, deadline: u64) !void {
        try self.tick();
        const now = nowNs(self.endpoint.io);
        if (now >= deadline) return error.Timeout;
        const s = &self.native.?;
        const now_ms = self.millis();
        const wait_ms: u32 = @intCast(@max(1, netz.kcp.wire.diff(s.check(now_ms), now_ms)));
        var buffer: [65507]u8 = undefined;
        const packet = self.endpoint.receiveBytesIntoWithTimeout(&buffer, .fromNanoseconds(@intCast(@min(deadline - now, @as(u64, wait_ms) * std.time.ns_per_ms)))) catch |err| switch (err) {
            error.Timeout => {
                try self.tick();
                return;
            },
            else => return err,
        };
        if (!packet.from.eql(&self.peer)) return error.InvalidPeer;
        try self.tick();
        try s.input(packet.bytes);
    }
    pub fn write(self: *Transport, bytes: []const u8) !void {
        if (self.quic) |*q| {
            var committed: usize = 0;
            try q.sendStreamWithTimeout(0, self.offset, bytes, false, &committed, .fromMilliseconds(timeout_ms));
            if (committed != bytes.len) return error.PartialWrite;
            self.offset += bytes.len;
        } else {
            const deadline = nowNs(self.endpoint.io) + timeout_ms * std.time.ns_per_ms;
            while (self.native.?.pendingSend() >= 256) try self.serviceKcp(deadline);
            try self.tick();
            try self.native.?.send(bytes);
            try self.native.?.flush();
        }
    }
    pub fn read(self: *Transport, out: []u8) !void {
        var used: usize = 0;
        const deadline = nowNs(self.endpoint.io) + timeout_ms * std.time.ns_per_ms;
        while (used < out.len) {
            if (self.quic) |*q| {
                const event = try q.receiveStreamIdWithDeadline(0, out[used..], .{ .clock = .awake, .raw = .{ .nanoseconds = deadline } });
                switch (event) {
                    .data => |data| {
                        if (data.bytes == 0 or data.fin) return error.UnexpectedEof;
                        used += data.bytes;
                    },
                    .reset => return error.StreamReset,
                }
            } else {
                if (self.pending_start < self.pending_end) {
                    const count = @min(out.len - used, self.pending_end - self.pending_start);
                    @memcpy(out[used..][0..count], self.pending[self.pending_start..][0..count]);
                    used += count;
                    self.pending_start += count;
                    continue;
                }
                if (self.native.?.peekSize() != null) {
                    self.pending_end = try self.native.?.recv(&self.pending);
                    self.pending_start = 0;
                    continue;
                }
                try self.serviceKcp(deadline);
            }
        }
    }
    pub fn retransmissions(self: *Transport) u64 {
        return if (self.native) |s| s.stats.timeout_retransmits + s.stats.fast_retransmits else 0;
    }
    pub fn writeReliable(self: *Transport, bytes: []const u8) !void {
        return self.write(bytes);
    }
    pub fn readReliable(self: *Transport, out: []u8) !void {
        return self.read(out);
    }
    pub fn sendOob(self: *Transport, bytes: []const u8) !void {
        _ = self;
        _ = bytes;
        return error.Unsupported;
    }
    pub fn readOobWithTimeout(self: *Transport, out: []u8, timeout: std.Io.Duration) !usize {
        _ = self;
        _ = out;
        _ = timeout;
        return error.Unsupported;
    }
    pub fn maxOobSize(self: *Transport) usize {
        _ = self;
        return 0;
    }
    pub fn drain(self: *Transport) !void {
        const deadline = nowNs(self.endpoint.io) + timeout_ms * std.time.ns_per_ms;
        if (self.native) |*s| {
            try s.flush();
            while (s.pendingSend() > 0) try self.serviceKcp(deadline);
            try s.flush();
        } else if (self.quic) |*q| {
            _ = try q.flushPendingAck();
        }
    }
};
