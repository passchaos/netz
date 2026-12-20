//! Both engines use identical sockets, framing, backpressure and timer driving.
const std = @import("std");
const netz = @import("netz");
const Engine = @import("engine.zig").Engine;
pub const Protocol = enum { netz_immediate, netz_batch, ikcp_immediate, ikcp_batch };
pub const mtu = 1280;
pub const timeout_ms = 30000;
pub fn nowNs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}
pub const Transport = struct {
    endpoint: *netz.quic.runtime.Endpoint,
    peer: std.Io.net.IpAddress,
    engine: Engine = undefined,
    pending: [65507]u8 = undefined,
    start: usize = 0,
    end: usize = 0,
    server: bool = false,
    pub fn init(self: *Transport, endpoint: *netz.quic.runtime.Endpoint, peer: std.Io.net.IpAddress, protocol: Protocol, server: bool) !void {
        self.* = .{ .endpoint = endpoint, .peer = peer, .server = server };
        const native = protocol == .netz_immediate or protocol == .netz_batch;
        const immediate = protocol == .netz_immediate or protocol == .ikcp_immediate;
        try self.engine.init(native, endpoint.allocator, if (immediate) 1 else 16, if (immediate) 0 else 1, .{ .context = self, .send = emit });
    }
    pub fn deinit(self: *Transport) void {
        self.engine.deinit();
    }
    fn emit(context: ?*anyopaque, packet: []const u8) !void {
        const self: *Transport = @ptrCast(@alignCast(context.?));
        try self.endpoint.sendBytes(self.peer, packet);
    }
    fn millis(self: *Transport) u32 {
        return @truncate(nowNs(self.endpoint.io) / std.time.ns_per_ms);
    }
    fn service(self: *Transport, deadline: u64) !void {
        try self.engine.update(self.millis());
        const now = nowNs(self.endpoint.io);
        if (now >= deadline) return error.Timeout;
        const now_ms = self.millis();
        const wait_ms: u32 = @intCast(@max(1, netz.kcp.wire.diff(self.engine.check(now_ms), now_ms)));
        var packet_storage: [65507]u8 = undefined;
        const packet = self.endpoint.receiveBytesIntoWithTimeout(&packet_storage, .fromNanoseconds(@intCast(@min(deadline - now, @as(u64, wait_ms) * std.time.ns_per_ms)))) catch |err| switch (err) {
            error.Timeout => {
                try self.engine.update(self.millis());
                return;
            },
            else => return err,
        };
        if (!packet.from.eql(&self.peer)) return error.InvalidPeer;
        try self.engine.inputAt(packet.bytes, self.millis());
        // Refill freed send credit on ACK arrival, without forcing an ACK batch
        // that still awaits its threshold/deadline on the receiving side.
        if (self.engine.pendingAcks() == 0 and self.engine.pendingSend() > 0) try self.engine.flush();
    }
    pub fn write(self: *Transport, bytes: []const u8) !void {
        const deadline = nowNs(self.endpoint.io) + timeout_ms * std.time.ns_per_ms;
        while (self.engine.pendingSend() >= 256) try self.service(deadline);
        try self.engine.update(self.millis());
        try self.engine.send(bytes);
        try self.engine.flush();
    }
    pub fn read(self: *Transport, out: []u8) !void {
        var used: usize = 0;
        const deadline = nowNs(self.endpoint.io) + timeout_ms * std.time.ns_per_ms;
        while (used < out.len) {
            if (self.start < self.end) {
                const count = @min(out.len - used, self.end - self.start);
                @memcpy(out[used..][0..count], self.pending[self.start..][0..count]);
                used += count;
                self.start += count;
                continue;
            }
            if (self.engine.peekSize() != null) {
                self.end = try self.engine.recv(&self.pending);
                self.start = 0;
                continue;
            }
            try self.service(deadline);
        }
    }
    pub fn writeReliable(self: *Transport, bytes: []const u8) !void {
        return self.write(bytes);
    }
    pub fn readReliable(self: *Transport, out: []u8) !void {
        return self.read(out);
    }
    pub fn sendOob(self: *Transport, bytes: []const u8) anyerror!void {
        _ = self;
        _ = bytes;
        return error.Unsupported;
    }
    pub fn readOobWithTimeout(self: *Transport, out: []u8, timeout: std.Io.Duration) anyerror!usize {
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
        const io = self.endpoint.io;
        const deadline = nowNs(io) + timeout_ms * std.time.ns_per_ms;
        try self.engine.flush();
        if (self.server) {
            while (self.engine.pendingSend() > 0) try self.service(deadline);
            try self.engine.flush();
            return;
        }
        // The final client teardown marker is outside the measured window.
        // Under seeded loss its ACK can be dropped after the server has read
        // it and exited; bound the wait so teardown cannot become a 30 s
        // timeout while still allowing retransmission and ACK progress.
        const grace = nowNs(io) + 250 * std.time.ns_per_ms;
        while (self.engine.pendingSend() > 0 and nowNs(io) < grace) {
            self.service(grace) catch |err| switch (err) {
                error.Timeout => break,
                else => return err,
            };
        }
        try self.engine.flush();
    }
    pub fn retransmissions(self: *Transport) u64 {
        return self.engine.retransmissions();
    }
};
