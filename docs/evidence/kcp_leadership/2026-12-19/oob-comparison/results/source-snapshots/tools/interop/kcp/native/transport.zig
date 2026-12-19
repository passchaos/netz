//! Native authenticated UDP fixture using the same verified application workload.
const std = @import("std");
const netz = @import("netz");
pub const Protocol = enum { native, native_fec, native_immediate, native_fec_immediate, native_cc, native_fec_cc };
pub const mtu = 1280;
pub var write_rate: netz.kcp.runtime.WriteRateLimit = .{};
pub var fec_policy: ?netz.kcp.runtime.FecPolicy = null;
pub var datagram_capability: bool = false;
pub var congestion_startup: netz.kcp.runtime.CongestionStartup = .{};
pub var pacing: netz.kcp.runtime.Pacing = .{};
pub var datagram_queue: ?usize = null;
pub var datagram_queue_bytes: ?usize = null;
const per_connection = @import("kcp_notification_options").per_connection;
const datagrams = @import("kcp_notification_options").datagrams;
pub fn nowNs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}
pub fn bindEndpoint(allocator: std.mem.Allocator, io: std.Io, port: u16, protocol: Protocol) !netz.kcp.runtime.Endpoint {
    const fec = protocol == .native_fec or protocol == .native_fec_immediate or protocol == .native_fec_cc;
    const immediate = protocol != .native and protocol != .native_fec;
    var options: netz.kcp.runtime.Options = .{ .psk = [_]u8{0x42} ** 32, .parameters = .{ .datagrams = datagrams or datagram_capability, .fec_data = if (fec) 10 else 0, .fec_parity = if (fec) 3 else 0, .ack_threshold = if (immediate) 1 else 16, .ack_delay_ms = if (immediate) 0 else 1 }, .fec_policy = if (fec) fec_policy orelse .{} else .{}, .congestion_control = protocol == .native_cc or protocol == .native_fec_cc };
    options.congestion_startup = congestion_startup;
    options.pacing = pacing;
    if (datagram_queue) |count| options.max_queued_datagrams = count;
    if (datagram_queue_bytes) |bytes| options.max_queued_datagram_bytes = bytes;
    if (comptime @hasField(netz.kcp.runtime.Options, "notification_policy")) options.notification_policy = if (per_connection) .per_connection else .broadcast else if (per_connection) return error.UnsupportedNotificationPolicy;
    var endpoint = try netz.kcp.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(port) }, options);
    errdefer endpoint.deinit();
    if (comptime @hasField(netz.kcp.runtime.Options, "notification_policy")) {
        if ((endpoint.impl.options.notification_policy == .per_connection) != per_connection) return error.NotificationPolicyMismatch;
    }
    std.debug.print("{{\"notification_policy\":\"{s}\"}}\n", .{if (per_connection) "per_connection" else "broadcast"});
    std.debug.print("{{\"datagram_workload\":{s}}}\n", .{if (datagrams) "true" else "false"});
    if (options.parameters.datagrams) {
        std.debug.print("{{\"datagram_queue\":{{\"datagrams\":{d},\"bytes\":{d}}}}}\n", .{ options.max_queued_datagrams, options.max_queued_datagram_bytes });
    }
    return endpoint;
}
pub fn traffic(endpoint: *netz.kcp.runtime.Endpoint) netz.kcp.runtime.Stats {
    return endpoint.stats();
}
pub const Transport = struct {
    endpoint: *netz.kcp.runtime.Endpoint,
    connection: netz.kcp.runtime.Connection,
    server: bool,
    pub fn init(self: *Transport, endpoint: *netz.kcp.runtime.Endpoint, peer: std.Io.net.IpAddress, protocol: Protocol, server: bool) !void {
        _ = protocol;
        self.* = .{ .endpoint = endpoint, .connection = if (server) try endpoint.acceptWithTimeout(.fromSeconds(30)) else try endpoint.connectWithTimeout(peer, .fromSeconds(30)), .server = server };
        try @import("kcp_startup_policy").verify(&self.connection, congestion_startup);
        @import("kcp_startup_policy").report(congestion_startup, 1);
        try @import("kcp_pacing_policy").verify(&self.connection, pacing);
        @import("kcp_pacing_policy").report(pacing, 1);
        const actual_datagrams = self.connection.maxDatagramSize() > 0;
        if (actual_datagrams != (datagrams or datagram_capability)) return error.DatagramCapabilityMismatch;
        std.debug.print("{{\"datagram_capability\":{s}}}\n", .{if (actual_datagrams) "true" else "false"});
        const protected = endpoint.impl.options.parameters.fec_data > 0;
        try @import("kcp_fec_policy").verify(&self.connection, protected, fec_policy orelse .{});
        @import("kcp_fec_policy").report(fec_policy orelse .{}, protected, 1);
        if (write_rate.bytes_per_second > 0) {
            try self.connection.setWriteRateLimit(write_rate);
            const effective = try self.connection.writeRateLimit();
            std.debug.print("{{\"write_rate\":{{\"bytes_per_second\":{d},\"burst_bytes\":{d},\"policy\":\"before_arq\"}}}}\n", .{ effective.bytes_per_second, effective.burst_bytes });
        }
    }
    pub fn deinit(self: *Transport) void {
        self.connection.abort();
    }
    pub fn writeReliable(self: *Transport, bytes: []const u8) !void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            const n = self.connection.sendWithTimeout(bytes[offset..], .fromSeconds(30)) catch |err| {
                @import("kcp_pacing_policy").failure(&self.connection, "write", err);
                return err;
            };
            if (n == 0) return error.NoProgress;
            offset += n;
        }
    }
    pub fn readReliable(self: *Transport, out: []u8) !void {
        var offset: usize = 0;
        while (offset < out.len) {
            const n = self.connection.readWithTimeout(out[offset..], .fromSeconds(30)) catch |err| {
                @import("kcp_pacing_policy").failure(&self.connection, "read", err);
                return err;
            };
            if (n == 0) return error.EarlyEof;
            offset += n;
        }
    }
    pub fn write(self: *Transport, bytes: []const u8) !void {
        if (datagrams) return self.connection.sendDatagramWithTimeout(bytes, .fromSeconds(30));
        return self.writeReliable(bytes);
    }
    pub fn read(self: *Transport, out: []u8) !void {
        if (datagrams) {
            const count = try self.connection.readDatagramWithTimeout(out, .fromSeconds(30));
            if (count != out.len) return error.DatagramLengthMismatch;
            return;
        }
        return self.readReliable(out);
    }
    pub fn sendOob(self: *Transport, bytes: []const u8) !void {
        return self.connection.sendDatagramWithTimeout(bytes, .fromSeconds(30));
    }
    pub fn readOobWithTimeout(self: *Transport, out: []u8, timeout: std.Io.Duration) !usize {
        return self.connection.readDatagramWithTimeout(out, timeout);
    }
    pub fn maxOobSize(self: *Transport) usize {
        return self.connection.maxDatagramSize();
    }
    pub fn drain(self: *Transport) !void {
        self.connection.closeWithTimeout(.fromSeconds(30)) catch |err| {
            @import("kcp_pacing_policy").failure(&self.connection, "close", err);
            return err;
        };
        {
            const until = std.Io.Clock.Timestamp.fromNow(self.endpoint.impl.io, .{ .clock = .awake, .raw = .fromMilliseconds(500) });
            while (true) {
                _ = self.endpoint.poll(until) catch |err| switch (err) {
                    error.Timeout => break,
                    else => return err,
                };
            }
        }
    }
    /// Periodic workloads keep their owned protocol timers running between
    /// measured round trips; the interval itself is outside response latency.
    pub fn idle(self: *Transport, duration: std.Io.Duration) !void {
        const io = self.endpoint.impl.io;
        const until = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = duration });
        while (true) _ = self.endpoint.poll(until) catch |err| switch (err) {
            error.Timeout => break,
            else => return err,
        };
    }
    pub fn retransmissions(self: *Transport) u64 {
        const p = self.endpoint.impl.peers.get(self.connection.id) orelse return 0;
        return p.session.stats.timeout_retransmits + p.session.stats.fast_retransmits;
    }
};
