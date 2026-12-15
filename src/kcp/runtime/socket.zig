//! Native UDP I/O with cancellation-safe send deadlines.
const std = @import("std");
const builtin = @import("builtin");
const binding = @import("../../internal/socket_binding.zig");
pub const Socket = struct {
    io: std.Io,
    raw: std.Io.net.Socket,
    pub fn bind(io: std.Io, address: std.Io.net.IpAddress, interface: ?binding.NetworkInterface) !Socket {
        const raw = try binding.bindDatagram(io, address, interface);
        errdefer raw.close(io);
        if (comptime builtin.os.tag == .linux or builtin.os.tag == .macos or builtin.os.tag == .freebsd) {
            const size: c_int = 4 * 1024 * 1024;
            std.posix.setsockopt(raw.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&size)) catch {};
        }
        return .{ .io = io, .raw = raw };
    }
    pub fn deinit(self: *Socket) void {
        self.raw.close(self.io);
    }
    fn sendTask(self: *Socket, address: std.Io.net.IpAddress, bytes: []const u8) !void {
        try self.raw.send(self.io, &address, bytes);
    }
    fn waitTask(io: std.Io, deadline: std.Io.Clock.Timestamp) !void {
        try deadline.wait(io);
    }
    pub fn send(self: *Socket, address: std.Io.net.IpAddress, bytes: []const u8, deadline: std.Io.Clock.Timestamp) !void {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(self.io).nanoseconds) return error.Timeout;
        const Result = union(enum) { sent: anyerror!void, timeout: anyerror!void };
        var results: [2]Result = undefined;
        var select = std.Io.Select(Result).init(self.io, &results);
        defer select.cancelDiscard();
        try select.concurrent(.sent, sendTask, .{ self, address, bytes });
        try select.concurrent(.timeout, waitTask, .{ self.io, deadline });
        switch (try select.await()) {
            .sent => |result| try result,
            .timeout => |result| {
                try result;
                return error.Timeout;
            },
        }
    }
    pub const Received = struct {
        packet: ?std.Io.net.IncomingMessage = null,
        failure: ?anyerror = null,
    };
    const Wake = union(enum) {
        packet: anyerror!std.Io.net.IncomingMessage,
        activity: std.Io.Cancelable!void,
        timeout: anyerror!void,
    };
    fn receiveTask(self: *Socket, buffer: []u8) anyerror!std.Io.net.IncomingMessage {
        return self.raw.receive(self.io, buffer);
    }
    fn collect(out: *Received, wake: Wake) void {
        switch (wake) {
            .packet => |result| if (result) |packet| {
                out.packet = packet;
            } else |err| {
                if (err != error.Canceled) out.failure = err;
            },
            .timeout => |result| if (result) |_| {
                if (out.failure == null) out.failure = error.Timeout;
            } else |err| {
                if (err != error.Canceled) out.failure = err;
            },
            .activity => |result| result catch |err| {
                if (err != error.Canceled) out.failure = err;
            },
        }
    }
    /// Join every arm before releasing buffer ownership. If cancellation or a
    /// wake races a completed receive, return both the packet and caller error.
    pub fn receiveWake(self: *Socket, buffer: []u8, deadline: std.Io.Clock.Timestamp, event: *std.Io.Event) Received {
        var storage: [3]Wake = undefined;
        var select = std.Io.Select(Wake).init(self.io, &storage);
        var out: Received = .{};
        var caller_error: ?anyerror = null;
        setup: {
            select.concurrent(.timeout, waitTask, .{ self.io, deadline }) catch |err| {
                caller_error = err;
                break :setup;
            };
            select.concurrent(.activity, std.Io.Event.wait, .{ event, self.io }) catch |err| {
                caller_error = err;
                break :setup;
            };
            select.concurrent(.packet, receiveTask, .{ self, buffer }) catch |err| {
                caller_error = err;
                break :setup;
            };
            const result = select.await() catch |err| {
                caller_error = err;
                break :setup;
            };
            collect(&out, result);
        }
        while (select.cancel()) |late| collect(&out, late);
        if (out.packet != null) {
            if (out.failure) |err| if (err == error.Timeout) {
                out.failure = null;
            };
        }
        if (caller_error) |err| out.failure = err;
        return out;
    }
};
