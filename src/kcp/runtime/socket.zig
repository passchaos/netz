//! Native UDP I/O with cancellation-safe send deadlines.
const std = @import("std");
const builtin = @import("builtin");
const fast = @import("fast_socket.zig");
const binding = @import("../../internal/socket_binding.zig");
pub const Socket = struct {
    io: std.Io,
    raw: std.Io.net.Socket,
    fast_io: ?std.Io = null,
    fast_received: usize = 0,
    pub fn bind(io: std.Io, address: std.Io.net.IpAddress, interface: ?binding.NetworkInterface) !Socket {
        const raw = try binding.bindDatagram(io, address, interface);
        errdefer raw.close(io);
        if (comptime builtin.os.tag == .linux or builtin.os.tag == .macos or builtin.os.tag == .freebsd) {
            const size: c_int = 4 * 1024 * 1024;
            std.posix.setsockopt(raw.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&size)) catch {};
        }
        return .{ .io = io, .raw = raw, .fast_io = if (builtin.os.tag == .linux and @import("zio").Runtime.fromIo(io) != null) io else null };
    }
    fn nativeIo(self: *const Socket) bool {
        const native = self.fast_io orelse return false;
        return native.userdata == self.io.userdata and native.vtable == self.io.vtable;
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
        try self.io.checkCancel();
        if (self.nativeIo()) {
            if (try fast.send(self.raw.handle, address, bytes)) return;
        }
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
        should_yield: bool = false,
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
        if (deadline.clock != .awake) return .{ .failure = error.InvalidDeadline };
        if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(self.io).nanoseconds) return .{ .failure = error.Timeout };
        self.io.checkCancel() catch |err| return .{ .failure = err };
        if (self.nativeIo()) {
            const packet = fast.receive(self.raw.handle, buffer) catch |err| return .{ .failure = err };
            if (packet) |ready| {
                self.fast_received += 1;
                const should_yield = self.fast_received >= 64;
                if (should_yield) self.fast_received = 0;
                return .{ .packet = ready, .should_yield = should_yield };
            }
        }
        self.fast_received = 0;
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
