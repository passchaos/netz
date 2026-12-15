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
    pub fn receive(self: *Socket, buffer: []u8, deadline: std.Io.Clock.Timestamp) !std.Io.net.IncomingMessage {
        return self.raw.receiveTimeout(self.io, buffer, .{ .deadline = deadline });
    }
};
