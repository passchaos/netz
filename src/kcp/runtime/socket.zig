//! Native UDP I/O with cancellation-safe send deadlines.
const std = @import("std");
const builtin = @import("builtin");
const fast = @import("fast_socket.zig");
const source_info = @import("source_info.zig");
const source_socket = @import("source_socket.zig");
const binding = @import("../../internal/socket_binding.zig");
const batch = @import("udp/native.zig");
const udp = @import("udp/types.zig");
const Stage = @import("udp/receive.zig").Stage;
pub const Socket = struct {
    io: std.Io,
    raw: std.Io.net.Socket,
    fast_io: ?std.Io = null,
    fast_received: usize = 0,
    source_enabled: bool = false,
    control: source_info.Control = .{},
    pub fn bind(io: std.Io, address: std.Io.net.IpAddress, interface: ?binding.NetworkInterface) !Socket {
        const raw = try binding.bindDatagram(io, address, interface);
        errdefer raw.close(io);
        if (comptime builtin.os.tag == .linux or builtin.os.tag == .macos or builtin.os.tag == .freebsd) {
            const size: c_int = 4 * 1024 * 1024;
            std.posix.setsockopt(raw.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, std.mem.asBytes(&size)) catch {};
        }
        var socket: Socket = .{ .io = io, .raw = raw, .fast_io = if (builtin.os.tag == .linux and @import("zio").Runtime.fromIo(io) != null) io else null };
        if (socket.nativeIo() and source_info.unspecified(address)) {
            try source_info.enable(raw.handle, address);
            socket.source_enabled = true;
        }
        return socket;
    }
    pub fn nativeIo(self: *const Socket) bool {
        const native = self.fast_io orelse return false;
        return native.userdata == self.io.userdata and native.vtable == self.io.vtable;
    }
    pub fn deinit(self: *Socket) void {
        self.raw.close(self.io);
    }
    fn sendTask(self: *Socket, address: std.Io.net.IpAddress, bytes: []const u8, control: []const u8) !void {
        if (control.len == 0) return self.raw.send(self.io, &address, bytes);
        var message: std.Io.net.OutgoingMessage = .{ .address = &address, .data_ptr = bytes.ptr, .data_len = bytes.len, .control = control };
        const err, const n = self.io.vtable.netSend(self.io.userdata, self.raw.handle, (&message)[0..1], .{});
        if (n != 1) return err.?;
        if (message.data_len != bytes.len) return error.MessageOversize;
    }
    fn waitTask(io: std.Io, deadline: std.Io.Clock.Timestamp) !void {
        try deadline.wait(io);
    }
    pub fn send(self: *Socket, address: std.Io.net.IpAddress, bytes: []const u8, deadline: std.Io.Clock.Timestamp) !void {
        return self.sendFrom(address, bytes, null, deadline);
    }
    pub fn sendFrom(self: *Socket, address: std.Io.net.IpAddress, bytes: []const u8, source: ?source_info.Info, deadline: std.Io.Clock.Timestamp) !void {
        if (deadline.clock != .awake) return error.InvalidDeadline;
        if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(self.io).nanoseconds) return error.Timeout;
        try self.io.checkCancel();
        var storage: source_info.Control = .{};
        const control: []const u8 = if (source) |info| try storage.encode(info) else &.{};
        if (self.nativeIo()) {
            const sent = if (control.len > 0) try source_socket.send(self.raw.handle, address, bytes, control) else try fast.send(self.raw.handle, address, bytes);
            if (sent) return;
        }
        const Result = union(enum) { sent: anyerror!void, timeout: anyerror!void };
        var results: [2]Result = undefined;
        var select = std.Io.Select(Result).init(self.io, &results);
        defer select.cancelDiscard();
        try select.concurrent(.sent, sendTask, .{ self, address, bytes, control });
        try select.concurrent(.timeout, waitTask, .{ self.io, deadline });
        switch (try select.await()) {
            .sent => |result| try result,
            .timeout => |result| {
                try result;
                return error.Timeout;
            },
        }
    }
    /// Return an actual kernel-committed prefix. The caller owns every unsent
    /// packet until this method completes and retains the suffix on failure.
    pub fn sendMany(self: *Socket, packets: []const udp.Outgoing, deadline: std.Io.Clock.Timestamp) !usize {
        if (packets.len == 1) {
            const first = packets[0];
            try self.sendFrom(first.address, first.bytes, first.source, deadline);
            return 1;
        }
        if (deadline.clock != .awake) return error.InvalidDeadline;
        if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(self.io).nanoseconds) return error.Timeout;
        try self.io.checkCancel();
        if (self.nativeIo()) {
            const count = try batch.send(self.raw.handle, packets);
            if (count != 0) return count;
        }
        const first = packets[0];
        try self.sendFrom(first.address, first.bytes, first.source, deadline);
        return 1;
    }
    pub const Received = struct {
        packet: ?std.Io.net.IncomingMessage = null,
        failure: ?anyerror = null,
        should_yield: bool = false,
        local_source: ?source_info.Info = null,
    };
    const Wake = union(enum) {
        packet: anyerror!std.Io.net.IncomingMessage,
        activity: std.Io.Cancelable!void,
        timeout: anyerror!void,
    };
    fn receiveTask(self: *Socket, buffer: []u8) anyerror!std.Io.net.IncomingMessage {
        if (!self.source_enabled) return self.raw.receive(self.io, buffer);
        var message: std.Io.net.IncomingMessage = .init;
        message.control = &self.control.bytes;
        const err, const count = (try self.io.operate(.{ .net_receive = .{ .socket_handle = self.raw.handle, .message_buffer = (&message)[0..1], .data_buffer = buffer, .flags = .{} } })).net_receive;
        if (count != 1) return err.?;
        return message;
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
    fn annotate(self: *Socket, out: *Received) void {
        if (!self.source_enabled) return;
        const packet = out.packet orelse return;
        out.local_source = source_info.parse(packet.control, self.raw.address.getPort()) catch |err| {
            out.packet = null;
            if (out.failure == null) out.failure = err;
            return;
        };
        if (out.local_source == null) {
            out.packet = null;
            if (out.failure == null) out.failure = error.InvalidControl;
        }
    }
    pub fn receiveWake(self: *Socket, buffer: []u8, deadline: std.Io.Clock.Timestamp, event: *std.Io.Event) Received {
        if (deadline.clock != .awake) return .{ .failure = error.InvalidDeadline };
        if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(self.io).nanoseconds) return .{ .failure = error.Timeout };
        self.io.checkCancel() catch |err| return .{ .failure = err };
        if (self.nativeIo()) {
            const packet = (if (self.source_enabled) source_socket.receive(self.raw.handle, buffer, &self.control.bytes) else fast.receive(self.raw.handle, buffer)) catch |err| return .{ .failure = err };
            if (packet) |ready| {
                self.fast_received += 1;
                const should_yield = self.fast_received >= 64;
                if (should_yield) self.fast_received = 0;
                var out: Received = .{ .packet = ready, .should_yield = should_yield };
                self.annotate(&out);
                return out;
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
        self.annotate(&out);
        return out;
    }
    /// The receive mutex owns the stage through native read or joined fallback.
    /// Pending raw packets are never overwritten, including after cancellation.
    fn annotateMany(self: *Socket, stage: *Stage, start: usize, count: usize) void {
        for (stage.messages[start..][0..count], start..) |message, i| {
            stage.sources[i] = if (self.source_enabled)
                source_info.parse(message.control, self.raw.address.getPort()) catch null
            else
                null;
            if (self.source_enabled and stage.sources[i] == null) stage.messages[i].flags.trunc = true;
        }
    }
    pub fn receiveManyWake(self: *Socket, stage: *Stage, deadline: std.Io.Clock.Timestamp, event: *std.Io.Event) bool {
        return self.receiveManyWakeState(stage, deadline, event, null);
    }
    pub fn receiveManyWakeState(self: *Socket, stage: *Stage, deadline: std.Io.Clock.Timestamp, event: *std.Io.Event, wait_state: ?*@import("socket_wait.zig").WaitState) bool {
        if (stage.pool.enabled) return @import("udp/reader_socket.zig").receive(self, stage, deadline, event);
        if (deadline.clock != .awake) {
            stage.failure = error.InvalidDeadline;
            return false;
        }
        if (deadline.raw.nanoseconds <= std.Io.Clock.awake.now(self.io).nanoseconds) {
            stage.failure = error.Timeout;
            return false;
        }
        self.io.checkCancel() catch |err| {
            stage.failure = err;
            return false;
        };
        stage.failure = null;
        if (stage.pending()) return true;
        stage.clear();
        if (self.nativeIo()) {
            var count = batch.receive(self.raw.handle, stage.buffers[0..stage.capacity], &stage.messages, if (self.source_enabled) stage.controls[0..stage.capacity] else null) catch |err| {
                stage.failure = err;
                return false;
            };
            if (count > 0 and wait_state != null and !self.source_enabled) {
                count = wait_state.?.filterWake(stage.messages[0..count]);
                if (count == 0) return false;
            }
            if (count > 0) {
                stage.count = count;
                self.fast_received += count;
                stage.should_yield = self.fast_received >= 64;
                if (stage.should_yield) self.fast_received = 0;
                self.annotateMany(stage, 0, count);
                return true;
            }
        }
        if (self.nativeIo() and !self.source_enabled and wait_state != null) {
            if (wait_state.?.receive(deadline, event)) |outcome| {
                if (outcome.packet) |packet| {
                    const destination = stage.buffer(0);
                    const copied = @min(packet.data.len, destination.len);
                    @memcpy(destination[0..copied], packet.data[0..copied]);
                    var stored = packet;
                    stored.data = destination[0..copied];
                    stored.flags.trunc = stored.flags.trunc or copied < packet.data.len;
                    stored.control = &.{};
                    stage.save(0, stored, null);
                    stage.count = 1;
                    stage.cursor = 0;
                }
                if (outcome.failure) |err| stage.failure = err;
                if (stage.count == 0) return false;
                if (stage.failure == null and std.Io.Clock.awake.now(self.io).nanoseconds < deadline.raw.nanoseconds) {
                    var count = batch.receive(self.raw.handle, stage.buffers[1..stage.capacity], stage.messages[1..], null) catch |err| {
                        stage.failure = err;
                        return true;
                    };
                    count = wait_state.?.filterWake(stage.messages[1..][0..count]);
                    self.annotateMany(stage, 1, count);
                    stage.count += count;
                }
                self.fast_received += stage.count;
                stage.should_yield = self.fast_received >= 64;
                if (stage.should_yield) self.fast_received = 0;
                return true;
            }
        }
        const received = self.receiveWake(stage.buffers[0], deadline, event);
        if (received.packet) |packet| {
            stage.messages[0] = packet;
            stage.sources[0] = received.local_source;
            stage.count = 1;
            stage.should_yield = received.should_yield;
        }
        stage.failure = received.failure;
        if (received.packet != null and received.failure == null and self.nativeIo() and
            std.Io.Clock.awake.now(self.io).nanoseconds < deadline.raw.nanoseconds)
        {
            self.io.checkCancel() catch |err| {
                stage.failure = err;
                return true;
            };
            // A blocking wait returns one packet. Drain the available suffix
            // before dispatch, so one wake serves a full batch rather than
            // waking every connection once for that first packet alone.
            const count = batch.receive(self.raw.handle, stage.buffers[1..stage.capacity], stage.messages[1..], if (self.source_enabled) stage.controls[1..stage.capacity] else null) catch |err| {
                stage.failure = err;
                return true;
            };
            self.annotateMany(stage, 1, count);
            stage.count += count;
            if (self.fast_received == 0 and !received.should_yield) self.fast_received = 1;
            self.fast_received += count;
            stage.should_yield = received.should_yield or self.fast_received >= 64;
            if (self.fast_received >= 64) self.fast_received = 0;
        }
        return received.packet != null;
    }
};
