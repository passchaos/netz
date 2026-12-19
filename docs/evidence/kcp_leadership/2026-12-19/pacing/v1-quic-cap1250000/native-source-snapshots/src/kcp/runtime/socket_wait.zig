//! Native single-task receive wait: one timed UDP receive races an endpoint
//! activity wake on the same task, without spawning wait tasks per call.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const linux = std.os.linux;
const address = @import("linux_address.zig");

pub const WaitState = struct {
    io: Io,
    allocator: std.mem.Allocator,
    handle: Io.net.Socket.Handle,
    local: Io.net.IpAddress,
    data: []u8,
    message: Io.net.IncomingMessage = .init,
    waiting: std.atomic.Value(bool) = .init(false),
    wake_byte: u8 = 0,
    disabled: bool = false,

    /// Optional optimization; returns null when unavailable so callers keep
    /// the ordinary polling path. Allocation failures propagate to the
    /// endpoint's existing failure contract.
    pub fn init(allocator: std.mem.Allocator, io: Io, handle: Io.net.Socket.Handle, local: Io.net.IpAddress, capacity: usize) !?*WaitState {
        if (comptime builtin.os.tag != .linux) return null;
        if (capacity == 0) return null;
        const self = try allocator.create(WaitState);
        errdefer allocator.destroy(self);
        const data = try allocator.alloc(u8, capacity);
        errdefer allocator.free(data);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .handle = handle,
            .local = local,
            .data = data,
        };
        return self;
    }

    pub fn deinit(self: *WaitState) void {
        self.allocator.free(self.data);
        self.allocator.destroy(self);
    }

    /// Called under endpoint state before the receiver unlocks and waits.
    pub fn beginWait(self: *WaitState) void {
        self.waiting.store(true, .monotonic);
    }

    pub fn endWait(self: *WaitState) void {
        self.waiting.store(false, .monotonic);
    }

    /// Wake a blocked receive by queuing an empty local datagram. Called
    /// under endpoint state; a full receive buffer already holds data.
    pub fn wake(self: *WaitState) void {
        if (comptime builtin.os.tag != .linux) return;
        if (!self.waiting.load(.monotonic)) return;
        const target = address.pack(self.local);
        _ = linux.sendto(self.handle, @ptrCast(&self.wake_byte), 0, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, @ptrCast(&target), address.length(self.local));
    }

    fn isWake(self: *const WaitState, message: std.Io.net.IncomingMessage) bool {
        return message.data.len == 0 and message.from.eql(&self.local);
    }

    /// Remove local empty wake datagrams in place and return the kept count.
    pub fn filterWake(self: *const WaitState, messages: []std.Io.net.IncomingMessage) usize {
        var kept: usize = 0;
        for (messages) |message| {
            if (self.isWake(message)) continue;
            messages[kept] = message;
            kept += 1;
        }
        return kept;
    }

    pub const Outcome = struct {
        packet: ?std.Io.net.IncomingMessage = null,
        failure: ?anyerror = null,
    };

    /// Returns null to request the ordinary fallback path. Otherwise the
    /// outcome's packet borrows `self.data` until the next receive call.
    pub fn receive(self: *WaitState, deadline: Io.Clock.Timestamp, event: *Io.Event) ?Outcome {
        if (self.disabled) return null;
        if (event.isSet()) return .{};
        self.message = .init;
        const result = self.io.operateTimeout(.{ .net_receive = .{
            .socket_handle = self.handle,
            .message_buffer = (&self.message)[0..1],
            .data_buffer = self.data,
            .flags = .{},
        } }, .{ .deadline = deadline }) catch |err| switch (err) {
            error.Timeout => return .{ .failure = error.Timeout },
            error.Canceled => return .{ .failure = error.Canceled },
            error.ConcurrencyUnavailable => {
                self.disabled = true;
                return null;
            },
        };
        const err, const count = result.net_receive;
        if (err) |e| return .{ .failure = e };
        if (count != 1) return .{ .failure = error.Unexpected };
        const message = self.message;
        if (self.isWake(message)) return .{};
        if (self.io.checkCancel()) |_| {} else |cancel_err| return .{ .packet = message, .failure = cancel_err };
        return .{ .packet = message };
    }
};
