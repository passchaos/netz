//! Shared session facade keeps both implementations on the same UDP driver.
const std = @import("std");
const netz = @import("netz");
const Reference = @import("reference.zig").Reference;
pub const Engine = union(enum) {
    native: netz.kcp.Session,
    reference: Reference,
    pub fn init(self: *Engine, native: bool, allocator: std.mem.Allocator, threshold: u16, delay: u32, output: netz.kcp.Output) !void {
        if (native) self.* = .{ .native = try netz.kcp.Session.init(allocator, 0x4b435001, .{
            .mtu = 1280,
            .send_window = 256,
            .receive_window = 256,
            .stream = true,
            .interval_ms = 10,
            .nodelay = 1,
            .fast_resend = 2,
            .congestion_control = false,
            .max_send_segments = 512,
            .ack_flush_threshold = threshold,
            .ack_max_delay_ms = delay,
        }, output) } else {
            self.* = .{ .reference = undefined };
            try self.reference.init(0x4b435001, threshold, delay, output);
        }
    }
    pub fn deinit(self: *Engine) void {
        switch (self.*) {
            inline else => |*s| s.deinit(),
        }
    }
    pub fn inputAt(self: *Engine, packet: []const u8, now: u32) !void {
        switch (self.*) {
            inline else => |*s| try s.inputAt(packet, now),
        }
    }
    pub fn update(self: *Engine, now: u32) !void {
        switch (self.*) {
            inline else => |*s| try s.update(now),
        }
    }
    pub fn flush(self: *Engine) !void {
        switch (self.*) {
            inline else => |*s| try s.flush(),
        }
    }
    pub fn send(self: *Engine, bytes: []const u8) !void {
        switch (self.*) {
            inline else => |*s| try s.send(bytes),
        }
    }
    pub fn recv(self: *Engine, out: []u8) !usize {
        return switch (self.*) {
            inline else => |*s| try s.recv(out),
        };
    }
    pub fn check(self: *Engine, now: u32) u32 {
        return switch (self.*) {
            inline else => |*s| s.check(now),
        };
    }
    pub fn pendingSend(self: *Engine) usize {
        return switch (self.*) {
            inline else => |*s| s.pendingSend(),
        };
    }
    pub fn pendingAcks(self: *Engine) usize {
        return switch (self.*) {
            .native => |*s| s.acks.items.len,
            .reference => |*s| s.pendingAcks(),
        };
    }
    pub fn peekSize(self: *Engine) ?usize {
        return switch (self.*) {
            inline else => |*s| s.peekSize(),
        };
    }
    pub fn retransmissions(self: *Engine) u64 {
        return switch (self.*) {
            .native => |s| s.stats.timeout_retransmits,
            .reference => |*s| s.retransmissions(),
        };
    }
};
