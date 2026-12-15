//! Test-only official ikcp adapter; no reference implementation enters netz.
const std = @import("std");
const netz = @import("netz");
extern fn netz_kcp_ref_create(u32, u32, u32, *const fn (?*anyopaque, [*]const u8, usize) callconv(.c) c_int, ?*anyopaque) ?*anyopaque;
extern fn netz_kcp_ref_destroy(*anyopaque) void;
extern fn netz_kcp_ref_flush(*anyopaque) void;
extern fn netz_kcp_ref_input(*anyopaque, [*]const u8, c_long, u32) c_int;
extern fn netz_kcp_ref_update(*anyopaque, u32) void;
extern fn netz_kcp_ref_check(*anyopaque, u32) u32;
extern fn netz_kcp_ref_send(*anyopaque, [*]const u8, c_int) c_int;
extern fn netz_kcp_ref_recv(*anyopaque, [*]u8, c_int) c_int;
extern fn netz_kcp_ref_peek(*anyopaque) c_int;
extern fn netz_kcp_ref_pending(*anyopaque) u32;
extern fn netz_kcp_ref_acks(*anyopaque) u32;
extern fn netz_kcp_ref_timeouts(*anyopaque) u32;
pub const Reference = struct {
    handle: *anyopaque,
    output: netz.kcp.Output,
    output_error: ?anyerror = null,
    pub fn init(self: *Reference, conv: u32, threshold: u16, delay: u32, output: netz.kcp.Output) !void {
        self.* = .{ .handle = undefined, .output = output };
        self.handle = netz_kcp_ref_create(conv, threshold, delay, emit, self) orelse return error.OutOfMemory;
    }
    pub fn deinit(self: *Reference) void {
        netz_kcp_ref_destroy(self.handle);
    }
    fn emit(context: ?*anyopaque, data: [*]const u8, len: usize) callconv(.c) c_int {
        const self: *Reference = @ptrCast(@alignCast(context.?));
        self.output.send(self.output.context, data[0..len]) catch |err| {
            self.output_error = err;
            return -1;
        };
        return 0;
    }
    fn checkOutput(self: *Reference) !void {
        if (self.output_error) |err| {
            self.output_error = null;
            return err;
        }
    }
    pub fn inputAt(self: *Reference, packet: []const u8, now: u32) !void {
        if (netz_kcp_ref_input(self.handle, packet.ptr, @intCast(packet.len), now) != 0) return error.ReferenceInput;
        try self.checkOutput();
    }
    pub fn update(self: *Reference, now: u32) !void {
        netz_kcp_ref_update(self.handle, now);
        try self.checkOutput();
    }
    pub fn flush(self: *Reference) !void {
        netz_kcp_ref_flush(self.handle);
        try self.checkOutput();
    }
    pub fn send(self: *Reference, bytes: []const u8) !void {
        const sent = netz_kcp_ref_send(self.handle, bytes.ptr, @intCast(bytes.len));
        if (sent < 0 or @as(usize, @intCast(sent)) != bytes.len) return error.ReferenceSend;
    }
    pub fn recv(self: *Reference, out: []u8) !usize {
        const count = netz_kcp_ref_recv(self.handle, out.ptr, @intCast(out.len));
        if (count < 0) return error.ReferenceRecv;
        return @intCast(count);
    }
    pub fn check(self: *Reference, now: u32) u32 {
        return netz_kcp_ref_check(self.handle, now);
    }
    pub fn pendingSend(self: *Reference) usize {
        return netz_kcp_ref_pending(self.handle);
    }
    pub fn pendingAcks(self: *Reference) usize {
        return netz_kcp_ref_acks(self.handle);
    }
    pub fn peekSize(self: *Reference) ?usize {
        const n = netz_kcp_ref_peek(self.handle);
        return if (n >= 0) @intCast(n) else null;
    }
    pub fn retransmissions(self: *Reference) u64 {
        return netz_kcp_ref_timeouts(self.handle);
    }
};
