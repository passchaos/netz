//! Portable dispatch for optional own-provider Linux UDP batches.
const std = @import("std");
const builtin = @import("builtin");
const Native = if (builtin.os.tag == .linux) @import("linux_batch.zig") else struct {};
pub fn receive(fd: std.Io.net.Socket.Handle, buffers: []const []u8, messages: []std.Io.net.IncomingMessage, controls: ?[][64]u8) !usize {
    if (comptime builtin.os.tag == .linux) return Native.receive(fd, buffers, messages, controls);
    return 0;
}
pub fn send(fd: std.Io.net.Socket.Handle, packets: []const @import("types.zig").Outgoing) !usize {
    if (comptime builtin.os.tag == .linux) return Native.send(fd, packets);
    return 0;
}
