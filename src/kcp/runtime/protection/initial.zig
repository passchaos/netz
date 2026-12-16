//! Own one plaintext packet buffer with immutable initial-policy tail storage.
const std = @import("std");
const Policy = @import("parameters.zig").Policy;
fn extra(enabled: bool) usize {
    return if (enabled) @sizeOf(Policy) else 0;
}
/// The returned packet slice excludes policy bytes. Free it only with deinit.
pub fn init(allocator: std.mem.Allocator, capacity: usize, enabled: bool, policy: Policy) ![]u8 {
    const storage = try allocator.alloc(u8, try std.math.add(usize, capacity, extra(enabled)));
    if (enabled) std.mem.bytesAsValue(Policy, storage[capacity..]).* = policy;
    return storage[0..capacity];
}
pub fn deinit(allocator: std.mem.Allocator, packet: []u8, enabled: bool) void {
    allocator.free(packet.ptr[0 .. packet.len + extra(enabled)]);
}
/// Reads the owned tail, never packet bytes. Disabled endpoints have no tail.
pub fn get(packet: []const u8, enabled: bool) Policy {
    if (!enabled) return .{};
    return std.mem.bytesAsValue(Policy, packet.ptr[packet.len .. packet.len + @sizeOf(Policy)]).*;
}
