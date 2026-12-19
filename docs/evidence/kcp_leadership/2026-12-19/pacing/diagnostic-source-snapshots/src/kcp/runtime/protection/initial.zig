//! Own one plaintext packet buffer with immutable initial-policy tail storage.
const std = @import("std");
const Policy = @import("parameters.zig").Policy;
const Registry = @import("../waiters/registry.zig").Registry;
const storage = @import("../waiters/storage.zig");
fn extra(enabled: bool) usize {
    return if (enabled) @sizeOf(Policy) else 0;
}
/// The returned packet slice excludes policy bytes. Free it only with deinit.
pub fn init(allocator: std.mem.Allocator, capacity: usize, enabled: bool, policy: Policy) ![]u8 {
    const packet = (try allocator.alloc(u8, try std.math.add(usize, capacity, extra(enabled))))[0..capacity];
    if (enabled) std.mem.bytesAsValue(Policy, packet.ptr[capacity .. capacity + @sizeOf(Policy)]).* = policy;
    return packet;
}
pub fn deinit(allocator: std.mem.Allocator, packet: []u8, enabled: bool) void {
    allocator.free(packet.ptr[0 .. packet.len + extra(enabled)]);
}
pub fn activate(allocator: std.mem.Allocator, packet: []u8, enabled: bool, retained: usize) ![]u8 {
    const count = try std.math.ceilPowerOfTwo(usize, try std.math.mul(usize, @max(retained, 1), 2));
    const after = try std.math.add(usize, try storage.offset(Registry, packet.len, extra(enabled)), @sizeOf(Registry));
    const total = try std.math.add(usize, after, try std.math.mul(usize, count, @sizeOf(?*@import("../waiters/registry.zig").Node)));
    const bytes = try allocator.alignedAlloc(u8, .of(Registry), total);
    const result = bytes[0..packet.len];
    @memcpy(result, packet);
    if (enabled) std.mem.bytesAsValue(Policy, result.ptr[packet.len .. packet.len + @sizeOf(Policy)]).* = get(packet, true);
    const buckets: [*]?*@import("../waiters/registry.zig").Node = @ptrCast(@alignCast(bytes.ptr + after));
    registry(result, enabled).* = Registry.init(buckets[0..count]);
    return result;
}
pub fn deinitActive(allocator: std.mem.Allocator, packet: []u8, enabled: bool) void {
    const entries = registry(packet, enabled);
    const after = (storage.offset(Registry, packet.len, extra(enabled)) catch unreachable) + @sizeOf(Registry);
    const total = after + entries.buckets.len * @sizeOf(?*@import("../waiters/registry.zig").Node);
    const bytes: [*]align(@alignOf(Registry)) u8 = @alignCast(packet.ptr);
    allocator.free(bytes[0..total]);
}
pub inline fn registry(packet: []u8, enabled: bool) *Registry {
    return storage.tail(Registry, packet, extra(enabled));
}
/// Reads the owned tail, never packet bytes. Disabled endpoints have no policy.
pub fn get(packet: []const u8, enabled: bool) Policy {
    if (!enabled) return .{};
    return std.mem.bytesAsValue(Policy, packet.ptr[packet.len .. packet.len + @sizeOf(Policy)]).*;
}
