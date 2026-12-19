//! Typed mutable metadata behind a bounded packet slice, with exact aligned frees.
const std = @import("std");
pub fn offset(comptime T: type, capacity: usize, prefix: usize) !usize {
    const end = try std.math.add(usize, capacity, prefix);
    const rounded = try std.math.add(usize, end, @alignOf(T) - 1);
    return rounded & ~@as(usize, @alignOf(T) - 1);
}
fn size(comptime T: type, capacity: usize, prefix: usize) !usize {
    return std.math.add(usize, try offset(T, capacity, prefix), @sizeOf(T));
}
pub fn init(comptime T: type, allocator: std.mem.Allocator, capacity: usize, prefix: usize) ![]u8 {
    const bytes = try allocator.alignedAlloc(u8, .of(T), try size(T, capacity, prefix));
    const packet = bytes[0..capacity];
    tail(T, packet, prefix).* = .{};
    return packet;
}
pub inline fn tail(comptime T: type, packet: []u8, prefix: usize) *T {
    const at = offset(T, packet.len, prefix) catch unreachable;
    return @ptrCast(@alignCast(packet.ptr + at));
}
pub fn deinit(comptime T: type, allocator: std.mem.Allocator, packet: []u8, prefix: usize) void {
    const total = size(T, packet.len, prefix) catch unreachable;
    const bytes: [*]align(@alignOf(T)) u8 = @alignCast(packet.ptr);
    allocator.free(bytes[0..total]);
}

test "unaligned packet lengths cannot overwrite aligned registry metadata or prefix" {
    const Registry = @import("registry.zig").Registry;
    for ([_]usize{ 1, 7, 8, 9, 511, 512, 513, 1280, 1281 }) |capacity| {
        for ([_]usize{ 0, 16 }) |prefix| {
            const packet = try init(Registry, std.testing.allocator, capacity, prefix);
            defer deinit(Registry, std.testing.allocator, packet, prefix);
            const registry = tail(Registry, packet, prefix);
            var buckets: [8]?*@import("registry.zig").Node = undefined;
            registry.* = Registry.init(&buckets);
            var node: @import("registry.zig").Node = .{};
            registry.insert(.{ .id = 42, .instance = 1 }, &node);
            @memset(packet.ptr[capacity .. capacity + prefix], 0x5a);
            @memset(packet, 0xa5);
            try std.testing.expect(registry.first == &node and registry.last == &node);
            for (packet.ptr[capacity .. capacity + prefix]) |byte| try std.testing.expectEqual(@as(u8, 0x5a), byte);
            registry.remove(&node);
        }
    }
}
test "tail allocation rejects length overflow and releases every aligned allocation" {
    const Registry = @import("registry.zig").Registry;
    try std.testing.expectError(error.Overflow, init(Registry, std.testing.allocator, std.math.maxInt(usize), 0));
    try std.testing.expectError(error.Overflow, init(Registry, std.testing.allocator, std.math.maxInt(usize) - 8, 16));
    const Exercise = struct {
        fn run(allocator: std.mem.Allocator) !void {
            const packet = try init(Registry, allocator, 513, 16);
            defer deinit(Registry, allocator, packet, 16);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, Exercise.run, .{});
}
