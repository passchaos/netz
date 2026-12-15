const std = @import("std");
const Codec = @import("codec.zig").Codec;

test "systematic parity matches standard Vandermonde fixture" {
    var codec = try Codec.init(std.testing.allocator, 2, 2);
    defer codec.deinit();
    var bytes = [_][4]u8{ .{ 0, 1, 2, 3 }, .{ 4, 5, 6, 7 }, @splat(0), @splat(0) };
    const shards = [_][]u8{ &bytes[0], &bytes[1], &bytes[2], &bytes[3] };
    try codec.encode(&shards);
    try std.testing.expectEqualSlices(u8, &.{ 8, 9, 10, 11 }, &bytes[2]);
    try std.testing.expectEqualSlices(u8, &.{ 12, 13, 14, 15 }, &bytes[3]);
}
test "recover every erasure pattern within parity capacity" {
    var codec = try Codec.init(std.testing.allocator, 3, 2);
    defer codec.deinit();
    var original: [5][31]u8 = undefined;
    for (original[0..3], 0..) |*shard, row| for (shard, 0..) |*byte, column| {
        byte.* = @truncate(row * 77 + column * 13);
    };
    const initial = [_][]u8{ &original[0], &original[1], &original[2], &original[3], &original[4] };
    try codec.encode(&initial);
    for (0..32) |mask| {
        if (@popCount(mask) > 2) continue;
        var bytes = original;
        var present: [5]bool = undefined;
        var shards: [5][]u8 = undefined;
        for (&bytes, &shards, &present, 0..) |*b, *s, *p, i| {
            s.* = b;
            p.* = mask & (@as(usize, 1) << @intCast(i)) == 0;
            if (!p.*) @memset(b, 0xaa);
        }
        try codec.reconstruct(&shards, &present);
        try std.testing.expectEqualDeep(original, bytes);
    }
}
test "insufficient shards and allocation failures preserve data" {
    const allocator = std.testing.allocator;
    var failing = std.testing.FailingAllocator.init(allocator, .{});
    var codec = try Codec.init(failing.allocator(), 2, 2);
    defer codec.deinit();
    var bytes = [_][4]u8{ .{ 0, 1, 2, 3 }, .{ 4, 5, 6, 7 }, @splat(0), @splat(0) };
    const shards = [_][]u8{ &bytes[0], &bytes[1], &bytes[2], &bytes[3] };
    try codec.encode(&shards);
    var present = [_]bool{ false, false, true, false };
    const original = bytes;
    try std.testing.expectError(error.NotEnoughShards, codec.reconstruct(&shards, &present));
    try std.testing.expectEqualDeep(original, bytes);
    present = .{ false, false, true, true };
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, codec.reconstruct(&shards, &present));
    try std.testing.expectEqualDeep(original, bytes);
}

const Golden = struct { data: usize, parity: usize, size: usize, shards: []const []const u8 };
test "matches pinned klauspost Reed-Solomon parity and recovery vectors" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice([]Golden, allocator, @embedFile("fixtures/reedsolomon.json"), .{});
    defer parsed.deinit();
    for (parsed.value) |case| {
        var codec = try Codec.init(allocator, case.data, case.parity);
        defer codec.deinit();
        const storage = try allocator.alloc(u8, codec.total() * case.size);
        defer allocator.free(storage);
        const shards = try allocator.alloc([]u8, codec.total());
        defer allocator.free(shards);
        const expected = try allocator.alloc(u8, case.size);
        defer allocator.free(expected);
        for (shards, 0..) |*shard, i| {
            shard.* = storage[i * case.size ..][0..case.size];
            for (shard.*, 0..) |*byte, j| byte.* = if (i < case.data) @truncate(i * 77 + j * 13) else 0;
        }
        try codec.encode(shards);
        for (shards, case.shards) |shard, hex| {
            _ = try std.fmt.hexToBytes(expected, hex);
            try std.testing.expectEqualSlices(u8, expected, shard);
        }
        var flags: [256]bool = @splat(true);
        for (0..case.parity) |i| {
            @memset(shards[i], 0xaa);
            flags[i] = false;
        }
        try codec.reconstruct(shards, flags[0..codec.total()]);
        for (shards, case.shards) |shard, hex| {
            _ = try std.fmt.hexToBytes(expected, hex);
            try std.testing.expectEqualSlices(u8, expected, shard);
        }
    }
}
fn allocationCase(allocator: std.mem.Allocator) !void {
    var codec = try Codec.init(allocator, 2, 2);
    defer codec.deinit();
    var bytes = [_][4]u8{ .{ 0, 1, 2, 3 }, .{ 4, 5, 6, 7 }, @splat(0), @splat(0) };
    const shards = [_][]u8{ &bytes[0], &bytes[1], &bytes[2], &bytes[3] };
    try codec.encode(&shards);
    const original = bytes;
    @memset(&bytes[0], 0xaa);
    @memset(&bytes[1], 0xaa);
    var present = [_]bool{ false, false, true, true };
    try codec.reconstruct(&shards, &present);
    try std.testing.expectEqualDeep(original, bytes);
}
test "all allocation failure points release codec and decode matrices" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationCase, .{});
}

test "invalid shard shapes leave buffers unchanged" {
    try std.testing.expectError(error.InvalidShardCount, Codec.init(std.testing.allocator, 0, 1));
    try std.testing.expectError(error.InvalidShardCount, Codec.init(std.testing.allocator, 255, 2));
    var codec = try Codec.init(std.testing.allocator, 2, 2);
    defer codec.deinit();
    var bytes: [4][4]u8 = @splat(@splat(0xaa));
    const original = bytes;
    var shards = [_][]u8{ &bytes[0], &bytes[1], &bytes[2], &bytes[3] };
    try std.testing.expectError(error.InvalidShardCount, codec.encode(shards[0..3]));
    shards[3] = bytes[3][0..3];
    var present: [4]bool = @splat(true);
    try std.testing.expectError(error.ShardSizeMismatch, codec.reconstruct(&shards, &present));
    try std.testing.expectEqualDeep(original, bytes);
}

test "one missing data shard recovers without allocating decode matrices" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var codec = try Codec.init(failing.allocator(), 3, 2);
    defer codec.deinit();
    var bytes: [5][33]u8 = undefined;
    for (&bytes, 0..) |*shard, i| for (shard, 0..) |*byte, j| {
        byte.* = @truncate(i * 77 + j * 13);
    };
    const shards = [_][]u8{ &bytes[0], &bytes[1], &bytes[2], &bytes[3], &bytes[4] };
    try codec.encode(&shards);
    const original = bytes;
    @memset(&bytes[1], 0xaa);
    var present = [_]bool{ true, false, true, true, true };
    failing.fail_index = failing.alloc_index;
    try codec.reconstruct(&shards, &present);
    try std.testing.expectEqualDeep(original, bytes);
    try std.testing.expectEqualDeep([_]bool{ true, true, true, true, true }, present);
}
