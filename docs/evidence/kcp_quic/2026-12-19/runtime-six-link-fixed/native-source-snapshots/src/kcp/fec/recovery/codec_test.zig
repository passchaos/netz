const std = @import("std");
const Codec = @import("../codec.zig").Codec;
const Golden = struct { data: usize, parity: usize, size: usize, shards: []const []const u8 };

test "data-only maximum erasures match every pinned Reed-Solomon reference profile" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice([]Golden, allocator, @embedFile("../fixtures/reedsolomon.json"), .{});
    defer parsed.deinit();
    for (parsed.value) |case| {
        var codec = try Codec.init(allocator, case.data, case.parity);
        defer codec.deinit();
        const storage = try allocator.alloc(u8, codec.total() * case.size);
        defer allocator.free(storage);
        const shards = try allocator.alloc([]u8, codec.total());
        defer allocator.free(shards);
        for (shards, case.shards, 0..) |*shard, hex, index| {
            shard.* = storage[index * case.size ..][0..case.size];
            _ = try std.fmt.hexToBytes(shard.*, hex);
        }
        var flags: [256]bool = @splat(true);
        const missing_data = @min(case.data, case.parity);
        for (0..missing_data) |index| {
            @memset(shards[index], 0xa5);
            flags[index] = false;
        }
        for (case.data..case.data + case.parity - missing_data) |index| {
            @memset(shards[index], 0xa5);
            flags[index] = false;
        }
        try codec.reconstructData(shards, flags[0..codec.total()]);
        const expected = try allocator.alloc(u8, case.size);
        defer allocator.free(expected);
        for (0..case.data) |index| {
            _ = try std.fmt.hexToBytes(expected, case.shards[index]);
            try std.testing.expectEqualSlices(u8, expected, shards[index]);
            try std.testing.expect(flags[index]);
        }
        for (case.data..case.data + case.parity - missing_data) |index| {
            try std.testing.expect(!flags[index]);
            for (shards[index]) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
        }
    }
}

test "data-only recovery preserves missing parity for every bounded erasure" {
    var codec = try Codec.init(std.testing.allocator, 4, 2);
    defer codec.deinit();
    var encoded: [6][64]u8 = undefined;
    for (encoded[0..4], 0..) |*shard, index| for (shard, 0..) |*byte, offset| {
        byte.* = @truncate(index * 73 + offset * 11);
    };
    var originals: [6][]u8 = undefined;
    for (&originals, 0..) |*shard, index| shard.* = &encoded[index];
    try codec.encode(&originals);
    for (0..64) |mask| {
        if (@popCount(mask) > 2) continue;
        var storage = encoded;
        var shards: [6][]u8 = undefined;
        var present: [6]bool = @splat(true);
        for (&shards, 0..) |*shard, index| {
            shard.* = &storage[index];
            if (mask & (@as(usize, 1) << @intCast(index)) != 0) {
                present[index] = false;
                @memset(shard.*, 0xa5);
            }
        }
        try codec.reconstructData(&shards, &present);
        for (0..4) |index| {
            try std.testing.expect(present[index]);
            try std.testing.expectEqualSlices(u8, &encoded[index], shards[index]);
        }
        for (4..6) |index| {
            if (mask & (@as(usize, 1) << @intCast(index)) == 0) continue;
            try std.testing.expect(!present[index]);
            for (shards[index]) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
        }
    }
}

test "data-only recovery needs no allocation when every data shard is present" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var codec = try Codec.init(failing.allocator(), 4, 2);
    defer codec.deinit();
    var storage: [6][65]u8 = @splat(@splat(0xa5));
    var shards: [6][]u8 = undefined;
    for (&shards, 0..) |*shard, index| shard.* = &storage[index];
    var present = [_]bool{ true, true, true, true, false, false };
    failing.fail_index = failing.alloc_index;
    try codec.reconstructData(&shards, &present);
    try std.testing.expectEqualDeep([_]bool{ true, true, true, true, false, false }, present);
    for (storage[4..6]) |parity| for (parity) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
}

test "decode allocation failures preserve both data buffers and missing flags" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var codec = try Codec.init(failing.allocator(), 4, 2);
    defer codec.deinit();
    var encoded: [6][65]u8 = undefined;
    var shards: [6][]u8 = undefined;
    for (&shards, 0..) |*shard, index| {
        shard.* = &encoded[index];
        for (shard.*, 0..) |*byte, offset| byte.* = @truncate(index * 73 + offset * 11);
    }
    try codec.encode(&shards);
    for (0..2) |index| {
        @memset(shards[0], 0xa5);
        @memset(shards[1], 0xa5);
        const before = encoded;
        var present = [_]bool{ false, false, true, true, true, true };
        const flags = present;
        failing.fail_index = failing.alloc_index + index;
        try std.testing.expectError(error.OutOfMemory, codec.reconstructData(&shards, &present));
        try std.testing.expectEqualDeep(before, encoded);
        try std.testing.expectEqualDeep(flags, present);
    }
}
