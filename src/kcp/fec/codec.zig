//! Systematic Vandermonde Reed-Solomon erasure coding compatible with kcp-go's
//! default github.com/klauspost/reedsolomon matrix over GF(256).
const std = @import("std");
const gf = @import("gf256.zig");
const matrix = @import("matrix.zig");
pub const Codec = struct {
    allocator: std.mem.Allocator,
    data_shards: usize,
    parity_shards: usize,
    generator: []u8,
    pub fn init(allocator: std.mem.Allocator, data: usize, parity: usize) !Codec {
        if (data == 0 or parity == 0 or data > 255 or parity > 255 or data + parity > 256) return error.InvalidShardCount;
        const generator = try allocator.alloc(u8, (data + parity) * data);
        errdefer allocator.free(generator);
        const top = try allocator.alloc(u8, data * data);
        defer allocator.free(top);
        const inverse = try allocator.alloc(u8, data * data);
        defer allocator.free(inverse);
        for (0..data) |r| for (0..data) |c| {
            top[r * data + c] = gf.pow(@intCast(r), c);
        };
        try matrix.invert(top, inverse, data);
        for (0..data + parity) |r| {
            for (0..data) |c| {
                var v: u8 = 0;
                for (0..data) |i| v ^= gf.mul(gf.pow(@intCast(r), i), inverse[i * data + c]);
                generator[r * data + c] = v;
            }
        }
        return .{ .allocator = allocator, .data_shards = data, .parity_shards = parity, .generator = generator };
    }
    pub fn deinit(self: *Codec) void {
        self.allocator.free(self.generator);
        self.* = undefined;
    }
    pub fn total(self: *const Codec) usize {
        return self.data_shards + self.parity_shards;
    }
    fn validate(self: *const Codec, shards: []const []u8) !void {
        if (shards.len != self.total()) return error.InvalidShardCount;
        if (shards[0].len == 0) return error.EmptyShard;
        for (shards) |s| if (s.len != shards[0].len) return error.ShardSizeMismatch;
    }
    /// Caller provides equally sized, distinct mutable buffers for all shards.
    /// Encoding performs no allocations and leaves data shards unchanged.
    pub fn encode(self: *const Codec, shards: []const []u8) !void {
        try self.validate(shards);
        for (self.data_shards..self.total()) |row| self.codeRow(shards, row);
    }
    fn codeRow(self: *const Codec, shards: []const []u8, row: usize) void {
        @memset(shards[row], 0);
        for (0..self.data_shards) |column| gf.addMul(self.generator[row * self.data_shards + column], shards[column], shards[row]);
    }
    /// Missing buffers are supplied by the caller. All fallible work completes
    /// before writing any recovered bytes, preserving buffers on allocation error.
    pub fn reconstruct(self: *const Codec, shards: []const []u8, present: []bool) !void {
        try self.validate(shards);
        if (present.len != self.total()) return error.InvalidShardCount;
        var selected: [256]usize = undefined;
        var count: usize = 0;
        for (present, 0..) |yes, i| {
            if (yes and count < self.data_shards) {
                selected[count] = i;
                count += 1;
            }
        }
        if (count < self.data_shards) return error.NotEnoughShards;
        var missing_data = false;
        for (present[0..self.data_shards]) |yes| if (!yes) {
            missing_data = true;
            break;
        };
        if (missing_data) {
            const input = try self.allocator.alloc(u8, self.data_shards * self.data_shards);
            defer self.allocator.free(input);
            const inverse = try self.allocator.alloc(u8, self.data_shards * self.data_shards);
            defer self.allocator.free(inverse);
            for (selected[0..count], 0..) |index, row| @memcpy(input[row * count ..][0..count], self.generator[index * count ..][0..count]);
            try matrix.invert(input, inverse, count);
            for (0..self.data_shards) |row| {
                if (present[row]) continue;
                @memset(shards[row], 0);
                for (selected[0..count], 0..) |index, column| gf.addMul(inverse[row * count + column], shards[index], shards[row]);
            }
        }
        for (self.data_shards..self.total()) |row| if (!present[row]) self.codeRow(shards, row);
        @memset(present, true);
    }
};
