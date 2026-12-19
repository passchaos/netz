//! AArch64 nibble-table GF(256) multiply/XOR, with a portable scalar fallback.
const std = @import("std");
const builtin = @import("builtin");
const gf = @import("gf256.zig");
const Vector = @Vector(16, u8);
const products = blk: {
    @setEvalBranchQuota(500000);
    var out: [256][2][16]u8 = undefined;
    for (0..256) |coefficient| for (0..16) |nibble| {
        out[coefficient][0][nibble] = gf.mul(@intCast(coefficient), @intCast(nibble));
        out[coefficient][1][nibble] = gf.mul(@intCast(coefficient), @intCast(nibble << 4));
    };
    break :blk out;
};
fn lookup(table: Vector, indexes: Vector) Vector {
    return asm ("tbl %[out].16b, {%[table].16b}, %[indexes].16b"
        : [out] "=w" (-> Vector),
        : [table] "w" (table),
          [indexes] "w" (indexes),
    );
}
pub fn setMul(coefficient: u8, input: []const u8, output: []u8) void {
    std.debug.assert(input.len == output.len);
    if (coefficient == 0) {
        @memset(output, 0);
        return;
    }
    if (coefficient == 1) {
        @memcpy(output, input);
        return;
    }
    var offset: usize = 0;
    if (comptime builtin.cpu.arch == .aarch64) {
        const low: Vector = @bitCast(products[coefficient][0]);
        const high: Vector = @bitCast(products[coefficient][1]);
        while (offset + 16 <= input.len) : (offset += 16) {
            const source: Vector = @bitCast(input[offset..][0..16].*);
            const indexes: Vector = source & @as(Vector, @splat(15));
            const upper: Vector = source >> @as(@Vector(16, u3), @splat(4));
            const encoded: [16]u8 = @bitCast(lookup(low, indexes) ^ lookup(high, upper));
            @memcpy(output[offset..][0..16], &encoded);
        }
    }
    for (input[offset..], output[offset..]) |byte, *target| target.* = gf.mul(coefficient, byte);
}
pub fn addMul(coefficient: u8, input: []const u8, output: []u8) void {
    std.debug.assert(input.len == output.len);
    if (coefficient == 0) return;
    var offset: usize = 0;
    if (comptime builtin.cpu.arch == .aarch64) {
        const low: Vector = @bitCast(products[coefficient][0]);
        const high: Vector = @bitCast(products[coefficient][1]);
        while (offset + 16 <= input.len) : (offset += 16) {
            const source: Vector = @bitCast(input[offset..][0..16].*);
            const target: Vector = @bitCast(output[offset..][0..16].*);
            const indexes: Vector = source & @as(Vector, @splat(15));
            const upper: Vector = source >> @as(@Vector(16, u3), @splat(4));
            const encoded: [16]u8 = @bitCast(target ^ lookup(low, indexes) ^ lookup(high, upper));
            @memcpy(output[offset..][0..16], &encoded);
        }
    }
    for (input[offset..], output[offset..]) |byte, *target| target.* ^= gf.mul(coefficient, byte);
}
fn polynomial(a: u8, b: u8) u8 {
    var left: u16 = a;
    var right = b;
    var result: u16 = 0;
    for (0..8) |_| {
        if (right & 1 != 0) result ^= left;
        right >>= 1;
        left <<= 1;
        if (left & 256 != 0) left ^= 0x11d;
    }
    return @intCast(result);
}
test "all coefficients tails and unaligned vectors match polynomial multiplication" {
    var input: [259]u8 = undefined;
    var output: [260]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @truncate(index * 17 + 3);
    for (0..256) |value| {
        const coefficient: u8 = @intCast(value);
        for ([_]usize{ 0, 1, 7, 15, 16, 17, 31, 32, 255, 256 }) |len| {
            @memset(&output, 0xa5);
            addMul(coefficient, input[1..][0..len], output[2..][0..len]);
            for (0..len) |index| try std.testing.expectEqual(@as(u8, 0xa5) ^ polynomial(coefficient, input[1 + index]), output[2 + index]);
            for (output[0..2]) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
            for (output[2 + len ..]) |byte| try std.testing.expectEqual(@as(u8, 0xa5), byte);
        }
    }
}
test "exact in place multiply XOR preserves source within each vector" {
    for (0..256) |value| {
        var bytes: [257]u8 = undefined;
        for (&bytes, 0..) |*byte, index| byte.* = @truncate(index);
        addMul(@intCast(value), bytes[1..], bytes[1..]);
        for (bytes[1..], 1..) |byte, index| try std.testing.expectEqual(@as(u8, @truncate(index)) ^ polynomial(@intCast(value), @truncate(index)), byte);
    }
}
