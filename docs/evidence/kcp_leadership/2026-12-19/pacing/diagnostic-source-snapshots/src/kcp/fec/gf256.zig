//! GF(2^8) with the standard Reed-Solomon primitive polynomial x^8+x^4+x^3+x^2+1.
const tables = blk: {
    @setEvalBranchQuota(5000);
    var exp: [512]u8 = @splat(0);
    var log: [256]u8 = @splat(0);
    var value: u16 = 1;
    for (0..255) |i| {
        exp[i] = @intCast(value);
        log[value] = @intCast(i);
        value <<= 1;
        if (value & 256 != 0) value ^= 0x11d;
    }
    for (255..512) |i| exp[i] = exp[i - 255];
    break :blk .{ .exp = exp, .log = log };
};
pub fn mul(a: u8, b: u8) u8 {
    if (a == 0 or b == 0) return 0;
    return tables.exp[@as(usize, tables.log[a]) + tables.log[b]];
}
pub fn inverse(a: u8) u8 {
    return tables.exp[255 - @as(usize, tables.log[a])];
}
pub fn pow(a: u8, n: usize) u8 {
    if (n == 0) return 1;
    if (a == 0) return 0;
    return tables.exp[(@as(usize, tables.log[a]) * n) % 255];
}
pub fn setMul(coefficient: u8, input: []const u8, output: []u8) void {
    if (coefficient == 0) {
        @memset(output, 0);
        return;
    }
    if (coefficient == 1) {
        @memcpy(output, input);
        return;
    }
    if (comptime @import("builtin").cpu.arch == .aarch64) {
        @import("vector.zig").setMul(coefficient, input, output);
        return;
    }
    for (input, output) |a, *b| b.* = mul(coefficient, a);
}
pub fn addMul(coefficient: u8, input: []const u8, output: []u8) void {
    if (coefficient == 0) return;
    if (coefficient == 1) {
        for (input, output) |a, *b| b.* ^= a;
        return;
    }
    if (comptime @import("builtin").cpu.arch == .aarch64) {
        @import("vector.zig").addMul(coefficient, input, output);
        return;
    }
    for (input, output) |a, *b| b.* ^= mul(coefficient, a);
}
test "field multiplication and every nonzero inverse" {
    const std = @import("std");
    try std.testing.expectEqual(@as(u8, 0x1d), mul(0x80, 2));
    for (1..256) |n| {
        const v: u8 = @intCast(n);
        try std.testing.expectEqual(@as(u8, 1), mul(v, inverse(v)));
    }
}
