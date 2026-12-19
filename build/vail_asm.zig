//! Link Vail's optimized ARM64 kernels for Linux consumers of its module.
const std = @import("std");

pub fn add(b: *std.Build, dep: *std.Build.Dependency, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) void {
    const module = dep.module("vail");
    const test_module = b.createModule(.{
        .root_source_file = b.path("test/vail_link_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "vail", .module = module }},
    });
    const tests = b.addTest(.{ .root_module = test_module });
    b.step("test-vail-link", "Verify Vail signatures and optimized consumer linkage").dependOn(&b.addRunArtifact(tests).step);
    if (target.result.cpu.arch != .aarch64 or target.result.os.tag != .linux) return;
    if (optimize != .ReleaseFast and optimize != .ReleaseSafe) return;
    for ([_][]const u8{
        "src/crypto/ec/p256_field_mul_alt_arm64.S",
        "src/crypto/ec/p256_field_square_alt_arm64.S",
        "src/crypto/ec/p256_point_double_alt_arm64.S",
        "src/crypto/ec/p256_point_mixed_add_alt_arm64.S",
    }) |path| module.addAssemblyFile(dep.path(path));
    const generated = b.addWriteFiles();
    for ([_]struct { path: []const u8, table: []const u8 }{
        .{ .path = "src/crypto/kex/ed25519_scalarmulbase_alt_arm64.S", .table = "edwards25519_scalarmulbase_alt_constant" },
        .{ .path = "src/crypto/sign/ed25519_scalarmuldouble_alt_arm64.S", .table = "edwards25519_scalarmuldouble_alt_constant" },
    }) |kernel| {
        const source = dep.builder.build_root.handle.readFileAlloc(b.graph.io, kernel.path, b.allocator, .limited(8 * 1024 * 1024)) catch @panic("cannot read Vail ARM64 assembly");
        const low = std.mem.replaceOwned(u8, b.allocator, source, b.fmt("{s}@PAGEOFF", .{kernel.table}), b.fmt(":lo12:{s}", .{kernel.table})) catch @panic("OOM");
        const elf = std.mem.replaceOwned(u8, b.allocator, low, "@PAGE", "") catch @panic("OOM");
        module.addAssemblyFile(generated.add(std.fs.path.basename(kernel.path), elf));
    }
}
