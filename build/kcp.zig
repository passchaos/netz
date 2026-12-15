//! Native KCP validation and reproducible transport comparisons.
const std = @import("std");
pub fn add(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, netz: *std.Build.Module) void {
    const module = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/interop_test.zig"), .target = target, .optimize = optimize, .link_libc = true, .imports = &.{.{ .name = "netz", .module = netz }} });
    module.addCSourceFiles(.{ .files = &.{ "tools/interop/kcp/reference/ikcp.c", "tools/interop/kcp/reference_bridge.c" }, .flags = &.{ "-std=c99", "-fno-sanitize=undefined" } });
    const tests = b.addTest(.{ .root_module = module });
    b.step("interop-kcp", "Verify bidirectional loss/reorder interop against pinned official ikcp").dependOn(&b.addRunArtifact(tests).step);
}
