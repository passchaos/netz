//! Native KCP validation and reproducible transport comparisons.
const std = @import("std");
pub fn add(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, netz: *std.Build.Module) void {
    const module = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/interop_test.zig"), .target = target, .optimize = optimize, .link_libc = true, .imports = &.{.{ .name = "netz", .module = netz }} });
    module.addCSourceFiles(.{ .files = &.{ "tools/interop/kcp/reference/ikcp.c", "tools/interop/kcp/reference_bridge.c" }, .flags = &.{ "-std=c99", "-fno-sanitize=undefined" } });
    const tests = b.addTest(.{ .root_module = module });
    b.step("interop-kcp", "Verify bidirectional loss/reorder interop against pinned official ikcp").dependOn(&b.addRunArtifact(tests).step);
    const peer = b.addExecutable(.{ .name = "netz-kcp-quic-bench", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/interop/kcp/bench_peer.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "netz", .module = netz }},
    }) });
    b.step("build-kcp-quic-bench", "Build real UDP KCP and encrypted QUIC benchmark peers").dependOn(&b.addInstallArtifact(peer, .{}).step);
    const run = b.addSystemCommand(&.{ "python3", "tools/interop/kcp/benchmark.py" });
    run.addArtifactArg(peer);
    if (b.args) |args| run.addArgs(args);
    b.step("bench-kcp-quic", "Compare verified KCP and encrypted QUIC echo/throughput on real UDP").dependOn(&run.step);
}
