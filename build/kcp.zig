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
    const workload = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/bench_peer.zig"), .target = target, .optimize = optimize, .link_libc = true, .imports = &.{.{ .name = "netz", .module = netz }} });
    const fec_policy = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/protection/peer.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "netz", .module = netz }} });
    const startup_policy = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/congestion/peer.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "netz", .module = netz }} });
    const pacing_policy = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/pacing/peer.zig"), .target = target, .optimize = optimize, .imports = &.{.{ .name = "netz", .module = netz }} });
    const notification_options = b.addOptions();
    notification_options.addOption(bool, "per_connection", b.option(bool, "kcp-per-connection-notify", "Use per-connection notifications in KCP benchmark peers") orelse false);
    notification_options.addOption(bool, "datagrams", b.option(bool, "kcp-oob-bench", "Use negotiated OOB datagrams in the native echo benchmark") orelse false);
    const native = b.addExecutable(.{ .name = "netz-kcp-native-peer", .root_module = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/native/peer.zig"), .target = target, .optimize = optimize, .link_libc = true, .imports = &.{ .{ .name = "netz", .module = netz }, .{ .name = "kcp_workload", .module = workload }, .{ .name = "kcp_fec_policy", .module = fec_policy }, .{ .name = "kcp_notification_options", .module = notification_options.createModule() } } }) });
    b.step("build-kcp-native-peer", "Build authenticated native UDP benchmark peer").dependOn(&b.addInstallArtifact(native, .{}).step);
    native.root_module.addImport("kcp_startup_policy", startup_policy);
    native.root_module.addImport("kcp_pacing_policy", pacing_policy);
    const scaling = b.addExecutable(.{ .name = "netz-kcp-scaling-peer", .root_module = b.createModule(.{
        .root_source_file = b.path("tools/interop/kcp/scaling/native.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{ .{ .name = "netz", .module = netz }, .{ .name = "kcp_fec_policy", .module = fec_policy }, .{ .name = "kcp_notification_options", .module = notification_options.createModule() } },
    }) });
    b.step("build-kcp-scaling-peer", "Build concurrent shared and isolated KCP scaling peer").dependOn(&b.addInstallArtifact(scaling, .{}).step);
    scaling.root_module.addImport("kcp_startup_policy", startup_policy);
    scaling.root_module.addImport("kcp_pacing_policy", pacing_policy);
    const comparison_module = b.createModule(.{ .root_source_file = b.path("tools/interop/kcp/comparison/peer.zig"), .target = target, .optimize = optimize, .link_libc = true, .imports = &.{ .{ .name = "netz", .module = netz }, .{ .name = "kcp_workload", .module = workload } } });
    comparison_module.addCSourceFiles(.{ .files = &.{ "tools/interop/kcp/reference/ikcp.c", "tools/interop/kcp/comparison/ikcp_bridge.c" }, .flags = &.{ "-std=c99", "-fno-sanitize=undefined" } });
    const comparison = b.addExecutable(.{ .name = "netz-kcp-ikcp-bench", .root_module = comparison_module });
    b.step("build-kcp-ikcp-bench", "Build identical-driver KCP and official ikcp comparison").dependOn(&b.addInstallArtifact(comparison, .{}).step);
    const compare_run = b.addSystemCommand(&.{ "python3", "tools/interop/kcp/comparison/run.py" });
    compare_run.addArtifactArg(comparison);
    if (b.args) |args| compare_run.addArgs(args);
    b.step("bench-kcp-ikcp", "Compare byte-verified netz KCP and official ikcp under matching ACK policies").dependOn(&compare_run.step);
    b.step("bench-kcp-quic", "Compare verified KCP and encrypted QUIC echo/throughput on real UDP").dependOn(&run.step);
}
