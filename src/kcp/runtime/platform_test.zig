//! Current-platform network-interface binding and IPv6 authenticated lifecycle.
const std = @import("std");
const builtin = @import("builtin");
const support = @import("rates/test_support.zig");
const runtime = support.runtime;
const net_runtime = @import("../../runtime.zig");

fn echoOne(endpoint: *runtime.Endpoint) anyerror!void {
    var conn = try endpoint.acceptWithTimeout(.fromSeconds(5));
    defer conn.abort();
    var bytes: [64]u8 = undefined;
    const count = try conn.readWithTimeout(&bytes, .fromSeconds(5));
    _ = try conn.sendWithTimeout(bytes[0..count], .fromSeconds(5));
    try conn.closeWithTimeout(.fromSeconds(5));
}

test "Linux loopback interface binding works by name and index with FEC on and off" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const interface_name = try std.Io.net.Interface.Name.fromSlice("lo");
    const resolved = try interface_name.resolve(io);
    inline for (.{ false, true }) |fec| {
        inline for (.{ net_runtime.NetworkInterface{ .name = "lo" }, net_runtime.NetworkInterface{ .index = resolved.index } }) |interface| {
            var options = support.options(fec, true, false);
            options.network_interface = interface;
            options.parameters.ack_threshold = 1;
            options.parameters.ack_delay_ms = 0;
            var listener = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
            defer listener.deinit();
            var client = try runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
            defer client.deinit();
            var server = try std.Io.concurrent(io, echoOne, .{&listener});
            defer server.cancel(io) catch {};
            var conn = try client.connectWithTimeout(listener.address(), .fromSeconds(5));
            defer conn.abort();
            const message = "interface-bound";
            _ = try conn.sendWithTimeout(message, .fromSeconds(5));
            var out: [message.len]u8 = undefined;
            try support.read(&conn, &out);
            try std.testing.expectEqualStrings(message, &out);
            try conn.closeWithTimeout(.fromSeconds(5));
            try server.await(io);
        }
    }
    var bad_options = support.options(false, true, false);
    bad_options.network_interface = .{ .name = "netzmiss" };
    try std.testing.expectError(error.InterfaceNotFound, runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, bad_options));
}

test "IPv6 wildcard authenticated listener with FEC preserves reply source and lifecycle" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, true, false);
    options.parameters.ack_threshold = 1;
    options.parameters.ack_delay_ms = 0;
    var listener = try runtime.Endpoint.bind(support.allocator, io, .{ .ip6 = .unspecified(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(support.allocator, io, .{ .ip6 = .loopback(0) }, options);
    defer client.deinit();
    var server = try std.Io.concurrent(io, echoOne, .{&listener});
    defer server.cancel(io) catch {};
    var conn = try client.connectWithTimeout(.{ .ip6 = .loopback(listener.address().getPort()) }, .fromSeconds(5));
    defer conn.abort();
    const message = "ipv6-fec";
    _ = try conn.sendWithTimeout(message, .fromSeconds(5));
    var out: [message.len]u8 = undefined;
    try support.read(&conn, &out);
    try std.testing.expectEqualStrings(message, &out);
    try conn.closeWithTimeout(.fromSeconds(5));
    try server.await(io);
    try std.testing.expectEqual(@as(u64, 1), listener.stats().accepted);
}
