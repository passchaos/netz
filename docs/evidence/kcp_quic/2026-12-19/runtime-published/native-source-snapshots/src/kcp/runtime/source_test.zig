//! Real UDP wildcard listener routing and local-address cookie binding.
const std = @import("std");
const builtin = @import("builtin");
const runtime = @import("mod.zig");
const net_runtime = @import("../../runtime.zig");
const Socket = @import("socket.zig").Socket;
const hs = @import("../handshake/mod.zig");
const psk = [_]u8{0x42} ** 32;
fn echo(value: runtime.Connection) anyerror!void {
    var conn = value;
    defer conn.abort();
    var data: [32]u8 = undefined;
    const n = try conn.readWithTimeout(&data, .fromSeconds(5));
    const local = try conn.localAddress();
    switch (local) {
        .ip4 => |ip| try std.testing.expectEqual(data[0], ip.bytes[3]),
        .ip6 => |ip| try std.testing.expectEqual(@as(u8, 1), ip.bytes[15]),
    }
    _ = try conn.sendWithTimeout(data[0..n], .fromSeconds(5));
    try conn.closeWithTimeout(.fromSeconds(5));
}
fn serve(endpoint: *runtime.Endpoint, count: usize) anyerror!void {
    var futures: [2]std.Io.Future(anyerror!void) = undefined;
    var used: usize = 0;
    defer for (futures[0..used]) |*future| future.cancel(endpoint.impl.io) catch {};
    while (used < count) : (used += 1) {
        var conn = try endpoint.acceptWithTimeout(.fromSeconds(5));
        futures[used] = std.Io.concurrent(endpoint.impl.io, echo, .{conn}) catch |err| {
            conn.abort();
            return err;
        };
    }
    for (futures[0..used]) |*future| try future.await(endpoint.impl.io);
}
test "shared wildcard IPv4 listener preserves two local reply addresses with FEC timers" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options: runtime.Options = .{ .psk = psk, .parameters = .{ .fec_data = 3, .fec_parity = 2 } };
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .unspecified(0) }, options);
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var server = try std.Io.concurrent(io, serve, .{ &listener, @as(usize, 2) });
    defer server.cancel(io) catch {};
    const addresses = [_]std.Io.net.IpAddress{ .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = listener.address().getPort() } }, .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = listener.address().getPort() } } };
    var first = try client.connectWithTimeout(addresses[0], .fromSeconds(5));
    defer first.abort();
    var second = try client.connectWithTimeout(addresses[1], .fromSeconds(5));
    defer second.abort();
    try std.testing.expect((try first.remoteAddress()).eql(&addresses[0]));
    try std.testing.expect((try second.remoteAddress()).eql(&addresses[1]));
    const one: [32]u8 = @splat(1);
    const two: [32]u8 = @splat(2);
    _ = try first.sendWithTimeout(&one, .fromSeconds(5));
    _ = try second.sendWithTimeout(&two, .fromSeconds(5));
    // Let both server peers service FEC timers before the client reads again.
    try std.Io.sleep(io, .fromMilliseconds(10), .awake);
    var out: [32]u8 = undefined;
    try std.testing.expectEqual(out.len, try first.readWithTimeout(&out, .fromSeconds(5)));
    try std.testing.expectEqualSlices(u8, &one, &out);
    try std.testing.expectEqual(out.len, try second.readWithTimeout(&out, .fromSeconds(5)));
    try std.testing.expectEqualSlices(u8, &two, &out);
    try first.closeWithTimeout(.fromSeconds(5));
    try second.closeWithTimeout(.fromSeconds(5));
    try server.await(io);
}
test "wildcard IPv6 authenticated transport preserves reply source" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip6 = .unspecified(0) }, .{ .psk = psk });
    defer listener.deinit();
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip6 = .loopback(0) }, .{ .psk = psk });
    defer client.deinit();
    var server = try std.Io.concurrent(io, serve, .{ &listener, @as(usize, 1) });
    defer server.cancel(io) catch {};
    var conn = try client.connectWithTimeout(.{ .ip6 = .loopback(listener.address().getPort()) }, .fromSeconds(5));
    defer conn.abort();
    const data: [32]u8 = @splat(1);
    _ = try conn.sendWithTimeout(&data, .fromSeconds(5));
    var out: [32]u8 = undefined;
    try std.testing.expectEqual(out.len, try conn.readWithTimeout(&out, .fromSeconds(5)));
    try std.testing.expectEqualSlices(u8, &data, &out);
    try conn.closeWithTimeout(.fromSeconds(5));
    try server.await(io);
}
test "stateless cookie cannot replay across wildcard local addresses" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var listener = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .unspecified(0) }, .{ .psk = psk });
    defer listener.deinit();
    var socket = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer socket.deinit();
    var client = try hs.Client.init([_]u8{3} ** 32, [_]u8{4} ** 32, 42, 0, .{}, psk);
    defer client.deinit();
    const first: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = listener.address().getPort() } };
    const second: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = listener.address().getPort() } };
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    try socket.send(first, &client.hello, deadline);
    _ = try listener.poll(deadline);
    var bytes: [1280]u8 = undefined;
    var idle: std.Io.Event = .unset;
    const challenge = socket.receiveWake(&bytes, deadline, &idle);
    try std.testing.expect(challenge.packet.?.from.eql(&first));
    const finish = try client.finish(challenge.packet.?.data, psk);
    try socket.send(second, &finish, deadline);
    _ = try listener.poll(deadline);
    try std.testing.expectEqual(@as(usize, 0), listener.impl.peers.count());
    try std.testing.expect(listener.stats().invalid_packets > 0);
    try socket.send(first, &finish, deadline);
    _ = try listener.poll(deadline);
    const accepted = socket.receiveWake(&bytes, deadline, &idle);
    try std.testing.expect(accepted.packet.?.from.eql(&first));
    var response = try client.accept(accepted.packet.?.data, psk);
    defer std.crypto.secureZero(u8, &response.master);
    try std.testing.expectEqual(@as(usize, 1), listener.impl.peers.count());
}
