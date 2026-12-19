//! Batch configuration and portable-provider transport qualification.
const std = @import("std");
const runtime = @import("../mod.zig");
const Backend = @import("../../../runtime.zig").Backend;

fn transfer(io: std.Io, batch_size: u8) !void {
    const psk = [_]u8{0x42} ** 32;
    const parameters: @import("../../handshake/wire.zig").Parameters = .{ .fec_data = 3, .fec_parity = 2 };
    const options: runtime.Options = .{ .psk = psk, .parameters = parameters, .udp_batch_size = batch_size, .congestion_control = false };
    var client = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer client.deinit();
    var server = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer server.deinit();
    const client_peer = try client.impl.create(42, server.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, false);
    const server_peer = try server.impl.create(42, client.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, true);
    server_peer.status = .active;
    var outgoing: runtime.Connection = .{ .owner = client.impl, .id = 42, .instance = client_peer.instance };
    var incoming: runtime.Connection = .{ .owner = server.impl, .id = 42, .instance = server_peer.instance };
    var bytes: [3000]u8 = undefined;
    for (&bytes, 0..) |*byte, index| byte.* = @truncate(index);
    try std.testing.expectEqual(bytes.len, try outgoing.sendWithTimeout(&bytes, .fromSeconds(1)));
    var received: [3000]u8 = undefined;
    var count: usize = 0;
    while (count < received.len) count += try incoming.readWithTimeout(received[count..], .fromSeconds(1));
    try std.testing.expectEqualSlices(u8, &bytes, &received);
    try std.testing.expect(client.stats().sent_datagrams >= 5);
    try std.testing.expect(server.stats().received_datagrams >= 3);
}

test "authenticated FEC transport works with batch sizes one two and thirty-two" {
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    for ([_]u8{ 1, 2, 32 }) |size| try transfer(backend.io(), size);
}

test "authenticated FEC transport works on the portable threaded provider" {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    try transfer(threaded.io(), 32);
}
