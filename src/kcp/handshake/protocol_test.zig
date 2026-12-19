const std = @import("std");
const hs = @import("mod.zig");
const crypto = @import("../crypto/mod.zig");
const psk = [_]u8{0x42} ** 32;
const peer: std.Io.net.IpAddress = .{ .ip4 = .loopback(12345) };
test "authenticated X25519 handshake derives matching directional packet keys" {
    var client = try hs.Client.init([_]u8{0x11} ** 32, [_]u8{0x12} ** 32, 42, 7, .{}, psk);
    defer client.deinit();
    var server: hs.Server = .{ .cookie_secret = [_]u8{0x23} ** 32 };
    defer server.deinit();
    const cookie = try server.challenge(&client.hello, peer, 10, .{}, psk);
    const finish = try client.finish(&cookie, psk);
    const accepted = try server.accept(&finish, peer, 10, [_]u8{0x34} ** 32, [_]u8{0x35} ** 32, psk);
    const response = try client.accept(&accepted.packet, psk);
    try std.testing.expectEqualSlices(u8, &accepted.master, &response.master);
    var tx = try crypto.Context.init(response.master, client.hello[16..48].*, response.server_nonce, 42, .aes_256_gcm, .client, .{});
    defer tx.deinit();
    var rx = try crypto.Context.init(accepted.master, client.hello[16..48].*, accepted.server_nonce, 42, .aes_256_gcm, .server, .{});
    defer rx.deinit();
    var packet: [128]u8 = undefined;
    const bytes = try tx.seal(&packet, .data, "handshake data");
    var out: [64]u8 = undefined;
    try std.testing.expectEqualStrings("handshake data", (try rx.open(&out, bytes)).bytes);
}
test "cookie binds return address and expires without allocating state" {
    var client = try hs.Client.init([_]u8{1} ** 32, [_]u8{2} ** 32, 42, 7, .{}, psk);
    defer client.deinit();
    var server: hs.Server = .{ .cookie_secret = [_]u8{3} ** 32 };
    defer server.deinit();
    const cookie = try server.challenge(&client.hello, peer, 10, .{}, psk);
    const finish = try client.finish(&cookie, psk);
    try server.validate(&finish, peer, 11, psk);
    try std.testing.expectError(error.CookieExpired, server.validate(&finish, peer, 12, psk));
    try std.testing.expectError(error.InvalidCookie, server.validate(&finish, .{ .ip4 = .loopback(12346) }, 10, psk));
}
test "handshake tampering and parameter downgrade are rejected" {
    var client = try hs.Client.init([_]u8{1} ** 32, [_]u8{2} ** 32, 42, 7, .{}, psk);
    defer client.deinit();
    var server: hs.Server = .{ .cookie_secret = [_]u8{3} ** 32 };
    defer server.deinit();
    var hello = client.hello;
    hello[20] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, server.challenge(&hello, peer, 10, .{}, psk));
    const cookie = try server.challenge(&client.hello, peer, 10, .{}, psk);
    var changed = cookie;
    changed[96] = @intFromEnum(crypto.Suite.aes_128_gcm);
    hs.wire.sign(&changed, psk);
    try std.testing.expectError(error.InvalidParameters, client.finish(&changed, psk));
    var bad = cookie;
    bad[108] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, client.finish(&bad, psk));
}
test "fresh server acceptance prevents handshake replay key reuse" {
    var client = try hs.Client.init([_]u8{1} ** 32, [_]u8{2} ** 32, 42, 7, .{}, psk);
    defer client.deinit();
    var server: hs.Server = .{ .cookie_secret = [_]u8{3} ** 32 };
    defer server.deinit();
    const cookie = try server.challenge(&client.hello, peer, 10, .{}, psk);
    const finish = try client.finish(&cookie, psk);
    const first = try server.accept(&finish, peer, 10, [_]u8{4} ** 32, [_]u8{5} ** 32, psk);
    const second = try server.accept(&finish, peer, 10, [_]u8{6} ** 32, [_]u8{7} ** 32, psk);
    try std.testing.expect(!std.mem.eql(u8, &first.master, &second.master));
}

const Vector = struct { hello: []const u8, cookie: []const u8, finish: []const u8, accepted: []const u8, master: []const u8 };
test "complete handshake and derived master match independent Go vector" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Vector, allocator, @embedFile("fixtures/handshake.json"), .{});
    defer parsed.deinit();
    var client = try hs.Client.init([_]u8{0x11} ** 32, [_]u8{0x12} ** 32, 42, 7, .{}, psk);
    defer client.deinit();
    var server: hs.Server = .{ .cookie_secret = [_]u8{0x23} ** 32 };
    defer server.deinit();
    var buffer: [200]u8 = undefined;
    var expected = try std.fmt.hexToBytes(&buffer, parsed.value.hello);
    try std.testing.expectEqualSlices(u8, expected, &client.hello);
    const cookie = try server.challenge(&client.hello, peer, 10, .{}, psk);
    expected = try std.fmt.hexToBytes(&buffer, parsed.value.cookie);
    try std.testing.expectEqualSlices(u8, expected, &cookie);
    const finish = try client.finish(&cookie, psk);
    expected = try std.fmt.hexToBytes(&buffer, parsed.value.finish);
    try std.testing.expectEqualSlices(u8, expected, &finish);
    const accepted = try server.accept(&finish, peer, 10, [_]u8{0x34} ** 32, [_]u8{0x35} ** 32, psk);
    expected = try std.fmt.hexToBytes(&buffer, parsed.value.accepted);
    try std.testing.expectEqualSlices(u8, expected, &accepted.packet);
    expected = try std.fmt.hexToBytes(&buffer, parsed.value.master);
    try std.testing.expectEqualSlices(u8, expected, &accepted.master);
}

test "authenticated datagram capability cannot exceed client advertisement" {
    var client = try hs.Client.init([_]u8{1} ** 32, [_]u8{2} ** 32, 42, 0, .{}, psk);
    defer client.deinit();
    var server: hs.Server = .{ .cookie_secret = [_]u8{9} ** 32 };
    defer server.deinit();
    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(12345) };
    try std.testing.expectError(error.InvalidParameters, server.challenge(&client.hello, address, 1, .{ .datagrams = true }, psk));
    var cookie = try server.challenge(&client.hello, address, 1, .{}, psk);
    cookie[99] |= 2;
    hs.wire.sign(&cookie, psk);
    try std.testing.expectError(error.InvalidParameters, client.finish(&cookie, psk));
}
const MultiCase = struct { suite: u8, client_parameters: []const u8, server_parameters: []const u8, hello: []const u8, cookie: []const u8, finish: []const u8, accepted: []const u8, master: []const u8 };
fn decodeParameters(text: []const u8) !hs.wire.Parameters {
    var bytes: [12]u8 = undefined;
    if ((try std.fmt.hexToBytes(&bytes, text)).len != bytes.len) return error.InvalidFixture;
    return hs.wire.Parameters.decode(&bytes);
}
test "handshake vectors match independent Go implementation across suites and parameters" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice([]MultiCase, allocator, @embedFile("fixtures/handshake_cases.json"), .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 4), parsed.value.len);
    var buffer: [200]u8 = undefined;
    for (parsed.value) |case| {
        const client_parameters = try decodeParameters(case.client_parameters);
        const server_parameters = try decodeParameters(case.server_parameters);
        try std.testing.expectEqual(@as(u8, @intFromEnum(client_parameters.suite)), case.suite);
        try std.testing.expectEqual(@as(u8, @intFromEnum(server_parameters.suite)), case.suite);
        var client = try hs.Client.init([_]u8{0x11} ** 32, [_]u8{0x12} ** 32, 42, 7, client_parameters, psk);
        defer client.deinit();
        var server: hs.Server = .{ .cookie_secret = [_]u8{0x23} ** 32 };
        defer server.deinit();
        var expected = try std.fmt.hexToBytes(&buffer, case.hello);
        try std.testing.expectEqualSlices(u8, expected, &client.hello);
        const cookie = try server.challenge(&client.hello, peer, 10, server_parameters, psk);
        expected = try std.fmt.hexToBytes(&buffer, case.cookie);
        try std.testing.expectEqualSlices(u8, expected, &cookie);
        const finish = try client.finish(&cookie, psk);
        expected = try std.fmt.hexToBytes(&buffer, case.finish);
        try std.testing.expectEqualSlices(u8, expected, &finish);
        const accepted = try server.accept(&finish, peer, 10, [_]u8{0x34} ** 32, [_]u8{0x35} ** 32, psk);
        expected = try std.fmt.hexToBytes(&buffer, case.accepted);
        try std.testing.expectEqualSlices(u8, expected, &accepted.packet);
        expected = try std.fmt.hexToBytes(&buffer, case.master);
        try std.testing.expectEqualSlices(u8, expected, &accepted.master);
        const response = try client.accept(&accepted.packet, psk);
        try std.testing.expectEqualSlices(u8, expected, &response.master);
        try std.testing.expectEqualDeep(server_parameters, response.parameters);
    }
}
