//! Stale handles cannot target a newly admitted peer reusing the same wire ID.
const std = @import("std");
const runtime = @import("mod.zig");
const backend = @import("../../runtime.zig");
const Socket = @import("socket.zig").Socket;
const hs = @import("../handshake/mod.zig");
const crypto = @import("../crypto/mod.zig");
const psk = [_]u8{0x42} ** 32;
const Client = struct {
    socket: Socket,
    keys: crypto.Context,
    connection: runtime.Connection,
    fn deinit(self: *Client) void {
        self.keys.deinit();
        self.socket.deinit();
    }
    fn abortRemote(self: *Client, server: *runtime.Endpoint) !void {
        var bytes: [1280]u8 = undefined;
        var payload: [9]u8 = @splat(0);
        payload[8] = 1;
        const deadline = std.Io.Clock.Timestamp.fromNow(server.impl.io, .{ .clock = .awake, .raw = .fromSeconds(5) });
        try self.socket.send(server.address(), try self.keys.seal(&bytes, .close, &payload), deadline);
        _ = try server.poll(deadline);
        while (server.impl.peers.contains(self.connection.id)) _ = try server.poll(deadline);
    }
};
fn connect(server: *runtime.Endpoint, id: u64, salt: u8) !Client {
    const io = server.impl.io;
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    var socket = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    errdefer socket.deinit();
    var handshake = try hs.Client.init([_]u8{salt} ** 32, [_]u8{salt +% 1} ** 32, id, 0, server.impl.options.parameters, psk);
    defer handshake.deinit();
    var buffer: [1280]u8 = undefined;
    var idle: std.Io.Event = .unset;
    try socket.send(server.address(), &handshake.hello, deadline);
    _ = try server.poll(deadline);
    const challenge = socket.receiveWake(&buffer, deadline, &idle);
    const finish = try handshake.finish(challenge.packet.?.data, psk);
    try socket.send(server.address(), &finish, deadline);
    _ = try server.poll(deadline);
    const accepted = socket.receiveWake(&buffer, deadline, &idle);
    var response = try handshake.accept(accepted.packet.?.data, psk);
    defer std.crypto.secureZero(u8, &response.master);
    var keys = try crypto.Context.init(response.master, handshake.hello[16..48].*, response.server_nonce, id, response.parameters.suite, .client, .{});
    errdefer keys.deinit();
    try socket.send(server.address(), try keys.seal(&buffer, .connect_ack, &.{}), deadline);
    _ = try server.poll(deadline);
    const connection = try server.acceptWithDeadline(deadline);
    const pong = socket.receiveWake(&buffer, deadline, &idle);
    var plain: [1280]u8 = undefined;
    try std.testing.expectEqual(crypto.wire.Kind.pong, (try keys.open(&plain, pong.packet.?.data)).header.kind);
    return .{ .socket = socket, .keys = keys, .connection = connection };
}
test "expired connection handle cannot read addresses or operate on a reused wire ID" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    var server = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = .{ .datagrams = true }, .drain_timeout_ms = 1 });
    defer server.deinit();
    var first = try connect(&server, 42, 3);
    defer first.deinit();
    var stale = first.connection;
    try first.abortRemote(&server);
    try std.testing.expectError(error.ConnectionClosed, stale.remoteAddress());
    var second = try connect(&server, 42, 7);
    defer second.deinit();
    defer second.connection.abort();
    try std.testing.expect((try second.connection.remoteAddress()).eql(&second.socket.raw.address));
    try std.testing.expectError(error.ConnectionClosed, stale.remoteAddress());
    try std.testing.expectError(error.ConnectionClosed, stale.localAddress());
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
    var committed: usize = 0;
    try std.testing.expectError(error.ConnectionClosed, stale.writeWithDeadline("old private data", &committed, deadline));
    try std.testing.expectEqual(@as(usize, 0), committed);
    var output: [16]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, stale.readWithDeadline(&output, deadline));
    try std.testing.expectError(error.ConnectionClosed, stale.sendDatagramWithDeadline("old private data", deadline));
    try std.testing.expectError(error.ConnectionClosed, stale.readDatagramWithDeadline(&output, deadline));
    try std.testing.expectEqual(@as(usize, 0), stale.maxDatagramSize());
    try std.testing.expectError(error.ConnectionClosed, stale.closeWithDeadline(deadline));
}
test "aborting an expired handle preserves the newly admitted connection" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    var server = try runtime.Endpoint.bind(std.testing.allocator, io_backend.io(), .{ .ip4 = .loopback(0) }, .{ .psk = psk, .drain_timeout_ms = 1 });
    defer server.deinit();
    var first = try connect(&server, 42, 3);
    defer first.deinit();
    var stale = first.connection;
    try first.abortRemote(&server);
    var second = try connect(&server, 42, 7);
    defer second.deinit();
    defer second.connection.abort();
    stale.abort();
    try std.testing.expectEqual(@as(usize, 1), server.impl.peers.count());
    try std.testing.expect((try second.connection.remoteAddress()).eql(&second.socket.raw.address));
}

fn pendingConnect(endpoint: *runtime.Endpoint, remote: std.Io.net.IpAddress) anyerror!runtime.Connection {
    return endpoint.connectWithTimeout(remote, .fromSeconds(1));
}
test "an incoming handshake cannot allocate a peer using an outgoing reserved ID" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var target = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer target.deinit();
    var incoming = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer incoming.deinit();
    var future = try std.Io.concurrent(io, pendingConnect, .{ &endpoint, target.raw.address });
    defer if (future.cancel(io)) |value| {
        var conn = value;
        conn.abort();
    } else |_| {};
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    var bytes: [1280]u8 = undefined;
    var idle: std.Io.Event = .unset;
    const hello = target.receiveWake(&bytes, deadline, &idle);
    const id = (try hs.wire.Header.decode(hello.packet.?.data)).connection_id;
    var attacker = try hs.Client.init([_]u8{7} ** 32, [_]u8{8} ** 32, id, 0, .{}, psk);
    defer attacker.deinit();
    try incoming.send(endpoint.address(), &attacker.hello, deadline);
    const response = incoming.receiveWake(&bytes, deadline, &idle);
    try std.testing.expectEqual(hs.wire.Kind.rejected, (try hs.wire.Header.decode(response.packet.?.data)).kind);
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.peers.count());
    try std.testing.expectEqual(@as(usize, 1), endpoint.impl.pending.count());
}

test "cancelled provisional connect cannot remove a peer it does not own" {
    var io_backend = try backend.Backend.initWithExecutors(std.testing.allocator, 1);
    defer io_backend.deinit();
    const io = io_backend.io();
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk });
    defer endpoint.deinit();
    var target = try Socket.bind(io, .{ .ip4 = .loopback(0) }, null);
    defer target.deinit();
    var future = try std.Io.concurrent(io, pendingConnect, .{ &endpoint, target.raw.address });
    var joined = false;
    defer if (!joined) {
        if (future.cancel(io)) |value| {
            var conn = value;
            conn.abort();
        } else |_| {}
    };
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(2) });
    var bytes: [1280]u8 = undefined;
    var idle: std.Io.Event = .unset;
    const hello = target.receiveWake(&bytes, deadline, &idle);
    const id = (try hs.wire.Header.decode(hello.packet.?.data)).connection_id;
    const peer = peer: {
        var guard = endpoint.impl.lock();
        defer guard.unlock();
        // Exercise cleanup ownership even when another internal operation has
        // occupied the ID after this client reserved it without creating a peer.
        break :peer try endpoint.impl.create(id, target.raw.address, psk, [_]u8{1} ** 32, [_]u8{2} ** 32, .{}, .{}, true);
    };
    const result = future.cancel(io);
    joined = true;
    if (result) |value| {
        var conn = value;
        conn.abort();
        return error.UnexpectedConnection;
    } else |err| try std.testing.expectEqual(error.Canceled, err);
    try std.testing.expectEqual(peer, try endpoint.impl.peer(id));
    try std.testing.expectEqual(@as(usize, 0), endpoint.impl.pending.count());
}
