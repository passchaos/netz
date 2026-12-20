const std = @import("std");
pub const runtime = @import("../mod.zig");
pub const Backend = @import("../../../runtime.zig").Backend;
pub const allocator = std.testing.allocator;
fn accept(endpoint: *runtime.Endpoint) anyerror!runtime.Connection {
    return endpoint.acceptWithTimeout(.fromSeconds(5));
}
pub const Pair = struct {
    client: runtime.Endpoint,
    server: runtime.Endpoint,
    outgoing: runtime.Connection,
    incoming: runtime.Connection,
    pub fn init(io: std.Io, connection_options: runtime.Options) !Pair {
        var server = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, connection_options);
        errdefer server.deinit();
        var client = try runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, connection_options);
        errdefer client.deinit();
        var accepted = try std.Io.concurrent(io, accept, .{&server});
        errdefer if (accepted.cancel(io)) |value| {
            var conn = value;
            conn.abort();
        } else |_| {};
        var outgoing = try client.connectWithTimeout(server.address(), .fromSeconds(5));
        errdefer outgoing.abort();
        const incoming = try accepted.await(io);
        return .{ .client = client, .server = server, .outgoing = outgoing, .incoming = incoming };
    }
    pub fn add(self: *Pair) !struct { outgoing: runtime.Connection, incoming: runtime.Connection } {
        var accepted = try std.Io.concurrent(self.client.impl.io, accept, .{&self.server});
        errdefer if (accepted.cancel(self.client.impl.io)) |value| {
            var conn = value;
            conn.abort();
        } else |_| {};
        var outgoing = try self.client.connectWithTimeout(self.server.address(), .fromSeconds(5));
        errdefer outgoing.abort();
        return .{ .outgoing = outgoing, .incoming = try accepted.await(self.client.impl.io) };
    }
    pub fn awaitCompactAcks(self: *Pair) !void {
        const deadline = @import("../types.zig").deadline(self.client.impl.io, .fromSeconds(2));
        try awaitCompactAck(&self.client, self.outgoing, deadline);
        try awaitCompactAck(&self.server, self.incoming, deadline);
    }
    fn awaitCompactAck(endpoint: *runtime.Endpoint, connection: runtime.Connection, deadline: std.Io.Clock.Timestamp) !void {
        while (true) {
            {
                var guard = endpoint.impl.lock();
                defer guard.unlock();
                const peer = try endpoint.impl.peerInstance(connection.id, connection.instance);
                if (peer.ackFeatures().compact_ack_tx) return;
            }
            _ = try endpoint.poll(deadline);
        }
    }
    pub fn deinit(self: *Pair) void {
        self.outgoing.abort();
        self.incoming.abort();
        self.client.deinit();
        self.server.deinit();
    }
};
pub fn options(fec: bool, stream: bool, datagrams: bool) runtime.Options {
    return .{ .psk = [_]u8{0x42} ** 32, .parameters = .{ .stream = stream, .datagrams = datagrams, .fec_data = if (fec) 3 else 0, .fec_parity = if (fec) 2 else 0 }, .congestion_control = false };
}
pub fn read(connection: *runtime.Connection, out: []u8) anyerror!void {
    var count: usize = 0;
    while (count < out.len) {
        const n = try connection.readWithTimeout(out[count..], .fromSeconds(5));
        if (n == 0) return error.EarlyEof;
        count += n;
    }
}
pub const Write = struct {
    connection: *runtime.Connection,
    bytes: []const u8,
    committed: usize = 0,
    pub fn run(self: *Write) anyerror!void {
        return self.connection.writeWithDeadline(self.bytes, &self.committed, @import("../types.zig").deadline(self.connection.owner.io, .fromSeconds(5)));
    }
};
