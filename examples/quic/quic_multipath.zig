const std = @import("std");
const netz = @import("netz");
const quic = netz.quic;
const one_rtt = quic.one_rtt;
const net = std.Io.net;

/// Collects the two STREAM packets and the RFC 10069 path that carried each.
/// The visitor's frame payloads are borrowed, so copy them before returning.
const Collected = struct {
    server: *one_rtt.Connection,
    packets: usize = 0,
    paths: [2]u32 = undefined,
    payloads: [2][]const u8 = undefined,
    storage: [2][64]u8 = undefined,

    fn visit(self: *Collected, packet: one_rtt.ReceivedPacketView) error{}!void {
        var payload: []const u8 = &.{};
        for (packet.frames) |frame| {
            if (frame == .stream) payload = frame.stream.data;
        }
        if (payload.len != 0 and self.packets < 2) {
            const index = self.packets;
            const len = @min(payload.len, self.storage[index].len);
            @memcpy(self.storage[index][0..len], payload[0..len]);
            self.payloads[index] = self.storage[index][0..len];
            self.paths[index] = packet.path_id;
            self.packets += 1;
        }
        // The visitor receive path already answers extra-path packets with
        // PATH_ACK; path 0 needs the caller's cumulative ACK.
        if (packet.path_id != 0) return;
        _ = self.server.sendAckForPacketIfNeeded(
            packet.packet_number,
            packet.frames,
        ) catch {};
    }
};

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var args = try std.process.Args.Iterator.initAllocator(
        init.minimal.args,
        allocator,
    );
    defer args.deinit();
    _ = args.next();
    var failover = false;
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--failover")) {
            failover = true;
        } else {
            std.debug.print("usage: netz-quic-multipath [--failover]\n", .{});
            return error.InvalidArguments;
        }
    }

    var server_endpoint = try quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .max_datagram_size = 1400 },
    );
    defer server_endpoint.deinit();
    var client_endpoint = try quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = net.Ip4Address.loopback(0) },
        .{ .max_datagram_size = 1400 },
    );
    defer client_endpoint.deinit();

    const keys = quic.protection.deriveAes128Keys(
        [_]u8{0x42} ** quic.protection.secret_len,
    );
    const client_cid = [_]u8{ 0xc1, 0x1e, 0x01, 0x00 };
    const server_cid = [_]u8{ 0x5e, 0x2e, 0x01, 0x00 };

    var client = try one_rtt.Connection.init(&client_endpoint, .{
        .peer = server_endpoint.address(),
        .receive_keys = keys,
        .send_keys = keys,
        .local_connection_id = &client_cid,
        .peer_connection_id = &server_cid,
        .initial_send_max_streams_bidi = 1,
        .local_endpoint = .client,
        .local_initial_max_path_id = 1,
        .peer_initial_max_path_id = 1,
        .max_extra_paths = 1,
        .enable_pacing = false,
    });
    defer client.deinit();
    var server = try one_rtt.Connection.init(&server_endpoint, .{
        .peer = client_endpoint.address(),
        .receive_keys = keys,
        .send_keys = keys,
        .local_connection_id = &server_cid,
        .peer_connection_id = &client_cid,
        .initial_send_max_streams_bidi = 1,
        .local_endpoint = .server,
        .local_initial_max_path_id = 1,
        .peer_initial_max_path_id = 1,
        .max_extra_paths = 1,
        .enable_pacing = false,
    });
    defer server.deinit();

    // Open path 1 on both endpoints. This smoke test pre-validates it; a real
    // application validates with sendPathChallengeOnPath and PATH_RESPONSE.
    const client_path = try client.addPath(1, 1, null);
    client_path.validated = true;
    _ = try server.addPath(1, 1, null);
    server.pathState(1).?.validated = true;

    // Exchange one path-bound CID in each direction so the peer can address
    // path 1 and the server can route by destination CID.
    try server.sendPathNewConnectionId(1, "benc", [_]u8{0x44} ** 16);
    var server_datagram = try client_endpoint.receiveBytes();
    defer server_datagram.deinit(allocator);
    var server_packet = try client.processReceivedBytesOnPathAt(
        1,
        server_endpoint.address(),
        server_datagram.bytes,
        .not_ect,
        null,
    );
    defer server_packet.deinit(allocator);

    try client.sendPathNewConnectionId(1, "cben", [_]u8{0x45} ** 16);
    var ack_datagram = try server_endpoint.receiveBytes();
    defer ack_datagram.deinit(allocator);
    var ack_packet = try server.processReceivedBytesOnPathAt(
        1,
        ack_datagram.from,
        ack_datagram.bytes,
        .not_ect,
        null,
    );
    defer ack_packet.deinit(allocator);
    var client_datagram = try server_endpoint.receiveBytes();
    defer client_datagram.deinit(allocator);
    var client_packet = try server.processReceivedBytesOnPathAt(
        1,
        client_datagram.from,
        client_datagram.bytes,
        .not_ect,
        null,
    );
    defer client_packet.deinit(allocator);

    const first = if (failover)
        "hello from path 1"
    else
        "hello from path 0";
    const second = if (failover)
        "hello from path 0 after failover"
    else
        "hello from path 1";
    if (failover) {
        // Send the first half on path 1, abandon it, and finish on path 0.
        try client.sendOnPath(1, &.{.{ .stream = .{
            .stream_id = 0,
            .offset = 0,
            .data = first,
            .fin = false,
        } }});
        try client.abandonPath(1, 0);
        try client.send(&.{.{ .stream = .{
            .stream_id = 0,
            .offset = first.len,
            .data = second,
            .fin = true,
        } }});
    } else {
        try client.send(&.{.{ .stream = .{
            .stream_id = 0,
            .offset = 0,
            .data = first,
            .fin = false,
        } }});
        try client.sendOnPath(1, &.{.{ .stream = .{
            .stream_id = 0,
            .offset = first.len,
            .data = second,
            .fin = true,
        } }});
    }

    var collected = Collected{ .server = &server };
    const deadline = std.Io.Clock.Timestamp.fromNow(
        io,
        .{ .raw = std.Io.Duration.fromSeconds(5), .clock = .awake },
    );
    while (collected.packets < 2) {
        try server.visitPacketServicingTimersDeadline(
            deadline,
            &collected,
            Collected.visit,
        );
    }

    const first_path: u32 = if (failover) 1 else 0;
    const second_path: u32 = if (failover) 0 else 1;
    var saw_first = false;
    var saw_second = false;
    for (0..collected.packets) |index| {
        std.debug.print("path {d}: {s}\n", .{
            collected.paths[index],
            collected.payloads[index],
        });
        if (collected.paths[index] == first_path and
            std.mem.eql(u8, collected.payloads[index], first))
        {
            saw_first = true;
        }
        if (collected.paths[index] == second_path and
            std.mem.eql(u8, collected.payloads[index], second))
        {
            saw_second = true;
        }
    }
    if (!saw_first or !saw_second) return error.UnexpectedPath;
    if (failover) {
        std.debug.print(
            "QUIC multipath failover ok: path 1 abandoned, remainder on path 0\n",
            .{},
        );
    } else {
        std.debug.print(
            "QUIC multipath ok: one STREAM split across path 0 and path 1\n",
            .{},
        );
    }
}
