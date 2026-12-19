//! Full-sized STREAM loss remains recoverable when packet numbers grow.
const std = @import("std");
const quic = @import("../../mod.zig");
const one_rtt = @import("../../one_rtt.zig");

test "QUIC STREAM retransmits full packets after packet number width grows" {
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const client_cid = [_]u8{0x11} ** 8;
    const server_cid = [_]u8{0x22} ** 8;
    const client_keys = quic.protection.deriveAes128Keys([_]u8{0x31} ** quic.protection.secret_len);
    const server_keys = quic.protection.deriveAes128Keys([_]u8{0x32} ** quic.protection.secret_len);
    for ([_]u64{ 128, 32768, 8388608 }) |next_number| {
        var server_endpoint = try quic.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .max_datagram_size = 1280, .enable_gso_send = false, .enable_gro_receive = false });
        defer server_endpoint.deinit();
        var client_endpoint = try quic.runtime.Endpoint.bind(allocator, io, .{ .ip4 = .loopback(0) }, .{ .max_datagram_size = 1280, .enable_gso_send = false, .enable_gro_receive = false });
        defer client_endpoint.deinit();
        var client = try one_rtt.Connection.init(&client_endpoint, .{
            .peer = server_endpoint.address(),
            .send_keys = client_keys,
            .receive_keys = server_keys,
            .local_connection_id = &client_cid,
            .peer_connection_id = &server_cid,
            .max_datagram_size = 1280,
            .enable_pacing = false,
            .initial_send_max_streams_bidi = 1,
        });
        defer client.deinit();
        var server = try one_rtt.Connection.init(&server_endpoint, .{
            .peer = client_endpoint.address(),
            .send_keys = server_keys,
            .receive_keys = client_keys,
            .local_connection_id = &server_cid,
            .peer_connection_id = &client_cid,
            .local_endpoint = .server,
            .max_datagram_size = 1280,
            .enable_pacing = false,
            .initial_receive_max_streams_bidi = 1,
        });
        defer server.deinit();
        try std.testing.expectEqual(@as(u64, 0), try client.openStream());
        var body: [2048]u8 = undefined;
        for (&body, 0..) |*b, i| b.* = @truncate(i * 17 + 3);
        var committed: usize = 0;
        try client.sendStreamWithTimeout(0, 0, &body, false, &committed, .fromSeconds(1));
        try std.testing.expectEqual(body.len, committed);
        var first = try server_endpoint.receiveBytes();
        defer first.deinit(allocator);
        var second = try server_endpoint.receiveBytes();
        defer second.deinit(allocator);
        // Simulate a lost flight, then valid skipped packet numbers that need
        // two, three or four bytes before any acknowledgment reaches sender.
        client.path0.space.next_packet_number = next_number;
        try std.testing.expect(try client.retransmitPtoAt(1_000_000));
        var received = try server.receivePacket();
        defer received.deinit(allocator);
        try std.testing.expectEqual(next_number, received.packet.packet_number);
        const parsed = try quic.parseFrame(received.packet.payload);
        switch (parsed.frame) {
            .stream => |stream| {
                try std.testing.expectEqual(@as(u64, 0), stream.offset);
                try std.testing.expect(stream.data.len >= 1200);
                try std.testing.expectEqualSlices(u8, body[0..stream.data.len], stream.data);
            },
            else => return error.ExpectedStream,
        }
    }
}
