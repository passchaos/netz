const std = @import("std");
const runtime = @import("mod.zig");
const net_runtime = @import("../../runtime.zig");
const crypto = @import("../crypto/mod.zig");
const wire = @import("../wire.zig");
const psk = [_]u8{0x42} ** 32;
test "ACKs remain authenticated with optional FEC protection" {
    var backend = try net_runtime.Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    inline for (.{ false, true }) |protect| {
        const parameters: @import("../handshake/mod.zig").wire.Parameters = .{ .fec_data = 3, .fec_parity = 2, .ack_threshold = 1, .ack_delay_ms = 0 };
        var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = parameters, .fec_protect_acks = protect });
        defer endpoint.deinit();
        const peer = try endpoint.impl.create(42, endpoint.address(), psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, false);
        var receiver = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, .aes_256_gcm, .server, .{});
        defer receiver.deinit();
        var packet: [wire.overhead + 1]u8 = undefined;
        (wire.Header{ .conv = 42, .command = .push, .window = 256, .length = 1 }).encode(packet[0..wire.overhead]);
        packet[wire.overhead] = 1;
        try peer.session.inputAt(&packet, 100);
        var idle: std.Io.Event = .unset;
        const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(1) });
        const result = endpoint.impl.socket.receiveWake(endpoint.impl.rx, deadline, &idle);
        const opened = try receiver.open(endpoint.impl.plain, result.packet.?.data);
        try std.testing.expectEqual(if (protect) crypto.wire.Kind.data_fec else crypto.wire.Kind.data, opened.header.kind);
        const bytes = if (protect) try @import("../fec/mod.zig").packet.dataPayload(opened.bytes[@import("../fec/mod.zig").packet.header_size..]) else opened.bytes;
        try std.testing.expectEqual(wire.Command.ack, (try wire.Header.decode(bytes)).command);
    }
}
