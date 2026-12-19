//! Single-message FEC output must commit systematic data before emitting parity.
const std = @import("std");
const builtin = @import("builtin");
const runtime = @import("../mod.zig");
const Peer = @import("../peer.zig").Peer;
const Output = @import("../../session.zig").Output;
const fec = @import("../../fec/mod.zig");
const crypto = @import("../../crypto/mod.zig");
const Backend = @import("../../../runtime.zig").Backend;

test "small single-peer write commits systematic FEC data before parity output" {
    if (comptime builtin.os.tag != .linux) return error.SkipZigTest;
    var backend = try Backend.initWithExecutors(std.testing.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const remote = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer remote.close(io);
    const psk = [_]u8{0x42} ** 32;
    const parameters: @import("../../handshake/wire.zig").Parameters = .{ .fec_data = 1, .fec_parity = 2 };
    var endpoint = try runtime.Endpoint.bind(std.testing.allocator, io, .{ .ip4 = .loopback(0) }, .{ .psk = psk, .parameters = parameters });
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, remote.address, psk, [_]u8{1} ** 32, [_]u8{2} ** 32, parameters, parameters, false);
    const Observer = struct {
        peer: *Peer,
        original: Output,
        parity_calls: usize = 0,
        fn send(context: ?*anyopaque, bytes: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            const header = try fec.packet.Header.decode(bytes);
            if (header.index >= header.data) {
                // This observes the actual successful socket accounting while
                // the encoder is still producing this write's parity.
                try std.testing.expect(self.peer.owner.stats.sent_datagrams >= 1);
                try std.testing.expectEqual(@as(usize, 0), self.peer.owner.tx_queue.?.count);
                self.parity_calls += 1;
            }
            try self.original.send(self.original.context, bytes);
        }
    };
    var observer: Observer = .{ .peer = peer, .original = peer.encoder.?.output };
    peer.encoder.?.output = .{ .context = &observer, .send = Observer.send };
    var connection: runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = peer.instance };
    const payload = "prompt systematic data";
    try std.testing.expectEqual(payload.len, try connection.sendWithTimeout(payload, .fromSeconds(1)));
    try std.testing.expectEqual(@as(usize, 2), observer.parity_calls);
    try std.testing.expectEqual(@as(u64, 3), endpoint.stats().sent_datagrams);
    var keys = try crypto.Context.init(psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, .aes_256_gcm, .server, .{});
    defer keys.deinit();
    var encrypted: [1280]u8 = undefined;
    var plain: [1280]u8 = undefined;
    for (0..3) |index| {
        const received = try remote.receive(io, &encrypted);
        const opened = try keys.open(&plain, received.data);
        try std.testing.expectEqual(crypto.wire.Kind.data_fec, opened.header.kind);
        try std.testing.expectEqual(@as(u8, @intCast(index)), (try fec.packet.Header.decode(opened.bytes)).index);
    }
}
