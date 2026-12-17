//! Real UDP timer output must separate the first recovery parity from its tail.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");

const Count = struct {
    var base: *const std.Io.VTable = undefined;
    var fec_packets: usize = 0;
    fn send(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        for (messages) |m| {
            if (crypto.wire.Header.decode(m.data_ptr[0..m.data_len])) |h| {
                if (h.kind == .data_fec) fec_packets += 1;
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};

test "authenticated runtime retains prompt parity and spaces the remaining recovery record" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options = support.options(true, false, false);
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const p = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = p.instance };
    Count.base = io.vtable;
    Count.fec_packets = 0;
    var table = io.vtable.*;
    table.netSend = Count.send;
    endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    p.session.rtt_sampled = true;
    p.session.smoothed_rtt = 20;
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = p.encoder.?.first_at.?;
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    try p.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(u32, @truncate(first + 25)), p.encoder.?.check(@truncate(first + 5)).?);
    try p.tick(first + 24);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try p.tick(first + 25);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expectEqual(@as(usize, 0), p.encoder.?.count);
}
