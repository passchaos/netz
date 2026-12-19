//! Authenticated delivery and receiver feedback qualify a short-RTT group.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");
const policy = @import("../../fec/policy.zig");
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
test "authenticated clean short RTT spaces partial parity within the original retention budget" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    const options = support.options(true, false, false);
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    var connection: support.runtime.Connection = .{ .owner = endpoint.impl, .id = 42, .instance = peer.instance };
    Count.base = io.vtable;
    Count.fec_packets = 0;
    var table = io.vtable.*;
    table.netSend = Count.send;
    endpoint.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    peer.session.rtt_sampled = true;
    peer.session.smoothed_rtt = 2;
    peer.session.rtt_variance = 1;
    const state = policy.state(peer.encoder.?.frame);
    state.link = .{ .clean = 32, .last_ack_at = @truncate(endpoint.impl.operation_now_ms) };
    state.feedback = .{ .reported = true, .probe_at = @truncate(endpoint.impl.operation_now_ms) };
    _ = try connection.sendWithTimeout("x", .fromSeconds(1));
    const first: u64 = peer.encoder.?.first_at.?;
    try peer.tick(first + 5);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try std.testing.expectEqual(@as(u32, @truncate(first + 9)), peer.encoder.?.check(@truncate(first + 5)).?);
    try peer.tick(first + 8);
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
    try peer.tick(first + 9);
    try std.testing.expectEqual(@as(usize, 3), Count.fec_packets);
    try std.testing.expect(peer.encoder.?.check(@truncate(first + 9)) == null);
}
