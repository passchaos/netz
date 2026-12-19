//! A fully acknowledged partial FEC group has no remaining recovery work.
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

test "acknowledged reliable partial FEC group seals with one retention-releasing parity" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const io = backend.io();
    var options = support.options(true, true, false);
    options.parameters.ack_threshold = 1;
    options.parameters.ack_delay_ms = 0;
    options.fec_policy.max_group_age_ms = 50;
    var pair = try support.Pair.init(io, options);
    defer pair.deinit();
    Count.base = io.vtable;
    Count.fec_packets = 0;
    var table = io.vtable.*;
    table.netSend = Count.send;
    pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &table };
    _ = try pair.outgoing.sendWithTimeout("acked", .fromSeconds(1));
    var bytes: [5]u8 = undefined;
    try support.read(&pair.incoming, &bytes);
    try std.testing.expectEqualStrings("acked", &bytes);
    const deadline = @import("../types.zig").deadline(io, .fromSeconds(1));
    while (true) {
        var guard = pair.client.impl.lock();
        const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
        const pending = peer.session.pendingSend();
        guard.unlock();
        if (pending == 0) break;
        _ = try pair.client.poll(deadline);
    }
    try std.testing.expectEqual(@as(usize, 1), Count.fec_packets);
    const until = @import("../types.zig").deadline(io, .fromMilliseconds(80));
    while (true) _ = pair.client.poll(until) catch |err| switch (err) {
        error.Timeout => break,
        else => return err,
    };
    try std.testing.expectEqual(@as(usize, 2), Count.fec_packets);
}
