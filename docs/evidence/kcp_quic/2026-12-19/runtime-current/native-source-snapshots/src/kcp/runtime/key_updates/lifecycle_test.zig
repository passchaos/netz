//! Key-confirmation waits retain caller deadlines and exact peer lifetimes.
const std = @import("std");
const support = @import("../rates/test_support.zig");
const crypto = @import("../../crypto/mod.zig");

const DropConfirmations = struct {
    var base: *const std.Io.VTable = undefined;
    var probes: std.atomic.Value(u32) = .init(0);
    fn client(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                if (header.kind == .ping and header.epoch == 1) _ = probes.fetchAdd(1, .release);
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
    fn server(userdata: ?*anyopaque, handle: std.Io.net.Socket.Handle, messages: []std.Io.net.OutgoingMessage, flags: std.Io.net.SendFlags) struct { ?std.Io.net.Socket.SendError, usize } {
        if (messages.len == 1) {
            const bytes = messages[0].data_ptr[0..messages[0].data_len];
            if (crypto.wire.Header.decode(bytes)) |header| {
                // Close also emits window control. Suppress its implicit key
                // confirmation so the close packet itself interrupts the wait.
                if (header.seen_epoch == 1 and header.kind != .close) return .{ null, 1 };
            } else |_| {}
        }
        return base.netSend(userdata, handle, messages, flags);
    }
};

fn blockedSend(conn: *support.runtime.Connection) anyerror!void {
    try conn.sendDatagramWithTimeout("unsent", .fromSeconds(3));
}

test "OOB confirmation wait respects timeout cancellation abort shutdown and remote close" {
    for ([_]support.runtime.NotificationPolicy{ .broadcast, .per_connection }) |policy| {
        for (0..5) |mode| {
            var backend = try support.Backend.initWithExecutors(support.allocator, 1);
            defer backend.deinit();
            const io = backend.io();
            var options = support.options(false, true, true);
            options.notification_policy = policy;
            var pair = try support.Pair.init(io, options);
            defer pair.deinit();
            DropConfirmations.base = io.vtable;
            DropConfirmations.probes.store(0, .release);
            var client_table = io.vtable.*;
            client_table.netSend = DropConfirmations.client;
            var server_table = io.vtable.*;
            server_table.netSend = DropConfirmations.server;
            pair.client.impl.socket.io = .{ .userdata = io.userdata, .vtable = &client_table };
            pair.server.impl.socket.io = .{ .userdata = io.userdata, .vtable = &server_table };
            {
                var guard = pair.client.impl.lock();
                defer guard.unlock();
                const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
                peer.keys.limits.packets = 4;
                peer.keys.epoch_packets = 4;
            }
            for (0..2) |_| try pair.outgoing.sendDatagramWithTimeout("sent", .fromSeconds(1));
            var bytes: [8]u8 = undefined;
            for (0..2) |_| {
                const count = try pair.incoming.readDatagramWithTimeout(&bytes, .fromSeconds(1));
                try std.testing.expectEqualStrings("sent", bytes[0..count]);
            }
            if (mode == 0) {
                const started = std.Io.Clock.awake.now(io).nanoseconds;
                try std.testing.expectError(error.Timeout, pair.outgoing.sendDatagramWithTimeout("unsent", .fromMilliseconds(30)));
                try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started < std.time.ns_per_s);
            } else {
                const previous = DropConfirmations.probes.load(.acquire);
                var sending = try std.Io.concurrent(io, blockedSend, .{&pair.outgoing});
                defer sending.cancel(io) catch {};
                const deadline = @import("../types.zig").deadline(io, .fromSeconds(1));
                while (DropConfirmations.probes.load(.acquire) == previous) {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= deadline.raw.nanoseconds) return error.SendNeverWaited;
                    try std.Io.sleep(io, .fromMilliseconds(1), .awake);
                }
                const started = std.Io.Clock.awake.now(io).nanoseconds;
                switch (mode) {
                    1 => try std.testing.expectError(error.Canceled, sending.cancel(io)),
                    2 => {
                        pair.outgoing.abort();
                        try std.testing.expectError(error.ConnectionClosed, sending.await(io));
                    },
                    3 => {
                        pair.client.shutdown();
                        try std.testing.expectError(error.EndpointClosed, sending.await(io));
                    },
                    else => {
                        try pair.incoming.closeWithTimeout(.fromSeconds(1));
                        try std.testing.expectError(error.ConnectionClosed, sending.await(io));
                    },
                }
                try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - started < std.time.ns_per_s);
            }
            try std.testing.expectEqual(@as(u64, 2), pair.client.stats().sent_oob);
            try std.testing.expectEqual(@as(u64, 2), pair.server.stats().received_oob);
            // An interrupted wait cannot deliver the pending application message.
            var guard = pair.server.impl.lock();
            defer guard.unlock();
            if (pair.server.impl.peers.get(pair.incoming.id)) |peer|
                try std.testing.expectEqual(@as(usize, 0), peer.datagrams.?.len);
        }
    }
}
