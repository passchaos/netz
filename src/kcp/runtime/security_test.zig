//! Real authenticated UDP delivery and tamper rejection for every AEAD suite.
const std = @import("std");
const support = @import("rates/test_support.zig");
const crypto = @import("../crypto/mod.zig");
const types = @import("types.zig");

test "real authenticated UDP delivers every AEAD suite with FEC on and off and rejects tampering" {
    inline for ([_]crypto.Suite{ .aes_128_gcm, .aes_256_gcm, .chacha20_poly1305 }) |suite| {
        inline for ([_]bool{ false, true }) |protected| {
            var backend = try support.Backend.initWithExecutors(support.allocator, 1);
            defer backend.deinit();
            const io = backend.io();
            var options = support.options(protected, true, true);
            options.parameters.suite = suite;
            var pair = try support.Pair.init(io, options);
            defer pair.deinit();
            _ = try pair.outgoing.sendWithTimeout("suite-stream", .fromSeconds(2));
            var out: [32]u8 = undefined;
            try support.read(&pair.incoming, out[0.."suite-stream".len]);
            try std.testing.expectEqualStrings("suite-stream", out[0.."suite-stream".len]);
            try pair.outgoing.sendDatagramWithTimeout("suite-oob", .fromSeconds(2));
            const n = try pair.incoming.readDatagramWithTimeout(&out, .fromSeconds(2));
            try std.testing.expectEqualStrings("suite-oob", out[0..n]);

            var packet: [1280]u8 = undefined;
            const length = blk: {
                var guard = pair.client.impl.lock();
                defer guard.unlock();
                const peer = try pair.client.impl.peerInstance(pair.outgoing.id, pair.outgoing.instance);
                break :blk (try peer.keys.seal(&packet, .data, "tampered")).len;
            };
            packet[length - 1] ^= 1;
            const before = pair.server.stats().authentication_failures;
            try pair.client.impl.socket.send(pair.server.address(), packet[0..length], types.deadline(io, .fromSeconds(2)));
            const until = types.deadline(io, .fromSeconds(2));
            while (pair.server.stats().authentication_failures == before) {
                if (types.nowNs(io) >= until.raw.nanoseconds) return error.TamperAccepted;
                _ = try pair.server.impl.poll(until);
            }
            _ = try pair.incoming.sendWithTimeout("suite-after-tamper", .fromSeconds(2));
            try support.read(&pair.outgoing, out[0.."suite-after-tamper".len]);
            try std.testing.expectEqualStrings("suite-after-tamper", out[0.."suite-after-tamper".len]);
        }
    }
}
