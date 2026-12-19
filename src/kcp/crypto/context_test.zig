const std = @import("std");
const crypto = @import("mod.zig");
const psk = [_]u8{0x42} ** 32;
const client_nonce = [_]u8{0x11} ** 32;
const server_nonce = [_]u8{0x22} ** 32;
fn context(suite: crypto.Suite, role: crypto.Role, limits: crypto.Limits) !crypto.Context {
    return crypto.Context.init(psk, client_nonce, server_nonce, 42, suite, role, limits);
}

test "all suites authenticate routing and payload and reject replay" {
    inline for (std.meta.tags(crypto.Suite)) |suite| {
        var client = try context(suite, .client, .{});
        defer client.deinit();
        var server = try context(suite, .server, .{});
        defer server.deinit();
        var packet: [128]u8 = undefined;
        const bytes = try client.seal(&packet, .data, "hello");
        var out: [64]u8 = undefined;
        const opened = try server.open(&out, bytes);
        try std.testing.expectEqualStrings("hello", opened.bytes);
        try std.testing.expectError(error.Replay, server.open(&out, bytes));
        const reply = try server.seal(&packet, .ping, "reply");
        try std.testing.expectEqualStrings("reply", (try client.open(&out, reply)).bytes);
    }
}
test "tampering does not advance replay or key state" {
    var client = try context(.aes_256_gcm, .client, .{});
    defer client.deinit();
    var server = try context(.aes_256_gcm, .server, .{});
    defer server.deinit();
    var packet: [128]u8 = undefined;
    const bytes = try client.seal(&packet, .data, "secret");
    var original: [128]u8 = undefined;
    @memcpy(original[0..bytes.len], bytes);
    var out: [64]u8 = undefined;
    for (0..bytes.len) |index| {
        @memcpy(packet[0..bytes.len], original[0..bytes.len]);
        packet[index] ^= 1;
        if (server.open(&out, packet[0..bytes.len])) |_| return error.AcceptedTamper else |_| {}
        try std.testing.expectEqual(@as(?u64, null), server.replay.last);
        try std.testing.expectEqual(@as(u16, 0), server.rx.epoch);
    }
    try std.testing.expectEqualStrings("secret", (try server.open(&out, original[0..bytes.len])).bytes);
}
test "direction transcript and connection isolate traffic keys" {
    var client = try context(.chacha20_poly1305, .client, .{});
    defer client.deinit();
    var reflected = try context(.chacha20_poly1305, .client, .{});
    defer reflected.deinit();
    var changed = try crypto.Context.init(psk, client_nonce, [_]u8{0x33} ** 32, 42, .chacha20_poly1305, .server, .{});
    defer changed.deinit();
    var packet: [128]u8 = undefined;
    const bytes = try client.seal(&packet, .data, "data");
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, reflected.open(&out, bytes));
    try std.testing.expectError(error.AuthenticationFailed, changed.open(&out, bytes));
    changed.connection_id = 43;
    try std.testing.expectError(error.InvalidPacket, changed.open(&out, bytes));
}
test "key updates retain reordered previous packets and require confirmation" {
    var client = try context(.aes_128_gcm, .client, .{ .packets = 1 });
    defer client.deinit();
    var server = try context(.aes_128_gcm, .server, .{});
    defer server.deinit();
    var old: [128]u8 = undefined;
    const original = try client.seal(&old, .data, "old");
    var packet: [128]u8 = undefined;
    const newer = try client.seal(&packet, .data, "new");
    var out: [64]u8 = undefined;
    const opened = try server.open(&out, newer);
    try std.testing.expect(opened.key_updated);
    try std.testing.expectEqual(@as(u16, 1), server.rx.epoch);
    try std.testing.expectEqualStrings("old", (try server.open(&out, original)).bytes);
    try std.testing.expectError(error.KeyUpdatePending, client.seal(&packet, .data, "wait"));
    const ack = try server.seal(&packet, .ping, "");
    _ = try client.open(&out, ack);
    const next = try client.seal(&packet, .data, "next");
    _ = try server.open(&out, next);
    try std.testing.expectEqual(@as(u16, 2), server.rx.epoch);
}

test "replayed key probes verify every suite without advancing replay or key confirmation" {
    inline for (std.meta.tags(crypto.Suite)) |suite| {
        var client = try context(suite, .client, .{ .packets = 1 });
        defer client.deinit();
        var server = try context(suite, .server, .{});
        defer server.deinit();
        var first: [64]u8 = undefined;
        _ = try client.seal(&first, .data, "old");
        var probe: [crypto.wire.overhead]u8 = undefined;
        const packet = try client.seal(&probe, .ping, &.{});
        try std.testing.expectError(error.InvalidPacket, server.verifyReplayedPing(packet));
        var out: [1]u8 = undefined;
        _ = try server.open(&out, packet);
        const replay = server.replay;
        const rx_epoch = server.rx.epoch;
        const confirmation = server.confirmed_tx_epoch;
        try server.verifyReplayedPing(packet);
        try std.testing.expectEqualDeep(replay, server.replay);
        try std.testing.expectEqual(rx_epoch, server.rx.epoch);
        try std.testing.expectEqual(confirmation, server.confirmed_tx_epoch);
        probe[probe.len - 1] ^= 1;
        try std.testing.expectError(error.AuthenticationFailed, server.verifyReplayedPing(&probe));
        try std.testing.expectEqualDeep(replay, server.replay);
        try std.testing.expectEqual(@as(u64, 1), server.authentication_failures);
        server.limits.authentication_failures = 1;
        try std.testing.expectError(error.AuthenticationLimitExceeded, server.verifyReplayedPing(&probe));
    }
}
test "replay confirmation rejects application data, epoch zero and wrong routing" {
    var client = try context(.aes_256_gcm, .client, .{});
    defer client.deinit();
    var server = try context(.aes_256_gcm, .server, .{});
    defer server.deinit();
    var packet: [64]u8 = undefined;
    var out: [32]u8 = undefined;
    const data = try client.seal(&packet, .data, "x");
    _ = try server.open(&out, data);
    try std.testing.expectError(error.InvalidPacket, server.verifyReplayedPing(data));
    const ping = try client.seal(&packet, .ping, &.{});
    _ = try server.open(&out, ping);
    try std.testing.expectError(error.InvalidPacket, server.verifyReplayedPing(ping));
    var header = try crypto.wire.Header.decode(ping);
    header.epoch = 1;
    header.connection_id = 99;
    header.encode(packet[0..crypto.wire.size]);
    try std.testing.expectError(error.InvalidPacket, server.verifyReplayedPing(packet[0..ping.len]));
}
test "failed seal preserves counters and packet counter cannot wrap" {
    var client = try context(.aes_128_gcm, .client, .{});
    defer client.deinit();
    var short: [1]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, client.seal(&short, .data, "x"));
    try std.testing.expectEqual(@as(u64, 0), client.next_packet_number);
    client.next_packet_number = std.math.maxInt(u64);
    var packet: [64]u8 = undefined;
    try std.testing.expectError(error.PacketCounterExhausted, client.seal(&packet, .data, "x"));
    try std.testing.expectError(error.InvalidLimits, context(.aes_128_gcm, .client, .{ .packets = 0 }));
}

test "authentication budget is bounded without accepting failed packets" {
    var client = try context(.aes_128_gcm, .client, .{});
    defer client.deinit();
    var server = try context(.aes_128_gcm, .server, .{ .authentication_failures = 2 });
    defer server.deinit();
    var packet: [64]u8 = undefined;
    const bytes = try client.seal(&packet, .data, "x");
    packet[bytes.len - 1] ^= 1;
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.AuthenticationFailed, server.open(&out, bytes));
    try std.testing.expectError(error.AuthenticationFailed, server.open(&out, bytes));
    try std.testing.expectEqual(@as(u64, 2), server.authentication_failures);
    try std.testing.expectEqual(@as(?u64, null), server.replay.last);
    try std.testing.expectError(error.AuthenticationLimitExceeded, server.open(&out, bytes));
}

const Vector = struct { suite: u8, compact: bool = false, mtu_capacity: bool = false, client: []const u8, server: []const u8, packet: []const u8 };
test "complete packet and traffic secrets match independent Go vectors" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice([]Vector, allocator, @embedFile("fixtures/packets.json"), .{});
    defer parsed.deinit();
    for (parsed.value) |vector| {
        const suite: crypto.Suite = switch (vector.suite) {
            1 => .aes_128_gcm,
            2 => .aes_256_gcm,
            3 => .chacha20_poly1305,
            else => return error.InvalidFixture,
        };
        var client = try context(suite, .client, .{});
        defer client.deinit();
        client.compact_tx = vector.compact or vector.mtu_capacity;
        client.capacity_tx = vector.compact and vector.mtu_capacity;
        var expected_secret: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_secret, vector.client);
        try std.testing.expectEqualSlices(u8, &expected_secret, &client.tx.secret);
        _ = try std.fmt.hexToBytes(&expected_secret, vector.server);
        try std.testing.expectEqualSlices(u8, &expected_secret, &client.rx.secret);
        var packet: [128]u8 = undefined;
        const bytes = if (vector.mtu_capacity and !vector.compact)
            try client.sealMtuCapability(&packet, .connect_ack, &@import("../runtime/capability.zig").marker)
        else
            try client.seal(&packet, .data, "packet fixture");
        var expected: [128]u8 = undefined;
        const decoded = try std.fmt.hexToBytes(&expected, vector.packet);
        try std.testing.expectEqualSlices(u8, decoded, bytes);
    }
}
test "capacity declaration requires prior compact confirmation and preserves failed seal state" {
    var client = try context(.aes_256_gcm, .client, .{});
    defer client.deinit();
    var packet: [128]u8 = undefined;
    const marker = @import("../runtime/capability.zig").marker;
    try std.testing.expectError(error.CompactNotNegotiated, client.sealMtuCapability(&packet, .connect_ack, &marker));
    try std.testing.expectEqual(@as(u64, 0), client.next_packet_number);
    const initial = try client.seal(&packet, .connect_ack, &marker);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, initial[24..28], .little));
    try std.testing.expect(!(try crypto.wire.Header.decode(initial)).mtu_capacity);
}
test "extended compact capacity bit is authenticated without changing overhead or nonce" {
    inline for (std.meta.tags(crypto.Suite)) |suite| {
        var client = try context(suite, .client, .{});
        defer client.deinit();
        var server = try context(suite, .server, .{});
        defer server.deinit();
        client.compact_tx = true;
        client.capacity_tx = true;
        var packet: [128]u8 = undefined;
        const bytes = try client.seal(&packet, .data, "capacity");
        try std.testing.expectEqual(@as(usize, crypto.wire.compact_overhead + 8), bytes.len);
        try std.testing.expectEqual(@as(?usize, crypto.wire.compact_overhead), crypto.wire.overheadOf(bytes));
        const header = try crypto.wire.Header.decode(bytes);
        try std.testing.expect(header.compact and header.mtu_capacity);
        try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 12), &header.nonce());
        var altered: [128]u8 = undefined;
        @memcpy(altered[0..bytes.len], bytes);
        altered[0] ^= 0x40;
        var plain: [64]u8 = undefined;
        try std.testing.expectError(error.AuthenticationFailed, server.open(&plain, altered[0..bytes.len]));
        try std.testing.expectEqual(@as(?u64, null), server.replay.last);
        const opened = try server.open(&plain, bytes);
        try std.testing.expect(opened.header.mtu_capacity);
        try std.testing.expectEqualStrings("capacity", opened.bytes);
        try std.testing.expectError(error.Replay, server.open(&plain, bytes));
    }
}
test "MTU capacity advertisement is authenticated and retains legacy nonce and epoch values" {
    var legacy_header: [crypto.wire.overhead]u8 = @splat(0);
    const advertised: crypto.wire.Header = .{ .kind = .pong, .connection_id = 42, .epoch = 11, .packet_number = 33, .seen_epoch = std.math.maxInt(u16), .mtu_capacity = true };
    advertised.encode(legacy_header[0..crypto.wire.size]);
    const decoded = try crypto.wire.Header.decode(&legacy_header);
    try std.testing.expect(decoded.mtu_capacity and !decoded.compact);
    try std.testing.expectEqual(advertised.seen_epoch, decoded.seen_epoch);
    try std.testing.expectEqualSlices(u8, &advertised.nonce(), &decoded.nonce());
    inline for (std.meta.tags(crypto.Suite)) |suite| {
        var client = try context(suite, .client, .{});
        defer client.deinit();
        var server = try context(suite, .server, .{});
        defer server.deinit();
        client.compact_tx = true;
        var packet: [128]u8 = undefined;
        const marker = @import("../runtime/capability.zig").marker;
        const bytes = try client.sealMtuCapability(&packet, .connect_ack, &marker);
        const header = try crypto.wire.Header.decode(bytes);
        try std.testing.expect(!header.compact and header.mtu_capacity);
        try std.testing.expectEqual(@as(u16, 0), header.epoch);
        try std.testing.expectEqual(@as(u16, 0), header.seen_epoch);
        try std.testing.expectEqualSlices(u8, &([_]u8{0} ** 12), &header.nonce());
        // The old native decoder keeps the low half of the legacy u32 field.
        try std.testing.expectEqual(header.seen_epoch, @as(u16, @truncate(std.mem.readInt(u32, bytes[24..28], .little))));
        var tampered: [128]u8 = undefined;
        @memcpy(tampered[0..bytes.len], bytes);
        tampered[26] ^= 1;
        var plain: [64]u8 = undefined;
        try std.testing.expectError(error.AuthenticationFailed, server.open(&plain, tampered[0..bytes.len]));
        try std.testing.expectEqual(@as(?u64, null), server.replay.last);
        const opened = try server.open(&plain, bytes);
        try std.testing.expect(opened.header.mtu_capacity);
        try std.testing.expectEqualSlices(u8, &marker, opened.bytes);
        const data = try client.seal(&packet, .data, "compact data");
        const compact = try crypto.wire.Header.decode(data);
        try std.testing.expect(compact.compact and !compact.mtu_capacity);
        const number = client.next_packet_number;
        try std.testing.expectError(error.InvalidPacket, client.sealMtuCapability(&packet, .data, "invalid"));
        try std.testing.expectEqual(number, client.next_packet_number);
    }
}
test "short output and unavailable key epoch preserve receive state" {
    var client = try context(.aes_128_gcm, .client, .{});
    defer client.deinit();
    var server = try context(.aes_128_gcm, .server, .{});
    defer server.deinit();
    var packet: [128]u8 = undefined;
    const first = try client.seal(&packet, .data, "data");
    var short: [1]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, server.open(&short, first));
    try std.testing.expectEqual(@as(?u64, null), server.replay.last);
    try client.updateKeys();
    client.confirmed_tx_epoch = 1;
    try client.updateKeys();
    const skipped = try client.seal(&packet, .data, "data");
    var out: [64]u8 = undefined;
    try std.testing.expectError(error.KeyEpochUnavailable, server.open(&out, skipped));
    try std.testing.expectEqual(@as(u16, 0), server.rx.epoch);
    try std.testing.expectEqual(@as(?u64, null), server.replay.last);
}
test "compact headers authenticate every suite with replay and key updates" {
    inline for (std.meta.tags(crypto.Suite)) |suite| {
        for ([_]bool{ false, true }) |capacity| {
            var client = try context(suite, .client, .{ .packets = 1 });
            defer client.deinit();
            var server = try context(suite, .server, .{});
            defer server.deinit();
            client.compact_tx = true;
            server.compact_tx = true;
            client.capacity_tx = capacity;
            server.capacity_tx = capacity;
            var packet: [128]u8 = undefined;
            const bytes = try client.seal(&packet, .data, "compact");
            try std.testing.expectEqual(crypto.wire.compact_overhead + "compact".len, bytes.len);
            try std.testing.expect((try crypto.wire.Header.decode(bytes)).compact);
            try std.testing.expectEqual(capacity, (try crypto.wire.Header.decode(bytes)).mtu_capacity);
            var out: [64]u8 = undefined;
            var tampered: [128]u8 = undefined;
            @memcpy(tampered[0..bytes.len], bytes);
            tampered[bytes.len - 1] ^= 1;
            try std.testing.expectError(error.AuthenticationFailed, server.open(&out, tampered[0..bytes.len]));
            try std.testing.expectEqual(@as(?u64, null), server.replay.last);
            try std.testing.expectEqualStrings("compact", (try server.open(&out, bytes)).bytes);
            try std.testing.expectError(error.Replay, server.open(&out, bytes));
            const newer = try client.seal(&packet, .data, "next epoch");
            try std.testing.expectEqual(@as(u16, 1), (try crypto.wire.Header.decode(newer)).epoch);
            const opened = try server.open(&out, newer);
            try std.testing.expect(opened.key_updated);
            try std.testing.expectEqual(capacity, opened.header.mtu_capacity);
            try std.testing.expectEqualStrings("next epoch", opened.bytes);
            const confirmation = try server.seal(&packet, .ping, &.{});
            _ = try client.open(&out, confirmation);
            try std.testing.expectEqual(@as(u16, 1), client.confirmed_tx_epoch);
        }
    }
}
test "compact headers fall back to legacy format when identifier or counter exceeds 48 bits" {
    var client = try crypto.Context.init(psk, client_nonce, server_nonce, crypto.wire.connection_id_limit, .aes_256_gcm, .client, .{});
    defer client.deinit();
    var server = try crypto.Context.init(psk, client_nonce, server_nonce, crypto.wire.connection_id_limit, .aes_256_gcm, .server, .{});
    defer server.deinit();
    client.compact_tx = true;
    var packet: [128]u8 = undefined;
    const legacy = try client.seal(&packet, .data, "legacy");
    try std.testing.expectEqual(crypto.wire.overhead + "legacy".len, legacy.len);
    try std.testing.expect(!(try crypto.wire.Header.decode(legacy)).compact);
    var out: [64]u8 = undefined;
    try std.testing.expectEqualStrings("legacy", (try server.open(&out, legacy)).bytes);
    var limited = try context(.aes_256_gcm, .client, .{});
    defer limited.deinit();
    var peer = try context(.aes_256_gcm, .server, .{});
    defer peer.deinit();
    limited.compact_tx = true;
    limited.next_packet_number = crypto.wire.packet_limit;
    const overflow = try limited.seal(&packet, .data, "counter");
    try std.testing.expectEqual(crypto.wire.overhead + "counter".len, overflow.len);
    try std.testing.expect(!(try crypto.wire.Header.decode(overflow)).compact);
    try std.testing.expectEqualStrings("counter", (try peer.open(&out, overflow)).bytes);
}
