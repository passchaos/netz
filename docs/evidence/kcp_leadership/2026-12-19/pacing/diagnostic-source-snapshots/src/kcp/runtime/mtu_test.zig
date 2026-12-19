const std = @import("std");
const support = @import("rates/test_support.zig");
const mtu = @import("mtu.zig");
const crypto = @import("../crypto/mod.zig");
const fec = @import("../fec/mod.zig");
const Parameters = @import("../handshake/wire.zig").Parameters;

test "legacy and compact budgets exactly bound FEC and plain authenticated packets" {
    for ([_]u16{ 256, 1280, 9000, 65507 }) |physical| {
        for ([_]bool{ false, true }) |protected| {
            const local: Parameters = .{ .mtu = physical, .fec_data = if (protected) 3 else 0, .fec_parity = if (protected) 2 else 0 };
            var remote = local;
            remote.mtu = 65507;
            const limits = mtu.budget(local, remote);
            const extra: usize = if (protected) fec.packet.overhead else 0;
            try std.testing.expectEqual(@as(usize, physical), limits.legacy + crypto.wire.overhead + extra);
            try std.testing.expectEqual(@as(usize, physical), limits.capacity + crypto.wire.compact_overhead + extra);
            try std.testing.expectEqual(@as(u16, crypto.wire.size - crypto.wire.compact_size), limits.capacity - limits.legacy);
        }
    }
}
test "peer reserves capacity while legacy markers high IDs and counters retain the old limit" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    for ([_]bool{ false, true }) |protected| {
        const options = support.options(protected, true, false);
        var endpoint = try support.runtime.Endpoint.bind(support.allocator, backend.io(), .{ .ip4 = .loopback(0) }, options);
        defer endpoint.deinit();
        const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
        const limits = mtu.budget(peer.local, peer.remote);
        try std.testing.expectEqual(@as(u32, limits.legacy), peer.session.config.mtu);
        try std.testing.expectEqual(@as(usize, limits.capacity), peer.session.packet_buffer.len);
        try std.testing.expectEqual(@as(usize, limits.capacity), peer.pending.len);
        if (protected) {
            try std.testing.expectEqual(limits.capacity, peer.encoder.?.config.max_payload);
            try std.testing.expectEqual(limits.capacity, peer.decoder.?.config.max_payload);
        }
        const storage = peer.session.packet_buffer.ptr;
        try mtu.promote(peer, true);
        try std.testing.expectEqual(@as(u32, limits.legacy), peer.session.config.mtu);
        peer.keys.compact_tx = true;
        try mtu.promote(peer, false);
        try std.testing.expectEqual(@as(u32, if (protected) limits.legacy else limits.capacity), peer.session.config.mtu);
        try mtu.promote(peer, true);
        try std.testing.expectEqual(@as(u32, limits.capacity), peer.session.config.mtu);
        try std.testing.expectEqual(storage, peer.session.packet_buffer.ptr);
        try peer.session.setMtuWithinCapacity(limits.legacy);
        peer.keys.next_packet_number = crypto.wire.packet_limit;
        try mtu.promote(peer, true);
        try std.testing.expectEqual(@as(u32, limits.legacy), peer.session.config.mtu);
        peer.keys.next_packet_number = 0;
        peer.keys.connection_id = crypto.wire.connection_id_limit;
        try mtu.promote(peer, true);
        try std.testing.expectEqual(@as(u32, limits.legacy), peer.session.config.mtu);
    }
}
test "runtime key lifetime exhausts before compact packet counter fallback" {
    const maximum_epochs: u64 = @as(u64, std.math.maxInt(u16)) + 1;
    const maximum_records = maximum_epochs * @as(u64, (crypto.Limits{}).packets);
    try std.testing.expectEqual(@as(u64, 1) << 36, maximum_records);
    try std.testing.expect(maximum_records < crypto.wire.packet_limit);
}

test "confirmed capacity records preserve a later caller-selected packing limit" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const options = support.options(true, true, false);
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, backend.io(), .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const client_nonce = [_]u8{1} ** 32;
    const server_nonce = [_]u8{2} ** 32;
    const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, client_nonce, server_nonce, options.parameters, options.parameters, false);
    peer.keys.compact_tx = true;
    try mtu.promote(peer, true);
    const limits = mtu.budget(peer.local, peer.remote);
    try peer.session.setMtuWithinCapacity(limits.legacy);
    var remote = try crypto.Context.init(options.psk, client_nonce, server_nonce, 42, options.parameters.suite, .server, .{});
    defer remote.deinit();
    remote.compact_tx = true;
    remote.capacity_tx = true;
    const wire = @import("../wire.zig");
    var arq: [wire.overhead]u8 = undefined;
    (wire.Header{ .conv = 42, .command = .window_tell, .window = 256 }).encode(&arq);
    var packet: [128]u8 = undefined;
    const bytes = try remote.seal(&packet, .data, &arq);
    var plain: [128]u8 = undefined;
    const opened = try peer.keys.open(&plain, bytes);
    try std.testing.expect(opened.header.compact and opened.header.mtu_capacity);
    _ = try peer.input(opened);
    try std.testing.expect(peer.keys.capacity_tx);
    try std.testing.expectEqual(@as(u32, limits.legacy), peer.session.config.mtu);
}

test "failed capacity promotion remains retryable without confirming transmit capability" {
    var backend = try support.Backend.initWithExecutors(support.allocator, 1);
    defer backend.deinit();
    const options = support.options(true, true, false);
    var endpoint = try support.runtime.Endpoint.bind(support.allocator, backend.io(), .{ .ip4 = .loopback(0) }, options);
    defer endpoint.deinit();
    const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
    peer.keys.compact_tx = true;
    const limits = mtu.budget(peer.local, peer.remote);
    try peer.session.setMtu(limits.legacy - 1);
    try peer.session.setMtu(limits.legacy);
    const storage = peer.session.packet_buffer.ptr;
    try std.testing.expectError(error.MtuCapacityExceeded, mtu.promote(peer, true));
    try std.testing.expect(!peer.keys.capacity_tx);
    try std.testing.expectEqual(storage, peer.session.packet_buffer.ptr);
    try std.testing.expectEqual(@as(u32, limits.legacy), peer.session.config.mtu);
    try peer.session.setMtu(limits.capacity);
    try mtu.promote(peer, true);
    try std.testing.expect(peer.keys.capacity_tx);
}
