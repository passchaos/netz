const std = @import("std");
const vail = @import("vail");
const protection = @import("../protection.zig");
const varint = @import("../varint.zig");
const wire = @import("../../internal/wire.zig");

const version_1_wire_for_test: u32 = 0x00000001;
const version_2_wire_for_test: u32 = 0x6b3343cf;

fn longHeaderFirstByteForTest(
    version: u32,
    packet_type: protection.ProtectedLongPacketType,
    packet_number_len: u8,
) u8 {
    const type_bits: u8 = if (version == version_2_wire_for_test) switch (packet_type) {
        .retry => 0,
        .initial => 1,
        .zero_rtt => 2,
        .handshake => 3,
    } else switch (packet_type) {
        .initial => 0,
        .zero_rtt => 1,
        .handshake => 2,
        .retry => 3,
    };
    return 0xc0 | (type_bits << 4) | @as(u8, @intCast(packet_number_len - 1));
}

fn expectSliceInsideStorage(storage: []const u8, slice: []const u8) !void {
    try std.testing.expect(slice.len != 0);
    const storage_start = @intFromPtr(storage.ptr);
    const storage_end = storage_start + storage.len;
    const slice_start = @intFromPtr(slice.ptr);
    try std.testing.expect(slice_start >= storage_start);
    try std.testing.expect(slice_start + slice.len <= storage_end);
}

fn appendTruncatedPacketNumberForTest(
    list: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    packet_number: u64,
    packet_number_len: u8,
) !void {
    if (packet_number_len == 0 or packet_number_len > 4) {
        return error.InvalidPacketNumberLength;
    }
    if (packet_number > protection.max_packet_number) {
        return error.InvalidPacketNumber;
    }
    var full: [8]u8 = undefined;
    std.mem.writeInt(u64, &full, packet_number, .big);
    try list.appendSlice(allocator, full[8 - packet_number_len ..]);
}

fn sealLongPacketWithReservedBitsForTest(
    allocator: std.mem.Allocator,
    keys: protection.PacketProtectionKeys,
    packet_type: protection.ProtectedLongPacketType,
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    packet_number: u64,
    packet_number_len: u8,
    payload: []const u8,
) ![]u8 {
    var packet: std.ArrayList(u8) = .empty;
    errdefer packet.deinit(allocator);
    try packet.append(
        allocator,
        longHeaderFirstByteForTest(
            version_1_wire_for_test,
            packet_type,
            packet_number_len,
        ) | 0x04,
    );
    try wire.appendInt(
        &packet,
        allocator,
        u32,
        version_1_wire_for_test,
        .big,
    );
    try packet.append(allocator, @intCast(destination_connection_id.len));
    try packet.appendSlice(allocator, destination_connection_id);
    try packet.append(allocator, @intCast(source_connection_id.len));
    try packet.appendSlice(allocator, source_connection_id);
    if (packet_type == .initial) try varint.encode(&packet, allocator, 0);
    try varint.encode(
        &packet,
        allocator,
        packet_number_len + payload.len + protection.aead_tag_len,
    );
    const packet_number_offset = packet.items.len;
    try appendTruncatedPacketNumberForTest(
        &packet,
        allocator,
        packet_number,
        packet_number_len,
    );
    const payload_offset = packet.items.len;
    try packet.resize(
        allocator,
        payload_offset + payload.len + protection.aead_tag_len,
    );
    const ciphertext = packet.items[payload_offset .. payload_offset + payload.len];
    const tag = packet.items[payload_offset + payload.len ..][0..protection.aead_tag_len];
    try protection.protectPayload(
        keys,
        packet_number,
        packet.items[0..payload_offset],
        payload,
        ciphertext,
        tag,
    );
    try protection.applyHeaderProtectionForKeys(
        keys,
        .long,
        packet.items,
        packet_number_offset,
    );
    return packet.toOwnedSlice(allocator);
}

fn trafficSecretForSuiteForTest(suite: protection.CipherSuite) vail.tls.secret.Secret {
    return switch (suite.hash()) {
        .sha256 => .fromSha256([_]u8{0x51} ** 32),
        .sha384 => .fromSha384([_]u8{0x52} ** 48),
        .sm3 => .fromSm3([_]u8{0x53} ** 32),
    };
}

fn expectHex(expected_hex: []const u8, actual: []const u8) !void {
    var expected_buf: [128]u8 = undefined;
    const expected = try std.fmt.hexToBytes(&expected_buf, expected_hex);
    try std.testing.expectEqualSlices(u8, expected, actual);
}

test "QUIC initial secrets match RFC 9001 Appendix A.1" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = protection.deriveInitialSecrets(&dcid);

    try expectHex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44", &secrets.initial_secret);
    try expectHex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea", &secrets.client.secret);
    try expectHex("1f369613dd76d5467730efcbe3b1a22d", &secrets.client.key);
    try expectHex("fa044b2f42a3fd3b46fb255c", &secrets.client.iv);
    try expectHex("9f50449e04a0e810283a1e9933adedd2", &secrets.client.hp);
    try expectHex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b", &secrets.server.secret);
    try expectHex("cf3a5331653c364c88f0f379b6067e37", &secrets.server.key);
    try expectHex("0ac1493ca1905853b0bba03e", &secrets.server.iv);
    try expectHex("c206b8d9b9f0f37644430b490eeaa314", &secrets.server.hp);
}

test "QUIC AES header protection mask matches RFC 9001 Appendix A.2 sample" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = protection.deriveInitialSecrets(&dcid);
    var sample: [protection.header_protection_sample_len]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sample, "d1b1c98dd7689fb8ec11d242b123dc9b");
    const mask = protection.aes128HeaderProtectionMask(secrets.client.hp, sample);
    try expectHex("437b9aec36", &mask);

    var first_byte: u8 = 0xc3;
    var packet_number = [_]u8{ 0x00, 0x00, 0x00, 0x02 };
    try protection.applyHeaderProtectionMask(.long, &first_byte, &packet_number, mask);
    try std.testing.expectEqual(@as(u8, 0xc0), first_byte);
    try expectHex("7b9aec34", &packet_number);
    try protection.applyHeaderProtectionMask(.long, &first_byte, &packet_number, mask);
    try std.testing.expectEqual(@as(u8, 0xc3), first_byte);
    try expectHex("00000002", &packet_number);
}

test "QUIC AES payload protection roundtrip" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const keys = protection.deriveInitialSecrets(&dcid).client;
    const ad = "initial header pn";
    const plaintext = "crypto frame bytes";
    var ciphertext: [plaintext.len]u8 = undefined;
    var tag: [protection.aead_tag_len]u8 = undefined;
    try protection.protectPayload(keys, 2, ad, plaintext, &ciphertext, &tag);

    var opened: [plaintext.len]u8 = undefined;
    try protection.openPayload(keys, 2, ad, &ciphertext, tag, &opened);
    try std.testing.expectEqualStrings(plaintext, &opened);

    var bad_tag = tag;
    bad_tag[0] ^= 0xff;
    try std.testing.expectError(error.AuthenticationFailed, protection.openAes128Payload(keys, 2, ad, &ciphertext, bad_tag, &opened));
}

test "QUIC ChaCha20 short packet seal open and key update roundtrip" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveChaCha20Keys([_]u8{0x54} ** protection.secret_len);
    const packet = try protection.sealShortPacket(allocator, keys, .{
        .destination_connection_id = "chacha-cid",
        .packet_number = 7,
        .packet_number_len = 4,
        .key_phase = false,
        .payload = "chacha payload",
    });
    defer allocator.free(packet);
    var opened = try protection.openShortPacket(
        allocator,
        keys,
        packet,
        "chacha-cid".len,
        7,
    );
    defer opened.deinit(allocator);
    try std.testing.expectEqualStrings("chacha payload", opened.payload);
    try std.testing.expectEqual(
        vail.quic.traffic_crypto.Suite.chacha20_poly1305_sha256,
        keys.suite,
    );

    const next = protection.nextAes128PacketProtectionKeys(keys);
    try std.testing.expectEqual(keys.suite, next.suite);
    try std.testing.expectEqualSlices(u8, &keys.suite_hp, &next.suite_hp);
    try std.testing.expect(!std.mem.eql(
        u8,
        &keys.suite_key,
        &next.suite_key,
    ));
}

test "QUIC Initial packets reject a negotiated ChaCha traffic key" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveChaCha20Keys(
        [_]u8{0x55} ** protection.secret_len,
    );
    try std.testing.expectError(
        error.InvalidCipherSuite,
        protection.sealInitialPacket(allocator, keys, .{
            .destination_connection_id = "initial-dcid",
            .source_connection_id = "scid",
            .packet_number = 0,
            .payload = "initial",
        }),
    );
    try std.testing.expectError(
        error.InvalidCipherSuite,
        protection.openInitialPacket(allocator, keys, &.{}, 0),
    );
}

test "QUIC AES-256-GCM SHA-384 short packet and key update roundtrip" {
    const allocator = std.testing.allocator;
    const traffic_secret =
        vail.tls.secret.Secret.fromSha384([_]u8{0x56} ** 48);
    const keys = try protection.deriveKeysForSecretForVersion(
        version_1_wire_for_test,
        .aes_256_gcm_sha384,
        traffic_secret,
    );
    const packet = try protection.sealShortPacket(allocator, keys, .{
        .destination_connection_id = "aes256-cid",
        .packet_number = 11,
        .packet_number_len = 4,
        .payload = "sha384 payload",
    });
    defer allocator.free(packet);
    var opened = try protection.openShortPacket(
        allocator,
        keys,
        packet,
        "aes256-cid".len,
        11,
    );
    defer opened.deinit(allocator);
    try std.testing.expectEqualStrings("sha384 payload", opened.payload);

    const next = protection.nextPacketProtectionKeys(keys);
    try std.testing.expectEqual(
        vail.tls.secret.Hash.sha384,
        next.traffic_secret.hash,
    );
    try std.testing.expect(!keys.traffic_secret.eql(
        &next.traffic_secret,
    ));
    try std.testing.expectEqualSlices(u8, &keys.suite_hp, &next.suite_hp);
}

test "QUIC key derivation rejects TLS suites without QUIC protection" {
    try std.testing.expectError(
        error.InvalidCipherSuite,
        protection.deriveKeysForSecretForVersion(
            version_1_wire_for_test,
            .aes_128_ccm_8_sha256,
            .fromSha256([_]u8{0x57} ** protection.secret_len),
        ),
    );
}

test "QUIC AES key update derives next traffic keys and retains header protection" {
    const keys = protection.deriveAes128Keys([_]u8{0x44} ** protection.secret_len);
    const next_secret = protection.nextAes128TrafficSecret(keys.secret);
    const next = protection.nextAes128PacketProtectionKeys(keys);

    try std.testing.expectEqualSlices(u8, &next_secret, &next.secret);
    try std.testing.expect(!std.mem.eql(u8, &keys.secret, &next.secret));
    try std.testing.expect(!std.mem.eql(u8, &keys.key, &next.key));
    try std.testing.expect(!std.mem.eql(u8, &keys.iv, &next.iv));
    try std.testing.expectEqualSlices(u8, &keys.hp, &next.hp);
}

test "QUIC v2 Initial secrets use v2 salt and labels" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const v1 = protection.deriveInitialSecrets(&dcid);
    const v2 = try protection.deriveInitialSecretsForVersion(version_2_wire_for_test, &dcid);

    try std.testing.expect(!std.mem.eql(u8, &v1.initial_secret, &v2.initial_secret));
    try std.testing.expect(!std.mem.eql(u8, &v1.client.key, &v2.client.key));
    try std.testing.expect(!std.mem.eql(u8, &v1.client.iv, &v2.client.iv));
    try std.testing.expect(!std.mem.eql(u8, &v1.client.hp, &v2.client.hp));

    const base = [_]u8{0x46} ** protection.secret_len;
    const v1_next = protection.nextAes128TrafficSecret(base);
    const v2_next = try protection.nextAes128TrafficSecretForVersion(version_2_wire_for_test, base);
    try std.testing.expect(!std.mem.eql(u8, &v1_next, &v2_next));
}

test "QUIC v2 key phase state retains v2 update labels" {
    const traffic_secret =
        vail.tls.secret.Secret.fromSha256([_]u8{0x47} ** 32);
    const keys = try protection.deriveKeysForSecretForVersion(
        version_2_wire_for_test,
        .aes_128_gcm_sha256,
        traffic_secret,
    );
    const expected_next =
        try protection.nextPacketProtectionKeysForVersion(
            version_2_wire_for_test,
            keys,
        );
    var state = try protection.KeyPhaseState.initForVersion(
        version_2_wire_for_test,
        keys,
        false,
    );
    state.initiateKeyUpdate();

    try std.testing.expectEqualSlices(
        u8,
        expected_next.traffic_secret.bytes(),
        state.currentKeys().traffic_secret.bytes(),
    );
    const wrong_v1_next = protection.nextPacketProtectionKeys(keys);
    try std.testing.expect(!state.currentKeys().traffic_secret.eql(
        &wrong_v1_next.traffic_secret,
    ));
}

test "QUIC versioned key derivation rejects unsupported versions" {
    const unsupported_version: u32 = 0xface_b00c;
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secret = [_]u8{0x5a} ** protection.secret_len;
    const keys = protection.deriveAes128Keys(secret);

    try std.testing.expectError(error.UnsupportedVersion, protection.deriveInitialSecretsForVersion(unsupported_version, &dcid));
    try std.testing.expectError(error.UnsupportedVersion, protection.deriveAes128KeysForVersion(unsupported_version, secret));
    try std.testing.expectError(error.UnsupportedVersion, protection.nextAes128TrafficSecretForVersion(unsupported_version, secret));
    try std.testing.expectError(error.UnsupportedVersion, protection.nextAes128PacketProtectionKeysForVersion(unsupported_version, keys));
}

test "QUIC key phase state advances and expires retained previous keys" {
    const keys = protection.deriveAes128Keys([_]u8{0x45} ** protection.secret_len);
    var state = protection.Aes128KeyPhaseState.init(keys, false);

    try std.testing.expect(!state.currentKeyPhase());
    try std.testing.expectEqual(@as(u64, 0), state.keyUpdateCount());
    try std.testing.expect(state.retainsKeyGeneration(0));
    try std.testing.expect(state.retainsKeyGeneration(1));
    try std.testing.expect(!state.retainsKeyGeneration(2));

    state.initiateKeyUpdate();
    try std.testing.expect(state.currentKeyPhase());
    try std.testing.expectEqual(@as(u64, 1), state.keyUpdateCount());
    try std.testing.expectEqual(@as(?u64, 0), state.previousKeyGeneration());
    try std.testing.expect(state.retainsKeyGeneration(0));
    try std.testing.expect(state.retainsKeyGeneration(1));
    try std.testing.expect(state.retainsKeyGeneration(2));
    try std.testing.expectEqual(@as(?bool, false), state.keyUpdateKeys().previous_key_phase);

    state.schedulePreviousDiscard(100);
    try std.testing.expectEqual(@as(?i64, 100), state.previousDiscardDeadline());
    try std.testing.expect(!state.discardExpiredPrevious(99));
    try std.testing.expect(state.discardExpiredPrevious(100));
    try std.testing.expectEqual(@as(?u64, null), state.previousKeyGeneration());
    try std.testing.expect(!state.retainsKeyGeneration(0));
}

test "QUIC packet number length follows RFC 9000 adaptive encoding" {
    try std.testing.expectEqual(@as(u8, 1), protection.packetNumberLen(0, null));
    try std.testing.expectEqual(@as(u8, 1), protection.packetNumberLen(0xabe8b3 + 1, 0xabe8b3));
    try std.testing.expectEqual(@as(u8, 2), protection.packetNumberLen(0xac5c02, 0xabe8b3));
    try std.testing.expectEqual(@as(u8, 3), protection.packetNumberLen(0xace8fe, 0xabe8b3));
    try std.testing.expectEqual(@as(u8, 4), protection.packetNumberLen(protection.max_packet_number, 0));
}

test "QUIC packet number length grows for tiny unpadded payloads" {
    try std.testing.expectEqual(@as(u8, 4), protection.minimumPacketNumberLenForHeaderProtection(0));
    try std.testing.expectEqual(@as(u8, 3), protection.packetNumberLenForPayload(1, 0, 1));
    try std.testing.expectEqual(@as(u8, 2), protection.packetNumberLenForPayload(1, 0, 2));
    try std.testing.expectEqual(@as(u8, 1), protection.packetNumberLenForPayload(1, 0, 3));
}

test "QUIC packet number writer emits shortest big-endian suffix" {
    var one: [1]u8 = undefined;
    protection.writeTruncatedPacketNumberAssumeValid(&one, 0x1234);
    try std.testing.expectEqualSlices(u8, &.{0x34}, &one);

    var two: [2]u8 = undefined;
    protection.writeTruncatedPacketNumberAssumeValid(&two, 0x1234);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34 }, &two);

    var three: [3]u8 = undefined;
    protection.writeTruncatedPacketNumberAssumeValid(&three, 0x123456);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x56 }, &three);

    var four: [4]u8 = undefined;
    protection.writeTruncatedPacketNumberAssumeValid(&four, 0x12345678);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 0x56, 0x78 }, &four);
}

test "QUIC packet number reconstruction validates bounds" {
    try std.testing.expectEqual(
        @as(u64, 0xa82f9b32),
        try protection.reconstructPacketNumber(0xa82f30ea + 1, &[_]u8{ 0x9b, 0x32 }),
    );
    try std.testing.expectEqual(@as(u64, 0xff), try protection.reconstructPacketNumber(0x100, &[_]u8{0xff}));
    try std.testing.expectEqual(@as(u64, 0x200), try protection.reconstructPacketNumber(0x180, &[_]u8{0x00}));
    try std.testing.expectEqual(@as(u64, 0x1f0), try protection.reconstructPacketNumber(0x250, &[_]u8{0xf0}));
    try std.testing.expectEqual(
        protection.max_packet_number,
        try protection.reconstructPacketNumber(protection.max_packet_number + 1, &[_]u8{ 0xff, 0xff, 0xff, 0xff }),
    );

    try std.testing.expectError(error.InvalidPacketNumberLength, protection.reconstructPacketNumber(0, &[_]u8{}));
    try std.testing.expectError(error.InvalidPacketNumberLength, protection.reconstructPacketNumber(0, &[_]u8{ 0, 0, 0, 0, 0 }));
    try std.testing.expectError(error.InvalidPacketNumber, protection.reconstructPacketNumber(protection.max_packet_number + 2, &[_]u8{0}));
    try std.testing.expectError(error.InvalidPacketNumber, protection.reconstructPacketNumber(protection.max_packet_number, &[_]u8{0}));
}

test "QUIC RFC 10069 PPN nonce composes path ID and packet number" {
    const iv = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };

    // Path 0 is bit-identical to the RFC 9001 nonce.
    try std.testing.expectEqualSlices(
        u8,
        &protection.packetProtectionNonce(iv, 0x0102030405060708),
        &protection.packetProtectionNonceForPath(iv, 0, 0x0102030405060708),
    );
    try std.testing.expectEqualSlices(
        u8,
        &iv,
        &protection.pathAdjustedIv(iv, 0),
    );

    // PPN = path ID (32 bits, network order) || 62-bit packet number; the
    // nonce is IV XOR PPN (RFC 10069 section 2.4).
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0x01, 0x03, 0x01, 0x07, 0x05, 0x07, 0x05, 0x03, 0x0d, 0x0f, 0x0d, 0x03 },
        &protection.packetProtectionNonceForPath(iv, 0x01020304, 0x0102030405060708),
    );

    // The same packet number on different paths must never reuse a nonce.
    try std.testing.expect(!std.mem.eql(
        u8,
        &protection.packetProtectionNonceForPath(iv, 1, 7),
        &protection.packetProtectionNonceForPath(iv, 2, 7),
    ));

    // The maximum path ID and packet number remain well-defined.
    try std.testing.expectEqualSlices(
        u8,
        &.{ 0xff, 0xfe, 0xfd, 0xfc, 0x3b, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6, 0xf5, 0xf4 },
        &protection.packetProtectionNonceForPath(
            iv,
            std.math.maxInt(u32),
            protection.max_packet_number,
        ),
    );
}

test "QUIC RFC 10069 path-adjusted keys seal and open per path" {
    const keys = protection.deriveAes128Keys([_]u8{0x5c} ** 32);
    const payload = "multipath";
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "cid",
        .packet_number = 7,
        .packet_number_len = 4,
        .payload = payload,
    };

    // Path 0 is byte-identical to the unadjusted key set.
    var baseline_storage: [256]u8 = undefined;
    const baseline = try protection.sealShortPacketInto(
        &baseline_storage,
        keys,
        options,
    );
    var path0_storage: [256]u8 = undefined;
    const path0 = try protection.sealShortPacketInto(
        &path0_storage,
        protection.withPathIv(keys, 0),
        options,
    );
    try std.testing.expectEqualSlices(u8, baseline, path0);

    // A non-zero path uses a different nonce and only opens with its own keys.
    var path1_storage: [256]u8 = undefined;
    const path1 = try protection.sealShortPacketInto(
        &path1_storage,
        protection.withPathIv(keys, 1),
        options,
    );
    try std.testing.expect(!std.mem.eql(u8, baseline, path1));

    var open_storage: [256]u8 = undefined;
    @memcpy(open_storage[0..path1.len], path1);
    const opened = try protection.openShortPacketInPlaceWithFixedBitPolicy(
        protection.withPathIv(keys, 1),
        open_storage[0..path1.len],
        "cid".len,
        7,
        false,
    );
    try std.testing.expectEqualStrings(payload, opened.payload);

    var wrong_storage: [256]u8 = undefined;
    @memcpy(wrong_storage[0..path1.len], path1);
    try std.testing.expectError(
        error.AuthenticationFailed,
        protection.openShortPacketInPlaceWithFixedBitPolicy(
            keys,
            wrong_storage[0..path1.len],
            "cid".len,
            7,
            false,
        ),
    );

    // Key-update sets adjust every retained generation.
    const update_keys: protection.ShortPacketKeyUpdateKeys = .{
        .current = keys,
        .next = keys,
        .current_key_phase = false,
    };
    const adjusted = protection.keyUpdateKeysWithPathIv(update_keys, 2);
    try std.testing.expectEqualSlices(
        u8,
        &protection.pathAdjustedIv(keys.iv, 2),
        &adjusted.current.iv,
    );
    try std.testing.expectEqualSlices(
        u8,
        &protection.pathAdjustedIv(keys.iv, 2),
        &adjusted.next.iv,
    );
}

test "QUIC Initial packet seal/open roundtrip" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const scid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const keys = protection.deriveInitialSecrets(&dcid).client;
    const payload = "initial crypto payload";

    const sealed = try protection.sealInitialPacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 2,
        .packet_number_len = 4,
        .payload = payload,
    });
    defer allocator.free(sealed);
    try std.testing.expect(sealed.len > payload.len + dcid.len + scid.len);
    try std.testing.expect(sealed[0] != 0xc3); // Header protection changed the first byte for this vector.

    var opened = try protection.openInitialPacket(allocator, keys, sealed, 0);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u32, 1), opened.version);
    try std.testing.expectEqual(@as(u64, 2), opened.packet_number);
    try std.testing.expectEqualSlices(u8, &dcid, opened.destination_connection_id);
    try std.testing.expectEqualSlices(u8, &scid, opened.source_connection_id);
    try std.testing.expectEqualStrings(payload, opened.payload);

    var tampered = try allocator.dupe(u8, sealed);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] ^= 0x01;
    try std.testing.expectError(error.AuthenticationFailed, protection.openInitialPacket(allocator, keys, tampered, 0));
}

test "QUIC v2 Initial and Handshake packet seal/open roundtrip" {
    const allocator = std.testing.allocator;
    const version = version_2_wire_for_test;
    const dcid = [_]u8{ 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28 };
    const scid = [_]u8{ 0x31, 0x32, 0x33, 0x34 };
    const initial_keys = (try protection.deriveInitialSecretsForVersion(version, &dcid)).client;
    const initial = try protection.sealInitialPacket(allocator, initial_keys, .{
        .version = version,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 1,
        .packet_number_len = 2,
        .payload = "v2 initial",
    });
    defer allocator.free(initial);
    const initial_info = try protection.peekProtectedLongPacketInfo(initial);
    try std.testing.expectEqual(version, initial_info.version);
    try std.testing.expectEqual(protection.ProtectedLongPacketType.initial, initial_info.packet_type);

    var opened_initial = try protection.openInitialPacket(allocator, initial_keys, initial, 0);
    defer opened_initial.deinit(allocator);
    try std.testing.expectEqual(version, opened_initial.version);
    try std.testing.expectEqual(@as(u64, 1), opened_initial.packet_number);
    try std.testing.expectEqualStrings("v2 initial", opened_initial.payload);

    const handshake_keys = try protection.deriveAes128KeysForVersion(version, [_]u8{0x57} ** protection.secret_len);
    const handshake = try protection.sealHandshakePacket(allocator, handshake_keys, .{
        .version = version,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 2,
        .packet_number_len = 2,
        .payload = "v2 handshake",
    });
    defer allocator.free(handshake);
    const handshake_info = try protection.peekProtectedLongPacketInfo(handshake);
    try std.testing.expectEqual(version, handshake_info.version);
    try std.testing.expectEqual(protection.ProtectedLongPacketType.handshake, handshake_info.packet_type);

    var opened_handshake = try protection.openHandshakePacket(allocator, handshake_keys, handshake, 0);
    defer opened_handshake.deinit(allocator);
    try std.testing.expectEqual(version, opened_handshake.version);
    try std.testing.expectEqual(@as(u64, 2), opened_handshake.packet_number);
    try std.testing.expectEqualStrings("v2 handshake", opened_handshake.payload);
}

test "QUIC long packet in-place sealing matches allocating wrappers" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58 };
    const scid = [_]u8{ 0x61, 0x62, 0x63, 0x64 };
    const initial_keys = (try protection.deriveInitialSecretsForVersion(
        version_2_wire_for_test,
        &dcid,
    )).client;
    const initial_options = protection.InitialPacketOptions{
        .version = version_2_wire_for_test,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .token = "retry-token",
        .packet_number = 0x10203,
        .packet_number_len = 3,
        .payload = "initial in-place payload",
    };
    const allocated_initial = try protection.sealInitialPacket(
        allocator,
        initial_keys,
        initial_options,
    );
    defer allocator.free(allocated_initial);
    const initial_storage = try allocator.alloc(u8, allocated_initial.len);
    defer allocator.free(initial_storage);
    const in_place_initial = try protection.sealInitialPacketInto(
        initial_storage,
        initial_keys,
        initial_options,
    );
    try std.testing.expectEqualSlices(
        u8,
        allocated_initial,
        in_place_initial,
    );
    try std.testing.expectError(
        error.BufferTooShort,
        protection.sealInitialPacketInto(
            initial_storage[0 .. initial_storage.len - 1],
            initial_keys,
            initial_options,
        ),
    );

    const handshake_keys = try protection.deriveAes128KeysForVersion(
        version_2_wire_for_test,
        [_]u8{0x71} ** protection.secret_len,
    );
    const handshake_options = protection.HandshakePacketOptions{
        .version = version_2_wire_for_test,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 0x405,
        .packet_number_len = 2,
        .payload = "handshake in-place payload",
    };
    const allocated_handshake = try protection.sealHandshakePacket(
        allocator,
        handshake_keys,
        handshake_options,
    );
    defer allocator.free(allocated_handshake);
    const handshake_storage = try allocator.alloc(
        u8,
        allocated_handshake.len,
    );
    defer allocator.free(handshake_storage);
    const in_place_handshake = try protection.sealHandshakePacketInto(
        handshake_storage,
        handshake_keys,
        handshake_options,
    );
    try std.testing.expectEqualSlices(
        u8,
        allocated_handshake,
        in_place_handshake,
    );
    try std.testing.expectError(
        error.BufferTooShort,
        protection.sealHandshakePacketInto(
            handshake_storage[0 .. handshake_storage.len - 1],
            handshake_keys,
            handshake_options,
        ),
    );

    const zero_rtt_options = protection.ZeroRttPacketOptions{
        .version = version_2_wire_for_test,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 0x607,
        .packet_number_len = 2,
        .payload = "zero-rtt in-place payload",
    };
    const allocated_zero_rtt = try protection.sealZeroRttPacket(
        allocator,
        handshake_keys,
        zero_rtt_options,
    );
    defer allocator.free(allocated_zero_rtt);
    const zero_rtt_storage = try allocator.alloc(u8, allocated_zero_rtt.len);
    defer allocator.free(zero_rtt_storage);
    const in_place_zero_rtt = try protection.sealZeroRttPacketInto(
        zero_rtt_storage,
        handshake_keys,
        zero_rtt_options,
    );
    try std.testing.expectEqualSlices(
        u8,
        allocated_zero_rtt,
        in_place_zero_rtt,
    );
    try std.testing.expectError(
        error.BufferTooShort,
        protection.sealZeroRttPacketInto(
            zero_rtt_storage[0 .. zero_rtt_storage.len - 1],
            handshake_keys,
            zero_rtt_options,
        ),
    );
}

test "QUIC 0-RTT long packet seal/open roundtrip" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x68} ** protection.secret_len);
    const dcid = [_]u8{ 0x41, 0x42, 0x43, 0x44 };
    const scid = [_]u8{ 0x45, 0x46, 0x47, 0x48 };
    const zero_rtt = try protection.sealZeroRttPacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 3,
        .packet_number_len = 2,
        .payload = "early stream frames",
    });
    defer allocator.free(zero_rtt);

    const info = try protection.peekProtectedLongPacketInfo(zero_rtt);
    try std.testing.expectEqual(@as(u32, 1), info.version);
    try std.testing.expectEqual(protection.ProtectedLongPacketType.zero_rtt, info.packet_type);
    try std.testing.expectEqualSlices(u8, &dcid, info.destination_connection_id);
    try std.testing.expectEqualSlices(u8, &scid, info.source_connection_id);

    var opened = try protection.openZeroRttPacket(allocator, keys, zero_rtt, 0);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 3), opened.packet_number);
    try std.testing.expectEqualSlices(u8, &dcid, opened.destination_connection_id);
    try std.testing.expectEqualSlices(u8, &scid, opened.source_connection_id);
    try std.testing.expectEqualStrings("early stream frames", opened.payload);
}

test "QUIC Handshake packet seal/open roundtrip" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x42} ** protection.secret_len);
    const dcid = [_]u8{ 0x10, 0x11, 0x12, 0x13 };
    const scid = [_]u8{ 0x20, 0x21, 0x22, 0x23 };
    const payload = "encrypted extensions and finished";

    const sealed = try protection.sealHandshakePacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 3,
        .packet_number_len = 2,
        .payload = payload,
    });
    defer allocator.free(sealed);

    var opened = try protection.openHandshakePacket(allocator, keys, sealed, 0);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 3), opened.packet_number);
    try std.testing.expectEqualSlices(u8, &dcid, opened.destination_connection_id);
    try std.testing.expectEqualSlices(u8, &scid, opened.source_connection_id);
    try std.testing.expectEqualStrings(payload, opened.payload);
}

test "QUIC allocating long packet open owns one co-located storage" {
    const allocator = std.testing.allocator;
    const initial_dcid = [_]u8{ 0x71, 0x72, 0x73, 0x74 };
    const scid = [_]u8{ 0x81, 0x82, 0x83, 0x84 };
    const initial_keys = protection.deriveInitialSecrets(&initial_dcid).client;
    const traffic_keys = protection.deriveAes128Keys(
        [_]u8{0x75} ** protection.secret_len,
    );
    const initial = try protection.sealInitialPacket(allocator, initial_keys, .{
        .destination_connection_id = &initial_dcid,
        .source_connection_id = &scid,
        .token = "token",
        .packet_number = 1,
        .payload = "initial",
    });
    defer allocator.free(initial);
    const handshake = try protection.sealHandshakePacket(allocator, traffic_keys, .{
        .destination_connection_id = &initial_dcid,
        .source_connection_id = &scid,
        .packet_number = 2,
        .payload = "handshake",
    });
    defer allocator.free(handshake);
    const zero_rtt = try protection.sealZeroRttPacket(allocator, traffic_keys, .{
        .destination_connection_id = &initial_dcid,
        .source_connection_id = &scid,
        .packet_number = 3,
        .payload = "zero-rtt",
    });
    defer allocator.free(zero_rtt);

    var counting = std.testing.FailingAllocator.init(allocator, .{});
    const counted = counting.allocator();
    var opened_initial = try protection.openInitialPacket(
        counted,
        initial_keys,
        initial,
        0,
    );
    defer opened_initial.deinit(counted);
    try std.testing.expectEqual(@as(usize, 1), counting.allocations);
    try expectSliceInsideStorage(
        opened_initial.storage,
        opened_initial.destination_connection_id,
    );
    try expectSliceInsideStorage(
        opened_initial.storage,
        opened_initial.source_connection_id,
    );
    try expectSliceInsideStorage(opened_initial.storage, opened_initial.token);
    try expectSliceInsideStorage(opened_initial.storage, opened_initial.payload);

    var opened_handshake = try protection.openHandshakePacket(
        counted,
        traffic_keys,
        handshake,
        0,
    );
    defer opened_handshake.deinit(counted);
    try std.testing.expectEqual(@as(usize, 2), counting.allocations);
    try expectSliceInsideStorage(
        opened_handshake.storage,
        opened_handshake.destination_connection_id,
    );
    try expectSliceInsideStorage(
        opened_handshake.storage,
        opened_handshake.source_connection_id,
    );
    try expectSliceInsideStorage(
        opened_handshake.storage,
        opened_handshake.payload,
    );

    var opened_zero_rtt = try protection.openZeroRttPacket(
        counted,
        traffic_keys,
        zero_rtt,
        0,
    );
    defer opened_zero_rtt.deinit(counted);
    try std.testing.expectEqual(@as(usize, 3), counting.allocations);
    try expectSliceInsideStorage(
        opened_zero_rtt.storage,
        opened_zero_rtt.destination_connection_id,
    );
    try expectSliceInsideStorage(
        opened_zero_rtt.storage,
        opened_zero_rtt.source_connection_id,
    );
    try expectSliceInsideStorage(
        opened_zero_rtt.storage,
        opened_zero_rtt.payload,
    );

    var fail_initial = std.testing.FailingAllocator.init(
        allocator,
        .{ .fail_index = 0 },
    );
    try std.testing.expectError(
        error.OutOfMemory,
        protection.openInitialPacket(
            fail_initial.allocator(),
            initial_keys,
            initial,
            0,
        ),
    );
    var fail_handshake = std.testing.FailingAllocator.init(
        allocator,
        .{ .fail_index = 0 },
    );
    try std.testing.expectError(
        error.OutOfMemory,
        protection.openHandshakePacket(
            fail_handshake.allocator(),
            traffic_keys,
            handshake,
            0,
        ),
    );
    var fail_zero_rtt = std.testing.FailingAllocator.init(
        allocator,
        .{ .fail_index = 0 },
    );
    try std.testing.expectError(
        error.OutOfMemory,
        protection.openZeroRttPacket(
            fail_zero_rtt.allocator(),
            traffic_keys,
            zero_rtt,
            0,
        ),
    );
}

test "QUIC protected long packet peek splits coalesced Initial and Handshake" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd };
    const scid = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const initial_keys = protection.deriveInitialSecrets(&dcid).client;
    const handshake_keys = protection.deriveAes128Keys([_]u8{0x43} ** protection.secret_len);

    const initial = try protection.sealInitialPacket(allocator, initial_keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 0,
        .packet_number_len = 4,
        .payload = "initial payload",
    });
    defer allocator.free(initial);
    const handshake = try protection.sealHandshakePacket(allocator, handshake_keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 0,
        .packet_number_len = 4,
        .payload = "handshake payload",
    });
    defer allocator.free(handshake);

    var coalesced: std.ArrayList(u8) = .empty;
    defer coalesced.deinit(allocator);
    try coalesced.appendSlice(allocator, initial);
    try coalesced.appendSlice(allocator, handshake);

    const first = try protection.peekProtectedLongPacketInfo(coalesced.items);
    try std.testing.expectEqual(@as(u32, 1), first.version);
    try std.testing.expectEqual(protection.ProtectedLongPacketType.initial, first.packet_type);
    try std.testing.expectEqualSlices(u8, &dcid, first.destination_connection_id);
    try std.testing.expectEqualSlices(u8, &scid, first.source_connection_id);
    try std.testing.expectEqual(initial.len, first.len);

    const second = try protection.peekProtectedLongPacketInfo(coalesced.items[first.len..]);
    try std.testing.expectEqual(@as(u32, 1), second.version);
    try std.testing.expectEqual(protection.ProtectedLongPacketType.handshake, second.packet_type);
    try std.testing.expectEqualSlices(u8, &dcid, second.destination_connection_id);
    try std.testing.expectEqual(handshake.len, second.len);
}

test "QUIC 1-RTT short packet seal/open roundtrip" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x99} ** protection.secret_len);
    const dcid = [_]u8{ 1, 3, 3, 7 };
    const payload = "stream frame payload";
    const sealed = try protection.sealShortPacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .packet_number = 9,
        .packet_number_len = 2,
        .key_phase = false,
        .payload = payload,
    });
    defer allocator.free(sealed);

    var opened = try protection.openShortPacket(allocator, keys, sealed, dcid.len, 0);
    defer opened.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 9), opened.packet_number);
    try std.testing.expectEqualSlices(u8, &dcid, opened.destination_connection_id);
    try std.testing.expectEqualStrings(payload, opened.payload);
}

test "QUIC short packet in-place sealing matches allocating wrapper" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x9b} ** protection.secret_len);
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "\x01\x02\x03\x04\x05\x06\x07\x08",
        .packet_number = 0x12_3456,
        .packet_number_len = 3,
        .spin_bit = true,
        .key_phase = true,
        .payload = "allocation-free packet protection",
    };

    const allocated = try protection.sealShortPacket(allocator, keys, options);
    defer allocator.free(allocated);

    var storage: [128]u8 = undefined;
    const in_place = try protection.sealShortPacketInto(&storage, keys, options);
    try std.testing.expectEqual(try protection.shortPacketLen(options), in_place.len);
    try std.testing.expectEqualSlices(u8, allocated, in_place);
    try std.testing.expectError(error.BufferTooShort, protection.sealShortPacketInto(storage[0 .. in_place.len - 1], keys, options));
}

test "QUIC short packet payload can be sealed in final storage" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x9f} ** protection.secret_len);
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "final-dcid",
        .packet_number = 0x56_789a,
        .packet_number_len = 3,
        .spin_bit = true,
        .key_phase = true,
        .payload = "payload already encoded in final packet storage",
    };
    var expected_storage: [160]u8 = undefined;
    const expected = try protection.sealShortPacketInto(&expected_storage, keys, options);

    var storage: [160]u8 = undefined;
    const payload_offset = 1 + options.destination_connection_id.len + options.packet_number_len;
    @memcpy(storage[payload_offset..][0..options.payload.len], options.payload);
    const sealed = try protection.sealShortPacketInPlace(&storage, keys, options);

    try std.testing.expectEqualSlices(u8, expected, sealed);
    try std.testing.expectError(error.BufferTooShort, protection.sealShortPacketInPlace(storage[0 .. sealed.len - 1], keys, options));

    var opened = try protection.openShortPacket(
        allocator,
        keys,
        sealed,
        options.destination_connection_id.len,
        options.packet_number,
    );
    defer opened.deinit(allocator);
    try std.testing.expectEqualStrings(options.payload, opened.payload);
}

test "QUIC short packet final-storage sealing supports every traffic suite" {
    const allocator = std.testing.allocator;
    const suites = [_]protection.CipherSuite{
        .aes_128_gcm_sha256,
        .aes_256_gcm_sha384,
        .chacha20_poly1305_sha256,
        .sm4_gcm_sm3,
    };
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "suite-dcid",
        .packet_number = 0x22_3344,
        .packet_number_len = 3,
        .payload = "suite-generic in-place short packet seal",
    };
    inline for (suites) |suite| {
        const keys = try protection.deriveKeysForSecretForVersion(
            version_1_wire_for_test,
            suite,
            trafficSecretForSuiteForTest(suite),
        );
        var expected_storage: [160]u8 = undefined;
        const expected = try protection.sealShortPacketInto(&expected_storage, keys, options);

        var storage: [160]u8 = undefined;
        const payload_offset = 1 + options.destination_connection_id.len + options.packet_number_len;
        @memcpy(storage[payload_offset..][0..options.payload.len], options.payload);
        const sealed = try protection.sealShortPacketInPlace(&storage, keys, options);
        try std.testing.expectEqualSlices(u8, expected, sealed);

        var opened = try protection.openShortPacket(
            allocator,
            keys,
            sealed,
            options.destination_connection_id.len,
            options.packet_number,
        );
        defer opened.deinit(allocator);
        try std.testing.expectEqualStrings(options.payload, opened.payload);
    }
}

test "QUIC prepared short packet protection matches value-key paths" {
    const suites = [_]protection.CipherSuite{
        .aes_128_gcm_sha256,
        .aes_256_gcm_sha384,
        .chacha20_poly1305_sha256,
        .sm4_gcm_sm3,
    };
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "prepared-dcid",
        .packet_number = 0x34_5678,
        .packet_number_len = 3,
        .spin_bit = true,
        .key_phase = true,
        .payload = "prepared packet protection",
    };
    inline for (suites) |suite| {
        const keys = try protection.deriveKeysForSecretForVersion(
            version_1_wire_for_test,
            suite,
            trafficSecretForSuiteForTest(suite),
        );
        var prepared = protection.PreparedPacketProtectionKeys.init(keys);
        defer prepared.deinit();

        var expected_storage: [160]u8 = undefined;
        const expected = try protection.sealShortPacketInto(
            &expected_storage,
            keys,
            options,
        );
        var direct_storage: [160]u8 = undefined;
        const direct = try protection.sealShortPacketIntoPrepared(
            &direct_storage,
            &prepared,
            options,
        );
        try std.testing.expectEqualSlices(u8, expected, direct);

        var in_place_storage: [160]u8 = undefined;
        const payload_offset = 1 + options.destination_connection_id.len +
            options.packet_number_len;
        @memcpy(
            in_place_storage[payload_offset..][0..options.payload.len],
            options.payload,
        );
        const in_place = try protection.sealShortPacketInPlacePrepared(
            &in_place_storage,
            &prepared,
            options,
        );
        try std.testing.expectEqualSlices(u8, expected, in_place);

        var mismatch_storage: [160]u8 = undefined;
        @memcpy(mismatch_storage[0..expected.len], expected);
        const mismatch_before = mismatch_storage;
        const mismatch = try protection
            .openShortPacketInPlaceForPreparedKeyPhaseWithFixedBitPolicy(
            &prepared,
            false,
            mismatch_storage[0..expected.len],
            options.destination_connection_id.len,
            options.packet_number,
            false,
        );
        try std.testing.expect(mismatch == .key_phase_mismatch);
        try std.testing.expectEqualSlices(
            u8,
            mismatch_before[0..expected.len],
            mismatch_storage[0..expected.len],
        );

        var open_storage: [160]u8 = undefined;
        @memcpy(open_storage[0..expected.len], expected);
        const opened = try protection
            .openShortPacketInPlaceForPreparedKeyPhaseWithFixedBitPolicy(
            &prepared,
            true,
            open_storage[0..expected.len],
            options.destination_connection_id.len,
            options.packet_number,
            false,
        );
        try std.testing.expect(opened == .opened);
        try std.testing.expectEqualStrings(
            options.payload,
            opened.opened.payload,
        );
    }
}

test "QUIC prepared packet keys store one header schedule" {
    const LegacyHeaderStorage = struct {
        inner: @FieldType(protection.PreparedPacketProtectionKeys, "inner"),
        aes_128: ?std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes128),
        aes_256: ?std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes256),
    };
    try std.testing.expect(
        @sizeOf(protection.PreparedPacketProtectionKeys) <
            @sizeOf(LegacyHeaderStorage),
    );
}

test "QUIC prepared short packet protection replaces key generations" {
    const current = protection.deriveAes128Keys(
        [_]u8{0x71} ** protection.secret_len,
    );
    // Use unrelated material so the test covers both AEAD and cached header
    // key replacement. Ordinary QUIC updates intentionally retain the header
    // key across generations.
    const replacement = protection.deriveAes128Keys(
        [_]u8{0x72} ** protection.secret_len,
    );
    var prepared = protection.PreparedPacketProtectionKeys.init(current);
    defer prepared.deinit();
    prepared.replace(replacement);

    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "replace-dcid",
        .packet_number = 77,
        .packet_number_len = 2,
        .key_phase = true,
        .payload = "new generation",
    };
    var expected_storage: [128]u8 = undefined;
    const expected = try protection.sealShortPacketInto(
        &expected_storage,
        replacement,
        options,
    );
    var actual_storage: [128]u8 = undefined;
    const actual = try protection.sealShortPacketIntoPrepared(
        &actual_storage,
        &prepared,
        options,
    );
    try std.testing.expectEqualSlices(u8, expected, actual);
}

test "QUIC prepared packet protection replaces cipher suites" {
    const suites = [_]protection.CipherSuite{
        .aes_128_gcm_sha256,
        .aes_256_gcm_sha384,
        .chacha20_poly1305_sha256,
    };
    const initial = try protection.deriveKeysForSecretForVersion(
        version_1_wire_for_test,
        suites[0],
        trafficSecretForSuiteForTest(suites[0]),
    );
    var prepared = protection.PreparedPacketProtectionKeys.init(initial);
    defer prepared.deinit();

    inline for (suites, 0..) |suite, index| {
        const keys = try protection.deriveKeysForSecretForVersion(
            version_1_wire_for_test,
            suite,
            trafficSecretForSuiteForTest(suite),
        );
        prepared.replace(keys);
        const options: protection.ShortPacketOptions = .{
            .destination_connection_id = "suite-replace",
            .packet_number = 100 + index,
            .packet_number_len = 2,
            .key_phase = index % 2 != 0,
            .payload = "replacement suite",
        };
        var expected_storage: [128]u8 = undefined;
        const expected = try protection.sealShortPacketInto(
            &expected_storage,
            keys,
            options,
        );
        var actual_storage: [128]u8 = undefined;
        const actual = try protection.sealShortPacketIntoPrepared(
            &actual_storage,
            &prepared,
            options,
        );
        try std.testing.expectEqualSlices(u8, expected, actual);
    }
}

test "QUIC short packet in-place open matches owning open" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x9d} ** protection.secret_len);
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "in-place",
        .packet_number = 0x12_3456,
        .packet_number_len = 3,
        .spin_bit = true,
        .key_phase = false,
        .payload = "authenticated payload decrypted in caller storage",
    };
    const sealed = try protection.sealShortPacket(allocator, keys, options);
    defer allocator.free(sealed);

    var owning = try protection.openShortPacket(
        allocator,
        keys,
        sealed,
        options.destination_connection_id.len,
        options.packet_number,
    );
    defer owning.deinit(allocator);

    const in_place_storage = try allocator.dupe(u8, sealed);
    defer allocator.free(in_place_storage);
    const in_place = try protection.openShortPacketInPlace(
        keys,
        in_place_storage,
        options.destination_connection_id.len,
        options.packet_number,
    );
    try std.testing.expectEqual(owning.packet_number, in_place.packet_number);
    try std.testing.expectEqual(owning.spin_bit, in_place.spin_bit);
    try std.testing.expectEqual(owning.key_phase, in_place.key_phase);
    try std.testing.expectEqualSlices(u8, owning.destination_connection_id, in_place.destination_connection_id);
    try std.testing.expectEqualSlices(u8, owning.payload, in_place.payload);
    try std.testing.expect(
        @intFromPtr(in_place.payload.ptr) >= @intFromPtr(in_place_storage.ptr) and
            @intFromPtr(in_place.payload.ptr) < @intFromPtr(in_place_storage.ptr) + in_place_storage.len,
    );
}

test "QUIC short packet key phase peek does not mutate ciphertext" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x9e} ** protection.secret_len);
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "peek",
        .packet_number = 17,
        .packet_number_len = 2,
        .key_phase = true,
        .payload = "phase",
    };
    const sealed = try protection.sealShortPacket(allocator, keys, options);
    defer allocator.free(sealed);
    const before = try allocator.dupe(u8, sealed);
    defer allocator.free(before);

    try std.testing.expect(try protection.peekShortPacketKeyPhase(
        keys.hp,
        sealed,
        options.destination_connection_id.len,
    ));
    try std.testing.expectEqualSlices(u8, before, sealed);
}

test "QUIC current-key in-place open preserves mismatched phase bytes" {
    const allocator = std.testing.allocator;
    const suites = [_]protection.CipherSuite{
        .aes_128_gcm_sha256,
        .aes_256_gcm_sha384,
        .chacha20_poly1305_sha256,
        .sm4_gcm_sm3,
    };
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "phase-check",
        .packet_number = 91,
        .packet_number_len = 3,
        .key_phase = true,
        .payload = "leave ciphertext intact on phase mismatch",
    };
    inline for (suites) |suite| {
        const keys = try protection.deriveKeysForSecretForVersion(
            version_1_wire_for_test,
            suite,
            trafficSecretForSuiteForTest(suite),
        );
        const sealed = try protection.sealShortPacket(allocator, keys, options);
        defer allocator.free(sealed);
        const storage = try allocator.dupe(u8, sealed);
        defer allocator.free(storage);
        const before = try allocator.dupe(u8, storage);
        defer allocator.free(before);

        const mismatch = try protection
            .openShortPacketInPlaceForKeyPhaseWithFixedBitPolicy(
            keys,
            false,
            storage,
            options.destination_connection_id.len,
            options.packet_number,
            false,
        );
        try std.testing.expectEqual(
            protection.CurrentKeyOpenResult.key_phase_mismatch,
            std.meta.activeTag(mismatch),
        );
        try std.testing.expect(mismatch.key_phase_mismatch);
        try std.testing.expectEqualSlices(u8, before, storage);

        const opened = try protection
            .openShortPacketInPlaceForKeyPhaseWithFixedBitPolicy(
            keys,
            true,
            storage,
            options.destination_connection_id.len,
            options.packet_number,
            false,
        );
        try std.testing.expectEqualStrings(
            options.payload,
            opened.opened.payload,
        );
    }
}

test "QUIC short packet in-place sealing reuses caller storage" {
    const keys = protection.deriveAes128Keys([_]u8{0x9c} ** protection.secret_len);
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "destination",
        .packet_number = 77,
        .packet_number_len = 2,
        .payload = "steady-state",
    };
    var storage: [128]u8 = undefined;

    // The API has no allocator and both calls return slices into the same
    // caller-owned array, making reuse explicit rather than timing-dependent.
    const first = try protection.sealShortPacketInto(&storage, keys, options);
    const first_ptr = first.ptr;
    const second = try protection.sealShortPacketInto(&storage, keys, options);
    try std.testing.expectEqualSlices(u8, first, second);
    try std.testing.expectEqual(first_ptr, second.ptr);
}

test "QUIC allocating short packet wrapper performs one allocation" {
    var counting = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = counting.allocator();
    const keys = protection.deriveAes128Keys([_]u8{0x9d} ** protection.secret_len);
    const options: protection.ShortPacketOptions = .{
        .destination_connection_id = "destination",
        .packet_number = 78,
        .packet_number_len = 2,
        .payload = "single exact allocation",
    };

    const packet = try protection.sealShortPacket(allocator, keys, options);
    defer allocator.free(packet);
    try std.testing.expectEqual(try protection.shortPacketLen(options), packet.len);
    try std.testing.expectEqual(@as(usize, 1), counting.allocations);
}

test "QUIC short packet preserves spin bit" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0x9a} ** protection.secret_len);
    const dcid = [_]u8{ 0x01, 0x23, 0x45, 0x67 };
    const packet = try protection.sealShortPacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .packet_number = 4,
        .packet_number_len = 2,
        .spin_bit = true,
        .key_phase = false,
        .payload = "spin",
    });
    defer allocator.free(packet);
    // Header protection does not mask the spin bit, so passive observers and
    // endpoint routing can read it directly from the protected datagram.
    try std.testing.expect((packet[0] & 0x20) != 0);

    var opened = try protection.openShortPacket(allocator, keys, packet, dcid.len, 0);
    defer opened.deinit(allocator);
    try std.testing.expect(opened.spin_bit);
    try std.testing.expectEqualStrings("spin", opened.payload);
}

test "QUIC short packet zero fixed bit requires RFC 9287 policy" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys(
        [_]u8{0xa7} ** protection.secret_len,
    );
    const dcid = [_]u8{ 0x17, 0x28, 0x39, 0x4a };
    const packet = try protection.sealShortPacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .packet_number = 12,
        .packet_number_len = 2,
        .fixed_bit = false,
        .key_phase = true,
        .payload = "greased fixed bit",
    });
    defer allocator.free(packet);
    // Header protection deliberately excludes the QUIC Bit.
    try std.testing.expect((packet[0] & 0x40) == 0);

    try std.testing.expectError(
        error.InvalidInitialPacket,
        protection.openShortPacket(
            allocator,
            keys,
            packet,
            dcid.len,
            0,
        ),
    );
    try std.testing.expect(
        try protection.peekShortPacketKeyPhaseForPolicy(
            keys.hp,
            packet,
            dcid.len,
            true,
        ),
    );
    var opened = try protection.openShortPacketWithFixedBitPolicy(
        allocator,
        keys,
        packet,
        dcid.len,
        0,
        true,
    );
    defer opened.deinit(allocator);
    try std.testing.expect(!opened.fixed_bit);
    try std.testing.expect(opened.key_phase);
    try std.testing.expectEqualStrings("greased fixed bit", opened.payload);

    const in_place_storage = try allocator.dupe(u8, packet);
    defer allocator.free(in_place_storage);
    const in_place =
        try protection.openShortPacketInPlaceWithFixedBitPolicy(
            keys,
            in_place_storage,
            dcid.len,
            0,
            true,
        );
    try std.testing.expect(!in_place.fixed_bit);
    try std.testing.expectEqualStrings("greased fixed bit", in_place.payload);
}

test "QUIC packet protection rejects reserved header bits after unprotect" {
    const allocator = std.testing.allocator;

    const long_dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4 };
    const long_scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };
    const long_keys = protection.deriveInitialSecrets(&long_dcid).client;
    for ([_]protection.ProtectedLongPacketType{
        .initial,
        .handshake,
        .zero_rtt,
    }) |packet_type| {
        const malformed = try sealLongPacketWithReservedBitsForTest(
            allocator,
            long_keys,
            packet_type,
            &long_dcid,
            &long_scid,
            4,
            4,
            "long reserved bits",
        );
        defer allocator.free(malformed);
        switch (packet_type) {
            .initial => try std.testing.expectError(
                error.InvalidReservedBits,
                protection.openInitialPacket(
                    allocator,
                    long_keys,
                    malformed,
                    0,
                ),
            ),
            .handshake => try std.testing.expectError(
                error.InvalidReservedBits,
                protection.openHandshakePacket(
                    allocator,
                    long_keys,
                    malformed,
                    0,
                ),
            ),
            .zero_rtt => try std.testing.expectError(
                error.InvalidReservedBits,
                protection.openZeroRttPacket(
                    allocator,
                    long_keys,
                    malformed,
                    0,
                ),
            ),
            .retry => unreachable,
        }

        malformed[malformed.len - 1] ^= 0x80;
        switch (packet_type) {
            .initial => try std.testing.expectError(
                error.AuthenticationFailed,
                protection.openInitialPacket(
                    allocator,
                    long_keys,
                    malformed,
                    0,
                ),
            ),
            .handshake => try std.testing.expectError(
                error.AuthenticationFailed,
                protection.openHandshakePacket(
                    allocator,
                    long_keys,
                    malformed,
                    0,
                ),
            ),
            .zero_rtt => try std.testing.expectError(
                error.AuthenticationFailed,
                protection.openZeroRttPacket(
                    allocator,
                    long_keys,
                    malformed,
                    0,
                ),
            ),
            .retry => unreachable,
        }
    }

    {
        const keys = protection.deriveAes128Keys([_]u8{0x9b} ** protection.secret_len);
        const dcid = [_]u8{ 0x01, 0x23, 0x45, 0x67 };
        const payload = "short reserved bits";
        const packet_number: u64 = 5;
        const packet_number_len: u8 = 4;

        var packet: std.ArrayList(u8) = .empty;
        errdefer packet.deinit(allocator);
        try packet.append(allocator, 0x40 | 0x08 | @as(u8, packet_number_len - 1));
        try packet.appendSlice(allocator, &dcid);
        const pn_offset = packet.items.len;
        try appendTruncatedPacketNumberForTest(&packet, allocator, packet_number, packet_number_len);
        const payload_offset = packet.items.len;
        try packet.resize(allocator, payload_offset + payload.len + protection.aead_tag_len);
        const ciphertext = packet.items[payload_offset .. payload_offset + payload.len];
        const tag = packet.items[payload_offset + payload.len ..][0..protection.aead_tag_len];
        try protection.protectPayload(keys, packet_number, packet.items[0..payload_offset], payload, ciphertext, tag);
        try protection.applyHeaderProtectionForKeys(
            keys,
            .short,
            packet.items,
            pn_offset,
        );

        const malformed = try packet.toOwnedSlice(allocator);
        defer allocator.free(malformed);
        try std.testing.expectError(error.InvalidReservedBits, protection.openShortPacket(allocator, keys, malformed, dcid.len, 0));

        const unauthenticated = try protection.sealShortPacket(allocator, keys, .{
            .destination_connection_id = &dcid,
            .packet_number = 6,
            .packet_number_len = packet_number_len,
            .payload = payload,
        });
        defer allocator.free(unauthenticated);
        try protection.removeHeaderProtectionForKeys(
            keys,
            .short,
            unauthenticated,
            pn_offset,
        );
        unauthenticated[0] |= 0x08;
        try protection.applyHeaderProtectionForKeys(
            keys,
            .short,
            unauthenticated,
            pn_offset,
        );
        try std.testing.expectError(
            error.AuthenticationFailed,
            protection.openShortPacket(
                allocator,
                keys,
                unauthenticated,
                dcid.len,
                0,
            ),
        );
    }
}

test "QUIC unauthenticated open error classifier excludes protocol errors" {
    try std.testing.expect(
        protection.isUnauthenticatedOpenError(error.AuthenticationFailed),
    );
    try std.testing.expect(
        protection.isUnauthenticatedOpenError(error.InvalidHeaderProtectionSample),
    );
    try std.testing.expect(
        !protection.isUnauthenticatedOpenError(error.InvalidReservedBits),
    );
    try std.testing.expect(
        !protection.isUnauthenticatedOpenError(error.OutOfMemory),
    );
}

test "QUIC protected long packets reject a missing fixed bit before AEAD" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0xc1, 0xc2, 0xc3, 0xc4 };
    const scid = [_]u8{ 0xd1, 0xd2, 0xd3, 0xd4 };

    const initial_keys = protection.deriveInitialSecrets(&dcid).client;
    const initial = try protection.sealInitialPacket(allocator, initial_keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 1,
        .packet_number_len = 4,
        .payload = "initial fixed bit",
    });
    defer allocator.free(initial);

    var malformed_initial = try allocator.dupe(u8, initial);
    defer allocator.free(malformed_initial);
    malformed_initial[0] &= ~@as(u8, 0x40);
    try std.testing.expectError(error.InvalidInitialPacket, protection.openInitialPacket(allocator, initial_keys, malformed_initial, 0));

    const handshake_keys = protection.deriveAes128Keys([_]u8{0xce} ** protection.secret_len);
    const handshake = try protection.sealHandshakePacket(allocator, handshake_keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 2,
        .packet_number_len = 4,
        .payload = "handshake fixed bit",
    });
    defer allocator.free(handshake);

    var malformed_handshake = try allocator.dupe(u8, handshake);
    defer allocator.free(malformed_handshake);
    malformed_handshake[0] &= ~@as(u8, 0x40);
    try std.testing.expectError(error.InvalidInitialPacket, protection.openHandshakePacket(allocator, handshake_keys, malformed_handshake, 0));

    const zero_rtt_keys = protection.deriveAes128Keys([_]u8{0xcf} ** protection.secret_len);
    const zero_rtt = try protection.sealZeroRttPacket(allocator, zero_rtt_keys, .{
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 3,
        .packet_number_len = 4,
        .payload = "zero rtt fixed bit",
    });
    defer allocator.free(zero_rtt);

    var malformed_zero_rtt = try allocator.dupe(u8, zero_rtt);
    defer allocator.free(malformed_zero_rtt);
    malformed_zero_rtt[0] &= ~@as(u8, 0x40);
    try std.testing.expectError(error.InvalidInitialPacket, protection.openZeroRttPacket(allocator, zero_rtt_keys, malformed_zero_rtt, 0));
}

test "QUIC protected long packets accept negotiated zero fixed bits" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0xd1, 0xd2, 0xd3, 0xd4 };
    const scid = [_]u8{ 0xe1, 0xe2, 0xe3, 0xe4 };

    const initial_keys = protection.deriveInitialSecrets(&dcid).client;
    const initial = try protection.sealInitialPacket(
        allocator,
        initial_keys,
        .{
            .destination_connection_id = &dcid,
            .source_connection_id = &scid,
            .packet_number = 1,
            .fixed_bit = false,
            .payload = "greased initial",
        },
    );
    defer allocator.free(initial);
    try std.testing.expectError(
        error.InvalidInitialPacket,
        protection.openInitialPacket(allocator, initial_keys, initial, 0),
    );
    const initial_info =
        try protection.peekProtectedLongPacketInfoWithFixedBitPolicy(
            initial,
            true,
        );
    try std.testing.expectEqual(
        protection.ProtectedLongPacketType.initial,
        initial_info.packet_type,
    );
    var opened_initial =
        try protection.openInitialPacketWithFixedBitPolicy(
            allocator,
            initial_keys,
            initial,
            0,
            true,
        );
    defer opened_initial.deinit(allocator);
    try std.testing.expect(!opened_initial.fixed_bit);

    const handshake_keys = protection.deriveAes128Keys(
        [_]u8{0xd2} ** protection.secret_len,
    );
    const handshake = try protection.sealHandshakePacket(
        allocator,
        handshake_keys,
        .{
            .destination_connection_id = &dcid,
            .source_connection_id = &scid,
            .packet_number = 2,
            .fixed_bit = false,
            .payload = "greased handshake",
        },
    );
    defer allocator.free(handshake);
    try std.testing.expectError(
        error.InvalidInitialPacket,
        protection.openHandshakePacket(
            allocator,
            handshake_keys,
            handshake,
            0,
        ),
    );
    var opened_handshake =
        try protection.openHandshakePacketWithFixedBitPolicy(
            allocator,
            handshake_keys,
            handshake,
            0,
            true,
        );
    defer opened_handshake.deinit(allocator);
    try std.testing.expect(!opened_handshake.fixed_bit);

    const zero_rtt_keys = protection.deriveAes128Keys(
        [_]u8{0xd3} ** protection.secret_len,
    );
    const zero_rtt = try protection.sealZeroRttPacket(
        allocator,
        zero_rtt_keys,
        .{
            .destination_connection_id = &dcid,
            .source_connection_id = &scid,
            .packet_number = 3,
            .fixed_bit = false,
            .payload = "greased zero rtt",
        },
    );
    defer allocator.free(zero_rtt);
    try std.testing.expectError(
        error.InvalidInitialPacket,
        protection.openZeroRttPacket(
            allocator,
            zero_rtt_keys,
            zero_rtt,
            0,
        ),
    );
    var opened_zero_rtt =
        try protection.openZeroRttPacketWithFixedBitPolicy(
            allocator,
            zero_rtt_keys,
            zero_rtt,
            0,
            true,
        );
    defer opened_zero_rtt.deinit(allocator);
    try std.testing.expect(!opened_zero_rtt.fixed_bit);
}

test "QUIC protected long packets reject oversized connection IDs before AEAD" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0xc1, 0xc2, 0xc3, 0xc4 };
    const keys = protection.deriveInitialSecrets(&dcid).client;

    const initial_first = longHeaderFirstByteForTest(version_1_wire_for_test, .initial, 1);
    const handshake_first = longHeaderFirstByteForTest(version_1_wire_for_test, .handshake, 1);
    const zero_rtt_first = longHeaderFirstByteForTest(version_1_wire_for_test, .zero_rtt, 1);
    const oversized_dcid_initial = [_]u8{ initial_first, 0, 0, 0, 1, 21 };
    const oversized_dcid_handshake = [_]u8{ handshake_first, 0, 0, 0, 1, 21 };
    const oversized_dcid_zero_rtt = [_]u8{ zero_rtt_first, 0, 0, 0, 1, 21 };

    try std.testing.expectError(error.InvalidInitialPacket, protection.openInitialPacket(allocator, keys, &oversized_dcid_initial, 0));
    try std.testing.expectError(error.InvalidInitialPacket, protection.openHandshakePacket(allocator, keys, &oversized_dcid_handshake, 0));
    try std.testing.expectError(error.InvalidInitialPacket, protection.openZeroRttPacket(allocator, keys, &oversized_dcid_zero_rtt, 0));

    const oversized_scid_initial = [_]u8{ initial_first, 0, 0, 0, 1, 4, 1, 2, 3, 4, 21 };
    const oversized_scid_handshake = [_]u8{ handshake_first, 0, 0, 0, 1, 4, 1, 2, 3, 4, 21 };
    const oversized_scid_zero_rtt = [_]u8{ zero_rtt_first, 0, 0, 0, 1, 4, 1, 2, 3, 4, 21 };

    try std.testing.expectError(error.InvalidInitialPacket, protection.openInitialPacket(allocator, keys, &oversized_scid_initial, 0));
    try std.testing.expectError(error.InvalidInitialPacket, protection.openHandshakePacket(allocator, keys, &oversized_scid_handshake, 0));
    try std.testing.expectError(error.InvalidInitialPacket, protection.openZeroRttPacket(allocator, keys, &oversized_scid_zero_rtt, 0));
}

test "QUIC protected long packets reject unsupported versions" {
    const allocator = std.testing.allocator;
    const unsupported_version: u32 = 0xface_b00c;
    const dcid = [_]u8{ 0xe1, 0xe2, 0xe3, 0xe4 };
    const scid = [_]u8{ 0xf1, 0xf2, 0xf3, 0xf4 };
    const keys = protection.deriveInitialSecrets(&dcid).client;

    try std.testing.expectError(error.UnsupportedVersion, protection.sealInitialPacket(allocator, keys, .{
        .version = unsupported_version,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 1,
        .payload = "unsupported initial",
    }));
    try std.testing.expectError(error.UnsupportedVersion, protection.sealHandshakePacket(allocator, keys, .{
        .version = unsupported_version,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 1,
        .payload = "unsupported handshake",
    }));
    try std.testing.expectError(error.UnsupportedVersion, protection.sealZeroRttPacket(allocator, keys, .{
        .version = unsupported_version,
        .destination_connection_id = &dcid,
        .source_connection_id = &scid,
        .packet_number = 1,
        .payload = "unsupported zero rtt",
    }));

    const initial_first = longHeaderFirstByteForTest(version_1_wire_for_test, .initial, 1);
    const handshake_first = longHeaderFirstByteForTest(version_1_wire_for_test, .handshake, 1);
    const zero_rtt_first = longHeaderFirstByteForTest(version_1_wire_for_test, .zero_rtt, 1);
    const unsupported_initial = [_]u8{ initial_first, 0xfa, 0xce, 0xb0, 0x0c, 0, 0 };
    const unsupported_handshake = [_]u8{ handshake_first, 0xfa, 0xce, 0xb0, 0x0c, 0, 0 };
    const unsupported_zero_rtt = [_]u8{ zero_rtt_first, 0xfa, 0xce, 0xb0, 0x0c, 0, 0 };

    try std.testing.expectError(error.UnsupportedVersion, protection.openInitialPacket(allocator, keys, &unsupported_initial, 0));
    try std.testing.expectError(error.UnsupportedVersion, protection.openHandshakePacket(allocator, keys, &unsupported_handshake, 0));
    try std.testing.expectError(error.UnsupportedVersion, protection.openZeroRttPacket(allocator, keys, &unsupported_zero_rtt, 0));
    try std.testing.expectError(error.UnsupportedVersion, protection.peekProtectedLongPacketInfo(&unsupported_initial));
}

test "QUIC protected long packet samples stay inside packet length" {
    const allocator = std.testing.allocator;
    const dcid = [_]u8{ 0xa1, 0xa2, 0xa3, 0xa4 };
    const scid = [_]u8{ 0xb1, 0xb2, 0xb3, 0xb4 };
    const keys = protection.deriveInitialSecrets(&dcid).client;

    var initial: std.ArrayList(u8) = .empty;
    defer initial.deinit(allocator);
    try initial.append(allocator, longHeaderFirstByteForTest(version_1_wire_for_test, .initial, 1));
    try wire.appendInt(&initial, allocator, u32, version_1_wire_for_test, .big);
    try initial.append(allocator, @intCast(dcid.len));
    try initial.appendSlice(allocator, &dcid);
    try initial.append(allocator, @intCast(scid.len));
    try initial.appendSlice(allocator, &scid);
    try varint.encode(&initial, allocator, 0);
    try varint.encode(&initial, allocator, 17);
    try initial.appendNTimes(allocator, 0, 17);
    try initial.appendNTimes(allocator, 0xaa, 32);
    try std.testing.expectError(error.InvalidHeaderProtectionSample, protection.openInitialPacket(allocator, keys, initial.items, 0));

    var handshake: std.ArrayList(u8) = .empty;
    defer handshake.deinit(allocator);
    try handshake.append(allocator, longHeaderFirstByteForTest(version_1_wire_for_test, .handshake, 1));
    try wire.appendInt(&handshake, allocator, u32, version_1_wire_for_test, .big);
    try handshake.append(allocator, @intCast(dcid.len));
    try handshake.appendSlice(allocator, &dcid);
    try handshake.append(allocator, @intCast(scid.len));
    try handshake.appendSlice(allocator, &scid);
    try varint.encode(&handshake, allocator, 17);
    try handshake.appendNTimes(allocator, 0, 17);
    try handshake.appendNTimes(allocator, 0xaa, 32);
    try std.testing.expectError(error.InvalidHeaderProtectionSample, protection.openHandshakePacket(allocator, keys, handshake.items, 0));

    var zero_rtt: std.ArrayList(u8) = .empty;
    defer zero_rtt.deinit(allocator);
    try zero_rtt.append(allocator, longHeaderFirstByteForTest(version_1_wire_for_test, .zero_rtt, 1));
    try wire.appendInt(&zero_rtt, allocator, u32, version_1_wire_for_test, .big);
    try zero_rtt.append(allocator, @intCast(dcid.len));
    try zero_rtt.appendSlice(allocator, &dcid);
    try zero_rtt.append(allocator, @intCast(scid.len));
    try zero_rtt.appendSlice(allocator, &scid);
    try varint.encode(&zero_rtt, allocator, 17);
    try zero_rtt.appendNTimes(allocator, 0, 17);
    try zero_rtt.appendNTimes(allocator, 0xaa, 32);
    try std.testing.expectError(error.InvalidHeaderProtectionSample, protection.openZeroRttPacket(allocator, keys, zero_rtt.items, 0));
}

test "QUIC short packet key update opens next and retained previous generations" {
    const allocator = std.testing.allocator;
    const keys = protection.deriveAes128Keys([_]u8{0xa7} ** protection.secret_len);
    const next = protection.nextAes128PacketProtectionKeys(keys);
    const dcid = [_]u8{ 0x10, 0x20, 0x30, 0x40 };

    const old_packet = try protection.sealShortPacket(allocator, keys, .{
        .destination_connection_id = &dcid,
        .packet_number = 7,
        .packet_number_len = 4,
        .key_phase = false,
        .payload = "old-generation",
    });
    defer allocator.free(old_packet);

    const updated_packet = try protection.sealShortPacket(allocator, next, .{
        .destination_connection_id = &dcid,
        .packet_number = 8,
        .packet_number_len = 4,
        .key_phase = true,
        .payload = "next-generation",
    });
    defer allocator.free(updated_packet);

    var receiver = protection.Aes128KeyPhaseState.init(keys, false);
    var opened_next = try protection.openShortPacketWithKeyUpdate(allocator, receiver.keyUpdateKeys(), updated_packet, dcid.len, 0);
    defer opened_next.deinit(allocator);
    try std.testing.expectEqual(
        protection.OpenedKeyGeneration.next,
        opened_next.key_generation,
    );
    try std.testing.expect(opened_next.peer_initiated_key_update);
    try std.testing.expect(opened_next.packet.key_phase);
    try std.testing.expectEqualStrings("next-generation", opened_next.packet.payload);
    try std.testing.expect(receiver.updateAfterReceiving(opened_next.packet.key_phase));

    var delayed_old = try protection.openShortPacketWithKeyUpdate(allocator, receiver.keyUpdateKeys(), old_packet, dcid.len, 0);
    defer delayed_old.deinit(allocator);
    try std.testing.expectEqual(
        protection.OpenedKeyGeneration.previous,
        delayed_old.key_generation,
    );
    try std.testing.expect(!delayed_old.peer_initiated_key_update);
    try std.testing.expect(!delayed_old.packet.key_phase);
    try std.testing.expectEqualStrings("old-generation", delayed_old.packet.payload);

    receiver.schedulePreviousDiscard(1_000);
    try std.testing.expect(receiver.discardExpiredPrevious(1_000));
    try std.testing.expectError(
        error.AuthenticationFailed,
        protection.openShortPacketWithKeyUpdate(allocator, receiver.keyUpdateKeys(), old_packet, dcid.len, 0),
    );
}

test "QUIC v2 key update profile is explicit and symmetric" {
    const allocator = std.testing.allocator;
    const version = version_2_wire_for_test;
    const current = try protection.deriveAes128KeysForVersion(
        version,
        [_]u8{0xa8} ** protection.secret_len,
    );
    var standard = try protection.KeyPhaseState.initForVersion(
        version,
        current,
        false,
    );
    var compatible = try protection.KeyPhaseState.initForVersionAndProfile(
        version,
        current,
        false,
        .quic_go_v0_59,
    );
    standard.initiateKeyUpdate();
    compatible.initiateKeyUpdate();
    const legacy_next_secret = protection.nextTrafficSecret(current.secret);
    try std.testing.expectEqualSlices(
        u8,
        &legacy_next_secret,
        compatible.currentKeys().traffic_secret.bytes(),
    );
    try std.testing.expect(!std.mem.eql(
        u8,
        standard.currentKeys().traffic_secret.bytes(),
        compatible.currentKeys().traffic_secret.bytes(),
    ));

    const v1_standard = protection.deriveAes128Keys(
        [_]u8{0xa9} ** protection.secret_len,
    );
    var v1_compatible = try protection.KeyPhaseState.initForVersionAndProfile(
        version_1_wire_for_test,
        v1_standard,
        false,
        .quic_go_v0_59,
    );
    v1_compatible.initiateKeyUpdate();
    const v1_expected = protection.nextPacketProtectionKeys(v1_standard);
    try std.testing.expectEqualSlices(
        u8,
        v1_expected.traffic_secret.bytes(),
        v1_compatible.currentKeys().traffic_secret.bytes(),
    );

    const dcid = [_]u8{ 0x20, 0x21, 0x22, 0x23 };
    const packet = try protection.sealShortPacket(
        allocator,
        compatible.currentKeys(),
        .{
            .destination_connection_id = &dcid,
            .packet_number = 8,
            .packet_number_len = 4,
            .key_phase = true,
            .payload = "quic-go-v2-update",
        },
    );
    defer allocator.free(packet);

    var rfc_receiver = try protection.KeyPhaseState.initForVersion(
        version,
        current,
        false,
    );
    try std.testing.expectError(
        error.AuthenticationFailed,
        protection.openShortPacketWithKeyUpdate(
            allocator,
            rfc_receiver.keyUpdateKeys(),
            packet,
            dcid.len,
            0,
        ),
    );

    var receiver = try protection.KeyPhaseState.initForVersionAndProfile(
        version,
        current,
        false,
        .quic_go_v0_59,
    );
    var opened = try protection.openShortPacketWithKeyUpdate(
        allocator,
        receiver.keyUpdateKeys(),
        packet,
        dcid.len,
        0,
    );
    defer opened.deinit(allocator);
    try std.testing.expect(opened.peer_initiated_key_update);
    try std.testing.expectEqualStrings(
        "quic-go-v2-update",
        opened.packet.payload,
    );
}
