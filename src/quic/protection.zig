const std = @import("std");
const vail = @import("vail");
const varint = @import("varint.zig");
const wire = @import("../internal/wire.zig");

pub const initial_salt_v1 = [_]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};

pub const initial_salt_v2 = [_]u8{
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
};

const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const traffic_crypto = vail.quic.traffic_crypto;
const TlsSecret = vail.tls.secret.Secret;

const version_1_wire: u32 = 0x00000001;
const version_2_wire: u32 = 0x6b3343cf;

pub const CipherSuite = traffic_crypto.Suite;
pub const secret_len = HkdfSha256.prk_length;
pub const aes_128_key_len = 16;
pub const max_key_len = traffic_crypto.max_key_len;
pub const iv_len = traffic_crypto.iv_len;
pub const hp_key_len = aes_128_key_len;
pub const aead_tag_len = traffic_crypto.tag_len;
pub const header_protection_sample_len = traffic_crypto.sample_len;
pub const header_protection_mask_len = traffic_crypto.mask_len;
pub const max_packet_number: u64 = varint.max_value;
/// AES connections retain both header-protection and packet AEAD contexts.
pub const prepared_packet_protection_enabled = true;
pub const prepared_aead_context_enabled = true;
/// RFC 9001 Section 6.6 / Appendix B.1 limits for AEAD_AES_128_GCM.
pub const aes_128_gcm_confidentiality_limit =
    CipherSuite.aes_128_gcm_sha256.confidentialityLimit();
pub const aes_128_gcm_integrity_limit =
    CipherSuite.aes_128_gcm_sha256.integrityLimit();

pub const VersionError = error{
    UnsupportedVersion,
};

pub const KeyDerivationError = error{
    HashMismatch,
    InvalidCipherSuite,
};

pub const Error = varint.Error || VersionError || error{
    InvalidInitialPacket,
    InvalidCipherSuite,
    InvalidHeaderProtectionSample,
    InvalidPacketNumber,
    InvalidPacketNumberLength,
    InvalidPayloadLength,
    InvalidReservedBits,
} || std.crypto.errors.AuthenticationError || std.mem.Allocator.Error;

/// Classify errors produced before a protected packet has authenticated.
/// Network receive owners may discard these and continue, but must never use
/// this predicate for errors from authenticated frame or TLS processing.
pub fn isUnauthenticatedOpenError(err: anyerror) bool {
    return switch (err) {
        error.AuthenticationFailed,
        error.BufferTooShort,
        error.IntegerOverflow,
        error.InvalidEncoding,
        error.InvalidHeaderProtectionSample,
        error.InvalidInitialPacket,
        error.InvalidPacketNumber,
        error.InvalidPacketNumberLength,
        error.InvalidPayloadLength,
        error.MalformedVarInt,
        error.UnsupportedVersion,
        error.VarIntTooLarge,
        => true,
        else => false,
    };
}

pub const HeaderForm = enum {
    long,
    short,
};

pub const PacketProtectionKeys = struct {
    suite: CipherSuite = .aes_128_gcm_sha256,
    /// Source-compatible SHA-256 view. Suite-generic code uses
    /// `traffic_secret`, which can carry SHA-384's 48 bytes.
    secret: [secret_len]u8,
    traffic_secret: TlsSecret =
        .fromSha256([_]u8{0} ** secret_len),
    /// Source-compatible AES-128 view. New suite-generic code must use the
    /// packet helpers below, which consume `suite_key` and `suite_hp`.
    key: [aes_128_key_len]u8,
    iv: [iv_len]u8,
    hp: [hp_key_len]u8,
    /// Canonical key storage sized for the largest Vail traffic suite.
    suite_key: [max_key_len]u8 = [_]u8{0} ** max_key_len,
    suite_hp: [max_key_len]u8 = [_]u8{0} ** max_key_len,

    pub fn confidentialityLimit(self: PacketProtectionKeys) u64 {
        return self.suite.confidentialityLimit();
    }

    pub fn integrityLimit(self: PacketProtectionKeys) u64 {
        return self.suite.integrityLimit();
    }
};

/// Packet-protection keys prepared for repeated use by a live connection.
///
/// Vail keeps an initialized pure-Zig AEAD context while this wrapper also
/// retains the AES header-protection schedule, matching the persistent
/// packet/header-key design used by Quinn and quiche. This type owns prepared
/// key state and must be deinitialized exactly once.
pub const PreparedPacketProtectionKeys = struct {
    const HeaderProtection = union(enum) {
        generic,
        aes_128: std.crypto.core.aes.AesEncryptCtx(
            std.crypto.core.aes.Aes128,
        ),
        aes_256: std.crypto.core.aes.AesEncryptCtx(
            std.crypto.core.aes.Aes256,
        ),
    };

    inner: traffic_crypto.PreparedKeys,
    header: HeaderProtection,

    pub fn init(keys: PacketProtectionKeys) PreparedPacketProtectionKeys {
        return .{
            .inner = .init(asVailKeys(keys)),
            .header = switch (keys.suite) {
                .aes_128_gcm_sha256 => .{ .aes_128 = std.crypto.core.aes.Aes128.initEnc(
                    keys.suite_hp[0..aes_128_key_len].*,
                ) },
                .aes_256_gcm_sha384 => .{ .aes_256 = std.crypto.core.aes.Aes256.initEnc(keys.suite_hp) },
                else => .generic,
            },
        };
    }

    pub fn deinit(self: *PreparedPacketProtectionKeys) void {
        self.inner.deinit();
        self.* = undefined;
    }

    /// Heap ownership gives prepared key state a stable address even when its
    /// containing transport connection is moved by value during handoff.
    pub fn createIfAccelerated(
        allocator: std.mem.Allocator,
        keys: PacketProtectionKeys,
    ) std.mem.Allocator.Error!?*PreparedPacketProtectionKeys {
        if (!prepared_packet_protection_enabled or switch (keys.suite) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => false,
            else => true,
        }) return null;
        const prepared = try allocator.create(PreparedPacketProtectionKeys);
        prepared.* = .init(keys);
        return prepared;
    }

    pub fn destroy(
        self: *PreparedPacketProtectionKeys,
        allocator: std.mem.Allocator,
    ) void {
        self.deinit();
        allocator.destroy(self);
    }

    pub fn replace(
        self: *PreparedPacketProtectionKeys,
        keys: PacketProtectionKeys,
    ) void {
        self.inner.deinit();
        self.* = .init(keys);
    }

    fn protect(
        self: *const PreparedPacketProtectionKeys,
        packet_number: u64,
        associated_data: []const u8,
        plaintext: []const u8,
        ciphertext: []u8,
        tag: *[aead_tag_len]u8,
    ) error{InvalidPayloadLength}!void {
        return self.inner.protect(
            packet_number,
            associated_data,
            plaintext,
            ciphertext,
            tag,
        );
    }

    fn open(
        self: *const PreparedPacketProtectionKeys,
        packet_number: u64,
        associated_data: []const u8,
        ciphertext: []const u8,
        tag: [aead_tag_len]u8,
        plaintext: []u8,
    ) (error{InvalidPayloadLength} ||
        std.crypto.errors.AuthenticationError)!void {
        return self.inner.open(
            packet_number,
            associated_data,
            ciphertext,
            tag,
            plaintext,
        );
    }

    fn headerProtectionMask(
        self: *const PreparedPacketProtectionKeys,
        sample: [header_protection_sample_len]u8,
    ) [header_protection_mask_len]u8 {
        var encrypted: [header_protection_sample_len]u8 = undefined;
        switch (self.header) {
            .generic => return self.inner.headerProtectionMask(sample),
            .aes_128 => |*aes| aes.encrypt(&encrypted, &sample),
            .aes_256 => |*aes| aes.encrypt(&encrypted, &sample),
        }
        return encrypted[0..header_protection_mask_len].*;
    }
};

pub const InitialSecrets = struct {
    initial_secret: [secret_len]u8,
    client: PacketProtectionKeys,
    server: PacketProtectionKeys,
};

const HkdfLabels = struct {
    key: []const u8,
    iv: []const u8,
    hp: []const u8,
    ku: []const u8,
};

const hkdf_labels_v1 = HkdfLabels{
    .key = "quic key",
    .iv = "quic iv",
    .hp = "quic hp",
    .ku = "quic ku",
};

const hkdf_labels_v2 = HkdfLabels{
    .key = "quicv2 key",
    .iv = "quicv2 iv",
    .hp = "quicv2 hp",
    .ku = "quicv2 ku",
};

const hkdf_labels_v2_quic_go_v0_59 = HkdfLabels{
    .key = "quicv2 key",
    .iv = "quicv2 iv",
    .hp = "quicv2 hp",
    .ku = "quic ku",
};

const ProtectionProfile = struct {
    salt: *const [initial_salt_v1.len]u8,
    labels: HkdfLabels,
};

pub const InitialPacketOptions = struct {
    version: u32 = 0x00000001,
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    token: []const u8 = &.{},
    packet_number: u64,
    packet_number_len: u8 = 4,
    fixed_bit: bool = true,
    payload: []const u8,
};

pub const OpenedInitialPacket = struct {
    /// The single owned mutable packet backing every slice below.
    storage: []u8,
    version: u32,
    destination_connection_id: []u8,
    source_connection_id: []u8,
    token: []u8,
    packet_number: u64,
    fixed_bit: bool,
    payload: []u8,

    pub fn deinit(self: *OpenedInitialPacket, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
        self.* = undefined;
    }
};

pub const HandshakePacketOptions = struct {
    version: u32 = 0x00000001,
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    packet_number: u64,
    packet_number_len: u8 = 4,
    fixed_bit: bool = true,
    payload: []const u8,
};

pub const OpenedHandshakePacket = struct {
    /// The single owned mutable packet backing every slice below.
    storage: []u8,
    version: u32,
    destination_connection_id: []u8,
    source_connection_id: []u8,
    packet_number: u64,
    fixed_bit: bool,
    payload: []u8,

    pub fn deinit(self: *OpenedHandshakePacket, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
        self.* = undefined;
    }
};

pub const ZeroRttPacketOptions = struct {
    version: u32 = 0x00000001,
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    packet_number: u64,
    packet_number_len: u8 = 4,
    fixed_bit: bool = true,
    payload: []const u8,
};

pub const OpenedZeroRttPacket = struct {
    /// The single owned mutable packet backing every slice below.
    storage: []u8,
    version: u32,
    destination_connection_id: []u8,
    source_connection_id: []u8,
    packet_number: u64,
    fixed_bit: bool,
    payload: []u8,

    pub fn deinit(self: *OpenedZeroRttPacket, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
        self.* = undefined;
    }
};

pub const ProtectedLongPacketType = enum {
    initial,
    zero_rtt,
    handshake,
    retry,
};

pub const ProtectedLongPacketInfo = struct {
    version: u32,
    packet_type: ProtectedLongPacketType,
    destination_connection_id: []const u8,
    source_connection_id: []const u8,
    /// Number of datagram bytes occupied by the first protected long-header
    /// packet, excluding any following coalesced packet.
    len: usize,
};

pub const ShortPacketOptions = struct {
    destination_connection_id: []const u8,
    packet_number: u64,
    packet_number_len: u8 = 4,
    /// RFC 9287 permits clearing this bit only after peer support is known.
    fixed_bit: bool = true,
    spin_bit: bool = false,
    key_phase: bool = false,
    payload: []const u8,
};

pub const OpenedShortPacket = struct {
    destination_connection_id: []u8,
    packet_number: u64,
    fixed_bit: bool,
    spin_bit: bool,
    key_phase: bool,
    payload: []u8,

    pub fn deinit(self: *OpenedShortPacket, allocator: std.mem.Allocator) void {
        allocator.free(self.destination_connection_id);
        allocator.free(self.payload);
        self.* = undefined;
    }
};

pub const OpenedKeyGeneration = enum {
    current,
    next,
    previous,
};

pub const OpenedShortPacketWithKeyUpdate = struct {
    packet: OpenedShortPacket,
    key_generation: OpenedKeyGeneration,
    /// True only when the packet authenticated with the pre-derived next key
    /// generation. Delayed packets opened with a retained previous generation
    /// keep this false so connection state does not advance twice.
    peer_initiated_key_update: bool = false,

    pub fn deinit(self: *OpenedShortPacketWithKeyUpdate, allocator: std.mem.Allocator) void {
        self.packet.deinit(allocator);
        self.* = undefined;
    }
};

pub const OpenedShortPacketView = struct {
    destination_connection_id: []const u8,
    packet_number: u64,
    fixed_bit: bool,
    spin_bit: bool,
    key_phase: bool,
    payload: []u8,
};

/// A phase mismatch leaves the caller's packet byte-for-byte unchanged, so a
/// connection can safely retry it through next/previous key generations.
pub const CurrentKeyOpenResult = union(enum) {
    opened: OpenedShortPacketView,
    key_phase_mismatch: bool,
};

const ShortHeaderPreview = struct {
    first_byte: u8,
    packet_number_len: u8,
    packet_number_offset: usize,
    key_phase: bool,
    mask: [header_protection_mask_len]u8,
};

pub const ShortPacketKeyUpdateKeys = struct {
    current: PacketProtectionKeys,
    next: PacketProtectionKeys,
    current_key_phase: bool,
    previous: ?PacketProtectionKeys = null,
    previous_key_phase: ?bool = null,
};

/// Directional 1-RTT key-phase state.
///
/// Mature QUIC stacks keep packet-protection key update state next to the
/// connection, not in a raw packet codec.  This type captures the reusable
/// crypto portion: current/next key generations, a retained previous
/// generation for reordered packets, and the key phase bit that is visible in
/// short headers after header protection is removed.
pub const KeyPhaseState = struct {
    pub const UpdateProfile = enum {
        rfc,
        /// quic-go v0.59 applies RFC 9001's update label to QUIC v2. This
        /// explicit profile is for pinned interoperability gates; RFC 9369
        /// remains the default for both sending and receiving.
        quic_go_v0_59,
    };

    version: u32,
    update_profile: UpdateProfile,
    current: PacketProtectionKeys,
    next: PacketProtectionKeys,
    current_key_phase: bool,
    key_update_count: u64 = 0,
    previous: ?PacketProtectionKeys = null,
    previous_key_phase: ?bool = null,
    previous_discard_deadline_nanos: ?i64 = null,

    pub fn init(current: PacketProtectionKeys, current_key_phase: bool) KeyPhaseState {
        return initForVersion(
            version_1_wire,
            current,
            current_key_phase,
        ) catch unreachable;
    }

    /// Bind later key updates to the negotiated version's HKDF labels.
    pub fn initForVersion(
        version: u32,
        current: PacketProtectionKeys,
        current_key_phase: bool,
    ) VersionError!KeyPhaseState {
        return initForVersionAndProfile(
            version,
            current,
            current_key_phase,
            .rfc,
        );
    }

    pub fn initForVersionAndProfile(
        version: u32,
        current: PacketProtectionKeys,
        current_key_phase: bool,
        update_profile: UpdateProfile,
    ) VersionError!KeyPhaseState {
        return .{
            .version = version,
            .update_profile = update_profile,
            .current = current,
            .next = try nextPacketProtectionKeysForProfile(
                version,
                current,
                update_profile,
            ),
            .current_key_phase = current_key_phase,
        };
    }

    pub fn currentKeys(self: KeyPhaseState) PacketProtectionKeys {
        return self.current;
    }

    pub fn currentKeyPhase(self: KeyPhaseState) bool {
        return self.current_key_phase;
    }

    pub fn keyUpdateCount(self: KeyPhaseState) u64 {
        return self.key_update_count;
    }

    pub fn previousKeyGeneration(self: KeyPhaseState) ?u64 {
        if (self.previous == null) return null;
        return self.key_update_count -% 1;
    }

    pub fn retainsKeyGeneration(self: KeyPhaseState, generation: u64) bool {
        if (generation == self.key_update_count) return true;
        if (generation == self.key_update_count +| 1) return true;
        if (self.previousKeyGeneration()) |previous_generation| {
            return generation == previous_generation;
        }
        return false;
    }

    pub fn keyUpdateKeys(self: KeyPhaseState) ShortPacketKeyUpdateKeys {
        return .{
            .current = self.current,
            .next = self.next,
            .current_key_phase = self.current_key_phase,
            .previous = self.previous,
            .previous_key_phase = self.previous_key_phase,
        };
    }

    pub fn initiateKeyUpdate(self: *KeyPhaseState) void {
        self.advance();
    }

    pub fn updateAfterReceiving(self: *KeyPhaseState, peer_key_phase: bool) bool {
        if (peer_key_phase == self.current_key_phase) return false;
        self.advance();
        return true;
    }

    pub fn schedulePreviousDiscard(self: *KeyPhaseState, deadline_nanos: i64) void {
        if (self.previous == null) return;
        self.previous_discard_deadline_nanos = deadline_nanos;
    }

    pub fn previousDiscardDeadline(self: KeyPhaseState) ?i64 {
        return self.previous_discard_deadline_nanos;
    }

    pub fn discardExpiredPrevious(self: *KeyPhaseState, now_nanos: i64) bool {
        const deadline = self.previous_discard_deadline_nanos orelse return false;
        if (now_nanos < deadline) return false;
        self.previous = null;
        self.previous_key_phase = null;
        self.previous_discard_deadline_nanos = null;
        return true;
    }

    fn advance(self: *KeyPhaseState) void {
        self.previous = self.current;
        self.previous_key_phase = self.current_key_phase;
        self.previous_discard_deadline_nanos = null;
        self.current = self.next;
        self.next = nextPacketProtectionKeysForProfile(
            self.version,
            self.current,
            self.update_profile,
        ) catch unreachable;
        self.current_key_phase = !self.current_key_phase;
        self.key_update_count +|= 1;
    }
};

pub const Aes128KeyPhaseState = KeyPhaseState;

pub fn deriveInitialSecrets(client_initial_dcid: []const u8) InitialSecrets {
    return deriveInitialSecretsForVersion(version_1_wire, client_initial_dcid) catch unreachable;
}

pub fn deriveInitialSecretsForVersion(version: u32, client_initial_dcid: []const u8) VersionError!InitialSecrets {
    const profile = try protectionProfile(version);
    const initial_secret = HkdfSha256.extract(profile.salt, client_initial_dcid);
    const client_secret = hkdfExpandLabel(initial_secret, "client in", secret_len);
    const server_secret = hkdfExpandLabel(initial_secret, "server in", secret_len);
    return .{
        .initial_secret = initial_secret,
        .client = deriveAes128KeysWithLabels(client_secret, profile.labels),
        .server = deriveAes128KeysWithLabels(server_secret, profile.labels),
    };
}

pub fn deriveAes128Keys(secret: [secret_len]u8) PacketProtectionKeys {
    return deriveAes128KeysWithLabels(secret, hkdf_labels_v1);
}

pub fn deriveAes128KeysForVersion(version: u32, secret: [secret_len]u8) VersionError!PacketProtectionKeys {
    return deriveAes128KeysWithLabels(secret, (try protectionProfile(version)).labels);
}

pub fn deriveKeys(
    suite: CipherSuite,
    secret: [secret_len]u8,
) PacketProtectionKeys {
    return deriveKeysWithLabels(
        suite,
        .fromSha256(secret),
        hkdf_labels_v1,
    ) catch unreachable;
}

fn deriveAes128KeysWithLabels(secret: [secret_len]u8, labels: HkdfLabels) PacketProtectionKeys {
    return deriveKeysWithLabels(
        .aes_128_gcm_sha256,
        .fromSha256(secret),
        labels,
    ) catch unreachable;
}

pub fn deriveKeysForVersion(
    version: u32,
    suite: CipherSuite,
    secret: [secret_len]u8,
) (VersionError || KeyDerivationError)!PacketProtectionKeys {
    return deriveKeysWithLabels(
        suite,
        .fromSha256(secret),
        (try protectionProfile(version)).labels,
    );
}

pub fn deriveKeysForSecretForVersion(
    version: u32,
    suite: CipherSuite,
    traffic_secret: TlsSecret,
) (VersionError || KeyDerivationError)!PacketProtectionKeys {
    return deriveKeysWithLabels(
        suite,
        traffic_secret,
        (try protectionProfile(version)).labels,
    );
}

fn deriveKeysWithLabels(
    suite: CipherSuite,
    traffic_secret: TlsSecret,
    labels: HkdfLabels,
) KeyDerivationError!PacketProtectionKeys {
    const derived = traffic_crypto.Keys.deriveChecked(
        suite,
        traffic_secret,
        .{
            .key = labels.key,
            .iv = labels.iv,
            .hp = labels.hp,
        },
    ) catch |err| switch (err) {
        error.HashMismatch => return error.HashMismatch,
        error.UnsupportedCipherSuite => return error.InvalidCipherSuite,
    };
    const compatibility_secret = if (traffic_secret.hash == .sha256)
        traffic_secret.sha256() catch unreachable
    else
        [_]u8{0} ** secret_len;
    return .{
        .suite = suite,
        .secret = compatibility_secret,
        .traffic_secret = traffic_secret,
        .key = derived.key[0..aes_128_key_len].*,
        .iv = derived.iv,
        .hp = derived.hp[0..hp_key_len].*,
        .suite_key = derived.key,
        .suite_hp = derived.hp,
    };
}

pub fn deriveChaCha20Keys(
    secret: [secret_len]u8,
) PacketProtectionKeys {
    return deriveKeysWithLabels(
        .chacha20_poly1305_sha256,
        .fromSha256(secret),
        hkdf_labels_v1,
    ) catch unreachable;
}

pub fn nextAes128TrafficSecret(secret: [secret_len]u8) [secret_len]u8 {
    return nextTrafficSecret(secret);
}

pub fn nextAes128TrafficSecretForVersion(version: u32, secret: [secret_len]u8) VersionError![secret_len]u8 {
    return nextTrafficSecretForVersion(version, secret);
}

pub fn nextTrafficSecret(secret: [secret_len]u8) [secret_len]u8 {
    return nextTrafficSecretForVersion(version_1_wire, secret) catch unreachable;
}

pub fn nextTrafficSecretForVersion(version: u32, secret: [secret_len]u8) VersionError![secret_len]u8 {
    return hkdfExpandLabel(secret, (try protectionProfile(version)).labels.ku, secret_len);
}

/// Derive the next QUIC 1-RTT packet-protection generation.
///
/// RFC 9001 key updates derive a new traffic secret with the `quic ku` label.
/// The packet protection key and IV change, while the header-protection key is
/// retained for the life of the connection so the key phase bit itself remains
/// protected consistently across generations.
pub fn nextAes128PacketProtectionKeys(current: PacketProtectionKeys) PacketProtectionKeys {
    return nextPacketProtectionKeys(current);
}

pub fn nextAes128PacketProtectionKeysForVersion(version: u32, current: PacketProtectionKeys) VersionError!PacketProtectionKeys {
    return nextPacketProtectionKeysForVersion(version, current);
}

pub fn nextPacketProtectionKeys(current: PacketProtectionKeys) PacketProtectionKeys {
    return nextPacketProtectionKeysForVersion(version_1_wire, current) catch unreachable;
}

pub fn nextPacketProtectionKeysForVersion(version: u32, current: PacketProtectionKeys) VersionError!PacketProtectionKeys {
    const labels = (try protectionProfile(version)).labels;
    return nextPacketProtectionKeysWithLabels(current, labels);
}

pub fn nextPacketProtectionKeysForProfile(
    version: u32,
    current: PacketProtectionKeys,
    profile: KeyPhaseState.UpdateProfile,
) VersionError!PacketProtectionKeys {
    const labels = if (version == version_2_wire and
        profile == .quic_go_v0_59)
        hkdf_labels_v2_quic_go_v0_59
    else
        (try protectionProfile(version)).labels;
    return nextPacketProtectionKeysWithLabels(current, labels);
}

fn nextPacketProtectionKeysWithLabels(
    current: PacketProtectionKeys,
    labels: HkdfLabels,
) PacketProtectionKeys {
    const next_secret = traffic_crypto.nextTrafficSecret(
        current.suite,
        current.traffic_secret,
        .{
            .key = labels.key,
            .iv = labels.iv,
            .hp = labels.hp,
            .ku = labels.ku,
        },
    ) catch unreachable;
    var next = deriveKeysWithLabels(
        current.suite,
        next_secret,
        labels,
    ) catch unreachable;
    next.hp = current.hp;
    next.suite_hp = current.suite_hp;
    return next;
}

pub fn hkdfExpandLabel(secret: [secret_len]u8, label: []const u8, comptime len: usize) [len]u8 {
    return std.crypto.tls.hkdfExpandLabel(HkdfSha256, secret, label, "", len);
}

pub fn packetProtectionNonce(iv: [iv_len]u8, packet_number: u64) [iv_len]u8 {
    return traffic_crypto.packetNonce(iv, packet_number);
}

/// RFC 10069 §2.4 path-and-packet-number nonce support.
///
/// The 96-bit PPN places the 32-bit path ID in network byte order ahead of
/// the 62-bit packet number, so XORing the path ID into the IV prefix is
/// equivalent to constructing the PPN explicitly. Path 0 leaves the IV
/// untouched and therefore preserves the RFC 9001 nonce exactly.
pub fn pathAdjustedIv(iv: [iv_len]u8, path_id: u32) [iv_len]u8 {
    var adjusted = iv;
    const encoded = std.mem.nativeToBig(u32, path_id);
    const path_bytes: [4]u8 = @bitCast(encoded);
    for (adjusted[0..4], path_bytes) |*byte, path| byte.* ^= path;
    return adjusted;
}

pub fn packetProtectionNonceForPath(
    iv: [iv_len]u8,
    path_id: u32,
    packet_number: u64,
) [iv_len]u8 {
    std.debug.assert(packet_number <= max_packet_number);
    return packetProtectionNonce(pathAdjustedIv(iv, path_id), packet_number);
}

/// Return a key set whose IV is pre-XORed with the RFC 10069 path ID.
///
/// Because the PPN prefix and packet-number suffix occupy disjoint IV bytes,
/// the adjusted key set reproduces `packetProtectionNonceForPath` through the
/// ordinary RFC 9001 seal/open path. Path 0 is a no-op, and prepared key sets
/// can be built per path with `PreparedPacketProtectionKeys.init(withPathIv(...))`.
pub fn withPathIv(keys: PacketProtectionKeys, path_id: u32) PacketProtectionKeys {
    var adjusted = keys;
    adjusted.iv = pathAdjustedIv(keys.iv, path_id);
    return adjusted;
}

/// Apply `withPathIv` to every key generation used by 1-RTT key updates.
pub fn keyUpdateKeysWithPathIv(
    keys: ShortPacketKeyUpdateKeys,
    path_id: u32,
) ShortPacketKeyUpdateKeys {
    if (path_id == 0) return keys;
    return .{
        .current = withPathIv(keys.current, path_id),
        .next = withPathIv(keys.next, path_id),
        .current_key_phase = keys.current_key_phase,
        .previous = if (keys.previous) |previous|
            withPathIv(previous, path_id)
        else
            null,
        .previous_key_phase = keys.previous_key_phase,
    };
}

pub fn aes128HeaderProtectionMask(hp_key: [hp_key_len]u8, sample: [header_protection_sample_len]u8) [header_protection_mask_len]u8 {
    var extended = [_]u8{0} ** max_key_len;
    extended[0..hp_key_len].* = hp_key;
    return headerProtectionMask(.aes_128_gcm_sha256, extended, sample);
}

fn headerProtectionMask(
    suite: CipherSuite,
    hp_key: [max_key_len]u8,
    sample: [header_protection_sample_len]u8,
) [header_protection_mask_len]u8 {
    return (traffic_crypto.Keys{
        .suite = suite,
        .secret = [_]u8{0} ** secret_len,
        .key = [_]u8{0} ** max_key_len,
        .iv = [_]u8{0} ** iv_len,
        .hp = hp_key,
    }).headerProtectionMask(sample);
}

pub fn applyHeaderProtectionForKeys(
    keys: PacketProtectionKeys,
    header_form: HeaderForm,
    packet: []u8,
    pn_offset: usize,
) Error!void {
    const provider = asVailKeys(keys);
    return applyHeaderProtectionWithProvider(
        &provider,
        header_form,
        packet,
        pn_offset,
    );
}

fn applyHeaderProtectionWithProvider(
    provider: anytype,
    header_form: HeaderForm,
    packet: []u8,
    pn_offset: usize,
) Error!void {
    if (pn_offset + 4 + header_protection_sample_len > packet.len) {
        return error.InvalidHeaderProtectionSample;
    }
    const sample =
        packet[pn_offset + 4 ..][0..header_protection_sample_len].*;
    const mask = provider.headerProtectionMask(sample);
    const pn_len = @as(usize, (packet[0] & 0x03) + 1);
    try applyHeaderProtectionMask(
        header_form,
        &packet[0],
        packet[pn_offset .. pn_offset + pn_len],
        mask,
    );
}

pub fn removeHeaderProtectionForKeys(
    keys: PacketProtectionKeys,
    header_form: HeaderForm,
    packet: []u8,
    pn_offset: usize,
) Error!void {
    if (pn_offset + 4 + header_protection_sample_len > packet.len) {
        return error.InvalidHeaderProtectionSample;
    }
    const sample =
        packet[pn_offset + 4 ..][0..header_protection_sample_len].*;
    const mask = asVailKeys(keys).headerProtectionMask(sample);
    packet[0] ^= mask[0] & switch (header_form) {
        .long => @as(u8, 0x0f),
        .short => @as(u8, 0x1f),
    };
    const pn_len = @as(usize, (packet[0] & 0x03) + 1);
    if (pn_offset + pn_len > packet.len) {
        return error.InvalidPacketNumberLength;
    }
    for (packet[pn_offset .. pn_offset + pn_len], 0..) |*byte, index| {
        byte.* ^= mask[index + 1];
    }
}

pub fn peekShortPacketKeyPhaseForKeys(
    keys: PacketProtectionKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
) Error!bool {
    return peekShortPacketKeyPhaseForKeysWithFixedBitPolicy(
        keys,
        packet,
        destination_connection_id_len,
        false,
    );
}

pub fn peekShortPacketKeyPhaseForKeysWithFixedBitPolicy(
    keys: PacketProtectionKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
    allow_zero_fixed_bit: bool,
) Error!bool {
    return (try previewShortHeaderForKeysWithFixedBitPolicy(
        keys,
        packet,
        destination_connection_id_len,
        allow_zero_fixed_bit,
    )).key_phase;
}

fn previewShortHeaderForKeysWithFixedBitPolicy(
    keys: PacketProtectionKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
    allow_zero_fixed_bit: bool,
) Error!ShortHeaderPreview {
    const provider = asVailKeys(keys);
    return previewShortHeaderWithProvider(
        &provider,
        packet,
        destination_connection_id_len,
        allow_zero_fixed_bit,
    );
}

fn previewShortHeaderWithProvider(
    provider: anytype,
    packet: []const u8,
    destination_connection_id_len: usize,
    allow_zero_fixed_bit: bool,
) Error!ShortHeaderPreview {
    if (destination_connection_id_len > 20) return error.InvalidInitialPacket;
    if (packet.len < 1 + destination_connection_id_len + 1 + aead_tag_len or
        (packet[0] & 0x80) != 0 or
        (!allow_zero_fixed_bit and (packet[0] & 0x40) == 0))
    {
        return error.InvalidInitialPacket;
    }
    const pn_offset = 1 + destination_connection_id_len;
    if (pn_offset + 4 + header_protection_sample_len > packet.len) {
        return error.InvalidHeaderProtectionSample;
    }
    const sample =
        packet[pn_offset + 4 ..][0..header_protection_sample_len].*;
    const mask = provider.headerProtectionMask(sample);
    const first = packet[0] ^ (mask[0] & 0x1f);
    if ((first & 0x80) != 0 or
        (!allow_zero_fixed_bit and (first & 0x40) == 0))
    {
        return error.InvalidInitialPacket;
    }
    const packet_number_len: u8 = (first & 0x03) + 1;
    if (pn_offset + packet_number_len > packet.len) {
        return error.InvalidPacketNumberLength;
    }
    return .{
        .first_byte = first,
        .packet_number_len = packet_number_len,
        .packet_number_offset = pn_offset,
        .key_phase = (first & 0x04) != 0,
        .mask = mask,
    };
}

pub fn applyHeaderProtectionMask(
    header_form: HeaderForm,
    first_byte: *u8,
    packet_number_bytes: []u8,
    mask: [header_protection_mask_len]u8,
) Error!void {
    if (packet_number_bytes.len == 0 or packet_number_bytes.len > 4) return error.InvalidPacketNumberLength;
    const first_byte_mask: u8 = switch (header_form) {
        .long => 0x0f,
        .short => 0x1f,
    };
    first_byte.* ^= mask[0] & first_byte_mask;
    for (packet_number_bytes, 0..) |*byte, i| {
        byte.* ^= mask[i + 1];
    }
}

pub fn protectPayload(
    keys: PacketProtectionKeys,
    packet_number: u64,
    associated_data: []const u8,
    plaintext: []const u8,
    ciphertext: []u8,
    tag: *[aead_tag_len]u8,
) Error!void {
    try validatePacketNumber(packet_number);
    const provider = asVailKeys(keys);
    try provider.protect(
        packet_number,
        associated_data,
        plaintext,
        ciphertext,
        tag,
    );
}

pub fn openPayload(
    keys: PacketProtectionKeys,
    packet_number: u64,
    associated_data: []const u8,
    ciphertext: []const u8,
    tag: [aead_tag_len]u8,
    plaintext: []u8,
) Error!void {
    try validatePacketNumber(packet_number);
    const provider = asVailKeys(keys);
    try provider.open(
        packet_number,
        associated_data,
        ciphertext,
        tag,
        plaintext,
    );
}

pub fn protectAes128Payload(
    keys: PacketProtectionKeys,
    packet_number: u64,
    associated_data: []const u8,
    plaintext: []const u8,
    ciphertext: []u8,
    tag: *[aead_tag_len]u8,
) Error!void {
    if (keys.suite != .aes_128_gcm_sha256) {
        return error.InvalidPayloadLength;
    }
    try protectPayload(
        keys,
        packet_number,
        associated_data,
        plaintext,
        ciphertext,
        tag,
    );
}

pub fn openAes128Payload(
    keys: PacketProtectionKeys,
    packet_number: u64,
    associated_data: []const u8,
    ciphertext: []const u8,
    tag: [aead_tag_len]u8,
    plaintext: []u8,
) Error!void {
    if (keys.suite != .aes_128_gcm_sha256) {
        return error.InvalidPayloadLength;
    }
    try openPayload(
        keys,
        packet_number,
        associated_data,
        ciphertext,
        tag,
        plaintext,
    );
}

fn asVailKeys(keys: PacketProtectionKeys) traffic_crypto.Keys {
    var suite_key = keys.suite_key;
    var suite_hp = keys.suite_hp;
    if (keys.suite == .aes_128_gcm_sha256) {
        suite_key[0..aes_128_key_len].* = keys.key;
        suite_hp[0..hp_key_len].* = keys.hp;
    }
    return .{
        .suite = keys.suite,
        .secret = keys.secret,
        .traffic_secret = keys.traffic_secret,
        .key = suite_key,
        .iv = keys.iv,
        .hp = suite_hp,
    };
}

pub fn packetNumberLen(packet_number: u64, largest_acknowledged: ?u64) u8 {
    // RFC 9000 Section 17.1 / Appendix A.2: the truncated packet number must
    // represent more than twice the distance from the largest acknowledged
    // packet.  Implementations such as tquic and s2n-quic compute the shortest
    // valid encoding from that distance and then freely use a longer encoding
    // when packet construction needs it.
    const outstanding = if (largest_acknowledged) |largest|
        packet_number -| largest
    else
        packet_number +| 1;
    const significant_bits: u7 = if (outstanding == 0) 0 else @intCast(@bitSizeOf(u64) - @clz(outstanding));
    const required_bits = significant_bits + 1;
    const bytes = @max(@as(u7, 1), (required_bits + 7) / 8);
    return @intCast(@min(bytes, 4));
}

pub fn packetNumberLenForPayload(packet_number: u64, largest_acknowledged: ?u64, payload_len: usize) u8 {
    const adaptive = packetNumberLen(packet_number, largest_acknowledged);
    return @max(adaptive, minimumPacketNumberLenForHeaderProtection(payload_len));
}

pub fn minimumPacketNumberLenForHeaderProtection(payload_len: usize) u8 {
    // QUIC header protection samples 16 bytes starting four bytes after the
    // packet-number offset, regardless of the actual packet-number length.
    // Because the AEAD tag already contributes 16 bytes, an unpadded packet
    // needs `packet_number_len + payload_len >= 4`.  Use a longer packet
    // number for tiny payloads instead of silently producing an unprotectable
    // packet; callers that insert PADDING can still request a shorter length
    // directly through the seal*Packet options.
    if (payload_len >= 3) return 1;
    return @intCast(4 - payload_len);
}

pub fn protectedLongPacketCapacity(
    destination_connection_id_len: usize,
    source_connection_id_len: usize,
    token_len: usize,
    has_token_length_field: bool,
    packet_number_len: usize,
    payload_len: usize,
) Error!usize {
    var len: usize = 1 + 4 + 1 + 1;
    len = std.math.add(usize, len, destination_connection_id_len) catch
        return error.InvalidPayloadLength;
    len = std.math.add(usize, len, source_connection_id_len) catch
        return error.InvalidPayloadLength;
    if (has_token_length_field) {
        len = std.math.add(usize, len, try varint.length(token_len)) catch
            return error.InvalidPayloadLength;
        len = std.math.add(usize, len, token_len) catch
            return error.InvalidPayloadLength;
    }
    const protected_payload_len = std.math.add(
        usize,
        packet_number_len,
        payload_len,
    ) catch return error.InvalidPayloadLength;
    const protected_len = std.math.add(
        usize,
        protected_payload_len,
        aead_tag_len,
    ) catch return error.InvalidPayloadLength;
    // The payload length is known at sealing time, so reserve the exact QUIC
    // varint width rather than the former eight-byte worst case. Besides
    // avoiding over-allocation, exact capacity lets `toOwnedSlice` transfer
    // packet storage without a shrink remap on every long-header packet.
    len = std.math.add(
        usize,
        len,
        try varint.length(protected_len),
    ) catch return error.InvalidPayloadLength;
    len = std.math.add(usize, len, packet_number_len) catch
        return error.InvalidPayloadLength;
    len = std.math.add(usize, len, payload_len) catch
        return error.InvalidPayloadLength;
    return std.math.add(usize, len, aead_tag_len) catch
        return error.InvalidPayloadLength;
}

pub fn sealInitialPacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    options: InitialPacketOptions,
) Error![]u8 {
    if (keys.suite != .aes_128_gcm_sha256) {
        return error.InvalidCipherSuite;
    }
    try validateProtectedVersion(options.version);
    try validatePacketNumberLen(options.packet_number_len);
    try validatePacketNumber(options.packet_number);
    if (options.destination_connection_id.len > 20 or
        options.source_connection_id.len > 20)
    {
        return error.InvalidInitialPacket;
    }
    const packet_len = try protectedLongPacketCapacity(
        options.destination_connection_id.len,
        options.source_connection_id.len,
        options.token.len,
        true,
        options.packet_number_len,
        options.payload.len,
    );
    const packet = try allocator.alloc(u8, packet_len);
    errdefer allocator.free(packet);
    const written = try sealInitialPacketInto(packet, keys, options);
    std.debug.assert(written.len == packet.len);
    return packet;
}

/// Seal an Initial packet directly into caller-provided storage. This keeps a
/// preallocated multi-packet flight free of allocator calls after the first
/// AEAD nonce has been consumed.
pub fn sealInitialPacketInto(
    out: []u8,
    keys: PacketProtectionKeys,
    options: InitialPacketOptions,
) Error![]u8 {
    // RFC 9001 fixes Initial protection to AES-128-GCM independently of the
    // later TLS cipher-suite negotiation.
    if (keys.suite != .aes_128_gcm_sha256) {
        return error.InvalidCipherSuite;
    }
    try validateProtectedVersion(options.version);
    try validatePacketNumberLen(options.packet_number_len);
    try validatePacketNumber(options.packet_number);
    if (options.destination_connection_id.len > 20 or options.source_connection_id.len > 20) return error.InvalidInitialPacket;

    const pn_len = @as(usize, options.packet_number_len);
    const packet_len = try protectedLongPacketCapacity(
        options.destination_connection_id.len,
        options.source_connection_id.len,
        options.token.len,
        true,
        pn_len,
        options.payload.len,
    );
    if (out.len < packet_len) return error.BufferTooShort;
    const packet = out[0..packet_len];
    var offset: usize = 0;
    const first_byte: u8 = longHeaderFirstByte(
        options.version,
        .initial,
        options.packet_number_len,
        options.fixed_bit,
    );
    packet[offset] = first_byte;
    offset += 1;
    std.mem.writeInt(u32, packet[offset..][0..4], options.version, .big);
    offset += 4;
    packet[offset] = @intCast(options.destination_connection_id.len);
    offset += 1;
    @memcpy(
        packet[offset..][0..options.destination_connection_id.len],
        options.destination_connection_id,
    );
    offset += options.destination_connection_id.len;
    packet[offset] = @intCast(options.source_connection_id.len);
    offset += 1;
    @memcpy(
        packet[offset..][0..options.source_connection_id.len],
        options.source_connection_id,
    );
    offset += options.source_connection_id.len;
    const encoded_token_len = try varint.encodeInto(
        packet[offset..],
        options.token.len,
    );
    offset += encoded_token_len.len;
    @memcpy(packet[offset..][0..options.token.len], options.token);
    offset += options.token.len;

    const protected_payload_len = std.math.add(
        usize,
        options.payload.len,
        aead_tag_len,
    ) catch return error.InvalidPayloadLength;
    const protected_len = std.math.add(
        usize,
        pn_len,
        protected_payload_len,
    ) catch return error.InvalidPayloadLength;
    try validateLongHeaderProtectionSampleBounds(protected_len);
    const encoded_protected_len = try varint.encodeInto(
        packet[offset..],
        protected_len,
    );
    offset += encoded_protected_len.len;
    const pn_offset = offset;
    try writeTruncatedPacketNumber(
        packet[offset..][0..pn_len],
        options.packet_number,
    );
    offset += pn_len;
    const payload_offset = offset;

    const ciphertext = packet[payload_offset..][0..options.payload.len];
    const tag = packet[payload_offset + options.payload.len ..][0..aead_tag_len];
    try protectPayload(
        keys,
        options.packet_number,
        packet[0..payload_offset],
        options.payload,
        ciphertext,
        tag,
    );
    try applyHeaderProtectionForKeys(keys, .long, packet, pn_offset);
    return packet;
}

pub fn openInitialPacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
) Error!OpenedInitialPacket {
    return openInitialPacketWithFixedBitPolicy(
        allocator,
        keys,
        packet,
        expected_packet_number,
        false,
    );
}

pub fn openInitialPacketWithFixedBitPolicy(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!OpenedInitialPacket {
    if (keys.suite != .aes_128_gcm_sha256) {
        return error.InvalidCipherSuite;
    }
    const bytes = try allocator.dupe(u8, packet);
    errdefer allocator.free(bytes);
    if (bytes.len < 7 or (bytes[0] & 0x80) == 0) return error.InvalidInitialPacket;

    var cursor = wire.Cursor.init(bytes);
    const protected_first_byte = try cursor.readByte();
    try validateLongHeaderFixedBitPolicy(
        protected_first_byte,
        allow_zero_fixed_bit,
    );
    const version = try cursor.readInt(u32, .big);
    try validateProtectedVersion(version);
    if (protectedLongPacketType(protected_first_byte, version) != .initial) return error.InvalidInitialPacket;
    const dcid_len = try cursor.readByte();
    try validateLongHeaderConnectionIdLen(dcid_len);
    const dcid = @constCast(try cursor.readSlice(dcid_len));
    const scid_len = try cursor.readByte();
    try validateLongHeaderConnectionIdLen(scid_len);
    const scid = @constCast(try cursor.readSlice(scid_len));
    const token_len = std.math.cast(usize, try varint.decode(&cursor)) orelse return error.InvalidInitialPacket;
    const token = @constCast(try cursor.readSlice(token_len));
    const protected_len = std.math.cast(usize, try varint.decode(&cursor)) orelse return error.InvalidInitialPacket;
    const pn_offset = cursor.pos;
    if (bytes.len < pn_offset + protected_len) return error.BufferTooShort;
    try validateLongHeaderProtectionSampleBounds(protected_len);

    try removeHeaderProtectionForKeys(keys, .long, bytes, pn_offset);
    if ((bytes[0] & 0x80) == 0 or protectedLongPacketType(bytes[0], version) != .initial) return error.InvalidInitialPacket;
    try validateLongHeaderFixedBitPolicy(
        bytes[0],
        allow_zero_fixed_bit,
    );
    const pn_len = @as(usize, (bytes[0] & 0x03) + 1);
    if (protected_len < pn_len + aead_tag_len) return error.InvalidInitialPacket;
    const payload_offset = pn_offset + pn_len;
    const packet_number = try reconstructPacketNumber(expected_packet_number, bytes[pn_offset..payload_offset]);
    const packet_end = pn_offset + protected_len;
    const ciphertext = bytes[payload_offset .. packet_end - aead_tag_len];
    const tag = bytes[packet_end - aead_tag_len .. packet_end][0..aead_tag_len].*;

    try openPayload(
        keys,
        packet_number,
        bytes[0..payload_offset],
        ciphertext,
        tag,
        ciphertext,
    );
    try validateLongHeaderReservedBits(bytes[0]);

    return .{
        .storage = bytes,
        .version = version,
        .destination_connection_id = dcid,
        .source_connection_id = scid,
        .token = token,
        .packet_number = packet_number,
        .fixed_bit = (bytes[0] & 0x40) != 0,
        .payload = ciphertext,
    };
}

pub fn sealHandshakePacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    options: HandshakePacketOptions,
) Error![]u8 {
    try validateProtectedVersion(options.version);
    try validatePacketNumberLen(options.packet_number_len);
    try validatePacketNumber(options.packet_number);
    if (options.destination_connection_id.len > 20 or
        options.source_connection_id.len > 20)
    {
        return error.InvalidInitialPacket;
    }
    const packet_len = try protectedLongPacketCapacity(
        options.destination_connection_id.len,
        options.source_connection_id.len,
        0,
        false,
        options.packet_number_len,
        options.payload.len,
    );
    const packet = try allocator.alloc(u8, packet_len);
    errdefer allocator.free(packet);
    const written = try sealHandshakePacketInto(packet, keys, options);
    std.debug.assert(written.len == packet.len);
    return packet;
}

/// Seal a Handshake packet directly into caller-provided storage.
pub fn sealHandshakePacketInto(
    out: []u8,
    keys: PacketProtectionKeys,
    options: HandshakePacketOptions,
) Error![]u8 {
    try validateProtectedVersion(options.version);
    try validatePacketNumberLen(options.packet_number_len);
    try validatePacketNumber(options.packet_number);
    if (options.destination_connection_id.len > 20 or options.source_connection_id.len > 20) return error.InvalidInitialPacket;

    const pn_len = @as(usize, options.packet_number_len);
    const packet_len = try protectedLongPacketCapacity(
        options.destination_connection_id.len,
        options.source_connection_id.len,
        0,
        false,
        pn_len,
        options.payload.len,
    );
    if (out.len < packet_len) return error.BufferTooShort;
    const packet = out[0..packet_len];
    var offset: usize = 0;
    const first_byte: u8 = longHeaderFirstByte(
        options.version,
        .handshake,
        options.packet_number_len,
        options.fixed_bit,
    );
    packet[offset] = first_byte;
    offset += 1;
    std.mem.writeInt(u32, packet[offset..][0..4], options.version, .big);
    offset += 4;
    packet[offset] = @intCast(options.destination_connection_id.len);
    offset += 1;
    @memcpy(
        packet[offset..][0..options.destination_connection_id.len],
        options.destination_connection_id,
    );
    offset += options.destination_connection_id.len;
    packet[offset] = @intCast(options.source_connection_id.len);
    offset += 1;
    @memcpy(
        packet[offset..][0..options.source_connection_id.len],
        options.source_connection_id,
    );
    offset += options.source_connection_id.len;

    const protected_payload_len = std.math.add(
        usize,
        options.payload.len,
        aead_tag_len,
    ) catch return error.InvalidPayloadLength;
    const protected_len = std.math.add(
        usize,
        pn_len,
        protected_payload_len,
    ) catch return error.InvalidPayloadLength;
    try validateLongHeaderProtectionSampleBounds(protected_len);
    const encoded_protected_len = try varint.encodeInto(
        packet[offset..],
        protected_len,
    );
    offset += encoded_protected_len.len;
    const pn_offset = offset;
    try writeTruncatedPacketNumber(
        packet[offset..][0..pn_len],
        options.packet_number,
    );
    offset += pn_len;
    const payload_offset = offset;

    const ciphertext = packet[payload_offset..][0..options.payload.len];
    const tag = packet[payload_offset + options.payload.len ..][0..aead_tag_len];
    try protectPayload(
        keys,
        options.packet_number,
        packet[0..payload_offset],
        options.payload,
        ciphertext,
        tag,
    );
    try applyHeaderProtectionForKeys(keys, .long, packet, pn_offset);
    return packet;
}

pub fn openHandshakePacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
) Error!OpenedHandshakePacket {
    return openHandshakePacketWithFixedBitPolicy(
        allocator,
        keys,
        packet,
        expected_packet_number,
        false,
    );
}

pub fn openHandshakePacketWithFixedBitPolicy(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!OpenedHandshakePacket {
    const bytes = try allocator.dupe(u8, packet);
    errdefer allocator.free(bytes);
    if (bytes.len < 7 or (bytes[0] & 0x80) == 0) return error.InvalidInitialPacket;

    var cursor = wire.Cursor.init(bytes);
    const protected_first_byte = try cursor.readByte();
    try validateLongHeaderFixedBitPolicy(
        protected_first_byte,
        allow_zero_fixed_bit,
    );
    const version = try cursor.readInt(u32, .big);
    try validateProtectedVersion(version);
    if (protectedLongPacketType(protected_first_byte, version) != .handshake) return error.InvalidInitialPacket;
    const dcid_len = try cursor.readByte();
    try validateLongHeaderConnectionIdLen(dcid_len);
    const dcid = @constCast(try cursor.readSlice(dcid_len));
    const scid_len = try cursor.readByte();
    try validateLongHeaderConnectionIdLen(scid_len);
    const scid = @constCast(try cursor.readSlice(scid_len));
    const protected_len = std.math.cast(usize, try varint.decode(&cursor)) orelse return error.InvalidInitialPacket;
    const pn_offset = cursor.pos;
    if (bytes.len < pn_offset + protected_len) return error.BufferTooShort;
    try validateLongHeaderProtectionSampleBounds(protected_len);

    try removeHeaderProtectionForKeys(keys, .long, bytes, pn_offset);
    if ((bytes[0] & 0x80) == 0 or protectedLongPacketType(bytes[0], version) != .handshake) return error.InvalidInitialPacket;
    try validateLongHeaderFixedBitPolicy(
        bytes[0],
        allow_zero_fixed_bit,
    );
    const pn_len = @as(usize, (bytes[0] & 0x03) + 1);
    if (protected_len < pn_len + aead_tag_len) return error.InvalidInitialPacket;
    const payload_offset = pn_offset + pn_len;
    const packet_number = try reconstructPacketNumber(expected_packet_number, bytes[pn_offset..payload_offset]);
    const packet_end = pn_offset + protected_len;
    const ciphertext = bytes[payload_offset .. packet_end - aead_tag_len];
    const tag = bytes[packet_end - aead_tag_len .. packet_end][0..aead_tag_len].*;

    try openPayload(
        keys,
        packet_number,
        bytes[0..payload_offset],
        ciphertext,
        tag,
        ciphertext,
    );
    try validateLongHeaderReservedBits(bytes[0]);

    return .{
        .storage = bytes,
        .version = version,
        .destination_connection_id = dcid,
        .source_connection_id = scid,
        .packet_number = packet_number,
        .fixed_bit = (bytes[0] & 0x40) != 0,
        .payload = ciphertext,
    };
}

pub fn sealZeroRttPacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    options: ZeroRttPacketOptions,
) Error![]u8 {
    try validateProtectedVersion(options.version);
    try validatePacketNumberLen(options.packet_number_len);
    try validatePacketNumber(options.packet_number);
    if (options.destination_connection_id.len > 20 or
        options.source_connection_id.len > 20)
    {
        return error.InvalidInitialPacket;
    }
    const packet_len = try protectedLongPacketCapacity(
        options.destination_connection_id.len,
        options.source_connection_id.len,
        0,
        false,
        options.packet_number_len,
        options.payload.len,
    );
    const packet = try allocator.alloc(u8, packet_len);
    errdefer allocator.free(packet);
    const written = try sealZeroRttPacketInto(packet, keys, options);
    std.debug.assert(written.len == packet.len);
    return packet;
}

/// Seal a 0-RTT packet directly into caller-provided storage.
pub fn sealZeroRttPacketInto(
    out: []u8,
    keys: PacketProtectionKeys,
    options: ZeroRttPacketOptions,
) Error![]u8 {
    try validateProtectedVersion(options.version);
    try validatePacketNumberLen(options.packet_number_len);
    try validatePacketNumber(options.packet_number);
    if (options.destination_connection_id.len > 20 or options.source_connection_id.len > 20) return error.InvalidInitialPacket;

    const pn_len = @as(usize, options.packet_number_len);
    const packet_len = try protectedLongPacketCapacity(
        options.destination_connection_id.len,
        options.source_connection_id.len,
        0,
        false,
        pn_len,
        options.payload.len,
    );
    if (out.len < packet_len) return error.BufferTooShort;
    const packet = out[0..packet_len];
    var offset: usize = 0;
    const first_byte: u8 = longHeaderFirstByte(
        options.version,
        .zero_rtt,
        options.packet_number_len,
        options.fixed_bit,
    );
    packet[offset] = first_byte;
    offset += 1;
    std.mem.writeInt(u32, packet[offset..][0..4], options.version, .big);
    offset += 4;
    packet[offset] = @intCast(options.destination_connection_id.len);
    offset += 1;
    @memcpy(
        packet[offset..][0..options.destination_connection_id.len],
        options.destination_connection_id,
    );
    offset += options.destination_connection_id.len;
    packet[offset] = @intCast(options.source_connection_id.len);
    offset += 1;
    @memcpy(
        packet[offset..][0..options.source_connection_id.len],
        options.source_connection_id,
    );
    offset += options.source_connection_id.len;

    const protected_payload_len = std.math.add(
        usize,
        options.payload.len,
        aead_tag_len,
    ) catch return error.InvalidPayloadLength;
    const protected_len = std.math.add(
        usize,
        pn_len,
        protected_payload_len,
    ) catch return error.InvalidPayloadLength;
    try validateLongHeaderProtectionSampleBounds(protected_len);
    const encoded_protected_len = try varint.encodeInto(
        packet[offset..],
        protected_len,
    );
    offset += encoded_protected_len.len;
    const pn_offset = offset;
    try writeTruncatedPacketNumber(
        packet[offset..][0..pn_len],
        options.packet_number,
    );
    offset += pn_len;
    const payload_offset = offset;

    const ciphertext = packet[payload_offset..][0..options.payload.len];
    const tag = packet[payload_offset + options.payload.len ..][0..aead_tag_len];
    try protectPayload(
        keys,
        options.packet_number,
        packet[0..payload_offset],
        options.payload,
        ciphertext,
        tag,
    );
    try applyHeaderProtectionForKeys(keys, .long, packet, pn_offset);
    return packet;
}

pub fn openZeroRttPacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
) Error!OpenedZeroRttPacket {
    return openZeroRttPacketWithFixedBitPolicy(
        allocator,
        keys,
        packet,
        expected_packet_number,
        false,
    );
}

pub fn openZeroRttPacketWithFixedBitPolicy(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!OpenedZeroRttPacket {
    const bytes = try allocator.dupe(u8, packet);
    errdefer allocator.free(bytes);
    if (bytes.len < 7 or (bytes[0] & 0x80) == 0) return error.InvalidInitialPacket;

    var cursor = wire.Cursor.init(bytes);
    const protected_first_byte = try cursor.readByte();
    try validateLongHeaderFixedBitPolicy(
        protected_first_byte,
        allow_zero_fixed_bit,
    );
    const version = try cursor.readInt(u32, .big);
    try validateProtectedVersion(version);
    if (protectedLongPacketType(protected_first_byte, version) != .zero_rtt) return error.InvalidInitialPacket;
    const dcid_len = try cursor.readByte();
    try validateLongHeaderConnectionIdLen(dcid_len);
    const dcid = @constCast(try cursor.readSlice(dcid_len));
    const scid_len = try cursor.readByte();
    try validateLongHeaderConnectionIdLen(scid_len);
    const scid = @constCast(try cursor.readSlice(scid_len));
    const protected_len = std.math.cast(usize, try varint.decode(&cursor)) orelse return error.InvalidInitialPacket;
    const pn_offset = cursor.pos;
    if (bytes.len < pn_offset + protected_len) return error.BufferTooShort;
    try validateLongHeaderProtectionSampleBounds(protected_len);

    try removeHeaderProtectionForKeys(keys, .long, bytes, pn_offset);
    if ((bytes[0] & 0x80) == 0 or protectedLongPacketType(bytes[0], version) != .zero_rtt) return error.InvalidInitialPacket;
    try validateLongHeaderFixedBitPolicy(
        bytes[0],
        allow_zero_fixed_bit,
    );
    const pn_len = @as(usize, (bytes[0] & 0x03) + 1);
    if (protected_len < pn_len + aead_tag_len) return error.InvalidInitialPacket;
    const payload_offset = pn_offset + pn_len;
    const packet_number = try reconstructPacketNumber(expected_packet_number, bytes[pn_offset..payload_offset]);
    const packet_end = pn_offset + protected_len;
    const ciphertext = bytes[payload_offset .. packet_end - aead_tag_len];
    const tag = bytes[packet_end - aead_tag_len .. packet_end][0..aead_tag_len].*;

    try openPayload(
        keys,
        packet_number,
        bytes[0..payload_offset],
        ciphertext,
        tag,
        ciphertext,
    );
    try validateLongHeaderReservedBits(bytes[0]);

    return .{
        .storage = bytes,
        .version = version,
        .destination_connection_id = dcid,
        .source_connection_id = scid,
        .packet_number = packet_number,
        .fixed_bit = (bytes[0] & 0x40) != 0,
        .payload = ciphertext,
    };
}

pub fn peekProtectedLongPacketInfo(datagram: []const u8) Error!ProtectedLongPacketInfo {
    return peekProtectedLongPacketInfoWithFixedBitPolicy(datagram, false);
}

pub fn peekProtectedLongPacketInfoWithFixedBitPolicy(
    datagram: []const u8,
    allow_zero_fixed_bit: bool,
) Error!ProtectedLongPacketInfo {
    var cursor = wire.Cursor.init(datagram);
    const first = try cursor.readByte();
    if ((first & 0x80) == 0 or
        (!allow_zero_fixed_bit and (first & 0x40) == 0))
    {
        return error.InvalidInitialPacket;
    }
    const version = try cursor.readInt(u32, .big);
    if (version == 0) return error.InvalidInitialPacket;
    try validateProtectedVersion(version);

    const dcid_len = try cursor.readByte();
    if (dcid_len > 20) return error.InvalidInitialPacket;
    const dcid = try cursor.readSlice(dcid_len);
    const scid_len = try cursor.readByte();
    if (scid_len > 20) return error.InvalidInitialPacket;
    const scid = try cursor.readSlice(scid_len);

    const packet_type = protectedLongPacketType(first, version);
    if (packet_type == .retry) return error.InvalidInitialPacket;
    if (packet_type == .initial) {
        const token_len = std.math.cast(usize, try varint.decode(&cursor)) orelse return error.InvalidInitialPacket;
        try cursor.skip(token_len);
    }

    const protected_len = std.math.cast(usize, try varint.decode(&cursor)) orelse return error.InvalidPayloadLength;
    if (protected_len < 1 + aead_tag_len) return error.InvalidPayloadLength;
    const packet_end = std.math.add(usize, cursor.pos, protected_len) catch return error.InvalidPayloadLength;
    if (packet_end > datagram.len) return error.InvalidPayloadLength;
    if (cursor.pos + 4 + header_protection_sample_len > packet_end) return error.InvalidHeaderProtectionSample;

    return .{
        .version = version,
        .packet_type = packet_type,
        .destination_connection_id = dcid,
        .source_connection_id = scid,
        .len = packet_end,
    };
}

pub fn sealShortPacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    options: ShortPacketOptions,
) Error![]u8 {
    const packet_len = try shortPacketLen(options);
    const packet = try allocator.alloc(u8, packet_len);
    errdefer allocator.free(packet);
    const written = try sealShortPacketInto(packet, keys, options);
    std.debug.assert(written.len == packet.len);
    return packet;
}

/// Seal a QUIC short-header packet directly into caller-provided storage.
///
/// This is the allocation-free primitive used by long-lived 1-RTT
/// connections. Callers can provision `shortPacketLen(options)` bytes once and
/// reuse the storage for every send, while `sealShortPacket` remains the
/// ownership-friendly allocating wrapper.
pub fn sealShortPacketInto(
    out: []u8,
    keys: PacketProtectionKeys,
    options: ShortPacketOptions,
) Error![]u8 {
    const provider = asVailKeys(keys);
    return sealShortPacketIntoWithProvider(out, &provider, options);
}

pub fn sealShortPacketIntoPrepared(
    out: []u8,
    keys: *const PreparedPacketProtectionKeys,
    options: ShortPacketOptions,
) Error![]u8 {
    return sealShortPacketIntoWithProvider(out, keys, options);
}

fn sealShortPacketIntoWithProvider(
    out: []u8,
    provider: anytype,
    options: ShortPacketOptions,
) Error![]u8 {
    const packet_len = try shortPacketLen(options);
    if (out.len < packet_len) return error.BufferTooShort;

    const packet = out[0..packet_len];
    const pn_len = @as(usize, options.packet_number_len);
    const pn_offset = 1 + options.destination_connection_id.len;
    const payload_offset = pn_offset + pn_len;
    packet[0] = shortHeaderFirstByte(options, pn_len);
    @memcpy(packet[1..pn_offset], options.destination_connection_id);
    try writeTruncatedPacketNumber(packet[pn_offset..payload_offset], options.packet_number);

    const ciphertext = packet[payload_offset .. payload_offset + options.payload.len];
    const tag = packet[payload_offset + options.payload.len ..][0..aead_tag_len];
    try provider.protect(options.packet_number, packet[0..payload_offset], options.payload, ciphertext, tag);
    try applyHeaderProtectionWithProvider(provider, .short, packet, pn_offset);
    return packet;
}

/// Seal a short-header packet whose plaintext payload already resides in the
/// caller-provided packet buffer.
///
/// `packet` must contain `shortPacketLen(options)` bytes of storage. The
/// plaintext payload is expected at the normal short-header payload offset
/// (`1 + dcid.len + packet_number_len`) and is encrypted in place. This lets
/// hot send paths encode frames directly into their final datagram storage
/// instead of first building a separate payload buffer and then copying it into
/// the protected packet.
pub fn sealShortPacketInPlace(
    packet: []u8,
    keys: PacketProtectionKeys,
    options: ShortPacketOptions,
) Error![]u8 {
    const provider = asVailKeys(keys);
    return sealShortPacketInPlaceWithProvider(packet, &provider, options);
}

pub fn sealShortPacketInPlacePrepared(
    packet: []u8,
    keys: *const PreparedPacketProtectionKeys,
    options: ShortPacketOptions,
) Error![]u8 {
    return sealShortPacketInPlaceWithProvider(packet, keys, options);
}

fn sealShortPacketInPlaceWithProvider(
    packet: []u8,
    provider: anytype,
    options: ShortPacketOptions,
) Error![]u8 {
    const packet_len = try shortPacketLen(options);
    if (packet.len < packet_len) return error.BufferTooShort;

    const out = packet[0..packet_len];
    const pn_len = @as(usize, options.packet_number_len);
    const pn_offset = 1 + options.destination_connection_id.len;
    const payload_offset = pn_offset + pn_len;
    out[0] = shortHeaderFirstByte(options, pn_len);
    @memcpy(out[1..pn_offset], options.destination_connection_id);
    try writeTruncatedPacketNumber(out[pn_offset..payload_offset], options.packet_number);

    const payload = out[payload_offset .. payload_offset + options.payload.len];
    const tag = out[payload_offset + options.payload.len ..][0..aead_tag_len];
    // Vail's prepared and one-shot AEAD implementations support `in == out`.
    // Keep this helper restricted to exact in-place sealing rather than
    // permitting partially-overlapping aliases.
    try provider.protect(options.packet_number, out[0..payload_offset], payload, payload, tag);
    try applyHeaderProtectionWithProvider(provider, .short, out, pn_offset);
    return out;
}

pub fn shortPacketLen(options: ShortPacketOptions) Error!usize {
    return shortPacketLenForPayloadLen(
        options.destination_connection_id.len,
        options.packet_number,
        options.packet_number_len,
        options.payload.len,
    );
}

/// Compute short-packet capacity without requiring an already-materialized
/// plaintext slice. Stateful senders use this during mutation-free preflight,
/// before they allocate stable recovery ownership for the payload.
pub fn shortPacketLenForPayloadLen(
    destination_connection_id_len: usize,
    packet_number: u64,
    packet_number_len: u8,
    payload_len: usize,
) Error!usize {
    try validatePacketNumberLen(packet_number_len);
    try validatePacketNumber(packet_number);
    if (destination_connection_id_len > 20) return error.InvalidInitialPacket;

    const pn_len = @as(usize, packet_number_len);
    const header_len = std.math.add(
        usize,
        1 + pn_len,
        destination_connection_id_len,
    ) catch return error.InvalidPayloadLength;
    const protected_payload_len = std.math.add(
        usize,
        payload_len,
        aead_tag_len,
    ) catch return error.InvalidPayloadLength;
    return std.math.add(usize, header_len, protected_payload_len) catch error.InvalidPayloadLength;
}

fn shortHeaderFirstByte(options: ShortPacketOptions, packet_number_len: usize) u8 {
    return (if (options.fixed_bit) @as(u8, 0x40) else 0) |
        (if (options.spin_bit) @as(u8, 0x20) else 0) |
        (if (options.key_phase) @as(u8, 0x04) else 0) |
        @as(u8, @intCast(packet_number_len - 1));
}

fn writeTruncatedPacketNumber(out: []u8, packet_number: u64) Error!void {
    if (out.len == 0 or out.len > 4) return error.InvalidPacketNumberLength;
    try validatePacketNumber(packet_number);
    writeTruncatedPacketNumberAssumeValid(out, packet_number);
}

pub fn writeTruncatedPacketNumberAssumeValid(out: []u8, packet_number: u64) void {
    std.debug.assert(out.len != 0);
    std.debug.assert(out.len <= 4);
    std.debug.assert(packet_number <= max_packet_number);
    const shift: u6 = @intCast((out.len - 1) * 8);
    for (out, 0..) |*byte, index| {
        const remaining_shift: u6 = shift - @as(u6, @intCast(index * 8));
        byte.* = @truncate(packet_number >> remaining_shift);
    }
}

pub fn openShortPacket(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
) Error!OpenedShortPacket {
    return openShortPacketWithFixedBitPolicy(
        allocator,
        keys,
        packet,
        destination_connection_id_len,
        expected_packet_number,
        false,
    );
}

/// Open a short-header packet with RFC 9287 negotiation state supplied by the
/// connection. The default wrapper above remains strict for pre-negotiation
/// and standalone callers.
pub fn openShortPacketWithFixedBitPolicy(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!OpenedShortPacket {
    return openShortPacketAfterPreview(
        allocator,
        keys,
        packet,
        expected_packet_number,
        try previewShortHeaderForKeysWithFixedBitPolicy(
            keys,
            packet,
            destination_connection_id_len,
            allow_zero_fixed_bit,
        ),
    );
}

fn openShortPacketAfterPreview(
    allocator: std.mem.Allocator,
    keys: PacketProtectionKeys,
    packet: []const u8,
    expected_packet_number: u64,
    preview: ShortHeaderPreview,
) Error!OpenedShortPacket {
    const bytes = try allocator.dupe(u8, packet);
    defer allocator.free(bytes);
    const view = try openShortPacketInPlaceAfterPreview(
        keys,
        bytes,
        expected_packet_number,
        preview,
    );
    const payload = try allocator.dupe(u8, view.payload);
    errdefer allocator.free(payload);
    const dcid = try allocator.dupe(u8, view.destination_connection_id);
    errdefer allocator.free(dcid);
    return .{
        .destination_connection_id = dcid,
        .packet_number = view.packet_number,
        .fixed_bit = view.fixed_bit,
        .spin_bit = view.spin_bit,
        .key_phase = view.key_phase,
        .payload = payload,
    };
}

/// Remove short-header protection and decrypt the payload in caller-owned
/// packet storage.
///
/// This primitive deliberately accepts one key generation. Callers that need
/// key-update fallback must determine the key phase before invoking it, because
/// AEAD authentication failure makes the plaintext output undefined and cannot
/// safely retry another key against the same in-place ciphertext.
pub fn openShortPacketInPlace(
    keys: PacketProtectionKeys,
    packet: []u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
) Error!OpenedShortPacketView {
    return openShortPacketInPlaceWithFixedBitPolicy(
        keys,
        packet,
        destination_connection_id_len,
        expected_packet_number,
        false,
    );
}

pub fn openShortPacketInPlaceWithFixedBitPolicy(
    keys: PacketProtectionKeys,
    packet: []u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!OpenedShortPacketView {
    return openShortPacketInPlaceAfterPreview(
        keys,
        packet,
        expected_packet_number,
        try previewShortHeaderForKeysWithFixedBitPolicy(
            keys,
            packet,
            destination_connection_id_len,
            allow_zero_fixed_bit,
        ),
    );
}

/// Open a current-generation short packet using one header-protection mask.
/// A phase mismatch is detected before the packet is mutated.
pub fn openShortPacketInPlaceForKeyPhaseWithFixedBitPolicy(
    keys: PacketProtectionKeys,
    current_key_phase: bool,
    packet: []u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!CurrentKeyOpenResult {
    const provider = asVailKeys(keys);
    return openShortPacketInPlaceForKeyPhaseWithProvider(
        &provider,
        current_key_phase,
        packet,
        destination_connection_id_len,
        expected_packet_number,
        allow_zero_fixed_bit,
    );
}

pub fn openShortPacketInPlaceForPreparedKeyPhaseWithFixedBitPolicy(
    keys: *const PreparedPacketProtectionKeys,
    current_key_phase: bool,
    packet: []u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!CurrentKeyOpenResult {
    return openShortPacketInPlaceForKeyPhaseWithProvider(
        keys,
        current_key_phase,
        packet,
        destination_connection_id_len,
        expected_packet_number,
        allow_zero_fixed_bit,
    );
}

fn openShortPacketInPlaceForKeyPhaseWithProvider(
    provider: anytype,
    current_key_phase: bool,
    packet: []u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!CurrentKeyOpenResult {
    const preview = try previewShortHeaderWithProvider(
        provider,
        packet,
        destination_connection_id_len,
        allow_zero_fixed_bit,
    );
    if (preview.key_phase != current_key_phase) {
        return .{ .key_phase_mismatch = preview.key_phase };
    }
    return .{ .opened = try openShortPacketInPlaceAfterPreviewWithProvider(
        provider,
        packet,
        expected_packet_number,
        preview,
    ) };
}

fn openShortPacketInPlaceAfterPreview(
    keys: PacketProtectionKeys,
    packet: []u8,
    expected_packet_number: u64,
    preview: ShortHeaderPreview,
) Error!OpenedShortPacketView {
    const provider = asVailKeys(keys);
    return openShortPacketInPlaceAfterPreviewWithProvider(
        &provider,
        packet,
        expected_packet_number,
        preview,
    );
}

fn openShortPacketInPlaceAfterPreviewWithProvider(
    provider: anytype,
    packet: []u8,
    expected_packet_number: u64,
    preview: ShortHeaderPreview,
) Error!OpenedShortPacketView {
    packet[0] = preview.first_byte;
    const pn_offset = preview.packet_number_offset;
    const pn_len = @as(usize, preview.packet_number_len);
    for (packet[pn_offset .. pn_offset + pn_len], 0..) |*byte, index| {
        byte.* ^= preview.mask[index + 1];
    }
    const spin_bit = (packet[0] & 0x20) != 0;
    const key_phase = preview.key_phase;
    const payload_offset = pn_offset + pn_len;
    if (packet.len < payload_offset + aead_tag_len) return error.InvalidInitialPacket;
    const packet_number = try reconstructPacketNumber(expected_packet_number, packet[pn_offset..payload_offset]);
    const payload_end = packet.len - aead_tag_len;
    const ciphertext = packet[payload_offset..payload_end];
    const tag = packet[payload_end..][0..aead_tag_len].*;
    try provider.open(
        packet_number,
        packet[0..payload_offset],
        ciphertext,
        tag,
        ciphertext,
    );
    // Reserved bits are protected by both header protection and AEAD. RFC
    // 9000 section 17.3.1 requires checking them only after both protections
    // have been removed; checking before AEAD would let random ciphertext
    // trigger a connection error.
    try validateShortHeaderReservedBits(packet[0]);
    return .{
        .destination_connection_id = packet[1..pn_offset],
        .packet_number = packet_number,
        .fixed_bit = (packet[0] & 0x40) != 0,
        .spin_bit = spin_bit,
        .key_phase = key_phase,
        .payload = ciphertext,
    };
}

pub fn peekShortPacketKeyPhaseForPolicy(
    hp_key: [hp_key_len]u8,
    packet: []const u8,
    destination_connection_id_len: usize,
    allow_zero_fixed_bit: bool,
) Error!bool {
    return peekShortPacketKeyPhaseWithFixedBitPolicy(
        hp_key,
        packet,
        destination_connection_id_len,
        allow_zero_fixed_bit,
    );
}

pub fn openShortPacketWithKeyUpdate(
    allocator: std.mem.Allocator,
    keys: ShortPacketKeyUpdateKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
) Error!OpenedShortPacketWithKeyUpdate {
    return openShortPacketWithKeyUpdateAndFixedBitPolicy(
        allocator,
        keys,
        packet,
        destination_connection_id_len,
        expected_packet_number,
        false,
    );
}

pub fn openShortPacketWithKeyUpdateAndFixedBitPolicy(
    allocator: std.mem.Allocator,
    keys: ShortPacketKeyUpdateKeys,
    packet: []const u8,
    destination_connection_id_len: usize,
    expected_packet_number: u64,
    allow_zero_fixed_bit: bool,
) Error!OpenedShortPacketWithKeyUpdate {
    const preview = try previewShortHeaderForKeysWithFixedBitPolicy(
        keys.current,
        packet,
        destination_connection_id_len,
        allow_zero_fixed_bit,
    );
    const key_phase = preview.key_phase;
    if (key_phase == keys.current_key_phase) {
        return .{
            .packet = try openShortPacketAfterPreview(
                allocator,
                keys.current,
                packet,
                expected_packet_number,
                preview,
            ),
            .key_generation = .current,
            .peer_initiated_key_update = false,
        };
    }

    const next_packet = openShortPacketWithFixedBitPolicy(
        allocator,
        keys.next,
        packet,
        destination_connection_id_len,
        expected_packet_number,
        allow_zero_fixed_bit,
    ) catch |next_err| {
        // Header protection is retained across key generations, so only an
        // AEAD miss can justify trying the retained previous key. In
        // particular, authenticated reserved-bit violations must remain
        // connection errors rather than being hidden by a fallback failure.
        if (next_err != error.AuthenticationFailed) return next_err;
        if (keys.previous) |previous| {
            if (keys.previous_key_phase) |previous_key_phase| {
                if (key_phase == previous_key_phase) {
                    return .{
                        .packet = try openShortPacketWithFixedBitPolicy(
                            allocator,
                            previous,
                            packet,
                            destination_connection_id_len,
                            expected_packet_number,
                            allow_zero_fixed_bit,
                        ),
                        .key_generation = .previous,
                        .peer_initiated_key_update = false,
                    };
                }
            }
        }
        // A key-phase bit exposed by header protection is not authenticated.
        // Once previous keys are discarded, an apparent old-phase packet is
        // indistinguishable from forged ciphertext and must be discarded as
        // an authentication failure instead of raising KEY_UPDATE_ERROR.
        return next_err;
    };
    return .{
        .packet = next_packet,
        .key_generation = .next,
        .peer_initiated_key_update = true,
    };
}

pub fn applyHeaderProtection(
    hp_key: [hp_key_len]u8,
    header_form: HeaderForm,
    packet: []u8,
    pn_offset: usize,
) Error!void {
    if (pn_offset + 4 + header_protection_sample_len > packet.len) return error.InvalidHeaderProtectionSample;
    const sample = packet[pn_offset + 4 ..][0..header_protection_sample_len].*;
    var extended = [_]u8{0} ** max_key_len;
    extended[0..hp_key_len].* = hp_key;
    const mask = headerProtectionMask(
        .aes_128_gcm_sha256,
        extended,
        sample,
    );
    const pn_len = @as(usize, (packet[0] & 0x03) + 1);
    try applyHeaderProtectionMask(header_form, &packet[0], packet[pn_offset .. pn_offset + pn_len], mask);
}

pub fn removeHeaderProtection(
    hp_key: [hp_key_len]u8,
    header_form: HeaderForm,
    packet: []u8,
    pn_offset: usize,
) Error!void {
    if (pn_offset + 4 + header_protection_sample_len > packet.len) return error.InvalidHeaderProtectionSample;
    const sample = packet[pn_offset + 4 ..][0..header_protection_sample_len].*;
    var extended = [_]u8{0} ** max_key_len;
    extended[0..hp_key_len].* = hp_key;
    const mask = headerProtectionMask(
        .aes_128_gcm_sha256,
        extended,
        sample,
    );
    packet[0] ^= mask[0] & switch (header_form) {
        .long => @as(u8, 0x0f),
        .short => @as(u8, 0x1f),
    };
    const pn_len = @as(usize, (packet[0] & 0x03) + 1);
    if (pn_offset + pn_len > packet.len) return error.InvalidPacketNumberLength;
    for (packet[pn_offset .. pn_offset + pn_len], 0..) |*byte, i| {
        byte.* ^= mask[i + 1];
    }
}

pub fn peekShortPacketKeyPhase(
    hp_key: [hp_key_len]u8,
    packet: []const u8,
    destination_connection_id_len: usize,
) Error!bool {
    return peekShortPacketKeyPhaseWithFixedBitPolicy(
        hp_key,
        packet,
        destination_connection_id_len,
        false,
    );
}

pub fn peekShortPacketKeyPhaseWithFixedBitPolicy(
    hp_key: [hp_key_len]u8,
    packet: []const u8,
    destination_connection_id_len: usize,
    allow_zero_fixed_bit: bool,
) Error!bool {
    if (destination_connection_id_len > 20) return error.InvalidInitialPacket;
    if (packet.len < 1 + destination_connection_id_len + 1 + aead_tag_len or
        (packet[0] & 0x80) != 0 or
        (!allow_zero_fixed_bit and (packet[0] & 0x40) == 0))
    {
        return error.InvalidInitialPacket;
    }
    const pn_offset = 1 + destination_connection_id_len;
    if (pn_offset + 4 + header_protection_sample_len > packet.len) {
        return error.InvalidHeaderProtectionSample;
    }
    const sample = packet[pn_offset + 4 ..][0..header_protection_sample_len].*;
    var extended = [_]u8{0} ** max_key_len;
    extended[0..hp_key_len].* = hp_key;
    const mask = headerProtectionMask(
        .aes_128_gcm_sha256,
        extended,
        sample,
    );
    const first = packet[0] ^ (mask[0] & 0x1f);
    if ((first & 0x80) != 0 or
        (!allow_zero_fixed_bit and (first & 0x40) == 0))
    {
        return error.InvalidInitialPacket;
    }
    return (first & 0x04) != 0;
}

fn protectionProfile(version: u32) VersionError!ProtectionProfile {
    if (version == version_2_wire) {
        return .{ .salt = &initial_salt_v2, .labels = hkdf_labels_v2 };
    }
    if (version == version_1_wire) {
        return .{ .salt = &initial_salt_v1, .labels = hkdf_labels_v1 };
    }
    return error.UnsupportedVersion;
}

fn longHeaderFirstByte(
    version: u32,
    packet_type: ProtectedLongPacketType,
    packet_number_len: u8,
    fixed_bit: bool,
) u8 {
    const type_bits: u8 = if (version == version_2_wire) switch (packet_type) {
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
    return 0x80 |
        (if (fixed_bit) @as(u8, 0x40) else 0) |
        (type_bits << 4) |
        @as(u8, @intCast(packet_number_len - 1));
}

fn protectedLongPacketType(first_byte: u8, version: u32) ProtectedLongPacketType {
    const bits: u2 = @truncate((first_byte >> 4) & 0x03);
    if (version == version_2_wire) {
        return switch (bits) {
            0 => .retry,
            1 => .initial,
            2 => .zero_rtt,
            3 => .handshake,
        };
    }
    return switch (bits) {
        0 => .initial,
        1 => .zero_rtt,
        2 => .handshake,
        3 => .retry,
    };
}

fn validatePacketNumberLen(packet_number_len: u8) Error!void {
    if (packet_number_len == 0 or packet_number_len > 4) return error.InvalidPacketNumberLength;
}

fn validatePacketNumber(packet_number: u64) Error!void {
    if (packet_number > max_packet_number) return error.InvalidPacketNumber;
}

fn validateProtectedVersion(version: u32) Error!void {
    // Packet-protection salts, long-header type bits, and retry integrity keys
    // are version-specific.  Do not silently treat unknown versions as v1; the
    // endpoint Version Negotiation path handles unsupported long-header packets
    // before callers attempt to derive/open protected packets.
    if (version != version_1_wire and version != version_2_wire) return error.UnsupportedVersion;
}

fn validateLongHeaderFixedBit(first_byte: u8) Error!void {
    // The QUIC fixed bit is deliberately not masked by header protection.  Drop
    // malformed encrypted long-header packets at the packet-codec boundary just
    // like the generic long-header parser and mature stacks do, instead of
    // spending AEAD work on datagrams that cannot be valid QUIC v1/v2 packets.
    if ((first_byte & 0x40) == 0) return error.InvalidInitialPacket;
}

fn validateLongHeaderFixedBitPolicy(
    first_byte: u8,
    allow_zero_fixed_bit: bool,
) Error!void {
    if (!allow_zero_fixed_bit) try validateLongHeaderFixedBit(first_byte);
}

fn validateLongHeaderConnectionIdLen(len: usize) Error!void {
    // QUIC v1/v2 long-header packets cap both connection IDs at 20 bytes.
    // The generic parser, packet peeker, and the reference implementations
    // reject this before packet-number/header protection work; keep the
    // encrypted open paths equally strict so oversized IDs cannot bypass the
    // shared parsing invariant.
    if (len > 20) return error.InvalidInitialPacket;
}

fn validateLongHeaderProtectionSampleBounds(protected_len: usize) Error!void {
    // Header protection samples 16 bytes starting four bytes after the packet
    // number offset.  Long-header packets carry an explicit Length field, so
    // the sample must be wholly inside that packet, not borrowed from a
    // following coalesced packet in the same UDP datagram.
    if (protected_len < 4 + header_protection_sample_len) return error.InvalidHeaderProtectionSample;
}

fn validateLongHeaderReservedBits(first_byte: u8) Error!void {
    // RFC 9000 §17.2 requires checking long-header reserved bits only after
    // both header and packet protection have been removed. Returning the same
    // explicit protocol error as short headers keeps this distinction visible
    // to connection state without creating a decryption oracle.
    if ((first_byte & 0x0c) != 0) return error.InvalidReservedBits;
}

fn validateShortHeaderReservedBits(first_byte: u8) Error!void {
    // RFC 9000 §17.3.1: short-header reserved bits are checked only after
    // header protection is removed and the packet is authenticated.
    if ((first_byte & 0x18) != 0) return error.InvalidReservedBits;
}

fn appendTruncatedPacketNumberAssumeCapacity(list: *std.ArrayList(u8), packet_number: u64, packet_number_len: u8) Error!void {
    try validatePacketNumberLen(packet_number_len);
    try validatePacketNumber(packet_number);
    var truncated: [4]u8 = undefined;
    const bytes = truncated[0..packet_number_len];
    writeTruncatedPacketNumberAssumeValid(bytes, packet_number);
    list.appendSliceAssumeCapacity(bytes);
}

/// Reconstruct a full packet number from its one-to-four-byte wire encoding.
///
/// This is public because packet codecs and focused conformance tests outside
/// this module need the RFC 9000 Appendix A.3 algorithm without duplicating it.
pub fn reconstructPacketNumber(expected_packet_number: u64, packet_number_bytes: []const u8) Error!u64 {
    if (packet_number_bytes.len == 0 or packet_number_bytes.len > 4) return error.InvalidPacketNumberLength;
    if (expected_packet_number > max_packet_number + 1) return error.InvalidPacketNumber;

    var truncated: u64 = 0;
    for (packet_number_bytes) |byte| truncated = (truncated << 8) | byte;
    const pn_nbits: u6 = @intCast(packet_number_bytes.len * 8);
    const pn_win = @as(u64, 1) << pn_nbits;
    const pn_hwin = pn_win / 2;
    const pn_mask = pn_win - 1;
    var candidate = (expected_packet_number & ~pn_mask) | truncated;
    const candidate_plus_half = std.math.add(u64, candidate, pn_hwin) catch std.math.maxInt(u64);
    if (candidate_plus_half <= expected_packet_number) {
        candidate = std.math.add(u64, candidate, pn_win) catch return error.InvalidPacketNumber;
    } else {
        const expected_plus_half = std.math.add(u64, expected_packet_number, pn_hwin) catch std.math.maxInt(u64);
        if (candidate > expected_plus_half and candidate >= pn_win) candidate -= pn_win;
    }
    if (candidate > max_packet_number) return error.InvalidPacketNumber;
    return candidate;
}

test {
    _ = @import("protection/tests.zig");
}
