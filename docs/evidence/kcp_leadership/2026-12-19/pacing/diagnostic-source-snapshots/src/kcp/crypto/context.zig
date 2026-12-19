//! Established-session packet protection with replay filtering and key updates.
const std = @import("std");
const keys = @import("keys.zig");
const replay = @import("replay.zig");
const wire = @import("wire.zig");
pub const Limits = struct {
    packets: u64 = 1 << 20,
    plaintext_bytes: u64 = 1 << 30,
    authentication_failures: u64 = 1 << 32,
    fn validate(self: Limits) !void {
        if (self.packets == 0 or self.packets > 1 << 20 or self.plaintext_bytes == 0 or self.plaintext_bytes > 1 << 30 or self.authentication_failures == 0 or self.authentication_failures > 1 << 32) return error.InvalidLimits;
    }
};
pub const Opened = struct { header: wire.Header, bytes: []u8, key_updated: bool };
pub const Context = struct {
    connection_id: u64,
    suite: keys.Suite,
    tx: keys.Slot,
    rx: keys.Slot,
    previous_rx: ?keys.Slot = null,
    next_rx: ?keys.Slot = null,
    replay: replay.Filter = .{},
    next_packet_number: u64 = 0,
    confirmed_tx_epoch: u16 = 0,
    epoch_packets: u64 = 0,
    epoch_bytes: u64 = 0,
    authentication_failures: u64 = 0,
    first_rx_epoch_packet: u64 = 0,
    limits: Limits,
    /// Negotiated outbound header format; stays false for legacy peers.
    compact_tx: bool = false,
    /// The peer confirmed the extended compact format and receive capacity.
    capacity_tx: bool = false,
    /// Both nonces must come from a fresh authenticated handshake. Reusing the
    /// same transcript with one PSK reuses traffic keys and is not permitted.
    pub fn init(psk: [32]u8, client_nonce: [32]u8, server_nonce: [32]u8, connection_id: u64, suite: keys.Suite, role: keys.Role, limits: Limits) !Context {
        try limits.validate();
        var secrets = keys.Secrets.derive(psk, client_nonce, server_nonce, connection_id, suite);
        defer secrets.deinit();
        return .{ .connection_id = connection_id, .suite = suite, .tx = .init(suite, if (role == .client) secrets.client else secrets.server, 0), .rx = .init(suite, if (role == .client) secrets.server else secrets.client, 0), .limits = limits };
    }
    pub fn deinit(self: *Context) void {
        self.tx.deinit();
        self.rx.deinit();
        if (self.previous_rx) |*s| s.deinit();
        if (self.next_rx) |*s| s.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }
    pub fn updateKeys(self: *Context) !void {
        if (self.confirmed_tx_epoch < self.tx.epoch) return error.KeyUpdatePending;
        const next = try self.tx.next(self.suite);
        self.tx.deinit();
        self.tx = next;
        self.epoch_packets = 0;
        self.epoch_bytes = 0;
    }
    pub inline fn needsUpdate(self: *const Context, size: usize) bool {
        return self.epoch_packets >= self.limits.packets or self.epoch_bytes > self.limits.plaintext_bytes or size > self.limits.plaintext_bytes -| self.epoch_bytes;
    }
    pub inline fn usesCompactHeader(self: *const Context) bool {
        return self.compact_tx and self.connection_id < wire.connection_id_limit and self.next_packet_number < wire.packet_limit;
    }
    /// Caller-owned buffers must be disjoint, or plaintext must start at the
    /// ciphertext portion of out. Counter zero is valid; maxInt(u64) is reserved.
    pub fn seal(self: *Context, out: []u8, kind: wire.Kind, plaintext: []const u8) ![]u8 {
        return self.sealRecord(out, kind, plaintext, false);
    }
    /// Advertise receive capacity in authenticated legacy routing metadata.
    /// Capability records preserve the existing nonce and low seen-epoch value.
    pub fn sealMtuCapability(self: *Context, out: []u8, kind: wire.Kind, plaintext: []const u8) ![]u8 {
        if (kind != .connect_ack and kind != .pong) return error.InvalidPacket;
        if (!self.compact_tx) return error.CompactNotNegotiated;
        return self.sealRecord(out, kind, plaintext, true);
    }
    fn sealRecord(self: *Context, out: []u8, kind: wire.Kind, plaintext: []const u8, comptime mtu_capacity: bool) ![]u8 {
        if (self.next_packet_number == std.math.maxInt(u64)) return error.PacketCounterExhausted;
        const compact = !mtu_capacity and self.usesCompactHeader();
        const header_size = wire.sizeFor(compact);
        const overhead = wire.overheadFor(compact);
        if (plaintext.len > 65507 - overhead) return error.PacketTooLarge;
        if (out.len < plaintext.len + overhead) return error.BufferTooSmall;
        if (plaintext.len > self.limits.plaintext_bytes) return error.RecordLimitExceeded;
        if (self.needsUpdate(plaintext.len)) try self.updateKeys();
        const header: wire.Header = .{ .kind = kind, .connection_id = self.connection_id, .epoch = self.tx.epoch, .packet_number = self.next_packet_number, .seen_epoch = self.rx.epoch, .compact = compact, .mtu_capacity = mtu_capacity or (compact and self.capacity_tx) };
        if (compact) header.encodeCompact(out[0..header_size]) else header.encode(out[0..header_size]);
        var tag: [16]u8 = undefined;
        self.tx.cipher.encrypt(out[header_size..][0..plaintext.len], &tag, plaintext, out[0..header_size], header.nonce());
        @memcpy(out[header_size + plaintext.len ..][0..16], &tag);
        self.next_packet_number += 1;
        self.epoch_packets += 1;
        self.epoch_bytes += plaintext.len;
        return out[0 .. overhead + plaintext.len];
    }
    /// Authenticate an already-seen empty current-epoch probe. This permits a
    /// bounded confirmation reply without accepting replayed application data,
    /// promoting keys, confirming TX, or advancing the replay window.
    pub fn verifyReplayedPing(self: *Context, packet: []const u8) !void {
        const header = try wire.Header.decode(packet);
        const header_size = wire.sizeFor(header.compact);
        const overhead = wire.overheadFor(header.compact);
        if (packet.len != overhead or header.kind != .ping or header.connection_id != self.connection_id or
            header.epoch == 0 or header.epoch != self.rx.epoch or header.seen_epoch > self.tx.epoch or
            header.packet_number == std.math.maxInt(u64) or !self.replay.seen(header.packet_number)) return error.InvalidPacket;
        if (self.authentication_failures >= self.limits.authentication_failures) return error.AuthenticationLimitExceeded;
        var empty: [0]u8 = .{};
        self.rx.cipher.decrypt(&empty, &.{}, packet[header_size..][0..16].*, packet[0..header_size], header.nonce()) catch |err| {
            self.authentication_failures += 1;
            return err;
        };
    }
    pub fn open(self: *Context, out: []u8, packet: []const u8) !Opened {
        const header = try wire.Header.decode(packet);
        if (packet.len > 65507) return error.PacketTooLarge;
        if (header.connection_id != self.connection_id or header.seen_epoch > self.tx.epoch or header.packet_number == std.math.maxInt(u64)) return error.InvalidPacket;
        if (self.replay.seen(header.packet_number)) return error.Replay;
        const header_size = wire.sizeFor(header.compact);
        const overhead = wire.overheadFor(header.compact);
        if (packet.len < overhead) return error.TruncatedPacket;
        const size = packet.len - overhead;
        if (out.len < size) return error.BufferTooSmall;
        if (self.authentication_failures >= self.limits.authentication_failures) return error.AuthenticationLimitExceeded;
        const cipher: *const keys.Cipher = if (header.epoch == self.rx.epoch) &self.rx.cipher else if (self.previous_rx != null and header.epoch == self.previous_rx.?.epoch) &self.previous_rx.?.cipher else blk: {
            if (self.rx.epoch == std.math.maxInt(u16) or header.epoch != self.rx.epoch + 1) return error.KeyEpochUnavailable;
            if (self.next_rx == null) self.next_rx = try self.rx.next(self.suite);
            break :blk &self.next_rx.?.cipher;
        };
        cipher.decrypt(out[0..size], packet[header_size..][0..size], packet[packet.len - 16 ..][0..16].*, packet[0..header_size], header.nonce()) catch |err| {
            self.authentication_failures += 1;
            return err;
        };
        const updated = header.epoch > self.rx.epoch;
        if (updated) {
            if (self.previous_rx) |*s| s.deinit();
            self.previous_rx = self.rx;
            self.rx = self.next_rx.?;
            std.crypto.secureZero(u8, std.mem.asBytes(&self.next_rx));
            self.next_rx = null;
            self.first_rx_epoch_packet = header.packet_number;
        }
        _ = self.replay.mark(header.packet_number);
        self.confirmed_tx_epoch = @max(self.confirmed_tx_epoch, header.seen_epoch);
        if (self.previous_rx != null and self.replay.last.? >= self.first_rx_epoch_packet and self.replay.last.? - self.first_rx_epoch_packet >= replay.window_bits) {
            self.previous_rx.?.deinit();
            self.previous_rx = null;
        }
        return .{ .header = header, .bytes = out[0..size], .key_updated = updated };
    }
};
