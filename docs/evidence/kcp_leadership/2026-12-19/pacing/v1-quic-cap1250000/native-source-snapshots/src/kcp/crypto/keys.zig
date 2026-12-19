//! HKDF-SHA256 traffic secrets and reusable audited vail AEAD contexts.
const std = @import("std");
const vail = @import("vail");
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
pub const Suite = enum(u8) { aes_128_gcm = 1, aes_256_gcm = 2, chacha20_poly1305 = 3 };
pub const Role = enum { client, server };
pub const Cipher = union(Suite) {
    aes_128_gcm: vail.crypto.aes_gcm.Aes128Gcm,
    aes_256_gcm: vail.crypto.aes_gcm.Aes256Gcm,
    chacha20_poly1305: vail.crypto.chacha20_poly1305.Context,
    pub fn init(suite: Suite, secret: [32]u8) Cipher {
        return switch (suite) {
            .aes_128_gcm => .{ .aes_128_gcm = .init(secret[0..16].*) },
            .aes_256_gcm => .{ .aes_256_gcm = .init(secret) },
            .chacha20_poly1305 => .{ .chacha20_poly1305 = .init(secret) },
        };
    }
    pub fn deinit(self: *Cipher) void {
        switch (self.*) {
            inline else => |*c| c.deinit(),
        }
    }
    pub fn encrypt(self: *const Cipher, out: []u8, tag: *[16]u8, input: []const u8, aad: []const u8, nonce: [12]u8) void {
        switch (self.*) {
            inline else => |*c| c.encrypt(out, tag, input, aad, nonce),
        }
    }
    pub fn decrypt(self: *const Cipher, out: []u8, input: []const u8, tag: [16]u8, aad: []const u8, nonce: [12]u8) !void {
        switch (self.*) {
            inline else => |*c| try c.decrypt(out, input, tag, aad, nonce),
        }
    }
};
pub const Slot = struct {
    secret: [32]u8,
    cipher: Cipher,
    epoch: u16 = 0,
    pub fn init(suite: Suite, secret: [32]u8, epoch: u16) Slot {
        return .{ .secret = secret, .cipher = Cipher.init(suite, secret), .epoch = epoch };
    }
    pub fn next(self: *const Slot, suite: Suite) !Slot {
        if (self.epoch == std.math.maxInt(u16)) return error.KeyEpochExhausted;
        var secret: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        Hkdf.expand(&secret, "netz kcp key update v1", self.secret);
        return Slot.init(suite, secret, self.epoch + 1);
    }
    pub fn deinit(self: *Slot) void {
        self.cipher.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};
pub const Secrets = struct {
    client: [32]u8,
    server: [32]u8,
    pub fn derive(psk: [32]u8, client_nonce: [32]u8, server_nonce: [32]u8, connection_id: u64, suite: Suite) Secrets {
        var salt: [64]u8 = undefined;
        @memcpy(salt[0..32], &client_nonce);
        @memcpy(salt[32..64], &server_nonce);
        var prk = Hkdf.extract(&salt, &psk);
        defer std.crypto.secureZero(u8, &prk);
        var info: [32]u8 = @splat(0);
        @memcpy(info[0..19], "netz kcp traffic v1");
        std.mem.writeInt(u64, info[20..28], connection_id, .little);
        info[28] = @intFromEnum(suite);
        var secrets: Secrets = undefined;
        info[19] = 0;
        Hkdf.expand(&secrets.client, &info, prk);
        info[19] = 1;
        Hkdf.expand(&secrets.server, &info, prk);
        return secrets;
    }
    pub fn deinit(self: *Secrets) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};
