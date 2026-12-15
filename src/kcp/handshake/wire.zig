//! Authenticated native KCP handshake messages; no state allocation is required
//! to issue or validate a return-address cookie.
const std = @import("std");
const crypto = @import("../crypto/mod.zig");
pub const header_size = 16;
pub const hello_size = 124;
pub const cookie_size = 172;
pub const accepted_size = 200;
pub const Kind = enum(u8) { hello = 0x80, cookie = 0x81, finish = 0x82, accepted = 0x83, rejected = 0x84 };
pub const Header = struct {
    kind: Kind,
    connection_id: u64,
    key_id: u32,
    pub fn encode(self: Header, out: *[16]u8) void {
        out[0..4].* = .{ 'N', 'K', 1, @intFromEnum(self.kind) };
        std.mem.writeInt(u64, out[4..12], self.connection_id, .little);
        std.mem.writeInt(u32, out[12..16], self.key_id, .little);
    }
    pub fn decode(bytes: []const u8) !Header {
        if (bytes.len < 16 or !std.mem.eql(u8, bytes[0..3], &.{ 'N', 'K', 1 })) return error.InvalidHandshake;
        return .{ .kind = switch (bytes[3]) {
            0x80 => .hello,
            0x81 => .cookie,
            0x82 => .finish,
            0x83 => .accepted,
            0x84 => .rejected,
            else => return error.InvalidHandshake,
        }, .connection_id = std.mem.readInt(u64, bytes[4..12], .little), .key_id = std.mem.readInt(u32, bytes[12..16], .little) };
    }
};
pub const Parameters = struct {
    mtu: u16 = 1280,
    receive_window: u16 = 256,
    suite: crypto.Suite = .aes_256_gcm,
    fec_data: u8 = 0,
    fec_parity: u8 = 0,
    stream: bool = true,
    datagrams: bool = false,
    ack_threshold: u16 = 16,
    ack_delay_ms: u16 = 1,
    pub fn validate(self: Parameters) !void {
        const overhead = crypto.wire.overhead + if (self.fec_data > 0) @as(u16, 11) else 0;
        if (self.mtu < 50 + overhead or self.mtu > 65507 or self.receive_window < 128 or (self.fec_data == 0) != (self.fec_parity == 0) or @as(u16, self.fec_data) + self.fec_parity > 256 or self.ack_delay_ms > 5000 or self.ack_threshold > 8192) return error.InvalidParameters;
    }
    pub fn encode(self: Parameters, out: *[12]u8) void {
        std.mem.writeInt(u16, out[0..2], self.mtu, .little);
        std.mem.writeInt(u16, out[2..4], self.receive_window, .little);
        out[4..8].* = .{ @intFromEnum(self.suite), self.fec_data, self.fec_parity, @as(u8, @intFromBool(self.stream)) | (@as(u8, @intFromBool(self.datagrams)) << 1) };
        std.mem.writeInt(u16, out[8..10], self.ack_threshold, .little);
        std.mem.writeInt(u16, out[10..12], self.ack_delay_ms, .little);
    }
    pub fn decode(bytes: *const [12]u8) !Parameters {
        if (bytes[7] & 0xfc != 0) return error.InvalidParameters;
        const p: Parameters = .{ .mtu = std.mem.readInt(u16, bytes[0..2], .little), .receive_window = std.mem.readInt(u16, bytes[2..4], .little), .suite = switch (bytes[4]) {
            1 => .aes_128_gcm,
            2 => .aes_256_gcm,
            3 => .chacha20_poly1305,
            else => return error.InvalidParameters,
        }, .fec_data = bytes[5], .fec_parity = bytes[6], .stream = bytes[7] & 1 != 0, .datagrams = bytes[7] & 2 != 0, .ack_threshold = std.mem.readInt(u16, bytes[8..10], .little), .ack_delay_ms = std.mem.readInt(u16, bytes[10..12], .little) };
        try p.validate();
        return p;
    }
};
pub const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
pub fn sign(bytes: []u8, psk: [32]u8) void {
    var h = Mac.init(&psk);
    h.update("netz kcp handshake v1");
    h.update(bytes[0 .. bytes.len - 32]);
    h.final(bytes[bytes.len - 32 ..][0..32]);
}
pub fn verify(bytes: []const u8, psk: [32]u8) !void {
    if (bytes.len < 32) return error.InvalidHandshake;
    var h = Mac.init(&psk);
    h.update("netz kcp handshake v1");
    h.update(bytes[0 .. bytes.len - 32]);
    var expected: [32]u8 = undefined;
    h.final(&expected);
    if (!std.crypto.timing_safe.eql([32]u8, expected, bytes[bytes.len - 32 ..][0..32].*)) return error.AuthenticationFailed;
}
