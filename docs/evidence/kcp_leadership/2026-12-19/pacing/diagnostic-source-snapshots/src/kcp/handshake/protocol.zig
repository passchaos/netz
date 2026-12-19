//! PSK-authenticated ephemeral X25519 handshake with stateless return cookies.
const std = @import("std");
const X25519 = @import("vail").crypto.x25519.X25519;
const wire = @import("wire.zig");
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
pub const Accepted = struct { packet: [wire.accepted_size]u8, master: [32]u8, server_nonce: [32]u8, client_parameters: wire.Parameters, server_parameters: wire.Parameters };
fn master(psk: [32]u8, shared: [32]u8, accepted: []const u8) [32]u8 {
    var salt: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(accepted[0..168], &salt, .{});
    var input: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &input);
    @memcpy(input[0..32], &psk);
    @memcpy(input[32..64], &shared);
    var prk = Hkdf.extract(&salt, &input);
    defer std.crypto.secureZero(u8, &prk);
    var key: [32]u8 = undefined;
    Hkdf.expand(&key, "netz kcp connection master v1", prk);
    return key;
}
pub const Client = struct {
    private: [32]u8,
    hello: [wire.hello_size]u8,
    parameters: wire.Parameters,
    pub fn init(private: [32]u8, nonce: [32]u8, connection_id: u64, key_id: u32, parameters: wire.Parameters, psk: [32]u8) !Client {
        try parameters.validate();
        var hello: [wire.hello_size]u8 = undefined;
        (wire.Header{ .kind = .hello, .connection_id = connection_id, .key_id = key_id }).encode(hello[0..16]);
        @memcpy(hello[16..48], &nonce);
        hello[48..80].* = try X25519.recoverPublicKey(private);
        parameters.encode(hello[80..92]);
        wire.sign(&hello, psk);
        return .{ .private = private, .hello = hello, .parameters = parameters };
    }
    pub fn deinit(self: *Client) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }
    pub fn finish(self: *const Client, cookie: []const u8, psk: [32]u8) ![wire.cookie_size]u8 {
        if (cookie.len != wire.cookie_size) return error.InvalidHandshake;
        const h = try wire.Header.decode(cookie);
        if (h.kind != .cookie or !std.mem.eql(u8, cookie[4..92], self.hello[4..92])) return error.InvalidHandshake;
        try wire.verify(cookie, psk);
        const selected = try wire.Parameters.decode(cookie[92..104]);
        try self.acceptParameters(selected);
        var result: [wire.cookie_size]u8 = undefined;
        @memcpy(&result, cookie);
        result[3] = @intFromEnum(wire.Kind.finish);
        wire.sign(&result, psk);
        return result;
    }
    fn acceptParameters(self: *const Client, p: wire.Parameters) !void {
        if ((p.datagrams and !self.parameters.datagrams) or p.suite != self.parameters.suite or p.stream != self.parameters.stream or p.mtu > self.parameters.mtu or p.fec_data != self.parameters.fec_data or p.fec_parity != self.parameters.fec_parity) return error.InvalidParameters;
    }
    pub fn accept(self: *const Client, bytes: []const u8, psk: [32]u8) !struct { master: [32]u8, server_nonce: [32]u8, parameters: wire.Parameters } {
        if (bytes.len != wire.accepted_size) return error.InvalidHandshake;
        const h = try wire.Header.decode(bytes);
        if (h.kind != .accepted or !std.mem.eql(u8, bytes[4..92], self.hello[4..92])) return error.InvalidHandshake;
        try wire.verify(bytes, psk);
        const selected = try wire.Parameters.decode(bytes[92..104]);
        try self.acceptParameters(selected);
        var shared = try X25519.scalarmult(self.private, bytes[136..168].*);
        defer std.crypto.secureZero(u8, &shared);
        return .{ .master = master(psk, shared, bytes), .server_nonce = bytes[104..136].*, .parameters = selected };
    }
};
pub const Server = struct {
    cookie_secret: [32]u8,
    pub fn deinit(self: *Server) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        self.* = undefined;
    }
    fn cookieMac(self: *const Server, body: []const u8, peer: std.Io.net.IpAddress) [32]u8 {
        var h = wire.Mac.init(&self.cookie_secret);
        h.update("netz kcp return address v1");
        h.update(body[4..108]);
        var port: [2]u8 = undefined;
        switch (peer) {
            .ip4 => |ip| {
                h.update(&.{4});
                h.update(&ip.bytes);
                std.mem.writeInt(u16, &port, ip.port, .big);
                h.update(&port);
            },
            .ip6 => |ip| {
                h.update(&.{6});
                h.update(&ip.bytes);
                std.mem.writeInt(u16, &port, ip.port, .big);
                h.update(&port);
                var scope: [4]u8 = undefined;
                std.mem.writeInt(u32, &scope, ip.interface.index, .little);
                h.update(&scope);
            },
        }
        var tag: [32]u8 = undefined;
        h.final(&tag);
        return tag;
    }
    pub fn challenge(self: *const Server, hello: []const u8, peer: std.Io.net.IpAddress, bucket: u32, parameters: wire.Parameters, psk: [32]u8) ![wire.cookie_size]u8 {
        if (hello.len != wire.hello_size) return error.InvalidHandshake;
        const h = try wire.Header.decode(hello);
        if (h.kind != .hello) return error.InvalidHandshake;
        try wire.verify(hello, psk);
        const client = try wire.Parameters.decode(hello[80..92]);
        try parameters.validate();
        if ((parameters.datagrams and !client.datagrams) or client.suite != parameters.suite or client.stream != parameters.stream or parameters.mtu > client.mtu or client.fec_data != parameters.fec_data or client.fec_parity != parameters.fec_parity) return error.InvalidParameters;
        var packet: [wire.cookie_size]u8 = undefined;
        @memcpy(packet[0..92], hello[0..92]);
        packet[3] = @intFromEnum(wire.Kind.cookie);
        parameters.encode(packet[92..104]);
        std.mem.writeInt(u32, packet[104..108], bucket, .little);
        packet[108..140].* = self.cookieMac(packet[0..108], peer);
        wire.sign(&packet, psk);
        return packet;
    }
    pub fn validate(self: *const Server, finish: []const u8, peer: std.Io.net.IpAddress, bucket: u32, psk: [32]u8) !void {
        if (finish.len != wire.cookie_size) return error.InvalidHandshake;
        const h = try wire.Header.decode(finish);
        if (h.kind != .finish) return error.InvalidHandshake;
        try wire.verify(finish, psk);
        _ = try wire.Parameters.decode(finish[80..92]);
        _ = try wire.Parameters.decode(finish[92..104]);
        const issued = std.mem.readInt(u32, finish[104..108], .little);
        if (bucket -% issued > 1) return error.CookieExpired;
        if (!std.crypto.timing_safe.eql([32]u8, self.cookieMac(finish[0..108], peer), finish[108..140].*)) return error.InvalidCookie;
    }
    /// Call only after return-address verification. Both private seed and nonce
    /// must be fresh CSPRNG values on every new acceptance, including replays.
    pub fn accept(self: *const Server, finish: []const u8, peer: std.Io.net.IpAddress, bucket: u32, private: [32]u8, nonce: [32]u8, psk: [32]u8) !Accepted {
        try self.validate(finish, peer, bucket, psk);
        var shared = try X25519.scalarmult(private, finish[48..80].*);
        defer std.crypto.secureZero(u8, &shared);
        var packet: [wire.accepted_size]u8 = undefined;
        @memcpy(packet[0..104], finish[0..104]);
        packet[3] = @intFromEnum(wire.Kind.accepted);
        @memcpy(packet[104..136], &nonce);
        packet[136..168].* = try X25519.recoverPublicKey(private);
        wire.sign(&packet, psk);
        return .{ .packet = packet, .master = master(psk, shared, &packet), .server_nonce = nonce, .client_parameters = try wire.Parameters.decode(finish[80..92]), .server_parameters = try wire.Parameters.decode(finish[92..104]) };
    }
};
