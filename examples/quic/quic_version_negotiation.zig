//! QUIC Version Negotiation (RFC 9368).
//!
//! The client starts with QUIC v1 but offers v1 and v2 as retry candidates.
//! The server only accepts v2, answers the v1 Initial with Version
//! Negotiation, and the client retries with v2. Both peers observe the
//! negotiated version on the established 1-RTT connection.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server_endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 4096 },
    );
    defer server_endpoint.deinit();
    var client_endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_datagram_size = 4096 },
    );
    defer client_endpoint.deinit();

    const original_dcid = [_]u8{ 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28 };
    const client_cid = [_]u8{ 0x29, 0x2a, 0x2b, 0x2c };
    const server_cid = [_]u8{ 0x2d, 0x2e, 0x2f, 0x30 };

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );
    const certificate_chain = [_][]const u8{&certificate_der};

    const server_options: netz.quic.handshake.ServerOptions = .{
        .local_connection_id = &server_cid,
        .version = .version_2,
        .available_versions = &.{.version_2},
        .random = [_]u8{0x31} ** 32,
        .x25519_secret_key = [_]u8{0x32} ** 32,
        .max_crypto_buffer = 64 * 1024,
        .identity = .{
            .certificate_chain = &certificate_chain,
            .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key_pair } },
        },
    };

    const Shared = struct {
        endpoint: *netz.quic.runtime.Endpoint,
        options: netz.quic.handshake.ServerOptions,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            shared.runFallible() catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            // Read the v1 Initial and answer it with a Version Negotiation
            // packet that lists only v2. `accept` then waits for the retried
            // v2 Initial and completes the handshake.
            var first = try shared.endpoint.receiveBytes();
            defer first.deinit(shared.endpoint.allocator);
            const header = try netz.quic.LongHeader.parse(first.bytes);
            const supported = [_]u32{
                netz.quic.Version.version_2.wireValue(),
            };
            var vn: std.ArrayList(u8) = .empty;
            defer vn.deinit(shared.endpoint.allocator);
            try netz.quic.writeVersionNegotiationPacket(
                &vn,
                shared.endpoint.allocator,
                .{
                    .destination_connection_id = header.source_connection_id,
                    .source_connection_id = header.destination_connection_id,
                    .versions = &supported,
                },
            );
            try shared.endpoint.sendBytes(first.from, vn.items);

            var established = try netz.quic.handshake.accept(
                shared.endpoint,
                shared.options,
            );
            defer established.deinit();
            if (established.connection.config.version != .version_2) {
                return error.UnexpectedVersion;
            }
            var packet = try established.connection.receivePacket();
            defer packet.deinit(shared.endpoint.allocator);
            std.debug.print(
                "server negotiated QUIC {t} and received a packet\n",
                .{established.connection.config.version},
            );
        }
    };
    var shared = Shared{
        .endpoint = &server_endpoint,
        .options = server_options,
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var established = try netz.quic.handshake.connect(
        &client_endpoint,
        server_endpoint.address(),
        .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .version = .version_1,
            .available_versions = &.{ .version_2, .version_1 },
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0x33} ** 32,
            .x25519_secret_key = [_]u8{0x34} ** 32,
            .max_crypto_buffer = 64 * 1024,
        },
    );
    defer established.deinit();
    if (established.connection.config.version != .version_2) {
        return error.UnexpectedVersion;
    }
    try established.connection.send(&.{.{ .ping = {} }});

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "QUIC Version Negotiation ok: requested {t}, negotiated {t}\n",
        .{ netz.quic.Version.version_1, established.connection.config.version },
    );
}
