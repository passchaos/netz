//! QUIC Version Negotiation failure (RFC 9368).
//!
//! The client offers only QUIC v1 while the server only accepts v2. The server
//! answers the v1 Initial with Version Negotiation listing v2, the client finds
//! no mutually supported version, and `connect` returns the typed
//! `error.InvalidVersionNegotiation` instead of waiting for a handshake.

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

    const original_dcid = [_]u8{ 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48 };
    const client_cid = [_]u8{ 0x49, 0x4a, 0x4b, 0x4c };

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();

    const Shared = struct {
        endpoint: *netz.quic.runtime.Endpoint,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            shared.runFallible() catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            // Answer the v1 Initial with a Version Negotiation packet that
            // lists only v2. The client has no common version and stops.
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
            std.debug.print(
                "server advertised only QUIC v2 to a v1-only client\n",
                .{},
            );
        }
    };
    var server_state = Shared{ .endpoint = &server_endpoint };
    var server_task = io.async(Shared.run, .{&server_state});
    defer server_task.cancel(io);

    const result = netz.quic.handshake.connect(
        &client_endpoint,
        server_endpoint.address(),
        .{
            .version = .version_1,
            .available_versions = &.{.version_1},
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0x51} ** 32,
            .x25519_secret_key = [_]u8{0x52} ** 32,
            .max_crypto_buffer = 64 * 1024,
        },
    );
    if (result) |established_value| {
        var established = established_value;
        established.deinit();
        return error.ExpectedVersionNegotiationFailure;
    } else |err| switch (err) {
        error.InvalidVersionNegotiation => {},
        else => return err,
    }

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "QUIC version negotiation failed as expected: InvalidVersionNegotiation\n",
        .{},
    );
}
