//! WebTransport over HTTP/3 application-protocol negotiation.
//!
//! The client offers `echo.v2` then `echo.v1`; the server supports both and
//! selects the client's first supported choice, so both sides observe
//! `echo.v2`. The selected identifier is available through
//! `applicationProtocol()` before any stream or DATAGRAM is exchanged.
//!
//! The HTTP/2 capsule variant uses the same `protocols` policy in
//! `h2.runtime.ClientOptions`/`ServerOptions`; see `run-webtransport-h2-endpoint`.

const std = @import("std");
const netz = @import("netz");

const offered = [_][]const u8{ "echo.v2", "echo.v1" };
const supported = [_][]const u8{ "echo.v1", "echo.v2" };

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const key_pair = try netz.tls.testing.serverKeyPair();
    const public_key = key_pair.public_key.toUncompressedSec1();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );

    const original_dcid = [_]u8{ 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98 };
    const client_cid = [_]u8{ 0x99, 0x9a, 0x9b, 0x9c };
    const server_cid = [_]u8{ 0x9d, 0x9e, 0x9f, 0xa0 };

    var server = try netz.webtransport.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .application_protocols = .{ .values = &supported },
            .http3 = .{ .quic = .{
                .max_datagram_size = 4096,
                .max_frames_per_datagram = 8,
            } },
        },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
            .random = [_]u8{0xa1} ** 32,
            .x25519_secret_key = [_]u8{0xa2} ** 32,
        } },
    );
    defer server.deinit();
    std.debug.print(
        "WebTransport protocol server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.webtransport.runtime.HandshakeServer,
        allocator: std.mem.Allocator,
        selected: ?[]const u8 = null,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var session = try self.server.accept();
            defer session.deinit();
            const selected = session.applicationProtocol() orelse
                return error.MissingApplicationProtocol;
            if (!selected.eql("echo.v2")) {
                return error.UnexpectedApplicationProtocol;
            }
            self.selected = "echo.v2";

            var received = try session.receiveDatagramWithTimeout(
                .fromSeconds(5),
            );
            defer received.deinit(self.allocator);
            try session.sendDatagram(received.datagram.payload);
        }
    };
    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var client = try netz.webtransport.runtime.HandshakeClientSession.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{
            .authority = "localhost",
            .path = "/wt-protocol",
            .limits = .{
                .application_protocols = .{ .values = &offered },
                .http3 = .{ .quic = .{
                    .max_datagram_size = 4096,
                    .max_frames_per_datagram = 8,
                } },
            },
            .h3 = .{ .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0xa3} ** 32,
                .x25519_secret_key = [_]u8{0xa4} ** 32,
            } },
        },
    );
    defer client.deinit();

    const selected = client.applicationProtocol() orelse
        return error.MissingApplicationProtocol;
    if (!selected.eql("echo.v2")) {
        return error.UnexpectedApplicationProtocol;
    }

    try client.sendDatagram("hello subprotocol");
    var owned = try client.receiveDatagramWithTimeout(.fromSeconds(5));
    defer owned.deinit(allocator);

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebTransport application protocol ok: selected echo.v2, echo=\"{s}\"\n",
        .{owned.datagram.payload},
    );
}
