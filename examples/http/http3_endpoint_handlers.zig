//! Multi-connection HTTP/3 server through the endpoint handler supervisor.
//!
//! `EndpointServer.serveHandlersUntil` owns one UDP socket, completes
//! QUIC/TLS for every client, and runs bounded handlers for complete
//! requests. Two sequential clients each fetch one response; the loop stops
//! after two responses reach the socket.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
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
    const certificate_chain = [_][]const u8{&certificate_der};

    const server_cid = [_]u8{ 0x65, 0x70, 0x68, 0x01 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .identity = .{
                    .certificate_chain = &certificate_chain,
                    .signer = .{ .ecdsa_p256_sha256 = .{
                        .key_pair = key_pair,
                    } },
                },
                .random = [_]u8{0x65} ** 32,
                .x25519_secret_key = [_]u8{0x66} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
        },
    );
    defer server.deinit();

    var endpoint = try netz.http3.runtime.EndpointServer.init(&server, .{
        .max_pending_handshakes = 4,
        .inbox_capacity = 16,
        .handshake_timeout_ms = 5_000,
    });
    defer endpoint.deinit();

    const Context = struct {
        handled: usize = 0,

        fn handle(
            self: *@This(),
            request: *const netz.http3.runtime.OwnedEndpointRequest,
        ) netz.http3.runtime.Error!netz.http3.Response {
            _ = request;
            self.handled += 1;
            return .{ .status = 200, .body = "handler" };
        }
    };

    const Shared = struct {
        endpoint: *netz.http3.runtime.EndpointServer,
        shutdown: *std.Io.Event,
        context: Context = .{},
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            const versions = [_]u32{
                netz.quic.Version.version_1.wireValue(),
                netz.quic.Version.version_2.wireValue(),
            };
            self.endpoint.serveHandlersUntil(
                Context,
                &self.context,
                Context.handle,
                .{
                    .shutdown = self.shutdown,
                    .supported_versions = &versions,
                    .max_handler_tasks = 1,
                    .max_pending_requests = 4,
                    .stop_after_responses = 2,
                    .poll_interval = .{
                        .clock = .awake,
                        .raw = .fromMilliseconds(2),
                    },
                },
            ) catch |err| {
                self.err = err;
            };
        }
    };

    var shutdown: std.Io.Event = .unset;
    var shared = Shared{
        .endpoint = &endpoint,
        .shutdown = &shutdown,
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    // Two sequential clients exercise per-connection admission on one socket.
    for (0..2) |index| {
        var original_dcid = [_]u8{
            0x68, 0x70, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        };
        original_dcid[7] = @intCast(index);
        var client_cid = [_]u8{ 0x69, 0x70, 0x01, 0x00 };
        client_cid[3] = @intCast(index);
        var client = try netz.http3.runtime.HandshakeClient.connect(
            allocator,
            io,
            .{ .ip4 = .loopback(0) },
            server.address(),
            .{ .quic = .{
                .max_datagram_size = 4096,
                .max_frames_per_datagram = 16,
            } },
            .{
                .handshake = .{
                    .original_destination_connection_id = &original_dcid,
                    .local_connection_id = &client_cid,
                    .server_name = "localhost",
                    .server_auth = .{
                        .pinned_ecdsa_p256_public_key = public_key,
                    },
                    .random = [_]u8{0x70} ** 32,
                    .x25519_secret_key = [_]u8{0x71} ** 32,
                    .max_crypto_buffer = 64 * 1024,
                },
                .session = .{
                    .max_stream_buffer = 64 * 1024,
                    .max_stream_frame_data = 512,
                },
            },
        );
        defer client.deinit();

        const stream = try client.sendRequest(.{
            .method = "GET",
            .path = "/handler",
            .authority = "localhost",
        });
        var response = try client.receiveResponse(stream);
        defer response.deinit(allocator);
        if (!std.mem.eql(u8, response.response.body, "handler")) {
            return error.UnexpectedBody;
        }
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.context.handled != 2) return error.UnexpectedHandlerCount;
    std.debug.print(
        "HTTP/3 endpoint handlers ok: connections=2 responses=2 handlers={d}\n",
        .{shared.context.handled},
    );
}
