//! Multi-connection HTTP/3 streaming echo through the session-level endpoint
//! loop.
//!
//! `EndpointServer.serveUntil` emits borrowed request events; the handler
//! starts a streaming response at HEADERS, echoes each request DATA chunk and
//! finishes the response when the request ends. Two sequential clients prove
//! per-connection admission on one UDP socket.

const std = @import("std");
const netz = @import("netz");

const payload = "hello streaming";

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

    const server_cid = [_]u8{ 0x65, 0x73, 0x74, 0x01 };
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
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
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
        io: std.Io,
        shutdown: *std.Io.Event,
        responses: usize = 0,

        fn handle(
            self: *@This(),
            endpoint_server: *netz.http3.runtime.EndpointServer,
            event: netz.http3.runtime.EndpointServeEvent,
        ) !void {
            _ = endpoint_server;
            switch (event) {
                .connected, .closed => {},
                .request => |value| {
                    const session = value.session;
                    const message = switch (value.request.*) {
                        .message => |inner| inner,
                        .reset => return,
                    };
                    switch (message.value) {
                        .head => try session.tryStartResponse(
                            message.stream_id,
                            .{
                                .status = 200,
                                .headers = &.{.{
                                    .name = "content-type",
                                    .value = "text/plain",
                                }},
                                .request_method = "POST",
                            },
                            null,
                            false,
                        ),
                        .data_available => {
                            // One event per DATA frame: read exactly one
                            // chunk so the loop cannot block waiting for a
                            // frame that the peer has not sent yet.
                            var buffer: [128]u8 = undefined;
                            if (try session.readRequestDataOnce(
                                message.stream_id,
                                &buffer,
                            )) |count| {
                                if (count != 0) {
                                    try session.trySendResponseBody(
                                        message.stream_id,
                                        buffer[0..count],
                                        false,
                                    );
                                }
                            }
                        },
                        .finished => {
                            try session.trySendResponseBody(
                                message.stream_id,
                                "",
                                true,
                            );
                            self.responses += 1;
                            if (self.responses == 2) {
                                self.shutdown.set(self.io);
                            }
                        },
                        .push_promise, .trailers => {},
                    }
                },
            }
        }
    };

    const Shared = struct {
        endpoint: *netz.http3.runtime.EndpointServer,
        shutdown: std.Io.Event = .unset,
        context: Context,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            const versions = [_]u32{
                netz.quic.Version.version_1.wireValue(),
                netz.quic.Version.version_2.wireValue(),
            };
            shared.endpoint.serveUntil(
                Context,
                &shared.context,
                Context.handle,
                .{
                    .shutdown = &shared.shutdown,
                    .supported_versions = &versions,
                },
            ) catch |err| {
                shared.err = err;
            };
        }
    };

    var shared = Shared{
        .endpoint = &endpoint,
        .context = undefined,
    };
    shared.context = .{ .io = io, .shutdown = &shared.shutdown };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    for (0..2) |index| {
        var original_dcid = [_]u8{
            0x65, 0x73, 0x74, 0x02, 0x03, 0x04, 0x05, 0x06,
        };
        original_dcid[7] = @intCast(index);
        var client_cid = [_]u8{ 0x65, 0x73, 0x74, 0x07, 0x00 };
        client_cid[4] = @intCast(index);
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
                    .random = [_]u8{0x67} ** 32,
                    .x25519_secret_key = [_]u8{0x68} ** 32,
                    .max_crypto_buffer = 64 * 1024,
                },
                .session = .{
                    .max_stream_buffer = 64 * 1024,
                    .max_stream_frame_data = 512,
                },
            },
        );
        defer client.deinit();

        const stream = try client.startRequest(.{
            .method = "POST",
            .path = "/echo",
            .authority = "localhost",
        }, payload.len);
        try client.sendRequestBody(stream, payload[0..6], false);
        try client.sendRequestBody(stream, payload[6..], true);
        var response = try client.receiveResponse(stream);
        defer response.deinit(allocator);
        if (!std.mem.eql(u8, response.response.body, payload)) {
            return error.UnexpectedBody;
        }
    }

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.context.responses != 2) return error.UnexpectedResponseCount;
    std.debug.print(
        "HTTP/3 endpoint stream ok: connections=2 responses=2 echoed\n",
        .{},
    );
}
