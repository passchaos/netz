//! Duplex streaming over HTTP/3 with the same unified handle as HTTP/1.
//!
//! `netz.http.Connection.startRequest` returns the same `RequestHandle` shape
//! on every protocol; this example pairs a local QUIC/H3 server with the
//! unified client pinned to `.http3_only`. The server reads request DATA
//! incrementally and streams a response with trailers.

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

    const server_cid = [_]u8{ 0xd0, 0xd1, 0xd2, 0xd3 };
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
                .random = [_]u8{0xd4} ** 32,
                .x25519_secret_key = [_]u8{0xd5} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer server.deinit();

    const Shared = struct {
        server: *netz.http3.runtime.HandshakeServer,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var session = try shared.server.accept();
            defer session.deinit();
            const session_allocator =
                session.established.connection.endpoint.allocator;

            var body: [64]u8 = undefined;
            var body_len: usize = 0;
            var stream_id: u62 = 0;
            var finished = false;
            while (!finished) {
                var event = try session.receiveRequestEventWithTimeout(
                    .fromSeconds(5),
                );
                defer event.deinit(session_allocator);
                const message = switch (event) {
                    .message => |value| value,
                    .reset => return error.UnexpectedReset,
                };
                stream_id = message.stream_id;
                switch (message.value) {
                    .head => |head| {
                        if (!std.mem.eql(
                            u8,
                            head.request.method,
                            "POST",
                        )) return error.UnexpectedMethod;
                    },
                    .data_available => {
                        body_len += try session.readRequestData(
                            message.stream_id,
                            body[body_len..],
                        );
                    },
                    .finished => finished = true,
                    .push_promise, .trailers => return error.UnexpectedEvent,
                }
            }
            if (!std.mem.eql(u8, body[0..body_len], "hello netz")) {
                return error.UnexpectedBody;
            }

            try session.startResponse(stream_id, .{
                .status = 200,
                .headers = &.{.{
                    .name = "content-type",
                    .value = "text/plain",
                }},
                .request_method = "POST",
            }, null);
            try session.sendResponseBody(stream_id, "streamed-", false);
            try session.sendResponseBody(stream_id, "response", false);
            try session.finishResponseTrailers(stream_id, &.{.{
                .name = "x-checksum",
                .value = "1",
            }});
        }
    };

    var shared = Shared{ .server = &server };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    var client = try netz.http.Client.init(allocator, io, .{
        .protocol_policy = .http3_only,
        .tls = .{ .server_verifier = .{
            .pinned_ecdsa_p256_public_key = public_key,
        } },
    });
    defer client.deinit();

    const uri = try std.fmt.allocPrint(
        allocator,
        "https://127.0.0.1:{d}/upload",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri);
    var connection = try client.connectUri(uri);
    defer connection.close();

    var body_reader = std.Io.Reader.fixed("netz");
    var handle = try connection.startRequest("/upload", .{
        .method = "POST",
        .headers = &.{.{ .name = "te", .value = "trailers" }},
        .body_length = .unknown,
    });
    defer handle.deinit();

    try handle.writeBody("hello ");
    try handle.writeBodyFromReader(&body_reader);
    try handle.finishBody();

    var sink = PrintSink{};
    const head = try handle.readResponse(sink.sink());
    if (head.protocol != .http3) return error.UnexpectedProtocol;
    if (head.status != 200 or sink.body_bytes != "streamed-response".len) {
        return error.UnexpectedResponse;
    }
    if (sink.trailer_count != 1) return error.MissingTrailers;

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "HTTP/3 duplex ok: protocol={t} status={d} body_bytes={d} " ++
            "trailers={d}\n",
        .{ head.protocol, head.status, sink.body_bytes, sink.trailer_count },
    );
}

const PrintSink = struct {
    body_bytes: usize = 0,
    trailer_count: usize = 0,

    fn sink(self: *PrintSink) netz.http.ResponseSink {
        return .{
            .context = self,
            .begin = begin,
            .data = data,
            .end = end,
        };
    }

    fn begin(_: *anyopaque, head: netz.http.ResponseHead) !void {
        if (head.status != 200) return error.UnexpectedStatus;
    }

    fn data(context: *anyopaque, bytes: []const u8) !void {
        const self: *PrintSink = @ptrCast(@alignCast(context));
        self.body_bytes += bytes.len;
    }

    fn end(
        context: *anyopaque,
        trailers: []const netz.http.DuplexHeader,
    ) !void {
        const self: *PrintSink = @ptrCast(@alignCast(context));
        self.trailer_count = trailers.len;
        for (trailers) |trailer| {
            if (!std.mem.eql(u8, trailer.name, "x-checksum") or
                !std.mem.eql(u8, trailer.value, "1"))
            {
                return error.UnexpectedTrailer;
            }
        }
    }
};
