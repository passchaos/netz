//! A sink callback failure must retire only its HTTP/3 request stream.
const std = @import("std");
const http = @import("../mod.zig");
const h3 = @import("../../http3/runtime.zig");
const tls_testing = @import("../../tls/testing.zig");
const allocator = std.testing.allocator;

fn deadline(io: std.Io) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
}

const Failure = enum { begin, data, end };

const FailingSink = struct {
    failure: Failure,
    body_bytes: usize = 0,

    fn sink(self: *FailingSink) http.ResponseSink {
        return .{
            .context = self,
            .begin = begin,
            .data = data,
            .end = end,
        };
    }

    fn begin(context: *anyopaque, head: http.ResponseHead) !void {
        const self: *FailingSink = @ptrCast(@alignCast(context));
        try std.testing.expectEqual(http.Protocol.http3, head.protocol);
        try std.testing.expectEqual(@as(u16, 200), head.status);
        if (self.failure == .begin) return error.SinkBeginFailed;
    }

    fn data(context: *anyopaque, bytes: []const u8) !void {
        const self: *FailingSink = @ptrCast(@alignCast(context));
        self.body_bytes += bytes.len;
        if (self.failure == .data) return error.SinkDataFailed;
    }

    fn end(context: *anyopaque, trailers: []const http.Header) !void {
        const self: *FailingSink = @ptrCast(@alignCast(context));
        try std.testing.expectEqual(@as(usize, 0), trailers.len);
        if (self.failure == .end) return error.SinkEndFailed;
    }
};

fn exercise(io: std.Io) !void {
    var certificate: [tls_testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(&certificate, tls_testing.certificate_base64);
    const key = try tls_testing.serverKeyPair();
    const pin = key.public_key.toUncompressedSec1();
    const limits: h3.Limits = .{ .quic = .{ .max_datagram_size = 4096 } };
    var server = try h3.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
        .{ .handshake = .{
            .local_connection_id = &.{ 1, 2, 3, 4, 5, 6, 7, 8 },
            .identity = .{
                .certificate_chain = &.{&certificate},
                .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key } },
            },
        } },
    );
    defer server.deinit();
    var release: std.Io.Event = .unset;
    const Peer = struct {
        fn run(listener: *h3.HandshakeServer, task_io: std.Io, done: *std.Io.Event) !void {
            var session = try listener.acceptWithTimeout(.fromSeconds(5));
            defer session.deinit();
            for (0..4) |_| {
                var request = try session.receiveRequestWithDeadline(deadline(task_io));
                defer request.deinit(allocator);
                try session.sendResponse(request.stream_id, .{
                    .status = 200,
                    .body = "sink-body",
                });
            }
            try done.wait(task_io);
        }
    };
    var peer = try io.concurrent(Peer.run, .{ &server, io, &release });
    defer _ = peer.cancel(io) catch {};
    defer release.set(io);

    const uri = try std.fmt.allocPrint(
        allocator,
        "https://127.0.0.1:{d}/sink",
        .{server.address().getPort()},
    );
    defer allocator.free(uri);
    var client = try http.Client.init(allocator, io, .{
        .protocol_policy = .http3_only,
        .tls = .{ .server_verifier = .{ .pinned_ecdsa_p256_public_key = pin } },
        .http3 = .{ .limits = limits },
    });
    defer client.deinit();
    var connection = try client.connectUriWithDeadline(uri, deadline(io));
    defer connection.close();
    try std.testing.expectEqual(http.Protocol.http3, connection.protocol());

    const cases = .{
        .{ Failure.begin, error.SinkBeginFailed },
        .{ Failure.data, error.SinkDataFailed },
        .{ Failure.end, error.SinkEndFailed },
    };
    inline for (cases) |case| {
        var handle = try connection.startRequestWithDeadline(
            "/sink",
            .{ .method = "POST", .body_length = .{ .exact = 1 } },
            deadline(io),
        );
        var progress: http.UploadProgress = .{};
        try handle.writeBodyWithDeadline("x", &progress, deadline(io));
        try std.testing.expectEqual(@as(usize, 1), progress.accepted_bytes);
        try handle.finishBodyWithDeadline(&progress, deadline(io));
        try std.testing.expect(progress.end_accepted);
        var sink = FailingSink{ .failure = case[0] };
        try std.testing.expectError(
            case[1],
            handle.readResponseWithDeadline(sink.sink(), deadline(io)),
        );
        handle.deinit();
        try std.testing.expect(connection.isReusable());
    }

    var final = try connection.requestWithDeadline(
        "/sink",
        .{ .method = "GET" },
        deadline(io),
    );
    defer final.deinit();
    try std.testing.expectEqual(@as(u16, 200), final.status());
    try std.testing.expectEqualStrings("sink-body", final.body());
    try std.testing.expect(connection.isReusable());
    release.set(io);
    try peer.await(io);
}

test "unified HTTP direct H3 sink failures retire only their stream" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    try exercise(threaded.io());
}

test "unified HTTP direct H3 sink failures preserve ownership with zio" {
    var backend = try @import("../../runtime.zig").Backend.init(allocator);
    defer backend.deinit();
    try exercise(backend.io());
}
