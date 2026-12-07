//! A sink callback failure must retire only its HTTP/2 request stream.
const std = @import("std");
const http = @import("../mod.zig");
const http2_runtime = @import("../../http2/runtime.zig");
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
        try std.testing.expectEqual(http.Protocol.http2, head.protocol);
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
    var server = try http2_runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_body_bytes = 4096, .max_frame_payload = 4096 },
    );
    defer server.deinit();
    var release: std.Io.Event = .unset;
    const Peer = struct {
        fn run(listener: *http2_runtime.Server, task_io: std.Io, done: *std.Io.Event) !void {
            var connection = try listener.acceptWithTimeout(.fromSeconds(5));
            defer connection.close();
            for (0..4) |_| {
                var request = try connection.readRequestWithTimeout(.fromSeconds(5));
                defer request.deinit(allocator);
                try connection.writeResponse(request.stream_id, .{
                    .status = 200,
                    .body = "sink-body",
                    .request_method = request.method,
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
        "http://127.0.0.1:{d}/sink",
        .{server.address().getPort()},
    );
    defer allocator.free(uri);
    var client = try http.Client.init(allocator, io, .{
        .protocol_policy = .http2_only,
        .cleartext_protocol = .http2_prior_knowledge,
    });
    defer client.deinit();
    var connection = try client.connectUriWithDeadline(uri, deadline(io));
    defer connection.close();
    try std.testing.expectEqual(http.Protocol.http2, connection.protocol());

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

test "unified HTTP H2 sink failures retire only their stream" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    try exercise(threaded.io());
}

test "unified HTTP H2 sink failures preserve ownership with zio" {
    var backend = try @import("../../runtime.zig").Backend.init(allocator);
    defer backend.deinit();
    try exercise(backend.io());
}
