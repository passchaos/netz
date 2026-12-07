//! A sink callback failure must discard the HTTP/1 connection that cannot be
//! resynchronized, and the pool must use a replacement connection.
const std = @import("std");
const http = @import("../mod.zig");
const http1_runtime = @import("../../http1/runtime.zig");
const allocator = std.testing.allocator;

fn deadline(io: std.Io) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
}

const FailingSink = struct {
    fn sink(self: *FailingSink) http.ResponseSink {
        return .{
            .context = self,
            .begin = begin,
            .data = data,
            .end = end,
        };
    }

    fn begin(_: *anyopaque, head: http.ResponseHead) !void {
        try std.testing.expectEqual(http.Protocol.http1, head.protocol);
        try std.testing.expectEqual(@as(u16, 200), head.status);
    }

    fn data(_: *anyopaque, _: []const u8) !void {
        return error.SinkDataFailed;
    }

    fn end(_: *anyopaque, _: []const http.Header) !void {}
};

fn exercise(io: std.Io) !void {
    var server = try http1_runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer server.deinit();
    const Peer = struct {
        fn run(listener: *http1_runtime.Server) !void {
            // First connection: the client fails its sink after the response
            // head and must retire this connection.
            var first = try listener.acceptWithTimeout(.fromSeconds(5));
            defer first.close();
            var first_request = try first.readRequestWithTimeout(.{}, .fromSeconds(5));
            defer first_request.deinit(allocator);
            try std.testing.expectEqualStrings("x", first_request.request.body);
            try first.writeResponse(.{
                .status = 200,
                .body = "sink-body",
                .request_method = first_request.request.method,
            });

            // Second connection: the replacement request must arrive here.
            var second = try listener.acceptWithTimeout(.fromSeconds(5));
            defer second.close();
            var second_request = try second.readRequestWithTimeout(.{}, .fromSeconds(5));
            defer second_request.deinit(allocator);
            try std.testing.expectEqualStrings("y", second_request.request.body);
            try second.writeResponse(.{
                .status = 200,
                .body = "replacement",
                .request_method = second_request.request.method,
            });
        }
    };
    const thread = try std.Thread.spawn(.{}, Peer.run, .{&server});
    var joined = false;
    defer if (!joined) thread.join();

    const uri = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/sink",
        .{server.address().getPort()},
    );
    defer allocator.free(uri);
    var pool = try http.Pool.init(allocator, io, .{
        .max_connections = 4,
        .client = .{ .protocol_policy = .http1_only },
    });
    defer pool.deinit();

    var handle = try pool.startRequestWithTimeout(uri, .{
        .method = "POST",
        .body_length = .{ .exact = 1 },
    }, .fromSeconds(5));
    var progress: http.UploadProgress = .{};
    try handle.writeBodyWithTimeout("x", &progress, .fromSeconds(5));
    try handle.finishBodyWithTimeout(&progress, .fromSeconds(5));
    var sink = FailingSink{};
    try std.testing.expectError(
        error.SinkDataFailed,
        handle.readResponseWithTimeout(sink.sink(), .fromSeconds(5)),
    );
    handle.deinit();
    try std.testing.expectEqual(@as(usize, 0), pool.connectionCount());

    var replacement = try pool.requestUriWithTimeout(uri, .{
        .method = "POST",
        .body = "y",
    }, .fromSeconds(5));
    defer replacement.deinit();
    try std.testing.expectEqual(@as(u16, 200), replacement.status());
    try std.testing.expectEqualStrings("replacement", replacement.body());

    thread.join();
    joined = true;
}

test "unified HTTP pool discards an H1 connection after a sink failure" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    try exercise(threaded.io());
}

test "unified HTTP pool discards an H1 sink failure with zio" {
    var backend = try @import("../../runtime.zig").Backend.init(allocator);
    defer backend.deinit();
    try exercise(backend.io());
}
