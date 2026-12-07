//! Real forward-proxy exchanges must retain ordinary HTTP streaming semantics.
const std = @import("std");
const http = @import("../mod.zig");
const http1 = @import("../../http1/runtime.zig");
const runtime = @import("../../runtime.zig");
const allocator = std.testing.allocator;

fn deadline(io: std.Io) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
}

fn proxyOptions(uri: []const u8) http.ClientOptions {
    return .{
        .protocol_policy = .http1_only,
        .http_proxy = .{
            .uri = uri,
            .headers = &.{.{ .name = "Proxy-Authorization", .value = "Basic proxy-token" }},
        },
    };
}

fn expectProxyRequest(request: anytype, target: []const u8, payload: []const u8) !void {
    try std.testing.expectEqualStrings(target, request.target);
    try std.testing.expectEqualStrings("origin.invalid:8080", request.header("host").?);
    try std.testing.expectEqualStrings("Basic proxy-token", request.header("proxy-authorization").?);
    try std.testing.expectEqualStrings("origin-token", request.header("authorization").?);
    try std.testing.expectEqualSlices(u8, payload, request.body);
}

fn exerciseReader(io: std.Io) !void {
    var proxy = try http1.Server.listen(allocator, io, .{ .ip4 = .loopback(0) }, .{});
    defer proxy.deinit();
    var payload: [48 * 1024]u8 = undefined;
    var release: std.Io.Event = .unset;
    for (&payload, 0..) |*byte, index| byte.* = @truncate(index *% 7 + 3);
    const Worker = struct {
        fn run(server: *http1.Server, expected: []const u8, finish: *std.Io.Event) !void {
            var connection = try server.acceptWithDeadline(deadline(server.io));
            defer connection.close();
            for (0..3) |index| {
                var request = try connection.readRequestWithDeadline(.{}, deadline(server.io));
                defer request.deinit(allocator);
                try expectProxyRequest(request.request, "http://origin.invalid:8080/upload?q=1", if (index == 2) "" else expected);
                if (index == 1) {
                    try std.testing.expectEqualStrings("chunked", request.request.header("transfer-encoding").?);
                    try std.testing.expectEqual(@as(usize, 1), request.request.trailers.len);
                    try std.testing.expectEqualStrings("done", request.request.trailers[0].value);
                } else {
                    try std.testing.expect(request.request.header("transfer-encoding") == null);
                }
                try connection.writeResponseWithDeadline(.{ .body = "accepted", .request_method = request.request.method }, deadline(server.io));
            }
            var later = try connection.readRequestWithDeadline(.{}, deadline(server.io));
            defer later.deinit(allocator);
            try std.testing.expectEqualStrings("http://origin.invalid:8080/later", later.request.target);
            try connection.writeResponseWithDeadline(.{ .body = "reused" }, deadline(server.io));
            try finish.wait(server.io);
        }
    };
    var serving = try io.concurrent(Worker.run, .{ &proxy, &payload, &release });
    defer _ = serving.cancel(io) catch {};
    const uri = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{proxy.address().getPort()});
    defer allocator.free(uri);
    var pool = try http.Pool.init(allocator, io, .{ .max_connections = 1, .client = proxyOptions(uri) });
    defer pool.deinit();
    for (0..3) |index| {
        var reader = std.Io.Reader.fixed(if (index == 2) "" else &payload);
        var response = try pool.requestUriWithDeadline("http://origin.invalid:8080/upload?q=1#off-wire", .{
            .method = "POST",
            .headers = if (index == 0) &.{
                .{ .name = "Authorization", .value = "origin-token" },
                .{ .name = "Expect", .value = "100-continue" },
            } else &.{.{ .name = "Authorization", .value = "origin-token" }},
            .body = "wrong-fallback",
            .body_source = .{ .reader = .{ .reader = &reader, .length = if (index == 1) null else if (index == 2) 0 else payload.len } },
            .trailers = if (index == 1) &.{.{ .name = "x-upload", .value = "done" }} else &.{},
        }, deadline(io));
        defer response.deinit();
        try std.testing.expectEqualStrings("accepted", response.body());
    }
    var later = try pool.requestUriWithDeadline("http://origin.invalid:8080/later", .{}, deadline(io));
    defer later.deinit();
    try std.testing.expectEqualStrings("reused", later.body());
    try std.testing.expectEqual(@as(usize, 1), pool.connectionCount());
    release.set(io);
    try serving.await(io);
}

test "unified HTTP forward proxy Reader uploads retain framing trailers and reuse" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    try exerciseReader(threaded.io());
}

test "unified HTTP forward proxy Reader uploads work with zio" {
    var backend = try runtime.Backend.init(allocator);
    defer backend.deinit();
    try exerciseReader(backend.io());
}

fn exerciseDuplex(io: std.Io) !void {
    var proxy = try http1.Server.listen(allocator, io, .{ .ip4 = .loopback(0) }, .{});
    defer proxy.deinit();
    var release: std.Io.Event = .unset;
    const Worker = struct {
        fn run(server: *http1.Server, finish: *std.Io.Event) !void {
            var connection = try server.acceptWithDeadline(deadline(server.io));
            defer connection.close();
            for (0..2) |_| {
                var request = try connection.readRequestWithDeadline(.{}, deadline(server.io));
                defer request.deinit(allocator);
                try expectProxyRequest(request.request, "http://origin.invalid:8080/manual", "manual-body");
                try std.testing.expectEqualStrings("done", request.request.trailers[0].value);
                try connection.writeResponseWithDeadline(.{ .body = "stream-response" }, deadline(server.io));
            }
            try finish.wait(server.io);
        }
    };
    var serving = try io.concurrent(Worker.run, .{ &proxy, &release });
    defer _ = serving.cancel(io) catch {};
    const uri = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{proxy.address().getPort()});
    defer allocator.free(uri);
    var pool = try http.Pool.init(allocator, io, .{ .max_connections = 1, .client = proxyOptions(uri) });
    defer pool.deinit();
    for (0..2) |index| {
        const request: http.RequestOptions = .{
            .method = "POST",
            .headers = &.{.{ .name = "Authorization", .value = "origin-token" }},
            .body_length = .unknown,
            .trailers = &.{.{ .name = "x-upload", .value = "announced" }},
        };
        var handle = if (index == 0)
            try pool.startRequestWithDeadline("http://origin.invalid:8080/manual#off-wire", request, deadline(io))
        else
            try pool.startRequestWithTimeout("http://origin.invalid:8080/manual", request, .fromSeconds(5));
        defer handle.deinit();
        var progress: http.UploadProgress = .{};
        try handle.writeBodyWithDeadline("manual-", &progress, deadline(io));
        try std.testing.expectEqual(@as(usize, 7), progress.accepted_bytes);
        try handle.writeBodyWithTimeout("body", &progress, .fromSeconds(5));
        try handle.finishTrailersWithDeadline(&.{.{ .name = "x-upload", .value = "done" }}, &progress, deadline(io));
        try std.testing.expect(progress.end_accepted);
        var bytes: [32]u8 = undefined;
        var writer = std.Io.Writer.fixed(&bytes);
        const head = try handle.readResponseWithDeadline(http.ResponseSink.toWriter(&writer), deadline(io));
        try std.testing.expectEqual(@as(u16, 200), head.status);
        try std.testing.expectEqualStrings("stream-response", writer.buffered());
    }
    try std.testing.expectEqual(@as(usize, 1), pool.connectionCount());
    release.set(io);
    try serving.await(io);
}

test "unified HTTP forward proxy duplex streams preserve trailers and reuse" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    try exerciseDuplex(threaded.io());
}

test "unified HTTP forward proxy duplex streams work with zio" {
    var backend = try runtime.Backend.init(allocator);
    defer backend.deinit();
    try exerciseDuplex(backend.io());
}

fn exerciseEarlyFinal(io: std.Io) !void {
    var proxy = try http1.Server.listen(allocator, io, .{ .ip4 = .loopback(0) }, .{});
    defer proxy.deinit();
    const Worker = struct {
        fn run(server: *http1.Server) !void {
            {
                var connection = try server.acceptWithDeadline(deadline(server.io));
                defer connection.close();
                var head: [1024]u8 = undefined;
                var used: usize = 0;
                while (std.mem.indexOf(u8, head[0..used], "\r\n\r\n") == null) {
                    if (used == head.len) return error.HeadersTooLarge;
                    const count = try http1.readSome(server.io, connection.stream, head[used..]);
                    if (count == 0) return error.ConnectionClosed;
                    used += count;
                }
                try std.testing.expect(std.mem.startsWith(u8, head[0..used], "POST http://origin.invalid:8080/reject HTTP/1.1\r\n"));
                try std.testing.expect(std.mem.indexOf(u8, head[0..used], "Expect: 100-continue\r\n") != null);
                try std.testing.expect(std.mem.endsWith(u8, head[0..used], "\r\n\r\n"));
                try connection.writeResponseWithDeadline(.{
                    .status = 417,
                    .reason = "Expectation Failed",
                    .headers = &.{.{ .name = "Connection", .value = "keep-alive" }},
                    .body = "rejected",
                }, deadline(server.io));
                try std.testing.expectEqual(@as(usize, 0), try http1.readSome(server.io, connection.stream, &head));
            }
            var replacement = try server.acceptWithDeadline(deadline(server.io));
            defer replacement.close();
            var request = try replacement.readRequestWithDeadline(.{}, deadline(server.io));
            defer request.deinit(allocator);
            try std.testing.expectEqualStrings("http://origin.invalid:8080/later", request.request.target);
            try replacement.writeResponseWithDeadline(.{ .body = "replacement" }, deadline(server.io));
        }
    };
    var serving = try io.concurrent(Worker.run, .{&proxy});
    defer _ = serving.cancel(io) catch {};
    const uri = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{proxy.address().getPort()});
    defer allocator.free(uri);
    var pool = try http.Pool.init(allocator, io, .{ .max_connections = 1, .client = proxyOptions(uri) });
    defer pool.deinit();
    var reader = std.Io.Reader.fixed("do-not-send");
    var response = try pool.requestUriWithDeadline("http://origin.invalid:8080/reject", .{
        .method = "POST",
        .headers = &.{.{ .name = "Expect", .value = "100-continue" }},
        .body_source = .{ .reader = .{ .reader = &reader, .length = 11 } },
    }, deadline(io));
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 417), response.status());
    try std.testing.expectEqualStrings("rejected", response.body());
    try std.testing.expectEqualStrings("do-not-send", reader.buffered());
    try std.testing.expectEqual(@as(usize, 0), pool.idleCount());
    var later = try pool.requestUriWithDeadline("http://origin.invalid:8080/later", .{}, deadline(io));
    defer later.deinit();
    try std.testing.expectEqualStrings("replacement", later.body());
    try serving.await(io);
}

test "unified HTTP forward proxy early final keeps the Reader untouched and retires the connection" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    try exerciseEarlyFinal(threaded.io());
}

test "unified HTTP forward proxy early final preserves ownership with zio" {
    var backend = try runtime.Backend.init(allocator);
    defer backend.deinit();
    try exerciseEarlyFinal(backend.io());
}
