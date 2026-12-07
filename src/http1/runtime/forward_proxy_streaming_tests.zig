const std = @import("std");
const runtime = @import("../runtime.zig");
const allocator = std.testing.allocator;

fn deadline(io: std.Io) std.Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
}

test "HTTP1 forward proxy streaming preflight preserves the connection and owns trailer names" {
    var threaded = std.Io.Threaded.init(allocator, .{ .async_limit = .unlimited });
    defer threaded.deinit();
    const io = threaded.io();
    var proxy = try runtime.Server.listen(allocator, io, .{ .ip4 = .loopback(0) }, .{});
    defer proxy.deinit();
    const Worker = struct {
        fn run(server: *runtime.Server) !void {
            var connection = try server.acceptWithDeadline(deadline(server.io));
            defer connection.close();
            for (0..2) |index| {
                var request = try connection.readRequestWithDeadline(.{}, deadline(server.io));
                defer request.deinit(allocator);
                try std.testing.expectEqualStrings("http://origin.invalid:8080/native", request.request.target);
                try std.testing.expectEqualStrings("origin.invalid:8080", request.request.header("host").?);
                try std.testing.expectEqualStrings("Basic proxy-token", request.request.header("proxy-authorization").?);
                try std.testing.expectEqualStrings(if (index == 0) "native-body" else "", request.request.body);
                if (index == 0) {
                    try std.testing.expect(std.ascii.eqlIgnoreCase("x-upload", request.request.trailers[0].name));
                    try std.testing.expectEqualStrings("done", request.request.trailers[0].value);
                }
                try connection.writeResponseWithDeadline(.{ .body = "accepted" }, deadline(server.io));
            }
        }
    };
    var serving = try io.concurrent(Worker.run, .{&proxy});
    defer _ = serving.cancel(io) catch {};
    var client = try runtime.Client.connect(allocator, io, proxy.address(), .{});
    defer client.close();
    const uri = "http://origin.invalid:8080/native#off-wire";
    const proxy_options: runtime.ProxyOptions = .{
        .headers = &.{.{ .name = "Proxy-Authorization", .value = "Basic proxy-token" }},
    };
    try std.testing.expectError(error.UnsupportedScheme, client.startForwardProxyUri("https://origin.invalid/", .{}, proxy_options));
    try std.testing.expectError(error.InvalidUri, client.startForwardProxyUri("http://user@origin.invalid/", .{}, proxy_options));
    try std.testing.expectError(error.Timeout, client.startForwardProxyUriWithTimeout(uri, .{}, proxy_options, .zero));
    try std.testing.expectError(error.Timeout, client.startForwardProxyUriWithDeadline(uri, .{}, proxy_options, .fromNow(io, .{ .clock = .awake, .raw = .fromNanoseconds(-1) })));
    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    client.allocator = failing.allocator();
    const rejected = client.startForwardProxyUri(uri, .{}, proxy_options);
    client.allocator = allocator;
    try std.testing.expectError(error.OutOfMemory, rejected);

    var trailer_name = "x-upload".*;
    var writer = try client.startForwardProxyUriWithDeadline(uri, .{
        .body_length = null,
        .trailer_names = &.{&trailer_name},
        .header_name_casing = .title_case,
    }, proxy_options, deadline(io));
    defer writer.deinit();
    @memset(&trailer_name, 'z');
    try writer.writeWithTimeout("native-body", .fromSeconds(5));
    try writer.finishTrailersWithDeadline(&.{.{ .name = "x-upload", .value = "done" }}, deadline(io));
    var response = try writer.readResponseWithDeadline(deadline(io));
    defer response.deinit(allocator);
    try std.testing.expectEqualStrings("accepted", response.response.body);
    var later = try client.startForwardProxyUriWithTimeout(uri, .{ .method = .GET, .body_length = 0 }, proxy_options, .fromSeconds(5));
    defer later.deinit();
    try later.finishWithTimeout(.fromSeconds(5));
    var reused = try later.readResponseWithTimeout(.fromSeconds(5));
    defer reused.deinit(allocator);
    try std.testing.expectEqualStrings("accepted", reused.response.body);
    try serving.await(io);
}
