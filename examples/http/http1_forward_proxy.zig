//! Absolute-form HTTP/1.1 forward proxy.
//!
//! The downstream client connects to the proxy and sends
//! `GET http://origin/forward HTTP/1.1` plus proxy-only credentials. The proxy
//! validates the absolute-form target, forwards the request to a local origin
//! over a fresh connection and relays the response. The second exchange uses
//! the streaming `startForwardProxyUri` form with a POST body.

const std = @import("std");
const netz = @import("netz");

fn hasHeader(headers: []const netz.http1.Header, name: []const u8) bool {
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, name)) return true;
    }
    return false;
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var origin = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer origin.deinit();

    const OriginTask = struct {
        server: *netz.http1.runtime.Server,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared.server) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(server_ptr: *netz.http1.runtime.Server) !void {
            for (0..2) |_| {
                var connection = try server_ptr.accept();
                defer connection.close();
                var request = try connection.readRequest(.{});
                defer request.deinit(server_ptr.allocator);
                const body = try std.fmt.allocPrint(
                    server_ptr.allocator,
                    "from origin: {s}",
                    .{request.request.body},
                );
                defer server_ptr.allocator.free(body);
                try connection.writeResponse(.{
                    .status = 200,
                    .body = body,
                    .request_method = request.request.method,
                });
            }
        }
    };

    var origin_task_state = OriginTask{ .server = &origin };
    var origin_task = io.async(OriginTask.run, .{&origin_task_state});
    defer origin_task.cancel(io);

    var proxy = try netz.http1.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer proxy.deinit();

    const ProxyTask = struct {
        server: *netz.http1.runtime.Server,
        origin_address: std.Io.net.IpAddress,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            for (0..2) |_| {
                var downstream = try shared.server.accept();
                defer downstream.close();
                var request = try downstream.readRequest(.{});
                defer request.deinit(shared.server.allocator);
                if (!std.mem.startsWith(
                    u8,
                    request.request.target,
                    "http://",
                )) {
                    return error.NotAbsoluteForm;
                }
                if (!hasHeader(
                    request.request.headers,
                    "proxy-authorization",
                )) {
                    return error.MissingProxyCredentials;
                }

                var upstream = try netz.http1.runtime.Client.connect(
                    shared.server.allocator,
                    shared.server.io,
                    shared.origin_address,
                    .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
                );
                defer upstream.close();
                var origin_response = try upstream.request(.{
                    .method = request.request.method,
                    .target = "/forward",
                    .host = "origin.local",
                    .body = request.request.body,
                });
                defer origin_response.deinit(shared.server.allocator);

                try downstream.writeResponse(.{
                    .status = origin_response.response.status,
                    .body = origin_response.response.body,
                    .request_method = request.request.method,
                });
            }
        }
    };

    var proxy_task_state = ProxyTask{
        .server = &proxy,
        .origin_address = origin.address(),
    };
    var proxy_task = io.async(ProxyTask.run, .{&proxy_task_state});
    defer proxy_task.cancel(io);

    const uri = try std.fmt.allocPrint(
        allocator,
        "http://127.0.0.1:{d}/forward",
        .{origin.address().ip4.port},
    );
    defer allocator.free(uri);
    const proxy_options: netz.http1.runtime.ProxyOptions = .{
        .headers = &.{.{
            .name = "proxy-authorization",
            .value = "Basic dGVzdA==",
        }},
    };

    var buffered_client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        proxy.address(),
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer buffered_client.close();
    var buffered_response = try buffered_client.requestForwardProxyUriWithTimeout(
        uri,
        .{
            .method = .GET,
            .headers = &.{.{ .name = "x-origin-test", .value = "1" }},
        },
        proxy_options,
        .fromSeconds(5),
    );
    defer buffered_response.deinit(allocator);
    if (!std.mem.eql(u8, buffered_response.response.body, "from origin: ")) {
        return error.UnexpectedBody;
    }

    var streaming_client = try netz.http1.runtime.Client.connect(
        allocator,
        io,
        proxy.address(),
        .{ .max_head_bytes = 4096, .max_body_bytes = 4096 },
    );
    defer streaming_client.close();
    var writer = try streaming_client.startForwardProxyUri(
        uri,
        .{ .method = .POST, .body_length = "body".len },
        proxy_options,
    );
    defer writer.deinit();
    try writer.write("body");
    try writer.finish();
    var streaming_response = try writer.readResponse();
    defer streaming_response.deinit(allocator);
    if (!std.mem.eql(u8, streaming_response.response.body, "from origin: body")) {
        return error.UnexpectedBody;
    }

    proxy_task.await(io);
    if (proxy_task_state.err) |err| return err;
    origin_task.await(io);
    if (origin_task_state.err) |err| return err;
    std.debug.print(
        "HTTP/1 forward proxy ok: buffered GET and streaming POST relayed\n",
        .{},
    );
}
