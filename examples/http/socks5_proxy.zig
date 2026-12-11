//! HTTP through a SOCKS5 proxy with remote DNS.
//!
//! `netz.http.Client` is configured with `.socks5_proxy`. The client connects
//! to the proxy, negotiates the no-auth method, and sends the origin host name
//! inside the SOCKS5 CONNECT request instead of resolving it locally, so the
//! proxy owns target resolution.
//!
//! This example's proxy terminates the handshake and hands the tunnel stream
//! to the in-process HTTP origin, which keeps the recipe local and
//! thread-free. A production proxy resolves the requested authority and relays
//! bytes; `netz.proxy.socks.server.processConnection` is that state machine.

const std = @import("std");
const netz = @import("netz");

const body = "netz reached the origin through a SOCKS5 tunnel.";

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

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
    std.debug.print(
        "HTTP origin listening on http://127.0.0.1:{d}\n",
        .{origin.address().ip4.port},
    );

    var proxy = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(
        io,
        .{ .reuse_address = true },
    );
    defer proxy.deinit(io);
    const proxy_port = proxy.socket.address.getPort();
    std.debug.print("SOCKS5 proxy listening on 127.0.0.1:{d}\n", .{proxy_port});

    const ProxyTask = struct {
        io: std.Io,
        listener: *std.Io.net.Server,
        origin: *netz.http1.runtime.Server,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            const stream = try self.listener.accept(self.io);
            var stream_owned = true;
            defer if (stream_owned) stream.close(self.io);

            var read_buffer: [512]u8 = undefined;
            var write_buffer: [512]u8 = undefined;
            var reader = stream.reader(self.io, &read_buffer);
            var writer = stream.writer(self.io, &write_buffer);

            // Greeting: require the no-auth method.
            var greeting: [2]u8 = undefined;
            try reader.interface.readSliceAll(&greeting);
            if (greeting[0] != 5) return error.UnsupportedVersion;
            var methods: [255]u8 = undefined;
            try reader.interface.readSliceAll(methods[0..greeting[1]]);
            if (std.mem.indexOfScalar(u8, methods[0..greeting[1]], 0) == null) {
                try writer.interface.writeAll(&.{ 5, 0xff });
                try writer.interface.flush();
                return error.NoAcceptableMethod;
            }
            try writer.interface.writeAll(&.{ 5, 0 });
            try writer.interface.flush();

            // CONNECT: parse the ATYP-prefixed target without resolving it.
            var head: [4]u8 = undefined;
            try reader.interface.readSliceAll(&head);
            if (head[0] != 5 or head[1] != 1 or head[2] != 0) {
                return error.MalformedRequest;
            }
            var target_storage: [255]u8 = undefined;
            var target_text: [64]u8 = undefined;
            var port_bytes: [2]u8 = undefined;
            const target: []const u8 = switch (head[3]) {
                0x01 => blk: {
                    try reader.interface.readSliceAll(target_storage[0..4]);
                    try reader.interface.readSliceAll(&port_bytes);
                    break :blk try std.fmt.bufPrint(
                        &target_text,
                        "{d}.{d}.{d}.{d}",
                        .{
                            target_storage[0],
                            target_storage[1],
                            target_storage[2],
                            target_storage[3],
                        },
                    );
                },
                0x03 => blk: {
                    var length: [1]u8 = undefined;
                    try reader.interface.readSliceAll(&length);
                    if (length[0] == 0) return error.MalformedRequest;
                    try reader.interface.readSliceAll(
                        target_storage[0..length[0]],
                    );
                    try reader.interface.readSliceAll(&port_bytes);
                    break :blk target_storage[0..length[0]];
                },
                else => return error.UnsupportedAddressType,
            };
            std.debug.print(
                "proxy received SOCKS5 CONNECT target={s}:{d}\n",
                .{ target, std.mem.readInt(u16, &port_bytes, .big) },
            );
            try writer.interface.writeAll(
                &.{ 5, 0, 0, 1, 127, 0, 0, 1, 0, 0 },
            );
            try writer.interface.flush();

            // The tunnel is open. The client waits for this reply before
            // sending the HTTP request, so no request bytes are buffered in
            // the handshake reader and the origin can adopt the stream.
            var connection = try self.origin.acceptStream(stream);
            stream_owned = false;
            defer connection.close();
            var request = try connection.readRequest(.{});
            defer request.deinit(self.allocator);
            try connection.writeResponse(.{
                .body = body,
                .request_method = request.request.method,
            });
        }
    };
    var proxy_state = ProxyTask{
        .io = io,
        .listener = &proxy,
        .origin = &origin,
        .allocator = allocator,
    };
    var proxy_task = io.async(ProxyTask.run, .{&proxy_state});
    defer proxy_task.cancel(io);

    // The URI names the origin but the client never resolves it: the SOCKS5
    // CONNECT carries "localhost" and the proxy decides how to reach it.
    const uri = try std.fmt.allocPrint(
        allocator,
        "http://localhost:{d}/through",
        .{origin.address().ip4.port},
    );
    defer allocator.free(uri);
    {
        var client = try netz.http.Client.init(allocator, io, .{
            .socks5_proxy = .{ .host = "127.0.0.1", .port = proxy_port },
        });
        defer client.deinit();
        var response = try client.requestUriWithTimeout(
            uri,
            .{},
            .fromSeconds(10),
        );
        defer response.deinit();
        if (!std.mem.eql(u8, response.body(), body)) {
            return error.UnexpectedBody;
        }
        std.debug.print("client received: {s}\n", .{response.body()});
    }

    proxy_task.await(io);
    if (proxy_state.err) |err| return err;
    std.debug.print(
        "HTTP SOCKS5 ok: greeting, remote-DNS CONNECT, body=\"{s}\"\n",
        .{body},
    );
}
