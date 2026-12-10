//! RFC 7692 permessage-deflate over RFC 8441 WebSocket-on-HTTP/2.
//!
//! Both peers enable compression on the Extended CONNECT handshake and verify
//! the negotiated extension before exchanging a compressible text message.

const std = @import("std");
const netz = @import("netz");

const payload = "compressible websocket payload " ** 32;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.http2.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .enable_connect_protocol = true,
            .max_body_bytes = 4096,
        },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.http2.runtime.Server,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var parent = try self.server.accept();
            defer parent.close();
            var connection = try netz.websocket.runtime.H2Server.accept(
                self.server.allocator,
                &parent,
                .{
                    .protocols = &.{"echo.v1"},
                    .enable_permessage_deflate = true,
                    .client_max_window_bits = 15,
                    .server_max_window_bits = 15,
                    .compression_threshold = 0,
                },
            );
            defer connection.close();
            if (!connection.compressionNegotiated()) {
                return error.MissingCompression;
            }
            var message = try connection.receiveMessage();
            defer message.deinit(self.server.allocator);
            if (!std.mem.eql(u8, message.payload, payload)) {
                return error.UnexpectedMessage;
            }
            try connection.sendText(message.payload);
        }
    };

    var task = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var parent = try netz.http2.runtime.Client.connect(
        allocator,
        io,
        server.address(),
        .{
            .enable_connect_protocol = true,
            .max_body_bytes = 4096,
        },
    );
    defer parent.close();
    var connection = try netz.websocket.runtime.H2Client.open(
        allocator,
        &parent,
        .{
            .authority = "localhost",
            .path = "/compressed",
            .protocols = &.{"echo.v1"},
            .enable_permessage_deflate = true,
            .client_max_window_bits = 15,
            .server_max_window_bits = 15,
            .compression_threshold = 0,
        },
    );
    defer connection.close();
    if (!connection.compressionNegotiated()) {
        return error.MissingCompression;
    }

    try connection.sendText(payload);
    var reply = try connection.receiveMessage();
    defer reply.deinit(allocator);
    if (!std.mem.eql(u8, reply.payload, payload)) {
        return error.UnexpectedMessage;
    }

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket H2 permessage-deflate ok: message={d} bytes negotiated\n",
        .{payload.len},
    );
}
