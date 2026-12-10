//! RFC 7692 permessage-deflate negotiation over a cleartext WebSocket.
//!
//! The client offers bounded compression windows; the server verifies the
//! negotiated extension before writing 101, then both sides exchange a highly
//! compressible text message through the negotiated contexts.

const std = @import("std");
const netz = @import("netz");

const payload = "compressible websocket payload " ** 32;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    var server = try netz.websocket.runtime.Server.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .max_head_bytes = 4096,
            .max_frame_bytes = 64 * 1024,
            .max_message_bytes = 64 * 1024,
        },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.websocket.runtime.Server,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var pending = try self.server.receiveUpgradeRequest(.{
                .enable_permessage_deflate = true,
                .client_max_window_bits = 15,
                .server_max_window_bits = 15,
                .compression_threshold = 0,
            });
            var pending_owned = true;
            defer if (pending_owned) pending.deinit();
            // `accept` consumes the pending value, so copy the negotiation
            // result first; the struct owns no memory.
            const negotiated = pending.negotiated_extension;
            if (!negotiated.permessage_deflate) {
                return error.MissingCompression;
            }
            var connection = try pending.accept();
            pending_owned = false;
            defer connection.close();

            var message = try connection.receiveMessage();
            defer message.deinit(self.server.http.allocator);
            if (!std.mem.eql(u8, message.payload, payload)) {
                return error.UnexpectedMessage;
            }
            // The server outbound threshold is zero, so this echo exercises
            // the negotiated server compressor as well.
            try connection.sendText(message.payload);

            var close = try connection.receiveFrame();
            defer close.deinit(self.server.http.allocator);
            if (close.header.opcode != .close) return error.InvalidFrame;
            std.debug.print(
                "server negotiated permessage-deflate windows " ++
                    "client={?d} server={?d}\n",
                .{
                    negotiated.client_max_window_bits,
                    negotiated.server_max_window_bits,
                },
            );
        }
    };

    var task = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    const uri = try std.fmt.allocPrint(
        allocator,
        "ws://127.0.0.1:{d}/compressed",
        .{server.address().ip4.port},
    );
    defer allocator.free(uri);

    var client = try netz.websocket.runtime.Client.connectUri(
        allocator,
        io,
        uri,
        .{
            .enable_permessage_deflate = true,
            .client_max_window_bits = 15,
            .server_max_window_bits = 15,
            .compression_threshold = 0,
        },
    );
    defer client.close();

    try client.sendText(payload);
    var response = try client.receiveMessage();
    defer response.deinit(allocator);
    if (!std.mem.eql(u8, response.payload, payload)) {
        return error.UnexpectedMessage;
    }
    try client.sendClose(.normal_closure, "bye");

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket permessage-deflate ok: message={d} bytes round-tripped\n",
        .{payload.len},
    );
}
