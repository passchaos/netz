//! WebSocket over HTTP/3: close while draining an in-flight frame.
//!
//! The server sends one final application frame before it processes the
//! client's Close. `closeWithTimeout`/`closeWithDeadline` surface that frame
//! as `.application` instead of discarding it, and re-entering the handshake
//! (without resending Close) then yields `.closed` with the peer's close.
//! HTTP/3 services the Close reply automatically, so the reply echoes the
//! received code and reason; this is the drain-then-close contract used by
//! RFC 9220 sessions.

const std = @import("std");
const netz = @import("netz");

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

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

    const server_cid = [_]u8{ 0x61, 0x62, 0x63, 0x64 };
    var server = try netz.websocket.runtime.H3Server.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
            .random = [_]u8{0x65} ** 32,
            .x25519_secret_key = [_]u8{0x66} ** 32,
            .max_crypto_buffer = 64 * 1024,
        } },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.websocket.runtime.H3Server,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.acceptWithTimeout(
                .{},
                .fromSeconds(5),
            );
            defer connection.close();
            defer closeIgnoringEvents(&connection, self.allocator);

            var message = try connection.receiveMessageWithTimeout(
                .fromSeconds(5),
            );
            defer message.deinit(self.allocator);
            if (!std.mem.eql(u8, message.payload, "last")) {
                return error.UnexpectedMessage;
            }

            // Send one more application frame before processing the Close.
            // The client surfaces it while draining its close handshake.
            try connection.sendText("late");

            var frame = try connection.receiveFrameWithTimeout(
                .fromSeconds(5),
            );
            defer frame.deinit(self.allocator);
            if (frame.header.opcode != .close) return error.InvalidFrame;
            if (!connection.closeReceived()) return error.MissingCloseReceived;
            const parsed = (try netz.websocket.parseClosePayload(
                frame.payload,
            )) orelse return error.MissingClosePayload;
            if (parsed.code != .normal_closure or
                !std.mem.eql(u8, parsed.reason, "client done"))
            {
                return error.UnexpectedClose;
            }
            // HTTP/3 already answered the Close while receiving the frame.
            if (!connection.closeSent()) return error.MissingCloseSent;
        }
    };
    var task = ServerTask{ .server = &server, .allocator = allocator };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
    const client_cid = [_]u8{ 0x79, 0x7a, 0x7b, 0x7c };
    var connection = try netz.websocket.runtime.H3Client.connect(
        allocator,
        io,
        .{ .ip4 = .unspecified(0) },
        server.address(),
        .{ .quic = .{
            .max_datagram_size = 4096,
            .max_frames_per_datagram = 16,
        } },
        .{ .handshake = .{
            .original_destination_connection_id = &original_dcid,
            .local_connection_id = &client_cid,
            .server_name = "localhost",
            .server_auth = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .random = [_]u8{0x7d} ** 32,
            .x25519_secret_key = [_]u8{0x7e} ** 32,
            .max_crypto_buffer = 64 * 1024,
        } },
        .{ .authority = "localhost", .path = "/close" },
    );
    defer connection.close();
    defer closeIgnoringEvents(&connection, allocator);

    try connection.sendText("last");
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{
        .raw = .fromSeconds(5),
        .clock = .awake,
    });
    const close_frame = netz.websocket.CloseFrame{
        .code = .normal_closure,
        .reason = "client done",
    };

    var saw_application = false;
    while (true) {
        var event = try connection.closeWithDeadline(close_frame, deadline);
        switch (event) {
            .application => |frame| {
                if (!std.mem.eql(u8, frame.payload, "late")) {
                    event.deinit(allocator);
                    return error.UnexpectedMessage;
                }
                saw_application = true;
                event.deinit(allocator);
            },
            .closed => |maybe_close| {
                defer event.deinit(allocator);
                const closed = maybe_close orelse
                    return error.MissingClosePayload;
                if (closed.code != .normal_closure or
                    !std.mem.eql(u8, closed.reason, "client done"))
                {
                    return error.UnexpectedClose;
                }
                if (!connection.closeSent() or
                    !connection.closeReceived())
                {
                    return error.MissingCloseState;
                }
                break;
            },
        }
    }
    if (!saw_application) return error.MissingApplicationFrame;

    server_task.await(io);
    if (task.err) |err| return err;
    std.debug.print(
        "WebSocket H3 close ok: drained \"late\", echoed reason=\"{s}\"\n",
        .{"client done"},
    );
}

fn closeIgnoringEvents(connection: anytype, allocator: std.mem.Allocator) void {
    var event = connection.closeWithTimeout(null, .fromSeconds(1)) catch return;
    event.deinit(allocator);
}
