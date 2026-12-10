//! RFC 9298 CONNECT-UDP policy denial and connection reuse.
//!
//! The proxy denies one target with a non-2xx response and accepts a second
//! target on the same HTTP/3 connection. The blocking client helper reports
//! `error.InvalidStatus` for the denied association and leaves the connection
//! usable for the next request.

const std = @import("std");
const netz = @import("netz");

const settings = netz.http3.Settings{
    .enable_connect_protocol = true,
    .h3_datagram = true,
};
const limits: netz.http3.runtime.Limits = .{ .quic = .{
    .max_datagram_size = 4096,
    .max_frames_per_datagram = 8,
} };

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const server_cid = [_]u8{ 0x11, 0x12, 0x13, 0x14 };
    var server = try netz.http3.runtime.HandshakeServer.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        limits,
        .{
            .handshake = .{
                .local_connection_id = &server_cid,
                .random = [_]u8{0x15} ** 32,
                .x25519_secret_key = [_]u8{0x16} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .local_settings = settings,
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer server.deinit();
    std.debug.print(
        "CONNECT-UDP policy server listening on https://127.0.0.1:{d}\n",
        .{server.address().ip4.port},
    );

    const ServerTask = struct {
        server: *netz.http3.runtime.HandshakeServer,
        allocator: std.mem.Allocator,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var session = try self.server.accept();
            defer session.deinit();
            try session.ensureSettingsSent();

            var handled: usize = 0;
            while (handled < 2) {
                var event = try session.receiveRequestEventWithTimeout(
                    .fromSeconds(5),
                );
                defer event.deinit(self.allocator);
                const message = switch (event) {
                    .message => |message| message,
                    // The denied request is cancelled by the client after it
                    // reads the non-2xx response; ignore that reset.
                    .reset => continue,
                };
                const head = switch (message.value) {
                    .head => |head| head,
                    else => return error.UnexpectedEvent,
                };

                var host_storage: [128]u8 = undefined;
                const target = try netz.http3.connect_udp.parseDefaultPath(
                    head.request.path,
                    &host_storage,
                );
                if (std.mem.eql(u8, target.host, "denied.example")) {
                    try session.sendResponse(message.stream_id, .{
                        .status = 403,
                    });
                    std.debug.print(
                        "server denied target {s}:{d}\n",
                        .{ target.host, target.port },
                    );
                    handled += 1;
                    continue;
                }

                _ = try session.acceptConnectUdp(
                    message.stream_id,
                    head.request,
                    &host_storage,
                );
                var udp = try session.connectUdpSession(message.stream_id);
                defer udp.deinit();
                var storage: [64]u8 = undefined;
                const incoming = try udp.receiveIntoWithTimeout(
                    &storage,
                    .fromSeconds(5),
                );
                try udp.sendWithTimeout(incoming.payload, .fromSeconds(5));
                std.debug.print(
                    "server accepted target {s}:{d} and echoed {d} bytes\n",
                    .{
                        target.host,
                        target.port,
                        incoming.payload.len,
                    },
                );
                handled += 1;
            }
        }
    };
    var server_state = ServerTask{
        .server = &server,
        .allocator = allocator,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{ 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28 };
    const client_cid = [_]u8{ 0x29, 0x2a, 0x2b, 0x2c };
    var client = try netz.http3.runtime.HandshakeClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        limits,
        .{
            .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .random = [_]u8{0x2d} ** 32,
                .x25519_secret_key = [_]u8{0x2e} ** 32,
                .max_crypto_buffer = 64 * 1024,
            },
            .session = .{
                .local_settings = settings,
                .max_stream_buffer = 64 * 1024,
                .max_stream_frame_data = 512,
            },
        },
    );
    defer client.deinit();

    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{
        .raw = .fromSeconds(5),
        .clock = .awake,
    });
    try client.ensureSettingsSentOnce();
    _ = try client.receivePeerSettingsWithDeadline(deadline);

    var path_storage: [160]u8 = undefined;
    const denied = client.openConnectUdpWithTimeout(
        .{ .host = "denied.example", .port = 53 },
        "localhost",
        &path_storage,
        .fromSeconds(5),
    );
    if (denied) |session| {
        var value = session;
        value.deinit();
        return error.UnexpectedAccept;
    } else |err| switch (err) {
        error.InvalidStatus => {},
        else => return err,
    }
    std.debug.print("client observed the policy denial (InvalidStatus)\n", .{});

    var udp = try client.openConnectUdpWithTimeout(
        .{ .host = "allowed.example", .port = 53 },
        "localhost",
        &path_storage,
        .fromSeconds(5),
    );
    defer udp.deinit();
    try udp.sendWithDeadline("allowed payload", deadline);
    var incoming = try udp.receiveWithDeadline(deadline);
    defer incoming.deinit(allocator);
    if (!std.mem.eql(u8, incoming.payload, "allowed payload")) {
        return error.EchoMismatch;
    }
    try client.sendRequestBody(udp.stream_id, &.{}, true);
    try client.closeConnectDatagramAssociation(udp.stream_id);

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "CONNECT-UDP policy ok: denied then echoed \"{s}\"\n",
        .{incoming.payload},
    );
}
