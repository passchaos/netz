//! WebTransport over HTTP/2 (draft-15 capsules) duplex CLOSE metadata.
//!
//! Two CONNECT Sessions share one TLS/h2 connection. In `/client-closes` the
//! client closes with code 7 and a reason; the server reads that metadata and
//! FINs its own send direction, so the client observes a FIN-derived close
//! with code 0 and an empty reason. In `/server-closes` the server closes with
//! code 9; the client reads that metadata and the server observes the
//! FIN-derived close. Both terminal Sessions reject a later local close with
//! `error.SessionClosed`.

const std = @import("std");
const netz = @import("netz");

fn nextEvent(
    session: *netz.webtransport.h2.runtime.Session,
) !netz.webtransport.h2.state.Event {
    while (true) {
        const event = try session.receiveWithTimeout(.fromSeconds(5));
        if (event != .progress) return event;
    }
}

fn expectClose(
    event: netz.webtransport.h2.state.Event,
    code: u32,
    reason: []const u8,
) !void {
    if (event != .closed) return error.UnexpectedEvent;
    if (event.closed.code != code or
        !std.mem.eql(u8, event.closed.reason, reason))
    {
        return error.UnexpectedClose;
    }
}

fn expectSessionClosed(
    session: *netz.webtransport.h2.runtime.Session,
) !void {
    session.closeWithTimeout(0, "late", .fromSeconds(5)) catch |err| switch (err) {
        error.SessionClosed => return,
        else => return err,
    };
    return error.ExpectedSessionClosed;
}

pub fn main() !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();

    const key = try netz.tls.testing.serverKeyPair();
    const public_key = key.public_key.toUncompressedSec1();
    var certificate: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate,
        netz.tls.testing.certificate_base64,
    );
    const credit: netz.http2.WebTransportSettings = .{
        .enabled = true,
        .max_data = 8192,
        .max_stream_data_uni = 2048,
        .max_stream_data_bidi_local = 2048,
        .max_stream_data_bidi_remote = 2048,
        .max_streams_uni = 8,
        .max_streams_bidi = 8,
    };

    var server = try netz.http2.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .identity = .{
                .certificate_chain = &.{&certificate},
                .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key } },
            },
            .protocol_policy = .tls13_only,
            .limits = .{
                .enable_connect_protocol = true,
                .webtransport = credit,
            },
        },
    );
    defer server.deinit();

    const ServerTask = struct {
        server: *netz.http2.runtime.TlsServer,
        err: ?anyerror = null,

        fn accept(
            owner: *netz.http2.runtime.TlsServer,
            connection: *netz.http2.runtime.Connection,
            path: []const u8,
        ) !netz.webtransport.h2.runtime.Session {
            var pending = try netz.webtransport.h2.runtime
                .readDuplexRequestWithTimeout(connection, .fromSeconds(5));
            defer pending.deinit();
            if (!std.mem.eql(u8, pending.request.path, path)) {
                return error.UnexpectedPath;
            }
            return netz.webtransport.h2.runtime.acceptDuplexWithTimeout(
                owner.allocator,
                connection,
                &pending,
                .{},
                .fromSeconds(5),
            );
        }

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var connection = try self.server.acceptWithTimeout(
                .fromSeconds(5),
            );
            defer connection.close();
            var client_closes = try accept(
                self.server,
                &connection,
                "/client-closes",
            );
            defer client_closes.deinit();
            var server_closes = try accept(
                self.server,
                &connection,
                "/server-closes",
            );
            defer server_closes.deinit();

            try expectClose(
                try client_closes.receiveWithTimeout(.fromSeconds(5)),
                7,
                "client done",
            );
            try expectSessionClosed(&client_closes);

            try server_closes.closeWithTimeout(
                9,
                "server done",
                .fromSeconds(5),
            );
            try expectClose(
                try server_closes.receiveWithTimeout(.fromSeconds(5)),
                0,
                "",
            );
        }
    };

    var task = ServerTask{ .server = &server };
    var server_task = io.async(ServerTask.run, .{&task});
    defer server_task.cancel(io);

    var connection = try netz.http2.runtime.Client.connectTlsAddressWithTimeout(
        allocator,
        io,
        server.address(),
        "localhost",
        "localhost",
        .{ .enable_connect_protocol = true, .webtransport = credit },
        .{
            .server_verifier = .{
                .pinned_ecdsa_p256_public_key = public_key,
            },
            .protocol_policy = .tls13_only,
        },
        .fromSeconds(5),
    );
    defer connection.close();

    var client_closes = try netz.webtransport.h2.runtime
        .connectDuplexWithTimeout(
        allocator,
        &connection,
        .{ .path = "/client-closes", .authority = "localhost" },
        .fromSeconds(5),
    );
    defer client_closes.deinit();
    var server_closes = try netz.webtransport.h2.runtime
        .connectDuplexWithTimeout(
        allocator,
        &connection,
        .{ .path = "/server-closes", .authority = "localhost" },
        .fromSeconds(5),
    );
    defer server_closes.deinit();

    try client_closes.closeWithTimeout(7, "client done", .fromSeconds(5));
    try expectClose(try nextEvent(&client_closes), 0, "");

    try expectClose(try nextEvent(&server_closes), 9, "server done");
    try expectSessionClosed(&server_closes);

    std.debug.print(
        "WebTransport H2 duplex close: client 7 \"client done\", server 9 \"server done\"\n",
        .{},
    );

    server_task.await(io);
    if (task.err) |err| return err;
}
