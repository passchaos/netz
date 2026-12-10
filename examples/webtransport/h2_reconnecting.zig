//! WebTransport over HTTP/2 with automatic transport reconnection.
//!
//! The server accepts two TLS/h2 generations. It exchanges one DATAGRAM and
//! drops the first transport; the reconnecting client observes the terminal
//! event, retires the old handle, and a later `connect` lands on a new
//! connection generation. Existing handles never move across generations:
//! after the drop, the old handle reports `error.StaleConnection`.

const std = @import("std");
const netz = @import("netz");

const credit: netz.http2.WebTransportSettings = .{
    .enabled = true,
    .max_data = 8192,
    .max_stream_data_uni = 2048,
    .max_stream_data_bidi_local = 2048,
    .max_stream_data_bidi_remote = 2048,
    .max_streams_uni = 8,
    .max_streams_bidi = 8,
};

const connect_options: netz.webtransport.h2.runtime.ClientOptions = .{
    .path = "/echo",
    .authority = "localhost",
    .protocols = .{ .values = &.{"echo"}, .required = true },
};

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
    const identity: @FieldType(
        netz.http2.runtime.TlsListenOptions,
        "identity",
    ) = .{
        .certificate_chain = &.{&certificate},
        .signer = .{ .ecdsa_p256_sha256 = .{ .key_pair = key } },
    };

    var listener = try netz.http2.runtime.TlsServer.listen(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .identity = identity,
            .protocol_policy = .tls13_only,
            .limits = .{
                .enable_connect_protocol = true,
                .webtransport = credit,
            },
        },
    );
    defer listener.deinit();
    std.debug.print(
        "WebTransport H2 reconnect server listening on https://127.0.0.1:{d}\n",
        .{listener.address().ip4.port},
    );

    const ServerTask = struct {
        allocator: std.mem.Allocator,
        listener: *netz.http2.runtime.TlsServer,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            try self.serveGeneration("one", "ack-one", "ready-one");
            std.debug.print(
                "server dropped generation one; waiting for a reconnect\n",
                .{},
            );
            try self.serveGeneration("two", "ack-two", "ready-two");
            std.debug.print("server served two generations\n", .{});
        }

        fn serveGeneration(
            self: *@This(),
            expected: []const u8,
            ack: []const u8,
            ready: []const u8,
        ) !void {
            var endpoint = try netz.webtransport.h2.EndpointServer
                .acceptTlsConnectionWithTimeout(
                self.allocator,
                self.listener,
                .{ .max_sessions = 1 },
                .fromSeconds(5),
            );
            defer endpoint.deinit();

            var pending = try endpoint.receiveRequestWithTimeout(
                .fromSeconds(5),
            );
            var pending_owned = true;
            defer if (pending_owned) pending.deinit();
            var accepted = try pending.acceptWithTimeout(.{
                .protocols = .{ .values = &.{"echo"}, .required = true },
            }, .fromSeconds(5));
            pending_owned = false;
            defer accepted.deinit();
            const handle = accepted.handle;

            try expectDatagram(&endpoint, handle, expected);
            try endpoint.sendDatagramWithTimeout(
                handle,
                ack,
                .fromSeconds(5),
            );
            // The client acknowledges the ack before this generation is
            // dropped, so the reply is never lost in the transport teardown.
            try expectDatagram(&endpoint, handle, ready);
        }
    };
    var server_state = ServerTask{
        .allocator = allocator,
        .listener = &listener,
    };
    var server_task = io.async(ServerTask.run, .{&server_state});
    defer server_task.cancel(io);

    var client = try netz.webtransport.h2.ReconnectingEndpointClient.init(
        allocator,
        io,
        .{ .tls_address = .{
            .address = listener.address(),
            .tls_host = "localhost",
            .authority = "localhost",
            .limits = .{
                .enable_connect_protocol = true,
                .webtransport = credit,
            },
            .tls = .{
                .server_verifier = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .protocol_policy = .tls13_only,
            },
        } },
        .{
            .endpoint = .{ .max_sessions = 2 },
            .backoff = .{
                .initial = .fromMilliseconds(1),
                .maximum = .fromMilliseconds(1),
                .multiplier = 1,
                .jitter = 0,
                .min_connect_timeout = .fromSeconds(5),
            },
        },
    );
    defer client.deinit();

    const first = try client.connectWithTimeout(connect_options, .fromSeconds(5));
    std.debug.print(
        "client generation {d} session {d}\n",
        .{ first.connection_generation, first.session.index },
    );
    try client.sendDatagramWithTimeout(first, "one", .fromSeconds(5));
    try expectClientDatagram(&client, first, "ack-one");
    try client.sendDatagramWithTimeout(first, "ready-one", .fromSeconds(5));

    // Wait for the server to drop the transport. A graceful close surfaces as
    // a `.closed` event; an abortive drop surfaces as a terminal error.
    while (true) {
        var event = client.receiveWithTimeout(first, .fromSeconds(5)) catch |err|
            switch (err) {
                error.Timeout => return err,
                else => break,
            };
        defer event.deinit();
        switch (event.value) {
            .closed => break,
            .progress, .draining, .datagram => {},
            else => {},
        }
    }
    _ = try removeAfterDrop(client, first);
    std.debug.print("client observed the drop and retired the old handle\n", .{});

    const second = try client.connectWithTimeout(connect_options, .fromSeconds(5));
    if (second.connection_generation == first.connection_generation) {
        return error.ReconnectDidNotRotate;
    }
    std.debug.print(
        "client reconnected on generation {d} session {d}\n",
        .{ second.connection_generation, second.session.index },
    );
    try client.sendDatagramWithTimeout(second, "two", .fromSeconds(5));
    try expectClientDatagram(&client, second, "ack-two");
    try client.sendDatagramWithTimeout(second, "ready-two", .fromSeconds(5));
    _ = try removeAfterDrop(client, second);

    server_task.await(io);
    if (server_state.err) |err| return err;
    std.debug.print(
        "WebTransport H2 reconnect ok: generations {d} -> {d}\n",
        .{ first.connection_generation, second.connection_generation },
    );
}

fn expectDatagram(endpoint: anytype, handle: anytype, expected: []const u8) !void {
    while (true) {
        var event = try endpoint.receiveWithTimeout(handle, .fromSeconds(5));
        defer event.deinit();
        switch (event.value) {
            .datagram => |data| {
                if (!std.mem.eql(u8, data, expected)) {
                    return error.UnexpectedDatagram;
                }
                return;
            },
            .progress, .draining => {},
            else => return error.UnexpectedEvent,
        }
    }
}

fn expectClientDatagram(
    client: anytype,
    handle: anytype,
    expected: []const u8,
) !void {
    while (true) {
        var event = try client.receiveWithTimeout(handle, .fromSeconds(5));
        defer event.deinit();
        switch (event.value) {
            .datagram => |data| {
                if (!std.mem.eql(u8, data, expected)) {
                    return error.UnexpectedDatagram;
                }
                return;
            },
            .progress, .draining => {},
            else => return error.UnexpectedEvent,
        }
    }
}

fn removeAfterDrop(
    client: netz.webtransport.h2.ReconnectingEndpointClient,
    handle: netz.webtransport.h2.ReconnectingSessionHandle,
) !bool {
    return client.removeWithTimeout(handle, .fromSeconds(5)) catch |err| switch (err) {
        error.StaleConnection,
        error.EndpointClosed,
        error.ConnectionClosed,
        error.SocketUnconnected,
        error.UnexpectedEof,
        error.ConnectionResetByPeer,
        => false,
        else => return err,
    };
}
