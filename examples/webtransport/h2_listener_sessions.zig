//! WebTransport over HTTP/2 (draft-15 capsules) through `h2.EndpointListener`.
//!
//! The listener owns the TLS/h2 listener plus a bounded table of
//! per-connection `EndpointServer` owners. A single connection slot is reused
//! by both clients; each opens one Session, starts a connection-wide key
//! update, echoes one DATAGRAM and one virtual stream, and closes, while the
//! listener routes admission and Session events without a per-connection
//! application task.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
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
    const credit: netz.http2.WebTransportSettings = .{
        .enabled = true,
        .max_data = 8192,
        .max_stream_data_uni = 2048,
        .max_stream_data_bidi_local = 2048,
        .max_stream_data_bidi_remote = 2048,
        .max_streams_uni = 8,
        .max_streams_bidi = 8,
    };

    const tls_listener = try netz.http2.runtime.TlsServer.listen(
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
    var listener = try netz.webtransport.h2.EndpointListener.initTlsServer(
        allocator,
        tls_listener,
        .{
            .max_connections = 1,
            .max_pending_requests = 4,
            .accept_workers = 1,
            .connection_timeout = .fromSeconds(5),
        },
    );
    defer listener.deinit();

    const Server = struct {
        listener: *netz.webtransport.h2.EndpointListener,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runFallible() catch |err| {
                self.err = err;
            };
        }

        fn runFallible(self: *@This()) !void {
            var served: usize = 0;
            while (served < 2) : (served += 1) {
                var pending = try self.listener.receiveRequestWithTimeout(
                    .fromSeconds(5),
                );
                var pending_owned = true;
                defer if (pending_owned) pending.deinit();
                if (!std.mem.eql(u8, pending.path(), "/listener")) {
                    return error.UnexpectedPath;
                }
                var accepted = try pending.acceptWithTimeout(.{
                    .protocols = .{ .values = &.{"echo"}, .required = true },
                }, .fromSeconds(5));
                pending_owned = false;
                defer accepted.deinit();
                if (accepted.applicationProtocol() == null or
                    !std.mem.eql(u8, accepted.applicationProtocol().?, "echo"))
                {
                    return error.UnexpectedProtocol;
                }
                const handle = accepted.handle;
                try self.listener.initiateKeyUpdateWithTimeout(
                    handle,
                    .fromSeconds(5),
                );
                if (self.listener.localKeyUpdateCount(handle) == 0) {
                    return error.MissingKeyUpdate;
                }
                while (true) {
                    var event = try self.listener.receiveWithTimeout(
                        handle,
                        .fromSeconds(5),
                    );
                    defer event.deinit();
                    switch (event.value) {
                        .datagram => |data| try self.listener
                            .sendDatagramWithTimeout(
                            handle,
                            data,
                            .fromSeconds(5),
                        ),
                        .stream => |stream| {
                            try self.listener.sendStreamSlicesWithTimeout(
                                handle,
                                stream.id,
                                &.{ "echo: ", stream.data },
                                true,
                                .fromSeconds(5),
                            );
                            try self.listener.consumeWithTimeout(
                                handle,
                                stream.id,
                                stream.data.len,
                                .fromSeconds(5),
                            );
                            try self.listener.retireStreamWithTimeout(
                                handle,
                                stream.id,
                                .fromSeconds(5),
                            );
                        },
                        .closed => break,
                        .progress, .draining => {},
                        else => return error.UnexpectedEvent,
                    }
                }
            }
        }
    };

    var server = Server{ .listener = &listener };
    var server_task = io.async(Server.run, .{&server});
    defer server_task.cancel(io);

    var connection_index: usize = 0;
    while (connection_index < 2) : (connection_index += 1) {
        var client = try netz.webtransport.h2.EndpointClient
            .connectTlsAddressWithTimeout(
            allocator,
            io,
            listener.address(),
            "localhost",
            "localhost",
            .{ .enable_connect_protocol = true, .webtransport = credit },
            .{
                .server_verifier = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .protocol_policy = .tls13_only,
            },
            .{ .max_sessions = 2 },
            .fromSeconds(5),
        );
        defer client.deinit();

        var attempt = try client.connectAttemptWithTimeout(.{
            .path = "/listener",
            .authority = "localhost",
            .protocols = .{ .values = &.{"echo"}, .required = true },
        }, .fromSeconds(5));
        var attempt_owned = true;
        defer if (attempt_owned) attempt.deinit();
        var accepted = try attempt.requireAccepted();
        attempt_owned = false;
        defer accepted.deinit();
        if (accepted.applicationProtocol() == null or
            !std.mem.eql(u8, accepted.applicationProtocol().?, "echo"))
        {
            return error.UnexpectedProtocol;
        }
        const handle = accepted.handle;

        try client.sendDatagramWithTimeout(
            handle,
            "listener",
            .fromSeconds(5),
        );
        var echoed = false;
        while (!echoed) {
            var event = try client.receiveWithTimeout(
                handle,
                .fromSeconds(5),
            );
            defer event.deinit();
            switch (event.value) {
                .datagram => |data| {
                    if (!std.mem.eql(u8, data, "listener")) {
                        return error.UnexpectedDatagram;
                    }
                    echoed = true;
                },
                .progress, .draining => {},
                else => return error.UnexpectedEvent,
            }
        }

        const stream_id = try client.openStreamWithTimeout(
            handle,
            .bidirectional,
            .fromSeconds(5),
        );
        try client.sendStreamSlicesWithTimeout(
            handle,
            stream_id,
            &.{ "stream-", "ping" },
            true,
            .fromSeconds(5),
        );
        var stream_echoed = false;
        while (!stream_echoed) {
            var event = try client.receiveWithTimeout(
                handle,
                .fromSeconds(5),
            );
            defer event.deinit();
            switch (event.value) {
                .stream => |stream| {
                    if (stream.id != stream_id) return error.UnexpectedStream;
                    if (!std.mem.eql(u8, stream.data, "echo: stream-ping")) {
                        return error.UnexpectedStreamData;
                    }
                    try client.consumeWithTimeout(
                        handle,
                        stream_id,
                        stream.data.len,
                        .fromSeconds(5),
                    );
                    try client.retireStreamWithTimeout(
                        handle,
                        stream_id,
                        .fromSeconds(5),
                    );
                    stream_echoed = true;
                },
                .progress, .draining => {},
                else => return error.UnexpectedEvent,
            }
        }

        try client.closeWithTimeout(handle, 0, "done", .fromSeconds(5));
        _ = try client.removeWithTimeout(handle, .fromSeconds(5));
    }

    server_task.await(io);
    if (server.err) |err| return err;
    std.debug.print(
        "WebTransport H2 listener ok: connections=2 datagrams=2 streams=2 " ++
            "protocol=echo\n",
        .{},
    );
}
