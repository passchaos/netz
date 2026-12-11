//! WebTransport over HTTP/2 (draft-15 capsules) through the endpoint layer.
//!
//! `h2.EndpointServer` owns one TLS/h2 connection and routes CONNECT requests
//! through `receiveRequest`/`accept`; `h2.EndpointClient` opens the matching
//! Session and exchanges one DATAGRAM. Both owners can multiplex further
//! Sessions on the same connection.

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

    const Shared = struct {
        allocator: std.mem.Allocator,
        listener: *netz.http2.runtime.TlsServer,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            var endpoint = try netz.webtransport.h2.EndpointServer
                .acceptTlsConnectionWithTimeout(
                shared.allocator,
                shared.listener,
                .{ .max_sessions = 4 },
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

            while (true) {
                var event = try endpoint.receiveWithTimeout(
                    handle,
                    .fromSeconds(5),
                );
                defer event.deinit();
                switch (event.value) {
                    .datagram => |data| try endpoint.sendDatagramWithTimeout(
                        handle,
                        data,
                        .fromSeconds(5),
                    ),
                    .closed => break,
                    .progress, .draining => {},
                    else => return error.UnexpectedEvent,
                }
            }
        }
    };

    var shared = Shared{
        .allocator = allocator,
        .listener = &listener,
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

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
        .{ .max_sessions = 4 },
        .fromSeconds(5),
    );
    defer client.deinit();

    var attempt = try client.connectAttemptWithTimeout(.{
        .path = "/echo",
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
        "h2-endpoint",
        .fromSeconds(5),
    );
    var echoed = false;
    while (!echoed) {
        var event = try client.receiveWithTimeout(handle, .fromSeconds(5));
        defer event.deinit();
        switch (event.value) {
            .datagram => |data| {
                if (!std.mem.eql(u8, data, "h2-endpoint")) {
                    return error.UnexpectedDatagram;
                }
                echoed = true;
            },
            .progress, .draining => {},
            else => return error.UnexpectedEvent,
        }
    }

    try client.closeWithTimeout(handle, 0, "done", .fromSeconds(5));
    _ = try client.removeWithTimeout(handle, .fromSeconds(5));

    server_task.await(io);
    if (shared.err) |err| return err;
    std.debug.print(
        "WebTransport H2 endpoint ok: sessions=1 datagrams=1 " ++
            "protocol=echo\n",
        .{},
    );
}
