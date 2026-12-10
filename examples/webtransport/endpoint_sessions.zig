//! Two WebTransport sessions multiplexed over one QUIC connection.
//!
//! `EndpointServer` retains the HTTP/3 connection and routes every Extended
//! CONNECT through `session_request`; `EndpointClient` opens both sessions on
//! one connection and addresses DATAGRAMs by session ID. Closing each session
//! independently leaves the shared connection usable until the last one ends.

const std = @import("std");
const netz = @import("netz");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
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

    const server_cid = [_]u8{ 0x77, 0x74, 0x30, 0x01 };
    var server = try netz.webtransport.runtime.HandshakeServer.bindForEndpoint(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        .{
            .http3 = .{ .quic = .{
                .max_datagram_size = 4096,
                .max_frames_per_datagram = 16,
            } },
            .max_session_streams = 8,
            .max_sessions_per_connection = 2,
            .require_session_flow_control = true,
        },
        .{ .handshake = .{
            .local_connection_id = &server_cid,
            .identity = .{
                .certificate_chain = &.{&certificate_der},
                .signer = .{ .ecdsa_p256_sha256 = .{
                    .key_pair = key_pair,
                } },
            },
            .random = [_]u8{0x71} ** 32,
            .x25519_secret_key = [_]u8{0x72} ** 32,
        } },
    );
    defer server.deinit();

    var endpoint = try netz.webtransport.runtime.EndpointServer.init(
        &server,
        .{
            .max_pending_handshakes = 1,
            .inbox_capacity = 8,
            .handshake_timeout_ms = 2_000,
        },
    );
    defer endpoint.deinit();

    const Shared = struct {
        allocator: std.mem.Allocator,
        endpoint: *netz.webtransport.runtime.EndpointServer,
        accepted: usize = 0,
        datagrams: usize = 0,
        closes: usize = 0,
        err: ?anyerror = null,

        fn run(shared: *@This()) void {
            runFallible(shared) catch |err| {
                shared.err = err;
            };
        }

        fn runFallible(shared: *@This()) !void {
            const versions = [_]u32{
                netz.quic.Version.version_1.wireValue(),
                netz.quic.Version.version_2.wireValue(),
            };
            var stream_buffer: [64]u8 = undefined;
            while (shared.closes != 2) {
                var event = try shared.endpoint.receiveWithTimeout(
                    &versions,
                    .fromSeconds(5),
                    &stream_buffer,
                );
                defer event.deinit(shared.allocator);
                switch (event) {
                    .connected, .closed => {},
                    .handshake_failed => |failure| return failure.err,
                    .session_request => |handle| {
                        _ = try shared.endpoint.accept(handle);
                        shared.accepted += 1;
                    },
                    .session_event => |*value| {
                        const session = shared.endpoint.sessionById(
                            value.handle,
                            value.session_id,
                        ) orelse return error.UnknownSession;
                        switch (value.event) {
                            .datagram => |datagram| {
                                try session.trySendDatagramWithTimeout(
                                    datagram.datagram.payload,
                                    .fromSeconds(1),
                                );
                                shared.datagrams += 1;
                            },
                            .stream => return error.UnexpectedStream,
                            .session => |session_event| {
                                if (session_event != .closed) {
                                    return error.UnexpectedSessionEvent;
                                }
                                shared.closes += 1;
                            },
                        }
                    },
                    .unrouted => return error.UnexpectedEvent,
                }
            }
        }
    };

    var shared = Shared{
        .allocator = allocator,
        .endpoint = &endpoint,
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{
        0x77, 0x74, 0x30, 0x02, 0x77, 0x74, 0x30, 0x03,
    };
    const client_cid = [_]u8{ 0x77, 0x74, 0x30, 0x04 };
    var client = try netz.webtransport.runtime.EndpointClient.connect(
        allocator,
        io,
        .{ .ip4 = .loopback(0) },
        server.address(),
        .{
            .limits = .{ .quic = .{
                .max_datagram_size = 4096,
                .max_frames_per_datagram = 16,
            } },
            .max_sessions = 2,
            .require_session_flow_control = true,
            .h3 = .{ .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0x73} ** 32,
                .x25519_secret_key = [_]u8{0x74} ** 32,
            } },
        },
    );
    defer client.deinit();

    const first = try client.openSession(.{
        .authority = "localhost",
        .path = "/first",
        .max_streams = 8,
    });
    const second = try client.openSession(.{
        .authority = "localhost",
        .path = "/second",
        .max_streams = 8,
    });
    if (client.sessionCount() != 2) return error.UnexpectedSessionCount;

    try first.sendDatagram(&client, "one");
    try second.sendDatagram(&client, "two");

    var echoed = [_]bool{ false, false };
    var any_buffer: [32]u8 = undefined;
    for (0..2) |_| {
        var ready = try client.receiveAnyWithTimeout(
            &any_buffer,
            .fromSeconds(3),
        );
        defer ready.deinit(allocator);
        if (ready.event != .datagram) return error.UnexpectedEvent;
        const index: usize = if (ready.session_id.value == first.id().value)
            0
        else if (ready.session_id.value == second.id().value)
            1
        else
            return error.UnknownSession;
        if (echoed[index]) return error.DuplicateDatagram;
        const expected = if (index == 0) "one" else "two";
        if (!std.mem.eql(u8, ready.event.datagram.payload, expected)) {
            return error.UnexpectedDatagram;
        }
        echoed[index] = true;
    }

    try first.close(&client, 0x11, "first done");
    try second.close(&client, 0x22, "second done");
    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.accepted != 2 or
        shared.datagrams != 2 or
        shared.closes != 2)
    {
        return error.UnexpectedServerCounts;
    }
    std.debug.print(
        "WebTransport endpoint ok: sessions={d} datagrams={d} closes={d}\n",
        .{ shared.accepted, shared.datagrams, shared.closes },
    );
}
