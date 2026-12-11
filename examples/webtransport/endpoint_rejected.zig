//! WebTransport over HTTP/3 endpoint-level rejection.
//!
//! `EndpointServer` receives the Extended CONNECT as a `session_request` and
//! rejects `/denied` with a header-only stream-scoped response, leaving the
//! shared connection usable. `EndpointClient.openSessionAttempt` inspects the
//! rejection through `OpenResult.rejected` (`status()`/`headers()`), then the
//! same endpoint opens `/allowed` and echoes one DATAGRAM.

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

    const server_cid = [_]u8{ 0x77, 0x74, 0x31, 0x01 };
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
            .random = [_]u8{0x75} ** 32,
            .x25519_secret_key = [_]u8{0x76} ** 32,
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
        rejected: usize = 0,
        accepted: usize = 0,
        datagrams: usize = 0,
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
            var closed = false;
            while (!closed) {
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
                        const pending = shared.endpoint.pendingSession(
                            handle,
                        ) orelse return error.MissingPendingSession;
                        if (std.mem.eql(u8, pending.path(), "/denied")) {
                            try shared.endpoint.reject(handle, 403, &.{.{
                                .name = "x-policy",
                                .value = "denied",
                            }});
                            shared.rejected += 1;
                        } else {
                            _ = try shared.endpoint.accept(handle);
                            shared.accepted += 1;
                        }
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
                                closed = true;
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
        0x77, 0x74, 0x31, 0x02, 0x77, 0x74, 0x31, 0x03,
    };
    const client_cid = [_]u8{ 0x77, 0x74, 0x31, 0x04 };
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
                .random = [_]u8{0x77} ** 32,
                .x25519_secret_key = [_]u8{0x78} ** 32,
            } },
        },
    );
    defer client.deinit();

    var attempt = try client.openSessionAttempt(.{
        .authority = "localhost",
        .path = "/denied",
        .max_streams = 8,
    });
    defer attempt.deinit(&client);
    switch (attempt) {
        .accepted => return error.UnexpectedAccept,
        .rejected => |rejection| {
            if (rejection.status() != 403) return error.UnexpectedStatus;
            var saw_policy = false;
            for (rejection.headers()) |header| {
                if (std.ascii.eqlIgnoreCase(header.name, "x-policy")) {
                    saw_policy = true;
                    if (!std.mem.eql(u8, header.value, "denied")) {
                        return error.UnexpectedPolicyHeader;
                    }
                }
            }
            if (!saw_policy) return error.MissingPolicyHeader;
            // The endpoint rejection is header-only; a full entity belongs to
            // the handshake-layer rejectWithBody.
            if (rejection.body().len != 0 or rejection.trailers().len != 0) {
                return error.UnexpectedRejectionEntity;
            }
        },
    }

    // The rejection consumed only that CONNECT stream; the endpoint opens
    // the next session on the same connection.
    const session = try client.openSession(.{
        .authority = "localhost",
        .path = "/allowed",
        .max_streams = 8,
    });
    try session.sendDatagram(&client, "after rejection");
    var echoed = false;
    var any_buffer: [32]u8 = undefined;
    while (!echoed) {
        var ready = try client.receiveAnyWithTimeout(
            &any_buffer,
            .fromSeconds(3),
        );
        defer ready.deinit(allocator);
        if (ready.event != .datagram) continue;
        if (ready.session_id.value != session.id().value) {
            return error.UnknownSession;
        }
        if (!std.mem.eql(u8, ready.event.datagram.payload, "after rejection")) {
            return error.UnexpectedDatagram;
        }
        echoed = true;
    }
    try session.close(&client, 0, "done");

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.rejected != 1 or shared.accepted != 1 or shared.datagrams != 1) {
        return error.UnexpectedServerCounts;
    }
    std.debug.print(
        "WebTransport endpoint rejection ok: rejected /denied, accepted /allowed, echoed \"after rejection\"\n",
        .{},
    );
}
