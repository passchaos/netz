//! WebTransport endpoint served through the callback-driven `serveUntil` loop.
//!
//! `EndpointServer.serveUntil` owns the UDP receive loop and delivers typed
//! events; the handler rejects `/denied` with a policy response, accepts
//! `/serve`, echoes one DATAGRAM and stops the loop through its shutdown event
//! after the session closes.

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

    const server_cid = [_]u8{ 0x77, 0x74, 0x40, 0x01 };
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
            .max_sessions_per_connection = 1,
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
            .random = [_]u8{0x41} ** 32,
            .x25519_secret_key = [_]u8{0x42} ** 32,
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

    const Context = struct {
        io: std.Io,
        shutdown: *std.Io.Event,
        rejected: usize = 0,
        datagrams: usize = 0,
        closes: usize = 0,

        fn handle(
            self: *@This(),
            endpoint_server: *netz.webtransport.runtime.EndpointServer,
            event: netz.webtransport.runtime.ServeEvent,
        ) !void {
            switch (event) {
                .session_request => |pending| {
                    if (std.mem.eql(u8, pending.path(), "/denied")) {
                        try endpoint_server.reject(
                            pending.handle,
                            403,
                            &.{.{
                                .name = "x-policy",
                                .value = "denied",
                            }},
                        );
                        self.rejected += 1;
                    } else {
                        _ = try endpoint_server.accept(pending.handle);
                    }
                },
                .session_event => |value| switch (value.event.*) {
                    .datagram => |datagram| {
                        try value.session.trySendDatagramWithTimeout(
                            datagram.datagram.payload,
                            .fromSeconds(1),
                        );
                        self.datagrams += 1;
                    },
                    .stream => return error.UnexpectedStream,
                    .session => |session_event| {
                        if (session_event != .closed) {
                            return error.UnexpectedSessionEvent;
                        }
                        self.closes += 1;
                        self.shutdown.set(self.io);
                    },
                },
                .connected, .closed => {},
                .handshake_failed => |failure| return failure.err,
                .connect_rejected, .connection_failed, .session_failed => {
                    return error.UnexpectedServeEvent;
                },
            }
        }
    };

    const Shared = struct {
        endpoint: *netz.webtransport.runtime.EndpointServer,
        context: Context,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            const versions = [_]u32{
                netz.quic.Version.version_1.wireValue(),
                netz.quic.Version.version_2.wireValue(),
            };
            self.endpoint.serveUntil(
                Context,
                &self.context,
                Context.handle,
                .{
                    .shutdown = self.context.shutdown,
                    .supported_versions = &versions,
                },
            ) catch |err| {
                self.err = err;
            };
        }
    };

    var shutdown: std.Io.Event = .unset;
    var shared = Shared{
        .endpoint = &endpoint,
        .context = .{ .io = io, .shutdown = &shutdown },
    };
    var server_task = io.async(Shared.run, .{&shared});
    defer server_task.cancel(io);

    const original_dcid = [_]u8{
        0x77, 0x74, 0x40, 0x02, 0x77, 0x74, 0x40, 0x03,
    };
    const client_cid = [_]u8{ 0x77, 0x74, 0x40, 0x04 };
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
            .max_sessions = 1,
            .require_session_flow_control = true,
            .h3 = .{ .handshake = .{
                .original_destination_connection_id = &original_dcid,
                .local_connection_id = &client_cid,
                .server_name = "localhost",
                .server_auth = .{
                    .pinned_ecdsa_p256_public_key = public_key,
                },
                .random = [_]u8{0x43} ** 32,
                .x25519_secret_key = [_]u8{0x44} ** 32,
            } },
        },
    );
    defer client.deinit();

    var attempt = try client.openSessionAttempt(.{
        .authority = "localhost",
        .path = "/denied",
        .max_streams = 8,
    });
    var attempt_owned = true;
    defer if (attempt_owned) attempt.deinit(&client);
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
        },
    }
    attempt.deinit(&client);
    attempt_owned = false;

    const session = try client.openSession(.{
        .authority = "localhost",
        .path = "/serve",
        .max_streams = 8,
    });
    try session.sendDatagram(&client, "serve");
    var any_buffer: [32]u8 = undefined;
    var ready = try client.receiveAnyWithTimeout(
        &any_buffer,
        .fromSeconds(3),
    );
    defer ready.deinit(allocator);
    if (ready.event != .datagram or
        !std.mem.eql(u8, ready.event.datagram.payload, "serve"))
    {
        return error.UnexpectedDatagram;
    }
    try session.close(&client, 0x33, "done");

    server_task.await(io);
    if (shared.err) |err| return err;
    if (shared.context.rejected != 1 or
        shared.context.datagrams != 1 or
        shared.context.closes != 1)
    {
        return error.UnexpectedServeCounts;
    }
    std.debug.print(
        "WebTransport endpoint serve ok: rejected={d} sessions=1 " ++
            "datagrams={d} closes={d}\n",
        .{
            shared.context.rejected,
            shared.context.datagrams,
            shared.context.closes,
        },
    );
}
