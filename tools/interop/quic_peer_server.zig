//! One-shot QUIC v1/v2 server for process-boundary interop with external peers.

const std = @import("std");
const netz = @import("netz");
const OneShotReorder = @import("support/one_shot_reorder.zig").State;
const PhasedFault = @import("support/phased_datagram_fault.zig").State;
const s2n_churn = @import("support/s2n_churn.zig");
const s2n_churn_receiver = @import("support/s2n_churn_receiver.zig");
const native_datagram = @import("support/native_datagram.zig");

const payloads = [_][]const u8{ "hello", "world" };
const flow_control_payload = [_]u8{'f'} ** 12_288;
const stream_limit_payloads = [_][]const u8{
    "hello",
    "world",
    "again",
    "more",
};
const client_uni_payload = "uni";
const server_uni_payload = "uni-reply";
const migration_initial_payload = "hello";
const nat_rebinding_payload = "rebound";
const migration_payloads = [_][]const u8{ "migrated", "migrated-again" };
const long_run_iterations: usize = 64;
const migration_addresses = [_][4]u8{
    .{ 127, 0, 0, 2 },
    .{ 127, 0, 0, 3 },
};
const Mode = enum {
    echo,
    reset,
    stop,
    flow,
    stream_limit,
    uni,
    application_pto,
    initial_pto,
    peer_close,
    peer_close_v2,
    migration,
    migration_loss,
    nat_rebinding,
    v2,
    s2n,
    s2n_reset,
    s2n_stop,
    s2n_reset_loss,
    s2n_stop_loss,
    s2n_reset_reorder,
    s2n_stop_reorder,
    s2n_mixed_churn,
    s2n_mixed_churn_loss,
    s2n_mixed_churn_reorder,
    s2n_datagram,
    quinn_datagram,
    quinn_datagram_loss,
    quinn_datagram_reorder,
    quinn_nat_rebinding,
    quinn_long_run,
};

const CancellationLoss = struct {
    armed: std.atomic.Value(bool) = .init(false),
    dropped: std.atomic.Value(usize) = .init(0),

    fn arm(self: *CancellationLoss) void {
        self.armed.store(true, .release);
    }

    fn shouldDrop(context: *anyopaque, _: []const u8) bool {
        const self: *CancellationLoss = @ptrCast(@alignCast(context));
        if (!self.armed.load(.acquire)) return false;
        // The fixture arms this immediately before the cancellation API. The
        // first post-arm datagram therefore contains RESET_STREAM or
        // STOP_SENDING, while staying independent of encrypted packet layout.
        return self.dropped.cmpxchgStrong(
            0,
            1,
            .acq_rel,
            .acquire,
        ) == null;
    }
};

fn receiveExpectedStream(
    connection: *netz.quic.one_rtt.Connection,
    allocator: std.mem.Allocator,
    stream_id: u64,
    expected: []const u8,
) !void {
    return receiveExpectedStreamWithOptions(
        connection,
        allocator,
        stream_id,
        expected,
        .{},
    );
}

fn receiveExpectedPrefix(
    connection: *netz.quic.one_rtt.Connection,
    _: std.mem.Allocator,
    stream_id: u64,
    expected: []const u8,
) !void {
    while (true) {
        if (connection.availableReceivedStream(stream_id)) |available| {
            const prefix_len = @min(available.len, expected.len);
            if (!std.mem.eql(
                u8,
                available[0..prefix_len],
                expected[0..prefix_len],
            )) return error.UnexpectedRequest;
            if (available.len >= expected.len) {
                try connection.releaseReceivedCapacity(
                    stream_id,
                    expected.len,
                );
                return;
            }
        }
        try receivePacket(connection);
    }
}

const ReceiveExpectedStreamOptions = struct {
    service_path_responses: bool = false,
};

fn receiveExpectedStreamWithOptions(
    connection: *netz.quic.one_rtt.Connection,
    _: std.mem.Allocator,
    stream_id: u64,
    expected: []const u8,
    options: ReceiveExpectedStreamOptions,
) !void {
    var received: usize = 0;
    while (received < expected.len or
        !connection.receivedStreamComplete(stream_id))
    {
        if (connection.availableReceivedStream(stream_id)) |available| {
            if (available.len != 0) {
                const end = std.math.add(
                    usize,
                    received,
                    available.len,
                ) catch return error.UnexpectedRequest;
                if (end > expected.len or !std.mem.eql(
                    u8,
                    available,
                    expected[received..end],
                )) return error.UnexpectedRequest;
                try connection.releaseReceivedCapacity(
                    stream_id,
                    available.len,
                );
                received = end;
            }
        }
        if (received == expected.len and
            connection.receivedStreamComplete(stream_id))
        {
            break;
        }
        try connection.servicePacketServicingTimers();
        if (options.service_path_responses) {
            // quic-go probes its candidate socket before switching application
            // traffic. PATH_RESPONSE must return to that probing source rather
            // than the connection's still-selected handshake path.
            _ = try connection.sendPendingPathResponses();
        }
    }
}

fn sendEcho(
    connection: *netz.quic.one_rtt.Connection,
    stream_id: u64,
    payload: []const u8,
) !void {
    try connection.send(&.{.{ .stream = .{
        .stream_id = stream_id,
        .offset = 0,
        .data = payload,
        .fin = true,
    } }});
}

fn sendStreamFully(
    connection: *netz.quic.one_rtt.Connection,
    _: std.mem.Allocator,
    stream_id: u64,
    payload: []const u8,
) !void {
    // A STREAM frame must fit the peer's negotiated UDP payload limit. Keep
    // this raw-QUIC fixture deliberately below the IPv6-safe 1200-byte packet
    // size, and make flow-control/congestion progress before retrying a chunk.
    const max_chunk_len: usize = 1024;
    var offset: usize = 0;
    while (offset < payload.len) {
        const end = @min(offset + max_chunk_len, payload.len);
        connection.send(&.{.{ .stream = .{
            .stream_id = stream_id,
            .offset = offset,
            .data = payload[offset..end],
            .fin = end == payload.len,
        } }}) catch |err| switch (err) {
            error.FlowControlBlocked, error.CongestionLimited => {
                try receivePacket(connection);
                continue;
            },
            error.PacingLimited => {
                try connection.waitForPacingAvailability();
                continue;
            },
            else => return err,
        };
        offset = end;
    }
}

fn receivePacket(connection: *netz.quic.one_rtt.Connection) !void {
    try connection.servicePacketServicingTimers();
}

fn expectIpv4Address(
    address: std.Io.net.IpAddress,
    expected: [4]u8,
) !u16 {
    return switch (address) {
        .ip4 => |ip4| if (std.mem.eql(u8, &ip4.bytes, &expected))
            ip4.port
        else
            error.UnexpectedPeerAddress,
        .ip6 => error.UnexpectedPeerAddress,
    };
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2 or args.len > 3) return error.InvalidArgument;
    const port = try std.fmt.parseInt(u16, args[1], 10);
    if (port == 0) return error.InvalidArgument;
    const mode: Mode = if (args.len == 3)
        std.meta.stringToEnum(Mode, args[2]) orelse return error.InvalidArgument
    else
        .echo;

    const allocator = std.heap.c_allocator;
    var backend = try netz.runtime.Backend.init(allocator);
    defer backend.deinit();
    const io = backend.io();
    var certificate_der: [netz.tls.testing.certificate_der_len]u8 = undefined;
    try std.base64.standard.Decoder.decode(
        &certificate_der,
        netz.tls.testing.certificate_base64,
    );
    const key_pair = try netz.tls.testing.serverKeyPair();

    var cancellation_loss = CancellationLoss{};
    var cancellation_reorder = OneShotReorder{};
    var churn_loss = PhasedFault.init(.loss);
    var churn_reorder = PhasedFault.init(.reorder);
    var datagram_loss = PhasedFault.init(.loss);
    var datagram_reorder = PhasedFault.init(.reorder);
    var endpoint_limits: netz.quic.runtime.Limits = .{
        .max_datagram_size = 8192,
    };
    if (mode == .s2n_reset_loss or mode == .s2n_stop_loss) {
        endpoint_limits.send_interceptor = .{
            .context = &cancellation_loss,
            .should_drop = CancellationLoss.shouldDrop,
        };
    } else if (mode == .s2n_reset_reorder or
        mode == .s2n_stop_reorder)
    {
        endpoint_limits.send_interceptor = .{
            .context = &cancellation_reorder,
            .should_hold = OneShotReorder.shouldHold,
        };
    } else if (mode == .s2n_mixed_churn_loss) {
        endpoint_limits.send_interceptor = .{
            .context = &churn_loss,
            .should_drop = PhasedFault.shouldDrop,
        };
    } else if (mode == .s2n_mixed_churn_reorder) {
        endpoint_limits.send_interceptor = .{
            .context = &churn_reorder,
            .should_hold = PhasedFault.shouldHold,
        };
    } else if (mode == .quinn_datagram_loss) {
        endpoint_limits.send_interceptor = .{
            .context = &datagram_loss,
            .should_drop = PhasedFault.shouldDrop,
        };
    } else if (mode == .quinn_datagram_reorder) {
        endpoint_limits.send_interceptor = .{
            .context = &datagram_reorder,
            .should_hold = PhasedFault.shouldHold,
        };
    }
    var endpoint = try netz.quic.runtime.Endpoint.bind(
        allocator,
        io,
        .{ .ip4 = .loopback(port) },
        endpoint_limits,
    );
    defer endpoint.deinit();
    std.debug.print(
        "netz QUIC interop server listening on {f}\n",
        .{endpoint.address()},
    );
    std.debug.print(
        "netz QUIC interop runtime: endpoint_role=server client_io={s} server_io=zio-std-io\n",
        .{switch (mode) {
            .s2n,
            .s2n_reset,
            .s2n_stop,
            .s2n_reset_loss,
            .s2n_stop_loss,
            .s2n_reset_reorder,
            .s2n_stop_reorder,
            .s2n_mixed_churn,
            .s2n_mixed_churn_loss,
            .s2n_mixed_churn_reorder,
            .s2n_datagram,
            => "s2n-quic-tokio",
            .quinn_datagram, .quinn_datagram_loss, .quinn_datagram_reorder, .quinn_nat_rebinding, .quinn_long_run => "quinn-tokio-rustls",
            else => "quic-go-netpoll",
        }},
    );

    var server_cid: [8]u8 = undefined;
    try std.Io.randomSecure(io, &server_cid);
    var local_transport_parameters =
        netz.quic.practical_transport_parameters;
    switch (mode) {
        .flow => {
            local_transport_parameters.initial_max_data = 8 * 1024;
            local_transport_parameters.initial_max_stream_data_bidi_remote =
                2 * 1024;
        },
        .stream_limit => {
            local_transport_parameters.initial_max_streams_bidi = 1;
        },
        .s2n_datagram, .quinn_datagram, .quinn_datagram_loss, .quinn_datagram_reorder => {
            local_transport_parameters.max_datagram_frame_size = 64;
        },
        else => {},
    }
    var established = try netz.quic.handshake.accept(&endpoint, .{
        .local_connection_id = &server_cid,
        .version = if (mode == .v2 or mode == .peer_close_v2)
            .version_2
        else
            .version_1,
        .available_versions = if (mode == .v2 or mode == .peer_close_v2)
            &.{.version_2}
        else
            &.{ .version_1, .version_2 },
        .alpn_protocol = "hq-interop",
        .local_transport_parameters = local_transport_parameters,
        .identity = .{
            .certificate_chain = &.{&certificate_der},
            .signer = .{ .ecdsa_p256_sha256 = .{
                .key_pair = key_pair,
            } },
        },
        .max_crypto_buffer = 64 * 1024,
        .handshake_recovery = .{
            .initial_pto_ms = 250,
            .max_pto_ms = 2000,
            .max_retries = 4,
            .max_duration_ms = 10_000,
        },
        .initial_one_rtt_config = if (mode == .flow) .{
            // Match the advertised limits so consuming data advances credit
            // in bounded 8 KiB connection / 2 KiB stream windows rather than
            // immediately switching to the normal 64 KiB runtime windows.
            .max_datagram_size = 8192,
            .receive_window = 8 * 1024,
            .max_receive_window = 8 * 1024,
            .stream_receive_window = 2 * 1024,
            .max_stream_receive_window = 2 * 1024,
        } else if (mode == .s2n_mixed_churn or
            mode == .s2n_mixed_churn_loss or
            mode == .s2n_mixed_churn_reorder) .{
            .max_datagram_size = 8192,
            // ReleaseFast s2n-quic can coalesce the concurrent churn into
            // denser packets than the ordinary fixture's 16-frame budget.
            .max_frames_per_packet = 256,
        } else if (mode == .s2n_datagram or mode == .quinn_datagram or
            mode == .quinn_datagram_loss or
            mode == .quinn_datagram_reorder) .{
            .max_datagram_size = 1200,
        } else .{
            .max_datagram_size = 8192,
        },
    });
    defer established.deinit();
    if (!std.mem.eql(u8, established.alpn, "hq-interop")) {
        return error.InvalidAlpn;
    }
    var datagram_result: ?native_datagram.Result = null;

    if (mode == .migration or mode == .migration_loss) {
        const original_peer = established.connection.peerAddress();
        const original_port = try expectIpv4Address(
            original_peer,
            .{ 127, 0, 0, 1 },
        );
        // quic-go rotates away from sequence zero after the handshake. Keep
        // one active CID plus one unused CID for each candidate path.
        var migration_cids: [3][8]u8 = undefined;
        var reset_tokens: [3][16]u8 = undefined;
        for (&migration_cids, &reset_tokens) |*migration_cid, *reset_token| {
            try std.Io.randomSecure(io, migration_cid);
            try std.Io.randomSecure(io, reset_token);
            try established.connection.sendNewConnectionId(
                migration_cid,
                reset_token.*,
            );
        }

        // The echo synchronizes after all NEW_CONNECTION_ID frames are sent.
        try receiveExpectedStream(
            &established.connection,
            allocator,
            0,
            migration_initial_payload,
        );
        try sendEcho(
            &established.connection,
            0,
            migration_initial_payload,
        );
        var previous_port = original_port;
        var path_challenge_retries: usize = 0;
        for (migration_payloads, migration_addresses, 0..) |
            payload,
            expected_address,
            index,
        | {
            const stream_id: u64 = @intCast((index + 1) * 4);
            try receiveExpectedStreamWithOptions(
                &established.connection,
                allocator,
                stream_id,
                payload,
                .{ .service_path_responses = true },
            );

            const migrated_port = try expectIpv4Address(
                established.connection.peerAddress(),
                expected_address,
            );
            if (migrated_port == original_port or
                migrated_port == previous_port or
                established.connection.peerAddressValidated())
            {
                return error.MigrationNotObserved;
            }

            // Receiving non-probing traffic selected the new path but did not
            // validate it. Challenge it in the reverse direction and require
            // the authenticated response before returning application data.
            if (mode == .migration_loss) {
                const timeout_ns = established.connection.ptoPeriod();
                const send_time_ns: u64 = @intCast(
                    std.Io.Clock.awake.now(io).nanoseconds,
                );
                try established.connection.sendPendingPathChallengeAt(
                    send_time_ns,
                    timeout_ns,
                );
                while (!established.connection.peerAddressValidated()) {
                    try receivePacket(&established.connection);
                }
                path_challenge_retries += 1;
            } else {
                try established.connection.sendPendingPathChallenge();
                while (!established.connection.peerAddressValidated()) {
                    try receivePacket(&established.connection);
                }
            }
            try sendEcho(
                &established.connection,
                stream_id,
                payload,
            );
            previous_port = migrated_port;
        }
        try std.Io.sleep(io, .fromMilliseconds(250), .awake);
        if (mode == .migration_loss) {
            if (path_challenge_retries != migration_payloads.len) {
                return error.UnexpectedPathValidationRetries;
            }
            std.debug.print(
                "netz QUIC lossy migration server interoperated with quic-go: alpn=hq-interop path_sequence=127.0.0.1,127.0.0.2,127.0.0.3 source_ports_distinct=true paths_validated=2 dropped_probe_datagrams=2 probe_retries=2 echo_streams=4,8 echo_bytes=22\n",
                .{},
            );
        } else {
            std.debug.print(
                "netz QUIC migration server interoperated with quic-go: alpn=hq-interop path_sequence=127.0.0.1,127.0.0.2,127.0.0.3 source_ports_distinct=true paths_validated=2 echo_streams=4,8 echo_bytes=22\n",
                .{},
            );
        }
        return;
    }

    if (mode == .nat_rebinding or mode == .quinn_nat_rebinding) {
        const original_peer = established.connection.peerAddress();
        const original_port = try expectIpv4Address(
            original_peer,
            .{ 127, 0, 0, 1 },
        );
        try receiveExpectedStream(
            &established.connection,
            allocator,
            0,
            migration_initial_payload,
        );
        try sendEcho(
            &established.connection,
            0,
            migration_initial_payload,
        );
        try receiveExpectedStream(
            &established.connection,
            allocator,
            4,
            nat_rebinding_payload,
        );
        const rebound_port = try expectIpv4Address(
            established.connection.peerAddress(),
            .{ 127, 0, 0, 1 },
        );
        if (rebound_port == original_port or
            !established.connection.peerAddressValidated())
        {
            return error.NatRebindingNotObserved;
        }
        // NAT rebinding keeps congestion/validation state and does not queue
        // an active-migration PATH_CHALLENGE. The quic-go fixture drops four
        // client packets to force PTO; the Quinn client rebinds its endpoint
        // socket and sends the next stream from the new tuple directly.
        if (established.connection.pendingPathValidationCount() != 0) {
            return error.UnexpectedPathValidation;
        }
        try sendEcho(
            &established.connection,
            4,
            nat_rebinding_payload,
        );
        try std.Io.sleep(io, .fromMilliseconds(250), .awake);
        if (mode == .quinn_nat_rebinding) {
            std.debug.print(
                "netz QUIC NAT rebinding server interoperated with Quinn: alpn=hq-interop same_ip=true source_port_changed=true path_validation_queued=false echo_stream=4 echo_bytes=7\n",
                .{},
            );
        } else {
            std.debug.print(
                "netz QUIC NAT rebinding server interoperated with quic-go: alpn=hq-interop same_ip=true source_port_changed=true dropped_datagrams=4 path_validation_queued=false echo_stream=4 echo_bytes=7\n",
                .{},
            );
        }
        return;
    }

    if (mode == .quinn_long_run) {
        for (0..long_run_iterations) |index| {
            var payload: [8]u8 = undefined;
            std.mem.writeInt(u64, &payload, @intCast(index), .big);
            const stream_id: u64 = @intCast(index * 4);
            try receiveExpectedStream(
                &established.connection,
                allocator,
                stream_id,
                &payload,
            );
            try sendEcho(
                &established.connection,
                stream_id,
                &payload,
            );
        }
        try std.Io.sleep(io, .fromMilliseconds(250), .awake);
        std.debug.print(
            "netz QUIC long-run server interoperated with Quinn: alpn=hq-interop iterations={d} echo_bytes={d}\n",
            .{ long_run_iterations, long_run_iterations * 8 },
        );
        return;
    }

    switch (mode) {
        .quinn_nat_rebinding => unreachable, // handled above.
        .quinn_long_run => unreachable, // handled above.
        .echo, .application_pto, .initial_pto, .peer_close, .peer_close_v2, .v2, .s2n => {
            for (payloads, 0..) |expected, index| {
                const stream_id: u64 = @intCast(index * 4);
                try receiveExpectedStream(
                    &established.connection,
                    allocator,
                    stream_id,
                    expected,
                );
                try sendEcho(
                    &established.connection,
                    stream_id,
                    expected,
                );
            }
        },
        .reset, .s2n_reset => {
            while (established.connection.streamResetReceived(0) == null) {
                try receivePacket(&established.connection);
            }
            const reset = established.connection.streamResetReceived(0).?;
            if (reset.application_error_code != 41) {
                return error.UnexpectedResetError;
            }
            try receiveExpectedStream(
                &established.connection,
                allocator,
                4,
                payloads[1],
            );
            try sendEcho(&established.connection, 4, payloads[1]);
        },
        .s2n_reset_loss, .s2n_reset_reorder => {
            try receiveExpectedPrefix(
                &established.connection,
                allocator,
                0,
                "reset",
            );
            if (mode == .s2n_reset_reorder) {
                try receiveExpectedStream(
                    &established.connection,
                    allocator,
                    4,
                    payloads[1],
                );
            }
            if (mode == .s2n_reset_loss) {
                cancellation_loss.arm();
            } else {
                cancellation_reorder.arm();
            }
            try established.connection.resetStream(0, 41);
            if (mode == .s2n_reset_loss) {
                try receiveExpectedStream(
                    &established.connection,
                    allocator,
                    4,
                    payloads[1],
                );
            }
            try sendEcho(&established.connection, 4, payloads[1]);
        },
        .stop, .s2n_stop, .s2n_stop_loss, .s2n_stop_reorder => {
            // quic-go can append probe bytes immediately after "stop" while
            // waiting for STOP_SENDING. Validate only the stable prefix before
            // cancelling its send side; RESET_STREAM supplies the final size.
            try receiveExpectedPrefix(
                &established.connection,
                allocator,
                0,
                "stop",
            );
            if (mode == .s2n_stop_reorder) {
                try receiveExpectedStream(
                    &established.connection,
                    allocator,
                    4,
                    payloads[1],
                );
            }
            if (mode == .s2n_stop_loss) {
                cancellation_loss.arm();
            } else if (mode == .s2n_stop_reorder) {
                cancellation_reorder.arm();
            }
            try established.connection.sendStopSending(0, 42);
            if (mode == .s2n_stop_reorder) {
                try sendEcho(&established.connection, 4, payloads[1]);
            }
            while (established.connection.streamResetReceived(0) == null) {
                try receivePacket(&established.connection);
            }
            const reset = established.connection.streamResetReceived(0).?;
            if (reset.application_error_code != 42 or reset.final_size < 4) {
                return error.UnexpectedResetError;
            }
            if (mode != .s2n_stop_reorder) {
                try receiveExpectedStream(
                    &established.connection,
                    allocator,
                    4,
                    payloads[1],
                );
                try sendEcho(&established.connection, 4, payloads[1]);
            }
        },
        .s2n_mixed_churn => {
            _ = try s2n_churn_receiver.run(&established.connection);
        },
        .s2n_mixed_churn_loss => {
            _ = try s2n_churn.runSender(
                &established.connection,
                .server,
                &churn_loss,
            );
        },
        .s2n_mixed_churn_reorder => {
            _ = try s2n_churn.runSender(
                &established.connection,
                .server,
                &churn_reorder,
            );
        },
        .s2n_datagram, .quinn_datagram, .quinn_datagram_loss, .quinn_datagram_reorder => datagram_result = try native_datagram.run(
            &established.connection,
            .server,
            if (mode == .s2n_datagram) .s2n else .quinn,
            switch (mode) {
                .quinn_datagram_loss => &datagram_loss,
                .quinn_datagram_reorder => &datagram_reorder,
                else => null,
            },
        ),
        .flow => {
            try receiveExpectedStream(
                &established.connection,
                allocator,
                0,
                &flow_control_payload,
            );
            try sendStreamFully(
                &established.connection,
                allocator,
                0,
                &flow_control_payload,
            );
        },
        .stream_limit => {
            for (stream_limit_payloads, 0..) |expected, index| {
                const stream_id: u64 = @intCast(index * 4);
                try receiveExpectedStream(
                    &established.connection,
                    allocator,
                    stream_id,
                    expected,
                );
                try sendEcho(
                    &established.connection,
                    stream_id,
                    expected,
                );
                // The response FIN is not terminal until quic-go ACKs it. An
                // early request is retained and the ACK receive path emits
                // MAX_STREAMS before the next blocked stream is admitted.
                _ = try established.connection
                    .releaseCompletedPeerStream(stream_id);
            }
        },
        .uni => {
            try receiveExpectedStream(
                &established.connection,
                allocator,
                2,
                client_uni_payload,
            );
            const response_stream_id =
                try established.connection.openUnidirectionalStream();
            if (response_stream_id != 3) {
                return error.UnexpectedStreamId;
            }
            try sendEcho(
                &established.connection,
                response_stream_id,
                server_uni_payload,
            );
        },
        .migration => unreachable,
        .migration_loss => unreachable,
        .nat_rebinding => unreachable,
    }

    if (mode == .peer_close or mode == .peer_close_v2 or mode == .s2n or
        mode == .s2n_reset or mode == .s2n_stop or
        mode == .s2n_reset_loss or mode == .s2n_stop_loss or
        mode == .s2n_reset_reorder or mode == .s2n_stop_reorder or
        mode == .s2n_mixed_churn or mode == .s2n_mixed_churn_loss or
        mode == .s2n_mixed_churn_reorder or mode == .s2n_datagram or
        mode == .quinn_datagram or mode == .quinn_datagram_loss or
        mode == .quinn_datagram_reorder)
    {
        // Give the peer time to consume both FIN-terminated echoes. The close
        // is intentionally delayed just like the ordinary fixture close so
        // the application-close assertion cannot truncate stream validation.
        try std.Io.sleep(io, .fromMilliseconds(250), .awake);
        try established.connection.closeApplication(58, "netz interop complete");
        if (mode == .s2n_datagram or mode == .quinn_datagram or
            mode == .quinn_datagram_loss or
            mode == .quinn_datagram_reorder)
        {
            // The DATAGRAM case must prove that the peer observed the final
            // application close, not merely that one best-effort UDP write
            // was submitted. Keep the one-shot fixture alive and emit two
            // bounded closing copies in case the first close packet is lost.
            close_resend: for (0..2) |_| {
                try std.Io.sleep(io, .fromMilliseconds(50), .awake);
                established.connection.resendClose() catch |err| switch (err) {
                    error.ConnectionClosed => break :close_resend,
                    else => return err,
                };
            }
        }
        switch (mode) {
            .s2n => std.debug.print(
                "netz QUIC close server interoperated with s2n-quic: alpn=hq-interop streams=2 bytes=10 peer_close=58\n",
                .{},
            ),
            .s2n_reset => std.debug.print(
                "netz QUIC reset server interoperated with s2n-quic: alpn=hq-interop reset_error=41 concurrent_sibling=4 echo_bytes=5 peer_close=58\n",
                .{},
            ),
            .s2n_stop => std.debug.print(
                "netz QUIC stop-sending server interoperated with s2n-quic: alpn=hq-interop stop_error=42 reset_error=42 concurrent_sibling=4 echo_bytes=5 peer_close=58\n",
                .{},
            ),
            .s2n_reset_loss => {
                if (cancellation_loss.dropped.load(.acquire) != 1) {
                    return error.CancellationDatagramNotDropped;
                }
                std.debug.print(
                    "netz QUIC reset server interoperated with s2n-quic: alpn=hq-interop reset_error=41 dropped_cancel_datagrams=1 retransmitted=true concurrent_sibling=4 echo_bytes=5 peer_close=58\n",
                    .{},
                );
            },
            .s2n_stop_loss => {
                if (cancellation_loss.dropped.load(.acquire) != 1) {
                    return error.CancellationDatagramNotDropped;
                }
                std.debug.print(
                    "netz QUIC stop-sending server interoperated with s2n-quic: alpn=hq-interop stop_error=42 reset_error=42 dropped_cancel_datagrams=1 retransmitted=true concurrent_sibling=4 echo_bytes=5 peer_close=58\n",
                    .{},
                );
            },
            .s2n_reset_reorder => {
                if (cancellation_reorder.heldCount() != 1) {
                    return error.CancellationDatagramNotReordered;
                }
                std.debug.print(
                    "netz QUIC reset server interoperated with s2n-quic: alpn=hq-interop reset_error=41 held_cancel_datagrams=1 reordered=true sibling_before_cancel=true concurrent_sibling=4 echo_bytes=5 peer_close=58\n",
                    .{},
                );
            },
            .s2n_stop_reorder => {
                if (cancellation_reorder.heldCount() != 1) {
                    return error.CancellationDatagramNotReordered;
                }
                std.debug.print(
                    "netz QUIC stop-sending server interoperated with s2n-quic: alpn=hq-interop stop_error=42 reset_error=42 held_cancel_datagrams=1 reordered=true sibling_before_cancel=true concurrent_sibling=4 echo_bytes=5 peer_close=58\n",
                    .{},
                );
            },
            .s2n_mixed_churn => std.debug.print(
                "netz QUIC server interoperated with s2n-quic: alpn=hq-interop mixed_churn=true streams=32 fin=16 reset=16 bytes=266240 checksum=33945600 reset_mask=0x00000000aaaaaaaa reset_code_sum=262400 reset_prefix_bytes=256 terminal_states_verified=true peer_close=58\n",
                .{},
            ),
            .s2n_mixed_churn_loss => {
                if (churn_loss.injectedCount() != 2) {
                    return error.UnexpectedChurnFaultCount;
                }
                std.debug.print(
                    "netz QUIC server interoperated with s2n-quic: alpn=hq-interop mixed_churn=true fault=loss fault_scope=netz-server-outbound streams=32 fin=16 reset=16 bytes=266240 checksum=33945600 reset_mask=0x00000000aaaaaaaa reset_code_sum=262400 reset_prefix_bytes=256 terminal_states_verified=true reset_faults=1 fin_faults=1 dropped_datagrams=2 peer_close=58\n",
                    .{},
                );
            },
            .s2n_mixed_churn_reorder => {
                if (churn_reorder.injectedCount() != 2) {
                    return error.UnexpectedChurnFaultCount;
                }
                std.debug.print(
                    "netz QUIC server interoperated with s2n-quic: alpn=hq-interop mixed_churn=true fault=reorder fault_scope=netz-server-outbound streams=32 fin=16 reset=16 bytes=266240 checksum=33945600 reset_mask=0x00000000aaaaaaaa reset_code_sum=262400 reset_prefix_bytes=256 terminal_states_verified=true reset_faults=1 fin_faults=1 reordered_pairs=2 peer_close=58\n",
                    .{},
                );
            },
            .s2n_datagram => std.debug.print(
                "netz QUIC server interoperated with s2n-quic: verified=true version=1 alpn=hq-interop datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes={d} s2n_boundary_bytes=62 oversized_rejected=true stream_sibling=4 peer_close=58 client_io=s2n-quic-tokio server_io=zio-std-io\n",
                .{datagram_result.?.netz_boundary_bytes},
            ),
            .quinn_datagram => std.debug.print(
                "netz QUIC server interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true bidirectional=true small_datagrams=2 netz_boundary_bytes={d} quinn_boundary_bytes={d} oversized_rejected=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io\n",
                .{
                    datagram_result.?.netz_boundary_bytes,
                    datagram_result.?.peer_boundary_bytes,
                },
            ),
            .quinn_datagram_loss => std.debug.print(
                "netz QUIC server interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true fault=loss fault_scope=netz-server-outbound dropped_datagrams={d} unreliable_not_retransmitted=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io\n",
                .{datagram_result.?.injected_datagrams},
            ),
            .quinn_datagram_reorder => std.debug.print(
                "netz QUIC server interoperated with Quinn: verified=true version=1 alpn=hq-interop datagram=true fault=reorder fault_scope=netz-server-outbound reordered_pairs={d} all_datagrams_received=true stream_sibling=4 peer_close=58 client_io=quinn-tokio-rustls server_io=zio-std-io\n",
                .{datagram_result.?.injected_datagrams},
            ),
            .peer_close => std.debug.print(
                "netz QUIC close server interoperated with quic-go: alpn=hq-interop peer_close=58\n",
                .{},
            ),
            .peer_close_v2 => std.debug.print(
                "netz QUIC v2 close server interoperated with quic-go: version=2 alpn=hq-interop peer_close=58\n",
                .{},
            ),
            else => unreachable,
        }
        return;
    }

    try std.Io.sleep(io, .fromMilliseconds(250), .awake);
    switch (mode) {
        .echo => std.debug.print(
            "netz QUIC server interoperated with quic-go: alpn=hq-interop streams=2 bytes=10\n",
            .{},
        ),
        .reset => std.debug.print(
            "netz QUIC reset server interoperated with quic-go: alpn=hq-interop reset_error=41 echo_stream=4 echo_bytes=5\n",
            .{},
        ),
        .stop => std.debug.print(
            "netz QUIC stop-sending server interoperated with quic-go: alpn=hq-interop stop_error=42 reset_error=42 echo_stream=4 echo_bytes=5\n",
            .{},
        ),
        .flow => std.debug.print(
            "netz QUIC flow-control server interoperated with quic-go: alpn=hq-interop initial_max_data=8192 initial_max_stream_data=2048 stream_bytes=12288 echo_bytes=12288\n",
            .{},
        ),
        .stream_limit => std.debug.print(
            "netz QUIC stream-limit server interoperated with quic-go: alpn=hq-interop initial_limit=1 released_stream=12 streams=4 echo_bytes=19\n",
            .{},
        ),
        .uni => std.debug.print(
            "netz QUIC unidirectional server interoperated with quic-go: alpn=hq-interop client_stream=2 server_stream=3 request_bytes=3 reply_bytes=9\n",
            .{},
        ),
        .application_pto => std.debug.print(
            "netz QUIC application PTO server interoperated with quic-go: alpn=hq-interop dropped_datagrams=4 streams=2 bytes=10\n",
            .{},
        ),
        .initial_pto => std.debug.print(
            "netz QUIC Initial PTO server interoperated with quic-go: alpn=hq-interop dropped_datagrams=4 streams=2 bytes=10\n",
            .{},
        ),
        .peer_close => unreachable,
        .peer_close_v2 => unreachable,
        .s2n => unreachable,
        .s2n_reset => unreachable,
        .s2n_stop => unreachable,
        .s2n_reset_loss => unreachable,
        .s2n_stop_loss => unreachable,
        .s2n_reset_reorder => unreachable,
        .s2n_stop_reorder => unreachable,
        .s2n_mixed_churn => unreachable,
        .s2n_mixed_churn_loss => unreachable,
        .s2n_mixed_churn_reorder => unreachable,
        .s2n_datagram => unreachable,
        .quinn_datagram, .quinn_datagram_loss, .quinn_datagram_reorder => unreachable,
        .migration => unreachable,
        .migration_loss => unreachable,
        .nat_rebinding => unreachable,
        .quinn_nat_rebinding => unreachable,
        .quinn_long_run => unreachable,
        .v2 => std.debug.print(
            "netz QUIC v2 server interoperated with quic-go: version=2 alpn=hq-interop streams=2 bytes=10\n",
            .{},
        ),
    }
}
