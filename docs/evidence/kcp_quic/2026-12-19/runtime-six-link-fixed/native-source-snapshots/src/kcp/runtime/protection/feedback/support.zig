//! Authenticated UDP fixture shared by receiver-feedback regressions.
const std = @import("std");
const support = @import("../../rates/test_support.zig");
const types = @import("../../types.zig");
const crypto = @import("../../../crypto/mod.zig");
const policy = @import("../../../fec/policy.zig");
pub const Fixture = struct {
    endpoint: support.runtime.Endpoint,
    peer: *@import("../../peer.zig").Peer,
    remote: crypto.Context,
    pub fn init(io: std.Io, enabled: bool) !Fixture {
        return initWithDatagrams(io, enabled, false);
    }
    pub fn initWithDatagrams(io: std.Io, enabled: bool, datagrams: bool) !Fixture {
        const options = support.options(enabled, false, datagrams);
        return initWithOptions(io, options);
    }
    pub fn initWithOptions(io: std.Io, options: support.runtime.Options) !Fixture {
        var endpoint = try support.runtime.Endpoint.bind(support.allocator, io, .{ .ip4 = .loopback(0) }, options);
        errdefer endpoint.deinit();
        const peer = try endpoint.impl.create(42, endpoint.address(), options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, options.parameters, options.parameters, false);
        const remote = try crypto.Context.init(options.psk, [_]u8{1} ** 32, [_]u8{2} ** 32, 42, options.parameters.suite, .server, .{});
        return .{ .endpoint = endpoint, .peer = peer, .remote = remote };
    }
    pub fn deinit(self: *Fixture) void {
        self.remote.deinit();
        self.endpoint.deinit();
    }
    pub fn deliver(self: *Fixture, kind: crypto.wire.Kind, bytes: []const u8, now_ms: u64) !void {
        var packet: [1280]u8 = undefined;
        const sealed = try self.remote.seal(&packet, kind, bytes);
        self.endpoint.impl.operation_now_ms = now_ms;
        _ = try self.peer.input(try self.peer.keys.open(self.endpoint.impl.plain, sealed));
    }
    pub fn response(self: *Fixture) !crypto.Opened {
        var wake: std.Io.Event = .unset;
        const result = self.endpoint.impl.socket.receiveWake(self.endpoint.impl.rx, types.deadline(self.endpoint.impl.io, .fromSeconds(1)), &wake);
        return self.remote.open(self.endpoint.impl.plain, result.packet.?.data);
    }
    pub fn mature(self: *Fixture) void {
        self.peer.session.rtt_sampled = true;
        self.peer.session.smoothed_rtt = 20;
        self.peer.session.rtt_variance = 0;
        self.peer.session.rx_rto = 30;
        policy.state(self.peer.encoder.?.frame).link = .{ .clean = 32, .last_ack_at = @truncate(self.endpoint.impl.operation_now_ms) };
    }
};
