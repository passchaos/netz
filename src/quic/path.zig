//! RFC 10069 path state.
//!
//! A multipath connection keeps one of these per path. Path 0 is the initial
//! path; extra paths use the same shape so packet numbers, congestion
//! control, pacing, RTT and ECN state are never shared across paths. RFC 10069
//! requires independent congestion control per path, so each path owns its
//! controller, pacer and RTT estimator.

const std = @import("std");
const runtime = @import("runtime.zig");
const packet_space = @import("packet_space.zig");
const congestion = @import("congestion.zig");
const pacing = @import("pacing.zig");
const rtt = @import("rtt.zig");
const ecn = @import("ecn.zig");
const recovery = @import("recovery.zig");
const pmtu = @import("pmtu.zig");
const connection_id = @import("connection_id.zig");

pub const Options = struct {
    max_ack_ranges: usize,
    initial_congestion_window: usize,
    congestion_algorithm: congestion.Algorithm,
    enable_hystart: bool,
    enable_pacing: bool,
    pacing_burst_bytes: usize,
    pacing_max_burst_packets: usize,
    pacing_max_rate_bytes_per_second: ?u64,
    max_ack_delay_ns: u64,
    ecn_policy: ecn.Policy,
    enable_pmtud: bool,
    initial_pmtu_size: usize,
    max_pmtu_probe_size: usize,
};

/// RFC 10069 PATH_STATUS values. `backup` asks the peer to keep the path
/// available for failover but not schedule ordinary traffic on it.
pub const Status = enum {
    available,
    backup,
};

pub const State = struct {
    space: packet_space.PathPacketNumberSpace,
    congestion: congestion.Controller,
    pacer: pacing.Pacer,
    rtt_stats: rtt.Stats,
    ecn_path: ecn.PathState,
    /// Retransmittable-frame state for this path. Packet numbers restart at
    /// zero on every path, so the recovery queue must never be shared.
    recovery: recovery.Queue,
    /// RFC 8899/9000 path MTU state. Probe scheduling stays on the initial
    /// path; extra paths keep their own current send size.
    pmtud: pmtu.State,
    /// Remote address this path sends to. Null keeps the connection's primary
    /// peer address (path 0 and single-path connections).
    peer: ?std.Io.net.IpAddress = null,
    /// Local UDP endpoint owned by this path. Null keeps the connection's
    /// current send endpoint (path 0 and single-socket multipath). A path with
    /// its own socket forms an independent 4-tuple.
    local_endpoint: ?*runtime.Endpoint = null,
    /// RFC 9000 §8.1 path validation. Application frames must not be sent on
    /// an extra path until a PATH_CHALLENGE sent on that path is echoed back
    /// in a PATH_RESPONSE.
    validated: bool = false,
    /// RFC 9000 §8.1 / RFC 10069 per-path anti-amplification budget while the
    /// path is not validated: bytes received from and sent to this path's
    /// peer address. Path 0 keeps the connection-level migration counters.
    anti_amplification_received: usize = 0,
    anti_amplification_sent: usize = 0,
    /// Cumulative wire accounting for this path: packets accepted by the
    /// socket after protection and packets authenticated on receive.
    packets_sent: u64 = 0,
    bytes_sent: u64 = 0,
    packets_received: u64 = 0,
    bytes_received: u64 = 0,
    /// Outstanding path-validation challenge for this path.
    challenge: ?[8]u8 = null,
    /// Absolute monotonic deadline for the next PATH_CHALLENGE retransmission
    /// (RFC 9000 §8.2.4). Null when no validation attempt is in flight.
    challenge_deadline_ns: ?u64 = null,
    /// PATH_CHALLENGE transmissions for the current validation attempt.
    /// Reaching `path_validation.default_max_challenge_transmissions` fails
    /// the attempt and closes the path with PATH_ABANDON (RFC 10069 §3.1).
    challenge_transmissions: u8 = 0,
    /// RFC 10069 PATH_STATUS we most recently advertised for this path.
    local_status: Status = .available,
    local_status_sequence: u64 = 0,
    /// Peer's most recent PATH_STATUS for this path. Null until one arrives;
    /// frames with an older sequence number are ignored.
    peer_status: Status = .available,
    peer_status_sequence: ?u64 = null,
    /// RFC 10069 PATH_ABANDON lifecycle. An abandoned path must not carry
    /// further packets; state is retained until the connection ends.
    abandoned: bool = false,
    abandon_sent: bool = false,
    abandon_received: bool = false,
    /// Peer destination CID for this path from PATH_NEW_CONNECTION_ID.
    /// Zero length falls back to the connection's primary peer CID.
    peer_connection_id: [connection_id.max_connection_id_len]u8 =
        .{0} ** connection_id.max_connection_id_len,
    peer_connection_id_len: u8 = 0,
    peer_cid_sequence: ?u64 = null,
    /// RFC 9002 §6.2.1 PTO backoff, maintained per packet number space.
    pto_count: u8 = 0,

    pub fn peerConnectionId(self: *const State) []const u8 {
        return self.peer_connection_id[0..self.peer_connection_id_len];
    }

    pub fn init(
        allocator: std.mem.Allocator,
        path_id: u32,
        options: Options,
        peer: ?std.Io.net.IpAddress,
    ) State {
        return .{
            .space = .init(allocator, path_id, options.max_ack_ranges),
            .congestion = .initWithOptions(
                options.initial_congestion_window,
                options.congestion_algorithm,
                options.enable_hystart,
            ),
            .pacer = .initWithRateLimit(
                options.enable_pacing,
                options.pacing_burst_bytes,
                options.pacing_max_burst_packets,
                options.pacing_max_rate_bytes_per_second,
            ),
            .rtt_stats = .init(options.max_ack_delay_ns),
            .ecn_path = .init(options.ecn_policy),
            .recovery = .init(allocator),
            .pmtud = .init(.{
                .enabled = options.enable_pmtud,
                .initial_size = options.initial_pmtu_size,
                .max_probe_size = options.max_pmtu_probe_size,
            }),
            .peer = peer,
        };
    }

    pub fn deinit(self: *State) void {
        self.space.deinit();
        self.recovery.deinit();
        self.* = undefined;
    }
};

/// Minimal RFC 10069 scheduling helper. The RFC leaves traffic scheduling to
/// the application; this round-robin cursor skips paths that cannot carry
/// ordinary traffic (unvalidated, abandoned, or peer-requested backup).
pub const Scheduler = struct {
    cursor: usize = 0,

    pub fn next(
        self: *Scheduler,
        path0: *const State,
        extras: []const State,
    ) ?u32 {
        const count = 1 + extras.len;
        var offset: usize = 0;
        while (offset < count) : (offset += 1) {
            const index = (self.cursor + offset) % count;
            const state = if (index == 0) path0 else &extras[index - 1];
            if (!eligible(state)) continue;
            self.cursor = (index + 1) % count;
            return state.space.path_id;
        }
        return null;
    }

    fn eligible(state: *const State) bool {
        if (state.abandoned) return false;
        if (state.space.path_id != 0 and !state.validated) return false;
        if (state.peer_status == .backup) return false;
        return true;
    }
};
