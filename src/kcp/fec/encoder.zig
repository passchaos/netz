//! Prompt systematic data output and deadline-sealed partial FEC groups.
const std = @import("std");
const Codec = @import("codec.zig").Codec;
const packet = @import("packet.zig");
const Output = @import("../session.zig").Output;
const policy = @import("policy.zig");
const parity = @import("parity/mod.zig");
pub const Config = struct {
    data_shards: u8 = 10,
    parity_shards: u8 = 3,
    max_payload: u16 = 1280,
    max_group_age_ms: u32 = 5,
    /// Below this count a sealed group sends systematic data only.
    min_parity_data_shards: u8 = 1,
    /// Skip parity if the final two data shards are separated by this gap.
    /// Zero disables the check; a one-data-shard group has no gap.
    skip_parity_gap_ms: u32 = 0,
    /// Runtime opt-in: after clean authenticated progress and a fresh zero-gap
    /// receiver report, scale partial-group parity with the configured ratio.
    adaptive_partial: bool = false,
    fn validate(self: Config) !void {
        if (self.data_shards == 0 or self.parity_shards == 0 or
            @as(u16, self.data_shards) + self.parity_shards > 256 or
            self.max_payload == 0 or self.max_payload > 65507 - packet.overhead or
            self.max_group_age_ms == 0 or self.max_group_age_ms > 60000 or
            self.min_parity_data_shards == 0 or self.min_parity_data_shards > self.data_shards or
            self.skip_parity_gap_ms > 60000) return error.InvalidFecConfig;
    }
};
pub const Encoder = struct {
    allocator: std.mem.Allocator,
    config: policy.Settings,
    codec: Codec,
    owns_codec: bool = true,
    storage: []u8,
    shards: [][]u8,
    frame: []u8,
    output: Output,
    group: u32 = 0,
    count: usize = 0,
    max_length: usize = 0,
    parity_ready: bool = false,
    parity_cursor: usize = 0,
    first_at: ?u32 = null,
    pub fn init(allocator: std.mem.Allocator, config: Config, output: Output) !Encoder {
        return initWithCodec(allocator, config, output, null);
    }
    /// The immutable generator must outlive this encoder.
    pub fn initShared(allocator: std.mem.Allocator, config: Config, output: Output, codec: Codec) !Encoder {
        return initWithCodec(allocator, config, output, codec);
    }
    fn initWithCodec(allocator: std.mem.Allocator, config: Config, output: Output, shared: ?Codec) !Encoder {
        try config.validate();
        if (shared) |c| if (c.data_shards != config.data_shards or c.parity_shards != config.parity_shards) return error.InvalidFecConfig;
        var codec = shared orelse try Codec.init(allocator, config.data_shards, config.parity_shards);
        errdefer if (shared == null) codec.deinit();
        const shard_size = @as(usize, config.max_payload) + 2;
        const shards = try allocator.alloc([]u8, codec.data_shards);
        errdefer allocator.free(shards);
        for (shards) |*s| s.* = &.{};
        const frame = try allocator.alloc(u8, packet.header_size + shard_size + @sizeOf(policy.State));
        errdefer allocator.free(frame);
        std.mem.bytesAsValue(policy.State, frame[frame.len - @sizeOf(policy.State) ..]).* = .{
            .policy = .{ .min_parity_data_shards = config.min_parity_data_shards, .skip_parity_gap_ms = config.skip_parity_gap_ms },
            .partial = .{ .enabled = config.adaptive_partial },
        };
        return .{ .allocator = allocator, .config = .{ .data_shards = config.data_shards, .parity_shards = config.parity_shards, .max_payload = config.max_payload, .max_group_age_ms = config.max_group_age_ms }, .codec = codec, .owns_codec = shared == null, .storage = &.{}, .shards = shards, .frame = frame, .output = output };
    }
    pub fn deinit(self: *Encoder) void {
        if (self.owns_codec) self.codec.deinit();
        if (self.storage.len > 0) self.allocator.free(self.storage);
        self.allocator.free(self.shards);
        self.allocator.free(self.frame);
        self.* = undefined;
    }
    fn ensureStorage(self: *Encoder, shard_len: usize) !void {
        const total = self.codec.data_shards;
        const current = if (self.storage.len > 0) self.storage.len / total else 0;
        if (current >= shard_len) return;
        const fresh = try self.allocator.alloc(u8, total * shard_len);
        errdefer self.allocator.free(fresh);
        for (0..total) |i| {
            const len = if (i < self.count) self.shards[i].len else shard_len;
            if (i < self.count) @memcpy(fresh[i * shard_len ..][0..len], self.shards[i]);
            self.shards[i] = fresh[i * shard_len ..][0..len];
        }
        if (self.storage.len > 0) self.allocator.free(self.storage);
        self.storage = fresh;
    }
    inline fn policyState(self: *const Encoder) *align(1) policy.State {
        return policy.state(self.frame);
    }
    /// Change the decision used at sealing; already coded parity still resumes.
    /// Invalid settings leave both policy and timestamp history unchanged.
    pub fn setParityPolicy(self: *Encoder, parameters: policy.ParityPolicy) !void {
        try parameters.validate(self.config.data_shards);
        self.policyState().policy = parameters;
        self.policyState().tail_at = null;
        self.policyState().defer_at = null;
        self.policyState().link.clear();
        self.policyState().partial.reset();
    }
    pub fn parityPolicy(self: *const Encoder) policy.ParityPolicy {
        return self.policyState().policy;
    }
    /// Only authenticated, validated cumulative ARQ progress belongs here.
    /// Raw FEC users omit this call and retain their original parity behavior.
    pub fn acknowledge(self: *Encoder, prefix: u32) void {
        self.policyState().acknowledged.acknowledge(prefix);
        parity.retireAcknowledged(self);
    }
    /// Runtime calls this only after successful authenticated ARQ validation.
    /// Duplicate/backward progress cannot qualify a stable link history.
    pub fn acknowledgeLink(self: *Encoder, prefix: u32, steady: bool, now_ms: u32) void {
        self.acknowledgeLinkProgress(prefix, steady, now_ms, 1);
    }
    /// A batched ACK datagram can advance cumulative progress once per ACK
    /// segment. Count those events like separate ACK datagrams so clean-link
    /// qualification and parity adaptation keep their original timing.
    pub fn acknowledgeLinkProgress(self: *Encoder, prefix: u32, steady: bool, now_ms: u32, events: u32) void {
        const previous = self.policyState().acknowledged.prefix;
        self.acknowledge(prefix);
        const state = self.policyState();
        const advanced = previous != null and packet.diff(prefix, previous.?) > 0;
        if (advanced) {
            const steps = @max(@as(u32, 1), events);
            var i: u32 = 0;
            while (i < steps) : (i += 1) state.partial.progress(now_ms);
        }
        if (!steady) {
            state.link.clear();
            state.tail_at = null;
        } else if (advanced) {
            const steps = @max(@as(u32, 1), events);
            var i: u32 = 0;
            while (i < steps) : (i += 1) state.link.progress(true, now_ms);
        }
    }
    pub fn noteRecovery(self: *Encoder) void {
        const state = self.policyState();
        state.link.clear();
        state.tail_at = null;
        state.defer_at = null;
        state.partial.reset();
    }
    /// A failed output is treated as a lost datagram; its group/index is never
    /// reused for different data. Continue update/push after a transient failure.
    pub fn push(self: *Encoder, payload: []const u8, now_ms: u32) !void {
        if (payload.len == 0 or payload.len > self.config.max_payload) return error.InvalidFecPayload;
        if (self.parity_ready or self.count == self.config.data_shards) try self.finish();
        const index = self.count;
        const shard_len = payload.len + 2;
        // Reserve coding storage before recording policy or group metadata, so
        // an allocation failure leaves the pending group and history intact.
        try self.ensureStorage(shard_len);
        const state = self.policyState();
        state.defer_at = null;
        state.acknowledged.observe(payload);
        if (self.count == 0) {
            state.last_gap_ms = 0;
        } else {
            const gap = packet.diff(now_ms, state.last_push_at);
            state.last_gap_ms = if (gap > 0) @intCast(gap) else 0;
        }
        state.last_push_at = now_ms;
        const stride = self.storage.len / self.codec.data_shards;
        const shard = self.storage[index * stride ..][0..shard_len];
        std.mem.writeInt(u16, shard[0..2], @intCast(shard_len), .little);
        @memcpy(shard[2..][0..payload.len], payload);
        self.shards[index] = shard;
        if (self.first_at == null) self.first_at = now_ms;
        self.count += 1;
        self.max_length = @max(self.max_length, payload.len + 2);
        try self.emit(@intCast(index), 0, shard[0 .. payload.len + 2]);
        if (self.count == self.config.data_shards) try parity.finishAdaptive(self, now_ms);
    }
    fn emit(self: *Encoder, index: u8, real: u8, shard: []const u8) !void {
        return parity.emit(self, index, real, shard);
    }
    /// Unused data positions are known zero shards, announced in parity headers.
    /// Partial groups therefore recover loss without transmitting dummy packets.
    /// Configured policy can skip parity for groups below the data threshold or
    /// sealed after a non-contiguous data gap; group identity still advances.
    pub fn finish(self: *Encoder) !void {
        return parity.finish(self);
    }
    pub fn update(self: *Encoder, now_ms: u32) !void {
        if (self.count == self.config.data_shards or self.parity_ready or (self.first_at != null and packet.diff(now_ms, self.first_at.? +% self.config.max_group_age_ms) >= 0)) return parity.finishAdaptive(self, now_ms);
    }
    /// Runtime RTT policy can space a partial group's remaining parity after
    /// its prompt first parity. Plain update/finish preserve raw FEC behavior.
    pub fn updateSpaced(self: *Encoder, now_ms: u32, delay_ms: u32) !void {
        return parity.updateSpaced(self, now_ms, delay_ms);
    }
    pub fn check(self: *const Encoder, now_ms: u32) ?u32 {
        if (self.count == 0) return null;
        const state = self.policyState();
        if (state.defer_at) |at| return if (packet.diff(now_ms, at) >= 0) now_ms else at;
        if (state.tail_at) |at| return if (packet.diff(now_ms, at) >= 0) now_ms else at;
        if (self.parity_ready or self.count == self.config.data_shards) return now_ms;
        const deadline = self.first_at.? +% self.config.max_group_age_ms;
        return if (packet.diff(now_ms, deadline) >= 0) now_ms else deadline;
    }
};
