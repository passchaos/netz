//! Prompt systematic data output and deadline-sealed partial FEC groups.
const std = @import("std");
const Codec = @import("codec.zig").Codec;
const packet = @import("packet.zig");
const Output = @import("../session.zig").Output;
const policy = @import("policy.zig");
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
        const storage = try allocator.alloc(u8, codec.total() * shard_size);
        errdefer allocator.free(storage);
        const shards = try allocator.alloc([]u8, codec.total());
        errdefer allocator.free(shards);
        const frame = try allocator.alloc(u8, packet.header_size + shard_size + @sizeOf(policy.State));
        errdefer allocator.free(frame);
        std.mem.bytesAsValue(policy.State, frame[frame.len - @sizeOf(policy.State) ..]).* = .{
            .policy = .{ .min_parity_data_shards = config.min_parity_data_shards, .skip_parity_gap_ms = config.skip_parity_gap_ms },
        };
        for (shards, 0..) |*s, i| s.* = storage[i * shard_size ..][0..shard_size];
        return .{ .allocator = allocator, .config = .{ .data_shards = config.data_shards, .parity_shards = config.parity_shards, .max_payload = config.max_payload, .max_group_age_ms = config.max_group_age_ms }, .codec = codec, .owns_codec = shared == null, .storage = storage, .shards = shards, .frame = frame, .output = output };
    }
    pub fn deinit(self: *Encoder) void {
        if (self.owns_codec) self.codec.deinit();
        self.allocator.free(self.storage);
        self.allocator.free(self.shards);
        self.allocator.free(self.frame);
        self.* = undefined;
    }
    fn stride(self: *const Encoder) usize {
        return @as(usize, self.config.max_payload) + 2;
    }
    inline fn policyState(self: *const Encoder) *align(1) policy.State {
        return std.mem.bytesAsValue(policy.State, self.frame[self.frame.len - @sizeOf(policy.State) ..]);
    }
    /// Change the decision used at sealing; already coded parity still resumes.
    /// Invalid settings leave both policy and timestamp history unchanged.
    pub fn setParityPolicy(self: *Encoder, parameters: policy.ParityPolicy) !void {
        try parameters.validate(self.config.data_shards);
        self.policyState().policy = parameters;
    }
    pub fn parityPolicy(self: *const Encoder) policy.ParityPolicy {
        return self.policyState().policy;
    }
    /// Only authenticated, validated cumulative ARQ progress belongs here.
    /// Raw FEC users omit this call and retain their original parity behavior.
    pub fn acknowledge(self: *Encoder, prefix: u32) void {
        self.policyState().acknowledged.acknowledge(prefix);
    }
    /// A failed output is treated as a lost datagram; its group/index is never
    /// reused for different data. Continue update/push after a transient failure.
    pub fn push(self: *Encoder, payload: []const u8, now_ms: u32) !void {
        if (payload.len == 0 or payload.len > self.config.max_payload) return error.InvalidFecPayload;
        if (self.parity_ready or self.count == self.config.data_shards) try self.finish();
        const state = self.policyState();
        state.acknowledged.observe(payload);
        if (self.count == 0) {
            state.last_gap_ms = 0;
        } else {
            const gap = packet.diff(now_ms, state.last_push_at);
            state.last_gap_ms = if (gap > 0) @intCast(gap) else 0;
        }
        state.last_push_at = now_ms;
        const index = self.count;
        const shard = self.storage[index * self.stride() ..][0..self.stride()];
        std.mem.writeInt(u16, shard[0..2], @intCast(payload.len + 2), .little);
        @memcpy(shard[2..][0..payload.len], payload);
        self.shards[index] = shard[0 .. payload.len + 2];
        if (self.first_at == null) self.first_at = now_ms;
        self.count += 1;
        self.max_length = @max(self.max_length, payload.len + 2);
        try self.emit(@intCast(index), 0, shard[0 .. payload.len + 2]);
        if (self.count == self.config.data_shards) try self.finish();
    }
    fn emit(self: *Encoder, index: u8, real: u8, shard: []const u8) !void {
        (packet.Header{ .group = self.group, .index = index, .data = self.config.data_shards, .parity = self.config.parity_shards, .real_data = real }).encode(self.frame[0..packet.header_size]);
        @memcpy(self.frame[packet.header_size..][0..shard.len], shard);
        try self.output.send(self.output.context, self.frame[0 .. packet.header_size + shard.len]);
    }
    /// Unused data positions are known zero shards, announced in parity headers.
    /// Partial groups therefore recover loss without transmitting dummy packets.
    /// Configured policy can skip parity for groups below the data threshold or
    /// sealed after a non-contiguous data gap; group identity still advances.
    pub fn finish(self: *Encoder) !void {
        if (self.count == 0) return;
        const state = self.policyState();
        const skip_gap = state.policy.skip_parity_gap_ms != 0 and state.last_gap_ms >= state.policy.skip_parity_gap_ms;
        const emit_parity = self.parity_ready or (self.count >= state.policy.min_parity_data_shards and !skip_gap);
        if (emit_parity and !self.parity_ready) {
            // A standard parity record announces the real partial-group count
            // so the receiver can compact its already-delivered data storage.
            state.parity_limit = if (state.acknowledged.delivered()) 1 else self.config.parity_shards;
            // encodePrefix never reads unused data columns.
            for (self.shards, 0..) |*s, i| {
                const buffer = self.storage[i * self.stride() ..][0..self.max_length];
                if (i < self.count and s.*.len < buffer.len) @memset(buffer[s.*.len..], 0);
                s.* = buffer;
            }
            try self.codec.encodePrefix(self.shards, self.count);
            self.parity_ready = true;
        }
        if (emit_parity) {
            while (self.parity_cursor < state.parity_limit) {
                const index = self.config.data_shards + self.parity_cursor;
                self.parity_cursor += 1;
                try self.emit(@intCast(index), @intCast(self.count), self.shards[index]);
            }
        }
        self.group +%= 1;
        self.count = 0;
        self.max_length = 0;
        self.parity_ready = false;
        self.parity_cursor = 0;
        self.first_at = null;
        state.last_gap_ms = 0;
        state.acknowledged.reset();
        state.parity_limit = 0;
    }
    pub fn update(self: *Encoder, now_ms: u32) !void {
        if (self.count == self.config.data_shards or self.parity_ready or (self.first_at != null and packet.diff(now_ms, self.first_at.? +% self.config.max_group_age_ms) >= 0)) try self.finish();
    }
    pub fn check(self: *const Encoder, now_ms: u32) ?u32 {
        if (self.count == 0) return null;
        if (self.parity_ready or self.count == self.config.data_shards) return now_ms;
        const deadline = self.first_at.? +% self.config.max_group_age_ms;
        return if (packet.diff(now_ms, deadline) >= 0) now_ms else deadline;
    }
};
