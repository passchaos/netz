//! Explicit local FEC policy for production and scaling benchmark peers.
const std = @import("std");
const runtime = @import("netz").kcp.runtime;
pub const Policy = runtime.FecPolicy;
pub fn read(environment: anytype) !?Policy {
    var policy: Policy = .{};
    var configured = false;
    inline for (.{
        .{ "max_group_age_ms", "NETZ_KCP_FEC_GROUP_AGE_MS" },
        .{ "max_retained_age_ms", "NETZ_KCP_FEC_RETAINED_AGE_MS" },
        .{ "min_parity_data_shards", "NETZ_KCP_FEC_MIN_PARITY_DATA" },
        .{ "skip_parity_gap_ms", "NETZ_KCP_FEC_SKIP_GAP_MS" },
    }) |field| {
        if (environment.get(field[1])) |text| {
            @field(policy, field[0]) = try std.fmt.parseInt(@FieldType(Policy, field[0]), text, 10);
            configured = true;
        }
    }
    try policy.validate();
    if (policy.min_parity_data_shards > 10) return error.InvalidFecPolicy;
    return if (configured) policy else null;
}
/// Every connection confirms inherited policy before the untimed READY exchange.
pub fn verify(connection: *runtime.Connection, enabled: bool, expected: Policy) !void {
    if (enabled and !std.meta.eql(expected, try connection.fecPolicy())) return error.FecPolicyMismatch;
}
pub fn report(policy: Policy, enabled: bool, count: usize) void {
    if (!enabled) {
        std.debug.print("{{\"fec_policy\":null}}\n", .{});
        return;
    }
    std.debug.print("{{\"fec_policy\":{{\"max_group_age_ms\":{d},\"max_retained_age_ms\":{d},\"min_parity_data_shards\":{d},\"skip_parity_gap_ms\":{d},\"verified_connections\":{d}}}}}\n", .{ policy.max_group_age_ms, policy.max_retained_age_ms, policy.min_parity_data_shards, policy.skip_parity_gap_ms, count });
}
