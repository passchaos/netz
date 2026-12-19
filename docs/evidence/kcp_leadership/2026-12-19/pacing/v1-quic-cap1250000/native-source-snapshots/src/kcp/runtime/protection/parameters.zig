//! Local outgoing protection and incoming group retention controls.
pub const Policy = struct {
    /// Seal a partial outgoing group after this many milliseconds.
    max_group_age_ms: u32 = 5,
    /// Retain incomplete incoming groups for this many milliseconds.
    max_retained_age_ms: u32 = 100,
    /// Emit parity only when the group holds at least this many data shards.
    min_parity_data_shards: u8 = 1,
    /// Skip parity when the final two data shards have this gap; zero disables.
    skip_parity_gap_ms: u32 = 0,
    pub fn validate(self: Policy) !void {
        if (self.max_group_age_ms == 0 or self.max_group_age_ms > 60000 or
            self.max_retained_age_ms == 0 or self.max_retained_age_ms > 60000 or
            self.min_parity_data_shards == 0 or self.skip_parity_gap_ms > 60000)
            return error.InvalidFecPolicy;
    }
};
