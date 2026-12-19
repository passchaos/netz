//! Configure the first congestion-controlled flight without changing ARQ wire.
pub const Startup = struct {
    initial_window: u16 = 1,
    slow_start_threshold: u16 = 2,

    pub fn validate(self: Startup, send_window: u16) error{InvalidCongestionStartup}!void {
        if (self.initial_window == 0 or self.initial_window > send_window or self.slow_start_threshold < 2)
            return error.InvalidCongestionStartup;
    }
};

pub fn apply(session: anytype, startup: Startup) !void {
    try startup.validate(session.config.send_window);
    if (session.updated) return error.CongestionStartupBusy;
    session.cwnd = startup.initial_window;
    session.ssthresh = startup.slow_start_threshold;
    session.increment = @as(u64, session.cwnd) * session.mss();
}
