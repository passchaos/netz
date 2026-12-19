//! Optional pacing for reliable data and FEC records, using actual wire bytes.
pub const Config = struct {
    enabled: bool = false,
    /// Zero derives rate from congestion window and sampled RTT.
    max_bytes_per_second: u64 = 0,
    burst_packets: u8 = 10,
    queue_packets: u16 = 64,
    max_queue_delay_ms: u16 = 10,

    pub fn validate(self: Config, parity: u8) !void {
        if (!self.enabled) {
            if (self.max_bytes_per_second != 0) return error.InvalidPacingPolicy;
            return;
        }
        const reserved: u16 = if (parity == 0) 1 else 2 * @as(u16, parity) + 2;
        if (self.burst_packets < reserved or self.queue_packets < self.burst_packets or self.queue_packets > 256 or
            self.max_queue_delay_ms == 0 or self.max_queue_delay_ms > 1000) return error.InvalidPacingPolicy;
    }
};
