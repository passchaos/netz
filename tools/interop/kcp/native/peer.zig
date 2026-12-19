const std = @import("std");
pub fn main(init: std.process.Init) !void {
    const transport = @import("transport.zig");
    transport.congestion_startup = try @import("kcp_startup_policy").read(init.environ_map);
    transport.pacing = try @import("kcp_pacing_policy").read(init.environ_map);
    if (init.environ_map.get("NETZ_KCP_DATAGRAM_CAPABILITY")) |value| transport.datagram_capability = try std.fmt.parseInt(u1, value, 10) != 0;
    if (init.environ_map.get("NETZ_KCP_DATAGRAM_QUEUE")) |value| transport.datagram_queue = try std.fmt.parseInt(usize, value, 10);
    if (init.environ_map.get("NETZ_KCP_DATAGRAM_QUEUE_BYTES")) |value| transport.datagram_queue_bytes = try std.fmt.parseInt(usize, value, 10);
    transport.fec_policy = try @import("kcp_fec_policy").read(init.environ_map);
    if (init.environ_map.get("NETZ_KCP_WRITE_RATE")) |value| transport.write_rate.bytes_per_second = try std.fmt.parseInt(u64, value, 10);
    if (init.environ_map.get("NETZ_KCP_WRITE_BURST")) |value| transport.write_rate.burst_bytes = try std.fmt.parseInt(u64, value, 10);
    try transport.write_rate.validate();
    return @import("kcp_workload").run(init, transport);
}
