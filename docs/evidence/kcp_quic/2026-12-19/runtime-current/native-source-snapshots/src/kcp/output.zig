//! Borrowed MTU packet packing shared by ACK-only and full flush paths.
const wire = @import("wire.zig");
pub const Writer = struct {
    used: usize = 0,
    pub fn emit(self: *Writer, k: anytype) !void {
        if (self.used == 0) return;
        try k.output.send(k.output.context, k.packet_buffer[0..self.used]);
        k.stats.datagrams_sent += 1;
        k.stats.bytes_sent += self.used;
        self.used = 0;
    }
    pub fn append(self: *Writer, k: anytype, header: wire.Header, data: []const u8) !void {
        if (self.used + wire.overhead + data.len > k.config.mtu) try self.emit(k);
        header.encode(k.packet_buffer[self.used..][0..wire.overhead]);
        self.used += wire.overhead;
        @memcpy(k.packet_buffer[self.used..][0..data.len], data);
        self.used += data.len;
    }
};
