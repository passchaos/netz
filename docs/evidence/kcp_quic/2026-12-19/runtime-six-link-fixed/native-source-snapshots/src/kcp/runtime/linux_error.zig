//! Consistent Linux UDP errors for fast and source-controlled operations.
const std = @import("std");
const net = std.Io.net;
pub fn mapError(err: std.os.linux.E) net.Socket.SendError {
    return switch (err) {
        .ACCES, .PERM => error.AccessDenied,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .HOSTUNREACH => error.HostUnreachable,
        .MSGSIZE => error.MessageOversize,
        .NETDOWN => error.NetworkDown,
        .NETUNREACH => error.NetworkUnreachable,
        .NOBUFS, .NOMEM => error.SystemResources,
        .NOTCONN => error.SocketUnconnected,
        else => std.posix.unexpectedErrno(err),
    };
}
