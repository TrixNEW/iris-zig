//! Iris: an authenticated, message-oriented transport over Unix domain
//! sockets and mutual-TLS TCP. See README.md and docs/.

pub const Loop = @import("Loop.zig");
pub const Conn = Loop.Conn;
pub const Listener = Loop.Listener;
pub const Event = Loop.Event;
pub const Options = Loop.Options;
pub const ConnOptions = Loop.ConnOptions;
pub const ListenOptions = Loop.ListenOptions;
pub const ConnectOptions = Loop.ConnectOptions;
pub const Endpoint = Loop.Endpoint;
pub const Security = Loop.Security;
pub const CloseReason = Loop.CloseReason;
pub const Delivery = Loop.Delivery;
pub const Stats = Loop.Stats;
pub const Peer = Loop.Peer;

pub const UnixPolicy = @import("unix.zig").Policy;
pub const UnixBindOptions = @import("unix.zig").BindOptions;
pub const tls = @import("tls.zig");
pub const frame = @import("frame.zig");

test {
    _ = @import("frame.zig");
    _ = @import("Buffer.zig");
    _ = @import("unix.zig");
    _ = @import("Loop.zig");
    _ = @import("tls.zig");
}
